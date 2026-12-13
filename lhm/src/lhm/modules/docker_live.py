"""Local evidence for one original IPv4 TCP publication, not direct routing."""

import json
import os
import re
import stat
import sys
from collections import deque
from dataclasses import asdict, dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from pathlib import Path
from time import monotonic

from lhm.core.runner import Runner
from lhm.modules import docker_policy, exposure
from lhm.modules.docker_policy import Rule


class DockerLiveError(RuntimeError):
    """The local publication or its firewall path could not be established."""


@dataclass(frozen=True)
class Snapshot:
    ingress_iface: str
    published_ip: str
    source_cidr: str
    container_ip: str
    published_port: int
    container_port: int
    filter_rules: tuple[str, ...]
    daemon: tuple[str, ...] = ()
    endpoint: tuple[str, ...] = ()
    listeners: tuple[str, ...] = ()
    links: tuple[int, ...] = ()
    nat_rules: tuple[str, ...] = ()


def _require(condition: object) -> None:
    if not condition:
        raise DockerLiveError("unsupported or inconsistent live Docker evidence")


def _trusted_executable(executable: Path) -> None:
    # Check each symlink and its containing directories before following it.
    _require(executable.is_absolute())
    path = Path("/")
    pending = deque(executable.parts)
    hops = 0
    while pending:
        part = pending.popleft()
        path = path.parent if part == ".." else path / part
        info = path.lstat()
        _require(info.st_uid == 0)
        if stat.S_ISLNK(info.st_mode):
            hops += 1
            _require(hops <= 40)
            pending.extendleft(reversed(path.readlink().parts))
            path = path.parent
            continue
        kind = stat.S_ISDIR if pending else stat.S_ISREG
        _require(kind(info.st_mode) and not info.st_mode & 0o022)
    if executable.name in ("iptables", "iptables-save", "iptables-restore"):
        _require(path == Path("/usr/sbin/xtables-nft-multi"))


def _run(runner: Runner, *args: str) -> str:
    # The xtables multicall binary selects its applet using the original argv[0].
    _trusted_executable(Path(args[0]))
    result = runner.stream(
        args,
        timeout=3,
        max_output=1 << 20,
        env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"},
        cwd=Path("/"),
    )
    _require(result.ok and not result.stderr)
    return result.stdout.decode()


def _table(runner: Runner, name: str) -> tuple[str, ...]:
    text = _run(runner, "/usr/sbin/iptables-save", "-t", name)
    lines = [s for s in text.splitlines() if not s.startswith("#")]
    _require(lines and lines[0] == "*" + name and lines[-1] == "COMMIT")
    rules = []
    chains = set()
    started = False
    for line in lines[1:-1]:
        match = re.fullmatch(r":([\w.-]+) (ACCEPT|DROP|-) \[\d+:\d+\]", line)
        if match:
            _require(not started and match[1] not in chains)
            chains.add(match[1])
            rules.append(f":{match[1]} {match[2]} [0:0]")
        else:
            started = True
            _require(line.startswith("-A ") and line.split()[1] in chains and line.isprintable())
            rules.append(line)
    _require(chains)
    return tuple(rules)


def read_filter(runner: Runner) -> tuple[str, ...]:
    """Keep declarations (zero counters) and append rules in save order."""
    try:
        _trusted_executable(Path("/usr/sbin/iptables-restore"))
        _require(_run(runner, "/usr/sbin/iptables", "--version").strip().endswith("(nf_tables)"))
        return _table(runner, "filter")
    except Exception:
        raise DockerLiveError("cannot read complete filter table") from None


def _read(path: Path) -> bytes:
    with path.open("rb") as handle:
        data = handle.read((1 << 20) + 1)
    _require(len(data) <= 1 << 20)
    return data


def _platform(runner: Runner) -> None:
    release = _read(Path("/etc/os-release")).decode().splitlines()
    _require("ID=debian" in release and 'VERSION_ID="13"' in release)
    for family in ("ip", "ip6"):
        try:
            _require(not _read(Path(f"/proc/net/{family}_tables_names")).strip())
        except FileNotFoundError:
            pass
    managers = _run(
        runner,
        "/usr/bin/systemctl",
        "list-units",
        "--no-legend",
        "--no-pager",
        "--state=active,activating,reloading",
        "ufw.service",
        "firewalld.service",
        "nftables.service",
        "netfilter-persistent.service",
        "fail2ban.service",
    )
    _require(not managers.strip())


def _daemon(runner: Runner) -> tuple[str, ...]:
    fields = exposure._unit_fields(
        _run(
            runner,
            "/usr/bin/systemctl",
            "show",
            "docker.service",
            "--property=LoadState,ActiveState,SubState,MainPID,InvocationID",
        )
    )
    pid, invocation = fields["MainPID"], fields["InvocationID"]
    _require(
        (fields["LoadState"], fields["ActiveState"], fields["SubState"])
        == ("loaded", "active", "running")
        and re.fullmatch("[1-9][0-9]*", pid)
        and re.fullmatch("[0-9a-f]{32}", invocation)
        and int(invocation, 16)
        and _read(Path("/run/docker.pid")).decode().strip() == pid
    )
    proc = Path("/proc", pid)
    sock = exposure._DOCKER_SOCKET.lstat()
    _require(
        stat.S_ISSOCK(sock.st_mode)
        and sock.st_uid == 0
        and not sock.st_mode & 2
        and proc.stat().st_uid == 0
        and os.readlink(proc / "exe") in ("/usr/bin/dockerd", "/usr/sbin/dockerd")
        and (proc / "ns/net").samefile("/proc/self/ns/net")
    )
    (inode,) = [
        row[6]
        for line in _read(Path("/proc/net/unix")).decode().splitlines()
        if (row := line.split())[-1] in ("/run/docker.sock", "/var/run/docker.sock")
        and row[3] == "00010000"
        and row[4] == "0001"
    ]
    _require(
        inode.isdecimal()
        and any(os.readlink(fd) == f"socket:[{inode}]" for fd in (proc / "fd").iterdir())
    )
    args = _read(proc / "cmdline").decode().split("\0")[1:]
    try:
        config = docker_policy._decode(_read(Path("/etc/docker/daemon.json")), 65536)
    except FileNotFoundError:
        config = {}
    _require(
        isinstance(config, dict)
        and (config.get("userland-proxy") is False or "--userland-proxy=false" in args)
        and config.get("iptables", True) is True
        and config.get("allow-direct-routing", False) is False
        and config.get("firewall-backend", "iptables") == "iptables"
        and "hosts" not in config
        and all(
            a
            in (
                "",
                "-H",
                "fd://",
                "-Hfd://",
                "--host=fd://",
                "--userland-proxy=false",
                "--iptables=true",
                "--allow-direct-routing=false",
            )
            or a.startswith("--containerd=/")
            for a in args
        )
    )
    return pid, invocation, str(sock.st_dev), str(sock.st_ino), inode


@dataclass(frozen=True)
class _Target:
    identity: tuple[str, ...]
    address: IPv4Interface
    port: int
    publications: tuple[int, ...]


def _target(rule: Rule, deadline: float) -> _Target:
    def get(path: str) -> object:
        status, value = exposure._docker_json(path, deadline)
        _require(status == "observed")
        return value

    version = get("/version")
    _require(isinstance(version, dict) and version["Version"] in ("26.1.5", "26.1.5+dfsg1"))
    containers = get("/containers/json")
    if not isinstance(containers, list) or len(containers) != 1:
        raise DockerLiveError("ambiguous running containers")
    ident = containers[0]["Id"]
    _require(re.fullmatch("[a-f0-9]{64}", ident))
    detail = get(f"/containers/{ident}/json")
    bridge = get("/networks/bridge")
    if not isinstance(detail, dict) or not isinstance(bridge, dict):
        raise DockerLiveError("missing bridge or container")
    network = detail["NetworkSettings"]
    state = detail["State"]
    options = bridge["Options"]
    peer = network["Networks"]["bridge"]
    member = bridge["Containers"][ident]
    address = IPv4Interface(member["IPv4Address"])
    identity = (ident, bridge["Id"], peer["EndpointID"], state["StartedAt"])
    _require(
        detail["Id"] == ident
        and state["Running"] is True
        and state["Status"] == "running"
        and detail["HostConfig"]["NetworkMode"] in ("bridge", "default")
        and set(network["Networks"]) == {"bridge"}
        and all(re.fullmatch("[a-f0-9]{64}", item) for item in identity[:3])
        and isinstance(identity[3], str)
        and identity[3]
        and bridge["Name"] == bridge["Driver"] == "bridge"
        and bridge["Scope"] == "local"
        and set(bridge["Containers"]) == {ident}
        and peer["NetworkID"] == bridge["Id"]
        and member["EndpointID"] == peer["EndpointID"]
        and peer["IPAddress"] == str(address.ip)
        and docker_policy._unicast(address.ip)
        and peer["IPPrefixLen"] == address.network.prefixlen
        and options["com.docker.network.bridge.name"] == "docker0"
        and options.get("com.docker.network.bridge.gateway_mode_ipv4", "nat") == "nat"
        and not options.get("com.docker.network.bridge.trusted_host_interfaces")
        and bridge["Internal"] is False
    )
    complete, ports = exposure._docker_ports(network)
    _require(complete and all(re.fullmatch(r"\d+/tcp", k) for k in network["Ports"]))
    published = []
    targets = set()
    for port in ports:
        if port["kind"] == "exposed_only":
            continue
        host = port["host"]
        if not host or host["address"] != rule.published_ip or port["proto"] != "tcp":
            raise DockerLiveError("unsupported Docker publication")
        published.append(host["port"])
        targets.add(port["container_port"])
    _require(rule.published_port in published and len(set(published)) == len(published))
    (target,) = targets
    return _Target(identity, address, target, tuple(sorted(published)))


def _links(runner: Runner, rule: Rule, target: _Target) -> tuple[int, ...]:
    links = json.loads(_run(runner, "/usr/sbin/ip", "-j", "-d", "addr", "show"))
    destination = str(target.address.ip)
    _require(
        not any(
            addr["local"] == destination
            for link in links
            for addr in link["addr_info"]
            if addr["family"] == "inet"
        )
    )
    policy = _run(runner, "/usr/sbin/ip", "-4", "rule", "show")
    _require(
        [" ".join(line.split()) for line in policy.splitlines()]
        == [
            "0: from all lookup local",
            "32766: from all lookup main",
            "32767: from all lookup default",
        ]
    )
    # Also exercise the forwarded lookup after DNAT, not only local output.
    source = str(next(iter(IPv4Network(rule.source_cidrs[0]).hosts())))
    for selectors in ((), ("from", source, "iif", rule.ingress_iface)):
        (route,) = json.loads(
            _run(
                runner,
                "/usr/sbin/ip",
                "-j",
                "-4",
                "route",
                "get",
                "fibmatch",
                destination,
                *selectors,
            )
        )
        _require(
            route["dst"] == str(target.address.network)
            and route["dev"] == "docker0"
            and route["protocol"] == "kernel"
            and route["scope"] == "link"
            and route.get("type", "unicast") == "unicast"
            and route.get("table", "main") == "main"
            and not {"gateway", "via", "nhid", "multipath", "nexthops", "encap"}.intersection(route)
            and "linkdown" not in route["flags"]
        )
    (ingress,) = [
        link
        for link in links
        for addr in link["addr_info"]
        if addr["family"] == "inet"
        and addr["local"] == rule.published_ip
        and addr["scope"] == "global"
    ]
    (bridge,) = [link for link in links if link["ifname"] == "docker0"]
    indices = ingress["ifindex"], bridge["ifindex"]
    _require(
        all(type(index) is int and index > 0 for index in indices)
        and indices[0] != indices[1]
        and ingress["ifname"] == rule.ingress_iface
        and "master" not in ingress
        and ingress.get("linkinfo", {}).get("info_kind", "ether") in ("ether", "veth")
        and ingress["link_type"] == "ether"
        and "UP" in ingress["flags"]
        and bridge["linkinfo"]["info_kind"] == "bridge"
        and "UP" in bridge["flags"]
        and any(
            IPv4Interface(f"{a['local']}/{a['prefixlen']}").network == target.address.network
            for a in bridge["addr_info"]
            if a["family"] == "inet"
        )
        and IPv4Address(rule.published_ip) not in target.address.network
    )
    return indices


def _listeners(pid: str, rule: Rule, target: _Target, deadline: float) -> tuple[str, ...]:
    sockets = {}
    for family in ("tcp", "tcp6"):
        for line in _read(Path("/proc/net", family)).decode().splitlines()[1:]:
            row = line.split()
            raw, port_hex = row[1].split(":")
            port = int(port_hex, 16)
            if row[3] != "0A" or port not in target.publications:
                continue
            _require(
                family == "tcp"
                and row[7] == "0"
                and port not in sockets
                and int(raw, 16).to_bytes(4, sys.byteorder) == IPv4Address(rule.published_ip).packed
                and row[9].isdecimal()
                and int(row[9]) > 0
            )
            sockets[port] = row[9]
    _require(tuple(sorted(sockets)) == target.publications)
    owners = {f"socket:[{inode}]": set() for inode in sockets.values()}
    _require(len(owners) == len(sockets))
    for proc in Path("/proc").iterdir():
        if not proc.name.isdecimal():
            continue
        _require(monotonic() < deadline)
        try:
            _require(_read(proc / "comm").strip() != b"docker-proxy")
            for fd in (proc / "fd").iterdir():
                _require(monotonic() < deadline)
                try:
                    value = os.readlink(fd)
                except FileNotFoundError:
                    continue
                if value in owners:
                    owners[value].add(proc.name)
        except FileNotFoundError:
            continue
    _require(all(pids == {pid} for pids in owners.values()))
    return tuple(sockets[p] for p in target.publications)


DEFAULT_DOCKER_USER = ("-A DOCKER-USER -j RETURN",)


def _filter(state: Snapshot) -> None:
    lines = state.filter_rules
    jump = "-A FORWARD -j DOCKER-USER"
    user = tuple(s for s in lines if s.startswith("-A DOCKER-USER "))
    _require(
        ":FORWARD DROP [0:0]" in lines
        and ":DOCKER-USER - [0:0]" in lines
        and next(s for s in lines if s.startswith("-A FORWARD ")) == jump
        and [s for s in lines if s.startswith("-A ") and "DOCKER-USER" in s and s not in user]
        == [jump]
    )
    owned = [s for s in lines if "LHM-" in s]
    # No other firewall rules, even if the jump itself is currently first.
    known = {
        ":INPUT ACCEPT [0:0]",
        ":OUTPUT ACCEPT [0:0]",
        ":FORWARD DROP [0:0]",
        ":DOCKER - [0:0]",
        ":DOCKER-USER - [0:0]",
        ":DOCKER-ISOLATION-STAGE-1 - [0:0]",
        ":DOCKER-ISOLATION-STAGE-2 - [0:0]",
        jump,
        "-A FORWARD -j DOCKER-ISOLATION-STAGE-1",
        "-A FORWARD -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
        "-A FORWARD -o docker0 -j DOCKER",
        "-A FORWARD -i docker0 ! -o docker0 -j ACCEPT",
        "-A FORWARD -i docker0 -o docker0 -j ACCEPT",
        "-A DOCKER-ISOLATION-STAGE-1 -i docker0 ! -o docker0 -j DOCKER-ISOLATION-STAGE-2",
        "-A DOCKER-ISOLATION-STAGE-1 -j RETURN",
        "-A DOCKER-ISOLATION-STAGE-2 -o docker0 -j DROP",
        "-A DOCKER-ISOLATION-STAGE-2 -j RETURN",
        *user,
        *owned,
    }
    accept = {
        f"-A DOCKER -d {state.container_ip}/32 {exclude}-o docker0 -p tcp -m tcp "
        f"--dport {state.container_port} -j ACCEPT"
        for exclude in ("", "! -i docker0 ")
    }
    _require(
        set(lines) <= known | accept
        and accept.intersection(lines)
        and "-A FORWARD -o docker0 -j DOCKER" in lines
    )
    if user == DEFAULT_DOCKER_USER:
        _require(not owned)
        return
    # During postcheck the transaction independently proves ownership and baseline equality.
    chain = user[0].split()[-1]
    _require(re.fullmatch("LHM-[a-f0-9]{16}", chain))
    selector = (
        f"-A DOCKER-USER -d {state.container_ip}/32 -i {state.ingress_iface} -o docker0 -p tcp "
        f"-m tcp --dport {state.container_port} -m conntrack --ctstate NEW "
        f"--ctorigdst {state.published_ip} --ctorigdstport {state.published_port} "
        f"--ctdir ORIGINAL -j {chain}"
    )
    _require(
        user == (selector, *DEFAULT_DOCKER_USER)
        and owned
        == [
            f":{chain} - [0:0]",
            selector,
            f"-A {chain} -s {state.source_cidr} -j RETURN",
            f"-A {chain} -j DROP",
        ]
    )


def _nat(state: Snapshot, target: _Target) -> None:
    expected = {
        f"-A DOCKER -d {state.published_ip}/32 -p tcp -m tcp --dport {port} "
        f"-j DNAT --to-destination {target.address.ip}:{target.port}"
        for port in target.publications
    }
    prerouting = "-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER"
    allowed = {
        ":PREROUTING ACCEPT [0:0]",
        ":INPUT ACCEPT [0:0]",
        ":OUTPUT ACCEPT [0:0]",
        ":POSTROUTING ACCEPT [0:0]",
        ":DOCKER - [0:0]",
        prerouting,
        "-A OUTPUT -m addrtype --dst-type LOCAL -j DOCKER",
        "-A OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER",
        "-A DOCKER -i docker0 -j RETURN",
        "-A POSTROUTING -o docker0 -m addrtype --src-type LOCAL -j MASQUERADE",
        f"-A POSTROUTING -s {target.address.network} ! -o docker0 -j MASQUERADE",
        f"-A POSTROUTING -s {state.container_ip}/32 -d {state.container_ip}/32 "
        f"-p tcp -m tcp --dport {target.port} -j MASQUERADE",
    }
    _require(state.nat_rules.count(prerouting) == 1 and ":DOCKER - [0:0]" in state.nat_rules)
    for line in state.nat_rules:
        if line not in allowed:
            canonical = line.replace(" ! -i docker0 -p tcp ", " -p tcp ")
            _require(canonical in expected)
            expected.remove(canonical)
    _require(not expected)


def _nft_rule(line: str, expressions: list[dict], state: Snapshot) -> None:
    """Correlate each kernel rule with the same chain ordinal in iptables-save."""
    *expr, counter, action = expressions
    _require(set(counter) == {"counter"} and isinstance(counter["counter"], dict))
    words = line.split()
    verdict = words[words.index("-j") + 1]
    if verdict == "DNAT":
        # xt targets expose their name only; the paired save line decodes their parameters.
        mapping = {"addr": state.container_ip, "port": state.container_port}
        _require(
            action
            in (
                {"dnat": mapping},
                {"dnat": {"family": "ip", **mapping}},
                {"xt": {"type": "target", "name": "DNAT"}},
            )
        )
    elif verdict == "MASQUERADE":
        _require(
            action
            in (
                {"masquerade": None},
                {"masquerade": {}},
                {"xt": {"type": "target", "name": "MASQUERADE"}},
            )
        )
    elif verdict in ("ACCEPT", "DROP", "RETURN"):
        _require(action == {verdict.lower(): None})
    else:
        _require(action == {"jump": {"target": verdict}})

    def match(left: dict, right: object, op: str = "==") -> dict:
        return {"match": {"left": left, "right": right, "op": op}}

    def payload(proto: str, field: str) -> dict:
        return {"payload": {"protocol": proto, "field": field}}

    def take(*choices: dict) -> None:
        _require(expr and expr.pop(0) in choices)

    # Debian iptables-nft emits IPv4 addresses before interfaces, then extensions.
    for flag, key in (("-s", "saddr"), ("-d", "daddr")):
        if flag in words:
            pos = words.index(flag)
            address, prefix = words[pos + 1].split("/")
            op = "!=" if words[pos - 1] == "!" else "=="
            field = payload("ip", key)
            network = {"prefix": {"addr": address, "len": int(prefix)}}
            if prefix == "32":
                take(match(field, address, op), match(field, network, op))
            else:
                take(match(field, network, op))
    for flag, key in (("-i", "iifname"), ("-o", "oifname")):
        if flag in words:
            pos = words.index(flag)
            take(
                match(
                    {"meta": {"key": key}}, words[pos + 1], "!=" if words[pos - 1] == "!" else "=="
                )
            )
    if "-p" in words:
        protocols = [
            match(left, right)
            for left in ({"meta": {"key": "l4proto"}}, payload("ip", "protocol"))
            for right in ("tcp", 6)
        ]
        if expr and expr[0] in protocols:
            expr.pop(0)
        take(match(payload("tcp", "dport"), int(words[words.index("--dport") + 1])))
    if " -m addrtype " in line:
        field = "saddr" if "--src-type" in words else "daddr"
        take(
            {"xt": {"type": "match", "name": "addrtype"}},
            match({"fib": {"result": "type", "flags": [field]}}, "local"),
        )
    if " -m conntrack " in line:
        take({"xt": {"type": "match", "name": "conntrack"}})
    _require(not expr)


def _nft(runner: Runner, state: Snapshot) -> None:
    required = {
        ("filter", "FORWARD"): (0, "drop"),
        ("nat", "PREROUTING"): (-100, "accept"),
        ("nat", "OUTPUT"): (-100, "accept"),
        ("nat", "POSTROUTING"): (100, "accept"),
    }
    optional = {
        ("filter", "INPUT"): (0, "accept"),
        ("filter", "OUTPUT"): (0, "accept"),
        ("nat", "INPUT"): (100, "accept"),
    }
    declarations = set()
    pending: dict[tuple[str, str], deque[str]] = {}
    for table, lines in (("filter", state.filter_rules), ("nat", state.nat_rules)):
        for line in lines:
            if line.startswith(":"):
                declarations.add((table, line[1:].split()[0]))
            else:
                pending.setdefault((table, line.split()[1]), deque()).append(line)
    tables = set()
    chains = set()
    for entry in json.loads(_run(runner, "/usr/sbin/nft", "-j", "list", "ruleset"))["nftables"]:
        ((kind, data),) = entry.items()
        if kind == "metainfo":
            continue
        _require(data["family"] == "ip")
        if kind == "table":
            _require(data["name"] not in tables and not data.get("flags"))
            tables.add(data["name"])
        elif kind == "chain":
            key = data["table"], data["name"]
            _require(key in declarations and key not in chains)
            chains.add(key)
            if key in required or key in optional:
                _require(
                    data["hook"] == data["name"].lower()
                    and data["type"] == data["table"]
                    and (data["prio"], data["policy"]) == (required | optional).get(key)
                )
            else:
                _require(not {"hook", "prio", "policy", "type"}.intersection(data))
        else:
            _require(kind == "rule")
            key = data["table"], data["chain"]
            _require(key in chains and pending.get(key))
            _nft_rule(pending[key].popleft(), data["expr"], state)
    _require(
        tables == {"filter", "nat"}
        and required.keys() <= chains
        and ("filter", "DOCKER-USER") in chains
        and not any(pending.values())
    )


def observe(runner: Runner, rule: Rule) -> Snapshot:
    """Bracket the dataplane observations with current daemon and endpoint identity."""
    try:
        policy = json.dumps({"version": 1, "rules": [asdict(rule)]}).encode()
        _require(
            not runner.dry_run
            and docker_policy.parse_policy(policy) == (rule,)
            and rule.proto == "tcp"
            and ":" not in rule.published_ip
            and len(rule.source_cidrs) == 1
        )
        _platform(runner)
        daemon = _daemon(runner)
        deadline = monotonic() + 10
        target = _target(rule, deadline)
        state = Snapshot(
            rule.ingress_iface,
            rule.published_ip,
            rule.source_cidrs[0],
            str(target.address.ip),
            rule.published_port,
            target.port,
            read_filter(runner),
            daemon,
            target.identity,
            _listeners(daemon[0], rule, target, deadline),
            _links(runner, rule, target),
            _table(runner, "nat"),
        )
        _filter(state)
        _nat(state, target)
        _nft(runner, state)
        _require(
            read_filter(runner) == state.filter_rules
            and _table(runner, "nat") == state.nat_rules
            and _target(rule, deadline) == target
            and _links(runner, rule, target) == state.links
            and _listeners(daemon[0], rule, target, deadline) == state.listeners
            and _daemon(runner) == daemon
        )
        return state
    except Exception:
        raise DockerLiveError("cannot verify live Docker publication") from None
