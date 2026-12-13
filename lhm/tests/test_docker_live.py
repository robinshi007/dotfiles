"""Synthetic local evidence only; never invoke a guest command or Docker socket."""

import json
import os
import stat
import subprocess
from collections.abc import Generator
from dataclasses import replace
from ipaddress import IPv4Address
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from lhm.core.runner import Runner
from lhm.core.runner_process import StreamRequest
from lhm.modules import docker_live as live
from lhm.modules import docker_transaction as tx
from lhm.modules.docker_policy import Rule

RULE = Rule("edge1", "198.51.100.7", 4001, "tcp", ("198.51.100.8/32",))
IDENT = "a" * 64
DETAIL = f"/containers/{IDENT}/json"
CHAIN = "LHM-1234567890abcdef"
FILTER = (
    ":FORWARD DROP [0:0]",
    ":DOCKER - [0:0]",
    ":DOCKER-USER - [0:0]",
    "-A FORWARD -j DOCKER-USER",
    "-A FORWARD -o docker0 -j DOCKER",
    "-A DOCKER -d 172.20.0.4/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 80 -j ACCEPT",
    "-A DOCKER-USER -j RETURN",
)
NAT = (
    ":PREROUTING ACCEPT [0:0]",
    ":OUTPUT ACCEPT [0:0]",
    ":POSTROUTING ACCEPT [0:0]",
    ":DOCKER - [0:0]",
    "-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER",
    "-A OUTPUT -m addrtype --dst-type LOCAL -j DOCKER",
    "-A POSTROUTING -s 172.20.0.0/16 ! -o docker0 -j MASQUERADE",
    *(
        f"-A DOCKER -d 198.51.100.7/32 -p tcp -m tcp --dport {p} "
        "-j DNAT --to-destination 172.20.0.4:80"
        for p in (4001, 4002)
    ),
)


def _expressions(line: str) -> list[dict]:
    def eq(left: dict, right: str | int | dict, op: str = "==") -> dict:
        return {"match": {"left": left, "op": op, "right": right}}

    def ip(field: str, value: str) -> dict:
        return eq({"payload": {"protocol": "ip", "field": field}}, value)

    tcp = {"payload": {"protocol": "tcp", "field": "dport"}}
    counter = {"counter": {"packets": 7, "bytes": 123}}
    target = line.split(" -j ")[1].split()[0]
    output = eq({"meta": {"key": "oifname"}}, "docker0")
    if line == FILTER[4]:
        return [output, counter, {"jump": {"target": "DOCKER"}}]
    if line == FILTER[5]:
        return [
            ip("daddr", "172.20.0.4"),
            eq({"meta": {"key": "iifname"}}, "docker0", "!="),
            output,
            eq(tcp, 80),
            counter,
            {"accept": None},
        ]
    if target == "DNAT":
        return [
            ip("daddr", RULE.published_ip),
            eq(tcp, int(line.split("--dport ")[1].split()[0])),
            counter,
            {"xt": {"type": "target", "name": "DNAT"}},
        ]
    if target == CHAIN:
        return [
            ip("daddr", "172.20.0.4"),
            eq({"meta": {"key": "iifname"}}, RULE.ingress_iface),
            eq({"meta": {"key": "oifname"}}, "docker0"),
            eq(tcp, 80),
            {"xt": {"type": "match", "name": "conntrack"}},
            counter,
            {"jump": {"target": CHAIN}},
        ]
    if target == "MASQUERADE":
        return [
            eq(
                {"payload": {"protocol": "ip", "field": "saddr"}},
                {"prefix": {"addr": "172.20.0.0", "len": 16}},
            ),
            eq({"meta": {"key": "oifname"}}, "docker0", "!="),
            counter,
            {"xt": {"type": "target", "name": "MASQUERADE"}},
        ]
    if target in ("ACCEPT", "RETURN", "DROP"):
        match = [ip("saddr", "198.51.100.8")] if " -s " in line else []
        return [*match, counter, {target.lower(): None}]
    addrtype = [{"xt": {"type": "match", "name": "addrtype"}}] if "addrtype" in line else []
    return [*addrtype, counter, {"jump": {"target": target}}]


def _nft(tables: dict[str, tuple[str, ...]]) -> list[dict]:
    entries = []
    for table, lines in tables.items():
        entries.append({"table": {"family": "ip", "name": table}})
        for line in lines:
            data: dict[str, str | int | list[dict]] = {"family": "ip", "table": table}
            if line.startswith(":"):
                name, policy, _ = line[1:].split()
                data["name"] = name
                if policy != "-":
                    prio = 0 if table == "filter" else 100 if name == "POSTROUTING" else -100
                    data.update(hook=name.lower(), type=table, prio=prio, policy=policy.lower())
                entries.append({"chain": data})
            else:
                data.update(chain=line.split()[1], expr=_expressions(line))
                entries.append({"rule": data})
    return entries


@pytest.fixture
def guest(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    api = {
        "/version": {"Version": "26.1.5"},
        "/containers/json": [{"Id": IDENT}],
        DETAIL: {
            "Id": IDENT,
            "State": {"Running": True, "Status": "running", "StartedAt": "start"},
            "HostConfig": {"NetworkMode": "bridge"},
            "NetworkSettings": {
                "Networks": {
                    "bridge": {
                        "NetworkID": "b" * 64,
                        "EndpointID": "c" * 64,
                        "IPAddress": "172.20.0.4",
                        "IPPrefixLen": 16,
                    }
                },
                "Ports": {
                    "80/tcp": [
                        {"HostIp": RULE.published_ip, "HostPort": str(p)} for p in (4001, 4002)
                    ]
                },
            },
        },
        "/networks/bridge": {
            "Name": "bridge",
            "Driver": "bridge",
            "Scope": "local",
            "Internal": False,
            "Id": "b" * 64,
            "Options": {"com.docker.network.bridge.name": "docker0"},
            "Containers": {IDENT: {"EndpointID": "c" * 64, "IPv4Address": "172.20.0.4/16"}},
        },
    }
    links = [
        {
            "ifname": "edge1",
            "link_type": "ether",
            "flags": ["UP"],
            "ifindex": 4,
            "linkinfo": {"info_kind": "veth"},
            "addr_info": [{"family": "inet", "scope": "global", "local": RULE.published_ip}],
        },
        {
            "ifname": "docker0",
            "flags": ["UP"],
            "ifindex": 5,
            "linkinfo": {"info_kind": "bridge"},
            "addr_info": [{"family": "inet", "local": "172.20.0.1", "prefixlen": 16}],
        },
    ]
    tables = {"filter": FILTER, "nat": NAT}
    files = {
        "/etc/os-release": b'ID=debian\nVERSION_ID="13"\n',
        "/run/docker.pid": b"42",
        "/proc/42/cmdline": b"dockerd\0-H\0fd://\0--containerd=/run/containerd/containerd.sock\0",
        "/proc/42/comm": b"dockerd\n",
        "/etc/docker/daemon.json": b'{"iptables":true,"userland-proxy":false}',
        "/proc/net/unix": b"0 0 0 00010000 0001 01 99 /run/docker.sock\n",
        "/proc/net/tcp": b"header\n0: 076433C6:0FA1 x 0A x x x 0 x 7\n"
        b"1: 076433C6:0FA2 x 0A x x x 0 x 8\n",
        "/proc/net/tcp6": b"header\n",
    }
    connected = {
        "dst": "172.20.0.0/16",
        "dev": "docker0",
        "protocol": "kernel",
        "scope": "link",
        "prefsrc": "172.20.0.1",
        "flags": [],
    }
    g = SimpleNamespace(
        api=api,
        links=links,
        route=connected.copy(),
        forwarded=connected.copy(),
        policy=(
            "0:\tfrom all lookup local\n"
            "32766:\tfrom all lookup main\n"
            "32767:\tfrom all lookup default\n"
        ),
        alternatives={
            f"/usr/sbin/{name}": f"/etc/alternatives/{name}"
            for name in ("iptables", "iptables-save", "iptables-restore")
        },
        unsafe=None,
        backend="nf_tables",
        tables=tables,
        files=files,
        nft=None,
        managers="",
        invocation="d" * 32,
        drift=False,
    )
    for alias in tuple(g.alternatives.values()):
        g.alternatives[alias] = "/usr/sbin/xtables-nft-multi"

    def command(req: StreamRequest) -> subprocess.CompletedProcess[bytes]:
        assert req.timeout <= 3 and req.max_output == 1 << 20 and req.stdin is None
        path, *args = req.cmd
        if path == "/usr/bin/systemctl":
            text = (
                g.managers
                if args[0] == "list-units"
                else (
                    "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=42\n"
                    f"InvocationID={g.invocation}\n"
                )
            )
            if g.drift and args[0] == "show":
                g.invocation = "e" * 32
        elif path == "/usr/sbin/iptables":
            text = f"iptables v1.8.11 ({g.backend})"
        elif path == "/usr/sbin/ip":
            if args == ["-4", "rule", "show"]:
                text = g.policy
            elif "route" in args:
                assert args[:6] == ["-j", "-4", "route", "get", "fibmatch", "172.20.0.4"]
                assert args[6:] in ([], ["from", "198.51.100.8", "iif", "edge1"])
                text = json.dumps([g.forwarded if args[6:] else g.route])
            else:
                text = json.dumps(links)
        elif path == "/usr/sbin/nft":
            text = json.dumps({"nftables": g.nft or _nft(tables)})
        else:
            assert path == "/usr/sbin/iptables-save"
            name = args[-1]
            text = "\n".join(("# generated", "*" + name, *tables[name], "COMMIT", "# done"))
            text = text.replace("[0:0]", "[9:42]")
        return subprocess.CompletedProcess(req.cmd, 0, text.encode(), b"")

    def read(path: Path) -> bytes:
        if str(path) not in files:
            raise FileNotFoundError
        return files[str(path)]

    def readlink(path: Path) -> str:
        return "/usr/sbin/dockerd" if path.name == "exe" else f"socket:[{path.name}]"

    g.runner = Runner(stream_fn=command)
    monkeypatch.setattr(live, "_read", read)
    monkeypatch.setattr(
        live.exposure, "_docker_json", lambda path, deadline: ("observed", api[path])
    )
    monkeypatch.setattr(live, "os", SimpleNamespace(readlink=readlink))
    info = SimpleNamespace(st_uid=0, st_mode=stat.S_IFSOCK | 0o660, st_dev=1, st_ino=9)
    monkeypatch.setattr(live.exposure, "_DOCKER_SOCKET", Mock(lstat=Mock(return_value=info)))

    class GuestPath(Path):
        def readlink(self) -> "GuestPath":
            return GuestPath(g.alternatives[str(self)])

        def lstat(self) -> os.stat_result:
            if str(self) in g.alternatives:
                kind = stat.S_IFLNK
            elif self.name in (
                "xtables-nft-multi",
                "xtables-legacy-multi",
                "systemctl",
                "ip",
                "nft",
            ):
                kind = stat.S_IFREG
            else:
                kind = stat.S_IFDIR
            uid = int(str(self) == g.unsafe)
            return os.stat_result((kind | 0o755, 9, 1, 1, uid, 0, 0, 0, 0, 0))

        samefile = Mock(return_value=True)
        stat = Mock(return_value=info)

        def iterdir(self) -> Generator["GuestPath", None, None]:
            if str(self) == "/proc":
                yield GuestPath("/proc/42")
            else:
                assert str(self) == "/proc/42/fd"
                yield from (GuestPath(i) for i in ("99", "7", "8"))

    monkeypatch.setattr(live, "Path", GuestPath)
    return g


@pytest.mark.parametrize("line", ["", "*nat", "COMMIT", "-A UNKNOWN -j RETURN", ":bad - [1:]"])
def test_read_filter_rejects_incomplete_save(guest: SimpleNamespace, line: str) -> None:
    guest.tables["filter"] += (line,)
    with pytest.raises(live.DockerLiveError):
        live.read_filter(guest.runner)


@pytest.mark.parametrize("version", ["26.1.5+dfsg", "26.1.5+dfsg10", "26.1.5+dfsg1-1", "26.1.50"])
def test_reject_version_suffix(guest: SimpleNamespace, version: str) -> None:
    guest.api["/version"]["Version"] = version
    with pytest.raises(live.DockerLiveError):
        live.observe(guest.runner, RULE)


@pytest.mark.parametrize("version", ["26.1.5", "26.1.5+dfsg1"])
def test_snapshot(guest: SimpleNamespace, version: str) -> None:
    guest.api["/version"]["Version"] = version
    runner = guest.runner
    state = live.observe(runner, RULE)
    assert state.filter_rules == live.read_filter(runner) == FILTER
    assert (state.container_ip, state.container_port, state.listeners) == (
        "172.20.0.4",
        80,
        ("7", "8"),
    )
    assert {state, live.observe(runner, RULE)} == {state}


@pytest.mark.parametrize("unsafe", ["/etc", "/etc/alternatives", "/etc/alternatives/iptables-save"])
def test_read_filter_untrusted_component(guest: SimpleNamespace, unsafe: str) -> None:
    guest.unsafe = unsafe
    with pytest.raises(live.DockerLiveError):
        live.read_filter(guest.runner)


@pytest.mark.parametrize("name", ["iptables", "iptables-save", "iptables-restore", "version"])
def test_read_filter_backend_drift(guest: SimpleNamespace, name: str) -> None:
    assert live.read_filter(guest.runner) == FILTER
    if name == "version":
        guest.backend = "legacy"
    else:
        guest.alternatives[f"/etc/alternatives/{name}"] = "/usr/sbin/xtables-legacy-multi"
    with pytest.raises(live.DockerLiveError):
        live.read_filter(guest.runner)


def test_single_host_list(guest: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    network = Mock()
    network.hosts.return_value = [IPv4Address("198.51.100.8")]
    monkeypatch.setattr(live, "IPv4Network", Mock(return_value=network))
    assert live.observe(guest.runner, RULE).source_cidr == "198.51.100.8/32"
    network.hosts.assert_called()


@pytest.mark.parametrize("lookup", ["route", "forwarded"])
@pytest.mark.parametrize(
    "change",
    [
        {"type": "local"},
        {"dev": "edge1"},
        {"gateway": "172.20.0.1"},
        {"via": "172.20.0.1"},
        {"nhid": 12},
        {"scope": "global"},
        {"dst": "default"},
        {"multipath": [{"dev": "docker0"}, {"dev": "edge1"}]},
        {"nexthops": [{"dev": "docker0"}, {"dev": "edge1"}]},
    ],
)
def test_not_direct_bridge_route(
    guest: SimpleNamespace, lookup: str, change: dict[str, object]
) -> None:
    getattr(guest, lookup).update(change)
    with pytest.raises(live.DockerLiveError):
        live.observe(guest.runner, RULE)


@pytest.mark.parametrize("case", ["forwarded", "extra", "changed", "order"])
def test_policy_routing(guest: SimpleNamespace, case: str) -> None:
    if case == "forwarded":
        guest.forwarded["dev"] = "edge1"
    elif case == "extra":
        guest.policy += "100: from all iif edge1 lookup 88\n"
    elif case == "changed":
        guest.policy = guest.policy.replace("lookup main", "lookup 88")
    else:
        guest.policy = "\n".join(reversed(guest.policy.splitlines()))
    with pytest.raises(live.DockerLiveError):
        live.observe(guest.runner, RULE)


def test_container_is_host_address(guest: SimpleNamespace) -> None:
    guest.links.append(
        {
            "ifname": "other",
            "addr_info": [{"family": "inet", "scope": "host", "local": "172.20.0.4"}],
        }
    )
    with pytest.raises(live.DockerLiveError):
        live.observe(guest.runner, RULE)


def _install(guest: SimpleNamespace) -> tuple[live.Snapshot, tx._Rules]:
    runner = guest.runner
    state = live.observe(runner, RULE)
    rules = tx._render(CHAIN, state)
    header, create, allow, drop, insert, commit = rules.script(False).decode("ascii").splitlines()
    assert (header, create, commit) == ("*filter", f"-N {CHAIN}", "COMMIT")
    assert insert.startswith("-I DOCKER-USER ")
    # Project the restore operations into save order, with the new chain last.
    lines = list(state.filter_rules)
    first_rule = next(i for i, line in enumerate(lines) if line.startswith("-A "))
    lines.insert(first_rule, f":{create[3:]} - [0:0]")
    lines.insert(lines.index(live.DEFAULT_DOCKER_USER[0]), "-A " + insert[3:])
    lines.extend((allow, drop))
    guest.tables["filter"] = tuple(lines)
    return state, rules


def test_transaction_postcheck(guest: SimpleNamespace) -> None:
    state, rules = _install(guest)
    installed = live.observe(guest.runner, RULE)
    assert installed.filter_rules == guest.tables["filter"]
    assert replace(installed, filter_rules=rules.baseline(installed.filter_rules)) == state
    guest.tables["filter"] += (f"-A {CHAIN} -j ACCEPT",)
    with pytest.raises(live.DockerLiveError):
        live.observe(guest.runner, RULE)


@pytest.mark.parametrize(
    "chain,index",
    [
        ("FORWARD", 0),
        ("DOCKER-USER", 0),
        ("DOCKER-USER", 1),
        (CHAIN, 0),
        (CHAIN, 1),
        ("PREROUTING", 0),
        ("DOCKER", 1),
        ("DOCKER", 2),
    ],
)
def test_counter_only_substitution(guest: SimpleNamespace, chain: str, index: int) -> None:
    _install(guest)
    guest.nft = _nft(guest.tables)
    rules = [entry["rule"] for entry in guest.nft if entry.get("rule", {}).get("chain") == chain]
    rules[index]["expr"] = [{"counter": {"packets": 1, "bytes": 10}}]
    with pytest.raises(live.DockerLiveError):
        live.observe(guest.runner, RULE)


@pytest.mark.parametrize(
    "change",
    [
        "hook",
        "swapped",
        "allow",
        "jump",
        "interface",
        "interface_first",
        "dnat",
        "host_port",
        "prerouting",
    ],
)
def test_nft_disagrees_with_save(guest: SimpleNamespace, change: str) -> None:
    _install(guest)
    guest.nft = _nft(guest.tables)
    rules = [entry["rule"] for entry in guest.nft if "rule" in entry]
    user = [r["expr"] for r in rules if r["chain"] == "DOCKER-USER"]
    dnat = next(r["expr"] for r in rules if r["chain"] == "DOCKER" and r["table"] == "nat")
    match change:
        case "hook":
            chain = next(e["chain"] for e in guest.nft if e.get("chain", {}).get("name") == CHAIN)
            chain.update(hook="forward", prio=-5, policy="accept", type="filter")
        case "swapped":
            user[0][:], user[1][:] = user[1][:], user[0][:]
        case "allow":
            allow = next(r["expr"] for r in rules if r["chain"] == CHAIN)
            allow[0]["match"]["right"] = "198.51.100.9"
        case "jump":
            user[0][-1]["jump"]["target"] = "DOCKER"
        case "interface":
            user[0][2]["match"]["right"] = "other"
        case "interface_first":
            user[0].insert(2, user[0].pop(0))
        case "dnat":
            dnat[-1] = {"dnat": {"addr": "172.20.0.4", "port": 81}}
        case "host_port":
            dnat[1]["match"]["right"] = 4002
        case "prerouting":
            next(r["expr"] for r in rules if r["chain"] == "PREROUTING").pop(0)
    with pytest.raises(live.DockerLiveError):
        live.observe(guest.runner, RULE)


@pytest.mark.parametrize("line", [FILTER[4], FILTER[5], NAT[6]])
@pytest.mark.parametrize("change", ["empty", "wrong", "order", "unknown", "terminal"])
def test_nft_predicate_mismatch(guest: SimpleNamespace, line: str, change: str) -> None:
    guest.nft = _nft(guest.tables)
    expr = next(
        entry["rule"]["expr"]
        for entry in guest.nft
        if entry.get("rule", {}).get("expr") == _expressions(line)
    )
    match change:
        case "empty":
            del expr[:-2]
        case "wrong":
            expr[0]["match"]["right"] = "other"
        case "order":
            expr[0], expr[1] = expr[1], expr[0]
        case "unknown":
            expr.insert(0, {"xt": {"type": "match", "name": "other"}})
        case "terminal":
            expr[-2], expr[-1] = expr[-1], expr[-2]
    with pytest.raises(live.DockerLiveError):
        live.observe(guest.runner, RULE)


@pytest.mark.parametrize(
    "case",
    [
        "daemon",
        "version",
        "wildcard",
        "duplicate",
        "proxy",
        "listener",
        "socket",
        "legacy",
        "manager",
        "bridge",
        "iface",
        "container",
        "missing",
        "extra",
        "redirect",
        "jump",
        "user",
        "nft",
        "priority",
        "order",
        "dry",
        "debian",
        "remote",
        "endpoint",
        "competing",
        "proxy_config",
        "wrong_dnat",
        "invocation_missing",
    ],
)
def test_unsafe(guest: SimpleNamespace, case: str, monkeypatch: pytest.MonkeyPatch) -> None:
    ports = guest.api[DETAIL]["NetworkSettings"]["Ports"]["80/tcp"]
    match case:
        case "competing":
            guest.tables["filter"] += ("-A FORWARD -j DROP",)
        case "proxy_config":
            guest.files["/etc/docker/daemon.json"] = b'{"userland-proxy":true}'
        case "wrong_dnat":
            guest.tables["nat"] = (*NAT[:-1], NAT[-1].replace(":80", ":81"))
        case "invocation_missing":
            guest.invocation = ""
        case "daemon":
            guest.drift = True
        case "version":
            guest.api["/version"]["Version"] = "27.0.0"
        case "wildcard":
            ports[1]["HostIp"] = "0.0.0.0"
        case "duplicate":
            ports.append(ports[0])
        case "proxy":
            guest.files["/proc/42/comm"] = b"docker-proxy"
        case "listener":
            guest.files["/proc/net/tcp"] = guest.files["/proc/net/tcp"].replace(b"x 7", b"x 9")
        case "socket":
            guest.files["/proc/net/unix"] = b""
        case "legacy":
            guest.files["/proc/net/ip_tables_names"] = b"filter"
        case "manager":
            guest.managers = "ufw.service active"
        case "bridge":
            guest.api["/networks/bridge"]["Driver"] = "macvlan"
        case "iface":
            guest.links[0]["master"] = "docker0"
        case "container":
            guest.api["/containers/json"].append({"Id": "f" * 64})
        case "missing":
            guest.tables["nat"] = NAT[:-1]
        case "extra":
            guest.tables["nat"] += (NAT[-1],)
        case "redirect":
            guest.tables["nat"] += ("-A PREROUTING -j REDIRECT",)
        case "jump":
            guest.tables["filter"] = (*FILTER[:3], "-A FORWARD -j ACCEPT", *FILTER[3:])
        case "user":
            guest.tables["filter"] = (*FILTER[:-1], "-A DOCKER-USER -j ACCEPT")
        case "nft":
            guest.nft = [*_nft(guest.tables), {"table": {"family": "inet", "name": "fw"}}]
        case "priority":
            guest.nft = _nft(guest.tables)
            guest.nft[1]["chain"]["prio"] = -10
        case "order":
            guest.nft = _nft(guest.tables)
            guest.nft[4]["rule"]["expr"].insert(0, {"match": {}})
        case "dry":
            guest.runner.dry_run = True
        case "debian":
            guest.files["/etc/os-release"] = b'ID=debian\nVERSION_ID="12"\n'
        case "remote":
            guest.files["/proc/42/cmdline"] += b"-Htcp://localhost\0"
        case "endpoint":
            original = live._target
            first = original(RULE, 1)
            second = replace(first, identity=(*first.identity[:-1], "restart"))
            monkeypatch.setattr(live, "_target", Mock(side_effect=[first, second]))
    with pytest.raises(live.DockerLiveError):
        live.observe(guest.runner, RULE)
