"""Destructive acceptance only inside the preprovisioned offline QEMU guest."""

from __future__ import annotations

import ctypes
import fcntl
import ipaddress
import json
import os
import re
import secrets
import select
import signal
import socket
import stat
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from time import monotonic, sleep
from types import FrameType
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from lhm.modules.exposure import Inventory

SENTINEL = Path("/run/lhm-docker-policy-disposable")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"}
NS = ("ip", "netns", "exec", "lhm-client")
DOCKER = ("docker", "--host=unix:///run/docker.sock")
POLICY = b"""{"version":1,"rules":[{"ingress_iface":"lhm-in","published_ip":"192.0.2.1",
"published_port":18080,"proto":"tcp","source_cidrs":["192.0.2.2/32"]}]}"""


def check(ok: bool, reason: str) -> None:
    if not ok:
        raise RuntimeError(reason)


def cmd(*args: str, data: str | None = None) -> str:
    result = subprocess.run(
        args, input=data, text=True, capture_output=True, timeout=5, env=ENV, check=True
    )
    check(not result.stderr, "unexpected command diagnostic")
    return result.stdout.strip()


def sentinel(info: os.stat_result, content: bytes, boot: bytes) -> None:
    check(
        info.st_mode == stat.S_IFREG | 0o400
        and info.st_uid == info.st_gid == 0
        and info.st_nlink == 1
        and re.fullmatch(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n", boot) is not None
        and content == boot,
        "invalid disposable guest sentinel",
    )


def trusted_sources(script: Path) -> Path:
    def verify(path: Path, directory: bool) -> None:
        info = path.lstat()
        check(
            info.st_uid == 0
            and not info.st_mode & 0o022
            and (
                stat.S_ISDIR(info.st_mode)
                if directory
                else stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and path.suffix == ".py"
            ),
            "untrusted source or ancestor",
        )

    check(script.is_absolute() and ".." not in script.parts, "absolute script path required")
    for ancestor in reversed(script.parents):
        verify(ancestor, True)
    verify(script, False)
    verify(script.with_name("client.py"), False)
    source = script.parents[2] / "src"
    pending = [source]
    while pending:
        directory = pending.pop()
        verify(directory, True)
        for entry in directory.iterdir():
            if stat.S_ISDIR(entry.lstat().st_mode):
                pending.append(entry)
            else:
                verify(entry, False)
    return source


def guard() -> None:
    check(
        os.getuid() == os.geteuid() == 0
        and sys.flags.isolated == 1
        and sys.flags.no_site == sys.flags.dont_write_bytecode == 1,
        "need root and -I -S -B",
    )
    check(
        all(os.ttyname(fd) in {"/dev/ttyS0", "/dev/console", "/dev/tty1"} for fd in range(3))
        and not any(k.startswith(("SSH_", "DOCKER_")) for k in os.environ),
        "local console required",
    )
    check(
        cmd("systemd-detect-virt") in {"qemu", "kvm"}
        and Path("/sys/class/dmi/id/sys_vendor").read_text().strip() == "QEMU",
        "not QEMU",
    )
    for ns in ("mnt", "pid", "net", "user"):
        check(Path(f"/proc/1/ns/{ns}").samefile(f"/proc/self/ns/{ns}"), "nested namespace")
    allowed = {
        "ext4",
        "tmpfs",
        "devtmpfs",
        "sysfs",
        "proc",
        "devpts",
        "cgroup2",
        "overlay",
        "nsfs",
        "mqueue",
        "securityfs",
        "pstore",
        "bpf",
        "tracefs",
        "debugfs",
        "configfs",
        "hugetlbfs",
        "fusectl",
        "autofs",
        "binfmt_misc",
        "ramfs",
    }
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields, tail = line.split(" - ", 1)
        kind = tail.split()[0]
        root, target = fields.split()[3:5]
        # ip netns makes /run/netns a shared self-bind before pinning the namespace.
        check(
            kind in allowed
            and (
                root == "/"
                or kind == "nsfs"
                or (kind, root, target) == ("tmpfs", "/netns", "/run/netns")
            ),
            "unsafe mount",
        )
    check(
        not list(Path("/sys/class/virtio-ports").glob("*"))
        and not list(Path("/sys/bus/virtio/drivers/vmw_vsock_virtio_transport").glob("virtio*"))
        and not list(Path("/sys/bus/virtio/drivers/virtio_vsock").glob("virtio*")),
        "external guest channel",
    )
    for name in ("docker.sock", "netns/lhm-client"):
        info = Path("/run", name).lstat()
        check(info.st_uid == 0 and not stat.S_ISLNK(info.st_mode), "unsafe local endpoint")
    check(stat.S_ISSOCK(Path("/run/docker.sock").stat().st_mode), "missing local Docker")


def socket_holders(inodes: set[str]) -> dict[str, set[str]]:
    owners: dict[str, set[str]] = {inode: set() for inode in inodes}
    for process in Path("/proc").iterdir():
        if not process.name.isdecimal():
            continue
        try:
            for fd in (process / "fd").iterdir():
                try:
                    target = os.readlink(fd)
                except FileNotFoundError:
                    continue  # The descriptor has already closed.
                match = re.fullmatch(r"socket:\[(\d+)\]", target)
                if match and match[1] in owners:
                    owners[match[1]].add(process.name)
        except FileNotFoundError:
            continue  # Process exit.
    return owners


def listeners(pid: str) -> None:
    # Docker 26 reserves the two published ports even without a proxy.
    expected = ["192.0.2.1:18080", "192.0.2.1:18081"]
    observed = []
    for line in cmd("ss", "-H", "-lntu").splitlines():
        fields = line.split()
        address = fields[4].rsplit(":", 1)[0].strip("[]").split("%")[0]
        if not ipaddress.ip_address(address).is_loopback:
            check(fields[:2] == ["tcp", "LISTEN"], "unexpected external socket")
            observed.append(fields[4])
    check(sorted(observed) == expected, "unmatched listeners")
    sockets: dict[str, str] = {}
    for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
        row = line.split()
        if row[3] != "0A":
            continue
        raw, port = row[1].split(":")
        ip = ipaddress.IPv4Address(bytes.fromhex(raw)[::-1])
        if ip.is_loopback:
            continue
        check(
            row[7] == "0" and row[9].isdecimal() and row[9] != "0" and row[9] not in sockets,
            "invalid listener inode",
        )
        sockets[row[9]] = f"{ip}:{int(port, 16)}"
    check(
        sorted(sockets.values()) == expected
        and socket_holders(set(sockets)) == {inode: {pid} for inode in sockets},
        "listeners not exclusively held by dockerd",
    )


def client_routes() -> None:
    rules = cmd(*NS, "ip", "-4", "rule", "show")
    check(
        " ".join(rules.split()) == "0: from all lookup local 32766: from all lookup main "
        "32767: from all lookup default",
        "client policy routing",
    )
    expected = {
        ("lo", "local", "127.0.0.0/8"),
        ("lo", "local", "127.0.0.1"),
        ("lo", "broadcast", "127.255.255.255"),
        ("peer", "local", "192.0.2.2"),
        ("peer", "local", "192.0.2.3"),
        ("peer", "broadcast", "192.0.2.255"),
        ("peer", "unicast", "192.0.2.0/24"),
    }
    for r in json.loads(cmd(*NS, "ip", "-j", "-4", "route", "show", "table", "all")):
        kind = r.get("type", "unicast")
        key = (r.get("dev"), kind, r.get("dst"))
        check(
            key in expected
            and r.get("protocol") == "kernel"
            and not ({"gateway", "via", "nexthops", "nhid", "encap"} & r.keys())
            and (
                r.get("table", "main") == "main"
                and r.get("scope") == "link"
                and r.get("prefsrc") == "192.0.2.2"
                if kind == "unicast"
                else r.get("table") == "local"
            ),
            "unexpected client route",
        )
        expected.remove(key)
    check(not expected, "missing client routes")
    for r in json.loads(cmd(*NS, "ip", "-j", "-6", "route", "show", "table", "all")):
        check(
            r.get("dev") in ("peer", "lo")
            and r.get("protocol") == "kernel"
            and "gateway" not in r
            and (
                r["dst"] in ("::1", "fe80::/64", "ff00::/8")
                or (r.get("type") == "local" and ipaddress.IPv6Address(r["dst"]).is_link_local)
            ),
            "unexpected client IPv6 route",
        )


def topology() -> None:
    peer_indices: tuple[int, int] | None = None
    for prefix, expected in (((), "192.0.2.1"), (NS, "192.0.2.2")):
        links = json.loads(cmd(*prefix, "ip", "-j", "-d", "addr"))
        by_name = {link["ifname"]: link for link in links}
        peer = [x for x in links if x.get("linkinfo", {}).get("info_kind") == "veth"]
        if prefix:
            check(len(links) == 2 and len(peer) == 1 and "lo" in by_name, "client NICs")
            client = peer[0]
            check(
                peer_indices == (client["ifindex"], client["link_index"]),
                "wrong peer",
            )
            link = client
        else:
            check(
                len(links) == 4
                and len(peer) == 2
                and "lo" in by_name
                and by_name["docker0"]["linkinfo"]["info_kind"] == "bridge"
                and [x["ifname"] for x in peer if x.get("master") != "docker0"] == ["lhm-in"],
                "guest NICs",
            )
            link = by_name["lhm-in"]
            peer_indices = (link["link_index"], link["ifindex"])
        addresses = {
            (a["local"], a["prefixlen"]) for a in link["addr_info"] if a["family"] == "inet"
        }
        check(
            addresses == ({(expected, 24), ("192.0.2.3", 24)} if prefix else {(expected, 24)}),
            "wrong TEST-NET addresses",
        )
        for family in ("-4", "-6"):
            check(not cmd(*prefix, "ip", family, "route", "show", "default"), "external route")
    client_routes()


def daemon() -> str:
    pid = Path("/run/docker.pid").read_text().strip()
    check(
        pid.isdecimal()
        and pid == cmd("systemctl", "show", "docker.service", "--property=MainPID", "--value"),
        "daemon pid",
    )
    proc = Path("/proc", pid)
    check(
        proc.stat().st_uid == 0
        and (proc / "exe").resolve() in (Path("/usr/bin/dockerd"), Path("/usr/sbin/dockerd"))
        and (proc / "ns/net").samefile("/proc/self/ns/net"),
        "not local dockerd",
    )
    (inode,) = [
        row.split()[6]
        for row in Path("/proc/net/unix").read_text().splitlines()
        if row.split()[-1] in ("/run/docker.sock", "/var/run/docker.sock")
        and row.split()[3] == "00010000"
    ]
    check(
        any(os.readlink(fd) == f"socket:[{inode}]" for fd in (proc / "fd").iterdir()),
        "socket not held by dockerd",
    )
    args = (proc / "cmdline").read_bytes().decode().split("\0")
    config = Path("/etc/docker/daemon.json")
    settings = json.loads(config.read_text()) if config.exists() else {}
    check(
        (settings.get("userland-proxy") is False or "--userland-proxy=false" in args)
        and settings.get("iptables", True) is True
        and settings.get("firewall-backend", "iptables") == "iptables"
        and settings.get("allow-direct-routing", False) is False
        and "hosts" not in settings
        and not any(
            a.startswith(
                (
                    "--config-file",
                    "--allow-direct-routing",
                    "tcp://",
                    "--host=tcp",
                    "-Htcp",
                    "--iptables=false",
                    "--firewall-backend=nft",
                )
            )
            for a in args
        )
        and not any(
            p.read_text().strip() == "docker-proxy" for p in Path("/proc").glob("[0-9]*/comm")
        ),
        "unsafe daemon settings",
    )
    return pid


def table(name: str, counters: bool = False) -> tuple[str, ...]:
    text = cmd("iptables-save", *(["-c"] if counters else []), "-t", name)
    lines = tuple(
        re.sub(r" \[\d+:\d+\]$", " [0:0]", line) if line.startswith(":") else line
        for line in text.splitlines()
        if not line.startswith("#")
    )
    check(lines[0] == "*" + name and lines[-1] == "COMMIT", "missing table")
    return lines[1:-1]


def nft_hooks() -> None:
    required = {
        ("filter", "FORWARD"): (0, "drop"),
        ("nat", "PREROUTING"): (-100, "accept"),
        ("nat", "OUTPUT"): (-100, "accept"),
        ("nat", "POSTROUTING"): (100, "accept"),
    }
    seen: set[tuple[str, str]] = set()
    forward = []
    for entry in json.loads(cmd("nft", "-j", "list", "ruleset"))["nftables"]:
        if "chain" in entry:
            chain = entry["chain"]
            family, name, kind = chain["family"], chain["name"], chain["table"]
            key = (kind, name)
            check(
                family == "ip" and kind in ("filter", "nat") and key not in seen,
                "unexpected nft chain",
            )
            seen.add(key)
            if "hook" in chain or key in required:
                check(
                    key in required
                    and chain.get("hook") == name.lower()
                    and (chain.get("prio"), chain.get("policy")) == required[key]
                    and chain.get("type") == kind,
                    "unexpected nft hook or priority",
                )
        elif "rule" in entry:
            rule = entry["rule"]
            if (rule["family"], rule["table"], rule["chain"]) == ("ip", "filter", "FORWARD"):
                forward.append([e for e in rule["expr"] if set(e) != {"counter"}])
    jump = [{"jump": {"target": "DOCKER-USER"}}]
    check(
        required.keys() <= seen
        and ("filter", "DOCKER-USER") in seen
        and bool(forward)
        and forward[0] == jump
        and forward.count(jump) == 1,
        "missing effective nft forward jump",
    )


def backend(rules: tuple[str, ...]) -> None:
    version = cmd("iptables", "--version").split()[-1]
    targets = {
        Path("/usr/sbin", tool).resolve(strict=True)
        for tool in ("iptables", "iptables-save", "iptables-restore")
    }
    check(len(targets) == 1, "inconsistent iptables alternatives")
    tables = set(cmd("nft", "list", "tables").splitlines())
    if version == "(nf_tables)":
        check(
            tables == {"table ip nat", "table ip filter"},
            "unexpected nft tables",
        )
        nft_hooks()
        for family in ("ip", "ip6"):
            path = Path(f"/proc/net/{family}_tables_names")
            check(not path.exists() or not path.read_text().strip(), "mixed backend")
    else:
        check(version == "(legacy)" and not tables, "unknown backend")
    hook = "-A FORWARD -j DOCKER-USER"
    check(
        ":DOCKER-USER - [0:0]" in rules
        and next(line for line in rules if line.startswith("-A FORWARD ")) == hook
        and sum(
            "DOCKER-USER" in line
            and line.startswith("-A ")
            and not line.startswith("-A DOCKER-USER ")
            for line in rules
        )
        == 1
        and [line for line in rules if line.startswith("-A DOCKER-USER ")]
        in ([], ["-A DOCKER-USER -j RETURN"]),
        "unsafe FORWARD hook",
    )


def evidence(nat: tuple[str, ...]) -> tuple[str, Inventory]:
    from lhm.modules.exposure import _docker_ports

    ident = cmd(*DOCKER, "ps", "-q", "--no-trunc")
    check(re.fullmatch("[0-9a-f]{64}", ident) is not None, "need exactly one container")
    (web,) = json.loads(cmd(*DOCKER, "inspect", "--type=container", "lhm-policy-web"))
    (bridge,) = json.loads(cmd(*DOCKER, "network", "inspect", "bridge"))
    network = web["NetworkSettings"]
    ip = network["Networks"]["bridge"]["IPAddress"]
    options = bridge["Options"]
    check(
        web["Id"] == ident
        and web["State"]["Running"] is True
        and not web["Mounts"]
        and web["HostConfig"]["NetworkMode"] in ("bridge", "default")
        and set(network["Networks"]) == {"bridge"}
        and network["Networks"]["bridge"]["NetworkID"] == bridge["Id"]
        and bridge["Driver"] == "bridge"
        and bridge["Scope"] == "local"
        and set(bridge["Containers"]) == {ident}
        and options["com.docker.network.bridge.name"] == "docker0"
        and options.get("com.docker.network.bridge.gateway_mode_ipv4", "nat") == "nat"
        and not options.get("com.docker.network.bridge.trusted_host_interfaces")
        and ipaddress.ip_interface(bridge["Containers"][ident]["IPv4Address"]).ip
        == ipaddress.IPv4Address(ip)
        and ip == "172.17.0.2",
        "unexpected Docker bridge",
    )
    complete, ports = _docker_ports(network)
    check(
        complete
        and len(ports) == 2
        and sorted(
            (p["container_port"], p["proto"], p["host"]["address"], p["host"]["port"])
            for p in ports
            if p["host"]
        )
        == [(8080, "tcp", "192.0.2.1", n) for n in (18080, 18081)],
        "ambiguous publication",
    )
    dnat = [s for s in nat if "-j DNAT" in s]
    check(
        [s for s in nat if s.startswith("-A PREROUTING ")]
        == ["-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER"]
        and all(
            line in dnat or line == "-A DOCKER -i docker0 -j RETURN"
            for line in nat
            if line.startswith("-A DOCKER ")
        )
        and len(dnat) == 2
        and all(
            any(
                f"-A DOCKER -d 192.0.2.1/32 {iface}-p tcp -m tcp --dport {n} "
                f"-j DNAT --to-destination {ip}:8080" in dnat
                for iface in ("", "! -i docker0 ")
            )
            for n in (18080, 18081)
        ),
        "missing unique DNAT",
    )
    return ident, {
        "listeners_status": "unknown",
        "listeners": [],
        "caddy": {},
        "internet_reachability": "unknown",
        "docker": {
            "status": "observed",
            "firewall_backend": "iptables",
            "routing": "nat_only",
            "containers": [{"name": "lhm-policy-web", "networking": "bridge", "ports": ports}],
        },
        "firewall": {
            "docker_user": {"ipv4": "observed"},
            "docker_user_forward_hook": {"ipv4": "observed"},
            "nft_docker_bridges": {"ipv4": "absent", "ipv6": "absent"},
        },
        "local_interfaces": {"status": "observed", "addresses": {"lhm-in": ["192.0.2.1"]}},
    }


@dataclass(frozen=True)
class Rules:
    chain: str
    jump: str
    allow: str
    drop: str

    def script(self, remove: bool) -> str:
        if remove:
            lines = [f"-D {rule}" for rule in (self.jump, self.allow, self.drop)]
            lines.append(f"-X {self.chain}")
        else:
            lines = [f"-N {self.chain}", f"-A {self.allow}", f"-A {self.drop}", f"-I {self.jump}"]
        return "\n".join(["*filter", *lines, "COMMIT", ""])

    def baseline(self, current: tuple[str, ...]) -> tuple[str, ...]:
        owned = [line for line in current if self.chain in line]
        check(
            owned
            == [f":{self.chain} - [0:0]", f"-A {self.jump}", f"-A {self.allow}", f"-A {self.drop}"]
            and all(s.startswith(":") for s in current[: current.index(owned[0])])
            and current.index(f"-A {self.drop}") == current.index(f"-A {self.allow}") + 1
            and next(s for s in current if s.startswith("-A DOCKER-USER ")) == f"-A {self.jump}",
            "owned rule drift",
        )
        return tuple(s for s in current if self.chain not in s)


def render(chain: str, inventory: Inventory) -> Rules:
    from lhm.modules import docker_policy

    check(re.fullmatch("LHM-[0-9a-f]{16}", chain) is not None, "invalid chain")
    policy = docker_policy.parse_policy(POLICY)
    check(docker_policy.plan(policy, inventory)["status"] == "planned", "blocked policy")
    (rule,) = policy
    return Rules(
        chain,
        f"DOCKER-USER -i {rule.ingress_iface} -p {rule.proto} -m conntrack --ctstate NEW "
        f"--ctorigdst {rule.published_ip} --ctorigdstport {rule.published_port} "
        f"--ctdir ORIGINAL -j {chain}",
        f"{chain} -s {rule.source_cidrs[0]} -j RETURN",
        f"{chain} -j DROP",
    )


def restore(script: str) -> None:
    for flags in (("--test",), ()):
        cmd("iptables-restore", "--wait", "2", "--noflush", *flags, data=script)


@dataclass
class Snapshot:
    pid: str
    container: str
    nat: tuple[str, ...]
    before: tuple[str, ...]
    rules: Rules
    restored: bool = field(default=False, init=False, compare=False)
    installed: tuple[str, ...] | None = field(default=None, init=False, compare=False)

    def applied(self) -> None:
        current = table("filter")
        check(
            self.rules.baseline(current) == self.before
            and table("nat") == self.nat
            and self.installed in (None, current),
            "applied baseline drift",
        )
        self.installed = current

    def apply(self) -> None:
        check(not self.restored, "completed transaction")
        if self.installed is None:
            check(table("filter") == self.before and table("nat") == self.nat, "baseline drift")
            restore(self.rules.script(False))
        self.applied()

    def rollback(self) -> None:
        if not self.restored:
            self.applied()
            try:
                restore(self.rules.script(True))
            finally:
                self.restored = table("filter") == self.before and table("nat") == self.nat
        else:
            check(table("filter") == self.before and table("nat") == self.nat, "rollback mismatch")
        check(self.restored, "rollback mismatch")


def snapshot(chain: str) -> Snapshot:
    topology()
    pid = daemon()
    before, nat = table("filter"), table("nat")
    backend(before)
    check(not any(chain in s for s in before), "chain collision")
    container, inventory = evidence(nat)
    listeners(pid)
    return Snapshot(pid, container, nat, before, render(chain, inventory))


def start_writer(state: Snapshot) -> tuple[int, bool]:
    # Linux PR_SET_CHILD_SUBREAPER: orphaned restore processes must become
    # our children even if the Python writer is killed during COMMIT.
    check(ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0, "cannot arm subreaper")
    reader, gate = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(gate)
            os.setpgid(0, 0)
            check(os.read(reader, 1) == b"A", "writer not authorized")
            os.close(reader)
            state.apply()
            state.apply()
        except BaseException:
            os._exit(1)
        os._exit(0)
    os.close(reader)
    try:
        os.setpgid(pid, pid)
        return pid, os.write(gate, b"A") == 1
    except OSError:
        return pid, False
    finally:
        os.close(gate)


def kill_unreaped(pid: int) -> None:
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass  # Still require waitpid confirmation.


def write_and_reap(state: Snapshot) -> bool:
    pid, ready = start_writer(state)
    if not ready:
        kill_unreaped(pid)
    deadline = monotonic() + (45 if ready else 5)
    expired = not ready
    success = reaped = False
    while True:
        try:
            child, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            check(reaped, "writer not reaped")
            return success and not expired
        if child == pid:
            reaped = True
            success = status == 0
        elif child == 0:
            if monotonic() >= deadline:
                check(not expired, "writer did not quiesce; refusing racing cleanup")
                expired = True
                deadline = monotonic() + 5
                if reaped:
                    # Only a still-unreaped adopted member can pin this PGID now.
                    try:
                        if os.waitpid(-pid, os.WNOHANG)[0]:
                            continue
                    except ChildProcessError:
                        continue
                try:
                    os.killpg(pid, signal.SIGKILL)
                except ProcessLookupError:
                    if not reaped:
                        kill_unreaped(pid)
            sleep(0.02)


def supervise(channel: socket.socket, state: Snapshot) -> None:
    channel.settimeout(25)
    check(channel.recv(1) == b"A", "not armed")
    check(snapshot(state.rules.chain) == state, "guest identity changed")
    # No undo until every writer has exited. Even a failed or signalled
    # writer can have committed; only exact read-back authorizes cleanup.
    success = write_and_reap(state)
    try:
        check(success, "writer failed")
        state.applied()
        channel.sendall(b"A")
        check(channel.recv(1) == b"R", "lost parent")
    finally:
        state.rollback()
    check(snapshot(state.rules.chain) == state, "guest changed during rollback")
    channel.sendall(b"R")


def drops(rules: Rules) -> int:
    (line,) = [s for s in table("filter", True) if s.endswith(f" -A {rules.drop}")]
    return int(line.split(":", 1)[0].removeprefix("["))


def probes(channel: socket.socket, state: Snapshot) -> None:
    code = Path(__file__).with_name("client.py").read_text() + "\nmain()\n"
    with subprocess.Popen(
        [*NS, sys.executable, "-I", "-S", "-B", "-c", code],
        env=ENV,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as client:
        assert client.stdout and client.stdin
        try:
            initial = 0
            for phase in (b"A", b"R"):
                check(
                    bool(select.select([client.stdout], [], [], 12)[0])
                    and client.stdout.readline() == b"ok\n",
                    "HTTP probe failed",
                )
                if phase == b"R":
                    check(drops(state.rules) > initial, "DROP counter unchanged")
                channel.sendall(phase)
                check(channel.recv(1) == phase, "watchdog failed")
                if phase == b"A":
                    initial = drops(state.rules)
                client.stdin.write(b"next\n")
                client.stdin.flush()
            check(client.wait(timeout=8) == 0, "post-rollback probe failed")
        finally:
            if client.poll() is None:
                client.kill()


def interrupted(signum: int, frame: FrameType | None) -> None:
    raise InterruptedError


def acceptance(state: Snapshot) -> None:
    signals = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM, signal.SIGQUIT)
    for sig in signals:
        signal.signal(sig, interrupted)
    parent, child = socket.socketpair()
    pid = os.fork()
    if pid == 0:
        try:
            parent.close()
            os.setsid()
            for sig in signals:
                signal.signal(sig, signal.SIG_IGN)
            supervise(child, state)
        except BaseException:
            os._exit(1)
        os._exit(0)
    child.close()
    try:
        parent.settimeout(90)
        probes(parent, state)
    finally:
        parent.close()
        check(os.waitpid(pid, 0)[1] == 0, "watchdog or rollback failed")


def main(args: list[str]) -> int:
    if args != ["--disposable-guest"]:
        return 77
    armed = False
    try:
        # Keep child PIDs reserved until explicit waitpid, even after exec from SIG_IGN.
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
        check(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL, "cannot ensure child reaping")
        guard()
        source = trusted_sources(Path(__file__))
        with os.fdopen(
            os.open(SENTINEL, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
        ) as lock:
            sentinel(
                os.fstat(lock.fileno()),
                lock.read(64),
                Path("/proc/sys/kernel/random/boot_id").read_bytes(),
            )
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            sys.path.append(str(source))
            state = snapshot("LHM-" + secrets.token_hex(8))
            armed = True
            acceptance(state)
    except (Exception, KeyboardInterrupt) as exc:
        detail = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
        print("FAIL" if armed else "NOT RUN", detail, file=sys.stderr)
        return 1 if armed else 77
    print("PASS: source restriction, control, established connection and rollback")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
