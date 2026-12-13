"""Offline fixtures and isolated child reaping; no guest tools, sockets or firewall."""

import importlib.util
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock, call

import pytest

SCRIPT = Path(__file__).parents[1] / "integration/docker-policy/run.py"
spec = importlib.util.spec_from_file_location("policy_guest", SCRIPT)
assert spec and spec.loader
guest = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = guest
spec.loader.exec_module(guest)

CHAIN = "LHM-1234567890abcdef"
BOOT = b"12345678-abcd-1234-abcd-123456789abc\n"
FILTER = (
    ":FORWARD DROP [0:0]",
    ":DOCKER-USER - [0:0]",
    "-A FORWARD -j DOCKER-USER",
    "-A FORWARD -j DOCKER",
    "-A DOCKER-USER -j RETURN",
)
NAT = (
    "-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER",
    *(
        f"-A DOCKER -d 192.0.2.1/32 -p tcp -m tcp --dport {n} "
        "-j DNAT --to-destination 172.17.0.2:8080"
        for n in (18080, 18081)
    ),
)


@pytest.fixture(autouse=True)
def command(monkeypatch: pytest.MonkeyPatch) -> Mock:
    mock = Mock(side_effect=AssertionError("unexpected command"))
    monkeypatch.setattr(guest, "cmd", mock)
    return mock


def test_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    guard = Mock(side_effect=RuntimeError)
    monkeypatch.setattr(guest, "guard", guard)
    for args in ([], ["--disposable-guest", "extra"], ["--target"]):
        assert guest.main(args) == 77
    guard.assert_not_called()
    assert guest.main(["--disposable-guest"]) == 77
    guard.assert_called_once()


def test_inherited_sigchld() -> None:
    probe = """
import importlib.util, os, signal, sys
spec = importlib.util.spec_from_file_location("guest", sys.argv[1])
guest = importlib.util.module_from_spec(spec)
sys.modules["guest"] = guest
spec.loader.exec_module(guest)
assert guest.main([]) == 77
assert signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN
verified = []
def guard():
    assert signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
    pid = os.fork()
    if not pid:
        os._exit(23)
    info = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
    assert info.si_pid == pid and info.si_status == 23
    assert os.waitpid(pid, 0) == (pid, 23 << 8)
    verified.append(pid)
    raise RuntimeError("stop before guest checks")
guest.guard = guard
assert guest.main(["--disposable-guest"]) == 77 and len(verified) == 1
"""
    launcher = """
import os, signal, sys
signal.signal(signal.SIGCHLD, signal.SIG_IGN)
os.execv(sys.executable, [sys.executable, "-ISB", "-c", *sys.argv[1:]])
"""
    subprocess.run(
        [sys.executable, "-ISB", "-c", launcher, probe, str(SCRIPT)], check=True, timeout=5
    )


def test_sigchld_reset_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    guard = Mock(side_effect=RuntimeError)
    monkeypatch.setattr(guest, "guard", guard)
    monkeypatch.setattr(guest.signal, "signal", Mock(side_effect=OSError))
    assert guest.main(["--disposable-guest"]) == 77
    guard.assert_not_called()


def test_boot_identity() -> None:
    def metadata(mode: int = 0o400, uid: int = 0, links: int = 1) -> os.stat_result:
        return os.stat_result((stat.S_IFREG | mode, 1, 1, links, uid, 0, 37, 0, 0, 0))

    guest.sentinel(metadata(), BOOT, BOOT)
    for info in (metadata(0o600), metadata(uid=1), metadata(links=2)):
        with pytest.raises(RuntimeError):
            guest.sentinel(info, BOOT, BOOT)
    with pytest.raises(RuntimeError):
        guest.sentinel(metadata(), BOOT.replace(b"1", b"2"), BOOT)


def test_trust_entire_python_tree(monkeypatch: pytest.MonkeyPatch) -> None:
    root = Path("/opt/lhm")
    run = root / "integration/docker-policy/run.py"
    client = run.with_name("client.py")
    source = root / "src"
    package = source / "lhm"
    module = package / "policy.py"
    tree = {source: [package], package: [module]}
    metadata: dict[Path, tuple[int, int]] = {}

    def info(path: Path) -> os.stat_result:
        default = stat.S_IFREG | 0o644 if path.suffix else stat.S_IFDIR | 0o755
        mode, uid = metadata.get(path, (default, 0))
        return os.stat_result((mode, 1, 1, 1, uid, 0, 10, 0, 0, 0))

    monkeypatch.setattr(Path, "lstat", info)
    monkeypatch.setattr(Path, "iterdir", lambda p: iter(tree[p]))
    assert guest.trusted_sources(run) == source
    for path in (run, client, root, root.parent, source, package, module):
        for mode, uid in (
            (stat.S_IFLNK | 0o777, 0),
            (info(path).st_mode | 0o020, 0),
            (info(path).st_mode, 123),
        ):
            metadata[path] = mode, uid
            with pytest.raises(RuntimeError):
                guest.trusted_sources(run)
            metadata.clear()
    tree[package].append(package / "bad.pyc")
    with pytest.raises(RuntimeError):
        guest.trusted_sources(run)


def test_exclusive_hook(command: Mock, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "resolve", Mock(return_value=Path("/usr/sbin/xtables-legacy-multi")))
    for rules, tables in (
        (FILTER, "table ip docker-bridges"),
        (FILTER[:2] + FILTER[3:], ""),
        (FILTER[:2] + ("-A FORWARD -j ACCEPT",) + FILTER[2:], ""),
        (FILTER + (FILTER[2],), ""),
    ):
        command.side_effect = ["tool (legacy)", tables]
        with pytest.raises(RuntimeError):
            guest.backend(rules)
    command.side_effect = ["tool (legacy)", ""]
    guest.backend(FILTER)


def test_external_interface_rejected(command: Mock) -> None:
    command.side_effect = [json.dumps([{"ifname": "eth0"}])]
    with pytest.raises(RuntimeError, match="guest NICs"):
        guest.topology()


def test_only_verified_daemon_listeners(command: Mock, monkeypatch: pytest.MonkeyPatch) -> None:
    ss = "\n".join(f"tcp LISTEN 0 4096 192.0.2.1:{n} 0.0.0.0:*" for n in (18080, 18081))
    tcp = "header\n" + "\n".join(
        f"{i}: 010200C0:{port:04X} 00000000:0000 0A a b c 0 0 {inode}"
        for i, (port, inode) in enumerate(((18080, 111), (18081, 222)))
    )
    fds = {"111": {"42"}, "222": {"42"}}
    monkeypatch.setattr(
        guest, "socket_holders", lambda sockets: {s: fds.get(s, set()) for s in sockets}
    )
    monkeypatch.setattr(Path, "read_text", Mock(return_value=tcp))
    command.side_effect = [ss]
    guest.listeners("42")
    for wrong in (
        ss.replace("18081", "18082"),
        ss.replace(".1:", ".3:"),
        ss.replace("tcp", "udp"),
        ss + "\n" + ss,
        "",
    ):
        command.side_effect = [wrong]
        with pytest.raises(RuntimeError):
            guest.listeners("42")
    for owners in (set(), {"99"}, {"42", "99"}):
        fds["222"] = owners
        command.side_effect = [ss]
        with pytest.raises(RuntimeError):
            guest.listeners("42")
    fds["222"] = {"42"}
    for wrong in (
        tcp.replace("010200C0", "020200C0"),
        tcp.replace("222", "111"),
        tcp.replace("0A", "01"),
        tcp.replace(" 0 0 ", " 99 0 "),
    ):
        monkeypatch.setattr(Path, "read_text", Mock(return_value=wrong))
        command.side_effect = [ss]
        with pytest.raises(RuntimeError):
            guest.listeners("42")


def test_nft_base_chain_and_effective_jump(command: Mock) -> None:
    forward = {
        "family": "ip",
        "table": "filter",
        "name": "FORWARD",
        "type": "filter",
        "hook": "forward",
        "prio": 0,
        "policy": "drop",
    }
    user = {"family": "ip", "table": "filter", "name": "DOCKER-USER"}
    pre = {
        "family": "ip",
        "table": "nat",
        "name": "PREROUTING",
        "type": "nat",
        "hook": "prerouting",
        "prio": -100,
        "policy": "accept",
    }
    jump = {
        "family": "ip",
        "table": "filter",
        "chain": "FORWARD",
        "expr": [{"counter": {}}, {"jump": {"target": "DOCKER-USER"}}],
    }
    valid = [
        {"chain": forward},
        {"chain": user},
        {"chain": pre},
        {"chain": dict(pre, name="OUTPUT", hook="output")},
        {"chain": dict(pre, name="POSTROUTING", hook="postrouting", prio=100)},
        {"rule": jump},
    ]
    command.side_effect = [json.dumps({"nftables": valid})]
    guest.nft_hooks()
    for bad in (
        [{"chain": dict(forward, prio=1)}, *valid[1:]],
        [{"chain": dict(forward, policy="accept")}, *valid[1:]],
        [*valid[:3], valid[-1]],
        [{"chain": dict(forward, hook="input")}, *valid[1:]],
        [*valid, {"chain": dict(forward, name="EARLY", prio=-1)}],
        [*valid[:-1], {"rule": dict(jump, expr=[{"accept": None}])}, valid[-1]],
        valid[1:],
        valid[:-1],
    ):
        command.side_effect = [json.dumps({"nftables": bad})]
        with pytest.raises(RuntimeError):
            guest.nft_hooks()


def test_only_connected_client_routes(command: Mock) -> None:
    routes = [
        {
            "dst": "192.0.2.0/24",
            "dev": "peer",
            "protocol": "kernel",
            "scope": "link",
            "prefsrc": "192.0.2.2",
        }
    ]
    for dev, dst, kind in (
        ("lo", "127.0.0.0/8", "local"),
        ("lo", "127.0.0.1", "local"),
        ("lo", "127.255.255.255", "broadcast"),
        ("peer", "192.0.2.2", "local"),
        ("peer", "192.0.2.3", "local"),
        ("peer", "192.0.2.255", "broadcast"),
    ):
        routes.append(
            {"dev": dev, "dst": dst, "type": kind, "table": "local", "protocol": "kernel"}
        )
    rules = "0: from all lookup local\n32766: from all lookup main\n32767: from all lookup default"
    command.side_effect = [rules, json.dumps(routes), "[]"]
    guest.client_routes()
    for extra in (
        {"dst": "172.17.0.2", "gateway": "192.0.2.1"},
        {"dst": "172.17.0.0/16", "table": "42"},
        routes[0],
    ):
        command.side_effect = [rules, json.dumps([*routes, extra]), "[]"]
        with pytest.raises(RuntimeError):
            guest.client_routes()
    command.side_effect = [rules, json.dumps(routes), '[{"dst":"2001:db8::/64"}]']
    with pytest.raises(RuntimeError):
        guest.client_routes()


@pytest.fixture
def docker(command: Mock) -> list[str]:
    ident = "a" * 64
    web = {
        "Id": ident,
        "State": {"Running": True},
        "Mounts": [],
        "HostConfig": {"NetworkMode": "default"},
        "NetworkSettings": {
            "Networks": {"bridge": {"IPAddress": "172.17.0.2", "NetworkID": "abc"}},
            "Ports": {
                "8080/tcp": [{"HostIp": "192.0.2.1", "HostPort": str(n)} for n in (18080, 18081)]
            },
        },
    }
    bridge = {
        "Driver": "bridge",
        "Scope": "local",
        "Id": "abc",
        "Containers": {ident: {"IPv4Address": "172.17.0.2/16"}},
        "Options": {"com.docker.network.bridge.name": "docker0"},
    }
    data = [ident, json.dumps([web]), json.dumps([bridge])]
    command.side_effect = data
    return data


def test_evidence_rejects_ambiguous_or_missing_dnat(command: Mock, docker: list[str]) -> None:
    for nat in (NAT[:-1], NAT + (NAT[-1],)):
        command.side_effect = docker
        with pytest.raises(RuntimeError, match="DNAT"):
            guest.evidence(nat)
    command.side_effect = [docker[0], docker[1].replace("18081", "18080"), docker[2]]
    with pytest.raises(RuntimeError, match="publication"):
        guest.evidence(NAT)


def test_fixed_policy(docker: list[str]) -> None:
    _, inventory = guest.evidence(NAT)
    rules = guest.render(CHAIN, inventory)
    assert rules.script(False).splitlines() == [
        "*filter",
        f"-N {CHAIN}",
        f"-A {CHAIN} -s 192.0.2.2/32 -j RETURN",
        f"-A {CHAIN} -j DROP",
        "-I DOCKER-USER -i lhm-in -p tcp -m conntrack --ctstate NEW "
        f"--ctorigdst 192.0.2.1 --ctorigdstport 18080 --ctdir ORIGINAL -j {CHAIN}",
        "COMMIT",
    ]
    assert rules.script(True).splitlines() == [
        "*filter",
        f"-D {rules.jump}",
        f"-D {rules.allow}",
        f"-D {rules.drop}",
        f"-X {CHAIN}",
        "COMMIT",
    ]
    with pytest.raises(RuntimeError):
        guest.render(CHAIN + "\n", inventory)
    inventory["docker"]["routing"] = "unknown"
    with pytest.raises(RuntimeError, match="blocked"):
        guest.render(CHAIN, inventory)


def test_restore_dry_test_first(command: Mock) -> None:
    command.side_effect = RuntimeError
    with pytest.raises(RuntimeError):
        guest.restore("script")
    command.assert_called_once_with(
        "iptables-restore", "--wait", "2", "--noflush", "--test", data="script"
    )


@pytest.mark.parametrize("end", [b"R", b"", TimeoutError(), InterruptedError()])
def test_watchdog(
    docker: list[str], monkeypatch: pytest.MonkeyPatch, end: bytes | Exception
) -> None:
    ident, inventory = guest.evidence(NAT)
    rules = guest.render(CHAIN, inventory)
    state = guest.Snapshot("123", ident, NAT, FILTER, rules)
    applied = (
        *FILTER[:2],
        f":{CHAIN} - [0:0]",
        *FILTER[2:-1],
        f"-A {rules.jump}",
        FILTER[-1],
        f"-A {rules.allow}",
        f"-A {rules.drop}",
    )
    current = FILTER

    def restore(script: str) -> None:
        nonlocal current
        current = applied if script == rules.script(False) else FILTER

    writer = Mock(side_effect=restore)
    monkeypatch.setattr(guest, "restore", writer)
    monkeypatch.setattr(guest, "write_and_reap", lambda s: (s.apply(), s.apply(), True)[-1])
    monkeypatch.setattr(guest, "snapshot", lambda chain: state)
    monkeypatch.setattr(guest, "table", lambda name: current if name == "filter" else NAT)
    channel = Mock()
    channel.recv.side_effect = [b"A", end]
    if end == b"R":
        guest.supervise(channel, state)
        assert channel.sendall.call_args_list == [call(b"A"), call(b"R")]
    else:
        with pytest.raises((RuntimeError, TimeoutError, InterruptedError)):
            guest.supervise(channel, state)
    assert current == FILTER
    assert writer.call_args_list == [call(rules.script(False)), call(rules.script(True))]
    state.rollback()
    assert writer.call_count == 2
    fresh = guest.Snapshot("123", ident, NAT, FILTER, rules)
    current = applied
    fresh.applied()
    for current in (
        FILTER,
        applied[:-1],
        (*applied[:2], *applied[3:5], applied[2], *applied[5:]),
        (*applied[:-2], applied[-1], applied[-2]),
        (*applied, "-A FORWARD -j DROP"),
        (*applied, f"-A {rules.drop}"),
    ):
        with pytest.raises(RuntimeError):
            fresh.rollback()
    assert writer.call_count == 2
    with pytest.raises(RuntimeError, match="drift"):
        rules.baseline(applied + (f"-A {rules.drop}",))
    current = FILTER + ("-A FORWARD -j DROP",)
    with pytest.raises(RuntimeError, match="rollback mismatch"):
        state.rollback()
    assert writer.call_count == 2


@pytest.mark.parametrize("failure", ["none", "setpgid", "killpg"])
def test_writer_timeout_waits_for_reaping(monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    # The child has not executed a single instruction after fork.
    monkeypatch.setattr(guest.ctypes, "CDLL", Mock(return_value=Mock(prctl=Mock(return_value=0))))
    monkeypatch.setattr(os, "fork", lambda: 42)
    monkeypatch.setattr(os, "pipe", lambda: (50, 51))
    monkeypatch.setattr(os, "close", Mock())
    gate = Mock(return_value=1)
    monkeypatch.setattr(os, "write", gate)
    group = Mock(side_effect=ProcessLookupError if failure == "setpgid" else None)
    monkeypatch.setattr(os, "setpgid", group)
    kill = Mock(side_effect=ProcessLookupError if failure == "killpg" else None)
    direct = Mock()
    monkeypatch.setattr(os, "kill", direct)
    monkeypatch.setattr(
        guest, "monotonic", Mock(side_effect=[0, 1 if failure == "setpgid" else 46, 46])
    )
    monkeypatch.setattr(guest, "sleep", Mock())
    monkeypatch.setattr(os, "killpg", kill)
    wait = Mock(side_effect=[(0, 0), (42, 9), (43, 9), ChildProcessError])
    monkeypatch.setattr(os, "waitpid", wait)
    assert not guest.write_and_reap(Mock())
    group.assert_called_once_with(42, 42)
    if failure == "setpgid":
        gate.assert_not_called()
        kill.assert_not_called()
    else:
        gate.assert_called_once()
        kill.assert_called_once_with(42, 9)
    if failure == "none":
        direct.assert_not_called()
    else:
        direct.assert_called_once_with(42, 9)
    assert wait.call_count == 4


def test_timeout_never_targets_reaped_pid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(guest, "start_writer", lambda state: (42, True))
    monkeypatch.setattr(guest, "monotonic", Mock(side_effect=[0, 46, 46]))
    monkeypatch.setattr(guest, "sleep", Mock())
    kill = Mock()
    monkeypatch.setattr(os, "killpg", kill)
    monkeypatch.setattr(os, "kill", kill)
    wait = Mock(side_effect=[(42, 9), (0, 0), (43, 0), ChildProcessError])
    monkeypatch.setattr(os, "waitpid", wait)
    assert not guest.write_and_reap(Mock())
    kill.assert_not_called()


def test_killed_writer_late_commit(docker: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    ident, inventory = guest.evidence(NAT)
    rules = guest.render(CHAIN, inventory)
    state = guest.Snapshot("123", ident, NAT, FILTER, rules)
    monkeypatch.setattr(guest, "snapshot", lambda chain: state)
    monkeypatch.setattr(guest, "start_writer", lambda s: (42, True))
    current = FILTER
    events = iter([(42, 9), (0, 0), (43, 0)])

    def reap(pid: int, flags: int) -> tuple[int, int]:
        nonlocal current
        event = next(events, None)
        if event is None:
            raise ChildProcessError
        if event == (43, 0):
            current = (
                *FILTER[:2],
                f":{CHAIN} - [0:0]",
                *FILTER[2:-1],
                f"-A {rules.jump}",
                FILTER[-1],
                f"-A {rules.allow}",
                f"-A {rules.drop}",
            )
        return event

    def remove(script: str) -> None:
        nonlocal current
        assert current != FILTER and script == rules.script(True)
        current = FILTER

    monkeypatch.setattr(os, "waitpid", reap)
    monkeypatch.setattr(guest, "table", lambda name: current if name == "filter" else NAT)
    writer = Mock(side_effect=remove)
    monkeypatch.setattr(guest, "restore", writer)
    channel = Mock()
    channel.recv.return_value = b"A"
    with pytest.raises(RuntimeError, match="writer"):
        guest.supervise(channel, state)
    writer.assert_called_once()
    channel.sendall.assert_not_called()
    assert state.restored
