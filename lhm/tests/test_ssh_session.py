import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import FakeExec

from lhm.core.runner import Runner
from lhm.core.userkeys import Account
from lhm.modules import firewall_ssh, ssh_session

_BOOT = "d5bd8c51-70bc-4a0f-8101-d5d3646e07a0"
_ACCOUNT = Account("admin", 1000, 1000, Path("/home/admin"))


@pytest.fixture
def proc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "proc"
    boot_id = root / "sys/kernel/random/boot_id"
    boot_id.parent.mkdir(parents=True)
    boot_id.write_text(f"{_BOOT}\n")
    monkeypatch.setattr(ssh_session, "_PROC", root)
    return root


def test_cutoff_uses_boottime_ticks_without_ssh_environment(
    proc: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def clock_gettime_ns(clock: int) -> int:
        assert clock == ssh_session.time.CLOCK_BOOTTIME
        return 1_999_999_999

    monkeypatch.delenv("SSH_CONNECTION", raising=False)
    monkeypatch.setattr(ssh_session.time, "clock_gettime_ns", clock_gettime_ns)
    monkeypatch.setattr(ssh_session.os, "sysconf", lambda name: {"SC_CLK_TCK": 100}[name])

    assert ssh_session.freshness_cutoff() == (_BOOT, 199)


def _write_stat(
    proc: Path, pid: int, parent: int, tick: int, *, sid: int = 0, tty: int = 0
) -> None:
    (proc / str(pid) / "stat").write_text(
        f"{pid} (name with ) parentheses) S {parent} 0 {sid} {tty} {'0 ' * 14}{tick} 0\n"
    )


def _process(
    proc: Path,
    pid: int,
    parent: int,
    tick: int,
    uid: int,
    title: str,
    exe: Path | None = None,
) -> None:
    path = proc / str(pid)
    path.mkdir()
    _write_stat(proc, pid, parent, tick)
    (path / "status").write_text(f"Name:\tprocess\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    (path / "cmdline").write_bytes(title.encode() + b"\0\0")
    if exe is not None:
        (path / "exe").symlink_to(exe)


@pytest.fixture(params=["sshd", "sshd-session"])
def transport(
    proc: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> Callable[[int], None]:
    program: str = request.param
    exe = tmp_path / program
    exe.touch(mode=0o755)
    monkeypatch.setattr(ssh_session, "_SSHD", {program: exe})
    monkeypatch.setattr(ssh_session.os, "getpid", lambda: 80)

    def root_stat(
        path: str | Path, *, dir_fd: int | None = None, follow_symlinks: bool = True
    ) -> os.stat_result:
        metadata = os.stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        if os.path.samestat(metadata, exe.stat()):
            fields = list(metadata)
            fields[4] = 0  # Simulate the installed binary's root ownership.
            return os.stat_result(fields)
        return metadata

    monkeypatch.setattr(ssh_session, "file_stat", root_stat)

    def build(monitor_tick: int) -> None:
        _process(proc, 20, 1, 10, 0, "sshd: /usr/sbin/sshd -D [listener]")
        _process(proc, 30, 20, monitor_tick, 0, f"{program}: admin [priv]", exe)
        _process(proc, 40, 30, monitor_tick + 1, 1000, f"{program}: admin@pts/0", exe)
        _process(proc, 50, 40, 120, 1000, "-bash")
        _process(proc, 60, 50, 121, 1000, "sudo")
        _process(proc, 70, 60, 122, 0, "sudo")
        _process(proc, 80, 70, 123, 0, "lhm apply ssh-hardening confirm")

    return build


def test_fresh_stock_transport_through_sudo(transport: Callable[[int], None]) -> None:
    transport(101)
    ssh_session.require_fresh_ssh(_BOOT, 100, account=_ACCOUNT)


@pytest.mark.parametrize("monitor_tick", [99, 100])
def test_new_channel_on_same_transport_is_not_fresh(
    transport: Callable[[int], None], monitor_tick: int
) -> None:
    transport(monitor_tick)
    with pytest.raises(ssh_session.SshSessionError, match="strictly after the cutoff"):
        ssh_session.require_fresh_ssh(_BOOT, 100, account=_ACCOUNT)


def test_fresh_looking_transport_from_another_boot_is_rejected(
    transport: Callable[[int], None],
) -> None:
    transport(101)
    with pytest.raises(ssh_session.SshSessionError, match="boot ID changed"):
        ssh_session.require_fresh_ssh("e76c29bb-2b2c-4593-8b77-42e47e735501", 100, account=_ACCOUNT)


@pytest.mark.parametrize(
    ("pid", "uids"), [(30, "1000\t0\t0\t0"), (30, "0\t1000\t0\t0"), (40, "1001\t1001\t1001\t1001")]
)
def test_monitor_must_be_root_and_worker_must_match_account(
    proc: Path, transport: Callable[[int], None], pid: int, uids: str
) -> None:
    transport(101)
    (proc / str(pid) / "status").write_text(f"Uid:\t{uids}\n")
    with pytest.raises(ssh_session.SshSessionError, match="identity could not be verified"):
        ssh_session.require_fresh_ssh(_BOOT, 100, account=_ACCOUNT)


@pytest.mark.parametrize("pid", [30, 40])
def test_correct_title_does_not_make_a_different_binary_trusted(
    proc: Path, transport: Callable[[int], None], pid: int
) -> None:
    transport(101)
    exe = proc / str(pid) / "exe"
    impostor = exe.resolve().parent / "impostor" / exe.resolve().name
    impostor.parent.mkdir()
    impostor.touch(mode=0o755)
    exe.unlink()
    exe.symlink_to(impostor)
    with pytest.raises(ssh_session.SshSessionError, match="identity could not be verified"):
        ssh_session.require_fresh_ssh(_BOOT, 100, account=_ACCOUNT)


def test_group_writable_packaged_path_is_not_trusted(
    proc: Path, transport: Callable[[int], None]
) -> None:
    transport(101)
    (proc / "30/exe").resolve().chmod(0o775)
    with pytest.raises(ssh_session.SshSessionError, match="identity could not be verified"):
        ssh_session.require_fresh_ssh(_BOOT, 100, account=_ACCOUNT)


@pytest.mark.parametrize("parent", [1, 20])
def test_detached_or_only_listener_never_confirms(
    proc: Path, transport: Callable[[int], None], parent: int
) -> None:
    transport(101)
    _write_stat(proc, 20, 1, 101)  # Even a new listener is not a transport.
    _write_stat(proc, 50, parent, 120)
    with pytest.raises(ssh_session.SshSessionError, match="no supported SSH transport"):
        ssh_session.require_fresh_ssh(_BOOT, 100, account=_ACCOUNT)


@pytest.mark.parametrize(("parent", "tick"), [(1, 120), (40, 121)])
def test_parent_or_pid_start_change_during_read_is_rejected(
    proc: Path,
    transport: Callable[[int], None],
    monkeypatch: pytest.MonkeyPatch,
    parent: int,
    tick: int,
) -> None:
    transport(101)
    file_stat = ssh_session.file_stat

    def racing_stat(
        path: str | Path, *, dir_fd: int | None = None, follow_symlinks: bool = True
    ) -> os.stat_result:
        if path == "exe":
            _write_stat(proc, 50, parent, tick)
        return file_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(ssh_session, "file_stat", racing_stat)
    with pytest.raises(ssh_session.SshSessionError, match="SSH ancestry changed"):
        ssh_session.require_fresh_ssh(_BOOT, 100, account=_ACCOUNT)


_TCP = (
    "ESTAB 0 0 192.0.2.10:22 198.51.100.10:40123 ino:100 sk:80\n"
    "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* ino:200 sk:81\n"
)
_OWNERS = 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=20,fd=5))\n'


@pytest.fixture
def ssh_firewall(
    proc: Path, transport: Callable[[int], None], monkeypatch: pytest.MonkeyPatch
) -> FakeExec:
    transport(101)
    monkeypatch.setattr(firewall_ssh, "getuid", lambda: 0)
    monkeypatch.setattr(firewall_ssh, "geteuid", lambda: 0)
    monkeypatch.setattr(firewall_ssh, "_tty", lambda: (42, 1))
    for key, value in {"SUDO_USER": "admin", "SUDO_UID": "1000", "SUDO_GID": "1000"}.items():
        monkeypatch.setenv(key, value)
    for var in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"):
        monkeypatch.delenv(var, raising=False)
    _write_stat(proc, 50, 40, 120, sid=50, tty=101)
    _write_stat(proc, 60, 50, 121, sid=50, tty=101)
    sshd = (proc / "30/exe").resolve()
    monkeypatch.setitem(ssh_session._SSHD, "sshd", sshd)
    (proc / "20/exe").symlink_to(sshd)
    # Model both sudo's original tty and its separate PTY monitor, without running sudo.
    monkeypatch.setattr(ssh_session, "_SUDO", sshd)
    for sudo in ("60", "70"):
        (proc / sudo / "exe").symlink_to(sshd)
    (proc / "1/ns").mkdir(parents=True)
    netns = proc / "1/ns/net"
    netns.touch()
    for pid in (20, 30, 40, 50, 60, 70, 80):
        (proc / str(pid) / "ns").mkdir()
        (proc / str(pid) / "ns/net").symlink_to(netns)
    for pid, fd, inode in ((20, 5, 200), (30, 4, 100), (40, 3, 100)):
        path = proc / str(pid) / "fd" / str(fd)
        path.parent.mkdir()
        path.symlink_to(f"socket:[{inode}]")
    return FakeExec(
        [
            ("/usr/bin/getent passwd admin", 0, "admin:x:1000:1000::/home/admin:/bin/sh\n", ""),
            ("systemctl is-active ssh.socket", 4, "inactive\n", ""),
            ("systemctl is-active sshd.socket", 4, "inactive\n", ""),
            ("/usr/bin/ss -Hntlp", 0, _OWNERS, ""),
            ("/usr/bin/ss -Hntae", 0, _TCP, ""),
            (
                "ip -j address show",
                0,
                '[{"ifname":"eth0","addr_info":'
                '[{"family":"inet","local":"192.0.2.10","prefixlen":24}]}]',
                "",
            ),
        ]
    )


def test_firewall_session_captures_live_transport_without_ssh_env(ssh_firewall: FakeExec) -> None:
    runner = Runner(exec_fn=ssh_firewall)
    evidence = firewall_ssh.capture(runner)
    assert ssh_firewall.calls == [
        ["/usr/bin/getent", "passwd", "admin"],
        ["systemctl", "is-active", "ssh.socket"],
        ["systemctl", "is-active", "sshd.socket"],
        ["/usr/bin/ss", "-Hntlp"],
        ["/usr/bin/ss", "-Hntae"],
        ["ip", "-j", "address", "show"],
    ]
    assert evidence.account == _ACCOUNT and evidence.ports == [22]
    assert evidence.transport[0] == 100
    firewall_ssh.recheck(runner, evidence)
    ssh_firewall.responses.insert(0, ("/usr/bin/ss -Hntae", 0, _TCP.replace("sk:81", "sk:82"), ""))
    with pytest.raises(ssh_session.SshSessionError, match="listener evidence changed"):
        firewall_ssh.recheck(runner, evidence)


@pytest.mark.parametrize(
    ("drift", "message"),
    [
        ("none", ""),
        ("boot", "boot ID changed"),
        ("ancestor", "SSH ancestry changed"),
        ("socket", "SSH transport changed during verification"),
        ("sudo", "run lhm directly with sudo"),
    ],
)
def test_capture_rechecks_pinned_transport_and_closes_fds(
    proc: Path, ssh_firewall: FakeExec, drift: str, message: str
) -> None:
    if drift == "sudo":
        (proc / "70/exe").unlink()
        (proc / "70/exe").touch()

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        result = ssh_firewall(cmd, timeout)
        if cmd == ["ip", "-j", "address", "show"]:
            if drift == "boot":
                (proc / "sys/kernel/random/boot_id").write_text(_BOOT.replace("d", "a"))
            elif drift == "ancestor":
                _write_stat(proc, 60, 1, 121, sid=50, tty=101)
            elif drift == "socket":
                (proc / "40/fd/3").unlink()
        return result

    runner = Runner(exec_fn=execute)
    before = set(os.listdir("/proc/self/fd"))
    if message:
        with pytest.raises(ssh_session.SshSessionError, match=message):
            firewall_ssh.capture(runner)
    else:
        assert firewall_ssh.capture(runner).boot == _BOOT
    assert set(os.listdir("/proc/self/fd")) == before


@pytest.mark.parametrize("port", [4444, 22345])
def test_unrelated_root_ssh_session_forward_is_not_an_allowed_ssh_port(
    proc: Path, ssh_firewall: FakeExec, port: int
) -> None:
    daemon = (proc / "20/exe").resolve()
    _process(proc, 90, 20, 105, 0, "sshd: root@pts/2", daemon)
    (proc / "90/ns").mkdir()
    (proc / "90/ns/net").symlink_to(proc / "1/ns/net")
    (proc / "90/fd").mkdir()
    (proc / "90/fd/8").symlink_to("socket:[300]")
    ssh_firewall.responses[:0] = [
        (
            "/usr/bin/ss -Hntlp",
            0,
            _OWNERS + f'LISTEN 0 128 0.0.0.0:{port} 0.0.0.0:* users:(("sshd",pid=90,fd=8))\n',
            "",
        ),
        ("/usr/bin/ss -Hntae", 0, _TCP + f"LISTEN 0 128 0.0.0.0:{port} *:* ino:300 sk:82\n", ""),
    ]
    runner = Runner(exec_fn=ssh_firewall)
    if port == 22345:
        with pytest.raises(ssh_session.SshSessionError, match="ambiguous TCP listener"):
            firewall_ssh.capture(runner)
    else:
        assert firewall_ssh.capture(runner).ports == [22]


@pytest.mark.parametrize(
    ("case", "message"),
    [
        ("ssh-env", "SSH_CONNECTION disagrees"),
        ("uid", "does not match its passwd record"),
        ("gid", "does not match its passwd record"),
        ("worker-exe", "identity could not be verified"),
        ("sudo-exe", "run lhm directly with sudo"),
        ("no-pty", "did not allocate a controlling terminal"),
        ("netns", "not in the system network namespace"),
        ("disconnected", "transport is disconnected"),
        ("listener", "does not match a unique live SSH listener"),
        ("duplicate-listener", "does not match a unique live SSH listener"),
        ("forwarding", "TCP forwarding is ambiguous"),
        ("local-peer", "forwarding is ambiguous"),
        ("unknown-interfaces", "forwarding is ambiguous"),
    ],
)
def test_firewall_session_rejects_unverifiable_evidence(
    proc: Path, ssh_firewall: FakeExec, monkeypatch: pytest.MonkeyPatch, case: str, message: str
) -> None:
    tcp = _TCP
    if case == "ssh-env":
        monkeypatch.setenv("SSH_CONNECTION", "198.51.100.10 40123 192.0.2.10 22345")
    elif case in {"uid", "gid"}:
        monkeypatch.setenv(f"SUDO_{case.upper()}", "1001")
    elif case.endswith("-exe"):
        fake = proc / "impostor"
        fake.touch()
        exe = proc / ("40/exe" if case == "worker-exe" else "70/exe")
        exe.unlink()
        exe.symlink_to(fake)
    elif case == "no-pty":
        _write_stat(proc, 50, 40, 120, sid=50)
    elif case == "netns":
        (proc / "80/ns/net").unlink()
        (proc / "80/ns/net").touch()
    elif case == "disconnected":
        tcp = _TCP.replace("ESTAB", "CLOSE-WAIT")
    elif case == "listener":
        tcp = _TCP.replace("0.0.0.0:22", "0.0.0.0:22345")
    elif case == "duplicate-listener":
        tcp += "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* ino:300 sk:82\n"
    elif case == "forwarding":
        (proc / "40/fd/9").symlink_to("socket:[300]")
        tcp += "ESTAB 0 0 192.0.2.10:44567 203.0.113.10:22 ino:300 sk:82\n"
    elif case == "local-peer":
        tcp = _TCP.replace("198.51.100.10", "192.0.2.10")
    elif case == "unknown-interfaces":
        ssh_firewall.responses.insert(0, ("ip -j address show", 1, "", "failed"))
    ssh_firewall.responses.insert(0, ("/usr/bin/ss -Hntae", 0, tcp, ""))
    with pytest.raises(ssh_session.SshSessionError, match=message):
        firewall_ssh.capture(Runner(exec_fn=ssh_firewall))


def test_firewall_session_accepts_proven_systemd_socket_binding(
    proc: Path, ssh_firewall: FakeExec
) -> None:
    _write_stat(proc, 1, 0, 1)
    (proc / "1/status").write_text("Uid:\t0\t0\t0\t0\n")
    (proc / "1/fd").mkdir()
    (proc / "1/fd/5").symlink_to("socket:[200]")
    ssh_firewall.responses[:0] = [
        ("systemctl is-active ssh.socket", 0, "active\n", ""),
        ("systemctl show --property=Listen --value ssh.socket", 0, "0.0.0.0:22 (Stream)\n", ""),
        (
            "systemctl show --property=BindToDevice --property=BindIPv6Only ssh.socket",
            0,
            "BindToDevice=\nBindIPv6Only=default\n",
            "",
        ),
        ("/usr/bin/ss -Hntlp", 0, _OWNERS.replace('sshd",pid=20', 'systemd",pid=1'), ""),
    ]
    assert firewall_ssh.capture(Runner(exec_fn=ssh_firewall)).ports == [22]


def test_firewall_session_rejects_background_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    terminal = SimpleNamespace(fileno=lambda: 0, isatty=lambda: True)
    monkeypatch.setattr(firewall_ssh, "sys", SimpleNamespace(stdin=terminal, stdout=terminal))
    monkeypatch.setattr(os, "ttyname", lambda fd: "/dev/pts/9")
    monkeypatch.setattr(os, "tcgetpgrp", lambda fd: os.getpgrp() + 1)
    with pytest.raises(ssh_session.SshSessionError, match="foreground terminal"):
        firewall_ssh.capture(Runner(exec_fn=FakeExec()))
