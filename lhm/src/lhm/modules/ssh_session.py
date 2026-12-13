"""Verify freshness of a stock OpenSSH transport, not its endpoint or auth factors."""

import os
import re
import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from os import stat as file_stat
from pathlib import Path
from stat import S_ISREG

from lhm.core.userkeys import Account

_PROC = Path("/proc")
_SUDO = Path("/usr/bin/sudo")
_SOCKET = re.compile(r"socket:\[([1-9][0-9]*)\]")
_BOOT_ID = re.compile(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_SSHD = {
    "sshd": Path("/usr/sbin/sshd"),
    "sshd-session": Path("/usr/lib/openssh/sshd-session"),
}
_MAX_DEPTH = 64


class SshSessionError(ValueError):
    """A fresh SSH transport could not be established from local evidence."""


def _boot_id() -> str:
    raw = (_PROC / "sys/kernel/random/boot_id").read_bytes().removesuffix(b"\n")
    if not _BOOT_ID.fullmatch(raw):
        raise ValueError("invalid Linux boot ID")
    return raw.decode("ascii")


def freshness_cutoff() -> tuple[str, int]:
    """Read Linux boot ID and the boottime clock in /proc/PID/stat units."""
    try:
        boot_id = _boot_id()
        hz = os.sysconf("SC_CLK_TCK")
        if hz <= 0:
            raise ValueError("invalid clock tick rate")
        return boot_id, time.clock_gettime_ns(time.CLOCK_BOOTTIME) * hz // 1_000_000_000
    except (OSError, ValueError) as exc:
        raise SshSessionError("cannot read Linux boot ID and boottime; check /proc") from exc


def _read(fd: int, name: str, limit: int) -> bytes:
    with os.fdopen(os.open(name, os.O_RDONLY, dir_fd=fd), "rb") as stream:
        return stream.read(limit)


@dataclass(frozen=True)
class _Process:
    fd: int
    pid: int
    parent: int
    tick: int

    @classmethod
    def read(cls, fd: int, pid: int) -> "_Process":
        # The comm field may contain spaces, newlines and closing parentheses.
        head, separator, tail = _read(fd, "stat", 4096).rpartition(b") ")
        fields = tail.split()
        if (
            not separator
            or not head.startswith(f"{pid} (".encode())
            or len(fields) < 20
            or fields[0] in {b"Z", b"X", b"x"}
        ):
            raise ValueError("invalid or exited process in SSH ancestry")
        return cls(fd, pid, int(fields[1]), int(fields[19]))


def _uid(fd: int, expected: int) -> bool:
    for line in _read(fd, "status", 4096).splitlines():
        name, _, value = line.partition(b":")
        if name == b"Uid":
            fields = value.split()
            return len(fields) == 4 and int(fields[0]) == int(fields[1]) == expected
    return False


def _require_pair(monitor: _Process, worker: _Process, executable: Path, uid: int) -> None:
    # OpenSSH 9.6 sshd.c and 10.0 sshd-session.c privsep_postauth: the monitor
    # forks a direct child that drops to the login UID and runs the session.
    reference = file_stat(executable, follow_symlinks=False)
    if not (
        S_ISREG(reference.st_mode)
        and reference.st_uid == 0
        and not reference.st_mode & 0o022
        and _uid(monitor.fd, 0)
        and _uid(worker.fd, uid)
        and os.path.samestat(file_stat("exe", dir_fd=monitor.fd), reference)
        and os.path.samestat(file_stat("exe", dir_fd=worker.fd), reference)
    ):
        raise ValueError("SSH monitor and account worker identity could not be verified")


@contextmanager
def _ancestry(
    boot_id: str, account: Account, *, cutoff_tick: int | None = None
) -> Iterator[list[_Process]]:
    if _boot_id() != boot_id:
        raise ValueError("invalid SSH freshness cutoff or boot ID changed")
    titles = {f"{name}: {account.name} [priv]".encode(): path for name, path in _SSHD.items()}
    title_limit = max(map(len, titles)) + 1
    pid = os.getpid()
    chain: list[_Process] = []
    with ExitStack() as fds:
        for _ in range(_MAX_DEPTH):
            if pid <= 1 or any(proc.pid == pid for proc in chain):
                break
            # Keep the proc directory open: relative reads never follow a reused PID.
            fd = os.open(_PROC / str(pid), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            fds.callback(os.close, fd)
            proc = _Process.read(fd, pid)
            if chain and proc.tick > chain[-1].tick:
                raise ValueError("SSH ancestry changed")
            title, separator, _ = _read(fd, "cmdline", title_limit).partition(b"\0")
            executable = titles.get(title) if separator else None
            if executable is not None:
                if not chain or (cutoff_tick is not None and proc.tick <= cutoff_tick):
                    raise ValueError("SSH transport did not start strictly after the cutoff")
                worker = chain[-1]
                _require_pair(proc, worker, executable, account.uid)
                chain.append(proc)
                yield chain
                if _read(fd, "cmdline", len(title) + 1) != title + b"\0":
                    raise ValueError("SSH ancestry changed")
                _require_pair(proc, worker, executable, account.uid)
                if any(_Process.read(item.fd, item.pid) != item for item in reversed(chain)):
                    raise ValueError("SSH ancestry changed")
                if _boot_id() != boot_id:
                    raise ValueError("boot ID changed")
                return
            chain.append(proc)
            pid = proc.parent
    raise ValueError("no supported SSH transport in process ancestry")


@dataclass(frozen=True)
class SudoTransport:
    """Process identities and live probes scoped to sudo_transport."""

    boot_id: str
    ancestry: tuple[tuple[int, int], ...]
    netns: tuple[int, int]
    socket_inodes: Callable[[], Iterator[set[int]]]
    owns_listener: Callable[[str, int, str, int], bool]


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _controlling_tty(proc: _Process) -> tuple[int, int]:
    fields = _read(proc.fd, "stat", 4096).rpartition(b") ")[2].split()
    return int(fields[3]), int(fields[4])


def _socket_fds(proc: _Process) -> set[int]:
    directory = os.open("fd", os.O_RDONLY | os.O_DIRECTORY, dir_fd=proc.fd)
    try:
        sockets = set()
        for name in os.listdir(directory):
            match = _SOCKET.fullmatch(os.readlink(name, dir_fd=directory))
            if match is not None:
                sockets.add(int(match[1]))
        return sockets
    finally:
        os.close(directory)


def _trusted_binary(path: Path, proc_exe: os.stat_result) -> bool:
    info = file_stat(path, follow_symlinks=False)
    return (
        S_ISREG(info.st_mode)
        and info.st_uid == 0
        and not info.st_mode & 0o022
        and os.path.samestat(info, proc_exe)
    )


def _listener_owner(name: str, pid: int, fd: str, inode: int, netns: tuple[int, int]) -> bool:
    directory = os.open(_PROC / str(pid), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        proc = _Process.read(directory, pid)
        if not _uid(directory, 0):
            return False
        if name != "systemd":
            title = _read(directory, "cmdline", 4096).partition(b"\0")[0]
            if not re.fullmatch(rb"sshd: .+ \[listener\](?: .+)?", title) or not _trusted_binary(
                _SSHD["sshd"], file_stat("exe", dir_fd=directory)
            ):
                return False
        if os.readlink(f"fd/{fd}", dir_fd=directory) != f"socket:[{inode}]":
            return False
        if (
            _identity(file_stat("ns/net", dir_fd=directory)) != netns
            or _Process.read(directory, pid) != proc
        ):
            raise ValueError("SSH listener owner changed or is in another network namespace")
        return True
    finally:
        os.close(directory)


@contextmanager
def sudo_transport(account: Account) -> Iterator[SudoTransport]:
    """Pin the sudo login ancestry until live evidence has been sampled and rechecked."""
    boot = _boot_id()
    with _ancestry(boot, account) as chain:
        if len(chain) < 5 or not _trusted_binary(_SUDO, file_stat("exe", dir_fd=chain[1].fd)):
            raise ValueError("run lhm directly with sudo from an interactive SSH login")
        monitor, worker, login = chain[-1], chain[-2], chain[-3]
        # An SSH exec without a PTY also calls setsid(), but has no controlling tty.
        login_tty = _controlling_tty(login)
        if (
            login_tty[0] != login.pid
            or login_tty[1] == 0
            or not any(
                _controlling_tty(proc) == login_tty
                and _trusted_binary(_SUDO, file_stat("exe", dir_fd=proc.fd))
                for proc in chain[1:-2]
            )
        ):
            raise ValueError("the OpenSSH login did not allocate a controlling terminal")
        netns = _identity((_PROC / "1/ns/net").stat())
        if any(_identity(file_stat("ns/net", dir_fd=proc.fd)) != netns for proc in chain):
            raise ValueError("SSH and firewall are not in the system network namespace")

        def socket_inodes() -> Iterator[set[int]]:
            for proc in (monitor, worker):
                if not active:
                    raise ValueError("SSH transport verification ended")
                yield _socket_fds(proc)

        def owns_listener(name: str, pid: int, fd: str, inode: int) -> bool:
            if not active:
                raise ValueError("SSH transport verification ended")
            if name == "systemd":
                if pid != 1:
                    return False
            elif name != "sshd" or pid != monitor.parent or pid <= 1:
                return False
            return _listener_owner(name, pid, fd, inode, netns)

        active = True
        try:
            yield SudoTransport(
                boot,
                tuple((proc.pid, proc.tick) for proc in chain),
                netns,
                socket_inodes,
                owns_listener,
            )
        finally:
            active = False


def require_fresh_ssh(boot_id: str, cutoff_tick: int, *, account: Account) -> None:
    """Require a provably newer privileged monitor in this command's ancestry."""
    try:
        if type(cutoff_tick) is not int or cutoff_tick < 0:
            raise ValueError("invalid SSH freshness cutoff or boot ID changed")
        with _ancestry(boot_id, account, cutoff_tick=cutoff_tick):
            pass
    except (OSError, ValueError) as exc:
        raise SshSessionError(
            f"cannot verify a fresh SSH transport ({exc}); retry from a new SSH login "
            f"as {account.name} with -o ControlPath=none, or allow rollback"
        ) from exc
