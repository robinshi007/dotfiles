"""Local Linux evidence for standalone firewall changes over OpenSSH."""

import os
import re
import sys
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_interface
from os import geteuid, getuid
from pathlib import Path
from stat import S_ISREG

from lhm.core import checks, network, userkeys
from lhm.core.runner import Runner
from lhm.modules import ssh, ssh_auth
from lhm.modules import ssh_session as session

_SUDO = Path("/usr/bin/sudo")
_SS = "/usr/bin/ss"
_OWNER = re.compile(r'\("([^"]+)",pid=([1-9][0-9]*),fd=([0-9]+)\)')
_SOCKET = re.compile(r"socket:\[([1-9][0-9]*)\]")
type Address = IPv4Address | IPv6Address
type Endpoint = tuple[Address, int]
type Identity = tuple[int, int]


@dataclass(frozen=True)
class _Listener:
    address: str
    port: int
    inode: int
    cookie: str
    owner: int


@dataclass(frozen=True)
class Evidence:
    boot: str
    account: userkeys.Account
    ancestry: tuple[tuple[int, int], ...]
    tty: Identity
    netns: Identity
    transport: tuple[int, str, Endpoint, Endpoint]
    listeners: frozenset[_Listener]

    @property
    def ports(self) -> list[int]:
        return sorted({listener.port for listener in self.listeners})


def _identity(info: os.stat_result) -> Identity:
    return info.st_dev, info.st_ino


def foreground_terminal() -> Identity:
    """The plan, prompt and response must use the same controlling terminal."""
    try:
        if sys.stdin.isatty() and sys.stdout.isatty():
            input_fd, output_fd = sys.stdin.fileno(), sys.stdout.fileno()
            terminal = os.fstat(input_fd)
            foreground = os.tcgetpgrp(input_fd) == os.tcgetpgrp(output_fd) == os.getpgrp()
            if foreground and os.path.samestat(terminal, os.fstat(output_fd)):
                return _identity(terminal)
    except (OSError, ValueError):
        pass
    raise session.SshSessionError(
        "the firewall plan, prompt and response require the same foreground terminal"
    )


def require_terminal(expected: Identity) -> None:
    if foreground_terminal() != expected:
        raise session.SshSessionError("the foreground terminal changed")


def _tty() -> Identity:
    if not re.fullmatch(r"/dev/pts/[0-9]+", os.ttyname(sys.stdin.fileno())):
        raise ValueError("a foreground SSH terminal is required")
    return foreground_terminal()


def _controlling_tty(proc: session._Process) -> tuple[int, int]:
    fields = session._read(proc.fd, "stat", 4096).rpartition(b") ")[2].split()
    return int(fields[3]), int(fields[4])


def _socket_fds(proc: session._Process) -> set[int]:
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
    info = session.file_stat(path, follow_symlinks=False)
    return (
        S_ISREG(info.st_mode)
        and info.st_uid == 0
        and not info.st_mode & 0o022
        and os.path.samestat(info, proc_exe)
    )


def _bound_sockets(runner: Runner) -> set[checks.SshEndpoint]:
    endpoints: set[checks.SshEndpoint] = set()
    for unit in ("ssh.socket", "sshd.socket"):
        result = runner.run(["systemctl", "is-active", unit], check=False, timeout=5)
        state = result.stdout.strip()
        if not result.stderr and (result.returncode, state) in {
            (3, "inactive"),
            (3, "failed"),
            (4, "inactive"),
        }:
            continue
        active = None
        if result.ok and not result.stderr and state == "active":
            active = checks.socket_listen_endpoints(runner, unit)
        if state != "active" or not active:
            raise ValueError("SSH socket activation state or live bindings are unknown")
        endpoints.update(active)
    return endpoints


def _endpoint(text: str) -> Endpoint:
    host, _, port = text.rpartition(":")
    if "%" in host or not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ValueError("unsupported SSH TCP endpoint")
    return ip_address(host.removeprefix("[").removesuffix("]")), int(port)


def _unmap(address: Address) -> Address:
    return address.ipv4_mapped or address if isinstance(address, IPv6Address) else address


def _listener_owner(name: str, pid: int, fd: str, inode: int, netns: Identity) -> bool:
    path = session._PROC / str(pid)
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        proc = session._Process.read(directory, pid)
        if not session._uid(directory, 0):
            return False
        if name != "systemd":
            title = session._read(directory, "cmdline", 4096).partition(b"\0")[0]
            if not re.fullmatch(rb"sshd: .+ \[listener\](?: .+)?", title) or not _trusted_binary(
                session._SSHD["sshd"], session.file_stat("exe", dir_fd=directory)
            ):
                return False
        if os.readlink(f"fd/{fd}", dir_fd=directory) != f"socket:[{inode}]":
            return False
        if (
            _identity(session.file_stat("ns/net", dir_fd=directory)) != netns
            or session._Process.read(directory, pid) != proc
        ):
            raise ValueError("SSH listener owner changed or is in another network namespace")
        return True
    finally:
        os.close(directory)


def _matches(bound: str, local: Address) -> bool:
    if bound == "*":
        return True  # ss renders IPv6 dual-stack wildcard as '*', IPv6-only as '[::]'.
    address = ip_address(bound)
    return address.version == local.version and (address == local or address.is_unspecified)


def _owners(runner: Runner) -> dict[str, set[tuple[str, int, str]]]:
    result = runner.run([_SS, "-Hntlp"], check=False, timeout=5)
    if not result.ok or result.stderr:
        raise ValueError("live TCP listener ownership is unavailable")
    owners: dict[str, set[tuple[str, int, str]]] = {}
    for row in result.stdout.splitlines():
        fields = row.split(maxsplit=5)
        if len(fields) < 5 or fields[0] != "LISTEN":
            raise ValueError("invalid live TCP listener ownership")
        if len(fields) == 6:
            owners.setdefault(fields[3], set()).update(
                (name, int(pid), fd) for name, pid, fd in _OWNER.findall(fields[5])
            )
    return owners


def _live(
    runner: Runner, monitor: session._Process, worker: session._Process, netns: Identity
) -> tuple[tuple[int, str, Endpoint, Endpoint], frozenset[_Listener]]:
    activated = _bound_sockets(runner)
    monitor_sockets, worker_sockets = _socket_fds(monitor), _socket_fds(worker)
    shared_sockets = monitor_sockets & worker_sockets
    session_sockets = monitor_sockets | worker_sockets
    owners = _owners(runner)
    # Do not parse process-controlled comm strings in the kernel socket snapshot.
    result = runner.run([_SS, "-Hntae"], check=False, timeout=5)
    if not result.ok or result.stderr:
        raise ValueError("live TCP socket evidence is unavailable")
    transports: list[tuple[int, str, Endpoint, Endpoint]] = []
    listeners: set[_Listener] = set()
    bindings: dict[checks.SshEndpoint, int] = {}
    all_bindings: list[tuple[str, int, int]] = []
    for row in result.stdout.splitlines():
        fields = row.split(maxsplit=5)
        if len(fields) != 6:
            raise ValueError("invalid live TCP socket evidence")
        state, _, _, local, peer, details = fields
        ino = re.search(r"\bino:([0-9]+)\b", details)
        cookie = re.search(r"\bsk:([0-9a-f]+)\b", details)
        if not ino or not cookie:
            raise ValueError("incomplete live TCP socket evidence")
        inode = int(ino[1])
        if inode in session_sockets:
            if state != "ESTAB" or inode not in shared_sockets:
                raise ValueError("SSH transport is disconnected or TCP forwarding is ambiguous")
            transports.append((inode, cookie[1], _endpoint(local), _endpoint(peer)))
        if state != "LISTEN":
            continue
        host, _, port_text = local.rpartition(":")
        if not re.fullmatch(r"[0-9]{1,5}", port_text) or not 1 <= int(port_text) <= 65535:
            raise ValueError("invalid live TCP listener port")
        port = int(port_text)
        # Preserve a scope here so it cannot be mistaken for a verified listener.
        address = host if host == "*" or "%" in host else str(_endpoint(local)[0])
        bind = (address, port)
        all_bindings.append((address, port, inode))
        for name, pid, fd in owners.get(local, ()):
            daemon = name == "sshd" and pid == monitor.parent and pid > 1
            socket_unit = name == "systemd" and pid == 1 and bind in activated
            if not daemon and not socket_unit:
                continue
            if not _listener_owner(name, pid, fd, inode, netns):
                continue
            if "%" in address:
                raise ValueError("scoped SSH listeners are unsupported")
            listeners.add(_Listener(address, port, inode, cookie[1], pid))
            if socket_unit and bindings.setdefault(bind, inode) != inode:
                raise ValueError("ambiguous PID 1 SSH socket binding")
    if len(transports) != 1 or bindings.keys() != activated:
        raise ValueError(
            "no unique authenticated TCP transport or incomplete SSH listener evidence"
        )
    transport = transports[0]
    _, _, (local_ip, local_port), (peer_ip, peer_port) = transport
    local_ip, peer_ip = _unmap(local_ip), _unmap(peer_ip)
    interfaces = network._interfaces(runner)
    assigned = {
        _unmap(ip_interface(address).ip)
        for interface in interfaces or ()
        for address in [*interface["ipv4"], *interface["ipv6"]]
    }
    if (
        local_ip not in assigned
        or peer_ip in assigned
        or any(
            ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified
            for ip in (local_ip, peer_ip)
        )
    ):
        raise ValueError("SSH endpoints are not verifiably nonlocal; forwarding is ambiguous")
    matches = [
        address
        for address, port, _ in all_bindings
        if port == local_port and ("%" in address or _matches(address, local_ip))
    ]
    if len(matches) != 1 or not any(
        (listener.address, listener.port) == (matches[0], local_port) for listener in listeners
    ):
        raise ValueError("SSH transport endpoint does not match a unique live SSH listener")
    # UFW's allow rules are port-wide, even when the verified listener is address-bound.
    protected = {listener.port for listener in listeners} | {ssh.DEFAULT_PORT}
    trusted_inodes = {listener.inode for listener in listeners}
    if any(port in protected and inode not in trusted_inodes for _, port, inode in all_bindings):
        raise ValueError("ambiguous TCP listener on a protected SSH port")
    connection = os.environ.get("SSH_CONNECTION")
    if connection is not None:
        parsed = ssh_auth.parse_ssh_connection(connection)
        if parsed is None or (
            _unmap(ip_address(parsed[0])),
            parsed[1],
            _unmap(ip_address(parsed[2])),
            parsed[3],
        ) != (peer_ip, peer_port, local_ip, local_port):
            raise ValueError("SSH_CONNECTION disagrees with the authenticated TCP transport")
    if _socket_fds(monitor) != monitor_sockets or _socket_fds(worker) != worker_sockets:
        raise ValueError("SSH transport changed during verification")
    return transport, frozenset(listeners)


def capture(runner: Runner) -> Evidence:
    """Require real non-root SSH ancestry, ordinary sudo, TTY and live local TCP."""
    try:
        tty = _tty()
        if getuid() != 0 or geteuid() != 0:
            raise ValueError("run lhm directly with sudo from an interactive SSH login")
        account = ssh._sudo_invoker(runner, operation="firewall changes")
        if account is None:
            raise ValueError("a non-root sudo invoker is required")
        boot = session._boot_id()
        with session._ancestry(boot, account) as chain:
            if len(chain) < 5 or not _trusted_binary(
                _SUDO, session.file_stat("exe", dir_fd=chain[1].fd)
            ):
                raise ValueError("run lhm directly with sudo from an interactive SSH login")
            monitor, worker, login = chain[-1], chain[-2], chain[-3]
            # An SSH exec without a PTY also calls setsid(), but has no controlling tty.
            login_tty = _controlling_tty(login)
            if (
                login_tty[0] != login.pid
                or login_tty[1] == 0
                or not any(
                    _controlling_tty(proc) == login_tty
                    and _trusted_binary(_SUDO, session.file_stat("exe", dir_fd=proc.fd))
                    for proc in chain[1:-2]
                )
            ):
                raise ValueError("the OpenSSH login did not allocate a controlling terminal")
            netns = _identity((session._PROC / "1/ns/net").stat())
            if any(
                _identity(session.file_stat("ns/net", dir_fd=proc.fd)) != netns for proc in chain
            ):
                raise ValueError("SSH and firewall are not in the system network namespace")
            transport, listeners = _live(runner, monitor, worker, netns)
            if _tty() != tty:
                raise ValueError("foreground SSH terminal changed")
            return Evidence(
                boot,
                account,
                tuple((proc.pid, proc.tick) for proc in chain),
                tty,
                netns,
                transport,
                listeners,
            )
    except (OSError, ValueError, IndexError, ssh.SshError, userkeys.UserKeysError) as exc:
        raise session.SshSessionError(f"cannot verify a live SSH recovery path: {exc}") from exc


def recheck(runner: Runner, expected: Evidence) -> None:
    if capture(runner) != expected:
        raise session.SshSessionError("SSH transport, terminal or listener evidence changed")
