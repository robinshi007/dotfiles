r"""Apply-only health checks for a directly listening systemd service.

For my-app.service, provision /etc/lhm/app-service/my-app.probe as root with:
    {"port":8080,"path":"/healthz","expected_body":"ok\n"}
The UTF-8 JSON file has exactly those keys, no credentials or commands. Every
directory and the single-link file must be root-owned and not group/world writable.
The operator must designate a side-effect-free, unauthenticated GET path with a
fixed non-secret response. V1 requires a listener on 127.0.0.1 directly owned by
MainPID, which must also accept the socket before any request bytes are sent.
The endpoint is plain HTTP and must close the connection after the exact 200
response (no chunking/compression). Limits: 4 KiB config, 256-character path,
8 KiB response header, 512-byte ASCII body and one 3-second probe deadline.
Wildcard/public TCP listeners on the selected port or owned by MainPID block
the probe. This is local application evidence only, not a remote reachability
check or an inventory of listeners owned by other processes.

Capture the config with load_probe(stem); pass it to probe() before deployment
and then pass the successful result as previous= to probe() after restart.
Each probe requires expected_process=(MainPID, InvocationID), from an
independent systemd snapshot of the process being checked. After restart only,
the same verified invocation may briefly wait for the configured listener.
For a planned identity change, pass expected_ids=(uid, gid) as a tuple of two
nonnegative integers; all UID/GID slots must match, with no supplementary
groups other than the primary GID itself if present.
Report HealthError as a blocker or failed verification. Query must not call probe().
"""

import hashlib
import ipaddress
import json
import os
import re
import socket
import stat
import sys
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path
from time import monotonic, sleep

from lhm.core import fs_trust
from lhm.core.mutations import mutations_allowed
from lhm.core.runner import Runner

_ROOT_UID = 0
_CONFIG_DIRS = ("etc", "lhm", "app-service")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
_MAX_CONFIG = 4096
_MAX_HEADER = 8192
_MAX_BODY = 512
_MAX_TCP_TABLE = 4 * 1024 * 1024
_MAX_PROC_RECORD = 16 * 1024
_MAX_FDS = 8192
_TIMEOUT = 3.0
_READINESS_INTERVAL = 0.05
_LOOPBACK = ipaddress.IPv4Address("127.0.0.1")
_PROC = Path("/proc")
_FIELDS = "Id,LoadState,ActiveState,SubState,MainPID,InvocationID"
_STEM = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,248}")
_PATH = re.compile(r"/(?:[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*/?)?")
_NUMBER = re.compile(r"[0-9]{1,20}")
_HEADER = re.compile(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]+):([\x09\x20-\x7e]*)")


class HealthError(ValueError):
    """Health evidence is missing, unsupported, untrusted, or unhealthy."""


class _ListenerNotReady(HealthError):
    """The configured port has no TCP listener yet."""


@dataclass(frozen=True)
class ProbeConfig:
    stem: str
    port: int
    path: str = field(repr=False)
    expected_body: str = field(repr=False)
    evidence: str = field(default="", compare=False, repr=False)

    def __post_init__(self) -> None:
        _validate_stem(self.stem)
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise HealthError("application probe port must be an integer from 1 to 65535")
        if (
            not isinstance(self.path, str)
            or len(self.path) > 256
            or not _PATH.fullmatch(self.path)
            or {".", ".."} & set(self.path.split("/"))
        ):
            raise HealthError("application probe requires a literal local path without a query")
        if (
            not isinstance(self.expected_body, str)
            or not 1 <= len(self.expected_body) <= _MAX_BODY
            or not re.fullmatch(r"[\x20-\x7e\n]+", self.expected_body)
        ):
            raise HealthError("application probe body must be a short, fixed ASCII response")

    @property
    def unit(self) -> str:
        return f"{self.stem}.service"


@dataclass(frozen=True)
class ProcessIdentity:
    invocation_id: str
    pid: int
    start_ticks: int
    pgrp: int
    uids: tuple[int, ...]
    gids: tuple[int, ...]
    groups: tuple[int, ...]


@dataclass(frozen=True)
class ProbeResult:
    config: ProbeConfig
    process: ProcessIdentity


def _validate_stem(stem: str) -> None:
    if not isinstance(stem, str) or not _STEM.fullmatch(stem):
        raise HealthError("application probe requires a literal service stem")


def _open_root() -> int:
    return os.open("/", _DIR_FLAGS)


def _trusted_file(info: os.stat_result) -> bool:
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == _ROOT_UID
        and not info.st_mode & 0o022
        and info.st_nlink == 1
    )


def _read_config(name: str) -> tuple[bytes, str]:
    def check_dir(depth: int, info: os.stat_result) -> None:
        if info.st_uid != _ROOT_UID or info.st_mode & 0o022:
            raise HealthError("untrusted application probe directory")

    def check_file(info: os.stat_result) -> None:
        if not _trusted_file(info) or info.st_size > _MAX_CONFIG:
            raise HealthError("untrusted or oversized application probe file")

    with ExitStack() as stack:
        root = _open_root()
        stack.callback(os.close, root)
        parent, _ = stack.enter_context(fs_trust.open_dir(root, _CONFIG_DIRS, check=check_dir))
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        check_file(named)
        try:
            fd, before = stack.enter_context(fs_trust.open_regular(parent, name, check=check_file))
        except fs_trust.UnsafeEntryError as exc:
            raise HealthError("untrusted application probe file changed while opening") from exc
        with os.fdopen(fd, "rb", closefd=False) as stream:
            if not os.path.samestat(named, before) or named.st_ctime_ns != before.st_ctime_ns:
                raise HealthError("application probe file changed while opening")
            data = stream.read(_MAX_CONFIG + 1)
            after = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if (
                len(data) > _MAX_CONFIG
                or not os.path.samestat(before, after)
                or before.st_ctime_ns != after.st_ctime_ns
            ):
                raise HealthError("application probe file changed while reading")
            digest = hashlib.sha256()
            digest.update(repr((before.st_dev, before.st_ino, before.st_ctime_ns)).encode())
            digest.update(data)
            return data, digest.hexdigest()


def _unique_json(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise HealthError("duplicate keys in application probe file")
    return result


def load_probe(stem: str) -> ProbeConfig:
    """Read one pinned, root-owned configuration; never contact the application."""
    _validate_stem(stem)
    try:
        data, evidence = _read_config(f"{stem}.probe")
    except FileNotFoundError:
        raise HealthError("application probe file is missing") from None
    except OSError:
        raise HealthError("could not open trusted application probe file") from None
    try:
        config = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_json)
    except HealthError:
        raise
    except (ValueError, RecursionError):
        raise HealthError("invalid application probe JSON") from None
    if not isinstance(config, dict) or config.keys() != {"port", "path", "expected_body"}:
        raise HealthError("application probe requires exactly port, path and expected_body")
    return ProbeConfig(stem=stem, evidence=evidence, **config)


def _read_proc(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise HealthError("application probe process evidence exceeded the size limit")
    return data


def _numbers(value: bytes) -> tuple[int, ...]:
    words = value.decode("ascii").split()
    if not all(_NUMBER.fullmatch(word) for word in words):
        raise HealthError("invalid application process credentials")
    return tuple(map(int, words))


def _process(runner: Runner, unit: str, *, timeout: float = _TIMEOUT) -> ProcessIdentity:
    result = runner.run(
        ["/usr/bin/systemctl", "show", f"--property={_FIELDS}", "--", unit],
        check=False,
        timeout=timeout,
    )
    rows = [line.split("=", 1) for line in result.stdout.splitlines() if "=" in line]
    props = dict(rows)
    raw_pid = props.get("MainPID", "")
    invocation = props.get("InvocationID", "")
    if (
        not result.ok
        or len(rows) != len(props)
        or props.keys() != set(_FIELDS.split(","))
        or props["Id"] != unit
        or props["LoadState"] != "loaded"
        or props["ActiveState"] != "active"
        or props["SubState"] != "running"
        or not re.fullmatch(r"[1-9][0-9]{0,9}", raw_pid)
        or int(raw_pid) <= 1
        or not re.fullmatch(r"[a-f0-9]{32}", invocation)
        or invocation == "0" * 32
    ):
        raise HealthError("application unit has no stable active MainPID")
    pid = int(raw_pid)
    proc = _PROC / raw_pid
    if not os.path.samestat((proc / "ns/net").stat(), (_PROC / "self/ns/net").stat()):
        raise HealthError("application MainPID is not in the caller's network namespace")
    raw_stat = _read_proc(proc / "stat", _MAX_PROC_RECORD)
    fields = raw_stat.rpartition(b") ")[2].split()
    if len(fields) < 20 or fields[0] in {b"X", b"x", b"Z"}:
        raise HealthError("application MainPID is not a live process")
    pgrp, start = (*_numbers(fields[2]), *_numbers(fields[19]))
    status = dict(
        line.split(b":", 1)
        for line in _read_proc(proc / "status", _MAX_PROC_RECORD).splitlines()
        if b":" in line
    )
    uids, gids, groups = (_numbers(status[key]) for key in (b"Uid", b"Gid", b"Groups"))
    if len(uids) != 4 or len(gids) != 4 or pgrp <= 0 or start <= 0:
        raise HealthError("incomplete application process identity")
    return ProcessIdentity(invocation, pid, start, pgrp, uids, gids, tuple(sorted(groups)))


@dataclass(frozen=True)
class _TcpRow:
    local: tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int]
    remote: tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int]
    state: bytes
    inode: int


def _endpoint(value: bytes) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int]:
    address, port = value.split(b":")
    if len(address) not in {8, 32} or len(port) != 4:
        raise HealthError("invalid application TCP evidence")
    # Linux prints the address as native-endian 32-bit words.
    packed = b"".join(
        int(address[index : index + 8], 16).to_bytes(4, sys.byteorder)
        for index in range(0, len(address), 8)
    )
    return ipaddress.ip_address(packed), int(port, 16)


def _tcp_rows(name: str, port: int) -> list[_TcpRow]:
    try:
        data = _read_proc(_PROC / "net" / name, _MAX_TCP_TABLE)
    except FileNotFoundError:
        if name == "tcp6":  # IPv6 is unavailable in this network namespace.
            return []
        raise
    header, *lines = data.splitlines()
    columns = header.split()
    if (
        len(columns) < 4
        or columns[:2] != [b"sl", b"local_address"]
        or columns[2] not in {b"rem_address", b"remote_address"}
        or columns[3] != b"st"
    ):
        raise HealthError("invalid application TCP table")
    rows = []
    suffix = f":{port:04X}".encode("ascii")
    for line in lines:
        columns = line.split()
        if len(columns) < 10:
            raise HealthError("invalid application TCP table row")
        state = columns[3]
        if state == b"0A" or (state == b"01" and columns[1].endswith(suffix)):
            rows.append(
                _TcpRow(_endpoint(columns[1]), _endpoint(columns[2]), state, int(columns[9]))
            )
    return rows


def _socket_inodes(pid: int) -> set[int]:
    sockets = set()
    with os.scandir(_PROC / str(pid) / "fd") as entries:
        for index, entry in enumerate(entries):
            if index >= _MAX_FDS:
                raise HealthError("application MainPID has too many descriptors to verify")
            try:
                target = os.readlink(entry.path)
            except FileNotFoundError:
                continue  # A transient descriptor closed while enumerating.
            match = re.fullmatch(r"socket:\[([0-9]{1,20})\]", target)
            if match:
                sockets.add(int(match[1]))
    return sockets


def _listeners(rows: list[_TcpRow], inodes: set[int], port: int) -> int:
    listeners = [row for row in rows if row.state == b"0A"]
    if any(
        not row.local[0].is_loopback and (row.local[1] == port or row.inode in inodes)
        for row in listeners
    ):
        raise HealthError("wildcard/public application TCP listener is unsupported")
    selected = [row.inode for row in listeners if row.local == (_LOOPBACK, port)]
    if not selected and not any(row.local[1] == port for row in listeners):
        raise _ListenerNotReady("application is not yet listening on the configured port")
    if len(selected) != 1 or selected[0] not in inodes:
        raise HealthError("application loopback listener is not uniquely owned by MainPID")
    return selected[0]


def _tcp_snapshot(pid: int, port: int) -> tuple[list[_TcpRow], set[int], int]:
    rows = _tcp_rows("tcp", port) + _tcp_rows("tcp6", port)
    inodes = _socket_inodes(pid)
    return rows, inodes, _listeners(rows, inodes, port)


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise HealthError("application loopback probe timed out")
    return remaining


def _wait_for_listener(
    runner: Runner, config: ProbeConfig, identity: ProcessIdentity, deadline: float
) -> int:
    while True:
        _remaining(deadline)
        try:
            return _tcp_snapshot(identity.pid, config.port)[2]
        except _ListenerNotReady:
            sleep(min(_READINESS_INTERVAL, _remaining(deadline)))
        current = _process(runner, config.unit, timeout=_remaining(deadline))
        if current != identity:
            raise HealthError("application process changed while waiting for its listener")


def _accepted_inode(
    pid: int,
    client: tuple[ipaddress.IPv4Address, int],
    server: tuple[ipaddress.IPv4Address, int],
    listener: int,
) -> int | None:
    rows, inodes, current_listener = _tcp_snapshot(pid, server[1])
    if current_listener != listener:
        raise HealthError("application loopback listener changed during verification")
    for row in rows:
        if row.state == b"01" and row.local == server and row.remote == client and row.inode:
            if row.inode not in inodes:
                raise HealthError("application accepted socket is not owned by MainPID")
            return row.inode
    return None


def _verify_accepted(
    pid: int,
    client: tuple[ipaddress.IPv4Address, int],
    server: tuple[ipaddress.IPv4Address, int],
    listener: int,
    deadline: float,
) -> int:
    while True:
        _remaining(deadline)
        inode = _accepted_inode(pid, client, server, listener)
        if inode is not None:
            return inode
        sleep(min(0.02, _remaining(deadline)))


def _response(conn: socket.socket, expected: bytes, deadline: float) -> None:
    response = bytearray()
    while True:
        conn.settimeout(_remaining(deadline))
        chunk = conn.recv(min(4096, _MAX_HEADER + len(expected) + 5 - len(response)))
        if not chunk:
            break
        response.extend(chunk)
        header, sep, body = response.partition(b"\r\n\r\n")
        if (sep and (len(header) > _MAX_HEADER or len(body) > len(expected))) or (
            not sep and len(response) > _MAX_HEADER + 3
        ):
            raise HealthError("oversized application health response")
    header, sep, body = response.partition(b"\r\n\r\n")
    status, *lines = header.split(b"\r\n")
    if not sep or not re.fullmatch(rb"HTTP/1\.[01] 200(?: [\x20-\x7e]*)?", status):
        raise HealthError("application health endpoint did not return HTTP 200")
    lengths = []
    for line in lines:
        match = _HEADER.fullmatch(line)
        if match is None:
            raise HealthError("invalid application health response headers")
        key, value = match[1].lower(), match[2].strip()
        if key == b"content-length":
            lengths.append(value)
        if key == b"transfer-encoding" or (
            key == b"content-encoding" and value.lower() != b"identity"
        ):
            raise HealthError("encoded application health response is unsupported")
    if lengths and (len(lengths) != 1 or lengths[0] != str(len(expected)).encode("ascii")):
        raise HealthError("invalid application health response content length")
    if body != expected:
        raise HealthError("application health response body did not match")


def _http_get(
    runner: Runner, config: ProbeConfig, identity: ProcessIdentity, listener: int, deadline: float
) -> None:
    address = str(_LOOPBACK)
    request = (
        f"GET {config.path} HTTP/1.0\r\nHost: {address}:{config.port}\r\nConnection: close\r\n\r\n"
    ).encode("ascii")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
        conn.settimeout(_remaining(deadline))
        conn.connect((address, config.port))
        if conn.family != socket.AF_INET:
            raise HealthError("application connection is not IPv4")
        local_host, local_port = conn.getsockname()
        peer_host, peer_port = conn.getpeername()
        if (
            local_host != address
            or not 1 <= local_port <= 65535
            or (peer_host, peer_port) != (address, config.port)
        ):
            raise HealthError("application connection endpoints are not the expected loopback pair")
        client = ipaddress.IPv4Address(local_host), local_port
        server = ipaddress.IPv4Address(peer_host), peer_port
        if _process(runner, config.unit, timeout=_remaining(deadline)) != identity:
            raise HealthError("application process changed before the health request")
        inode = _verify_accepted(identity.pid, client, server, listener, deadline)
        # Systemd and /proc observations cannot be atomic with the subsequent socket write.
        if _process(runner, config.unit, timeout=_remaining(deadline)) != identity:
            raise HealthError("application process changed after accepting the health connection")
        _remaining(deadline)
        if _accepted_inode(identity.pid, client, server, listener) != inode:
            raise HealthError("application accepted socket changed before the health request")
        conn.settimeout(_remaining(deadline))
        conn.sendall(request)
        _response(conn, config.expected_body.encode("ascii"), deadline)


def _verify_restart(before: ProbeResult, config: ProbeConfig, after: ProcessIdentity) -> None:
    if before.config != config:
        raise HealthError("application probe configuration changed after restart")
    old = before.process
    if (
        old.invocation_id == after.invocation_id
        or (old.pid, old.start_ticks) == (after.pid, after.start_ticks)
        or old.start_ticks > after.start_ticks
    ):
        raise HealthError("application unit has no fresh process after restart")


def _verify_credentials(
    current: ProcessIdentity, previous: ProbeResult | None, expected_ids: tuple[int, int] | None
) -> None:
    if expected_ids is not None:
        if (
            not isinstance(expected_ids, tuple)
            or len(expected_ids) != 2
            or any(type(value) is not int or value < 0 for value in expected_ids)
        ):
            raise HealthError(
                "expected application IDs must be a tuple of two nonnegative integers"
            )
        uid, gid = expected_ids
        if (
            current.uids != (uid,) * 4
            or current.gids != (gid,) * 4
            or current.groups not in {(), (gid,)}
        ):
            raise HealthError("application process UID, GID or groups do not match expectations")
    elif previous is not None and (
        (previous.process.uids, previous.process.gids, previous.process.groups)
        != (current.uids, current.gids, current.groups)
    ):
        raise HealthError("application process UID, GID or supplementary groups changed")


def probe(
    runner: Runner,
    config: ProbeConfig,
    *,
    expected_process: tuple[int, str],
    previous: ProbeResult | None = None,
    expected_ids: tuple[int, int] | None = None,
    wait_for_listener: bool = False,
) -> ProbeResult:
    """Verify stable local health, preserving credentials unless expected IDs are supplied.

    expected_process is (integer MainPID, string InvocationID) for this
    invocation, from the orchestrator's systemd snapshot. expected_ids is
    (uid, gid); all UID/GID slots must match and supplementary groups must be
    empty or contain only the primary gid.
    """
    if runner.dry_run or not mutations_allowed():
        raise HealthError("application HTTP probe requires apply mode")
    deadline = monotonic() + _TIMEOUT
    try:
        current = load_probe(config.stem)
        if current != config or (config.evidence and current.evidence != config.evidence):
            raise HealthError("application probe configuration changed")
        identity = _process(runner, config.unit, timeout=_remaining(deadline))
        if (
            not isinstance(expected_process, tuple)
            or len(expected_process) != 2
            or type(expected_process[0]) is not int
            or not isinstance(expected_process[1], str)
            or (identity.pid, identity.invocation_id) != expected_process
        ):
            raise HealthError("application MainPID or InvocationID did not match the expected unit")
        if previous is not None:
            _verify_restart(previous, config, identity)
        _verify_credentials(identity, previous, expected_ids)
        if previous is None and not wait_for_listener:
            _, _, listener = _tcp_snapshot(identity.pid, config.port)
        else:
            listener = _wait_for_listener(runner, config, identity, deadline)
        _http_get(runner, config, identity, listener, deadline)
        _remaining(deadline)
        _, _, current_listener = _tcp_snapshot(identity.pid, config.port)
        if (
            current_listener != listener
            or _process(runner, config.unit, timeout=_remaining(deadline)) != identity
        ):
            raise HealthError("application process or listener changed during the health probe")
        _remaining(deadline)
        return ProbeResult(config, identity)
    except HealthError:
        raise
    except TimeoutError:
        raise HealthError("application loopback probe timed out") from None
    except (OSError, KeyError, ValueError):
        raise HealthError("could not verify the application process or loopback endpoint") from None
