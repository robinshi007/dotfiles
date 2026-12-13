"""Sing-box startup checkpoints and invocation-scoped readiness evidence."""

import json
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from time import monotonic, sleep

from lhm.core import (
    app_identity,
    app_process,
    unit_paths,
)
from lhm.core import singbox_authorization as auth
from lhm.core import singbox_service_config as managed
from lhm.core import singbox_service_host as host
from lhm.core.mutations import mutations_allowed
from lhm.core.runner import Runner
from lhm.core.singbox_reality import REALITY_PORT
from lhm.core.singbox_service_host import BINARY, CONFIG, LOG_DIR, UNIT, ServiceError

_MAX_STARTUP_LOG = 65_536
_READY_INTERVAL = 0.5
_READY_GRACE = 1.0
_READY_TIMEOUT = 8.0


@dataclass(frozen=True)
class StartupCheckpoint:
    """Opaque file-log identity and minimum size, not startup log evidence."""

    _inode: tuple[int, int]
    _offset: int


@dataclass(frozen=True)
class _Ready:
    invocation: str
    pid: str
    start_ticks: int


def readiness_checkpoint(
    runner: Runner, *, allow_reality: bool = False, root: Path = Path("/")
) -> StartupCheckpoint | None:
    """Capture the file-log inode and size before start/restart to detect rotation."""
    if runner.dry_run or not mutations_allowed():
        raise ServiceError("startup verification is unavailable in dry-run")
    try:
        with auth.identity_host(root) as (etc, receipts):
            proof = auth.identity(etc, receipts)
            data = host.read_config(root, CONFIG)
            if proof is None or data is None:
                raise ServiceError("sing-box startup inputs are missing")
            managed.canonical(root, proof, data)
            log, _ = auth.configuration(data, allow_reality=allow_reality)
            if log is None:
                return None
            if not host.log_file(root, log, proof):
                raise ServiceError("configured service log file is missing")
            with (
                host.directory(root, LOG_DIR) as logs,
                host.regular_file(logs, Path(log).name, owner=proof.uid) as file,
            ):
                if file is None:
                    raise ServiceError("configured service log file disappeared")
                _, info = file
                return StartupCheckpoint((info.st_dev, info.st_ino), info.st_size)
    except (app_identity.IdentityError, OSError, UnicodeError):
        raise ServiceError("could not capture sing-box startup log evidence") from None


def _socket_rows(proc: int, table: str) -> Iterator[tuple[bytes, bytes, bytes]]:
    rows = app_process.proc_file(proc, f"net/{table}", limit=1024 * 1024).splitlines()
    header = rows[0].split()
    if (
        len(header) < 4
        or header[:2] != [b"sl", b"local_address"]
        or header[2] not in {b"rem_address", b"remote_address"}
        or header[3] != b"st"
    ):
        raise ServiceError("unverifiable kernel socket table header")
    width = 32 if table.endswith("6") else 8
    endpoint_pattern = re.compile(rb"[0-9A-F]{%d}:[0-9A-F]{4}" % width)
    for row in rows[1:]:
        fields = row.split()
        if (
            len(fields) < 10
            or endpoint_pattern.fullmatch(fields[1]) is None
            or re.fullmatch(rb"[0-9A-F]{2}", fields[3]) is None
            or re.fullmatch(rb"[0-9]{1,20}", fields[9]) is None
        ):
            raise ServiceError("unverifiable kernel socket table row")
        yield fields[1], fields[3], fields[9]


def check_reality_port(*, root: Path = Path("/")) -> None:
    """Fail on a TCP/8443 socket in the host namespace, without binding anything."""
    port = f":{REALITY_PORT:04X}".encode("ascii")
    try:
        with app_process.fd(root / "proc", host.DIR_FLAGS) as proc:
            if root == Path("/") and host.filesystem_type(proc) != host.PROC_SUPER_MAGIC:
                raise ServiceError("cannot verify host procfs for the REALITY port")
            for table in ("tcp", "tcp6"):
                if any(
                    socket_state == b"0A" and endpoint.endswith(port)
                    for endpoint, socket_state, _ in _socket_rows(proc, table)
                ):
                    raise ServiceError("TCP port 8443 already has a socket")
    except (unit_paths.AppUnitError, OSError):
        raise ServiceError("cannot verify TCP port 8443 availability") from None


def _listener_evidence(proc: int, required: frozenset[host.Listener]) -> bool:
    if not required:
        return True
    with app_process.fd("fd", host.DIR_FLAGS, parent=proc) as fd:
        entries = os.listdir(fd)
        if len(entries) > 4096:
            raise ServiceError("sing-box listener descriptor evidence is oversized")
        sockets = set()
        for entry in entries:
            try:
                target = os.readlink(entry, dir_fd=fd)
            except FileNotFoundError:
                continue
            match = re.fullmatch(r"socket:\[([0-9]{1,20})\]", target)
            if match:
                sockets.add(match[1].encode("ascii"))
    ready = True
    for table in {listener.table for listener in required}:
        state = b"0A" if table.startswith("tcp") else b"07"
        observed = {
            endpoint
            for endpoint, socket_state, inode in _socket_rows(proc, table)
            if socket_state == state and inode in sockets
        }
        ready &= all(item.endpoint in observed for item in required if item.table == table)
    return ready


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise ServiceError("sing-box startup readiness deadline expired")
    return min(5.0, remaining)


def _check_groups(proc: int, gid: int) -> None:
    rows = [
        line.removeprefix(b"Groups:").split()
        for line in app_process.proc_file(proc, "status").splitlines()
        if line.startswith(b"Groups:")
    ]
    # systemd/initgroups may repeat the primary GID in the kernel list.
    if len(rows) != 1 or rows[0] not in ([], [str(gid).encode("ascii")]):
        raise ServiceError("running sing-box has foreign or unverifiable supplementary groups")


def _sample(
    runner: Runner,
    root: Path,
    proof: app_identity.Proof,
    listeners: frozenset[host.Listener],
    deadline: float,
) -> tuple[_Ready, bool]:
    fields = ("ActiveState", "SubState", "InvocationID", "MainPID", "ControlPID", "Job")
    ok, _, values = host.show(runner, fields, timeout=_remaining(deadline))
    invocation, pid = values["InvocationID"], values["MainPID"]
    if (
        not ok
        or values["ActiveState"] != "active"
        or values["SubState"] != "running"
        or values["ControlPID"] != "0"
        or values["Job"] not in {"", "0"}
        or not re.fullmatch(r"[0-9a-f]{32}", invocation)
        or int(invocation, 16) == 0
        or not re.fullmatch(r"[1-9][0-9]{0,9}", pid)
        or int(pid) <= 1
    ):
        raise ServiceError("sing-box did not stay active during startup")
    flags = host.DIR_FLAGS
    with (
        app_process.fd(root / "proc", flags) as proc,
        app_process.fd(pid, flags, parent=proc) as task,
        host.directory(root, BINARY.parent, public=True) as binaries,
        host.regular_file(binaries, BINARY.name) as executable,
    ):
        start = app_process.proc_start(task, int(pid))
        if executable is None or not os.path.samestat(executable[1], os.stat("exe", dir_fd=task)):
            raise ServiceError("running sing-box executable differs from the installed binary")
        app_process.check_status(task, int(pid), (proof.uid, proof.gid))
        _check_groups(task, proof.gid)
        listening = _listener_evidence(task, listeners)
        if start != app_process.proc_start(task, int(pid)):
            raise ServiceError("sing-box process changed during startup verification")
    _remaining(deadline)
    return _Ready(invocation, pid, start), listening


_LOG_LINE = re.compile(
    r"^(?:[+-][0-9]{4} [0-9-]{10} [0-9:]{8} )?"
    r"(TRACE|DEBUG|INFO|WARN|ERROR|FATAL|PANIC)(?:\[[0-9]+\])? (.*)$"
)
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _startup_journal(runner: Runner, invocation: str, deadline: float) -> bool:
    result = replace(runner, history=[], planned=[]).run(
        (
            *app_identity.ENV,
            "/usr/bin/journalctl",
            "--quiet",
            "--no-pager",
            "--output=json",
            "--output-fields=MESSAGE,PRIORITY,_SYSTEMD_UNIT,_SYSTEMD_INVOCATION_ID",
            "--lines=200",
            f"_SYSTEMD_UNIT={UNIT}",
            f"_SYSTEMD_INVOCATION_ID={invocation}",
        ),
        timeout=_remaining(deadline),
        check=False,
    )
    lines = result.stdout.splitlines()
    if not result.ok or len(result.stdout) > _MAX_STARTUP_LOG:
        raise ServiceError("could not verify bounded sing-box startup journal")

    def reject_constant(_: str) -> None:
        raise ValueError

    started = False
    for line in lines:
        try:
            record = json.loads(line, parse_constant=reject_constant)
        except (ValueError, RecursionError):
            raise ServiceError("malformed sing-box startup journal JSON") from None
        if (
            not isinstance(record, dict)
            or record.get("_SYSTEMD_UNIT") != UNIT
            or record.get("_SYSTEMD_INVOCATION_ID") != invocation
            or not isinstance(record.get("MESSAGE"), str)
        ):
            raise ServiceError("unverifiable sing-box startup journal attribution")
        priority = record.get("PRIORITY")
        if not isinstance(priority, str) or priority not in "01234567" or len(priority) != 1:
            raise ServiceError("unverifiable sing-box startup journal priority")
        if priority in {"0", "1", "2", "3"}:
            raise ServiceError("sing-box emitted an error during startup")
        for message in record["MESSAGE"].splitlines():
            match = _LOG_LINE.fullmatch(_ANSI.sub("", message))
            if match is not None:
                level, text = match.groups()
                if level in {"ERROR", "FATAL", "PANIC"}:
                    raise ServiceError("sing-box emitted an error during startup")
                started |= level == "INFO" and text.startswith("sing-box started (")
    # A long-running healthy invocation may have emitted more than 200 INFO
    # lines since startup; once all 200 recent entries are verified error-free,
    # rely on kernel listener and process identity checks rather than failing.
    return started or len(lines) == 200


def _check_log_checkpoint(
    root: Path, proof: app_identity.Proof, log: str | None, checkpoint: StartupCheckpoint | None
) -> None:
    if log is not None:
        if checkpoint is None:
            raise ServiceError("file-logged startup requires a pre-start checkpoint")
        name = Path(log).name
        with (
            host.directory(root, LOG_DIR) as logs,
            host.regular_file(logs, name, owner=proof.uid) as opened,
        ):
            if opened is None:
                raise ServiceError("configured service log file is missing during startup")
            _, info = opened
            if (info.st_dev, info.st_ino) != checkpoint._inode or info.st_size < checkpoint._offset:
                raise ServiceError("sing-box log rotated or truncated during startup")


def verify_ready(
    runner: Runner,
    *,
    invocation_id: str | None = None,
    previous_invocation: str | None = None,
    checkpoint: StartupCheckpoint | None = None,
    allow_reality: bool = False,
    root: Path = Path("/"),
) -> str:
    """Verify one stable invocation using kernel listeners and scoped journal evidence."""
    if runner.dry_run or not mutations_allowed():
        raise ServiceError("startup verification is unavailable in dry-run")
    try:
        with auth.identity_host(root) as (etc, receipts):
            proof = auth.identity(etc, receipts)
            plan, data = managed.inspect_service(
                runner, root, None, proof, allow_reality=allow_reality
            )
            if proof is None or plan.create_unit:
                raise ServiceError("sing-box startup inputs are unavailable")
            log, listeners = auth.configuration(data, allow_reality=allow_reality)
            _check_log_checkpoint(root, proof, log, checkpoint)
            deadline = monotonic() + _READY_TIMEOUT
            # Shared file text is not attributable to this invocation.
            # Configured bound listeners can substitute for a scoped INFO marker in file mode.
            marker_required = log is None or not listeners
            first, _ = _sample(runner, root, proof, frozenset(), deadline)
            if (invocation_id is not None and first.invocation != invocation_id) or (
                first.invocation == previous_invocation
            ):
                raise ServiceError("sing-box invocation differs from the expected startup")
            stable_after = monotonic() + _READY_GRACE
            listening, started = not listeners, False
            while True:
                wait = min(_READY_INTERVAL, max(0.0, deadline - monotonic()))
                if wait:
                    sleep(wait)
                if monotonic() >= deadline:
                    if not listening:
                        missing = "process-owned listener"
                    elif marker_required and not started:
                        missing = "invocation-scoped completion log"
                    else:
                        missing = "stable startup"
                    raise ServiceError(f"sing-box startup readiness deadline expired: no {missing}")
                observed, listening = _sample(runner, root, proof, listeners, deadline)
                if observed != first:
                    raise ServiceError("sing-box invocation or process changed during startup")
                started = _startup_journal(runner, first.invocation, deadline)
                if listening and (started or not marker_required) and monotonic() >= stable_after:
                    break
            observed, listening = _sample(runner, root, proof, listeners, deadline)
            if observed != first:
                raise ServiceError("sing-box invocation or process changed during startup")
            if not listening:
                raise ServiceError(
                    "configured sing-box listener disappeared during startup verification"
                )
            started = _startup_journal(runner, first.invocation, deadline)
            if marker_required and not started:
                raise ServiceError("invocation-scoped sing-box completion log disappeared")
            _check_log_checkpoint(root, proof, log, checkpoint)
            _remaining(deadline)
            return first.invocation
    except ServiceError:
        raise
    except (OSError, ValueError):
        raise ServiceError("could not verify sing-box startup process, logs or listeners") from None
