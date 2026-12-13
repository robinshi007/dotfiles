"""SSH unit discovery, drop-in safety and service/socket restoration."""

import errno
import os
import stat
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from lhm.core import checks, recovery_console
from lhm.core.backup import rollback_file
from lhm.core.files import (
    ensure_dir,
    notify_file_change,
    remove_file,
)
from lhm.core.mutations import mutations_allowed
from lhm.core.report import Status, StepResult
from lhm.core.runner import CommandError, Runner
from lhm.modules import ssh_watchdog
from lhm.modules.ssh_config import SshError

SSHD_DROPIN = Path("/etc/ssh/sshd_config.d/99-lhm.conf")
_SSHD_DROPIN_UID = 0
# sshd(8) refuses to run (-t/-T) when its privilege-separation directory is
# missing. ssh.service creates it via RuntimeDirectory, but with socket
# activation (Ubuntu 24.04 default) ssh.service has never run, so /run/sshd
# does not exist yet and every gate would fail on a fresh server.
PRIVSEP_DIR = Path("/run/sshd")
SOCKET_UNITS = ("ssh.socket", "sshd.socket")
SERVICE_UNITS = ("ssh.service", "sshd.service")
UNIT_STATES = ("enabled", "enabled-runtime", "static", "disabled")
RETRY = 75


class _RecoveryDeferred(SshError):
    """Recovery could not safely complete on this attempt."""


class _UntrustedDropin(SshError):
    """The drop-in or backup cannot safely be used for recovery."""


def retryable_recovery_error(exc: Exception) -> bool:
    if isinstance(exc, ssh_watchdog.WatchdogError) and isinstance(exc.__cause__, OSError):
        exc = exc.__cause__
    return isinstance(exc, _RecoveryDeferred) or (
        isinstance(exc, OSError)
        and exc.errno
        not in {
            errno.EACCES,
            errno.EPERM,
            errno.ELOOP,
            errno.ENOTDIR,
            errno.EISDIR,
            errno.EINVAL,
            errno.EROFS,
        }
    )


def rollback_dropin(snapshot: bytes | None, candidate: bytes, backup: Path | None) -> StepResult:
    step = "restore ssh drop-in"
    current = dropin_snapshot(require_trusted=True)
    if current == snapshot:
        return StepResult(step, Status.SKIPPED, "pre-change drop-in already in place")
    if current != candidate:
        raise SshError("SSH drop-in differs from this run's candidate; left untouched")
    if snapshot is not None:
        missing_or_changed = "this run's SSH backup is missing or changed; drop-in left untouched"
        if backup is None:
            raise SshError(missing_or_changed)

        def check_source(source: os.stat_result) -> None:
            _require_trusted_dropin(backup, source)

        def check_copy(staged: Path) -> None:
            if dropin_snapshot(staged, require_trusted=True) != snapshot:
                raise SshError(missing_or_changed)
            if dropin_snapshot(require_trusted=True) != candidate:
                raise SshError("SSH drop-in changed during recovery; left untouched")

        try:
            rollback_file(
                SSHD_DROPIN, backup=backup, check_source=check_source, check_copy=check_copy
            )
        except FileNotFoundError as exc:
            if exc.filename == os.fspath(backup):
                raise SshError(missing_or_changed) from exc
            raise
        detail = f"restored {backup.name}"
    else:
        remove_file(SSHD_DROPIN)
        notify_file_change("deleted", SSHD_DROPIN, old=candidate.decode("utf-8"))
        detail = "removed the new drop-in"
    if dropin_snapshot(require_trusted=True) != snapshot:
        raise SshError("restored SSH drop-in could not be verified")
    return StepResult(step, Status.CHANGED, detail)


def require_original_dropin(snapshot: bytes | None) -> None:
    if dropin_snapshot(require_trusted=True) != snapshot:
        raise SshError("SSH drop-in changed during recovery; left untouched")


def unit_active(runner: Runner, unit: str, *, absent_is_inactive: bool = False) -> bool | None:
    result = runner.run(["systemctl", "is-active", unit], check=False)
    state = result.stdout.strip()
    if result.ok and state == "active":
        return True
    if result.returncode == 3 and state in {"inactive", "failed"}:
        return False
    # systemctl reports an absent unit as inactive, with LSB exit status 4.
    if absent_is_inactive and result.returncode == 4 and state == "inactive":
        return False
    return None


def _find_active_unit(runner: Runner, units: Sequence[str]) -> str | None:
    for unit in units:
        active = unit_active(runner, unit, absent_is_inactive=True)
        if active is None:
            raise SshError(f"refusing to change SSH: cannot determine whether {unit} is active")
        if active:
            return unit
    return None


def unit_enablement(runner: Runner, unit: str) -> str:
    result = runner.run(["systemctl", "is-enabled", unit], check=False)
    state = result.stdout.strip()
    if result.ok and state in {"enabled", "enabled-runtime", "static"}:
        return state
    if result.returncode == 1 and state == "disabled":
        return state
    detail = f"cannot determine {unit} enablement ({state!r})"
    if result.returncode in {0, 1, 4} and state in {
        "alias",
        "bad",
        "generated",
        "indirect",
        "linked",
        "linked-runtime",
        "masked",
        "masked-runtime",
        "not-found",
        "transient",
    }:
        raise SshError(detail)
    raise _RecoveryDeferred(detail)


def _loaded_unit_id(
    runner: Runner, name: str, units: Sequence[str], *, recovery: bool = False
) -> str | None:
    result = runner.run(
        ["systemctl", "show", "--property=Id", "--property=LoadState", name],
        check=False,
    )
    props = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    unit = props.get("Id", "")
    load = props.get("LoadState")
    if recovery and not (
        (result.ok and unit and load) or (result.returncode in {1, 4} and load == "not-found")
    ):
        raise _RecoveryDeferred(f"cannot query the loaded unit for {name}")
    return unit if result.ok and load == "loaded" and unit in units else None


def _socket_service(runner: Runner, socket_unit: str, *, recovery: bool = False) -> str:
    trigger = runner.run(
        ["systemctl", "show", "--property=Triggers", "--value", socket_unit], check=False
    )
    if recovery and not trigger.ok:
        raise _RecoveryDeferred(f"cannot query the trigger for {socket_unit}")
    name = trigger.stdout.strip()
    if trigger.ok and name in SERVICE_UNITS:
        unit = _loaded_unit_id(runner, name, SERVICE_UNITS, recovery=recovery)
        if unit is not None:
            return unit
    raise SshError(
        f"refusing socket conversion: cannot identify the loaded SSH service for {socket_unit}"
    )


def enable_flags(state: str) -> list[str]:
    return ["--runtime"] if state == "enabled-runtime" else []


@dataclass(frozen=True)
class SocketConversion:
    socket: str
    service: str
    socket_state: str
    service_state: str

    @property
    def socket_enabled(self) -> bool:
        return self.socket_state in {"enabled", "enabled-runtime"}

    @property
    def service_target(self) -> str:
        if self.socket_enabled and self.service_state != "enabled":
            return self.socket_state
        return self.service_state


def _socket_conversion(runner: Runner, socket_unit: str) -> SocketConversion:
    # list-jobs reports the job's canonical unit ID, not the activation alias.
    canonical_socket = _loaded_unit_id(runner, socket_unit, SOCKET_UNITS)
    if canonical_socket is None:
        raise SshError(f"refusing socket conversion: cannot identify the loaded {socket_unit}")
    socket_unit = canonical_socket
    socket_state = unit_enablement(runner, socket_unit)
    service = _socket_service(runner, socket_unit)
    service_state = unit_enablement(runner, service)
    conversion = SocketConversion(socket_unit, service, socket_state, service_state)
    if conversion.socket_enabled and service_state == "static":
        raise SshError(f"refusing socket conversion: {service} is static and cannot be enabled")
    return conversion


def _endpoints_restored(
    previous: set[checks.SshEndpoint], current: set[checks.SshEndpoint] | None
) -> bool:
    return bool(previous and current and previous <= current)


def _no_unit_jobs(runner: Runner, *units: str) -> bool:
    jobs = runner.run(["systemctl", "list-jobs", "--no-legend", "--no-pager", *units], check=False)
    return jobs.ok and not jobs.stdout.strip()


def require_idle_ssh_units(runner: Runner, unit: str, conversion: SocketConversion | None) -> None:
    units = (conversion.socket, unit) if conversion is not None else (unit,)
    if not _no_unit_jobs(runner, *units):
        raise SshError(
            "refusing to change SSH: pending jobs or unverifiable job state for " + ", ".join(units)
        )


def recovery_hint(detail: str) -> None:
    try:
        print(f"lhm: {detail}", file=sys.stderr, flush=True)
    except OSError:
        pass


def _socket_recovery_enablement(
    runner: Runner,
    conversion: SocketConversion,
    *,
    socket_disable_attempted: bool,
    service_enable_attempted: bool,
) -> tuple[str, str]:
    socket_unit, service = conversion.socket, conversion.service
    socket_state = unit_enablement(runner, socket_unit)
    service_state = unit_enablement(runner, service)
    if socket_state != conversion.socket_state and not (
        socket_disable_attempted and socket_state == "disabled"
    ):
        raise SshError(f"{socket_unit} enablement changed externally; left untouched")
    if service_state != conversion.service_state and not (
        service_enable_attempted and service_state == conversion.service_target
    ):
        raise SshError(f"{service} enablement changed externally; left untouched")
    return socket_state, service_state


def _require_socket_identity(runner: Runner, conversion: SocketConversion) -> None:
    socket_unit, service = conversion.socket, conversion.service
    if (
        _loaded_unit_id(runner, socket_unit, SOCKET_UNITS, recovery=True) != socket_unit
        or _socket_service(runner, socket_unit, recovery=True) != service
    ):
        raise SshError(f"{socket_unit} or its trigger changed externally; left untouched")


def _require_recovery_idle(runner: Runner, *units: str) -> None:
    if not _no_unit_jobs(runner, *units):
        raise _RecoveryDeferred("SSH jobs pending or unverifiable")


def _recovery_active(runner: Runner, unit: str) -> bool:
    active = unit_active(runner, unit)
    if active is None:
        raise _RecoveryDeferred(f"cannot determine whether {unit} is active")
    return active


def _validate_restored_sshd(runner: Runner) -> None:
    if not ensure_privsep_dir():
        raise SshError(f"unsafe sshd privilege separation directory: {PRIVSEP_DIR}")
    result = runner.run(["sshd", "-t"], check=False)
    if not result.ok:
        # sshd does not distinguish syntax errors from temporarily unavailable
        # prerequisites in its exit status. Do not touch the daemon on either.
        raise _RecoveryDeferred(f"restored sshd config did not validate (rc={result.returncode})")


def _require_socket_listener(
    runner: Runner, socket_unit: str, expected: set[checks.SshEndpoint]
) -> None:
    endpoints = checks.live_ssh_endpoints(runner, socket_unit=socket_unit)
    if endpoints == expected:
        return
    if endpoints is None:
        endpoints = checks.socket_listen_endpoints(runner, socket_unit)
    if endpoints is not None and endpoints != expected:
        raise SshError(f"{socket_unit} configured endpoints differ from the original listeners")
    raise _RecoveryDeferred(f"{socket_unit} previous listener not verified")


def _restore_socket_runtime(
    runner: Runner,
    conversion: SocketConversion,
    expected: set[checks.SshEndpoint],
    warnings: list[str],
    *,
    snapshot: bytes | None,
    candidate: bytes,
    restart_attempted: bool,
    disk_restored: bool,
    fallback_attempted: bool,
    record_fallback: Callable[[], None],
) -> None:
    socket_unit, service = conversion.socket, conversion.service
    stopped_idle = (False, False)
    standalone_idle = (False, True)

    def state() -> tuple[bool, bool]:
        active = (
            _recovery_active(runner, socket_unit),
            _recovery_active(runner, service),
        )
        _require_recovery_idle(runner, socket_unit, service)
        return active

    def cached_endpoints() -> set[checks.SshEndpoint]:
        endpoints = checks.socket_listen_endpoints(runner, socket_unit)
        if endpoints is None:
            raise _RecoveryDeferred("cached socket endpoints not verified")
        return endpoints

    current = state()
    reload_failed = False
    if disk_restored and current in (stopped_idle, standalone_idle):
        require_original_dropin(snapshot)
        reload_failed = not runner.run(["systemctl", "daemon-reload"], check=False).ok
        if reload_failed:
            warnings.append("daemon-reload failed")
        _require_socket_identity(runner, conversion)
        current = state()
    if current == standalone_idle:
        if fallback_attempted:
            raise SshError(f"left rollback fallback {service} running")
        # Keep the daemon up unless we have a verified disk rollback and a known socket
        # to hand off to. A pending job on either unit is not ours to replace.
        if not restart_attempted:
            raise SshError(f"left standalone {service} running; safe socket handoff not verified")
        if not disk_restored:
            raise _RecoveryDeferred(f"left standalone {service} running; old config not verified")
        if cached_endpoints() != expected:
            error = _RecoveryDeferred if reload_failed else SshError
            raise error(f"left standalone {service} running; socket endpoints differ")
        _validate_restored_sshd(runner)
        _require_socket_identity(runner, conversion)
        if cached_endpoints() != expected:
            raise SshError(f"left standalone {service} running; socket endpoints changed")
        if state() != standalone_idle:
            raise _RecoveryDeferred(f"left {service} untouched; socket handoff state changed")
        require_original_dropin(snapshot)
        stopped = runner.run(["systemctl", "stop", "--job-mode=fail", service], check=False)
        if not stopped.ok:
            warnings.append(f"could not stop the standalone {service}")
        current = state()
        if not stopped.ok and current != stopped_idle:
            raise _RecoveryDeferred(f"{service} stop not verified")
    if current != stopped_idle:
        return

    # A failed reload (or disk rollback) can leave the original socket cached in PID 1.
    socket_matches = cached_endpoints() == expected
    if not socket_matches:
        # PID 1 may still have candidate endpoints if disk rollback failed and
        # daemon-reload was skipped. That is not evidence of external drift.
        if disk_restored and not reload_failed:
            raise SshError("cached socket endpoints do not match the original listeners")
        warnings.append("cached socket endpoints do not match the original listeners")
    start_failed = False
    if socket_matches and state() == stopped_idle:
        if disk_restored:
            require_original_dropin(snapshot)
        elif dropin_snapshot(require_trusted=True) not in (snapshot, candidate):
            raise _UntrustedDropin("SSH drop-in changed during recovery; left untouched")
        start_failed = not runner.run(
            ["systemctl", "start", "--job-mode=fail", socket_unit], check=False
        ).ok
        if start_failed:
            warnings.append(f"could not start {socket_unit}")
    if disk_restored and state() == stopped_idle:
        _validate_restored_sshd(runner)
        if state() == stopped_idle:
            require_original_dropin(snapshot)
            # A retry must not confuse this recovery's fallback with a migrated
            # daemon and tear it down while restoring the original socket.
            record_fallback()
            fallback = runner.run(
                ["systemctl", "start", "--job-mode=fail", service], check=False
            ).ok
            outcome = "requested" if fallback else "failed"
            warnings.append(f"fallback service start {outcome}")
            if not fallback:
                raise _RecoveryDeferred(f"fallback service start failed for {service}")
            if unit_active(runner, service) is True and _endpoints_restored(
                expected, checks.live_ssh_endpoints(runner)
            ):
                warnings.append(f"{service} listening on the original endpoints")
    if start_failed or not socket_matches:
        raise _RecoveryDeferred(f"{socket_unit} start not verified")


def recover_socket(
    runner: Runner,
    conversion: SocketConversion,
    expected: set[checks.SshEndpoint],
    results: list[StepResult],
    *,
    snapshot: bytes | None,
    candidate: bytes,
    restart_attempted: bool,
    socket_disable_attempted: bool,
    service_enable_attempted: bool,
    disk_restored: bool,
    preactivation: bool,
    fallback_attempted: bool,
    record_fallback: Callable[[], None],
) -> int:
    socket_unit, service = conversion.socket, conversion.service
    warnings: list[str] = []
    problems: list[Exception] = []

    def enablement() -> tuple[str, str]:
        return _socket_recovery_enablement(
            runner,
            conversion,
            socket_disable_attempted=socket_disable_attempted,
            service_enable_attempted=service_enable_attempted,
        )

    def verify_enablement() -> None:
        if enablement() != (conversion.socket_state, conversion.service_state):
            raise _RecoveryDeferred("original SSH socket/service enablement not restored")

    try:
        _require_socket_identity(runner, conversion)
        enablement()
        if not preactivation:
            try:
                _restore_socket_runtime(
                    runner,
                    conversion,
                    expected,
                    warnings,
                    snapshot=snapshot,
                    candidate=candidate,
                    restart_attempted=restart_attempted,
                    disk_restored=disk_restored,
                    fallback_attempted=fallback_attempted,
                    record_fallback=record_fallback,
                )
            except _UntrustedDropin:
                raise  # Do not change enablement after detecting an untrusted drop-in.
            except (CommandError, OSError, ValueError) as exc:
                problems.append(exc)
        # Restore links without an implicit daemon-reload or a runtime job.
        _require_socket_identity(runner, conversion)
        socket_state, service_state = enablement()
        if socket_state != conversion.socket_state:
            runner.run(
                [
                    "systemctl",
                    "enable",
                    "--no-reload",
                    *enable_flags(conversion.socket_state),
                    socket_unit,
                ],
                check=False,
            )
            socket_state, service_state = enablement()
            if socket_state != conversion.socket_state:
                raise _RecoveryDeferred(f"{socket_unit} original enablement not restored")
        if service_state != conversion.service_state:
            runner.run(
                ["systemctl", "disable", "--no-reload", *enable_flags(service_state), service],
                check=False,
            )
        verify_enablement()
    except (CommandError, OSError, ValueError) as exc:
        problems.append(exc)

    if not problems:
        try:
            _require_recovery_idle(runner, socket_unit, service)
            if not _recovery_active(runner, socket_unit):
                error = SshError if preactivation else _RecoveryDeferred
                raise error(f"{socket_unit} not active; previous listener not verified")
            _require_socket_listener(runner, socket_unit, expected)
            _require_recovery_idle(runner, socket_unit, service)
            if _recovery_active(runner, service):
                # A connection could have activated sshd while the candidate was on disk.
                # Keep the original socket listening; only reload its positively identified
                # service after verifying the original config and rechecking the guard.
                if not disk_restored:
                    raise _RecoveryDeferred(f"old config not verified; left {service} untouched")
                _validate_restored_sshd(runner)
                _require_socket_identity(runner, conversion)
                verify_enablement()
                if not _recovery_active(runner, socket_unit):
                    raise _RecoveryDeferred(f"{socket_unit} became inactive before reload")
                _require_socket_listener(runner, socket_unit, expected)
                active = _recovery_active(runner, service)
                _require_recovery_idle(runner, socket_unit, service)
                if active:
                    require_original_dropin(snapshot)
                    if not runner.run(
                        ["systemctl", "reload", "--job-mode=fail", service], check=False
                    ).ok:
                        raise _RecoveryDeferred(f"{service} reload not verified")
                    _require_socket_identity(runner, conversion)
                    if not _recovery_active(runner, socket_unit):
                        raise _RecoveryDeferred(f"{socket_unit} not active after reload")
                    _require_socket_listener(runner, socket_unit, expected)
                    if not _recovery_active(runner, service):
                        raise _RecoveryDeferred(f"{service} not active after reload")
                    verify_enablement()
                    warnings.append(f"reloaded {service}")
            _require_recovery_idle(runner, socket_unit, service)
        except (CommandError, OSError, ValueError) as exc:
            problems.append(exc)
    if not problems:
        ports = sorted({port for _, port in expected})
        detail = f"{socket_unit} active; live SSH port(s): {', '.join(map(str, ports))}"
        detail += "; original enablement verified"
        if not disk_restored:
            warnings.append("SSH drop-in rollback failed; old config not verified")
        detail = "; ".join([detail, *warnings])
        results.append(StepResult("restore ssh.socket", Status.CHANGED, detail))
        return 0
    detail = f"{socket_unit}: {'; '.join([*warnings, *(str(exc) for exc in problems)])}"
    results.append(StepResult("restore ssh.socket", Status.FAIL, detail))
    restore_action = (
        ["enable", *enable_flags(conversion.socket_state), "--now"]
        if conversion.socket_enabled
        else ["start"]
    )
    manual = " ".join(["systemctl", *restore_action, socket_unit])
    recovery_hint(
        f"SSH may be DOWN: from the console verify the SSH config and check "
        f"{socket_unit}/{service} for pending jobs before running "
        f"`systemctl daemon-reload`, then `{manual}`; "
        "use `ss -tlnp` to confirm the original SSH listener"
    )
    return RETRY if all(retryable_recovery_error(exc) for exc in problems) else 1


def recover_service(
    runner: Runner,
    unit: str,
    service_state: str,
    expected: set[checks.SshEndpoint],
    results: list[StepResult],
    *,
    snapshot: bytes | None,
    disk_restored: bool,
) -> int:
    def verify_unit() -> None:
        if _loaded_unit_id(runner, unit, SERVICE_UNITS, recovery=True) != unit:
            raise SshError(f"cannot identify the original loaded {unit}")
        if unit_enablement(runner, unit) != service_state:
            raise SshError(f"{unit} enablement changed externally; left untouched")

    try:
        if not disk_restored:
            raise _RecoveryDeferred(
                "SSH drop-in rollback failed; live service left untouched; old config not verified"
            )
        verify_unit()
        _validate_restored_sshd(runner)
        active = _recovery_active(runner, unit)
        _require_recovery_idle(runner, unit)
        action = "reload" if active else "start"
        require_original_dropin(snapshot)
        if not runner.run(["systemctl", action, "--job-mode=fail", unit], check=False).ok:
            raise _RecoveryDeferred(f"{unit} {action} not verified")
        verify_unit()
        if not _recovery_active(runner, unit) or checks.live_ssh_endpoints(runner) != expected:
            raise _RecoveryDeferred(f"{unit} previous listener not verified")
        _require_recovery_idle(runner, unit)
    except (CommandError, OSError, ValueError) as exc:
        results.append(StepResult("restore ssh listener", Status.FAIL, str(exc)))
        recovery_hint(
            f"SSH recovery not verified; use the local console to check {unit} and `ss -tlnp`"
        )
        return RETRY if retryable_recovery_error(exc) else 1
    outcome = "reloaded" if active else "started"
    detail = f"{outcome} {unit}; original listener and enablement verified"
    results.append(StepResult("restore ssh listener", Status.CHANGED, detail))
    return 0


def ensure_privsep_dir() -> bool:
    """Prepare the sshd privilege-separation directory, without following its leaf.

    The live CLI/worker run as root. An unsafe leaf is refused; I/O failures
    propagate so recovery can distinguish transient errors from manual conflicts.
    """
    try:
        info = PRIVSEP_DIR.lstat()
    except FileNotFoundError:
        ensure_dir(PRIVSEP_DIR, mode=0o755)
        info = PRIVSEP_DIR.lstat()
    uid = os.geteuid()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
        return False
    fd = os.open(PRIVSEP_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        opened = os.fstat(fd)
        identity = (info.st_dev, info.st_ino)
        if (opened.st_dev, opened.st_ino) != identity:
            raise OSError(errno.ESTALE, "sshd privilege separation directory changed", PRIVSEP_DIR)
        if opened.st_uid != uid or opened.st_mode & 0o022:
            return False
        if stat.S_IMODE(opened.st_mode) != 0o755 and mutations_allowed():
            os.fchmod(fd, 0o755)
        current = PRIVSEP_DIR.lstat()
        if (current.st_dev, current.st_ino) != identity:
            raise OSError(errno.ESTALE, "sshd privilege separation directory changed", PRIVSEP_DIR)
        return current.st_uid == uid and stat.S_IMODE(current.st_mode) == 0o755
    finally:
        os.close(fd)


def _require_trusted_dropin(path: Path, info: os.stat_result) -> None:
    if info.st_uid != _SSHD_DROPIN_UID or info.st_mode & 0o022:
        raise _UntrustedDropin(
            f"refusing SSH drop-in or backup with unsafe owner or permissions: {path}"
        )


def dropin_snapshot(path: Path | None = None, *, require_trusted: bool = False) -> bytes | None:
    """Read a drop-in or backup, optionally requiring trusted metadata on the same FD."""
    path = SSHD_DROPIN if path is None else path
    if path.is_symlink():
        raise SshError(f"refusing SSH drop-in or backup symlink: {path}")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise SshError(f"refusing non-regular SSH drop-in or backup: {path}")
        if require_trusted:
            _require_trusted_dropin(path, info)
        snapshot = handle.read()
        if require_trusted:
            detail = f"SSH drop-in or backup changed while reading: {path}"
            after = os.fstat(fd)
            try:
                named = path.lstat()
            except FileNotFoundError as exc:
                raise _UntrustedDropin(detail) from exc
            expected = (info.st_uid, info.st_mode, info.st_ctime_ns)
            if (
                not os.path.samestat(after, named)
                or (after.st_uid, after.st_mode, after.st_ctime_ns) != expected
                or (named.st_uid, named.st_mode, named.st_ctime_ns) != expected
            ):
                raise _UntrustedDropin(detail)
        return snapshot


def hardening_preflight(
    runner: Runner,
) -> tuple[str, str, SocketConversion | None, set[checks.SshEndpoint]]:
    socket_unit = _find_active_unit(runner, SOCKET_UNITS)
    conversion = None
    if socket_unit is not None:
        conversion = _socket_conversion(runner, socket_unit)
        socket_unit = conversion.socket
        unit = conversion.service
        service_state = conversion.service_state
    else:
        service = _find_active_unit(runner, SERVICE_UNITS)
        if service is None:
            raise SshError("refusing to change SSH: no active SSH service")
        unit = _loaded_unit_id(runner, service, SERVICE_UNITS)
        if unit is None:
            raise SshError(f"refusing to change SSH: cannot identify the loaded {service}")
        service_state = unit_enablement(runner, unit)
    endpoints = checks.live_ssh_endpoints(runner, socket_unit=socket_unit)
    if not endpoints:
        raise SshError(
            "refusing to change SSH: current SSH listening ports and addresses not verified"
        )
    require_idle_ssh_units(runner, unit, conversion)
    return unit, service_state, conversion, endpoints


def require_chmod_maintenance(runner: Runner) -> None:
    if (
        recovery_console.is_local_recovery_console()
        and unit_active(runner, "multi-user.target") is False
        and (
            unit_active(runner, "rescue.target") is True
            or unit_active(runner, "emergency.target") is True
        )
    ):
        return
    raise SshError(
        "automatic SSH chmod requires a verified local rescue/emergency console; "
        "otherwise quiesce all key writers, inspect ownership and keys, set the modes "
        "manually from the console, and rerun `lhm apply ssh-hardening --dry-run`"
    )
