"""Read-only verification of an existing managed application service."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from lhm.core import app_health, app_identity, app_unit
from lhm.core.confirm import confirm_once, is_root
from lhm.core.mutations import mutations_allowed
from lhm.core.report import Status, StepResult
from lhm.core.runner import Runner

_UNIT_ROOT = Path("/etc/systemd/system")
_ROOT_UID = 0
_DROP_IN = "99-lhm-app-sandbox.conf"
_PENDING = ".lhm-app-service.pending"
_APPLIED = ".lhm-app-service.applied"
_APPLIED_PROOF = ".lhm-app-service.applied-proof"
_RECEIPT_XATTR = "trusted.lhm_app_receipt"
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
_FILE_FLAGS = os.O_CLOEXEC | os.O_NOFOLLOW
_MAX_FILE_BYTES = 4096
_NAME = "app-service"
_PID = re.compile(r"[1-9][0-9]{0,9}")
_INVOCATION = re.compile(r"[a-f0-9]{32}")
_EVIDENCE = re.compile(r"[a-f0-9]{64}")
_MANAGER_ID = re.compile(r"[a-f0-9]{32}:[0-9]+(?:\.[0-9]+)+")
_SYSTEMCTL = ("/usr/bin/systemctl", "--system", "--no-ask-password")
_OFFLINE_CUTOVER = (
    "online migration is unsupported; arrange an offline cutover: prevent reactivation "
    "(including on boot), stop and verify all privileged app processes have exited, audit "
    "app inputs and state, and deploy and test a dedicated non-root service manually. "
    "LHM v1 does not bootstrap or adopt that deployment"
)
_FIELDS = (
    "Id",
    "Names",
    "FragmentPath",
    "LoadState",
    "ActiveState",
    "SubState",
    "MainPID",
    "ControlPID",
    "InvocationID",
    "Job",
    "User",
    "Group",
    "StateDirectory",
    "UMask",
)


class AppServiceError(ValueError):
    """The configuration or evidence does not permit this transaction."""


_ERRORS = (
    AppServiceError,
    app_health.HealthError,
    app_identity.IdentityError,
    app_unit.AppUnitError,
    OSError,
)


def _stem(unit: str) -> str:
    if not isinstance(unit, str) or not unit.endswith(".service"):
        raise AppServiceError("specify exactly one canonical UNIT.service")
    return app_unit.normalize_app_name(unit)


def _dry_run(runner: Runner) -> bool:
    return runner.dry_run or not mutations_allowed()


def _runtime(runner: Runner, unit: str) -> dict[str, str]:
    result = runner.run(
        (*_SYSTEMCTL, "show", "--all", f"--property={','.join(_FIELDS)}", "--", unit),
        timeout=5,
        check=False,
    )
    props: dict[str, str] = {}
    for line in result.stdout.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in _FIELDS or key in props:
            raise AppServiceError("ambiguous application unit runtime state")
        props[key] = value
    if (
        not result.ok
        or props.keys() != set(_FIELDS)
        or props["Id"] != unit
        or props["Names"] != unit
        or props["LoadState"] != "loaded"
        or props["FragmentPath"] != f"/etc/systemd/system/{unit}"
    ):
        raise AppServiceError("canonical local application unit could not be verified")
    return props


def query(runner: Runner, unit: str) -> dict[str, object]:
    """Read local unit properties only, without requiring root or probing the app."""
    result: dict[str, object] = {"unit": unit, "status": "unknown", "health": "not_checked"}
    try:
        _stem(unit)
        if _dry_run(runner):
            return {**result, "detail": "dry-run: no live unit properties collected"}
        props = _runtime(runner, unit)
    except _ERRORS as exc:
        return {**result, "detail": str(exc)}
    evidence = {
        key: props[key]
        for key in ("ActiveState", "MainPID", "User", "Group", "StateDirectory", "UMask")
    }
    return {**result, "status": "observed", "detail": "local systemd properties only", **evidence}


def _trusted_dir(fd: int) -> None:
    info = os.fstat(fd)
    if info.st_uid != _ROOT_UID or info.st_mode & 0o022:
        raise AppServiceError("untrusted systemd configuration directory")


def _open_system_dir() -> int:
    fd = os.open("/", _DIR_FLAGS)
    try:
        for part in _UNIT_ROOT.parts[1:]:
            _trusted_dir(fd)
            child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        _trusted_dir(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def _dropin_dir(parent: int, unit: str) -> Iterator[int | None]:
    name = f"{unit}.d"
    try:
        fd = os.open(name, _DIR_FLAGS, dir_fd=parent)
    except FileNotFoundError:
        yield None
        return
    try:
        _trusted_dir(fd)
        yield fd
    finally:
        os.close(fd)


@dataclass(frozen=True)
class _File:
    content: bytes
    stamp: tuple[int, int, int]
    generation: bytes | None = None

    @classmethod
    def observed(
        cls, content: bytes, info: os.stat_result, generation: bytes | None = None
    ) -> _File:
        return cls(content, (info.st_dev, info.st_ino, info.st_ctime_ns), generation)

    def evidence(self) -> tuple[tuple[int, int, int], str]:
        return self.stamp, hashlib.sha256(self.content).hexdigest()


def _receipt_generation(fd: int) -> bytes:
    try:
        generation = os.getxattr(fd, _RECEIPT_XATTR)
    except OSError:
        raise AppServiceError("trusted enrollment receipt generation is unavailable") from None
    if len(generation) != 16:
        raise AppServiceError("invalid trusted enrollment receipt generation")
    return generation


def _read_file(parent: int, name: str, mode: int, *, marked: bool = False) -> _File | None:
    try:
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(named.st_mode):
        raise AppServiceError(f"unsafe application service file: {name}")
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | _FILE_FLAGS, dir_fd=parent)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(fd)
        if (
            not os.path.samestat(named, info)
            or named.st_ctime_ns != info.st_ctime_ns
            or info.st_uid != _ROOT_UID
            or stat.S_IMODE(info.st_mode) != mode
            or info.st_nlink != 1
        ):
            raise AppServiceError(f"unsafe application service file: {name}")
        content = handle.read(_MAX_FILE_BYTES + 1)
        generation = _receipt_generation(fd) if marked else None
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (
            len(content) > _MAX_FILE_BYTES
            or not os.path.samestat(info, named)
            or info.st_ctime_ns != named.st_ctime_ns
        ):
            raise AppServiceError(f"unexpected application service file: {name}")
        return _File.observed(content, info, generation)


def _read(parent: int, name: str, mode: int) -> bytes | None:
    result = _read_file(parent, name, mode)
    return result.content if result is not None else None


def _directory_ids(parent: int, dropdir: int, unit: str) -> tuple[tuple[int, int], tuple[int, int]]:
    current = _open_system_dir()
    try:
        with _dropin_dir(current, unit) as named:
            a, b = os.fstat(parent), os.fstat(dropdir)
            if (
                named is None
                or not os.path.samestat(a, os.fstat(current))
                or not os.path.samestat(b, os.fstat(named))
            ):
                raise AppServiceError("application service directories changed")
            return (a.st_dev, a.st_ino), (b.st_dev, b.st_ino)
    finally:
        os.close(current)


@contextmanager
def _lock_existing(parent: int, unit: str) -> Iterator[None]:
    name = f".{unit}.d.lhm.lock"
    try:
        previous = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        raise AppServiceError("existing application service verification lock is missing") from None
    if not stat.S_ISREG(previous.st_mode):
        raise AppServiceError("untrusted application service verification lock")
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | _FILE_FLAGS, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if (
            not os.path.samestat(previous, info)
            or info.st_uid != _ROOT_UID
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
        ):
            raise AppServiceError("untrusted application service verification lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if not os.path.samestat(named, info) or named.st_ctime_ns != info.st_ctime_ns:
            raise AppServiceError("application service verification lock changed")
        yield
    finally:
        os.close(fd)


def _record(content: bytes) -> bytes:
    return hashlib.sha256(content).hexdigest().encode("ascii") + b"\n"


@dataclass(frozen=True)
class _Deployment:
    unit: str
    dirs: tuple[tuple[int, int], tuple[int, int]]
    base: _File
    dropin: _File
    executable: str
    identity: app_identity.IdentityPlan
    probe: app_health.ProbeConfig

    def record(self, observed: object) -> bytes:
        if not all(
            _EVIDENCE.fullmatch(value)
            for value in (self.executable, self.identity.evidence, self.probe.evidence)
        ):
            raise AppServiceError("missing deployment object evidence")
        if not _historical_invocation(observed):
            raise AppServiceError("invalid historical enrollment observation")
        data = {
            "version": 2,
            "unit": self.unit,
            "directories": self.dirs,
            "base": self.base.evidence(),
            "dropin": self.dropin.evidence(),
            "executable": self.executable,
            "identity_state": self.identity.evidence,
            "ids": _ids(self.identity),
            "probe": self.probe.evidence,
            "observed_healthy": observed,
        }
        return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def _receipt_proof(unit: str, receipt: _File) -> bytes:
    if receipt.generation is None:
        raise AppServiceError("missing trusted enrollment receipt generation")
    return (
        f"lhm-app-service-v2 {unit} {receipt.generation.hex()} "
        f"{hashlib.sha256(receipt.content).hexdigest()}\n"
    ).encode("ascii")


def _historical_invocation(observed: object) -> bool:
    if not isinstance(observed, dict) or observed.keys() != {
        "manager",
        "pid",
        "invocation",
        "start_ticks",
    }:
        return False
    manager, pid = observed["manager"], observed["pid"]
    invocation, start = observed["invocation"], observed["start_ticks"]
    return (
        isinstance(manager, str)
        and _MANAGER_ID.fullmatch(manager) is not None
        and type(pid) is int
        and 1 < pid < 2**31
        and isinstance(invocation, str)
        and _INVOCATION.fullmatch(invocation) is not None
        and invocation != "0" * 32
        and type(start) is int
        and 0 < start < 2**64
    )


def _verify_record(
    parent: int,
    dropdir: int,
    unit: str,
    receipt: _File,
    dropin: _File,
    identity: app_identity.IdentityPlan,
    probe: app_health.ProbeConfig,
) -> None:
    marked = _read_file(dropdir, _APPLIED, 0o600, marked=True)
    proof = _read_file(dropdir, _APPLIED_PROOF, 0o600)
    if (
        marked is None
        or marked.stamp != receipt.stamp
        or marked.content != receipt.content
        or proof is None
        or proof.content != _receipt_proof(unit, marked)
    ):
        raise AppServiceError("enrollment receipt does not match its independent trusted proof")
    try:
        parsed = json.loads(receipt.content)
    except (ValueError, RecursionError):
        raise AppServiceError("invalid enrollment receipt") from None
    if not isinstance(parsed, dict):
        raise AppServiceError("invalid enrollment receipt")
    prepped = app_unit.plan_enrollment(unit)
    base = _read_file(parent, unit, 0o644)
    if base is None or base.content != prepped.base.encode("ascii"):
        raise AppServiceError("enrolled base fragment changed")
    deployment = _Deployment(
        unit,
        _directory_ids(parent, dropdir, unit),
        base,
        dropin,
        prepped.evidence,
        identity,
        probe,
    )
    if (
        receipt.content != deployment.record(parsed.get("observed_healthy"))
        or _read_file(dropdir, _APPLIED, 0o600, marked=True) != marked
        or _read_file(dropdir, _APPLIED_PROOF, 0o600) != proof
        or _read_file(dropdir, _DROP_IN, 0o644) != dropin
        or _read_file(parent, unit, 0o644) != base
    ):
        raise AppServiceError("enrollment receipt does not match the current deployment objects")


@dataclass(frozen=True)
class _Snapshot:
    app: app_unit.AppUnit
    identity: app_identity.IdentityPlan
    probe: app_health.ProbeConfig
    runtime: dict[str, str]


def _ids(identity: app_identity.IdentityPlan) -> tuple[int, int]:
    if (
        identity.uid is None
        or identity.gid is None
        or min(identity.uid, identity.gid) <= 0
        or identity.create_account
        or identity.create_group
        or identity.create_state_dir
    ):
        raise AppServiceError(f"no ready dedicated identity and state; {_OFFLINE_CUTOVER}")
    return identity.uid, identity.gid


def _snapshot(runner: Runner, parent: int, unit: str, stem: str) -> _Snapshot:
    with _dropin_dir(parent, unit) as fd:
        if fd is None:
            raise AppServiceError(f"no existing managed configuration; {_OFFLINE_CUTOVER}")
        if _read(fd, _PENDING, 0o600) is not None:
            raise AppServiceError(
                f"incomplete transaction: {_UNIT_ROOT / f'{unit}.d' / _PENDING}; "
                "manual recovery required; do not restart with the original identity"
            )
        dropin = _read_file(fd, _DROP_IN, 0o644)
        applied = _read_file(fd, _APPLIED, 0o600)
        if dropin is None or applied is None:
            raise AppServiceError(f"no exact committed LHM configuration; {_OFFLINE_CUTOVER}")
        config = app_health.load_probe(stem)
        try:
            identity = app_identity.inspect_identity(stem, unit=unit)
            app = app_unit.verify_app_unit(runner, unit, state_owner=_ids(identity))
        except (app_identity.IdentityError, app_unit.AppUnitError) as exc:
            raise AppServiceError(f"{exc}; {_OFFLINE_CUTOVER}") from None
        if identity.state_dir != Path("/var/lib") / stem:
            raise AppServiceError("unexpected application state directory")
        if (
            app.dropin_path != _UNIT_ROOT / f"{unit}.d" / _DROP_IN
            or app.dropin.encode("ascii") != dropin.content
            or app.disposition is not app_unit.AppUnitDisposition.CURRENT
        ):
            raise AppServiceError("application drop-in changed during inspection")
        if app.enrolled_base:
            _verify_record(parent, fd, unit, applied, dropin, identity, config)
        elif (
            applied.content != _record(dropin.content)
            or _read_file(fd, _APPLIED_PROOF, 0o600) is not None
        ):
            raise AppServiceError(f"no exact committed LHM configuration; {_OFFLINE_CUTOVER}")
    runtime = _runtime(runner, unit)
    if runtime["User"] != stem or runtime["Group"] != stem:
        raise AppServiceError(f"application identity is not proven non-root; {_OFFLINE_CUTOVER}")
    _verified_generation(app, runtime)
    return _Snapshot(app, identity, config, runtime)


def _process_generation(runtime: dict[str, str]) -> tuple[int, str]:
    pid, invocation = runtime["MainPID"], runtime["InvocationID"]
    if (
        runtime["ActiveState"] != "active"
        or runtime["SubState"] != "running"
        or not _PID.fullmatch(pid)
        or int(pid) <= 1
        or not _INVOCATION.fullmatch(invocation)
        or invocation == "0" * 32
        or runtime["ControlPID"] != "0"
        or runtime["Job"] not in {"", "0"}
    ):
        raise AppServiceError("application unit is not running a stable invocation without a job")
    return int(pid), invocation


def _verified_generation(app: app_unit.AppUnit, runtime: dict[str, str]) -> app_unit.AppProcess:
    generation = _process_generation(runtime)
    process = app.process
    if process is None or (process.pid, process.invocation_id) != generation:
        raise AppServiceError("independent application process evidence does not match")
    return process


def _verified_probe(
    runner: Runner,
    config: app_health.ProbeConfig,
    ids: tuple[int, int],
    *,
    generation: app_unit.AppProcess,
) -> None:
    result = app_health.probe(
        runner,
        config,
        expected_process=(generation.pid, generation.invocation_id),
        expected_ids=ids,
        wait_for_listener=True,
    )
    process = result.process
    if (
        result.config != config
        or (process.pid, process.invocation_id, process.start_ticks)
        != (generation.pid, generation.invocation_id, generation.start_ticks)
        or process.uids != (ids[0],) * 4
        or process.gids != (ids[1],) * 4
        or process.groups not in {(), (ids[1],)}
    ):
        raise AppServiceError("application process UID, GID or groups do not match expectations")


def apply(
    runner: Runner,
    *,
    unit: str,
    user: str | None = None,
    group: str | None = None,
    state_directory: str | None = None,
) -> list[StepResult]:
    """Verify a proven LHM deployment; never migrate or modify a system unit."""
    try:
        stem = _stem(unit)
        if any(value is not None and value != stem for value in (user, group, state_directory)):
            raise AppServiceError("user, group and state directory must equal the unit stem")
        if _dry_run(runner):
            return [
                StepResult(
                    _NAME,
                    Status.PLANNED,
                    f"{unit}: verify existing LHM user/group {stem}, /var/lib/{stem} (0750), "
                    "UMask=0027 and health after live verification and consent; "
                    "no online installation or migration",
                )
            ]
        if not is_root():
            raise AppServiceError("application service apply requires effective root")
        parent = _open_system_dir()
        try:
            before = _snapshot(runner, parent, unit, stem)
            action = "Verify existing settings, current process and local health; no restart."
            if not confirm_once([f"Application service: {unit}", action], allow_bypass=False):
                return [StepResult(_NAME, Status.ABORTED, "confirmation not granted")]
            with _lock_existing(parent, unit):
                locked = _snapshot(runner, parent, unit, stem)
                if locked != before:
                    raise AppServiceError("application prerequisites changed after confirmation")
                process = _verified_generation(locked.app, locked.runtime)
                _verified_probe(runner, locked.probe, _ids(locked.identity), generation=process)
                if _snapshot(runner, parent, unit, stem) != locked:
                    raise AppServiceError("application changed while verifying current health")
                detail = f"{unit}: existing LHM settings, process and health verified; no changes"
                return [StepResult(_NAME, Status.OK, detail)]
        finally:
            os.close(parent)
    except (*_ERRORS, KeyboardInterrupt) as exc:
        reason = "interrupted; verify transaction state"
        if not isinstance(exc, KeyboardInterrupt):
            reason = str(exc)
        return [StepResult(_NAME, Status.FAIL, reason)]


class AppServiceModule:
    name = _NAME
    description = "Verify one explicitly named, already-managed application service"
    implemented = True

    def apply(
        self,
        runner: Runner,
        *,
        unit: str,
        user: str | None = None,
        group: str | None = None,
        state_directory: str | None = None,
    ) -> list[StepResult]:
        return apply(runner, unit=unit, user=user, group=group, state_directory=state_directory)
