"""Fresh, explicitly authorized deployment of a single non-root application."""

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from uuid import uuid4

from lhm.core import app_health, app_identity, app_start, app_unit
from lhm.core.confirm import confirm_once, is_root
from lhm.core.report import Status, StepResult
from lhm.core.runner import Runner
from lhm.modules import app_service

_NAME = "app-enroll"


class EnrollmentError(app_service.AppServiceError):
    """The evidence or authorization does not permit fresh deployment."""


@dataclass(frozen=True)
class _Preflight:
    plan: app_unit.EnrollmentPlan
    absence: tuple[int, tuple[PurePosixPath, ...], str]
    identity: app_identity.IdentityPlan
    probe: app_health.ProbeConfig


def _missing(parent: int, entry: str) -> None:
    try:
        os.stat(entry, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise EnrollmentError(f"fresh deployment refused: {entry} already exists")


def _preflight(
    runner: Runner,
    parent: int,
    unit: str,
    stem: str,
) -> _Preflight:
    _missing(parent, unit)
    _missing(parent, f"{unit}.d")
    plan = app_unit.plan_enrollment(unit)
    if (
        plan.unit != unit
        or plan.basename != stem
        or plan.fragment_path != app_service._UNIT_ROOT / unit
        or plan.dropin_path != app_service._UNIT_ROOT / f"{unit}.d" / app_service._DROP_IN
    ):
        raise EnrollmentError("unexpected enrollment artifact destinations")
    probe = app_health.load_probe(stem)
    if not all(app_service._EVIDENCE.fullmatch(v) for v in (plan.evidence, probe.evidence)):
        raise EnrollmentError("missing root-controlled executable or probe object evidence")
    identity = app_identity.inspect_identity(stem, unit=unit)
    if identity != app_identity.IdentityPlan(Path("/var/lib") / stem, True, True, True):
        raise EnrollmentError("fresh deployment requires an absent account, group, state and proof")
    absence = app_unit.verify_app_unit_absent(runner, unit)
    return _Preflight(plan, absence, identity, probe)


def _publish(
    parent: int,
    name: str,
    data: bytes,
    mode: int,
    *,
    generation: bytes | None = None,
) -> app_service._File:
    temporary = f".lhm-enroll-{uuid4().hex}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | app_service._FILE_FLAGS
    fd = os.open(temporary, flags, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            if generation is not None:
                try:
                    os.setxattr(fd, app_service._RECEIPT_XATTR, generation, os.XATTR_CREATE)
                except OSError:
                    raise EnrollmentError(
                        "could not set trusted enrollment receipt generation"
                    ) from None
                if app_service._receipt_generation(fd) != generation:
                    raise EnrollmentError("could not verify the new trusted receipt generation")
            os.fsync(handle.fileno())
            app_identity._rename_noreplace(parent, temporary, parent, name)
            os.fsync(parent)
            published = app_service._File.observed(data, os.fstat(fd), generation)
            if (
                app_service._read_file(parent, name, mode, marked=generation is not None)
                != published
            ):
                raise EnrollmentError(f"published object changed: {name}")
            return published
    finally:
        try:
            os.unlink(temporary, dir_fd=parent)
        except FileNotFoundError:
            pass


def _journal(data: dict[str, object]) -> bytes:
    return json.dumps(data, sort_keys=True).encode("ascii") + b"\n"


def _append_pending(parent: int, expected: bytes, **record: object) -> bytes:
    name = app_service._PENDING
    if app_service._read(parent, name, 0o600) != expected:
        raise EnrollmentError("enrollment journal changed")
    named = os.stat(name, dir_fd=parent, follow_symlinks=False)
    flags = os.O_WRONLY | os.O_APPEND | os.O_NONBLOCK | app_service._FILE_FLAGS
    fd = os.open(name, flags, dir_fd=parent)
    with os.fdopen(fd, "ab") as handle:
        info = os.fstat(handle.fileno())
        if (
            not os.path.samestat(named, info)
            or info.st_uid != app_service._ROOT_UID
            or not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
        ):
            raise EnrollmentError("unsafe enrollment journal")
        entry = _journal(record)
        handle.write(entry)
        handle.flush()
        os.fsync(handle.fileno())
    return expected + entry


def _failure_runtime(runner: Runner, unit: str) -> str:
    # Even a matching StartUnit reply can refer to a merged job. Never cancel
    # it or submit a stop, and do not infer that a failed transaction stopped it.
    warning = "the service may still be running; no cancellation or stop attempted"
    try:
        runtime = app_service._runtime(runner, unit)
        state, pid, invocation = runtime["ActiveState"], runtime["MainPID"], runtime["InvocationID"]
        if (
            re.fullmatch(r"[a-z][a-z-]{0,31}", state)
            and re.fullmatch(r"[0-9]{1,10}", pid)
            and (invocation == "" or re.fullmatch(r"[0-9a-f]{32}", invocation))
        ):
            return (
                f"observed ActiveState={state} MainPID={pid} "
                f"InvocationID={invocation or '(none)'}; {warning}"
            )
    except (*app_service._ERRORS, UnicodeError, KeyboardInterrupt):
        pass
    return warning


def _running(
    runner: Runner,
    unit: str,
    stem: str,
    identity: app_identity.IdentityPlan,
    probe: app_health.ProbeConfig,
    prestart: app_unit.AppUnit,
) -> app_unit.AppUnit:
    ready = app_identity.inspect_identity(stem, unit=unit)
    if ready != identity or ready.evidence != identity.evidence:
        raise EnrollmentError("enrolled identity changed")
    current_probe = app_health.load_probe(stem)
    if current_probe != probe or current_probe.evidence != probe.evidence:
        raise EnrollmentError("application probe changed")
    app = app_unit.verify_app_unit(runner, unit, state_owner=app_service._ids(identity))
    if (
        app.unit != unit
        or app.dropin_path != prestart.dropin_path
        or app.evidence != prestart.evidence
        or app.dropin != prestart.dropin
    ):
        raise EnrollmentError("application input evidence changed after prestart")
    runtime = app_service._runtime(runner, unit)
    if runtime["User"] != stem or runtime["Group"] != stem:
        raise EnrollmentError("running application unit has an unexpected identity")
    app_service._verified_generation(app, runtime)
    return app


def _verify_artifacts(parent: int, dropdir: int, deployment: app_service._Deployment) -> None:
    unit = deployment.unit
    if (
        app_service._directory_ids(parent, dropdir, unit) != deployment.dirs
        or app_service._read_file(parent, unit, 0o644) != deployment.base
        or app_service._read_file(dropdir, app_service._DROP_IN, 0o644) != deployment.dropin
        or app_unit.plan_enrollment(unit).evidence != deployment.executable
    ):
        raise EnrollmentError("application deployment objects were replaced or changed")


def _deploy(
    runner: Runner,
    parent: int,
    dropdir: int,
    unit: str,
    stem: str,
    expected: _Preflight,
    start: app_start.Start,
) -> None:
    base = expected.plan.base.encode("ascii")
    dropin = expected.plan.dropin.encode("ascii")
    pending = _journal(
        {
            "operation": "fresh-enrollment",
            "unit": unit,
            "base_sha256": hashlib.sha256(base).hexdigest(),
            "dropin_sha256": hashlib.sha256(dropin).hexdigest(),
            "input_evidence": expected.plan.evidence,
        }
    )
    job = None
    may_be_loaded = False
    try:
        _publish(dropdir, app_service._PENDING, pending, 0o600)
        identity = app_identity.ensure_identity(
            stem, unit=unit, runner=runner, confirmed=True, require_fresh=True
        )
        ids = app_service._ids(identity)
        if identity.state_dir != Path("/var/lib") / stem or not app_service._EVIDENCE.fullmatch(
            identity.evidence
        ):
            raise EnrollmentError("missing provisioned application identity and state evidence")
        published_dropin = _publish(dropdir, app_service._DROP_IN, dropin, 0o644)
        may_be_loaded = True
        published_base = _publish(parent, unit, base, 0o644)
        deployment = app_service._Deployment(
            unit,
            app_service._directory_ids(parent, dropdir, unit),
            published_base,
            published_dropin,
            expected.plan.evidence,
            identity,
            expected.probe,
        )
        start.reload()
        prestart = app_unit.verify_app_unit_prestart(
            runner, unit, state_owner=ids, manager_call=start.manager_call
        )
        if (
            prestart.unit != unit
            or not prestart.enrolled_base
            or prestart.dropin_path != expected.plan.dropin_path
            or prestart.dropin != expected.plan.dropin
            or prestart.disposition is not app_unit.AppUnitDisposition.CONFIGURED
            or prestart.process is not None
            or prestart.active_state != "inactive"
            or not prestart.evidence
        ):
            raise EnrollmentError("application prerequisites changed before start")
        _verify_artifacts(parent, dropdir, deployment)
        ready = app_identity.inspect_identity(stem, unit=unit)
        probe = app_health.load_probe(stem)
        if (
            ready != identity
            or ready.evidence != identity.evidence
            or probe != expected.probe
            or probe.evidence != expected.probe.evidence
        ):
            raise EnrollmentError("identity or probe object changed before start")
        pending = _append_pending(dropdir, pending, phase="start-submission")
        job = start.submit()
        pending = _append_pending(dropdir, pending, start_job=job)
        generation = start.completed()
        app = _running(runner, unit, stem, identity, expected.probe, prestart)
        process = app.process
        if process is None or (process.pid, process.invocation_id) != (
            generation.pid,
            generation.invocation_id,
        ):
            raise EnrollmentError("running process does not match the pinned manager observation")
        pending = _append_pending(
            dropdir,
            pending,
            job_result="done",
            pid=process.pid,
            invocation=process.invocation_id,
            start_ticks=process.start_ticks,
            exec_start_usec=generation.start_usec,
        )
        start.verify(generation)
        app_service._verified_probe(runner, expected.probe, ids, generation=process)
        if (
            _running(runner, unit, stem, identity, expected.probe, prestart) != app
            or app_service._read(dropdir, app_service._PENDING, 0o600) != pending
        ):
            raise EnrollmentError("application changed during runtime and health verification")
        _verify_artifacts(parent, dropdir, deployment)
        start.verify(generation)
        observed = {
            "manager": start.manager_id,
            "pid": process.pid,
            "invocation": process.invocation_id,
            "start_ticks": process.start_ticks,
        }
        receipt = _publish(
            dropdir,
            app_service._APPLIED,
            deployment.record(observed),
            0o600,
            generation=os.urandom(16),
        )
        proof = _publish(
            dropdir, app_service._APPLIED_PROOF, app_service._receipt_proof(unit, receipt), 0o600
        )
        if (
            app_service._read_file(dropdir, app_service._APPLIED, 0o600, marked=True) != receipt
            or app_service._read_file(dropdir, app_service._APPLIED_PROOF, 0o600) != proof
        ):
            raise EnrollmentError("receipt or independent proof changed before transaction release")
        # Neither published file becomes usable until both are durable and pending is removed.
        try:
            os.unlink(app_service._PENDING, dir_fd=dropdir)
            os.fsync(dropdir)
        except (OSError, KeyboardInterrupt):
            if app_service._read(dropdir, app_service._PENDING, 0o600) is None:
                _publish(dropdir, app_service._PENDING, pending, 0o600)
            raise
    except (*app_service._ERRORS, app_start.StartError, UnicodeError, KeyboardInterrupt) as exc:
        reason = "enrollment interrupted" if isinstance(exc, KeyboardInterrupt) else str(exc)
        if job is not None:
            reason += f"; start job {job}"
        if may_be_loaded:
            reason += f"; {_failure_runtime(runner, unit)}"
        raise EnrollmentError(
            f"{reason}; keep pending, identity, data and non-root unit files for manual recovery; "
            "do not retry enrollment or restore a privileged unit"
        ) from None


def enroll(
    runner: Runner,
    *,
    unit: str,
    user: str | None = None,
    group: str | None = None,
    state_directory: str | None = None,
) -> list[StepResult]:
    """Deploy only a new unit under administrator-verified maintenance; never enable it."""
    lock_published = False
    try:
        stem = app_service._stem(unit)
        lock = f".{unit}.d.lhm.lock"
        if any(value is not None and value != stem for value in (user, group, state_directory)):
            raise EnrollmentError("user, group and state directory must equal the unit stem")
        if app_service._dry_run(runner):
            return [
                StepResult(
                    _NAME,
                    Status.PLANNED,
                    f"{unit}: fresh non-root enrollment and start only; no live checks performed",
                )
            ]
        if not is_root():
            raise EnrollmentError("fresh enrollment requires effective root")
        parent = app_service._open_system_dir()
        try:
            _missing(parent, lock)
            before = _preflight(runner, parent, unit, stem)
            if not confirm_once(
                [
                    f"Fresh application service: {unit}",
                    f"Create {stem} user/group and /var/lib/{stem}.",
                    "Publish a hardened non-root unit and start it once; never enable it.",
                    "Failure leaves evidence for manual recovery; no identity/data rollback.",
                    "Approve only if you have verified an exclusive maintenance window, "
                    "no running or legacy deployment, and no external activation or concurrent "
                    "changes to the reviewed application artifacts or systemd.",
                ],
                allow_bypass=False,
            ):
                return [StepResult(_NAME, Status.ABORTED, "confirmation not granted")]
            with app_start.observe(unit) as start:
                _publish(parent, lock, b"", 0o600)
                lock_published = True
                with app_service._lock_existing(parent, unit):
                    locked = _preflight(runner, parent, unit, stem)
                    if locked != before or locked.probe.evidence != before.probe.evidence:
                        raise EnrollmentError(
                            "fresh application prerequisites changed after approval"
                        )
                    start.verify_idle()
                    os.mkdir(f"{unit}.d", 0o755, dir_fd=parent)
                    os.fsync(parent)
                    with app_service._dropin_dir(parent, unit) as dropdir:
                        if dropdir is None:
                            raise EnrollmentError("enrollment drop-in directory disappeared")
                        os.fchmod(dropdir, 0o755)
                        _deploy(runner, parent, dropdir, unit, stem, locked, start)
            detail = f"{unit}: non-root configuration, runtime and health verified; not enabled"
            return [StepResult(_NAME, Status.OK, detail)]
        finally:
            os.close(parent)
    except (*app_service._ERRORS, app_start.StartError, UnicodeError, KeyboardInterrupt) as exc:
        reason = "enrollment interrupted" if isinstance(exc, KeyboardInterrupt) else str(exc)
        if lock_published:
            reason += "; enrollment lock retained"
        return [StepResult(_NAME, Status.FAIL, reason)]
