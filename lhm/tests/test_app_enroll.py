"""Fresh enrollment against real temporary artifacts and offline host doubles."""

from __future__ import annotations

import errno
import fcntl
import json
import os
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path, PurePosixPath
from unittest.mock import Mock

import pytest
from test_app_enroll_unit import OWNER as PRESTART_OWNER
from test_app_enroll_unit import EnrollmentHost, fresh, installed  # noqa: F401 - pytest fixtures

from lhm.core import app_health, app_identity, app_manager, app_start, app_unit, confirm
from lhm.core.mutations import mutation_mode
from lhm.core.report import Status, StepResult
from lhm.core.runner import Runner
from lhm.modules import app_enroll, app_service

STEM = "alpha"
UNIT = f"{STEM}.service"
STATE = Path("/var/lib") / STEM
IDS = (990, 991)
FRESH = app_identity.IdentityPlan(STATE, True, True, True)
READY = app_identity.IdentityPlan(STATE, False, False, False, *IDS, evidence="1" * 64)
PROC = app_unit.AppProcess(101, 202, "a" * 32)
PROBE = app_health.ProbeConfig(STEM, 8080, "/healthz", "ok\n", evidence="2" * 64)
JOB = "/org/freedesktop/systemd1/job/42"
JOB_BYTES = JOB.encode("ascii")
OTHER_JOB = b"/org/freedesktop/systemd1/job/99"


class StartBus:
    unit = UNIT.encode("ascii")
    manager_id = "0" * 32 + ":1.5"

    def __init__(self, host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
        self.host = host
        self.events: list[app_start._Event] = []
        self.clock = 10_000_000
        self.submitted_events = [
            app_start._Event(JOB_BYTES, None),
            app_start._Event(JOB_BYTES, b"done"),
        ]
        self.reply = JOB_BYTES
        self.fail_reference = False
        self.merge_queued_job = False
        self.gen = app_start.Generation(PROC.pid, PROC.invocation_id, self.clock + 1)
        monkeypatch.setattr(app_start, "monotonic_ns", lambda: self.clock * 1000)

    def fence(self) -> None:
        if len(self.events) > 2:
            raise app_start.StartError("ambiguous systemd job history")

    def manager(self, method: bytes, result: bytes, signature: bytes, *args: bytes) -> bytes | None:
        if method == b"Reload":
            assert (result, signature, args) == (b"", b"", ())
            assert self.host.pending.exists() and self.host.identity == READY
            assert self.host.fragment.read_text() == self.host.plan.base
            assert self.host.dropin.read_text() == self.host.plan.dropin
            self.host.events.append("Reload")
            return None
        if method in {b"RefUnit", b"GetUnit", b"UnrefUnit"}:
            assert signature == b"s" and args == (self.unit,)
            self.host.events.append(method.decode("ascii"))
            if method == b"RefUnit" and self.fail_reference:
                raise app_start.StartError("RefUnit refused")
            if method == b"GetUnit":
                assert result == b"o"
                if self.merge_queued_job and self.host.events.count("GetUnit") == 2:
                    self.events.append(app_start._Event(JOB_BYTES, None))
                return app_manager.unit_object(UNIT).encode("ascii")
            assert result == b""
            return None
        assert (method, result, signature, args) == (
            b"StartUnit",
            b"o",
            b"ss",
            (self.unit, b"fail"),
        )
        assert "verify-prestart" in self.host.events
        assert self.host.events.count("RefUnit") == 1 and self.host.events.count("GetUnit") == 2
        assert b"start-submission" in self.host.pending.read_bytes()
        self.host.events.append("StartUnit")
        self.host.started = True
        self.clock += 2
        self.events.extend(self.submitted_events)
        return self.reply

    def drain(self) -> None:
        self.fence()

    def wait(self, remaining_usec: int) -> None:
        assert remaining_usec > 0
        self.clock += remaining_usec

    def generation(self) -> app_start.Generation:
        return self.gen


class Host:
    def __init__(self, root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.root = root
        self.fragment = root / UNIT
        self.directory = root / f"{UNIT}.d"
        self.dropin = self.directory / app_service._DROP_IN
        self.pending = self.directory / app_service._PENDING
        self.applied = self.directory / app_service._APPLIED
        self.applied_proof = self.directory / app_service._APPLIED_PROOF
        self.lock = root / f".{UNIT}.d.lhm.lock"
        self.events: list[str] = []
        self.runner = Runner(exec_fn=self.execute)
        self.plan = app_unit.EnrollmentPlan(
            STEM,
            UNIT,
            self.fragment,
            app_unit._enrollment_base(STEM),
            self.dropin,
            app_unit._dropin(STEM),
            "3" * 64,
        )
        self.identity = FRESH
        self.started = False
        self.process = PROC
        self.bus = StartBus(self, monkeypatch)
        self.approve = Mock(side_effect=self.confirm)
        self.inspect_absence = Mock(side_effect=self.absence)
        self.prestart = Mock(side_effect=self.verify_prestart)
        self.provision = Mock(side_effect=self.ensure_identity)
        self.health = Mock(side_effect=self.probe)
        monkeypatch.setattr(app_service, "_UNIT_ROOT", root)
        monkeypatch.setattr(app_service, "_ROOT_UID", os.geteuid())
        # Use the real fd-attached xattr semantics without host CAP_SYS_ADMIN.
        monkeypatch.setattr(app_service, "_RECEIPT_XATTR", "user.lhm_app_receipt_test")
        monkeypatch.setattr(app_service, "_open_system_dir", lambda: os.open(root, os.O_DIRECTORY))
        monkeypatch.setattr(app_service, "_runtime", self.runtime)
        monkeypatch.setattr(app_service, "is_root", lambda: True)
        monkeypatch.setattr(app_enroll, "is_root", lambda: True)
        monkeypatch.setattr(app_enroll, "confirm_once", self.approve)
        monkeypatch.setattr(app_start, "observe", self.observe)
        monkeypatch.setattr(app_unit, "plan_enrollment", self.check_artifact)
        monkeypatch.setattr(app_unit, "verify_app_unit_absent", self.inspect_absence)
        monkeypatch.setattr(app_unit, "verify_app_unit_prestart", self.prestart)
        monkeypatch.setattr(app_unit, "verify_app_unit", self.verify_active)
        monkeypatch.setattr(app_health, "load_probe", self.load_probe)
        monkeypatch.setattr(app_identity, "inspect_identity", self.inspect_identity)
        monkeypatch.setattr(app_identity, "ensure_identity", self.provision)
        monkeypatch.setattr(app_service, "_verified_probe", self.health)

    def check_artifact(self, unit: str) -> app_unit.EnrollmentPlan:
        assert unit == UNIT
        self.events.append("artifact")
        return self.plan

    def load_probe(self, stem: str) -> app_health.ProbeConfig:
        assert stem == STEM
        self.events.append("load-probe")
        return PROBE

    def absence(self, runner: Runner, unit: str) -> tuple[int, tuple[PurePosixPath, ...], str]:
        assert (runner, unit) == (self.runner, UNIT)
        assert not self.fragment.exists() and not self.directory.exists()
        self.events.append("absence")
        if self.lock.exists():
            self.assert_locked()
        return 252, (PurePosixPath("/etc/systemd/system"),), "dpkg-evidence"

    def confirm(self, lines: list[str], *, allow_bypass: bool) -> bool:
        assert allow_bypass is False
        assert not self.lock.exists()
        assert "maintenance" in " ".join(lines)
        assert self.events == ["artifact", "load-probe", "inspect-identity", "absence"]
        self.events.append("consent")
        return True

    def inspect_identity(self, stem: str, *, unit: str) -> app_identity.IdentityPlan:
        assert (stem, unit) == (STEM, UNIT)
        self.events.append("inspect-identity")
        return self.identity

    def assert_locked(self) -> None:
        with self.lock.open("rb") as handle, pytest.raises(BlockingIOError):
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def ensure_identity(
        self, stem: str, *, unit: str, runner: Runner, confirmed: bool, require_fresh: bool
    ) -> app_identity.IdentityPlan:
        assert (stem, unit, runner, confirmed) == (STEM, UNIT, self.runner, True)
        assert require_fresh is True
        self.assert_locked()
        assert json.loads(self.pending.read_bytes())["unit"] == UNIT
        assert self.pending.stat().st_mode & 0o777 == 0o600
        assert not self.dropin.exists() and not self.fragment.exists()
        self.events.append("provision")
        self.identity = READY
        return READY

    def verify_prestart(
        self,
        runner: Runner,
        unit: str,
        *,
        state_owner: tuple[int, int],
        manager_call: app_unit.EnrollmentManagerCall,
    ) -> app_unit.AppUnit:
        assert (runner, unit, state_owner) == (self.runner, UNIT, IDS)
        assert self.events[-1] == "Reload"
        self.events.append("verify-prestart")
        assert manager_call("RefUnit", "", "s", unit) is None
        for _ in range(2):
            assert manager_call("GetUnit", "o", "s", unit) == app_manager.unit_object(unit)
        return app_unit.AppUnit(
            STEM,
            UNIT,
            self.dropin,
            self.plan.dropin,
            app_unit.AppUnitDisposition.CONFIGURED,
            "inactive",
            "installed-evidence",
            enrolled_base=True,
        )

    def verify_active(
        self, runner: Runner, unit: str, *, state_owner: tuple[int, int]
    ) -> app_unit.AppUnit:
        assert (runner, unit, state_owner) == (self.runner, UNIT, IDS)
        assert self.started
        self.events.append("verify-active")
        return app_unit.AppUnit(
            STEM,
            UNIT,
            self.dropin,
            self.plan.dropin,
            app_unit.AppUnitDisposition.CURRENT,
            "active",
            "installed-evidence",
            self.process,
            enrolled_base=True,
        )

    def runtime(self, runner: Runner, unit: str) -> dict[str, str]:
        assert (runner, unit) == (self.runner, UNIT)
        return {
            "ActiveState": "active" if self.started else "inactive",
            "SubState": "running" if self.started else "dead",
            "MainPID": str(self.process.pid) if self.started else "0",
            "InvocationID": self.process.invocation_id if self.started else "",
            "ControlPID": "0",
            "Job": "0",
            "User": STEM,
            "Group": STEM,
        }

    def probe(
        self,
        runner: Runner,
        probe: app_health.ProbeConfig,
        ids: tuple[int, int],
        *,
        generation: app_unit.AppProcess,
    ) -> None:
        assert (runner, probe, ids, generation) == (self.runner, PROBE, IDS, self.process)
        self.events.append("health")
        if self.pending.exists():
            assert not self.applied.exists()  # No circular receipt-based verification.

    def execute(self, argv: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        raise AssertionError(f"unexpected external command: {argv}")

    @contextmanager
    def observe(self, unit: str) -> Iterator[app_start.Start]:
        assert unit == UNIT
        self.events.append("subscribe")
        assert not list(self.root.iterdir())
        start = app_start.Start(self.bus)
        try:
            start.verify_idle()
            yield start
        finally:
            start.release()

    def enroll(self) -> StepResult:
        return app_enroll.enroll(self.runner, unit=UNIT)[0]


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Host:
    return Host(tmp_path, monkeypatch)


def test_real_prestart_uses_the_observer_reference_contract(request: pytest.FixtureRequest) -> None:
    installed_host: EnrollmentHost = request.getfixturevalue("installed")

    class ReferenceBus:
        unit = str(installed_host.unit["Id"]).encode("ascii")
        manager_id = StartBus.manager_id
        events: list[app_start._Event] = []

        def manager(
            self, method: bytes, result: bytes, signature: bytes, *args: bytes
        ) -> bytes | None:
            if method == b"UnrefUnit":
                assert (result, signature, args) == (b"", b"s", (self.unit,))
                installed_host.referenced = False
                return None
            observed = installed_host.manager_call(
                method.decode(),
                result.decode(),
                signature.decode(),
                *(arg.decode() for arg in args),
            )
            return observed.encode("ascii") if isinstance(observed, str) else None

        def fence(self) -> None:
            pytest.fail("prestart cannot submit")

        def drain(self) -> None:
            pytest.fail("prestart cannot wait for a job")

        def wait(self, remaining_usec: int) -> None:
            pytest.fail("prestart cannot wait for a job")

        def generation(self) -> app_start.Generation:
            pytest.fail("prestart cannot verify a running process")

    start = app_start.Start(ReferenceBus())
    unit = str(installed_host.unit["Id"])
    plan = app_unit.verify_app_unit_prestart(
        installed_host.runner,
        unit,
        state_owner=PRESTART_OWNER,
        manager_call=start.manager_call,
        root=installed_host.root,
    )
    assert plan.active_state == "inactive" and plan.process is None
    assert installed_host.pinned_calls == ["RefUnit", "GetUnit", "GetUnit"]
    assert installed_host.referenced
    start.release()
    assert not installed_host.referenced


def test_fresh_enrollment_publishes_dropin_before_base_and_compatible_receipt(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = app_enroll._publish

    def publish(
        parent: int, name: str, data: bytes, mode: int, *, generation: bytes | None = None
    ) -> app_service._File:
        host.events.append(f"publish:{name}")
        if name == app_service._APPLIED_PROOF:
            assert host.applied.exists() and host.pending.exists()
        return original(parent, name, data, mode, generation=generation)

    monkeypatch.setattr(app_enroll, "_publish", publish)
    result = host.enroll()
    assert result.status is Status.OK, result.detail
    assert host.events.index("provision") < host.events.index(f"publish:{app_service._DROP_IN}")
    assert host.events.index(f"publish:{app_service._DROP_IN}") < host.events.index(
        f"publish:{UNIT}"
    )
    assert host.events.index("subscribe") < host.events.index("verify-prestart")
    assert host.events.index("StartUnit") < host.events.index("verify-active")
    assert host.events.index("health") < host.events.index(f"publish:{app_service._APPLIED}")
    assert host.events.index(f"publish:{app_service._APPLIED}") < host.events.index(
        f"publish:{app_service._APPLIED_PROOF}"
    )
    assert host.events.index(f"publish:{app_service._APPLIED}") < host.events.index("UnrefUnit")
    assert host.pending.exists() is False
    receipt = json.loads(host.applied.read_bytes())
    assert receipt["observed_healthy"] == {
        "manager": StartBus.manager_id,
        "pid": PROC.pid,
        "invocation": PROC.invocation_id,
        "start_ticks": PROC.start_ticks,
    }
    assert receipt["ids"] == list(IDS)
    text = host.fragment.read_text()
    assert f"User={STEM}\nGroup={STEM}\n" in text
    assert "[Install]" not in text
    host.approve.assert_called_once()
    assert host.inspect_absence.call_count == 2 and host.events.count("StartUnit") == 1

    monkeypatch.setattr(app_service, "confirm_once", Mock(return_value=True))
    result = app_service.apply(host.runner, unit=UNIT)[0]
    assert result.status is Status.OK, result.detail
    host.process = replace(PROC, pid=103, invocation_id="b" * 32)
    result = app_service.apply(host.runner, unit=UNIT)[0]
    assert result.status is Status.OK, result.detail  # Fresh independent proof, not historical PID.
    host.health.side_effect = app_health.HealthError("new invocation is not healthy")
    assert app_service.apply(host.runner, unit=UNIT)[0].status is Status.FAIL


@pytest.mark.parametrize("kind", ["base", "dropin-directory", "lock", "identity", "manager"])
def test_existing_or_unverifiable_target_is_refused_before_prompt(host: Host, kind: str) -> None:
    if kind == "base":
        host.fragment.symlink_to("missing")
    elif kind == "dropin-directory":
        host.directory.mkdir()
        host.applied.touch()
        host.pending.touch()
    elif kind == "lock":
        host.lock.touch()
    elif kind == "identity":
        host.identity = READY
    else:
        host.inspect_absence.side_effect = app_unit.AppUnitError("manager evidence unavailable")
    assert host.enroll().status is Status.FAIL
    host.approve.assert_not_called()
    host.provision.assert_not_called()
    assert not host.runner.history


def test_dry_run_and_non_tty_bypass_cannot_mutate(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    host.runner.dry_run = True
    assert host.enroll().status is Status.PLANNED
    assert not host.events
    host.runner.dry_run = False
    with mutation_mode(dry_run=True):
        assert host.enroll().status is Status.PLANNED
    assert not host.events
    monkeypatch.setattr(app_enroll, "confirm_once", confirm.confirm_once)
    monkeypatch.setenv(confirm.BYPASS_ENV, "1")
    monkeypatch.setattr(confirm.sys.stdin, "isatty", lambda: False)
    assert host.enroll().status is Status.ABORTED
    assert not list(host.root.iterdir())
    host.provision.assert_not_called()
    assert not host.runner.history


@pytest.mark.parametrize(
    ("owner", "attr", "error"),
    [
        (app_unit, "plan_enrollment", app_unit.AppUnitError("untrusted native artifact")),
        (app_health, "load_probe", app_health.HealthError("untrusted probe artifact")),
    ],
)
def test_untrusted_artifact_is_refused_before_prompt(
    host: Host, monkeypatch: pytest.MonkeyPatch, owner: object, attr: str, error: ValueError
) -> None:
    monkeypatch.setattr(owner, attr, Mock(side_effect=error))
    assert host.enroll().status is Status.FAIL
    host.approve.assert_not_called()
    host.provision.assert_not_called()
    assert not list(host.root.iterdir())


def test_changed_artifact_after_approval_is_refused_under_lock(host: Host) -> None:
    def approve(lines: list[str], *, allow_bypass: bool) -> bool:
        assert host.confirm(lines, allow_bypass=allow_bypass)
        host.plan = replace(host.plan, evidence="4" * 64)
        return True

    host.approve.side_effect = approve
    assert host.enroll().status is Status.FAIL
    assert host.inspect_absence.call_count == 2
    host.provision.assert_not_called()
    assert not host.directory.exists()


def test_pending_is_fsynced_before_provisioning(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_fsync = os.fsync

    def fsync(fd: int) -> None:
        real_fsync(fd)
        if host.pending.exists() and os.path.samestat(os.fstat(fd), host.directory.stat()):
            host.events.append("pending-dir-fsynced")

    monkeypatch.setattr(app_enroll.os, "fsync", fsync)
    assert host.enroll().status is Status.OK
    assert host.events.index("pending-dir-fsynced") < host.events.index("provision")


def test_no_replace_publication_preserves_competing_file(host: Host) -> None:
    def provision(
        stem: str, *, unit: str, runner: Runner, confirmed: bool, require_fresh: bool
    ) -> app_identity.IdentityPlan:
        identity = host.ensure_identity(
            stem, unit=unit, runner=runner, confirmed=confirmed, require_fresh=require_fresh
        )
        host.fragment.write_bytes(b"foreign fragment")
        return identity

    host.provision.side_effect = provision
    assert host.enroll().status is Status.FAIL
    assert host.fragment.read_bytes() == b"foreign fragment"
    assert host.pending.exists() and host.dropin.exists() and not host.applied.exists()
    assert not host.runner.history


def test_prestart_rejection_leaves_pending_hardened_files_and_no_start(host: Host) -> None:
    host.prestart.side_effect = app_unit.AppUnitError("independent manager check failed")
    assert host.enroll().status is Status.FAIL
    assert host.pending.exists() and host.dropin.exists() and not host.applied.exists()
    assert host.identity == READY and host.events[-1] == "Reload"
    assert not host.started


def test_unsupported_job_observation_is_refused_without_mutation(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    @contextmanager
    def unavailable(unit: str) -> Iterator[app_start.Start]:
        raise app_start.StartError("systemd enrollment lacks supported RefUnit")
        yield  # pragma: no cover

    monkeypatch.setattr(app_start, "observe", unavailable)
    result = host.enroll()
    assert result.status is Status.FAIL and "RefUnit" in result.detail
    assert not list(host.root.iterdir())
    host.provision.assert_not_called()
    assert not host.runner.history


def test_refusal_to_pin_never_starts_or_removes_the_pending_deployment(host: Host) -> None:
    host.bus.fail_reference = True
    result = host.enroll()
    assert result.status is Status.FAIL and "RefUnit refused" in result.detail
    assert host.pending.exists() and host.fragment.exists() and not host.applied.exists()
    assert "do not retry" in result.detail
    assert "UnrefUnit" not in host.events and not host.started


@pytest.mark.parametrize(
    "events",
    [
        [app_start._Event(OTHER_JOB, None), app_start._Event(OTHER_JOB, b"done")],
        [app_start._Event(JOB_BYTES, None), app_start._Event(OTHER_JOB, b"done")],
        [app_start._Event(JOB_BYTES, None), app_start._Event(JOB_BYTES, b"failed")],
        [app_start._Event(JOB_BYTES, None), app_start._Event(JOB_BYTES, b"skipped")],
        [app_start._Event(JOB_BYTES, None)],  # No matching completion.
    ],
)
def test_running_unit_cannot_commit_without_exact_done_job(
    host: Host, events: list[app_start._Event]
) -> None:
    host.bus.submitted_events = events
    result = host.enroll()
    assert result.status is Status.FAIL
    assert JOB in result.detail
    assert f"MainPID={PROC.pid} InvocationID={PROC.invocation_id}" in result.detail
    assert b'"start_job"' in host.pending.read_bytes() and not host.applied.exists()
    host.health.assert_not_called()
    assert not host.runner.history  # Neither stop nor cancel.


@pytest.mark.parametrize("evidence", ["healthy", "wrong-pid", "unhealthy"])
def test_benign_merged_job_requires_independent_evidence(host: Host, evidence: str) -> None:
    host.bus.merge_queued_job = True
    host.bus.submitted_events = [app_start._Event(JOB_BYTES, b"done")]
    if evidence == "unhealthy":
        host.health.side_effect = app_health.HealthError("unhealthy running invocation")
    if evidence == "wrong-pid":
        host.bus.gen = replace(host.bus.gen, pid=PROC.pid + 1)
    result = host.enroll()
    healthy = evidence == "healthy"
    assert result.status is (Status.OK if healthy else Status.FAIL), result.detail
    assert host.applied.exists() is healthy
    assert host.pending.exists() is not healthy
    assert host.health.call_count == int(evidence != "wrong-pid")
    assert not host.runner.history


def _substitute(path: Path) -> None:
    duplicate = path.with_name("same-bytes-copy")
    duplicate.write_bytes(path.read_bytes())
    duplicate.chmod(path.stat().st_mode & 0o777)
    os.replace(duplicate, path)


@pytest.mark.parametrize("artifact", ["fragment", "dropin"])
def test_same_content_substitution_during_enrollment_cannot_commit(
    host: Host, artifact: str
) -> None:
    def changed_probe(
        runner: Runner,
        config: app_health.ProbeConfig,
        ids: tuple[int, int],
        *,
        generation: app_unit.AppProcess,
    ) -> None:
        host.probe(runner, config, ids, generation=generation)
        _substitute(getattr(host, artifact))

    host.health.side_effect = changed_probe
    result = host.enroll()
    assert result.status is Status.FAIL and "replaced or changed" in result.detail
    assert host.pending.exists() and not host.applied.exists()


@pytest.mark.parametrize("artifact", ["fragment", "dropin", "applied"])
def test_same_content_substitution_does_not_verify_as_enrolled(
    host: Host, artifact: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert host.enroll().status is Status.OK
    _substitute(getattr(host, artifact))
    approve = Mock(return_value=True)
    monkeypatch.setattr(app_service, "confirm_once", approve)
    result = app_service.apply(host.runner, unit=UNIT)[0]
    assert result.status is Status.FAIL
    assert (
        "generation is unavailable" if artifact == "applied" else "does not match"
    ) in result.detail
    approve.assert_not_called()


def test_reused_receipt_inode_with_same_bytes_and_different_generation_is_refused(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert host.enroll().status is Status.OK
    original = host.applied.stat()
    generation = os.getxattr(host.applied, app_service._RECEIPT_XATTR)
    _substitute(host.applied)
    different = bytes([generation[0] ^ 1]) + generation[1:]
    os.setxattr(host.applied, app_service._RECEIPT_XATTR, different)
    read_file = app_service._read_file

    def reused_inode(
        parent: int, name: str, mode: int, *, marked: bool = False
    ) -> app_service._File | None:
        observed = read_file(parent, name, mode, marked=marked)
        if observed is not None and name == app_service._APPLIED:
            return replace(observed, stamp=(original.st_dev, original.st_ino, original.st_ctime_ns))
        return observed

    monkeypatch.setattr(app_service, "_read_file", reused_inode)
    result = app_service.apply(host.runner, unit=UNIT)[0]
    assert result.status is Status.FAIL and "independent trusted proof" in result.detail


def test_receipt_bytes_are_bound_to_independent_proof(host: Host) -> None:
    assert host.enroll().status is Status.OK
    data = host.applied.read_bytes()
    assert (PROC.invocation_id.encode()) in data
    host.applied.write_bytes(data.replace(PROC.invocation_id.encode(), b"f" * 32))
    result = app_service.apply(host.runner, unit=UNIT)[0]
    assert result.status is Status.FAIL and "independent trusted proof" in result.detail


def test_interrupted_before_proof_publication_leaves_no_committed_enrollment(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    publish = app_enroll._publish

    def interrupted(
        parent: int, name: str, data: bytes, mode: int, *, generation: bytes | None = None
    ) -> app_service._File:
        if name == app_service._APPLIED_PROOF:
            raise KeyboardInterrupt
        return publish(parent, name, data, mode, generation=generation)

    monkeypatch.setattr(app_enroll, "_publish", interrupted)
    assert host.enroll().status is Status.FAIL
    assert host.applied.exists() and host.pending.exists() and not host.applied_proof.exists()
    assert "incomplete transaction" in app_service.apply(host.runner, unit=UNIT)[0].detail
    host.pending.unlink()  # Missing pending cannot make a marked receipt without its proof valid.
    assert "independent trusted proof" in app_service.apply(host.runner, unit=UNIT)[0].detail


def test_unsupported_receipt_xattr_never_publishes_receipt_or_proof(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unsupported(fd: int, name: str, value: bytes, flags: int) -> None:
        raise OSError(errno.ENOTSUP, "no receipt xattr support")

    monkeypatch.setattr(os, "setxattr", unsupported)
    result = host.enroll()
    assert result.status is Status.FAIL and "trusted enrollment receipt generation" in result.detail
    assert host.pending.exists() and not host.applied.exists() and not host.applied_proof.exists()


def test_competing_already_queued_job_blocks_submission(host: Host) -> None:
    host.bus.events.append(app_start._Event(OTHER_JOB, None))
    result = host.enroll()
    assert result.status is Status.FAIL
    assert "competing systemd job" in result.detail
    assert not host.started and not host.pending.exists() and not host.applied.exists()
    host.health.assert_not_called()


def test_ambiguous_submission_does_not_cancel_any_job(host: Host) -> None:
    host.bus.reply = b"/unrecognized/job"
    assert host.enroll().status is Status.FAIL
    assert host.events[-2:] == ["StartUnit", "UnrefUnit"]
    assert b"start-submission" in host.pending.read_bytes()
    assert b"start_job" not in host.pending.read_bytes()
    assert not host.applied.exists()
    assert not host.runner.history


@pytest.mark.parametrize(
    "generation",
    [
        app_start.Generation(PROC.pid, PROC.invocation_id, 9_999_999),
        app_start.Generation(PROC.pid + 1, PROC.invocation_id, 10_000_001),
        app_start.Generation(PROC.pid, "b" * 32, 10_000_001),
    ],
)
def test_stale_or_mismatched_invocation_cannot_commit(
    host: Host, generation: app_start.Generation
) -> None:
    host.bus.gen = generation
    assert host.enroll().status is Status.FAIL
    host.health.assert_not_called()
    assert host.pending.exists() and not host.applied.exists()


def test_competing_job_during_health_blocks_commit(host: Host) -> None:
    def probe(
        runner: Runner,
        config: app_health.ProbeConfig,
        ids: tuple[int, int],
        *,
        generation: app_unit.AppProcess,
    ) -> None:
        host.probe(runner, config, ids, generation=generation)
        host.bus.events.append(app_start._Event(OTHER_JOB, None))

    host.health.side_effect = probe
    result = host.enroll()
    assert result.status is Status.FAIL and "ambiguous systemd job" in result.detail
    host.health.assert_called_once()
    assert host.pending.exists() and not host.applied.exists()


def test_bad_health_retains_process_and_files_evidence_without_committing(host: Host) -> None:
    host.health.side_effect = app_health.HealthError("unexpected health response")
    result = host.enroll()
    assert result.status is Status.FAIL
    assert "manual recovery" in result.detail
    assert host.pending.exists() and not host.applied.exists()
    assert PROC.invocation_id.encode() in host.pending.read_bytes()
    assert host.fragment.exists() and host.dropin.exists() and host.identity == READY
    assert (
        f"ActiveState=active MainPID={PROC.pid} InvocationID={PROC.invocation_id}" in result.detail
    )
    assert "may still be running" in result.detail
    assert not host.runner.history


def test_changed_generation_during_probe_cannot_commit(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    def verify_active(
        runner: Runner, unit: str, *, state_owner: tuple[int, int]
    ) -> app_unit.AppUnit:
        observed = host.verify_active(runner, unit, state_owner=state_owner)
        if "health" in host.events:
            return replace(observed, process=replace(PROC, start_ticks=PROC.start_ticks + 1))
        return observed

    monkeypatch.setattr(app_unit, "verify_app_unit", verify_active)
    assert host.enroll().status is Status.FAIL
    host.health.assert_called_once()
    assert host.pending.exists() and not host.applied.exists()


def test_failed_final_directory_sync_restores_pending(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_fsync = os.fsync

    def fsync(fd: int) -> None:
        if (
            host.applied.exists()
            and not host.pending.exists()
            and os.path.samestat(os.fstat(fd), host.directory.stat())
        ):
            raise OSError("directory sync failed")
        real_fsync(fd)

    monkeypatch.setattr(app_enroll.os, "fsync", fsync)
    assert host.enroll().status is Status.FAIL
    assert host.applied.exists() and host.applied_proof.exists() and host.pending.exists()
    assert PROC.invocation_id.encode() in host.pending.read_bytes()
    result = app_service.apply(host.runner, unit=UNIT)[0]
    assert result.status is Status.FAIL and "incomplete transaction" in result.detail
