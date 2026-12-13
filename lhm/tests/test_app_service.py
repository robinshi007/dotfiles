"""One-unit verification with read-only fake systemd and temporary artifacts."""

import os
import subprocess
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from lhm.core import app_health, app_identity, app_unit
from lhm.core.files import locked_target
from lhm.core.mutations import mutation_mode
from lhm.core.report import Status, StepResult
from lhm.core.runner import Runner
from lhm.modules import app_service

STEM = "alpha"
UNIT = f"{STEM}.service"
IDS = (990, 991)
PROC = app_unit.AppProcess(100, 200, "a" * 32)
CONFIG = app_health.ProbeConfig(STEM, 8080, "/healthz", "ok\n")
CONTENT = app_unit._dropin(STEM).encode("ascii")


class Host:
    def __init__(self, root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.root = root
        self.dropin_dir = root / f"{UNIT}.d"
        self.dropin = self.dropin_dir / app_service._DROP_IN
        self.lock = root / f".{UNIT}.d.lhm.lock"
        self.runner = Runner(exec_fn=self.execute)
        self.provision = Mock(side_effect=AssertionError("verification must not provision"))
        self.confirm = Mock(return_value=True)
        self.identity = Mock(
            return_value=app_identity.IdentityPlan(
                Path("/var/lib") / STEM, False, False, False, *IDS
            )
        )
        self.unit = Mock(side_effect=self.verify_unit)
        self.probe = Mock(side_effect=AssertionError("unexpected HTTP probe"))
        self.process = PROC
        self.kernel_uid = IDS[0]
        self.runtime_user = STEM
        self.active = True
        monkeypatch.setattr(app_service, "_UNIT_ROOT", root)
        monkeypatch.setattr(app_service, "_ROOT_UID", os.geteuid())
        monkeypatch.setattr(app_service, "_open_system_dir", lambda: os.open(root, os.O_DIRECTORY))
        monkeypatch.setattr(app_service, "is_root", lambda: True)
        monkeypatch.setattr(app_service, "confirm_once", self.confirm)
        monkeypatch.setattr(app_unit, "verify_app_unit", self.unit)
        monkeypatch.setattr(app_identity, "inspect_identity", self.identity)
        monkeypatch.setattr(app_identity, "ensure_identity", self.provision)
        monkeypatch.setattr(app_health, "load_probe", lambda stem: CONFIG)
        monkeypatch.setattr(app_health, "probe", self.probe)

    def existing_deployment(self) -> None:
        """Model artifacts from an existing deployment, not an installation path."""
        self.dropin_dir.mkdir(mode=0o755)
        self.dropin.write_bytes(CONTENT)
        self.dropin.chmod(0o644)
        applied = self.dropin_dir / app_service._APPLIED
        applied.write_bytes(app_service._record(CONTENT))
        applied.chmod(0o600)
        self.lock.touch(mode=0o600)

    def disk(self) -> dict[Path, tuple[int, bytes]]:
        return {
            path: (path.stat().st_ino, path.read_bytes())
            for path in self.root.rglob("*")
            if path.is_file()
        }

    def execute(self, argv: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        assert argv[:4] == ["/usr/bin/systemctl", "--system", "--no-ask-password", "show"]
        assert argv[-2:] == ["--", UNIT]
        assert timeout is not None and timeout > 0
        runtime = {
            "Id": UNIT,
            "Names": UNIT,
            "FragmentPath": f"/etc/systemd/system/{UNIT}",
            "LoadState": "loaded",
            "ActiveState": "active" if self.active else "inactive",
            "SubState": "running" if self.active else "dead",
            "MainPID": str(self.process.pid) if self.active else "0",
            "InvocationID": self.process.invocation_id,
            "ControlPID": "0",
            "Job": "0",
            "User": self.runtime_user,
            "Group": self.runtime_user,
            "StateDirectory": STEM,
            "UMask": "0027",
        }
        output = "\n".join(f"{key}={value}" for key, value in runtime.items())
        return subprocess.CompletedProcess(argv, 0, output, "")

    def verify_unit(
        self, runner: Runner, unit: str, *, state_owner: tuple[int, int]
    ) -> app_unit.AppUnit:
        assert (runner, unit, state_owner) == (self.runner, UNIT, IDS)
        if self.kernel_uid != IDS[0] or not self.active:
            raise app_unit.AppUnitError("running application credentials could not be verified")
        return app_unit.AppUnit(
            STEM,
            UNIT,
            self.dropin,
            CONTENT.decode(),
            app_unit.AppUnitDisposition.CURRENT,
            "active",
            "fixture-evidence",
            self.process,
        )

    def apply(self) -> StepResult:
        return app_service.apply(self.runner, unit=UNIT)[0]


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Host:
    return Host(tmp_path, monkeypatch)


def test_query_is_read_only_and_does_not_check_root(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(app_service, "is_root", Mock(side_effect=AssertionError("query privilege")))
    result = app_service.query(host.runner, UNIT)
    assert result["status"] == "observed"
    assert result["health"] == "not_checked"
    assert len(host.runner.history) == 1
    host.probe.assert_not_called()
    host.identity.assert_not_called()
    assert not list(host.root.iterdir())


@pytest.mark.parametrize("global_dry_run", [False, True])
def test_dry_run_does_not_promise_installation_or_touch_host(
    host: Host, global_dry_run: bool
) -> None:
    host.runner.dry_run = not global_dry_run
    with mutation_mode(dry_run=global_dry_run):
        plan = host.apply()
        assert plan.status is Status.PLANNED and "no online installation" in plan.detail
        assert app_service.query(host.runner, UNIT)["status"] == "unknown"
    assert not host.runner.history and not host.runner.planned
    assert not list(host.root.iterdir())
    host.confirm.assert_not_called()
    host.provision.assert_not_called()


@pytest.mark.parametrize(
    ("unit", "options"), [("ssh.service", {}), ("alpha", {}), (UNIT, {"user": "other"})]
)
def test_invalid_selection_is_rejected_without_probing(
    host: Host, unit: str, options: dict[str, str]
) -> None:
    assert app_service.apply(host.runner, unit=unit, **options)[0].status is Status.FAIL
    assert not host.runner.history
    host.probe.assert_not_called()


def test_refuses_online_migration_with_volatile_boot_view(host: Host) -> None:
    host.kernel_uid = 0
    host.runtime_user = ""
    volatile = host.root / "volatile-etc-systemd"
    volatile.mkdir()
    (volatile / UNIT).write_text("[Service]\nExecStart=/usr/local/bin/alpha\n", encoding="ascii")
    before = host.disk()
    result = host.apply()
    assert result.status is Status.FAIL and "including on boot" in result.detail
    assert "does not bootstrap or adopt" in result.detail
    assert host.disk() == before and not host.dropin_dir.exists() and not host.lock.exists()
    assert not host.runner.history
    host.provision.assert_not_called()
    host.confirm.assert_not_called()
    host.probe.assert_not_called()


def test_refuses_live_root_process_even_if_loaded_user_is_already_nonroot(host: Host) -> None:
    host.existing_deployment()
    host.kernel_uid = 0
    before = host.disk()
    result = host.apply()
    assert result.status is Status.FAIL and "privileged app processes have exited" in result.detail
    assert host.disk() == before
    host.provision.assert_not_called()
    host.confirm.assert_not_called()
    host.probe.assert_not_called()


def test_preconfigured_nonroot_service_without_provenance_is_not_adopted(host: Host) -> None:
    host.dropin_dir.mkdir(mode=0o755)
    host.dropin.write_bytes(CONTENT)
    host.dropin.chmod(0o644)
    before = host.disk()
    result = host.apply()
    assert result.status is Status.FAIL and "does not bootstrap or adopt" in result.detail
    assert host.disk() == before and not host.lock.exists() and not host.runner.history
    host.identity.assert_not_called()
    host.provision.assert_not_called()
    host.confirm.assert_not_called()


def test_incomplete_transaction_requires_manual_recovery(host: Host) -> None:
    host.existing_deployment()
    marker = host.dropin_dir / app_service._PENDING
    marker.write_bytes(app_service._record(CONTENT))
    marker.chmod(0o600)
    before = host.disk()
    result = host.apply()
    assert result.status is Status.FAIL and "manual recovery required" in result.detail
    assert host.disk() == before and not host.runner.history
    host.provision.assert_not_called()
    host.confirm.assert_not_called()


def test_decline_probes_no_application(host: Host) -> None:
    host.existing_deployment()
    host.confirm.return_value = False
    before = host.disk()
    assert host.apply().status is Status.ABORTED
    host.probe.assert_not_called()
    host.provision.assert_not_called()
    assert host.disk() == before


def test_rejects_shared_lock(host: Host) -> None:
    host.existing_deployment()
    host.lock.chmod(0o640)
    assert "untrusted application service verification lock" in host.apply().detail
    host.probe.assert_not_called()


def test_contention_or_missing_lock_does_not_modify_disk_or_probe(host: Host) -> None:
    host.existing_deployment()
    with locked_target(host.dropin_dir):
        assert host.apply().status is Status.FAIL
    host.lock.unlink()
    before = host.disk()
    assert host.apply().status is Status.FAIL
    assert host.disk() == before and not host.lock.exists()
    host.probe.assert_not_called()


def test_drift_after_confirmation_never_probes_new_invocation(host: Host) -> None:
    host.existing_deployment()

    def approve(lines: list[str], *, allow_bypass: bool) -> bool:
        assert UNIT in lines[0] and not allow_bypass
        host.process = replace(PROC, pid=101, invocation_id="b" * 32)
        return True

    host.confirm.side_effect = approve
    assert "changed after confirmation" in host.apply().detail
    host.probe.assert_not_called()


@pytest.mark.parametrize("case", ["valid", "root", "new_invocation", "extra_group", "unhealthy"])
def test_verification_binds_real_probe_to_existing_nonroot_invocation(
    host: Host, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    host.existing_deployment()
    before = host.disk()
    requests: list[int] = []

    def process(runner: Runner, unit: str, *, timeout: float) -> app_health.ProcessIdentity:
        assert (runner, unit) == (host.runner, UNIT) and 0 < timeout <= app_health._TIMEOUT
        uid, gid = IDS if case != "root" else (0, 0)
        return app_health.ProcessIdentity(
            "b" * 32 if case == "new_invocation" else PROC.invocation_id,
            PROC.pid,
            PROC.start_ticks,
            PROC.pid,
            (uid,) * 4,
            (gid,) * 4,
            (gid, 0) if case == "extra_group" else (gid,),
        )

    def http_get(
        runner: Runner,
        config: app_health.ProbeConfig,
        identity: app_health.ProcessIdentity,
        listener: int,
        deadline: float,
    ) -> None:
        assert (runner, config, listener) == (host.runner, CONFIG, 20)
        assert (identity.pid, identity.invocation_id) == (PROC.pid, PROC.invocation_id)
        assert 0 < deadline - app_health.monotonic() <= app_health._TIMEOUT
        requests.append(identity.pid)
        if case == "unhealthy":
            raise app_health.HealthError("health check failed")

    monkeypatch.setattr(app_health, "probe", REAL_PROBE)
    monkeypatch.setattr(app_health, "_process", process)
    monkeypatch.setattr(app_health, "_tcp_snapshot", lambda pid, port: ([], {20}, 20))
    monkeypatch.setattr(app_health, "_http_get", http_get)
    result = host.apply()
    if case == "valid":
        assert result.status is Status.OK and "no changes" in result.detail
        assert host.apply().status is Status.OK
        assert requests == [PROC.pid, PROC.pid]
    else:
        assert result.status is Status.FAIL
        assert requests == ([PROC.pid] if case == "unhealthy" else [])
    assert host.disk() == before
    host.provision.assert_not_called()


REAL_PROBE = app_health.probe
