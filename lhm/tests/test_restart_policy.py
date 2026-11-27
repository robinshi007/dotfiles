import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from lhm.core import restart_policy
from lhm.core.maintenance import PolicyError
from lhm.core.restart_policy import (
    NEEDRESTART_APT_ENV,
    apply_restart_policy,
    collect_restart_report,
)
from lhm.core.runner import Runner

_HEADER = "NEEDRESTART-VER: 3.6\n"
_ALLOWLIST = ("metrics.service", "rsyslog.service")
_STALE = _HEADER + "".join(f"NEEDRESTART-SVC: {unit}\n" for unit in _ALLOWLIST)


@pytest.fixture(autouse=True)
def _host(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(restart_policy.os, "geteuid", lambda: 0)
    monkeypatch.setattr(restart_policy, "_REBOOT_REQUIRED", tmp_path / "reboot-required")


def _state(
    unit: str,
    *,
    active: str = "active",
    sub: str = "running",
    pid: int = 307,
    aliases: str = "",
    omit: str = "",
    **deps: str,
) -> str:
    return (
        f"Id={unit}\nLoadState=loaded\nActiveState={active}\nSubState={sub}\n"
        f"Result=success\nMainPID={pid}\nNames={unit}{' ' + aliases if aliases else ''}\n"
        + "".join(
            f"{field}={deps.get(field, '')}\n"
            for field in restart_policy._DEPENDENCY_PROPERTIES
            if field != omit
        )
    )


class _Exec:
    def __init__(self, *responses: tuple[int, str, str]) -> None:
        self.calls: list[tuple[list[str], float]] = []
        self.responses = iter(responses)

    def __call__(self, cmd: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        self.calls.append((cmd, timeout))
        rc, out, err = next(self.responses)
        return subprocess.CompletedProcess(cmd, rc, out, err)

    def argv(self) -> list[list[str]]:
        return [argv for argv, _ in self.calls]


def _ok(stdout: str = "") -> tuple[int, str, str]:
    return 0, stdout, ""


def test_report_only_keeps_service_kernel_and_reboot_signals_separate(tmp_path: Path) -> None:
    (tmp_path / "reboot-required").touch()
    report_text = _STALE + "NEEDRESTART-KSTA: 1\nNEEDRESTART-CONT: cron.service\n"
    fake = _Exec(_ok(report_text))

    result = apply_restart_policy(Runner(exec_fn=fake))

    assert result.report.scan_status == "ok"
    assert result.report.stale_services == _ALLOWLIST
    assert result.report.kernel_hint == "current"
    assert result.report.reboot_required == "required"
    assert result.actions == ()
    assert fake.argv() == [
        [
            "/usr/bin/env",
            "-i",
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
            "LC_ALL=C",
            "/usr/sbin/needrestart",
            "-c",
            "/dev/null",
            "-b",
            "-r",
            "l",
            "-m",
            "a",
            "-k",
            "-l",
        ],
    ]
    assert 0 < fake.calls[0][1] <= 60


@pytest.mark.parametrize(
    ("record", "hint"),
    [
        ("", "unknown"),
        ("NEEDRESTART-KSTA: 0\n", "unknown"),
        ("NEEDRESTART-KSTA: 2\n", "abi-upgrade-pending"),
        ("NEEDRESTART-KSTA: 3\n", "version-upgrade-pending"),
        ("NEEDRESTART-KSTA: 4\n", "unknown"),
        ("NEEDRESTART-KSTA: 1\nNEEDRESTART-KSTA: 3\n", "unknown"),
    ],
)
def test_kernel_hint_does_not_infer_reboot_marker(record: str, hint: str) -> None:
    report = collect_restart_report(Runner(exec_fn=_Exec(_ok(_HEADER + record))))
    assert report.kernel_hint == hint
    assert report.reboot_required == "not-required"


@pytest.mark.parametrize(
    "record",
    [
        "NEEDRESTART-KSTA: 0\n",
        "NEEDRESTART-KSTA: 1\n",
        "NEEDRESTART-CONT: LXC web1\n",
        "NEEDRESTART-SESS: user @ session #1\n",
    ],
)
def test_minimal_batch_with_scan_evidence_can_have_no_service_records(record: str) -> None:
    report = collect_restart_report(Runner(exec_fn=_Exec(_ok(_HEADER + record))))
    assert report.scan_status == "ok"
    assert report.stale_services == ()


@pytest.mark.parametrize(
    ("response", "scan_status"),
    [
        ((124, _STALE, ""), "unknown"),
        ((127, "", "No such file or directory"), "unavailable"),
        ((1, "", "Permission denied"), "permission-denied"),
        ((0, _HEADER, "Permission denied"), "permission-denied"),
        ((0, _STALE, "Operation not permitted"), "permission-denied"),
        ((0, _STALE, "Unexpected diagnostic"), "unknown"),
        (_ok(""), "unknown"),
        (_ok(_HEADER), "unknown"),
        (_ok(_HEADER + "NEEDRESTART-KCUR: 6.8.0\n"), "unknown"),
        (_ok(_HEADER + "NEEDRESTART-FUTURE: value\n"), "unknown"),
        (_ok("NEEDRESTART-SVC: metrics.service\n"), "unknown"),
        (_ok(_HEADER + "NEEDRESTART-SVC: metrics.service"), "unknown"),
        (_ok(_STALE + "NEEDRESTART-SVC: systemctl restart metrics.service\n"), "unknown"),
        (_ok(_STALE + "NEEDRESTART-SVC: metrics.service \n"), "unknown"),
        (_ok(_STALE + "NEEDRESTART-KSTA: A\n"), "unknown"),
        (_ok(_STALE + "NEEDRESTART-SVC:\n"), "unknown"),
        (_ok(_STALE + _HEADER), "unknown"),
    ],
)
def test_safe_fails_closed_on_an_unusable_scan(
    response: tuple[int, str, str], scan_status: str
) -> None:
    fake = _Exec(response)
    result = apply_restart_policy(
        Runner(exec_fn=fake), restart_services=_ALLOWLIST, window_open=lambda: True
    )
    assert result.report.scan_status == scan_status
    assert result.report.stale_services is None
    assert result.report.reboot_required == "not-required"
    assert result.actions == ()
    assert len(fake.calls) == 1


def test_permissions_on_each_independent_observation(monkeypatch: pytest.MonkeyPatch) -> None:
    class Denied:
        def lstat(self) -> None:
            raise PermissionError

    monkeypatch.setattr(restart_policy.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(restart_policy, "_REBOOT_REQUIRED", Denied())
    report = collect_restart_report(Runner(exec_fn=_Exec()))
    assert report.scan_status == "permission-denied"
    assert report.stale_services is None
    assert report.reboot_required == "permission-denied"
    assert report.kernel_hint == "unknown"


def test_dry_run_does_not_report_an_empty_scan_as_a_success() -> None:
    runner = Runner(dry_run=True, exec_fn=_Exec())
    result = apply_restart_policy(runner, restart_services=_ALLOWLIST, window_open=lambda: True)
    assert result.report.scan_status == "unknown"
    assert result.actions == ()


def test_reboot_marker_symlink_is_unknown(tmp_path: Path) -> None:
    (tmp_path / "reboot-required").symlink_to(tmp_path / "missing")
    report = collect_restart_report(Runner(exec_fn=_Exec(_ok(_HEADER))))
    assert report.reboot_required == "unknown"


def test_inspects_only_exact_allowlisted_stale_units_and_refuses_unproven_scope() -> None:
    report_text = _STALE + "".join(
        f"NEEDRESTART-SVC: {name}\n"
        for name in (
            "cron.service",
            "ssh.service",
            "systemd-journald.service",
            "docker.service",
            "caddy.service",
            "metrics@.service",
            "metrics@worker.service",
            "metrics",
            "prefix-metrics.service",
            "unallowed.service",
        )
    )
    report_text += "NEEDRESTART-SVC: rsyslog.service\nNEEDRESTART-KSTA: 3\n"
    fake = _Exec(
        _ok(report_text),
        _ok(_state("another.service")),
        _ok(_state("rsyslog.service")),
    )
    result = apply_restart_policy(
        Runner(exec_fn=fake),
        restart_services=(*_ALLOWLIST, "not-stale.service"),
        window_open=lambda: True,
    )
    assert [(action.unit, action.outcome) for action in result.actions] == [
        ("metrics.service", "not-canonical"),
        ("rsyslog.service", "scope-unverified"),
    ]
    assert result.report.kernel_hint == "version-upgrade-pending"
    assert [argv[-1] for argv in fake.argv()[1:]] == [
        "metrics.service",
        "rsyslog.service",
    ]
    assert all(argv[:2] == ["/usr/bin/env", "-i"] for argv in fake.argv())
    assert all("/usr/bin/systemctl" in argv and "--system" in argv for argv in fake.argv()[1:])
    assert all("show" in argv and "--all" in argv for argv in fake.argv()[1:])
    assert all(0 < timeout <= 60 for _, timeout in fake.calls)


def test_inactive_unit_is_skipped_and_never_started() -> None:
    fake = _Exec(
        _ok(_STALE),
        _ok(_state("metrics.service", active="inactive", sub="dead", pid=0)),
        _ok(_state("rsyslog.service")),
    )
    result = apply_restart_policy(
        Runner(exec_fn=fake), restart_services=_ALLOWLIST, window_open=lambda: True
    )
    assert [action.outcome for action in result.actions] == ["not-running", "scope-unverified"]
    assert len(fake.calls) == 3


@pytest.mark.parametrize(
    ("response", "outcome"),
    [
        ((124, "", ""), "probe-failed"),
        ((1, "", "Failed to connect to bus: Access denied"), "permission-denied"),
        (_ok("ActiveState=active\n"), "probe-failed"),
        (_ok(_state("metrics.service") + "Id=metrics.service\n"), "probe-failed"),
    ],
)
def test_probe_failure_stops_further_inspection(
    response: tuple[int, str, str], outcome: str
) -> None:
    fake = _Exec(_ok(_STALE), response)
    result = apply_restart_policy(
        Runner(exec_fn=fake), restart_services=_ALLOWLIST, window_open=lambda: True
    )
    assert [(action.unit, action.outcome) for action in result.actions] == [
        ("metrics.service", outcome)
    ]
    assert len(fake.calls) == 2


def test_window_is_rechecked_after_each_eligible_probe() -> None:
    fake = _Exec(
        _ok(_STALE),
        _ok(_state("metrics.service")),
        _ok(_state("rsyslog.service")),
    )
    window = iter(((2, True), (3, False)))

    def window_open() -> bool:
        calls, opened = next(window)
        assert len(fake.calls) == calls
        return opened

    result = apply_restart_policy(
        Runner(exec_fn=fake), restart_services=_ALLOWLIST, window_open=window_open
    )
    assert [action.outcome for action in result.actions] == ["scope-unverified", "window-closed"]


@pytest.mark.parametrize("window", [None, lambda: False])
def test_safe_needs_open_window(window: Callable[[], bool] | None) -> None:
    fake = _Exec(_ok(_STALE), _ok(_state("metrics.service")))
    result = apply_restart_policy(
        Runner(exec_fn=fake), restart_services=_ALLOWLIST, window_open=window
    )
    assert [action.outcome for action in result.actions] == ["window-closed"]
    assert len(fake.calls) == 2


@pytest.mark.parametrize(
    "property_name", ["ConsistsOf", "BoundBy", "PropagatesStopTo", "RequiredBy", "OnFailure"]
)
def test_refuses_observed_dependency_effects_outside_allowlist(property_name: str) -> None:
    # ConsistsOf on the candidate is the inverse of PartOf on the outside unit.
    unit = "metrics.service"
    fake = _Exec(_ok(_STALE), _ok(_state(unit, **{property_name: "outside.service"})))
    result = apply_restart_policy(
        Runner(exec_fn=fake), restart_services=(unit,), window_open=lambda: True
    )
    assert [(action.unit, action.outcome) for action in result.actions] == [
        (unit, "dependency-effects")
    ]
    assert len(fake.calls) == 2
    properties = next(arg for arg in fake.argv()[1] if arg.startswith("--property="))
    assert property_name in properties.removeprefix("--property=").split(",")


def test_refuses_when_reverse_dependency_field_is_missing() -> None:
    unit = "metrics.service"
    fake = _Exec(_ok(_STALE), _ok(_state(unit, omit="ConsistsOf")))
    result = apply_restart_policy(
        Runner(exec_fn=fake), restart_services=(unit,), window_open=lambda: True
    )
    assert [action.outcome for action in result.actions] == ["dependency-unknown"]
    assert len(fake.calls) == 2


def test_refuses_canonical_service_with_protected_dropbear_alias() -> None:
    unit = "metrics.service"
    fake = _Exec(_ok(_STALE), _ok(_state(unit, aliases="second.service dropbear.service")))
    result = apply_restart_policy(
        Runner(exec_fn=fake), restart_services=(unit,), window_open=lambda: True
    )
    assert [action.outcome for action in result.actions] == ["unsafe-alias"]
    assert len(fake.calls) == 2


@pytest.mark.parametrize(
    "unit",
    [
        "cron.service",
        "ssh.service",
        "dropbear.service",
        "systemctl reboot",
        "metrics@worker.service",
    ],
)
def test_rejects_protected_or_nonliteral_allowlist_entries(unit: str) -> None:
    with pytest.raises(PolicyError):
        apply_restart_policy(
            Runner(exec_fn=_Exec()), restart_services=(unit,), window_open=lambda: True
        )


def test_apt_hook_suppression_is_separate_from_report() -> None:
    assert NEEDRESTART_APT_ENV == ("NEEDRESTART_SUSPEND=1",)
    fake = _Exec(_ok(_HEADER))
    collect_restart_report(Runner(exec_fn=fake))
    assert not any(arg.startswith("NEEDRESTART_") for arg in fake.argv()[0])
