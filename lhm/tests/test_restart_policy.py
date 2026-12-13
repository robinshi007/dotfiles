import subprocess
from pathlib import Path

import pytest

from lhm.core import restart_policy
from lhm.core.restart_policy import (
    NEEDRESTART_APT_ENV,
    collect_restart_report,
)
from lhm.core.runner import Runner

_HEADER = "NEEDRESTART-VER: 3.6\n"
_SERVICES = ("metrics.service", "rsyslog.service")
_STALE = _HEADER + "".join(f"NEEDRESTART-SVC: {unit}\n" for unit in _SERVICES)


@pytest.fixture(autouse=True)
def _host(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(restart_policy.os, "geteuid", lambda: 0)
    monkeypatch.setattr(restart_policy, "_REBOOT_REQUIRED", tmp_path / "reboot-required")


class _Exec:
    def __init__(self, *responses: tuple[int, str, str]) -> None:
        self.calls: list[tuple[list[str], float | None]] = []
        self.responses = iter(responses)

    def __call__(self, cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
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

    result = collect_restart_report(Runner(exec_fn=fake))

    assert result.scan_status == "ok"
    assert result.stale_services == _SERVICES
    assert result.kernel_hint == "current"
    assert result.reboot_required == "required"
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
    timeout = fake.calls[0][1]
    assert timeout is not None and 0 < timeout <= 60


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
    result = collect_restart_report(Runner(exec_fn=fake))
    assert result.scan_status == scan_status
    assert result.stale_services is None
    assert result.reboot_required == "not-required"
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
    result = collect_restart_report(runner)
    assert result.scan_status == "unknown"


def test_reboot_marker_symlink_is_unknown(tmp_path: Path) -> None:
    (tmp_path / "reboot-required").symlink_to(tmp_path / "missing")
    report = collect_restart_report(Runner(exec_fn=_Exec(_ok(_HEADER))))
    assert report.reboot_required == "unknown"


def test_apt_hook_suppression_is_separate_from_report() -> None:
    assert NEEDRESTART_APT_ENV == ("NEEDRESTART_SUSPEND=1",)
    fake = _Exec(_ok(_HEADER))
    collect_restart_report(Runner(exec_fn=fake))
    assert not any(arg.startswith("NEEDRESTART_") for arg in fake.argv()[0])
