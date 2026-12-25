import subprocess
from pathlib import Path
from typing import Any

import pytest

from lhm import checkers
from lhm.core.report import Status
from lhm.core.runner import Runner
from lhm.modules import audit

LIVE_RULES = "\n".join(f"-w {marker} -k {marker}" for marker in audit.REQUIRED_LIVE_MARKERS) + "\n"


@pytest.fixture
def rules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    target = tmp_path / "etc" / "audit" / "rules.d" / "99-lhm.rules"
    monkeypatch.setattr(audit, "RULES_DROPIN", target)
    return target


def _active(fake_exec: Any) -> None:
    fake_exec.responses.append(("systemctl is-active auditd", 0, "active\n", ""))
    fake_exec.responses.append(("systemctl is-enabled auditd", 0, "enabled\n", ""))
    fake_exec.responses.append(("dpkg-query", 0, "install ok installed", ""))


def test_identical_file_with_immutable_rules_skips_load(fake_exec: Any, rules: Path) -> None:
    rules.parent.mkdir(parents=True)
    rules.write_text(audit.desired_rules(), encoding="utf-8")
    _active(fake_exec)
    fake_exec.responses.append(("augenrules --check", 0, "", ""))
    fake_exec.responses.append(("auditctl -s", 0, "enabled 2\nfailure 1\n", ""))
    fake_exec.responses.append(("auditctl -l", 0, LIVE_RULES, ""))
    results = audit.apply_audit(Runner(exec_fn=fake_exec))
    names = {r.name: r.status for r in results}
    assert names["write " + str(rules)] is Status.SKIPPED
    assert names["augenrules --load"] is Status.SKIPPED
    assert "immutable" in next(r for r in results if r.name == "augenrules --load").detail
    assert names["verify"] is Status.OK
    executed = [" ".join(call) for call in fake_exec.calls]
    assert not any(call.startswith("augenrules --load") for call in executed)


def test_apply_loads_rules_and_verifies(
    rules: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(audit, "confirm_once", lambda plan: True)
    loaded = False

    def exec_fn(cmd: list[str], _timeout: float | None) -> subprocess.CompletedProcess[str]:
        nonlocal loaded
        if cmd[:1] == ["dpkg-query"]:
            return subprocess.CompletedProcess(cmd, 1, "", "not installed")
        if cmd[:3] == ["systemctl", "is-active", "auditd"]:
            return subprocess.CompletedProcess(cmd, 3, "inactive\n", "")
        if cmd == ["augenrules", "--load"]:
            loaded = True
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd == ["augenrules", "--check"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd == ["auditctl", "-s"]:
            return subprocess.CompletedProcess(
                cmd, 0, "enabled 2\n" if loaded else "enabled 1\n", ""
            )
        if cmd == ["auditctl", "-l"]:
            return subprocess.CompletedProcess(
                cmd, 0, LIVE_RULES if loaded else "No rules\n", ""
            )
        return subprocess.CompletedProcess(cmd, 0, "", "")

    results = audit.apply_audit(Runner(exec_fn=exec_fn))
    names = {r.name: r.status for r in results}
    assert names["install auditd"] is Status.CHANGED
    assert names["write " + str(rules)] is Status.CHANGED
    assert names["augenrules --load"] is Status.CHANGED
    assert names["verify"] is Status.OK
    assert rules.read_text(encoding="utf-8").rstrip().endswith("-e 2")


def test_load_failure_with_identical_file_is_a_warning(
    fake_exec: Any, rules: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rules.parent.mkdir(parents=True)
    rules.write_text(audit.desired_rules(), encoding="utf-8")
    monkeypatch.setattr(audit, "confirm_once", lambda plan: True)
    # auditd not active -> load is attempted even though the file is current.
    fake_exec.responses.append(("dpkg-query", 0, "install ok installed", ""))
    fake_exec.responses.append(("systemctl is-active auditd", 3, "inactive\n", ""))
    fake_exec.responses.append(("augenrules --load", 1, "", "Error - auditing already enabled\n"))
    fake_exec.responses.append(("augenrules --check", 0, "", ""))
    fake_exec.responses.append(("auditctl -s", 0, "enabled 2\naudit_enabled 1\n", ""))
    fake_exec.responses.append(("auditctl -l", 0, LIVE_RULES, ""))
    results = audit.apply_audit(Runner(exec_fn=fake_exec))
    load = next(r for r in results if r.name == "augenrules --load")
    assert load.status is Status.OK
    assert "warning" in load.detail
    assert all(r.status is not Status.FAIL for r in results)


def test_load_failure_without_confirmed_immutability_fails(
    fake_exec: Any, rules: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Identical file but auditctl -s does not confirm enabled=2 -> FAIL."""
    rules.parent.mkdir(parents=True)
    rules.write_text(audit.desired_rules(), encoding="utf-8")
    monkeypatch.setattr(audit, "confirm_once", lambda plan: True)
    fake_exec.responses.append(("dpkg-query", 0, "install ok installed", ""))
    fake_exec.responses.append(("systemctl is-active auditd", 3, "inactive\n", ""))
    fake_exec.responses.append(("augenrules --load", 1, "", "Error - auditing already enabled\n"))
    fake_exec.responses.append(("auditctl -s", 0, "enabled 1\n", ""))
    fake_exec.responses.append(("auditctl -l", 0, "No rules\n", ""))
    results = audit.apply_audit(Runner(exec_fn=fake_exec))
    load = next(r for r in results if r.name == "augenrules --load")
    assert load.status is Status.FAIL
    assert "not confirmed" in load.detail


def test_load_failure_after_new_file_fails(
    fake_exec: Any, rules: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(audit, "confirm_once", lambda plan: True)
    fake_exec.responses.append(("dpkg-query", 0, "install ok installed", ""))
    fake_exec.responses.append(("systemctl is-active auditd", 3, "inactive\n", ""))
    fake_exec.responses.append(("auditctl -s", 0, "enabled 1\n", ""))
    fake_exec.responses.append(("auditctl -l", 0, "No rules\n", ""))
    fake_exec.responses.append(("augenrules --load", 1, "", "syntax error\n"))
    results = audit.apply_audit(Runner(exec_fn=fake_exec))
    assert results[-1].status is Status.FAIL


def test_dry_run_needs_no_writes(fake_exec: Any, rules: Path) -> None:
    runner = Runner(dry_run=True, exec_fn=fake_exec)
    results = audit.apply_audit(runner)
    assert all(result.status is not Status.FAIL for result in results)
    assert fake_exec.calls == []
    assert not rules.exists()
    assert any(["augenrules", "--load"] == call for call in runner.planned)


def test_unloaded_live_rules_never_skipped_and_check_reports_drift(
    rules: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rules.parent.mkdir(parents=True)
    rules.write_text(audit.desired_rules(), encoding="utf-8")
    monkeypatch.setattr(audit, "confirm_once", lambda plan: True)
    loaded = False
    calls: list[list[str]] = []

    def exec_fn(cmd: list[str], _timeout: float | None) -> subprocess.CompletedProcess[str]:
        nonlocal loaded
        calls.append(list(cmd))
        if cmd[:1] == ["dpkg-query"]:
            return subprocess.CompletedProcess(cmd, 0, "install ok installed", "")
        if cmd == ["systemctl", "is-active", "auditd"]:
            return subprocess.CompletedProcess(cmd, 0, "active\n", "")
        if cmd == ["systemctl", "is-enabled", "auditd"]:
            return subprocess.CompletedProcess(cmd, 0, "enabled\n", "")
        if cmd == ["augenrules", "--load"]:
            loaded = True
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd == ["augenrules", "--check"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd == ["auditctl", "-s"]:
            return subprocess.CompletedProcess(
                cmd, 0, "enabled 2\n" if loaded else "enabled 1\n", ""
            )
        if cmd == ["auditctl", "-l"]:
            return subprocess.CompletedProcess(
                cmd, 0, LIVE_RULES if loaded else "No rules\n", ""
            )
        return subprocess.CompletedProcess(cmd, 0, "", "")

    ok, detail = checkers.check_audit(Runner(exec_fn=exec_fn))
    assert ok is False
    assert "not immutable" in detail
    results = audit.apply_audit(Runner(exec_fn=exec_fn))
    assert any(call == ["augenrules", "--load"] for call in calls)
    assert results[-1].status is Status.OK


def test_immutable_mismatch_refuses_blind_reload(
    fake_exec: Any, rules: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rules.parent.mkdir(parents=True)
    rules.write_text(audit.desired_rules(), encoding="utf-8")
    _active(fake_exec)
    fake_exec.responses.append(("auditctl -s", 0, "enabled 2\n", ""))
    fake_exec.responses.append(("auditctl -l", 0, "No rules\n", ""))
    results = audit.apply_audit(Runner(exec_fn=fake_exec))
    assert results[0].status is Status.FAIL
    assert "reboot" in results[0].detail
    assert not any(call == ["augenrules", "--load"] for call in fake_exec.calls)


def test_check_audit_returns_unknown_when_auditctl_unverifiable(
    fake_exec: Any, rules: Path
) -> None:
    rules.parent.mkdir(parents=True)
    rules.write_text(audit.desired_rules(), encoding="utf-8")
    _active(fake_exec)
    fake_exec.responses.append(("auditctl -s", 1, "", "permission denied"))
    fake_exec.responses.append(("auditctl -l", 1, "", "permission denied"))
    ok, detail = checkers.check_audit(Runner(exec_fn=fake_exec))
    assert ok is None
    assert "unverifiable" in detail


def test_invalid_utf8_rules_file_returns_unknown_and_fails_apply(
    fake_exec: Any, rules: Path
) -> None:
    rules.parent.mkdir(parents=True)
    rules.write_bytes(b"\xff\xfe")
    _active(fake_exec)
    fake_exec.responses.append(("auditctl -s", 0, "enabled 2\n", ""))
    fake_exec.responses.append(("auditctl -l", 0, LIVE_RULES, ""))
    ok, detail = checkers.check_audit(Runner(exec_fn=fake_exec))
    assert ok is None
    assert "unreadable" in detail
    results = audit.apply_audit(Runner(exec_fn=fake_exec))
    assert results[0].status is Status.FAIL
    assert "UTF-8" in results[0].detail
