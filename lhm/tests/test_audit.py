import subprocess
from pathlib import Path
from typing import Any

import pytest

from lhm import checkers
from lhm.core.report import Status
from lhm.core.runner import Runner
from lhm.modules import audit

# Independent realistic `auditctl -l` sample matching Debian/Ubuntu kernel output
# (stripped trailing slashes, /run/utmp, exit,always, numeric auid!=-1, -F key=).
LIVE_RULES = (
    """\
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins
-w /run/utmp -p wa -k session
-w /var/log/btmp -p wa -k logins
-w /etc/group -p wa -k identity
-w /etc/passwd -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d -p wa -k scope
-w /etc/cron.d -p wa -k cron
-w /etc/cron.daily -p wa -k cron
-w /etc/cron.hourly -p wa -k cron
-w /etc/cron.weekly -p wa -k cron
-w /etc/cron.monthly -p wa -k cron
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/ssh/sshd_config.d -p wa -k sshd
-w /etc/systemd/system -p wa -k systemd
-w /etc/systemd/system.conf.d -p wa -k systemd
-w /etc/audit -p wa -k auditconfig
-w /etc/nftables.conf -p wa -k firewall
-w /etc/ufw -p wa -k firewall
"""
    "-a exit,always -F arch=b64 -S init_module,finit_module,delete_module "
    "-F auid>=1000 -F auid!=-1 -F key=modules\n"
    "-a exit,always -F arch=b64 -S execve -F euid=0 "
    "-F auid>=1000 -F auid!=4294967295 -F key=root-cmd\n"
    "-a exit,always -F arch=b32 -S execve -F euid=0 "
    "-F auid>=1000 -F auid!=-1 -F key=root-cmd\n"
)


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


@pytest.mark.parametrize(
    "mutation",
    [
        "drop_shadow_and_firewall",
        "weaken_shadow_perm",
        "drop_b32_on_x86",
        "add_filter_to_watch",
    ],
)
def test_structured_audit_verification_catches_missing_or_altered_rules(
    mutation: str,
    fake_exec: Any,
    rules: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(audit.platform, "machine", lambda: "x86_64")
    lines = LIVE_RULES.splitlines()
    if mutation == "drop_shadow_and_firewall":
        mutated = "\n".join(
            line for line in lines if "/etc/shadow" not in line and "-k firewall" not in line
        )
    elif mutation == "weaken_shadow_perm":
        mutated = LIVE_RULES.replace(
            "-w /etc/shadow -p wa -k identity", "-w /etc/shadow -p r -k identity"
        )
    elif mutation == "drop_b32_on_x86":
        mutated = "\n".join(line for line in lines if "arch=b32" not in line)
    else:
        mutated = LIVE_RULES.replace(
            "-w /etc/shadow -p wa -k identity",
            "-a always,exit -S all -F path=/etc/shadow -F perm=wa -F auid>=1000 -F key=identity",
        )
    rules.parent.mkdir(parents=True)
    rules.write_text(audit.desired_rules(), encoding="utf-8")
    _active(fake_exec)
    fake_exec.responses.append(("augenrules --check", 0, "", ""))
    fake_exec.responses.append(("auditctl -s", 0, "enabled 2\n", ""))
    fake_exec.responses.append(("auditctl -l", 0, mutated + "\n", ""))

    assert audit.live_rules_match_text(mutated, machine="x86_64") is False
    # Locked immutable with mismatched live rules -> refuses reload with reboot hint.
    results = audit.apply_audit(Runner(exec_fn=fake_exec))
    assert results[0].status is Status.FAIL
    assert "reboot" in results[0].detail
    assert not any(call == ["augenrules", "--load"] for call in fake_exec.calls)
    ok, detail = checkers.check_audit(Runner(exec_fn=fake_exec))
    assert ok is False
    assert "live kernel audit rules" in detail


def test_audit4_watch_format_and_non_x86_b32_handling() -> None:
    audit4 = LIVE_RULES.replace(
        "-w /etc/shadow -p wa -k identity",
        "-a always,exit -S all -F path=/etc/shadow -F perm=wa -F key=identity",
    ).replace(
        "-w /etc/ufw -p wa -k firewall",
        "-a always,exit -S all -F dir=/etc/ufw -F perm=wa -F key=firewall",
    )
    assert audit.live_rules_match_text(audit4, machine="x86_64") is True
    without_b32 = "\n".join(
        line for line in LIVE_RULES.splitlines() if "arch=b32" not in line
    )
    assert audit.live_rules_match_text(without_b32, machine="x86_64") is False
    assert audit.live_rules_match_text(without_b32, machine="aarch64") is True


def test_unsupported_auditctl_output_is_unverified(fake_exec: Any, rules: Path) -> None:
    rules.parent.mkdir(parents=True)
    rules.write_text(audit.desired_rules(), encoding="utf-8")
    _active(fake_exec)
    fake_exec.responses.append(("auditctl -s", 0, "enabled 2\n", ""))
    fake_exec.responses.append(("auditctl -l", 0, "LIST_RULES: unsupported kernel output\n", ""))
    assert audit.live_rules_match_text("LIST_RULES: unsupported kernel output\n") is None
    ok, detail = checkers.check_audit(Runner(exec_fn=fake_exec))
    assert ok is None
    assert "unverifiable" in detail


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


@pytest.mark.parametrize("enabled_val", ["2", "1"])
def test_invalid_utf8_rules_file_returns_unknown_and_fails_apply(
    enabled_val: str, fake_exec: Any, rules: Path
) -> None:
    rules.parent.mkdir(parents=True)
    rules.write_bytes(b"\xff\xfe")
    _active(fake_exec)
    fake_exec.responses.append(("auditctl -s", 0, f"enabled {enabled_val}\n", ""))
    fake_exec.responses.append(("auditctl -l", 0, LIVE_RULES, ""))
    ok, detail = checkers.check_audit(Runner(exec_fn=fake_exec))
    assert ok is None
    assert "unreadable" in detail
    if enabled_val == "1":
        assert "not immutable" in detail
    results = audit.apply_audit(Runner(exec_fn=fake_exec))
    assert results[0].status is Status.FAIL
    assert "UTF-8" in results[0].detail


def test_never_exit_watch_rule_does_not_satisfy_required_watch(
    fake_exec: Any, rules: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(audit.platform, "machine", lambda: "x86_64")
    rules.parent.mkdir(parents=True)
    rules.write_text(audit.desired_rules(), encoding="utf-8")
    _active(fake_exec)
    fake_exec.responses.append(("auditctl -s", 0, "enabled 2\n", ""))
    mutated = LIVE_RULES.replace(
        "-w /etc/shadow -p wa -k identity",
        "-a never,exit -S all -F path=/etc/shadow -F perm=wa -F key=identity",
    )
    assert mutated != LIVE_RULES
    fake_exec.responses.append(("auditctl -l", 0, mutated, ""))
    ok, detail = checkers.check_audit(Runner(exec_fn=fake_exec))
    assert ok is False
    assert "live kernel audit rules" in detail


@pytest.mark.parametrize(
    ("case", "expected_match", "expected_check"),
    [
        ("arch_restricted_watch", False, False),
        ("dir_restricted_execve", False, False),
        ("preceding_never_exit", None, None),
        ("never_task_anywhere", None, None),
    ],
)
def test_audit_rule_normalization_and_never_order_counterexamples(
    case: str,
    expected_match: bool | None,
    expected_check: bool | None,
    fake_exec: Any,
    rules: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(audit.platform, "machine", lambda: "x86_64")
    if case == "arch_restricted_watch":
        mutated = LIVE_RULES.replace(
            "-w /etc/passwd -p wa -k identity",
            "-a always,exit -F arch=b32 -S all -F path=/etc/passwd -F perm=wa -F key=identity",
        )
    elif case == "dir_restricted_execve":
        mutated = LIVE_RULES.replace(
            "-a exit,always -F arch=b64 -S execve -F euid=0 "
            "-F auid>=1000 -F auid!=4294967295 -F key=root-cmd",
            "-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=-1 "
            "-F dir=/usr/bin -F key=root-cmd",
        )
    elif case == "preceding_never_exit":
        mutated = "-a never,exit -F arch=b64 -S execve\n" + LIVE_RULES
    else:
        mutated = LIVE_RULES + "-a never,task\n"

    assert mutated != LIVE_RULES
    assert audit.live_rules_match_text(mutated, machine="x86_64") is expected_match

    rules.parent.mkdir(parents=True)
    rules.write_text(audit.desired_rules(), encoding="utf-8")
    _active(fake_exec)
    fake_exec.responses.append(("augenrules --check", 0, "", ""))
    fake_exec.responses.append(("auditctl -s", 0, "enabled 2\n", ""))
    fake_exec.responses.append(("auditctl -l", 0, mutated, ""))

    # Locked immutable kernel must refuse skipping augenrules --load.
    results = audit.apply_audit(Runner(exec_fn=fake_exec))
    assert results[0].status is Status.FAIL
    assert not any(call == ["augenrules", "--load"] for call in fake_exec.calls)

    ok, _detail = checkers.check_audit(Runner(exec_fn=fake_exec))
    assert ok is expected_check
