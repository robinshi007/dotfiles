import io
import os
from pathlib import Path
from typing import Any

import pytest

from lhm import checkers
from lhm.core.report import Status
from lhm.core.runner import Runner
from lhm.modules import alert, ssh_runtime


@pytest.fixture
def paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    script = tmp_path / "usr" / "local" / "lib" / "lhm" / "lhm-alert.sh"
    unit_dir = tmp_path / "systemd"
    monkeypatch.setattr(alert, "SCRIPT", script)
    monkeypatch.setattr(alert, "UNIT_DIR", unit_dir)
    monkeypatch.setattr(alert, "TIMER_UNIT", unit_dir / "lhm-alert.timer")
    monkeypatch.setattr(alert, "SERVICE_UNIT", unit_dir / "lhm-alert.service")
    monkeypatch.setattr(
        ssh_runtime, "SSHD_DROPIN", tmp_path / "etc" / "ssh" / "sshd_config.d" / "99-lhm.conf"
    )
    return {
        "script": script,
        "timer": unit_dir / "lhm-alert.timer",
        "service": unit_dir / "lhm-alert.service",
    }


@pytest.mark.parametrize(
    "url",
    ["http://hooks.example/x", "hooks.example", "ftp://x/y", "", " https://ok"],
)
def test_https_only_enforcement(url: str, fake_exec: Any, paths: dict[str, Path]) -> None:
    if url == " https://ok":
        assert alert.apply_alert(Runner(dry_run=True, exec_fn=fake_exec), webhook=url)
        return
    results = alert.apply_alert(Runner(exec_fn=fake_exec), webhook=url)
    assert results[0].status is Status.FAIL
    assert "https://" in results[0].detail
    assert fake_exec.calls == []
    assert not paths["script"].exists()


def test_apply_installs_script_and_units(
    fake_exec: Any, paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(alert, "confirm_once", lambda plan: True)
    fake_exec.responses.append(("systemctl is-active lhm-alert.timer", 0, "active\n", ""))
    fake_exec.responses.append(("systemctl is-enabled lhm-alert.timer", 0, "enabled\n", ""))
    results = alert.apply_alert(
        Runner(exec_fn=fake_exec), webhook="https://hooks.example/services/abc"
    )
    names = {r.name: r.status for r in results}
    assert names["install " + str(paths["script"])] is Status.CHANGED
    assert names["write " + str(paths["timer"])] is Status.CHANGED
    assert names["write " + str(paths["service"])] is Status.CHANGED
    assert names["enable --now lhm-alert.timer"] is Status.CHANGED
    assert names["verify"] is Status.OK
    assert paths["script"].stat().st_mode & 0o777 == 0o700
    text = paths["script"].read_text(encoding="utf-8")
    assert "WEBHOOK_URL='https://hooks.example/services/abc'" in text
    assert 'RAW_SINCE=$(cat "$STATE_FILE" 2>/dev/null' in text  # shell vars survive rendering
    assert "NOW_EPOCH=$(date -u '+%s')" in text
    assert 'journalctl --since "$SINCE" --until "$NOW"' in text
    assert "DELIVERED=1" in text
    assert "22345" in text
    executed = [" ".join(call) for call in fake_exec.calls]
    assert "systemctl daemon-reload" in executed
    assert "systemctl enable --now lhm-alert.timer" in executed


def test_rotated_script_backup_keeps_0700(
    fake_exec: Any, paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(alert, "confirm_once", lambda plan: True)
    paths["script"].parent.mkdir(parents=True)
    paths["script"].write_text("WEBHOOK_URL='https://old.example/x'\n", encoding="utf-8")
    paths["script"].chmod(0o644)  # e.g. an older, world-readable install
    alert.apply_alert(Runner(exec_fn=fake_exec), webhook="https://hooks.example/new")
    backup = paths["script"].with_name(paths["script"].name + ".bak")
    assert backup.is_file()
    assert backup.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    "url",
    [
        "https://hooks.example/a'b",
        "https://hooks.example/a\nb",
    ],
)
def test_quote_or_control_chars_in_webhook_are_refused(
    url: str, fake_exec: Any, paths: dict[str, Path]
) -> None:
    results = alert.apply_alert(Runner(exec_fn=fake_exec), webhook=url)
    assert results[0].status is Status.FAIL
    assert fake_exec.calls == []
    assert not paths["script"].exists()


def test_verify_fails_when_timer_inactive(
    fake_exec: Any, paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(alert, "confirm_once", lambda plan: True)
    fake_exec.responses.append(("systemctl is-active lhm-alert.timer", 3, "inactive\n", ""))
    results = alert.apply_alert(Runner(exec_fn=fake_exec), webhook="https://hooks.example/x")
    assert results[-1].status is Status.FAIL


def test_verify_fails_when_timer_active_but_disabled(
    fake_exec: Any, paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(alert, "confirm_once", lambda plan: True)
    fake_exec.responses.append(("systemctl is-active lhm-alert.timer", 0, "active\n", ""))
    fake_exec.responses.append(("systemctl is-enabled lhm-alert.timer", 1, "disabled\n", ""))
    results = alert.apply_alert(Runner(exec_fn=fake_exec), webhook="https://hooks.example/x")
    assert results[-1].status is Status.FAIL
    assert "not enabled" in results[-1].detail
    ok, detail = checkers.check_alert(Runner(exec_fn=fake_exec))
    assert ok is False
    assert "not enabled" in detail


def test_dry_run_writes_nothing(fake_exec: Any, paths: dict[str, Path]) -> None:
    runner = Runner(dry_run=True, exec_fn=fake_exec)
    results = alert.apply_alert(runner, webhook="https://hooks.example/x")
    assert fake_exec.calls == []
    assert all(r.status is Status.PLANNED for r in results)
    assert not paths["script"].exists()
    assert ["systemctl", "enable", "--now", "lhm-alert.timer"] in runner.planned


@pytest.mark.parametrize(
    "url",
    ["http://hooks.example/secret", "https://hooks.example/a'b", "https://hooks.example/a\nb"],
)
def test_error_messages_never_echo_path_or_token(url: str, fake_exec: Any) -> None:
    results = alert.apply_alert(Runner(exec_fn=fake_exec), webhook=url)
    assert results[0].status is Status.FAIL
    detail = results[0].detail
    assert "hooks.example" in detail
    assert "secret" not in detail
    assert "a'b" not in detail


def test_verbose_install_hides_the_webhook_script(
    fake_exec: Any, paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    from lhm.core import colors

    monkeypatch.setattr(alert, "confirm_once", lambda plan: True)
    colors.configure("always", verbose=True)
    stream = io.StringIO()
    colors.set_output(stream)
    try:
        alert.apply_alert(Runner(exec_fn=fake_exec), webhook="https://hooks.example/tok3n")
    finally:
        colors.set_output(None)
    out = stream.getvalue()
    assert "(content hidden" in out
    assert "tok3n" not in out


def test_verbose_script_backup_hides_the_old_webhook(
    fake_exec: Any, paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    from lhm.core import colors

    monkeypatch.setattr(alert, "confirm_once", lambda plan: True)
    paths["script"].parent.mkdir(parents=True)
    paths["script"].write_text("WEBHOOK_URL='https://old.example/oldtok'\n", encoding="utf-8")
    colors.configure("always", verbose=True)
    stream = io.StringIO()
    colors.set_output(stream)
    try:
        alert.apply_alert(Runner(exec_fn=fake_exec), webhook="https://hooks.example/newtok")
    finally:
        colors.set_output(None)
    out = stream.getvalue()
    assert "(content hidden" in out
    assert "oldtok" not in out
    assert "newtok" not in out


def test_rendered_alert_script_python_compiles_and_sends_payload(
    fake_exec: Any, paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    import json
    import re
    import urllib.request
    from contextlib import nullcontext

    monkeypatch.setattr(alert, "confirm_once", lambda plan: True)
    alert.apply_alert(Runner(exec_fn=fake_exec), webhook="https://hooks.example/services/ok")
    text = paths["script"].read_text(encoding="utf-8")
    match = re.search(r"<<'PY'[^\n]*\n(.*?)\nPY\n", text, re.DOTALL)
    assert match is not None, "embedded python heredoc missing from rendered alert script"
    code = compile(match.group(1), "<lhm-alert>", "exec")

    captured: list[urllib.request.Request] = []

    def fake_urlopen(req: urllib.request.Request, timeout: float = 0) -> Any:
        captured.append(req)
        assert timeout == 10
        return nullcontext()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setenv("LHM_WEBHOOK_URL", "https://hooks.example/services/ok")
    monkeypatch.setenv("LHM_ALERT_HOST", "srv-01")
    monkeypatch.setenv("LHM_ALERT_PORT", "22345")
    monkeypatch.setenv("LHM_ALERT_BANS", "2")
    monkeypatch.setenv("LHM_ALERT_ERRS", "disk warning")
    exec(code, {})
    assert len(captured) == 1
    data = captured[0].data
    assert isinstance(data, bytes)
    body = json.loads(data.decode("utf-8"))
    assert "lhm alert srv-01" in body["text"]
    assert "ssh port: 22345, banned: 2" in body["text"]
    assert "disk warning" in body["text"]


def test_alert_uses_detected_custom_and_multi_ssh_ports(
    fake_exec: Any, paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(alert, "confirm_once", lambda plan: True)
    ss_out = (
        "State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n"
        'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
        'LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=1,fd=4))\n'
    )
    fake_exec.responses.extend(
        [
            ("systemctl is-active ssh.socket", 3, "inactive\n", ""),
            ("systemctl is-active sshd.socket", 3, "inactive\n", ""),
            ("ss -tlnp", 0, ss_out, ""),
            ("systemctl is-active lhm-alert.timer", 0, "active\n", ""),
            ("systemctl is-enabled lhm-alert.timer", 0, "enabled\n", ""),
        ]
    )
    results = alert.apply_alert(Runner(exec_fn=fake_exec), webhook="https://hooks.example/ok")
    assert results[-1].status is Status.OK
    assert "LHM_ALERT_PORT='22,2222'" in paths["script"].read_text(encoding="utf-8")
    ok, detail = checkers.check_alert(Runner(exec_fn=fake_exec))
    assert ok is True, detail


def test_permission_drift_and_symlink_handling(
    fake_exec: Any, paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(alert, "confirm_once", lambda plan: True)
    paths["script"].parent.mkdir(parents=True)
    paths["script"].write_text(
        alert.desired_script("https://hooks.example/ok"), encoding="utf-8"
    )
    paths["script"].chmod(0o755)  # world-readable secret drift
    paths["timer"].parent.mkdir(parents=True)
    paths["timer"].write_text(alert.desired_timer(), encoding="utf-8")
    paths["timer"].chmod(0o644)
    paths["service"].write_text(alert.desired_service(), encoding="utf-8")
    paths["service"].chmod(0o644)
    fake_exec.responses.extend(
        [
            ("systemctl is-active lhm-alert.timer", 0, "active\n", ""),
            ("systemctl is-enabled lhm-alert.timer", 0, "enabled\n", ""),
        ]
    )
    ok, detail = checkers.check_alert(Runner(exec_fn=fake_exec))
    assert ok is False
    assert "mode/owner" in detail
    results = alert.apply_alert(Runner(exec_fn=fake_exec), webhook="https://hooks.example/ok")
    assert results[-1].status is Status.OK
    assert paths["script"].stat().st_mode & 0o777 == 0o700

    # Symlink at script path is refused.
    decoy = tmp_path / "decoy.sh"
    decoy.write_text("#!/bin/sh\n", encoding="utf-8")
    paths["script"].unlink()
    paths["script"].symlink_to(decoy)
    fail_results = alert.apply_alert(Runner(exec_fn=fake_exec), webhook="https://hooks.example/ok")
    assert fail_results[0].status is Status.FAIL
    assert "not a regular file" in fail_results[0].detail


def test_read_webhook_file_enforces_trust_and_redacts(tmp_path: Path) -> None:
    secret_dir = tmp_path / "secrets"
    secret_dir.mkdir(mode=0o700)
    secret_file = secret_dir / "webhook"
    secret_file.write_text("https://hooks.example/supersecret\n", encoding="utf-8")
    secret_file.chmod(0o600)
    assert alert.read_webhook_file(secret_file) == "https://hooks.example/supersecret"

    # Too-permissive mode refused.
    secret_file.chmod(0o644)
    with pytest.raises(alert.WebhookError, match="chmod 600"):
        alert.read_webhook_file(secret_file)
    secret_file.chmod(0o600)

    # Hard-linked file refused.
    hardlink = secret_dir / "webhook-link"
    os.link(secret_file, hardlink)
    with pytest.raises(alert.WebhookError, match="hard-linked"):
        alert.read_webhook_file(secret_file)
    hardlink.unlink()

    # Symlink refused.
    symlink = secret_dir / "webhook-sym"
    symlink.symlink_to(secret_file)
    with pytest.raises(alert.WebhookError):
        alert.read_webhook_file(symlink)

    # Non-https content refused without leaking secret token.
    bad = secret_dir / "bad"
    bad.write_text("http://hooks.example/topsecret\n", encoding="utf-8")
    bad.chmod(0o600)
    with pytest.raises(alert.WebhookError) as excinfo:
        alert.read_webhook_file(bad)
    assert "hooks.example" in str(excinfo.value)
    assert "topsecret" not in str(excinfo.value)

    # Invalid UTF-8 refused.
    raw = secret_dir / "raw"
    raw.write_bytes(b"\xff\xfe")
    raw.chmod(0o600)
    with pytest.raises(alert.WebhookError, match="UTF-8"):
        alert.read_webhook_file(raw)


def test_invalid_utf8_script_returns_unknown_and_fails_apply(
    fake_exec: Any, paths: dict[str, Path]
) -> None:
    paths["script"].parent.mkdir(parents=True)
    paths["script"].write_bytes(b"\xff\xfe")
    paths["script"].chmod(0o700)
    paths["timer"].parent.mkdir(parents=True)
    paths["timer"].write_text(alert.desired_timer(), encoding="utf-8")
    paths["service"].write_text(alert.desired_service(), encoding="utf-8")
    fake_exec.responses.extend(
        [
            ("systemctl is-active lhm-alert.timer", 0, "active\n", ""),
            ("systemctl is-enabled lhm-alert.timer", 0, "enabled\n", ""),
        ]
    )
    ok, detail = checkers.check_alert(Runner(exec_fn=fake_exec))
    assert ok is None
    assert "unreadable" in detail
    results = alert.apply_alert(Runner(exec_fn=fake_exec), webhook="https://hooks.example/ok")
    assert results[0].status is Status.FAIL
    assert "UTF-8" in results[0].detail
