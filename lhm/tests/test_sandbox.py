import subprocess
from pathlib import Path
from typing import Any

import pytest

from lhm.core.report import Status
from lhm.core.runner import Runner
from lhm.modules import sandbox


@pytest.fixture
def unit_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(sandbox, "UNIT_DIR", tmp_path / "systemd")
    return tmp_path / "systemd"


def test_whitelist_refuses_unknown_service(fake_exec: Any, unit_dir: Path) -> None:
    runner = Runner(dry_run=True, exec_fn=fake_exec)
    results = sandbox.apply_sandbox(runner, services=["docker"])
    assert results[0].status is Status.FAIL
    assert "nginx, fail2ban" in results[0].detail
    assert fake_exec.calls == []
    assert not unit_dir.exists()


def test_whitelist_refuses_ssh_to_prevent_sudo_lockout(fake_exec: Any, unit_dir: Path) -> None:
    runner = Runner(dry_run=True, exec_fn=fake_exec)
    results = sandbox.apply_sandbox(runner, services=["ssh"])
    assert results[0].status is Status.FAIL
    assert "ssh" in results[0].detail
    assert fake_exec.calls == []
    assert not unit_dir.exists()


def test_whitelist_map_is_complete() -> None:
    assert set(sandbox.ALLOWED) == {"nginx", "fail2ban"}
    assert "ssh" not in sandbox.WHITELIST
    nginx = dict(sandbox.WHITELIST["nginx"])
    assert nginx["ProtectSystem"] == "full"  # documented deviation for nginx
    assert nginx["RuntimeDirectory"] == "nginx"
    assert "ProtectHome" not in nginx
    assert nginx["ReadWritePaths"] == "/var/log/nginx /var/lib/nginx"
    jail = dict(sandbox.WHITELIST["fail2ban"])
    assert jail["NoNewPrivileges"] == "yes"
    assert jail["ProtectSystem"] == "full"


def test_dropin_content(fake_exec: Any, unit_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sandbox, "confirm_once", lambda plan: True)
    fake_exec.responses.append(
        ("systemctl show -p LoadState --value fail2ban.service", 0, "loaded\n", "")
    )
    fake_exec.responses.append(
        ("systemctl show -p NeedDaemonReload --value fail2ban.service", 0, "no\n", "")
    )
    fake_exec.responses.append(
        (
            "systemd-analyze security fail2ban.service",
            0,
            "  Overall exposure level for fail2ban.service: 4.0 OK 🙂\n",
            "",
        )
    )
    results = sandbox.apply_sandbox(Runner(exec_fn=fake_exec), services=["fail2ban"])
    path = unit_dir / "fail2ban.service.d" / "99-lhm-sandbox.conf"
    text = path.read_text(encoding="utf-8")
    assert "[Service]" in text
    assert "ProtectSystem=full" in text
    assert "NoNewPrivileges=yes" in text
    assert "ReadWritePaths=/var/lib/fail2ban /var/log/fail2ban" in text
    executed = [" ".join(call) for call in fake_exec.calls]
    assert "systemctl daemon-reload" in executed
    assert "systemctl restart fail2ban.service" in executed
    verify = next(r for r in results if r.name.startswith("verify"))
    assert verify.status is Status.OK
    assert "4.0 OK" in verify.detail


def test_missing_unit_is_skipped_with_warning(
    fake_exec: Any,
    unit_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(sandbox, "confirm_once", lambda plan: True)
    fake_exec.responses.append(
        ("systemctl show -p LoadState --value nginx.service", 0, "not-found\n", "")
    )
    fake_exec.responses.append(
        ("systemctl show -p LoadState --value fail2ban.service", 0, "loaded\n", "")
    )
    fake_exec.responses.append(
        ("systemctl show -p NeedDaemonReload --value fail2ban.service", 0, "no\n", "")
    )
    results = sandbox.apply_sandbox(Runner(exec_fn=fake_exec), services=["nginx", "fail2ban"])
    skip = next(r for r in results if r.name == "skip nginx.service")
    assert skip.status is Status.SKIPPED
    assert "not installed" in capsys.readouterr().out
    executed = [" ".join(call) for call in fake_exec.calls]
    assert not any(call.startswith("systemctl restart nginx") for call in executed)
    assert "systemctl restart fail2ban.service" in executed


def test_rerun_with_missing_unit_is_idempotent(
    fake_exec: Any, unit_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = unit_dir / "fail2ban.service.d" / "99-lhm-sandbox.conf"
    path.parent.mkdir(parents=True)
    path.write_text(sandbox.desired_dropin("fail2ban"), encoding="utf-8")
    monkeypatch.setattr(
        sandbox, "confirm_once", lambda _plan: (_ for _ in ()).throw(AssertionError("should skip"))
    )
    fake_exec.responses.append(
        ("systemctl show -p LoadState --value nginx.service", 0, "not-found\n", "")
    )
    fake_exec.responses.append(
        ("systemctl show -p LoadState --value fail2ban.service", 0, "loaded\n", "")
    )
    fake_exec.responses.append(
        ("systemctl show -p NeedDaemonReload --value fail2ban.service", 0, "no\n", "")
    )
    results = sandbox.apply_sandbox(Runner(exec_fn=fake_exec), services=["nginx", "fail2ban"])
    executed = [" ".join(call) for call in fake_exec.calls]
    assert "systemctl daemon-reload" not in executed
    assert not any(call.startswith("systemctl restart") for call in executed)
    assert any(r.name == "skip nginx.service" and r.status is Status.SKIPPED for r in results)


class RestartFailingExec:
    """Fails restarting fail2ban.service the first time, then accepts the rollback restart."""

    def __init__(self, fail_times: int = 1) -> None:
        self.calls: list[list[str]] = []
        self.remaining_failures = fail_times

    def __call__(self, cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(cmd))
        if cmd[:4] == ["systemctl", "show", "-p", "LoadState"]:
            return subprocess.CompletedProcess(cmd, 0, "loaded\n", "")
        if cmd[:4] == ["systemctl", "show", "-p", "NeedDaemonReload"]:
            return subprocess.CompletedProcess(cmd, 0, "no\n", "")
        if cmd == ["systemctl", "restart", "fail2ban.service"] and self.remaining_failures > 0:
            self.remaining_failures -= 1
            return subprocess.CompletedProcess(cmd, 1, "", "Job failed: exit code 226/NAMESPACE")
        return subprocess.CompletedProcess(cmd, 0, "", "")


def test_restart_failure_auto_rolls_back_dropin(
    unit_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox, "confirm_once", lambda plan: True)
    exec_fn = RestartFailingExec()
    results = sandbox.apply_sandbox(Runner(exec_fn=exec_fn), services=["fail2ban"])
    restart = next(r for r in results if r.name == "restart fail2ban.service")
    assert restart.status is Status.FAIL
    assert "removed the new drop-in" in restart.detail
    assert not (unit_dir / "fail2ban.service.d" / "99-lhm-sandbox.conf").exists()
    executed = [" ".join(call) for call in exec_fn.calls]
    # Rollback is followed by daemon-reload + a restart of the restored unit.
    assert executed.count("systemctl daemon-reload") == 2
    assert executed.count("systemctl restart fail2ban.service") == 2


def test_restart_failure_restores_existing_dropin(
    unit_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox, "confirm_once", lambda plan: True)
    path = unit_dir / "fail2ban.service.d" / "99-lhm-sandbox.conf"
    path.parent.mkdir(parents=True)
    path.write_text("# old sandbox\n", encoding="utf-8")
    results = sandbox.apply_sandbox(Runner(exec_fn=RestartFailingExec()), services=["fail2ban"])
    restart = next(r for r in results if r.name == "restart fail2ban.service")
    assert restart.status is Status.FAIL
    assert "restored" in restart.detail
    assert path.read_text(encoding="utf-8") == "# old sandbox\n"


def test_rollback_delete_prints_red_minus(unit_dir: Path) -> None:
    import io

    from lhm.core import colors

    path = unit_dir / "fail2ban.service.d" / "99-lhm-sandbox.conf"
    path.parent.mkdir(parents=True)
    path.write_text("[Service]\n", encoding="utf-8")
    stream = io.StringIO()
    colors.configure("always")
    colors.set_output(stream)
    try:
        assert sandbox._rollback_dropin("fail2ban", None) == "removed the new drop-in"
    finally:
        colors.set_output(None)
    assert stream.getvalue() == f"\033[31m- {path}\033[0m\n"
    assert not path.exists()


def test_daemon_reload_failure_rolls_back_all_dropins(
    unit_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox, "confirm_once", lambda plan: True)
    reload_failed = False

    def exec_fn(cmd: list[str], _timeout: float | None) -> subprocess.CompletedProcess[str]:
        nonlocal reload_failed
        if cmd[:4] == ["systemctl", "show", "-p", "LoadState"]:
            return subprocess.CompletedProcess(cmd, 0, "loaded\n", "")
        if cmd[:4] == ["systemctl", "show", "-p", "NeedDaemonReload"]:
            return subprocess.CompletedProcess(cmd, 0, "no\n", "")
        if cmd == ["systemctl", "daemon-reload"] and not reload_failed:
            reload_failed = True
            return subprocess.CompletedProcess(cmd, 1, "", "D-Bus error")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    results = sandbox.apply_sandbox(Runner(exec_fn=exec_fn), services=["nginx", "fail2ban"])
    assert results[-1].name == "daemon-reload"
    assert results[-1].status is Status.FAIL
    assert not sandbox.dropin_path("nginx").exists()
    assert not sandbox.dropin_path("fail2ban").exists()
    assert not sandbox.pending_marker_path("nginx").exists()
    assert not sandbox.pending_marker_path("fail2ban").exists()


def test_first_service_restart_failure_rolls_back_all_modified_services(
    unit_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox, "confirm_once", lambda plan: True)
    failed_once = False

    def exec_fn(cmd: list[str], _timeout: float | None) -> subprocess.CompletedProcess[str]:
        nonlocal failed_once
        if cmd[:4] == ["systemctl", "show", "-p", "LoadState"]:
            return subprocess.CompletedProcess(cmd, 0, "loaded\n", "")
        if cmd[:4] == ["systemctl", "show", "-p", "NeedDaemonReload"]:
            return subprocess.CompletedProcess(cmd, 0, "no\n", "")
        if cmd == ["systemctl", "restart", "nginx.service"] and not failed_once:
            failed_once = True
            return subprocess.CompletedProcess(cmd, 1, "", "226/NAMESPACE")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    results = sandbox.apply_sandbox(Runner(exec_fn=exec_fn), services=["nginx", "fail2ban"])
    assert results[-1].name == "restart nginx.service"
    assert results[-1].status is Status.FAIL
    # Both nginx AND fail2ban drop-ins must be rolled back cleanly.
    assert not sandbox.dropin_path("nginx").exists()
    assert not sandbox.dropin_path("fail2ban").exists()


def test_pending_marker_or_need_daemon_reload_prevents_skip(
    fake_exec: Any, unit_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from lhm import checkers

    path = sandbox.dropin_path("fail2ban")
    path.parent.mkdir(parents=True)
    path.write_text(sandbox.desired_dropin("fail2ban"), encoding="utf-8")
    sandbox.pending_marker_path("fail2ban").write_text("pending\n", encoding="utf-8")
    fake_exec.responses.extend(
        [
            ("systemctl show -p LoadState --value nginx.service", 0, "not-found\n", ""),
            ("systemctl show -p LoadState --value fail2ban.service", 0, "loaded\n", ""),
            ("systemctl show -p NeedDaemonReload --value fail2ban.service", 0, "no\n", ""),
        ]
    )
    ok, detail = checkers.check_sandbox(Runner(exec_fn=fake_exec))
    assert ok is False
    assert "activation pending" in detail

    monkeypatch.setattr(sandbox, "confirm_once", lambda plan: True)
    results = sandbox.apply_sandbox(Runner(exec_fn=fake_exec), services=["fail2ban"])
    assert any(r.name == "restart fail2ban.service" and r.status is Status.CHANGED for r in results)
    assert not sandbox.pending_marker_path("fail2ban").exists()


def test_load_state_probe_failure_is_unknown_and_fails_apply(
    fake_exec: Any, unit_dir: Path
) -> None:
    from lhm import checkers

    fake_exec.responses.append(("systemctl show -p LoadState", 1, "", "dbus unavailable"))
    ok, detail = checkers.check_sandbox(Runner(exec_fn=fake_exec))
    assert ok is None
    assert "unverifiable" in detail
    results = sandbox.apply_sandbox(Runner(exec_fn=fake_exec), services=["fail2ban"])
    assert results[0].status is Status.FAIL
    assert "LoadState" in results[0].detail


@pytest.mark.parametrize("rc", [1, 124])
def test_need_daemon_reload_probe_failure_is_unknown_and_fails_apply(
    rc: int, fake_exec: Any, unit_dir: Path
) -> None:
    from lhm import checkers

    path = sandbox.dropin_path("fail2ban")
    path.parent.mkdir(parents=True)
    path.write_text(sandbox.desired_dropin("fail2ban"), encoding="utf-8")
    fake_exec.responses.extend(
        [
            ("systemctl show -p LoadState --value nginx.service", 0, "not-found\n", ""),
            ("systemctl show -p LoadState --value fail2ban.service", 0, "loaded\n", ""),
            ("systemctl show -p NeedDaemonReload --value fail2ban.service", rc, "", "timed out"),
        ]
    )
    ok, detail = checkers.check_sandbox(Runner(exec_fn=fake_exec))
    assert ok is None
    assert "activation state unverifiable" in detail
    results = sandbox.apply_sandbox(Runner(exec_fn=fake_exec), services=["fail2ban"])
    assert results[0].status is Status.FAIL
    assert "NeedDaemonReload" in results[0].detail


def test_rollback_retains_pending_marker_when_recovery_daemon_reload_fails(
    unit_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox, "confirm_once", lambda plan: True)
    reload_calls = 0

    def exec_fn(cmd: list[str], _timeout: float | None) -> subprocess.CompletedProcess[str]:
        nonlocal reload_calls
        if cmd[:4] == ["systemctl", "show", "-p", "LoadState"]:
            return subprocess.CompletedProcess(cmd, 0, "loaded\n", "")
        if cmd[:4] == ["systemctl", "show", "-p", "NeedDaemonReload"]:
            return subprocess.CompletedProcess(cmd, 0, "no\n", "")
        if cmd == ["systemctl", "daemon-reload"]:
            reload_calls += 1
            # First reload succeeds, recovery reload during rollback fails.
            return (
                subprocess.CompletedProcess(cmd, 0, "", "")
                if reload_calls == 1
                else subprocess.CompletedProcess(cmd, 1, "", "bus down")
            )
        if cmd == ["systemctl", "restart", "fail2ban.service"]:
            return subprocess.CompletedProcess(cmd, 1, "", "226/NAMESPACE")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    results = sandbox.apply_sandbox(Runner(exec_fn=exec_fn), services=["fail2ban"])
    restart = next(r for r in results if r.name == "restart fail2ban.service")
    assert restart.status is Status.FAIL
    assert "recovery daemon-reload failed" in restart.detail
    assert "activation markers retained" in restart.detail
    assert not sandbox.dropin_path("fail2ban").exists()
    assert sandbox.pending_marker_path("fail2ban").exists()


def test_invalid_utf8_dropin_is_unknown_and_fails_apply(
    fake_exec: Any, unit_dir: Path
) -> None:
    from lhm import checkers

    path = sandbox.dropin_path("fail2ban")
    path.parent.mkdir(parents=True)
    path.write_bytes(b"\xff\xfe")
    fake_exec.responses.extend(
        [
            ("systemctl show -p LoadState --value nginx.service", 0, "loaded\n", ""),
            ("systemctl show -p LoadState --value fail2ban.service", 0, "loaded\n", ""),
            ("systemctl show -p NeedDaemonReload", 0, "no\n", ""),
        ]
    )
    ok, detail = checkers.check_sandbox(Runner(exec_fn=fake_exec))
    assert ok is None
    assert "unreadable" in detail
    assert "nginx drop-in missing or differs" in detail
    results = sandbox.apply_sandbox(Runner(exec_fn=fake_exec), services=["fail2ban"])
    assert results[0].status is Status.FAIL
    assert "UTF-8" in results[0].detail


@pytest.mark.parametrize("failure_mode", ["recovery_reload", "recovery_restart"])
def test_batch_rollback_retains_marker_for_earlier_restarted_service(
    failure_mode: str, unit_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox, "confirm_once", lambda plan: True)
    reload_calls = 0
    nginx_restarts = 0

    def exec_fn(cmd: list[str], _timeout: float | None) -> subprocess.CompletedProcess[str]:
        nonlocal reload_calls, nginx_restarts
        if cmd[:4] == ["systemctl", "show", "-p", "LoadState"]:
            return subprocess.CompletedProcess(cmd, 0, "loaded\n", "")
        if cmd[:4] == ["systemctl", "show", "-p", "NeedDaemonReload"]:
            return subprocess.CompletedProcess(cmd, 0, "no\n", "")
        if cmd == ["systemctl", "daemon-reload"]:
            reload_calls += 1
            if failure_mode == "recovery_reload" and reload_calls == 2:
                return subprocess.CompletedProcess(cmd, 1, "", "bus down")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd == ["systemctl", "restart", "nginx.service"]:
            nginx_restarts += 1
            if failure_mode == "recovery_restart" and nginx_restarts == 2:
                return subprocess.CompletedProcess(cmd, 1, "", "nginx recovery failed")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd == ["systemctl", "restart", "fail2ban.service"]:
            return subprocess.CompletedProcess(cmd, 1, "", "226/NAMESPACE")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    results = sandbox.apply_sandbox(Runner(exec_fn=exec_fn), services=["nginx", "fail2ban"])
    failed = next(r for r in results if r.name == "restart fail2ban.service")
    assert failed.status is Status.FAIL
    assert not sandbox.dropin_path("nginx").exists()
    assert not sandbox.dropin_path("fail2ban").exists()
    # Both services need pending marker retained on recovery daemon-reload failure;
    # nginx marker must also remain if its own recovery restart failed.
    assert sandbox.pending_marker_path("nginx").exists()
    if failure_mode == "recovery_reload":
        assert sandbox.pending_marker_path("fail2ban").exists()
