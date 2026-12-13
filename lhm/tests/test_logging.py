import subprocess
from pathlib import Path

import pytest
from conftest import FakeExec

from lhm import cli, cli_rollback
from lhm.core import files
from lhm.core.report import Status, StepResult
from lhm.core.runner import Runner
from lhm.modules import logging

RESTART = ["systemctl", "restart", "systemd-journald"]
FLUSH = ["journalctl", "--flush"]
CAT_CONFIG = "systemd-analyze --no-pager cat-config systemd/journald.conf"
MAIN_PID = "systemctl show --property=MainPID --value systemd-journald.service"
DISK_USAGE = "env LC_ALL=C journalctl --no-pager --quiet --disk-usage"
MACHINE_ID = "a" * 32
FORMER_SERVER_DROPIN = """\
# ===== lhm journald hardening =====
# Managed by lhm (/etc/systemd/journald.conf.d/99-lhm.conf). Remove to revert.
[Journal]
Storage=persistent
Compress=yes
RateLimitIntervalSec=30s
RateLimitBurst=1000
SystemMaxUse=512M
SystemKeepFree=1G
MaxRetentionSec=30day
"""


@pytest.fixture
def paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    journald = tmp_path / "etc" / "systemd" / "journald.conf.d" / "99-lhm.conf"
    logrotate = tmp_path / "etc" / "logrotate.d" / "lhm-audit"
    journal_dir = tmp_path / "var" / "log" / "journal"
    runtime_dir = tmp_path / "run" / "log" / "journal"
    proc = tmp_path / "proc"
    monkeypatch.setattr(logging, "JOURNALD_DROPIN", journald)
    monkeypatch.setattr(logging, "LOGROTATE_CONF", logrotate)
    monkeypatch.setattr(logging, "JOURNAL_DIR", journal_dir)
    monkeypatch.setattr(logging, "RUNTIME_JOURNAL_DIR", runtime_dir)
    monkeypatch.setattr(logging, "PROC_DIR", proc)
    return {
        "journald": journald,
        "logrotate": logrotate,
        "journal_dir": journal_dir,
        "runtime_dir": runtime_dir,
        "proc": proc,
        "pending": journald.with_name(".99-lhm.conf.pending"),
    }


@pytest.fixture(autouse=True)
def confirm(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(logging, "confirm_once", lambda plan: True)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _system_journal(directory: Path) -> Path:
    path = directory / MACHINE_ID / "system.journal"
    _write(path, "journal")
    return path


def _live_file(paths: dict[str, Path], directory: str, fd: str, *, flags: str = "0100002") -> None:
    proc = paths["proc"] / "123"
    (proc / "fd").mkdir(parents=True, exist_ok=True)
    (proc / "fd" / fd).symlink_to(_system_journal(paths[directory]))
    _write(proc / "fdinfo" / fd, f"pos:\t0\nflags:\t{flags}\n")


def _probe_responses(
    fake_exec: FakeExec, config: str, *, disk: str = "12.0M", disk_error: str = ""
) -> None:
    fake_exec.responses.extend(
        [
            (CAT_CONFIG, 0, config, ""),
            (MAIN_PID, 0, "123\n", ""),
            (
                DISK_USAGE,
                0,
                f"Archived and active journals take up {disk} in the file system.\n",
                disk_error,
            ),
        ]
    )


def _verify(results: list[StepResult]) -> StepResult:
    return next(result for result in results if result.name == "verify")


def test_dry_run_plans_and_writes_nothing(fake_exec: FakeExec, paths: dict[str, Path]) -> None:
    runner = Runner(dry_run=True, exec_fn=fake_exec)
    results = logging.apply_logging(runner, profile="server")
    assert fake_exec.calls == []
    assert all(r.status is Status.PLANNED for r in results)
    assert not paths["journald"].parent.exists()
    assert not paths["logrotate"].exists()
    assert runner.planned == [RESTART, FLUSH]


def test_server_writes_managed_file_and_verifies(
    fake_exec: FakeExec, paths: dict[str, Path]
) -> None:
    base = logging.desired_journald()
    _write(paths["journald"], base)
    paths["journald"].chmod(0o640)
    _probe_responses(fake_exec, logging.desired_journald("server"), disk="800.0M")
    _live_file(paths, "journal_dir", "3")
    results = logging.apply_logging(Runner(exec_fn=fake_exec), profile="server")
    names = {r.name: r.status for r in results}
    assert names["write " + str(paths["journald"])] is Status.CHANGED
    assert names["write " + str(paths["logrotate"])] is Status.CHANGED
    assert names["restart systemd-journald"] is Status.CHANGED
    assert names["verify"] is Status.OK
    text = paths["journald"].read_text(encoding="utf-8")
    assert set(text.splitlines()) - set(base.splitlines()) == {
        "SystemMaxUse=512M",
        "SystemKeepFree=1G",
        "MaxRetentionSec=30day",
    }
    assert set(base.splitlines()) - set(text.splitlines()) == {"MaxRetentionSec=90day"}
    assert paths["journald"].with_suffix(".conf.bak").read_text(encoding="utf-8") == base
    assert list(paths["journald"].parent.glob("*.conf")) == [paths["journald"]]
    rotation = paths["logrotate"].read_text(encoding="utf-8")
    assert rotation == logging.desired_logrotate()
    assert "/var/log/audit/audit.log" in rotation
    assert "caddy" not in rotation
    assert fake_exec.calls[:3] == [RESTART, FLUSH, CAT_CONFIG.split()]
    assert not any("--vacuum" in arg for command in fake_exec.calls for arg in command)
    assert not paths["pending"].exists()
    assert paths["journald"].stat().st_mode & 0o777 == 0o640
    # The rounded total is not a persistent-only reading or a hard cap check.
    assert "visible journal usage 800.0M" in _verify(results).detail


@pytest.mark.parametrize("contents", [None, "# manually edited\n[Journal]\nStorage=auto\n"])
def test_unspecified_new_or_unmanaged_install_uses_default(
    fake_exec: FakeExec, paths: dict[str, Path], contents: str | None
) -> None:
    if contents is not None:
        _write(paths["journald"], contents)
    results = logging.LoggingModule().apply(Runner(exec_fn=fake_exec))
    assert _verify(results).status is Status.SKIPPED  # no systemd evidence from this fake
    assert paths["journald"].read_text(encoding="utf-8") == logging.desired_journald()
    backup = paths["journald"].with_suffix(".conf.bak")
    assert (backup.read_text(encoding="utf-8") if backup.exists() else None) == contents
    if contents is None:
        assert paths["journald"].stat().st_mode & 0o777 == 0o644


@pytest.mark.parametrize("profile", [None, "server"])
@pytest.mark.parametrize("audit_exists", [False, True])
def test_unspecified_preserves_exact_policy_and_audit_only_does_not_activate(
    fake_exec: FakeExec, paths: dict[str, Path], profile: logging.Profile | None, audit_exists: bool
) -> None:
    expected = FORMER_SERVER_DROPIN if profile == "server" else logging.desired_journald()
    _write(paths["journald"], expected)
    if audit_exists:
        _write(paths["logrotate"], logging.desired_logrotate())
    _probe_responses(fake_exec, expected)
    _live_file(paths, "journal_dir", "3")
    results = logging.LoggingModule().apply(Runner(exec_fn=fake_exec))
    assert _verify(results).status is Status.OK
    assert paths["journald"].read_text(encoding="utf-8") == expected
    assert not paths["journald"].with_suffix(".conf.bak").exists()
    assert RESTART not in fake_exec.calls and FLUSH not in fake_exec.calls
    assert sum(r.status is Status.CHANGED for r in results) == (0 if audit_exists else 1)


@pytest.mark.parametrize("failed", [RESTART, FLUSH])
def test_failed_activation_resumes_same_profile_without_rewriting(
    fake_exec: FakeExec, paths: dict[str, Path], failed: list[str]
) -> None:
    _write(paths["journald"], logging.desired_journald())
    desired = logging.desired_journald("server")
    _probe_responses(fake_exec, desired)
    _live_file(paths, "journal_dir", "3")
    runner = Runner(exec_fn=fake_exec)
    fake_exec.responses.insert(0, (" ".join(failed), 1, "", "failed"))
    assert logging.LoggingModule().apply(runner, profile="server")[-1].status is Status.FAIL
    assert fake_exec.calls == ([RESTART] if failed == RESTART else [RESTART, FLUSH])
    assert paths["pending"].read_text(encoding="utf-8") == "server\n"
    assert paths["journald"].read_text(encoding="utf-8") == desired
    assert logging.inspect(runner)["journal_persistent"] is None

    fake_exec.responses.pop(0)
    fake_exec.calls.clear()
    results = logging.LoggingModule().apply(runner)
    assert fake_exec.calls[:2] == [RESTART, FLUSH]
    assert _verify(results).status is Status.OK
    assert paths["journald"].read_text(encoding="utf-8") == desired
    assert not paths["journald"].with_suffix(".conf.bak.1").exists()
    assert not paths["pending"].exists()
    fake_exec.calls.clear()
    logging.apply_logging(runner, profile="server")
    assert RESTART not in fake_exec.calls and FLUSH not in fake_exec.calls


@pytest.mark.parametrize("marker", ["server\n", "small-server\n"])
def test_failed_backup_aborts_and_unspecified_retry_cannot_activate_other_profile(
    marker: str,
    fake_exec: FakeExec,
    paths: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    default = logging.desired_journald()
    _write(paths["journald"], default)
    runner = Runner(exec_fn=fake_exec)

    def fail_backup(path: Path, *, mode: int | None = None) -> Path:
        raise OSError("backup unavailable")

    with monkeypatch.context() as ctx:
        ctx.setattr(files, "backup_file", fail_backup)
        failure = logging.apply_logging(runner, profile="server")[-1]
    assert failure.status is Status.FAIL and "backup unavailable" in failure.detail
    output = capsys.readouterr().out
    assert "retry `lhm apply logging --profile server`" in output
    assert "rollback" not in output
    assert fake_exec.calls == []
    assert paths["journald"].read_text(encoding="utf-8") == default
    _write(paths["pending"], marker)
    blocked = logging.apply_logging(runner)[-1]
    assert blocked.status is Status.FAIL
    assert "retry `lhm apply logging --profile server`" in blocked.detail
    assert paths["pending"].read_text(encoding="utf-8") == marker
    assert fake_exec.calls == []

    logging.apply_logging(runner, profile="server")
    assert fake_exec.calls[:2] == [RESTART, FLUSH]
    assert paths["journald"].read_text(encoding="utf-8") == FORMER_SERVER_DROPIN
    assert paths["journald"].with_suffix(".conf.bak").read_text(encoding="utf-8") == default
    assert not paths["pending"].exists()


def test_logging_honors_logrotate_lock_before_any_replace(
    fake_exec: FakeExec, paths: dict[str, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    default = logging.desired_journald()
    _write(paths["journald"], default)
    _write(paths["logrotate"], "# old rotation\n")
    with files.locked_target(paths["logrotate"]):
        result = logging.apply_logging(Runner(exec_fn=fake_exec), profile="server")[-1]
    assert result.status is Status.FAIL and "locked" in result.detail
    assert "rollback" not in capsys.readouterr().out
    assert paths["journald"].read_text(encoding="utf-8") == default
    assert not paths["pending"].exists() and fake_exec.calls == []


def test_logging_compares_snapshot_after_confirmation(
    fake_exec: FakeExec, paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    def confirm_and_change(_plan: list[str]) -> bool:
        _write(paths["logrotate"], "# concurrent change\n")
        return True

    monkeypatch.setattr(logging, "confirm_once", confirm_and_change)
    result = logging.apply_logging(Runner(exec_fn=fake_exec), profile="server")[-1]
    assert result.status is Status.FAIL and "changed after planning" in result.detail
    assert not paths["journald"].exists() and not paths["pending"].exists()
    assert paths["logrotate"].read_text(encoding="utf-8") == "# concurrent change\n"
    assert fake_exec.calls == []


@pytest.mark.parametrize("already_current", [False, True])
def test_verification_excludes_concurrent_generic_rollback(
    fake_exec: FakeExec,
    paths: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    already_current: bool,
) -> None:
    desired = logging.desired_journald("server")
    default = logging.desired_journald()
    _write(paths["journald"], desired if already_current else default)
    _write(paths["logrotate"], logging.desired_logrotate())
    if already_current:
        _write(paths["journald"].with_suffix(".conf.bak"), default)
    _probe_responses(fake_exec, desired)
    _live_file(paths, "journal_dir", "3")
    monkeypatch.setattr(cli_rollback, "is_root", lambda: True)
    monkeypatch.setattr(cli_rollback, "confirm_once", lambda _plan: True)
    monkeypatch.setattr(cli, "Runner", lambda **kwargs: Runner(exec_fn=fake_exec, **kwargs))
    rollback_exits: list[int] = []

    def exec_fn(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        if " ".join(cmd) == CAT_CONFIG:
            with pytest.raises(BlockingIOError), files.locked_target(paths["logrotate"]):
                pytest.fail("logrotate target not locked during verification")
            rollback_exits.append(cli.main(["rollback", str(paths["journald"])]))
        return fake_exec(cmd, timeout)

    result = _verify(logging.apply_logging(Runner(exec_fn=exec_fn), profile="server"))
    assert rollback_exits == [cli.EXIT_FAIL]
    assert "managed target is locked" in capsys.readouterr().err
    assert result.status is Status.OK  # The rollback was refused, so the selected profile remains.
    assert paths["journald"].read_text(encoding="utf-8") == desired


def test_verify_refuses_to_adopt_replaced_profile(
    fake_exec: FakeExec, paths: dict[str, Path]
) -> None:
    default = logging.desired_journald()
    _write(paths["journald"], default)
    _probe_responses(fake_exec, default)
    _live_file(paths, "journal_dir", "3")

    def exec_fn(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        if cmd == FLUSH:
            # Simulate a writer bypassing the lock, so the new file and merged probe agree.
            _write(paths["journald"], default)
        return fake_exec(cmd, timeout)

    result = _verify(logging.apply_logging(Runner(exec_fn=exec_fn), profile="server"))
    assert result.status is Status.FAIL
    assert "differs from selected server" in result.detail
    assert "merged on-disk journald policy overrides" in result.detail


def test_failed_second_write_only_mentions_backup_for_replaced_file(
    fake_exec: FakeExec,
    paths: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    default = logging.desired_journald()
    _write(paths["journald"], default)
    _write(paths["logrotate"], "# old rotation\n")
    atomic_write = files._atomic_write

    def fail_logrotate(path: Path, content: str, mode: int | None = None) -> None:
        if path == paths["logrotate"]:
            raise OSError("failed before replace")
        atomic_write(path, content, mode)

    monkeypatch.setattr(files, "_atomic_write", fail_logrotate)
    result = logging.apply_logging(Runner(exec_fn=fake_exec), profile="server")[-1]
    assert result.status is Status.FAIL and "failed before replace" in result.detail
    output = capsys.readouterr().out
    backup = paths["journald"].with_suffix(".conf.bak")
    assert f"backup for {paths['journald']}: {backup}" in output
    assert backup.read_text(encoding="utf-8") == default
    assert "rollback blocked until retry" in output
    assert paths["logrotate"].with_suffix(".bak").exists()
    assert str(paths["logrotate"].with_suffix(".bak")) not in output
    assert paths["logrotate"].read_text(encoding="utf-8") == "# old rotation\n"
    assert fake_exec.calls == []


def test_generic_journald_rollback_guard_uses_the_callers_lock(
    fake_exec: FakeExec, paths: dict[str, Path]
) -> None:
    _write(paths["journald"], logging.desired_journald())
    with files.locked_target(paths["journald"]):
        logging.guard_rollback_locked(paths["journald"])
        _write(paths["pending"], "small-server\n")
        with pytest.raises(OSError, match="retry `lhm apply logging --profile server`"):
            logging.guard_rollback_locked(paths["journald"])
        _write(paths["pending"], "invalid\n")
        with pytest.raises(OSError, match="malformed journald activation marker"):
            logging.guard_rollback_locked(paths["journald"])
    assert logging.inspect(Runner(exec_fn=fake_exec))["activation_pending"] is None
    assert paths["pending"].read_text(encoding="utf-8") == "invalid\n"


def test_pending_default_conflict_requires_reviewed_restoration_before_retry(
    fake_exec: FakeExec,
    paths: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = logging.desired_journald("server")
    default = logging.desired_journald()
    _write(paths["journald"], server)
    _write(paths["pending"], "default\n")
    _probe_responses(fake_exec, default)
    _live_file(paths, "journal_dir", "3")
    runner = Runner(exec_fn=fake_exec)
    implicit = logging.apply_logging(runner)[-1]
    explicit = logging.apply_logging(runner, profile="server")[-1]
    assert implicit.status is explicit.status is Status.FAIL
    assert implicit.detail == explicit.detail
    with files.locked_target(paths["journald"]):
        with pytest.raises(OSError) as guarded:
            logging.guard_rollback_locked(paths["journald"])
    assert str(guarded.value) == implicit.detail
    assert f"preserve a copy of {paths['journald']}" in implicit.detail
    assert "restore the exact default from the installed journald.conf.tmpl" in implicit.detail
    assert f"leave {paths['pending']} intact, then retry `lhm apply logging`" in implicit.detail
    assert paths["journald"].read_text(encoding="utf-8") == server
    assert paths["pending"].read_text(encoding="utf-8") == "default\n"
    assert fake_exec.calls == [] and not paths["logrotate"].exists()

    backup = paths["journald"].with_suffix(".conf.bak")
    _write(backup, default)
    monkeypatch.setattr(cli_rollback, "is_root", lambda: True)
    monkeypatch.setattr(cli_rollback, "confirm_once", lambda _plan: True)
    monkeypatch.setattr(cli, "Runner", lambda **kwargs: Runner(exec_fn=fake_exec, **kwargs))
    assert cli.main(["rollback", str(paths["journald"])]) == cli.EXIT_FAIL
    stderr = capsys.readouterr().err
    assert f"rollback refused: {implicit.detail}" in stderr
    assert f"leave {paths['pending']} intact" in stderr
    assert "If the recorded default is still intended, manually restore" in stderr
    assert paths["journald"].read_text(encoding="utf-8") == server
    assert paths["pending"].read_text(encoding="utf-8") == "default\n"
    assert not backup.with_suffix(".bak.1").exists() and fake_exec.calls == []

    # Model an operator preserving the current file and restoring the reviewed default.
    _write(paths["journald"].with_suffix(".reviewed-copy"), server)
    _write(paths["journald"], default)
    assert _verify(logging.apply_logging(runner)).status is Status.OK
    assert fake_exec.calls[:2] == [RESTART, FLUSH]
    assert paths["journald"].read_text(encoding="utf-8") == default
    assert not paths["pending"].exists()


@pytest.mark.parametrize(
    ("file", "field"), [("journald", "journald_current"), ("logrotate", "logrotate_current")]
)
@pytest.mark.parametrize("contents", [b"\xff", b"\x00bad config"])
def test_missing_is_not_unknown_and_malformed_config_is_not_overwritten(
    fake_exec: FakeExec, paths: dict[str, Path], file: str, field: str, contents: bytes
) -> None:
    runner = Runner(exec_fn=fake_exec)
    assert dict(logging.inspect(runner))[field] is False
    _write(paths[file], "")
    paths[file].write_bytes(contents)
    assert dict(logging.inspect(runner))[field] is None
    fake_exec.calls.clear()
    result = logging.apply_logging(runner, profile="server")[-1]
    assert result.status is Status.FAIL
    assert paths[file].read_bytes() == contents
    assert not paths["pending"].exists() and fake_exec.calls == []


def test_unreadable_file_is_unknown_and_blocks_writes(
    fake_exec: FakeExec, paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(paths["journald"], logging.desired_journald())
    read_text = Path.read_text

    def deny_journald(path: Path, *args: str, **kwargs: str) -> str:
        if path == paths["journald"]:
            raise PermissionError("read denied")
        return read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", deny_journald)
    runner = Runner(exec_fn=fake_exec)
    assert logging.inspect(runner)["journald_current"] is None
    fake_exec.calls.clear()
    result = logging.apply_logging(runner, profile="server")[-1]
    assert result.status is Status.FAIL and "read denied" in result.detail
    assert not paths["logrotate"].exists() and not paths["pending"].exists()
    assert fake_exec.calls == []


def test_malformed_journald_section_is_unknown_and_not_replaced(
    fake_exec: FakeExec, paths: dict[str, Path]
) -> None:
    contents = "[Journal\nStorage=persistent\n"
    _write(paths["journald"], contents)
    runner = Runner(exec_fn=fake_exec)
    assert logging.inspect(runner)["journald_current"] is None
    result = logging.apply_logging(runner, profile="server")[-1]
    assert result.status is Status.FAIL and "malformed journald configuration" in result.detail
    assert paths["journald"].read_text(encoding="utf-8") == contents
    assert not paths["logrotate"].exists() and not paths["pending"].exists()


@pytest.mark.parametrize("mode", ["missing", "historical", "readonly", "runtime", "both"])
def test_persistence_not_proven_by_missing_or_conflicting_live_evidence(
    fake_exec: FakeExec, paths: dict[str, Path], mode: str
) -> None:
    _probe_responses(fake_exec, logging.desired_journald())
    if mode == "historical":
        _system_journal(paths["journal_dir"])
    if mode == "readonly":
        _live_file(paths, "journal_dir", "3", flags="0100000")
    if mode in {"runtime", "both"}:
        _live_file(paths, "runtime_dir", "4")
    if mode == "both":
        _live_file(paths, "journal_dir", "3")
    runner = Runner(exec_fn=fake_exec)
    verify = _verify(logging.apply_logging(runner))
    assert verify.status is Status.SKIPPED
    assert "active persistent journal not confirmed" in verify.detail
    state = logging.inspect(runner)
    assert state["live_storage"] == ("runtime" if mode == "runtime" else None)
    assert state["journal_persistent"] is None


@pytest.mark.parametrize(
    ("case", "matches"),
    [
        ("override", False),
        ("missing", None),
        ("alias", False),
        ("continued", True),
        ("incomplete", None),
        ("equivalent", True),
        ("compound", False),
        ("compound-equivalent", True),
        ("invalid", None),
        ("invalid-duration", None),
    ],
)
def test_verify_reads_merged_settings_in_dropin_order(
    fake_exec: FakeExec, paths: dict[str, Path], case: str, matches: bool | None
) -> None:
    desired = logging.desired_journald("server")
    merged = (
        "# /etc/systemd/journald.conf\n[Journal]\nStorage=volatile\n"
        "# /etc/systemd/journald.conf.d/99-lhm.conf\n" + desired
    )
    if case == "override":
        merged += "\n# /etc/systemd/journald.conf.d/zz-local.conf\n[Journal]\nSystemMaxUse=1G\n"
    elif case == "missing":
        merged = merged.replace("SystemKeepFree=1G\n", "")
    elif case == "alias":
        merged += (
            "\n# /etc/systemd/journald.conf.d/zz-local.conf\n[Journal]\nRateLimitInterval=5s\n"
        )
    elif case == "incomplete":
        merged += "\n# /etc/systemd/journald.conf.d/zz-local.conf\n[Journal]\nStorage=volatile\\\n"
    elif case == "equivalent":
        merged += (
            "\n# /etc/systemd/journald.conf.d/zz-local.conf\n[Journal]\n"
            "Compress=true\nRateLimitInterval=30000ms\n"
            "SystemMaxUse=524288K\nSystemKeepFree=1024 M\nMaxRetentionSec=720h\n"
        )
    elif case == "invalid":
        merged += "\n# /etc/systemd/journald.conf.d/zz-local.conf\n[Journal]\nSystemMaxUse=oops\n"
    elif case in {"compound", "compound-equivalent", "invalid-duration"}:
        duration = {
            "compound": "1h30min",
            "compound-equivalent": "29.5day12h",
            "invalid-duration": "1h30fortnight",
        }[case]
        merged += f"\n[Journal]\nMaxRetentionSec={duration}\n"
    else:
        merged += (
            "\n# /etc/systemd/journald.conf.d/zz-local.conf\nSystemMaxUse=2G\n"
            "[Ignored]\nSystemMaxUse=3G\n[Journal]\nSystemMaxUse=\\\n# comment\n512M\n"
        )
    _probe_responses(fake_exec, merged)
    _live_file(paths, "journal_dir", "3")
    runner = Runner(exec_fn=fake_exec)
    verify = _verify(logging.apply_logging(runner, profile="server"))
    assert verify.status is {True: Status.OK, False: Status.FAIL, None: Status.SKIPPED}[matches]
    state = logging.inspect(runner)
    assert state["merged_current"] is matches
    assert state["live_storage"] == "persistent"


@pytest.mark.parametrize("failure", ["", "permission denied", "malformed"])
def test_query_is_read_only_and_distinguishes_visible_usage_and_merged_limits(
    fake_exec: FakeExec, paths: dict[str, Path], failure: str
) -> None:
    desired = logging.desired_journald("server")
    _write(paths["journald"], desired)
    _live_file(paths, "journal_dir", "3")
    _probe_responses(
        fake_exec,
        desired,
        disk="bogus" if failure == "malformed" else "12.0M",
        disk_error=failure if failure == "permission denied" else "",
    )
    headers, rows, state, _ = logging.query(Runner(exec_fn=fake_exec))
    assert headers == ["key", "value"]
    assert dict(rows)["journal disk usage"] == ("unknown" if failure else "12.0M")
    assert state["disk_usage"] == (None if failure else "12.0M")
    assert state["limits"] == {
        "SystemMaxUse": "512M",
        "SystemKeepFree": "1G",
        "MaxRetentionSec": "30day",
    }
    assert dict(rows)["limits scope"].endswith("loaded limits not probed")
    assert "accessible active and archived" in dict(rows)["disk usage scope"]
    assert state["journal_persistent"] is True
    assert set(map(tuple, fake_exec.calls)) == {
        tuple(command.split()) for command in (CAT_CONFIG, MAIN_PID, DISK_USAGE)
    }
    assert not paths["logrotate"].exists() and not paths["pending"].exists()
