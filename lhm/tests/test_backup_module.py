import hashlib
import io
import os
import subprocess
import tarfile
from pathlib import Path
from typing import Any

import pytest

from lhm.core.report import Status
from lhm.core.runner import Runner
from lhm.modules import backup


@pytest.fixture
def paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    script = tmp_path / "usr" / "local" / "lib" / "lhm" / "lhm-backup.sh"
    unit_dir = tmp_path / "systemd"
    monkeypatch.setattr(backup, "SCRIPT", script)
    monkeypatch.setattr(backup, "UNIT_DIR", unit_dir)
    monkeypatch.setattr(backup, "SERVICE_UNIT", unit_dir / "lhm-backup.service")
    monkeypatch.setattr(backup, "TIMER_UNIT", unit_dir / "lhm-backup.timer")
    return {
        "script": script,
        "service": unit_dir / "lhm-backup.service",
        "timer": unit_dir / "lhm-backup.timer",
        "target": tmp_path / "backups",
    }


def _runner(
    calls: list[list[str]],
    on_script: Any = None,
    *,
    timer_active: str = "active",
    timer_enabled: str = "enabled",
) -> Runner:
    def exec_fn(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        calls.append(list(cmd))
        if on_script is not None and cmd[:1] == [str(on_script[0])]:
            on_script[1]()
        if cmd[:2] == ["systemctl", "is-active"]:
            rc = 0 if timer_active == "active" else 3
            return subprocess.CompletedProcess(cmd, rc, f"{timer_active}\n", "")
        if cmd[:2] == ["systemctl", "is-enabled"]:
            rc = 0 if timer_enabled == "enabled" else 1
            return subprocess.CompletedProcess(cmd, rc, f"{timer_enabled}\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    return Runner(exec_fn=exec_fn)


def _write_archive(
    target: Path,
    with_manifest: bool = True,
    *,
    name: str = "lhm-backup-20261122T020000Z.tar.gz",
    payload: bytes = b"etc/hostname\n",
) -> Path:
    target.mkdir(parents=True, exist_ok=True)
    archive = target / name
    with tarfile.open(archive, "w:gz") as tf:
        info = tarfile.TarInfo(name="etc/hostname")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    if with_manifest:
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        archive.with_name(archive.name + ".sha256").write_text(
            f"{digest}  {archive.name}\n", encoding="utf-8"
        )
    return archive


@pytest.mark.parametrize(
    "target",
    [
        "backups",
        "./backups",
        "",
        "../etc",
        "/",
        "/home",
        "/home/robin/backups",
        "/etc/x",
        "/usr/bin",
        "/usr/local/backups",
        "/var",
        "/srv",
        "/tmp",
    ],
)
def test_relative_or_unsafe_target_refused(
    target: str, fake_exec: Any, paths: dict[str, Path]
) -> None:
    results = backup.apply_backup(Runner(exec_fn=fake_exec), target=target, keep=7)
    assert results[0].status is Status.FAIL
    assert fake_exec.calls == []
    assert not paths["script"].exists()


def test_target_inside_home_or_etc_names_the_reason(fake_exec: Any, paths: dict[str, Path]) -> None:
    results = backup.apply_backup(Runner(exec_fn=fake_exec), target="/etc/backups", keep=7)
    assert results[0].status is Status.FAIL
    assert "inside /etc" in results[0].detail


def test_target_with_single_quote_refused(fake_exec: Any, paths: dict[str, Path]) -> None:
    results = backup.apply_backup(Runner(exec_fn=fake_exec), target="/srv/a'b", keep=7)
    assert results[0].status is Status.FAIL
    assert "single quote" in results[0].detail


def test_backup_dir_is_0700_marked_and_script_hardened(
    paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(backup, "confirm_once", lambda plan: True)
    calls: list[list[str]] = []
    runner = _runner(calls, on_script=(paths["script"], lambda: _write_archive(paths["target"])))
    backup.apply_backup(runner, target=str(paths["target"]), keep=7)
    assert paths["target"].stat().st_mode & 0o777 == 0o700
    assert (paths["target"] / backup.MARKER_NAME).is_file()
    script = paths["script"].read_text(encoding="utf-8")
    assert "umask 077" in script
    assert "chmod 700" not in script
    assert "flock -x 9" in script
    assert ".lhm-backup-dir" in script


def test_existing_unmarked_or_wrong_mode_target_refused_without_chmod(
    paths: dict[str, Path], fake_exec: Any
) -> None:
    target = paths["target"]
    target.mkdir(mode=0o755)
    target.chmod(0o755)
    sentinel = target / "existing.txt"
    sentinel.write_text("keep", encoding="utf-8")
    results = backup.apply_backup(Runner(exec_fn=fake_exec), target=str(target), keep=7)
    assert results[0].status is Status.FAIL
    assert "refusing to chmod" in results[0].detail
    assert target.stat().st_mode & 0o777 == 0o755
    assert sentinel.read_text(encoding="utf-8") == "keep"
    assert fake_exec.calls == []


def test_existing_0700_dir_without_marker_refused(paths: dict[str, Path], fake_exec: Any) -> None:
    target = paths["target"]
    target.mkdir(mode=0o700)
    target.chmod(0o700)
    results = backup.apply_backup(Runner(exec_fn=fake_exec), target=str(target), keep=7)
    assert results[0].status is Status.FAIL
    assert backup.MARKER_NAME in results[0].detail
    assert fake_exec.calls == []


def test_keep_must_be_positive(fake_exec: Any, paths: dict[str, Path]) -> None:
    results = backup.apply_backup(Runner(exec_fn=fake_exec), target=str(paths["target"]), keep=0)
    assert results[0].status is Status.FAIL
    assert fake_exec.calls == []


def test_dry_run_writes_nothing(fake_exec: Any, paths: dict[str, Path]) -> None:
    runner = Runner(dry_run=True, exec_fn=fake_exec)
    results = backup.apply_backup(runner, target=str(paths["target"]), keep=3)
    assert fake_exec.calls == []
    assert not paths["target"].exists()
    assert not paths["script"].exists()
    assert all(r.status in {Status.PLANNED, Status.SKIPPED} for r in results)
    assert ["systemctl", "enable", "--now", "lhm-backup.timer"] in runner.planned


def test_apply_runs_script_once_and_checks_archive(
    paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(backup, "confirm_once", lambda plan: True)
    calls: list[list[str]] = []
    runner = _runner(calls, on_script=(paths["script"], lambda: _write_archive(paths["target"])))
    results = backup.apply_backup(runner, target=str(paths["target"]), keep=7)
    names = {r.name: r.status for r in results}
    assert names["install " + str(paths["script"])] is Status.CHANGED
    assert names["write " + str(paths["service"])] is Status.CHANGED
    assert names["write " + str(paths["timer"])] is Status.CHANGED
    assert names["test run"] is Status.OK
    assert names["verify"] is Status.OK
    assert (
        "lhm-backup-20261122T020000Z.tar.gz"
        in next(r for r in results if r.name == "verify").detail
    )
    assert calls.count([str(paths["script"])]) == 1
    assert paths["script"].stat().st_mode & 0o777 == 0o755
    script = paths["script"].read_text(encoding="utf-8")
    assert "TARGET_DIR='" + str(paths["target"]) + "'" in script
    assert "KEEP=7" in script
    assert "tar -tzf" in script
    assert "sha256sum -c" in script
    assert "ReadWritePaths=" + str(paths["target"]) in paths["service"].read_text(encoding="utf-8")
    executed = [" ".join(call) for call in calls]
    assert "systemctl daemon-reload" in executed
    assert "systemctl enable --now lhm-backup.timer" in executed


def test_missing_manifest_fails_verification(
    paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(backup, "confirm_once", lambda plan: True)
    calls: list[list[str]] = []
    runner = _runner(
        calls, on_script=(paths["script"], lambda: _write_archive(paths["target"], False))
    )
    results = backup.apply_backup(runner, target=str(paths["target"]), keep=7)
    assert results[-1].status is Status.FAIL
    assert "manifest missing" in results[-1].detail


def test_verify_archive_rejects_corrupt_archive_or_bad_checksum(paths: dict[str, Path]) -> None:
    target = paths["target"]
    target.mkdir()
    garbage = target / "lhm-backup-20261122T020000Z.tar.gz"
    garbage.write_bytes(b"x")
    digest = hashlib.sha256(b"x").hexdigest()
    garbage.with_name(garbage.name + ".sha256").write_text(
        f"{digest}  {garbage.name}\n", encoding="utf-8"
    )
    result = backup.verify_archive(target)
    assert result.status is Status.FAIL
    assert "corrupt archive" in result.detail

    real = _write_archive(target, name="lhm-backup-20261123T020000Z.tar.gz")
    real.with_name(real.name + ".sha256").write_text(
        f"{'0' * 64}  {real.name}\n", encoding="utf-8"
    )
    os.utime(real, (1_900_000_000, 1_900_000_000))
    mismatch = backup.verify_archive(target)
    assert mismatch.status is Status.FAIL
    assert "sha256 mismatch" in mismatch.detail


def test_verify_archive_prefers_newest(paths: dict[str, Path]) -> None:
    target = paths["target"]
    target.mkdir()
    old = _write_archive(target, name="lhm-backup-20260101T000000Z.tar.gz", payload=b"old\n")
    new = _write_archive(target, name="lhm-backup-20261122T020000Z.tar.gz", payload=b"new\n")
    os.utime(old, (1_700_000_000, 1_700_000_000))
    os.utime(new, (1_800_000_000, 1_800_000_000))
    result = backup.verify_archive(target)
    assert result.status is Status.OK
    assert new.name in result.detail


def test_empty_archive_fails(paths: dict[str, Path]) -> None:
    target = paths["target"]
    target.mkdir()
    archive = target / "lhm-backup-20261122T020000Z.tar.gz"
    archive.write_bytes(b"")
    archive.with_name(archive.name + ".sha256").write_text(
        f"{hashlib.sha256(b'').hexdigest()}  {archive.name}\n", encoding="utf-8"
    )
    assert backup.verify_archive(target).status is Status.FAIL


def test_fast_path_re_enables_active_but_disabled_timer(
    paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(backup, "confirm_once", lambda plan: True)
    calls: list[list[str]] = []
    runner1 = _runner(calls, on_script=(paths["script"], lambda: _write_archive(paths["target"])))
    first = backup.apply_backup(runner1, target=str(paths["target"]), keep=7)
    assert first[-1].status is Status.OK

    calls2: list[list[str]] = []
    # Active but disabled timer must NOT take the no-op fast path.
    enabled = False

    def exec_fn(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        nonlocal enabled
        calls2.append(list(cmd))
        if cmd == ["systemctl", "enable", "--now", "lhm-backup.timer"]:
            enabled = True
        if cmd[:2] == ["systemctl", "is-active"]:
            return subprocess.CompletedProcess(cmd, 0, "active\n", "")
        if cmd[:2] == ["systemctl", "is-enabled"]:
            return subprocess.CompletedProcess(
                cmd, 0 if enabled else 1, "enabled\n" if enabled else "disabled\n", ""
            )
        if cmd[:1] == [str(paths["script"])]:
            _write_archive(paths["target"])
        return subprocess.CompletedProcess(cmd, 0, "", "")

    results = backup.apply_backup(Runner(exec_fn=exec_fn), target=str(paths["target"]), keep=7)
    assert results[-1].status is Status.OK
    assert ["systemctl", "enable", "--now", "lhm-backup.timer"] in calls2


def test_invalid_utf8_script_fails_cleanly_and_inspect_marks_unknown(
    paths: dict[str, Path], fake_exec: Any
) -> None:
    paths["script"].parent.mkdir(parents=True, exist_ok=True)
    paths["script"].write_bytes(b"\xff\xfeinvalid")
    results = backup.apply_backup(Runner(exec_fn=fake_exec), target=str(paths["target"]), keep=7)
    assert results[0].status is Status.FAIL
    assert "UTF-8" in results[0].detail
    assert paths["script"].read_bytes() == b"\xff\xfeinvalid"
    state = backup.inspect(Runner(exec_fn=fake_exec))
    assert state["script_present"] is None


@pytest.mark.parametrize("target", ["/srv/a b", "/srv/a%n", "//etc/backup", "/srv/a\tb"])
def test_space_percent_and_double_slash_refused(
    target: str, fake_exec: Any, paths: dict[str, Path]
) -> None:
    results = backup.apply_backup(Runner(exec_fn=fake_exec), target=target, keep=7)
    assert results[0].status is Status.FAIL
    assert fake_exec.calls == []
    assert not paths["script"].exists()


def test_symlinked_parent_inside_etc_is_refused(
    tmp_path: Path, fake_exec: Any, paths: dict[str, Path]
) -> None:
    link = tmp_path / "sneaky"
    link.symlink_to("/etc")
    results = backup.apply_backup(Runner(exec_fn=fake_exec), target=str(link / "backup"), keep=7)
    assert results[0].status is Status.FAIL
    assert "inside /etc" in results[0].detail
    assert fake_exec.calls == []


def test_symlink_target_is_refused_without_touching_destination(
    tmp_path: Path, fake_exec: Any, paths: dict[str, Path]
) -> None:
    real = tmp_path / "real_dir"
    real.mkdir(mode=0o755)
    real.chmod(0o755)
    link = tmp_path / "backups_link"
    link.symlink_to(real)
    results = backup.apply_backup(Runner(exec_fn=fake_exec), target=str(link), keep=7)
    assert results[0].status is Status.FAIL
    assert "symlink" in results[0].detail
    assert real.stat().st_mode & 0o777 == 0o755
    assert fake_exec.calls == []


def test_verify_archive_requires_verified_complete_backup_when_newest_is_warn(
    paths: dict[str, Path],
) -> None:
    target = paths["target"]
    target.mkdir()
    warn = _write_archive(
        target, name="lhm-backup-20261124T020000Z-warn.tar.gz", payload=b"warn\n"
    )
    os.utime(warn, (1_900_000_000, 1_900_000_000))
    # Only a -warn archive -> must FAIL (no verified complete backup).
    only_warn = backup.verify_archive(target)
    assert only_warn.status is Status.FAIL
    assert "no verified complete backup" in only_warn.detail

    # Corrupt complete archive alongside valid -warn archive -> still FAIL.
    corrupt = target / "lhm-backup-20261123T020000Z.tar.gz"
    corrupt.write_bytes(b"corrupt")
    corrupt.with_name(corrupt.name + ".sha256").write_text(
        f"{hashlib.sha256(b'corrupt').hexdigest()}  {corrupt.name}\n", encoding="utf-8"
    )
    os.utime(corrupt, (1_850_000_000, 1_850_000_000))
    with_corrupt = backup.verify_archive(target)
    assert with_corrupt.status is Status.FAIL

    # Adding an older valid complete archive -> PASSES and names both archives.
    good = _write_archive(target, name="lhm-backup-20261122T020000Z.tar.gz", payload=b"good\n")
    os.utime(good, (1_800_000_000, 1_800_000_000))
    ok = backup.verify_archive(target)
    assert ok.status is Status.OK
    assert warn.name in ok.detail
    assert good.name in ok.detail


@pytest.mark.parametrize("marker_content", [b"", b"wrong-marker\n"])
def test_empty_or_corrupt_backup_marker_is_refused(
    marker_content: bytes, paths: dict[str, Path], fake_exec: Any
) -> None:
    target = paths["target"]
    target.mkdir(mode=0o700)
    target.chmod(0o700)
    marker = target / backup.MARKER_NAME
    marker.write_bytes(marker_content)
    marker.chmod(0o600)
    results = backup.apply_backup(Runner(exec_fn=fake_exec), target=str(target), keep=7)
    assert results[0].status is Status.FAIL
    assert "marker" in results[0].detail
    assert fake_exec.calls == []


def test_runtime_enabled_backup_timer_is_rejected(
    paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(backup, "confirm_once", lambda plan: True)
    calls: list[list[str]] = []
    runner = _runner(
        calls,
        on_script=(paths["script"], lambda: _write_archive(paths["target"])),
        timer_active="active",
        timer_enabled="enabled-runtime",
    )
    # Override is-enabled rc=0 for enabled-runtime
    orig_exec = runner.exec_fn

    def exec_fn(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        if cmd[:2] == ["systemctl", "is-enabled"]:
            calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "enabled-runtime\n", "")
        return orig_exec(cmd, timeout)

    results = backup.apply_backup(Runner(exec_fn=exec_fn), target=str(paths["target"]), keep=7)
    assert results[-1].status is Status.FAIL
    assert "not enabled" in results[-1].detail


def test_non_managed_archive_names_ignored_by_verify_archive(paths: dict[str, Path]) -> None:
    target = paths["target"]
    target.mkdir()
    good = _write_archive(target, name="lhm-backup-20261122T020000Z.tar.gz", payload=b"good\n")
    os.utime(good, (1_800_000_000, 1_800_000_000))
    # Newer non-managed files (including spaces and manual archives) must be ignored.
    spaced = target / "lhm-backup-20261122T020000Z copy-warn.tar.gz"
    spaced.write_bytes(b"not-managed")
    manual = target / "manual.tar.gz"
    manual.write_bytes(b"manual-copy")
    os.utime(spaced, (1_950_000_000, 1_950_000_000))
    os.utime(manual, (1_960_000_000, 1_960_000_000))

    assert backup._sorted_archives(target) == [good]
    res = backup.verify_archive(target)
    assert res.status is Status.OK
    assert good.name in res.detail
    assert spaced.read_bytes() == b"not-managed"
    assert manual.read_bytes() == b"manual-copy"


def test_executable_0700_backup_marker_is_refused(
    paths: dict[str, Path], fake_exec: Any
) -> None:
    target = paths["target"]
    target.mkdir(mode=0o700)
    target.chmod(0o700)
    marker = target / backup.MARKER_NAME
    marker.write_bytes(backup.MARKER_CONTENT)
    marker.chmod(0o700)
    results = backup.apply_backup(Runner(exec_fn=fake_exec), target=str(target), keep=7)
    assert results[0].status is Status.FAIL
    assert "marker" in results[0].detail
    assert fake_exec.calls == []
