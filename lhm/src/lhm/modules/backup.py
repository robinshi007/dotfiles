"""Backup module: systemd timer + tar script with sha256 manifest and rotation."""

import hashlib
import os
import re
import stat
import tarfile
import zlib
from pathlib import Path

from lhm.core.checks import probe_service
from lhm.core.confirm import confirm_once
from lhm.core.files import (
    ensure_dir,
    render_shell_template,
    render_template,
    write_dropin,
)
from lhm.core.fs_trust import UnsafeEntryError, open_dir
from lhm.core.mutations import mutations_allowed
from lhm.core.report import Status, StepResult
from lhm.core.runner import CommandError, Runner

SCRIPT_TEMPLATE = "lhm-backup.sh.tmpl"
SERVICE_TEMPLATE = "lhm-backup.service.tmpl"
TIMER_TEMPLATE = "lhm-backup.timer.tmpl"
SCRIPT = Path("/usr/local/lib/lhm/lhm-backup.sh")
UNIT_DIR = Path("/etc/systemd/system")
SERVICE_UNIT = UNIT_DIR / "lhm-backup.service"
TIMER_UNIT = UNIT_DIR / "lhm-backup.timer"
UNIT = "lhm-backup.timer"
DEFAULT_KEEP = 7
TEST_RUN_TIMEOUT = 3600.0
ARCHIVE_GLOB = "lhm-backup-*.tar.gz"
MARKER_NAME = ".lhm-backup-dir"
MARKER_CONTENT = b"lhm-backup-target-v1\n"
_TRUST_ROOT = Path("/")
_SHA256_LINE = re.compile(r"^([0-9a-fA-F]{64}) [ *](.+)$")

SYSTEM_SUBTREES = (
    Path("/usr"),
    Path("/bin"),
    Path("/sbin"),
    Path("/lib"),
    Path("/lib64"),
    Path("/boot"),
    Path("/dev"),
    Path("/proc"),
    Path("/sys"),
    Path("/run"),
)
SHARED_ROOTS = (
    Path("/tmp"),
    Path("/var"),
    Path("/var/tmp"),
    Path("/var/backups"),
    Path("/var/lib"),
    Path("/opt"),
    Path("/srv"),
    Path("/mnt"),
    Path("/media"),
)


class TargetError(ValueError):
    """Raised when the backup target is not an acceptable absolute directory."""


SAFE_TARGET = re.compile(r"[A-Za-z0-9/_.-]+")


def _expected_owner() -> tuple[int, int]:
    return os.geteuid(), os.getegid()


def _has_symlink_component(path: Path) -> bool:
    cur = Path("/")
    for part in path.parts[1:]:
        cur = cur / part
        try:
            info = cur.lstat()
        except FileNotFoundError:
            return False
        except OSError:
            return True
        if stat.S_ISLNK(info.st_mode):
            return True
    return False


def validate_target(value: str) -> Path:
    target = Path(value)
    if not target.is_absolute():
        raise TargetError(f"refusing backup target {value!r}: must be an absolute path")
    if ".." in target.parts:
        raise TargetError(f"refusing backup target {value!r}: contains '..'")
    if "'" in str(target):
        raise TargetError(f"refusing backup target {value!r}: contains a single quote")
    if any(character < " " or character == "\x7f" for character in str(target)):
        raise TargetError(f"refusing backup target {value!r}: contains control characters")
    if not SAFE_TARGET.fullmatch(str(target)):
        # A space splits systemd's ReadWritePaths=, % is a specifier expansion.
        raise TargetError(
            f"refusing backup target {value!r}: only [A-Za-z0-9/_.-] are allowed (no spaces or '%')"
        )
    # Resolve '//etc' and symlinked parents before the guards: Path('//') != Path('/').
    resolved = target.resolve(strict=False)
    if resolved == Path("/"):
        raise TargetError("refusing backup target '/': use a dedicated directory")
    for guarded in (Path("/home"), Path("/etc")):
        if resolved == guarded or guarded in resolved.parents:
            raise TargetError(
                f"refusing backup target {value!r}: it is inside {guarded} "
                "(tar would archive the growing archive itself)"
            )
    for tree in SYSTEM_SUBTREES:
        if resolved == tree or tree in resolved.parents:
            raise TargetError(
                f"refusing backup target {value!r}: system directory {tree} is not allowed"
            )
    for shared in SHARED_ROOTS:
        if resolved == shared:
            raise TargetError(
                f"refusing backup target {value!r}: use a dedicated subdirectory under {shared}"
            )
    if _has_symlink_component(target):
        raise TargetError(f"refusing backup target {value!r}: symlink in target path")
    return target


def _verify_or_create_target(target_dir: Path, *, create: bool) -> bool:
    """Verify trusted ancestor chain and dedicated target directory.

    Returns True if the dedicated target directory already exists and is trusted,
    False if it does not yet exist (only when ``create=False``). Never chmods an
    existing directory.
    """
    uid, _ = _expected_owner()
    try:
        parts = target_dir.relative_to(_TRUST_ROOT).parts
    except ValueError as exc:
        raise TargetError(f"refusing backup target {target_dir}: outside trust root") from exc
    if not parts:
        raise TargetError("refusing backup target '/': use a dedicated directory")

    leaf_depth = len(parts)
    created_leaf = False

    def check_dir(depth: int, info: os.stat_result) -> None:
        if depth == leaf_depth:
            if info.st_uid != uid:
                raise TargetError(
                    f"refusing backup target {target_dir}: owned by uid {info.st_uid} (want {uid})"
                )
            if stat.S_IMODE(info.st_mode) != 0o700:
                raise TargetError(
                    f"refusing existing backup target {target_dir}: mode "
                    f"{stat.S_IMODE(info.st_mode):04o} (want 0700); refusing to chmod"
                )
            return
        if info.st_uid not in {0, uid}:
            raise TargetError(
                f"refusing backup target {target_dir}: untrusted ancestor owner uid {info.st_uid}"
            )
        if (info.st_mode & 0o022) and not (info.st_mode & stat.S_ISVTX):
            raise TargetError(
                f"refusing backup target {target_dir}: "
                "writable ancestor directory without sticky bit"
            )

    def mkdir_leaf(depth: int) -> int | None:
        nonlocal created_leaf
        if create and depth == leaf_depth:
            created_leaf = True
            return 0o700
        return None

    root_fd = os.open(_TRUST_ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        with open_dir(
            root_fd,
            parts,
            check=check_dir,
            mkdir=mkdir_leaf if create else None,
        ) as (dir_fd, _):
            try:
                marker_info = os.stat(MARKER_NAME, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError as exc:
                if not created_leaf:
                    raise TargetError(
                        f"refusing existing directory without {MARKER_NAME}: {target_dir}"
                    ) from exc
                mfd = os.open(
                    MARKER_NAME,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600,
                    dir_fd=dir_fd,
                )
                try:
                    os.write(mfd, MARKER_CONTENT)
                    os.fsync(mfd)
                finally:
                    os.close(mfd)
                os.fsync(dir_fd)
                return True
            if (
                not stat.S_ISREG(marker_info.st_mode)
                or marker_info.st_uid != uid
                or marker_info.st_nlink != 1
            ):
                raise TargetError(
                    f"refusing backup target {target_dir}: untrusted {MARKER_NAME} marker"
                )
            return True
    except FileNotFoundError as exc:
        if not create and target_dir.parent.is_dir() and not target_dir.exists():
            return False
        raise TargetError(f"backup parent directory does not exist: {target_dir.parent}") from exc
    except (NotADirectoryError, UnsafeEntryError) as exc:
        raise TargetError(f"refusing unsafe backup target {target_dir}: {exc}") from exc
    except OSError as exc:
        raise TargetError(f"cannot verify backup target {target_dir}: {exc}") from exc
    finally:
        os.close(root_fd)


def desired_script(target: Path, keep: int = DEFAULT_KEEP) -> str:
    return render_shell_template(SCRIPT_TEMPLATE, target_dir=str(target), keep=str(keep))


def desired_service(target: Path) -> str:
    return render_template(SERVICE_TEMPLATE, target_dir=str(target))


def desired_timer() -> str:
    return render_template(TIMER_TEMPLATE)


def _read_state(path: Path) -> tuple[str | None, str | None]:
    """Return ``(content, error)``; absent returns ``(None, None)``."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, f"{path} unreadable: {exc.strerror or exc}"
    if not stat.S_ISREG(info.st_mode):
        return None, f"{path} is not a regular file"
    try:
        return path.read_text(encoding="utf-8"), None
    except UnicodeDecodeError:
        return None, f"{path} is not valid UTF-8"
    except OSError as exc:
        return None, f"{path} unreadable: {exc.strerror or exc}"


def _file_current(
    path: Path, expected: str, *, mode: int, owner: tuple[int, int]
) -> tuple[bool, str | None]:
    content, err = _read_state(path)
    if err is not None:
        return False, err
    if content != expected:
        return False, None
    try:
        info = path.lstat()
    except OSError as exc:
        return False, f"{path} unreadable: {exc.strerror or exc}"
    if not stat.S_ISREG(info.st_mode):
        return False, f"{path} is not a regular file"
    if stat.S_IMODE(info.st_mode) != mode or (info.st_uid, info.st_gid) != owner:
        return False, None
    return True, None


def _read(path: Path) -> str | None:
    content, _ = _read_state(path)
    return content


def newest_archive(target: Path) -> Path | None:
    """Newest regular ``lhm-backup-*.tar.gz`` in ``target``, or None."""
    try:
        archives = [
            path
            for path in target.glob(ARCHIVE_GLOB)
            if not path.is_symlink() and path.is_file()
        ]
    except OSError:
        return None
    if not archives:
        return None
    return max(archives, key=lambda path: path.stat().st_mtime)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def verify_archive(target: Path) -> StepResult:
    """FAIL-gating: archive must be readable tar.gz and match its sha256 manifest."""
    archive = newest_archive(target)
    if archive is None:
        return StepResult("verify", Status.FAIL, f"no {ARCHIVE_GLOB} in {target}")
    manifest = archive.with_name(archive.name + ".sha256")
    if manifest.is_symlink() or not manifest.is_file():
        return StepResult("verify", Status.FAIL, f"manifest missing: {manifest.name}")
    try:
        if archive.stat().st_size == 0:
            return StepResult("verify", Status.FAIL, f"archive is empty: {archive.name}")
        manifest_text = manifest.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return StepResult("verify", Status.FAIL, f"cannot read manifest {manifest.name}: {exc}")

    lines = [line for line in manifest_text.splitlines() if line.strip()]
    if len(lines) != 1:
        return StepResult("verify", Status.FAIL, f"invalid manifest {manifest.name}")
    match = _SHA256_LINE.fullmatch(lines[0])
    if match is None:
        return StepResult("verify", Status.FAIL, f"malformed sha256 manifest {manifest.name}")
    want_hash, listed_name = match.group(1).lower(), match.group(2)
    if Path(listed_name).name != archive.name:
        return StepResult(
            "verify",
            Status.FAIL,
            f"manifest {manifest.name} names {listed_name!r}, expected {archive.name!r}",
        )
    try:
        actual_hash = _sha256_file(archive)
    except OSError as exc:
        return StepResult("verify", Status.FAIL, f"cannot hash {archive.name}: {exc}")
    if actual_hash != want_hash:
        return StepResult("verify", Status.FAIL, f"sha256 mismatch for {archive.name}")
    try:
        with tarfile.open(archive, "r:gz") as tf:
            for _ in tf:
                pass
    except (tarfile.TarError, OSError, EOFError, zlib.error) as exc:
        return StepResult("verify", Status.FAIL, f"corrupt archive {archive.name}: {exc}")
    return StepResult("verify", Status.OK, f"{archive.name} + {manifest.name} verified")


def apply_backup(runner: Runner, *, target: str = "", keep: int = DEFAULT_KEEP) -> list[StepResult]:
    try:
        target_dir = validate_target(target)
    except TargetError as exc:
        return [StepResult("backup", Status.FAIL, str(exc))]
    if keep < 1:
        return [StepResult("backup", Status.FAIL, f"invalid --keep {keep}: must be >= 1")]

    try:
        target_ready = _verify_or_create_target(target_dir, create=False)
    except TargetError as exc:
        return [StepResult("backup", Status.FAIL, str(exc))]

    owner = _expected_owner()
    script = desired_script(target_dir, keep)
    service = desired_service(target_dir)
    timer = desired_timer()
    script_ok, script_err = _file_current(SCRIPT, script, mode=0o755, owner=owner)
    service_ok, service_err = _file_current(SERVICE_UNIT, service, mode=0o644, owner=owner)
    timer_ok, timer_err = _file_current(TIMER_UNIT, timer, mode=0o644, owner=owner)
    for err in (script_err, service_err, timer_err):
        if err is not None:
            return [StepResult("backup", Status.FAIL, err)]
    script_needed = not script_ok
    service_needed = not service_ok
    timer_needed = not timer_ok

    plan = ["Plan (backup):"]
    plan.append(
        f"  - {target_dir} already verified (0700)"
        if target_ready
        else f"  - mkdir {target_dir} (0700 + {MARKER_NAME})"
    )
    plan.append(
        f"  - install {SCRIPT} (0755, keep {keep} archives)"
        if script_needed
        else f"  - {SCRIPT} already current (skip)"
    )
    plan.append(
        f"  - write {SERVICE_UNIT}" if service_needed else f"  - {SERVICE_UNIT} current (skip)"
    )
    plan.append(f"  - write {TIMER_UNIT}" if timer_needed else f"  - {TIMER_UNIT} current (skip)")
    plan.append("  - systemctl daemon-reload")
    plan.append(f"  - systemctl enable --now {UNIT} (daily 02:00, random delay 15m)")
    plan.append(f"  - test run: {SCRIPT} once, then check {target_dir}/{ARCHIVE_GLOB} + .sha256")
    plan.append("  - risk: the first archive holds /etc and /home; ensure the target has space")

    if runner.dry_run:
        for line in plan:
            print(line)
        runner.run(["systemctl", "daemon-reload"])
        runner.run(["systemctl", "enable", "--now", UNIT])
        return [
            StepResult(
                f"mkdir {target_dir}",
                Status.SKIPPED if target_ready else Status.PLANNED,
                "verified" if target_ready else "",
            ),
            StepResult(
                f"install {SCRIPT}",
                Status.PLANNED if script_needed else Status.SKIPPED,
                "" if script_needed else "already current",
            ),
            StepResult(
                f"write {SERVICE_UNIT}",
                Status.PLANNED if service_needed else Status.SKIPPED,
                "" if service_needed else "already current",
            ),
            StepResult(
                f"write {TIMER_UNIT}",
                Status.PLANNED if timer_needed else Status.SKIPPED,
                "" if timer_needed else "already current",
            ),
            StepResult("daemon-reload", Status.PLANNED),
            StepResult(f"enable --now {UNIT}", Status.PLANNED),
            StepResult("verify", Status.PLANNED, "test run + archive/manifest check"),
        ]

    if target_ready and not script_needed and not service_needed and not timer_needed:
        timer_state = probe_service(runner, UNIT)
        if timer_state.active is True and timer_state.enabled is True:
            verify = verify_archive(target_dir)
            return [
                StepResult(f"mkdir {target_dir}", Status.SKIPPED, "verified"),
                StepResult(f"install {SCRIPT}", Status.SKIPPED, "already current"),
                StepResult(f"write {SERVICE_UNIT}", Status.SKIPPED, "already current"),
                StepResult(f"write {TIMER_UNIT}", Status.SKIPPED, "already current"),
                StepResult("daemon-reload", Status.SKIPPED, "no unit changed"),
                StepResult(f"enable --now {UNIT}", Status.SKIPPED, "already enabled and active"),
                verify,
            ]

    if not confirm_once(plan):
        return [StepResult("backup", Status.ABORTED, "aborted; no changes made")]

    results: list[StepResult] = []
    try:
        if mutations_allowed():
            _verify_or_create_target(target_dir, create=True)
        results.append(StepResult(f"mkdir {target_dir}", Status.OK, "0700"))
        if script_needed:
            ensure_dir(SCRIPT.parent)
            write_dropin(SCRIPT, script, mode=0o755, owner=owner)
            results.append(StepResult(f"install {SCRIPT}", Status.CHANGED, "0755"))
        else:
            results.append(StepResult(f"install {SCRIPT}", Status.SKIPPED, "already current"))
        if service_needed:
            write_dropin(SERVICE_UNIT, service, mode=0o644, owner=owner)
            results.append(StepResult(f"write {SERVICE_UNIT}", Status.CHANGED))
        else:
            results.append(StepResult(f"write {SERVICE_UNIT}", Status.SKIPPED, "already current"))
        if timer_needed:
            write_dropin(TIMER_UNIT, timer, mode=0o644, owner=owner)
            results.append(StepResult(f"write {TIMER_UNIT}", Status.CHANGED))
        else:
            results.append(StepResult(f"write {TIMER_UNIT}", Status.SKIPPED, "already current"))
        runner.run(["systemctl", "daemon-reload"])
        results.append(StepResult("daemon-reload", Status.CHANGED))
        runner.run(["systemctl", "enable", "--now", UNIT])
        results.append(StepResult(f"enable --now {UNIT}", Status.CHANGED))
        timer_state = probe_service(runner, UNIT)
        if timer_state.active is not True or timer_state.enabled is not True:
            detail = (
                f"{UNIT} is not active"
                if timer_state.active is not True
                else f"{UNIT} is not enabled"
            )
            results.append(StepResult(f"verify {UNIT}", Status.FAIL, detail))
            return results
        results.append(StepResult(f"verify {UNIT}", Status.OK, f"{UNIT} enabled and active"))
        # Test run through the runner instead of `systemctl start`: the unit is
        # Type=oneshot, so this avoids polling a transient unit with a sleep and
        # gives a deterministic archive check.
        runner.run([str(SCRIPT)], timeout=TEST_RUN_TIMEOUT)
        results.append(StepResult("test run", Status.OK, f"executed {SCRIPT}"))
    except (CommandError, OSError, TargetError) as exc:
        results.append(StepResult("backup", Status.FAIL, str(exc)))
        print(f"lhm: rollback hint: lhm rollback {SCRIPT}", flush=True)
        return results

    results.append(verify_archive(target_dir))
    return results


def _probe_regular(path: Path, *, mode: int | None = None) -> tuple[bool | None, bool | None]:
    """Return ``(present, metadata_ok)`` distinguishing absent from unreadable/invalid."""
    text, err = _read_state(path)
    if err is not None:
        return None, None
    if text is None:
        return False, False
    try:
        info = path.lstat()
    except OSError:
        return None, None
    owner = _expected_owner()
    meta_ok = (
        stat.S_ISREG(info.st_mode)
        and (mode is None or stat.S_IMODE(info.st_mode) == mode)
        and (info.st_uid, info.st_gid) in {(0, 0), owner}
    )
    return True, meta_ok


def inspect(runner: Runner, *, target: str = "") -> dict[str, object]:
    """Read-only state used by ``check``."""
    state = probe_service(runner, UNIT)
    script_present, script_meta = _probe_regular(SCRIPT, mode=0o755)
    service_present, service_meta = _probe_regular(SERVICE_UNIT, mode=0o644)
    timer_present, timer_meta = _probe_regular(TIMER_UNIT, mode=0o644)
    payload: dict[str, object] = {
        "script": str(SCRIPT),
        "script_present": script_present,
        "script_metadata_ok": script_meta,
        "service": str(SERVICE_UNIT),
        "service_present": service_present,
        "service_metadata_ok": service_meta,
        "timer": str(TIMER_UNIT),
        "timer_present": timer_present,
        "timer_metadata_ok": timer_meta,
        "active": state.active,
        "enabled": state.enabled,
    }
    if target:
        try:
            target_dir: Path | None = validate_target(target)
        except TargetError:
            target_dir = None
        archive = newest_archive(target_dir) if target_dir is not None else None
        payload["target"] = target
        payload["latest_archive"] = archive.name if archive is not None else ""
    return payload


class BackupModule:
    name = "backup"
    description = "systemd timer + tar backup with sha256 manifest and rotation"
    implemented = True

    def apply(
        self, runner: Runner, *, target: str = "", keep: int = DEFAULT_KEEP
    ) -> list[StepResult]:
        return apply_backup(runner, target=target, keep=keep)
