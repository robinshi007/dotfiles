"""Restore verified Caddy configuration, boot links and service state."""

import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from lhm.core import caddy_files as files
from lhm.core import caddy_runtime as runtime
from lhm.core.backup import rollback_file
from lhm.core.caddy_config import SINGBOX_MARKER, CaddyError
from lhm.core.caddy_files import UNIT, legacy_admin
from lhm.core.files import remove_file
from lhm.core.runner import CommandError, Runner


def _set_enable(runner: Runner, expected: str) -> bool:
    current = runtime.service(runner).enable
    if current == expected:
        return False
    if current not in {"enabled", "enabled-runtime", "disabled"}:
        raise CaddyError(f"cannot restore unexpected enable state of {UNIT}: {current!r}")
    if expected != "enabled":
        flags = ["--runtime"] if current == "enabled-runtime" else []
        runner.run(["systemctl", "disable", *flags, UNIT])
    if expected != "disabled":
        flags = ["--runtime"] if expected == "enabled-runtime" else []
        runner.run(["systemctl", "enable", *flags, UNIT])
    if runtime.service(runner).enable != expected:
        raise CaddyError(f"could not verify {expected} boot state of {UNIT}")
    return True


@dataclass(frozen=True)
class _BootLink:
    target: str
    device: int
    inode: int
    changed_ns: int


def _read_boot_link(parent: int) -> _BootLink | None:
    try:
        metadata = os.stat(UNIT, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if (
        not stat.S_ISLNK(metadata.st_mode)
        or metadata.st_uid != files.ROOT_UID
        or metadata.st_nlink != 1
    ):
        raise CaddyError(f"untrusted startup link for {UNIT}")
    target = os.readlink(UNIT, dir_fd=parent)
    after = os.stat(UNIT, dir_fd=parent, follow_symlinks=False)
    if not os.path.samestat(after, metadata) or after.st_ctime_ns != metadata.st_ctime_ns:
        raise CaddyError(f"startup link for {UNIT} changed while reading")
    return _BootLink(target, metadata.st_dev, metadata.st_ino, metadata.st_ctime_ns)


@dataclass
class BootEnable:
    before: str
    fragment: Path
    directory: Path
    created: _BootLink | None = None
    created_parent: tuple[int, int] | None = None

    @classmethod
    def snapshot(cls, before: str, fragment: Path) -> "BootEnable":
        if before not in {"disabled", "enabled-runtime"}:
            raise CaddyError(f"cannot safely enable {UNIT} from boot state {before!r}")
        # Only the distro's single, known install link can be safely unwound.
        text = files.read(fragment) or ""
        lines = [
            line.strip()
            for line in text.splitlines()
            if line.strip() and not line.lstrip().startswith(("#", ";"))
        ]
        if lines.count("[Install]") != 1:
            raise CaddyError("Caddy unit lacks the expected [Install] section")
        install = lines[lines.index("[Install]") + 1 :]
        install = install[
            : next((i for i, line in enumerate(install) if line.startswith("[")), len(install))
        ]
        if install != ["WantedBy=multi-user.target"]:
            raise CaddyError("Caddy unit has unexpected startup link targets")
        system = files.INSTALL_HOLD.parent.parent
        with files.trusted_dir(system):
            directory = system / "multi-user.target.wants"
            try:
                with files.trusted_dir(directory) as fd:
                    if _read_boot_link(fd) is not None:
                        raise CaddyError(f"unexpected existing startup link: {directory / UNIT}")
            except FileNotFoundError:
                pass
        return cls(before, fragment, directory)

    def mark_created(self) -> None:
        with files.trusted_dir(self.directory) as parent:
            link = _read_boot_link(parent)
            if link is None or link.target not in {
                str(self.fragment),
                str(self.fragment.resolve()),
            }:
                raise CaddyError("could not identify the startup link created by enable")
            metadata = os.fstat(parent)
            self.created_parent = (metadata.st_dev, metadata.st_ino)
            self.created = link

    def restore_without_unit(self, runner: Runner) -> None:
        """Undo only the operation's own link, without loading the changed unit."""
        try:
            try:
                with files.trusted_dir(self.directory) as parent:
                    current = _read_boot_link(parent)
                    if current is not None:
                        metadata = os.fstat(parent)
                        parent_key = (metadata.st_dev, metadata.st_ino)
                        if parent_key != self.created_parent or current != self.created:
                            raise CaddyError(
                                "startup link was replaced or has an unexpected target"
                            )
                        os.unlink(UNIT, dir_fd=parent)
                        os.fsync(parent)
                        if _read_boot_link(parent) is not None:
                            raise CaddyError("startup link reappeared")
            except FileNotFoundError:
                if self.created is not None:
                    raise
            observed = runner.run(["systemctl", "is-enabled", UNIT], check=False)
            if observed.stdout.strip() != self.before or observed.returncode not in {0, 1}:
                raise CaddyError(f"could not verify previous boot state {self.before}")
        except (CommandError, OSError, ValueError) as exc:
            raise CaddyError(
                f"manual boot-state cleanup required: {self.directory / UNIT}: {exc}"
            ) from exc


@dataclass(frozen=True)
class Recovery:
    backup: Path | None
    previous: str | None
    desired: str
    before: runtime.Service
    previous_fingerprint: str | None
    was_held: bool
    boot_enable: BootEnable | None
    restore_service: bool = True


def restore(runner: Runner, evidence: Recovery) -> None:
    before = evidence.before
    previous = evidence.previous
    boot_enable = evidence.boot_enable
    restore_service = evidence.restore_service
    errors: list[str] = []

    @contextmanager
    def attempt(action: str) -> Iterator[None]:
        try:
            yield
        except (CommandError, OSError, ValueError, KeyboardInterrupt) as exc:
            errors.append(f"{action} failed: {exc or 'interrupted'}")

    if restore_service and not before.active:
        with attempt("stop"):
            if runtime.service(runner).active:
                runtime.verify_exec(runner)
                runner.run(["systemctl", "stop", UNIT])

    barrier_armed = False
    if restore_service and evidence.was_held:
        # Restore boot state while the validated candidate is still on disk.
        # If the mask was never released, keep it: systemd hides the vendor
        # enable symlinks while masked and cannot remove them by unit name.
        with attempt("boot-state restore"):
            if boot_enable is not None:
                boot_enable.restore_without_unit(runner)
            elif runtime.service(runner).load != "masked":
                runtime.verify_exec(runner)
                _set_enable(runner, "disabled")
        with attempt("persistent start barrier"):
            runtime.set_hold(runner, held=True, require_inactive=False)
            barrier_armed = True
    elif restore_service:
        with attempt("boot-state restore"):
            if boot_enable is not None:
                boot_enable.restore_without_unit(runner)
            else:
                runtime.verify_exec(runner)
                _set_enable(runner, before.enable)

    config_restored = False
    with attempt("config restore"):
        disk = files.read(files.CADDYFILE)
        if disk != previous:
            if disk != evidence.desired:
                raise CaddyError(f"{files.CADDYFILE} changed during activation; refusing rollback")
            if evidence.was_held and not barrier_armed:
                raise CaddyError("refusing to restore the vendor config without a start barrier")
            if evidence.backup is None:
                remove_file(files.CADDYFILE)
            else:

                def check_restore(staged: Path) -> None:
                    if (
                        files.read(staged) != previous
                        or files.read(files.CADDYFILE) != evidence.desired
                    ):
                        raise CaddyError("Caddyfile or backup changed; refusing rollback")
                    if previous and SINGBOX_MARKER in previous:
                        files.config_permissions(staged, previous, repair=True)

                rollback_file(files.CADDYFILE, backup=evidence.backup, check_copy=check_restore)
            files.sync_dir(files.CADDYFILE.parent)
        if files.read(files.CADDYFILE) != previous:
            raise CaddyError("rolled-back Caddyfile could not be verified")
        if previous and SINGBOX_MARKER in previous:
            files.config_permissions(files.CADDYFILE, previous, repair=True)
            if not files.config_permissions(files.CADDYFILE, previous):
                raise CaddyError("rolled-back Caddyfile permissions could not be verified")
        config_restored = True

    with attempt("active-state restore"):
        if not restore_service and runtime.service(runner) != before:
            raise CaddyError(f"{UNIT} changed during rollback; leaving its service state alone")
        if before.active and evidence.previous_fingerprint is not None:
            if config_restored:
                runtime.verify_exec(runner)
                action = (
                    "reload" if not restore_service or runtime.service(runner).active else "start"
                )
                runner.run(["systemctl", action, UNIT])
            runtime.verify_runtime(
                runner,
                evidence.previous_fingerprint,
                legacy="restore" if config_restored and legacy_admin(previous) else None,
            )
        observed = runtime.service(runner)
        if not restore_service and observed != before:
            raise CaddyError(f"could not preserve the previous service state of {UNIT}")
        if observed.active != before.active:
            raise CaddyError(f"could not restore the previous active state of {UNIT}")
    if evidence.was_held and barrier_armed and errors:
        errors.append("persistent start barrier verified")
    if errors:
        raise CaddyError("; ".join(errors))
