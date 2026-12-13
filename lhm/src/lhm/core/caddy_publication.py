"""Publish and verify Caddy changes under the caller's transaction locks."""

import os
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from lhm.core import caddy_config
from lhm.core import caddy_files as files
from lhm.core import caddy_recovery as recovery
from lhm.core import caddy_runtime as runtime
from lhm.core.backup import backup_file
from lhm.core.caddy_config import SINGBOX_MARKER, CaddyError
from lhm.core.caddy_files import UNIT, legacy_admin
from lhm.core.caddy_probe import (
    probe_backend,
    verify_route,
    verify_singbox_http,
    verify_singbox_https,
)
from lhm.core.files import notify_file_change
from lhm.core.report import Status, StepResult
from lhm.core.runner import CommandError, Runner


@dataclass(frozen=True)
class CaddyState:
    text: str | None
    config: caddy_config.ManagedConfig | None
    installed: bool
    held: bool
    service: runtime.Service
    fingerprint: str | None
    permissions_ok: bool


@dataclass(frozen=True)
class InstallRoutes:
    domains: tuple[str, str]
    paths: tuple[str, str]


@dataclass(frozen=True)
class RemoveRoutes:
    """Preserve the service and boot state when removing the managed pair."""


@dataclass(frozen=True)
class BaseSite:
    site: str
    upstream: str


@dataclass
class _Publication:
    """Track rollback evidence before each interruptible mutation."""

    intent: BaseSite | InstallRoutes | RemoveRoutes
    previous: str | None
    desired: str
    backup: Path | None = None
    attempted: bool = False
    boot_enable: recovery.BootEnable | None = None

    def write(self, staged: Path) -> None:
        if self.previous is not None:
            self.backup = backup_file(files.CADDYFILE)
            if files.read(self.backup) != self.previous:
                raise CaddyError("Caddy backup differs from preflight; refusing publish")
        if files.read(files.CADDYFILE) != self.previous:
            raise CaddyError("Caddyfile changed after preflight; refusing publish")
        base = isinstance(self.intent, BaseSite)
        self.attempted = True
        if self.previous is None:
            try:
                os.link(staged, files.CADDYFILE)
            except FileExistsError as exc:
                self.attempted = False
                raise CaddyError("Caddyfile appeared after preflight; refusing publish") from exc
            staged.unlink()
        else:
            os.replace(staged, files.CADDYFILE)
        files.sync_dir(files.CADDYFILE.parent)
        action = "created" if self.previous is None else "modified"
        if base:
            notify_file_change(
                action,
                files.CADDYFILE,
                old=self.previous,
                new=self.desired,
                secret=SINGBOX_MARKER in self.desired or SINGBOX_MARKER in (self.previous or ""),
            )
        else:
            notify_file_change(action, files.CADDYFILE, secret=True)

    def enable(self, runner: Runner, fragment: Path) -> bool:
        current = runtime.service(runner).enable
        if current == "enabled":
            return False
        self.boot_enable = recovery.BootEnable.snapshot(current, fragment)
        command = ["systemctl", "enable", "--no-reload", UNIT]
        if isinstance(self.intent, BaseSite):
            try:
                runner.run(command)
            except BaseException:
                with suppress(OSError):
                    self.boot_enable.mark_created()
                raise
            else:
                self.boot_enable.mark_created()
        else:
            try:
                runner.run(command)
            finally:
                self.boot_enable.mark_created()
        # Track the new link before the reload can learn an unsafe unit.
        runner.run(["systemctl", "daemon-reload"])
        runtime.verify_exec(runner)
        if runtime.service(runner).enable != "enabled":
            raise CaddyError(f"could not verify enabled boot state of {UNIT}")
        return True

    def verify_file(self) -> None:
        if files.read(files.CADDYFILE) != self.desired or not files.config_permissions(
            files.CADDYFILE, self.desired
        ):
            raise CaddyError(f"{files.CADDYFILE} changed during activation")


def _prepare_log(runner: Runner) -> None:
    if files.ACCESS_LOG.parent.is_symlink() or files.ACCESS_LOG.is_symlink():
        raise CaddyError(f"refusing a symlink in access log path: {files.ACCESS_LOG}")
    if files.ACCESS_LOG.exists() and not files.ACCESS_LOG.is_file():
        raise CaddyError(f"not a regular access log file: {files.ACCESS_LOG}")
    if not files.ACCESS_LOG.parent.exists():
        parent = str(files.ACCESS_LOG.parent)
        runner.run(["install", "-d", "-m", "0750", "-o", "caddy", "-g", "caddy", parent])


def _recheck_before_publish(
    runner: Runner,
    previous: str | None,
    held: bool,
    before: runtime.Service,
    fingerprint: str | None,
    migrating: bool,
) -> None:
    if (
        files.read(files.CADDYFILE) != previous
        or runtime.installation_held() != held
        or (not held and runtime.service(runner) != before)
    ):
        raise CaddyError("Caddy configuration or service changed during validation")
    if held:
        runtime.verify_held(runner)
    if fingerprint is not None:
        invocation, _ = runtime.verify_runtime(
            runner, fingerprint, legacy="preflight" if migrating else None
        )
        if invocation != before.invocation_id:
            raise CaddyError("Caddy invocation changed during validation")


def publish_routes(
    runner: Runner,
    prior: CaddyState,
    routes: InstallRoutes | RemoveRoutes,
    *,
    previous: str | None,
    desired: str,
    held: bool,
    stop_jail: Callable[[Runner], bool],
) -> bool:
    publication = _Publication(routes, previous, desired)
    jail_stopped = False
    try:
        if held:
            runtime.verify_held(runner)
            runtime.verify_binary()
        else:
            runtime.verify_exec(runner)
        runtime.verify_admin_version(runner)
        migrating = prior.service.active and legacy_admin(previous)
        runtime.check_admin_path(prepare=True, legacy="preflight" if migrating else None)
        if prior.config is not None and prior.config.base is not None:
            _prepare_log(runner)
        with files.staged(desired) as staged:
            expected = runtime.validate_staged(runner, staged)
            _recheck_before_publish(
                runner, previous, held, prior.service, prior.fingerprint, migrating
            )
            jail_stopped = stop_jail(runner)
            _recheck_before_publish(
                runner, previous, held, prior.service, prior.fingerprint, migrating
            )
            if previous is not None and SINGBOX_MARKER in previous:
                files.config_permissions(files.CADDYFILE, previous, repair=True)
            publication.write(staged)
        if held:
            runtime.set_hold(runner, held=False)
        fragment = runtime.verify_exec(runner)
        if isinstance(routes, RemoveRoutes) and runtime.service(runner) != prior.service:
            raise CaddyError(f"{UNIT} changed before route removal could be activated")
        if prior.service.active or isinstance(routes, InstallRoutes):
            runner.run(["systemctl", "reload" if prior.service.active else "start", UNIT])
            runtime.verify_runtime(runner, expected)
        https_ready = False
        if isinstance(routes, InstallRoutes):
            domains, paths = routes.domains, routes.paths
            verify_singbox_http(runner, domains[0], paths[0], paths[1])
            verify_singbox_http(runner, domains[1], paths[1], paths[0])
            https_ready = verify_singbox_https(runner, domains, paths=paths)
            publication.enable(runner, fragment)
        if prior.service.active or isinstance(routes, InstallRoutes):
            runtime.verify_runtime(
                runner, expected, require_enabled=isinstance(routes, InstallRoutes)
            )
        if isinstance(routes, RemoveRoutes) and runtime.service(runner) != prior.service:
            raise CaddyError(f"{UNIT} changed during route removal")
        publication.verify_file()
        return https_ready
    except (CommandError, OSError, ValueError, KeyboardInterrupt) as exc:
        detail = str(exc) or "Caddy activation interrupted"
        if jail_stopped:
            detail += "; managed Caddy file jail requires re-attestation"
        if publication.attempted:
            try:
                recovery.restore(
                    runner,
                    recovery.Recovery(
                        backup=publication.backup,
                        previous=previous,
                        desired=desired,
                        before=prior.service,
                        previous_fingerprint=prior.fingerprint,
                        was_held=held,
                        boot_enable=publication.boot_enable,
                        restore_service=isinstance(routes, InstallRoutes),
                    ),
                )
            except (CommandError, OSError, ValueError, KeyboardInterrupt) as rollback:
                raise CaddyError(f"{detail}; Caddy rollback failed: {rollback}") from exc
            detail += "; prior Caddy configuration restored"
        raise CaddyError(detail) from exc


def publish_base(
    runner: Runner,
    *,
    desired: str,
    previous: str | None,
    before: runtime.Service,
    previous_fingerprint: str | None,
    held: bool,
    stop_jail: Callable[[Runner], bool],
    intent: BaseSite,
) -> list[StepResult]:
    changed = previous != desired
    repaired = False
    publication = _Publication(intent, previous, desired)
    jail_stopped = False
    action = "reload" if before.active else "start"
    try:
        if held:
            runtime.verify_held(runner)
            runtime.verify_binary()
        else:
            runtime.verify_exec(runner)
        runtime.verify_admin_version(runner)
        migrating = before.active and legacy_admin(previous)
        runtime.check_admin_path(
            prepare=True, legacy="preflight" if migrating else None, inactive=not before.active
        )
        _prepare_log(runner)
        with files.staged(desired) as staged:
            expected = runtime.validate_staged(runner, staged)
            _recheck_before_publish(runner, previous, held, before, previous_fingerprint, migrating)
            if previous is not None and (not changed or SINGBOX_MARKER in previous):
                repaired = not files.config_permissions(files.CADDYFILE, previous, repair=True)
            if changed or not before.active:
                # Already under the Caddy transaction lock; this leaves journald alone.
                try:
                    jail_stopped = stop_jail(runner)
                except (CommandError, OSError, ValueError) as exc:
                    raise CaddyError("could not stop the managed Caddy file jail") from exc
                _recheck_before_publish(
                    runner, previous, held, before, previous_fingerprint, migrating
                )
            if changed:
                publication.write(staged)
        publication.attempted = True
        if held:
            runtime.set_hold(runner, held=False)
        if changed or not before.active:
            runtime.verify_exec(runner)
            runner.run(["systemctl", action, UNIT])
        try:
            runtime.verify_runtime(runner, expected)
        except CaddyError as exc:
            if migrating:
                raise CaddyError(
                    f"{exc}; if reload cannot migrate the socket, stop caddy.service "
                    "during maintenance and rerun lhm apply caddy"
                ) from exc
            raise
        verify_route(runner, intent.site)
        backend = probe_backend(runner, site=intent.site, upstream=intent.upstream)
        enabled = publication.enable(runner, runtime.verify_exec(runner))
        runtime.verify_runtime(runner, expected)
        publication.verify_file()
    except (CommandError, OSError, ValueError, KeyboardInterrupt) as exc:
        detail = "interrupted" if isinstance(exc, KeyboardInterrupt) else str(exc)
        if jail_stopped:
            detail += "; managed Caddy file jail remains stopped pending re-attestation"
        if not publication.attempted:
            return [StepResult("caddy", Status.FAIL, detail)]
        backup = publication.backup
        try:
            recovery.restore(
                runner,
                recovery.Recovery(
                    backup=backup,
                    previous=previous,
                    desired=desired,
                    before=before,
                    previous_fingerprint=previous_fingerprint,
                    was_held=held,
                    boot_enable=publication.boot_enable,
                ),
            )
        except (CommandError, OSError, ValueError, KeyboardInterrupt) as rollback_error:
            hint = f"; backup: {backup}" if backup is not None else ""
            return [
                StepResult(
                    "caddy", Status.FAIL, f"{detail}; rollback failed: {rollback_error}{hint}"
                )
            ]
        return [StepResult("caddy", Status.FAIL, f"{detail}; prior configuration restored")]

    return [
        *(
            [StepResult("stop managed Caddy file jail", Status.CHANGED, "re-attestation required")]
            if jail_stopped
            else []
        ),
        StepResult(
            f"write {files.CADDYFILE}", Status.CHANGED if changed or repaired else Status.SKIPPED
        ),
        StepResult(
            f"{action} {UNIT}", Status.CHANGED if changed or not before.active else Status.SKIPPED
        ),
        StepResult(f"enable {UNIT}", Status.CHANGED if enabled else Status.SKIPPED),
        StepResult("verify caddy", Status.OK, "running config and local HTTPS redirect verified"),
        backend,
    ]
