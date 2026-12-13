"""Install and manage Caddy's LHM-owned HTTPS sites."""

from collections.abc import Callable
from contextlib import ExitStack
from functools import partial

from lhm.core import caddy_config
from lhm.core import caddy_files as files
from lhm.core import caddy_publication as publication
from lhm.core import caddy_runtime as runtime
from lhm.core.caddy_config import ROLL_KEEP, ROLL_SIZE
from lhm.core.caddy_config import CaddyError as CaddyError
from lhm.core.caddy_files import PACKAGE, UNIT
from lhm.core.caddy_files import desired_conf as desired_conf
from lhm.core.caddy_files import legacy_admin as legacy_admin
from lhm.core.caddy_files import managed_access_log as managed_access_log
from lhm.core.caddy_files import managed_settings as managed_settings
from lhm.core.caddy_files import parse_config as parse_config
from lhm.core.caddy_files import render_config as render_config
from lhm.core.caddy_probe import (
    probe_backend,
    verify_route,
    verify_singbox_https,
)
from lhm.core.caddy_publication import CaddyState as CaddyState
from lhm.core.caddy_publication import InstallRoutes as InstallRoutes
from lhm.core.caddy_publication import RemoveRoutes as RemoveRoutes
from lhm.core.caddy_runtime import RunningConfig as RunningConfig
from lhm.core.caddy_runtime import firewall_ingress_identity as firewall_ingress_identity
from lhm.core.caddy_runtime import running_config_fingerprint as running_config_fingerprint
from lhm.core.confirm import confirm_once
from lhm.core.distro import AptBackend, DistroError
from lhm.core.files import locked_target
from lhm.core.mutations import mutations_allowed
from lhm.core.report import Status, StepResult
from lhm.core.runner import CommandError, Runner


def inspect_route_state(
    runner: Runner,
    *,
    check_config: Callable[[caddy_config.ManagedConfig | None], None],
) -> CaddyState:
    """Check receipt constraints before commands, then verify takeover and runtime."""
    text = files.read(files.CADDYFILE)
    config = parse_config(text)
    check_config(config)
    held = runtime.installation_held()
    installed = AptBackend(runner).pkg_installed(PACKAGE)
    service = runtime.service(runner)
    if (
        text is not None
        and config is None
        and not (held and installed and runtime.packaged_default(runner, text))
    ):
        raise CaddyError(f"refusing unmanaged {files.CADDYFILE}")
    if held:
        runtime.check_unit_dropins(runner)
        runtime.verify_held(runner)
        if installed:
            runtime.verify_binary()
        if config is not None and config.singbox_domains is not None:
            raise CaddyError("owned Caddy route is still under an installation hold")
    elif installed:
        if config is None or service.load != "loaded":
            raise CaddyError("installed Caddy has no trusted managed configuration and unit")
        if service.enable not in {"enabled", "enabled-runtime", "disabled"}:
            raise CaddyError(f"unexpected Caddy boot state: {service.enable!r}")
        if not service.active:
            runtime.verify_exec(runner)
    else:
        if text is not None or service.load != "not-found" or service.active:
            raise CaddyError("refusing to take over a pre-existing Caddy configuration or service")
        runtime.check_unit_dropins(runner)

    fingerprint = runtime.checked_runtime(runner, service, previous=text)
    if files.read(files.CADDYFILE) != text or runtime.installation_held() != held:
        raise CaddyError("Caddy configuration changed during preflight; retry")
    return CaddyState(
        text,
        config,
        installed,
        held,
        service,
        fingerprint,
        config is None or (text is not None and files.config_permissions(files.CADDYFILE, text)),
    )


def apply_routes(
    runner: Runner,
    prior: CaddyState,
    routes: InstallRoutes | RemoveRoutes,
    *,
    check_config: Callable[[caddy_config.ManagedConfig | None], None],
) -> bool:
    """Publish under the caller's parent lock; return verified HTTPS readiness."""
    with ExitStack() as locks:
        try:
            with files.trusted_dir(files.CADDYFILE.parent):
                pass
        except FileNotFoundError:
            have_directory = False
        else:
            have_directory = True
            locks.enter_context(locked_target(files.CADDYFILE))
        if inspect_route_state(runner, check_config=check_config) != prior:
            raise CaddyError("Caddy configuration or service changed after preflight; retry")
        base = prior.config.base if prior.config else None
        config = (
            caddy_config.ManagedConfig(base, routes.domains, routes.paths)
            if isinstance(routes, InstallRoutes)
            else caddy_config.ManagedConfig(base, None)
        )
        desired = render_config(config)
        if prior.text == desired or (prior.config is None and isinstance(routes, RemoveRoutes)):
            if not prior.permissions_ok and prior.text is not None:
                files.config_permissions(files.CADDYFILE, prior.text, repair=True)
                if not files.config_permissions(files.CADDYFILE, prior.text):
                    raise CaddyError("could not repair Caddyfile permissions")
            if isinstance(routes, RemoveRoutes):
                return False
            if prior.fingerprint is None:
                raise CaddyError("could not verify running Caddy")
            ready = verify_singbox_https(runner, routes.domains, paths=routes.paths)
            runtime.verify_runtime(runner, prior.fingerprint, require_enabled=True)
            if not files.config_permissions(files.CADDYFILE, desired):
                raise CaddyError("Caddyfile permissions changed during verification")
            return ready

        previous, held = prior.text, prior.held
        if isinstance(routes, InstallRoutes):
            backend = AptBackend(runner)
            have_curl = backend.pkg_installed("curl")
            if not prior.installed:
                runtime.set_hold(runner, held=True)
                held = True
                backend.install([PACKAGE] if have_curl else [PACKAGE, "curl"])
                runtime.verify_held(runner)
                if not have_directory:
                    locks.enter_context(locked_target(files.CADDYFILE))
                installed_text = files.read(files.CADDYFILE)
                if installed_text != previous and (
                    previous is not None
                    or installed_text is None
                    or not runtime.packaged_default(runner, installed_text)
                ):
                    raise CaddyError(
                        f"refusing unmanaged {files.CADDYFILE} after package installation"
                    )
                previous = installed_text
            elif not have_curl:
                backend.install(["curl"])
        from lhm.modules.fail2ban import stop_managed_caddy_access

        return publication.publish_routes(
            runner,
            prior,
            routes,
            previous=previous,
            desired=desired,
            held=held,
            stop_jail=partial(stop_managed_caddy_access, revoke=True),
        )


def apply_caddy(
    runner: Runner, *, site: str | None = None, upstream: str | None = None
) -> list[StepResult]:
    try:
        previous = files.read(files.CADDYFILE)
        config = parse_config(previous)
        settings = config.base if config is not None else None
        held = runtime.installation_held()
        if previous is not None and config is None and not held:
            raise CaddyError(f"refusing to overwrite unmanaged {files.CADDYFILE}")
        if settings is not None:
            site = settings[0] if site is None else site
            upstream = settings[1] if upstream is None else upstream
        if site is None or upstream is None:
            raise CaddyError("first apply requires both --site and --upstream")
        selected_site, selected_upstream = (
            caddy_config.validate_domain(site),
            caddy_config.validate_upstream(upstream),
        )
        desired = render_config(
            caddy_config.ManagedConfig(
                (selected_site, selected_upstream),
                config.singbox_domains if config else None,
                config.singbox_paths if config else None,
            )
        )
        plan = [
            f"Plan (caddy): {selected_site} -> {selected_upstream}",
            f"  - install {PACKAGE} and curl if needed, holding Caddy during install",
            f"  - validate and write {files.CADDYFILE}, then verify {UNIT}, "
            "local redirect and backend",
            f"  - write JSON access logs to {files.ACCESS_LOG}; firewall unchanged",
        ]
        if legacy_admin(previous):
            plan.append(f"  - migrate {files.ADMIN_SOCKET} to 0600; tighten its directory to 0700")
        if runner.dry_run or not mutations_allowed():
            print("\n".join(plan))
            return [StepResult("caddy", Status.PLANNED)]

        backend = AptBackend(runner)
        installed = backend.pkg_installed(PACKAGE)
        have_curl = backend.pkg_installed("curl")
        before = runtime.service(runner)
        if installed and have_curl and before.active and not held and previous == desired:
            runtime.verify_exec(runner)
            if running_config_fingerprint(runner) is None:
                raise CaddyError(
                    "running Caddy config could not be verified; refusing to overwrite it"
                )
            if before.enable == "enabled" and files.config_permissions(files.CADDYFILE, desired):
                verify_route(runner, selected_site)
                return [
                    StepResult(
                        "caddy", Status.SKIPPED, "running managed config and redirect verified"
                    ),
                    probe_backend(runner, site=selected_site, upstream=selected_upstream),
                ]
        if not confirm_once(plan):
            return [StepResult("caddy", Status.ABORTED, "aborted; no changes made")]

        # /etc exists before installation; /etc/caddy need not.
        with locked_target(files.CADDYFILE.parent):
            if files.read(files.CADDYFILE) != previous or runtime.installation_held() != held:
                raise CaddyError("Caddy configuration changed since confirmation; retry")
            installed = backend.pkg_installed(PACKAGE)
            have_curl = backend.pkg_installed("curl")
            before = runtime.service(runner)
            if before.active and (config is None or not installed or held):
                raise CaddyError(f"refusing to take over active {UNIT} without a managed config")
            if not installed and not held and before.load != "not-found":
                raise CaddyError(f"refusing to mask a pre-existing {UNIT}")
            if (
                installed
                and not held
                and before.enable not in {"enabled", "enabled-runtime", "disabled"}
            ):
                raise CaddyError(f"refusing to change unexpected enable state of {UNIT}")
            if (
                previous is not None
                and config is None
                and not runtime.packaged_default(runner, previous)
            ):
                raise CaddyError(f"refusing to overwrite unmanaged {files.CADDYFILE}")
            if held or not installed:
                runtime.check_unit_dropins(runner)
                runtime.set_hold(runner, held=True)
                held = True
            if not installed:
                backend.install([PACKAGE] if have_curl else [PACKAGE, "curl"])
                runtime.verify_held(runner)
                after_install = files.read(files.CADDYFILE)
                if after_install != previous and (
                    previous is not None
                    or after_install is None
                    or not runtime.packaged_default(runner, after_install)
                ):
                    raise CaddyError(
                        f"refusing to overwrite unmanaged {files.CADDYFILE} after install"
                    )
                previous = after_install
            elif not have_curl:
                backend.install(["curl"])
            previous_fingerprint = runtime.checked_runtime(runner, before, previous=previous)
            with locked_target(files.CADDYFILE):
                from lhm.modules.fail2ban import stop_managed_caddy_access

                return publication.publish_base(
                    runner,
                    stop_jail=partial(stop_managed_caddy_access, revoke=True),
                    desired=desired,
                    previous=previous,
                    before=before,
                    previous_fingerprint=previous_fingerprint,
                    held=held,
                    intent=publication.BaseSite(selected_site, selected_upstream),
                )
    except KeyboardInterrupt:
        return [StepResult("caddy", Status.FAIL, "interrupted before activation")]
    except (CommandError, DistroError, OSError, ValueError) as exc:
        return [StepResult("caddy", Status.FAIL, str(exc))]


def inspect(runner: Runner, *, probe_package: bool = True) -> dict[str, object]:
    """Report on-disk settings and systemd status without validating or writing."""
    try:
        installed = AptBackend(runner).pkg_installed(PACKAGE) if probe_package else None
    except DistroError:
        installed = None
    try:
        service = runtime.service(runner)
    except (CommandError, ValueError):
        service = None
    try:
        config = parse_config(files.read(files.CADDYFILE))
    except (OSError, ValueError):
        config = None
    settings = config.base if config is not None else None
    try:
        held = runtime.installation_held()
    except (OSError, ValueError):
        held = None
    return {
        "package": PACKAGE,
        "installed": installed,
        "active": service.active if service else None,
        "enabled": service.enable in {"enabled", "enabled-runtime"} if service else None,
        "config": str(files.CADDYFILE),
        "config_present": files.CADDYFILE.exists() or files.CADDYFILE.is_symlink(),
        "managed": config is not None,
        "site": settings[0] if settings else None,
        "upstream": settings[1] if settings else None,
        "singbox_domains": config.singbox_domains if config else None,
        "access_log": str(files.ACCESS_LOG) if settings else None,
        "access_log_present": files.ACCESS_LOG.is_file() and not files.ACCESS_LOG.is_symlink()
        if settings
        else False,
        "roll_size": ROLL_SIZE if settings else None,
        "roll_keep": ROLL_KEEP if settings else None,
        "install_held": held,
    }


class CaddyModule:
    name = "caddy"
    description = "Install and manage an HTTPS reverse proxy with Caddy"
    implemented = True

    def apply(
        self, runner: Runner, *, site: str | None = None, upstream: str | None = None
    ) -> list[StepResult]:
        return apply_caddy(runner, site=site, upstream=upstream)
