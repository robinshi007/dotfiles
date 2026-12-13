"""Caddy transaction for the two domains owned by a sing-box service receipt."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from lhm.core import caddy_config, caddy_files
from lhm.core.caddy_probe import verify_singbox_https as verify_singbox_https
from lhm.core.files import locked_target
from lhm.core.runner import Runner
from lhm.modules import caddy
from lhm.modules.caddy import CaddyError as CaddyError


@dataclass(frozen=True)
class _RouteOwnership:
    domains: tuple[str, str]
    present: bool
    paths: tuple[str, str] | None

    def check(self, config: caddy_config.ManagedConfig | None) -> None:
        if config is not None and (
            config.singbox_domains != (self.domains if self.present else None)
            or config.singbox_paths != self.paths
        ):
            raise CaddyError("Caddy route differs from the sing-box ownership receipt")
        if self.present and config is None:
            raise CaddyError("managed Caddy route is missing or has changed")
        if config is not None and config.base is not None:
            if config.base[0] in self.domains:
                raise CaddyError("sing-box domain collides with the existing Caddy base site")
            caddy_config.check_base_upstream(config.base[1])


@dataclass(frozen=True)
class CaddySnapshot(caddy.CaddyState, _RouteOwnership):
    """Keep the receipt-first snapshot interface used by the lifecycle."""

    @property
    def current(self) -> bool:
        return self.permissions_ok and (
            self.config is None or self.text == _route_text(self, self.paths)
        )

    def require_current(self) -> None:
        if not self.current:
            raise CaddyError(
                "Caddyfile permissions or template need repair; rerun "
                "lhm install sing-box --type service with the managed domains and confirm"
            )


@dataclass(frozen=True)
class CaddyProof:
    https_ready: bool


def validate_domain(value: str) -> str:
    return caddy_config.validate_domain(value)


def validate_domains(domains: tuple[str, str]) -> tuple[str, str]:
    return caddy_config.validate_domains(domains)


@contextmanager
def singbox_lock() -> Iterator[None]:
    """Serialize LHM writers, not direct edits by noncooperating administrators."""
    # The directory above Caddyfile might not exist until after apt install.
    with locked_target(caddy_files.CADDYFILE.parent):
        yield


def inspect_singbox_route(
    runner: Runner, domains: tuple[str, str], *, present: bool, paths: tuple[str, str] | None = None
) -> CaddySnapshot:
    """Refuse drift and collisions without installing, starting, or reloading."""
    domains = validate_domains(domains)
    if present or paths is not None:
        paths = caddy_config.validate_paths(paths)
    receipt = _RouteOwnership(domains, present, paths if present else None)
    state = caddy.inspect_route_state(runner, check_config=receipt.check)
    return CaddySnapshot(domains, present, receipt.paths, **vars(state))


def _route_text(prior: CaddySnapshot, paths: tuple[str, str] | None) -> str:
    base = prior.config.base if prior.config else None
    return caddy.render_config(
        caddy_config.ManagedConfig(base, prior.domains if paths is not None else None, paths)
    )


def verify_singbox_transition(prior: CaddySnapshot, current: CaddySnapshot) -> None:
    """Recheck the full Caddyfile and preserved service state before lifecycle commit."""
    if current.domains != prior.domains or current.present == prior.present:
        raise CaddyError("unexpected Caddy profile transition")
    paths = caddy_config.validate_paths(current.paths) if current.present else None
    if current.text != _route_text(prior, paths):
        raise CaddyError("Caddyfile changed outside the owned route pair")
    current.require_current()
    if not current.present and current.service != prior.service:
        raise CaddyError("Caddy service state changed outside the owned route removal")


def apply_singbox_route(
    runner: Runner,
    domains: tuple[str, str],
    *,
    present: bool,
    prior: CaddySnapshot,
    paths: tuple[str, str] | None = None,
) -> CaddyProof:
    """Publish just the receipt-owned pair; call while holding singbox_lock()."""
    domains = validate_domains(domains)
    if domains != prior.domains:
        raise CaddyError("Caddy preflight domains do not match the requested domains")
    routes: caddy.InstallRoutes | caddy.RemoveRoutes
    if present:
        paths = caddy_config.validate_paths(paths)
        routes = caddy.InstallRoutes(domains, paths)
    else:
        if paths is not None:
            paths = caddy_config.validate_paths(paths)
        routes = caddy.RemoveRoutes()
    if prior.present and paths is not None and paths != prior.paths:
        raise CaddyError("Caddy preflight paths do not match the requested paths")
    state = caddy.CaddyState(
        prior.text,
        prior.config,
        prior.installed,
        prior.held,
        prior.service,
        prior.fingerprint,
        prior.permissions_ok,
    )
    return CaddyProof(caddy.apply_routes(runner, state, routes, check_config=prior.check))
