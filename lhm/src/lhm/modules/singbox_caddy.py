"""Caddy transaction for the two domains owned by a sing-box service receipt."""

import os
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass

from lhm.core.backup import backup_file
from lhm.core.distro import AptBackend
from lhm.core.files import locked_target, notify_file_change
from lhm.core.runner import CommandError, Runner
from lhm.modules import caddy, fail2ban
from lhm.modules.caddy import CaddyError as CaddyError


@dataclass(frozen=True)
class CaddySnapshot:
    domains: tuple[str, str]
    present: bool
    paths: tuple[str, str] | None
    text: str | None
    config: caddy._ManagedConfig | None
    installed: bool
    held: bool
    service: caddy._Service
    fingerprint: str | None


@dataclass(frozen=True)
class CaddyProof:
    https_ready: bool


def validate_domain(value: str) -> str:
    return caddy._site(value)


def validate_domains(domains: tuple[str, str]) -> tuple[str, str]:
    return caddy._singbox_domains(domains)


@contextmanager
def singbox_lock() -> Iterator[None]:
    """Serialize LHM writers, not direct edits by noncooperating administrators."""
    # The directory above Caddyfile might not exist until after apt install.
    with locked_target(caddy.CADDYFILE.parent):
        yield


def inspect_singbox_route(
    runner: Runner, domains: tuple[str, str], *, present: bool, paths: tuple[str, str] | None = None
) -> CaddySnapshot:
    """Refuse drift and collisions without installing, starting, or reloading."""
    domains = validate_domains(domains)
    if present or paths is not None:
        paths = caddy._singbox_paths(paths)
    text = caddy._read(caddy.CADDYFILE)
    config = caddy._managed_config(text)
    if config is not None and (
        config.singbox_domains != (domains if present else None)
        or config.singbox_paths != (paths if present else None)
    ):
        raise CaddyError("Caddy route differs from the sing-box ownership receipt")
    if present and config is None:
        raise CaddyError("managed Caddy route is missing or has changed")
    if config is not None and config.base is not None:
        if config.base[0] in domains:
            raise CaddyError("sing-box domain collides with the existing Caddy base site")
        caddy._check_base_upstream(config.base[1])

    held = caddy._installation_held()
    installed = AptBackend(runner).pkg_installed(caddy.PACKAGE)
    service = caddy._service(runner)
    if (
        text is not None
        and config is None
        and not (held and installed and caddy._packaged_default(runner, text))
    ):
        raise CaddyError(f"refusing unmanaged {caddy.CADDYFILE}")
    if held:
        caddy._check_unit_dropins(runner)
        caddy._verify_held(runner)
        if installed:
            caddy._verify_binary()
        if present:
            raise CaddyError("owned Caddy route is still under an installation hold")
    elif installed:
        if config is None or service.load != "loaded":
            raise CaddyError("installed Caddy has no trusted managed configuration and unit")
        if service.enable not in {"enabled", "enabled-runtime", "disabled"}:
            raise CaddyError(f"unexpected Caddy boot state: {service.enable!r}")
        if not service.active:
            caddy._verify_exec(runner)
    else:
        if text is not None or service.load != "not-found" or service.active:
            raise CaddyError("refusing to take over a pre-existing Caddy configuration or service")
        caddy._check_unit_dropins(runner)

    fingerprint = caddy._checked_runtime(runner, service)
    if caddy._read(caddy.CADDYFILE) != text or caddy._installation_held() != held:
        raise CaddyError("Caddy configuration changed during preflight; retry")
    return CaddySnapshot(
        domains,
        present,
        paths if present else None,
        text,
        config,
        installed,
        held,
        service,
        fingerprint,
    )


_UNASSIGNED = "/_lhm-unassigned"


def _verify_http(runner: Runner, domain: str, path: str, wrong_path: str) -> None:
    query = f"{path}?lhm=check%2Fpath"
    for target, expected in ((query, f"308\nhttps://{domain}{query}"), (wrong_path, "404")):
        command = [
            *caddy._CURL,
            "--ipv4",
            "--head",
            "--path-as-is",
            "--output",
            "/dev/null",
            "--header",
            f"Host: {domain}",
            "--write-out",
            "%{http_code}\n%{redirect_url}",
            f"http://127.0.0.1{target}",
        ]
        result = runner.run(
            command,
            timeout=4,
            check=False,
            redact=frozenset({len(command) - 1}),
        )
        if not result.ok or result.stdout.strip() != expected:
            raise CaddyError("local Caddy HTTP route verification failed")


def _verify_https_site(
    runner: Runner, domain: str, path: str, other_domain: str, other_path: str
) -> bool:
    command = [
        *caddy._CURL,
        "--resolve",
        f"{domain}:443:127.0.0.1",
        "--http1.1",
        "--path-as-is",
        "--cacert",
        "/etc/ssl/certs/ca-certificates.crt",
        "--capath",
        "/etc/ssl/certs",
        "--output",
        "/dev/null",
        "--write-out",
        "%{http_code}",
    ]
    for target in (_UNASSIGNED, other_path):
        check = runner.run(
            [*command, f"https://{domain}{target}"],
            timeout=4,
            check=False,
            redact=frozenset({len(command)}),
        )
        if target == _UNASSIGNED and check.returncode in {35, 60} and check.stdout.strip() == "000":
            return False  # A certificate may not have been issued (or trusted) yet.
        if not check.ok or check.stdout.strip() != "404":
            raise CaddyError(f"trusted HTTPS at {domain} did not return the expected 404")
    websocket = [
        *command,
        "-H",
        "Connection: Upgrade",
        "-H",
        "Upgrade: websocket",
        "-H",
        "Sec-WebSocket-Version: 13",
        "-H",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
    ]
    # curl takes the TLS SNI and certificate identity from the URL, not
    # from the outgoing HTTP Host. Use the other site's valid Upgrade path.
    mismatched = [
        *websocket,
        "--header",
        f"Host: {other_domain}",
        f"https://{domain}{other_path}",
    ]
    rejected = runner.run(
        mismatched,
        timeout=4,
        check=False,
        redact=frozenset({len(mismatched) - 1}),
    )
    if not rejected.ok or rejected.stdout.strip() != "421":
        raise CaddyError(f"trusted HTTPS at {domain} accepted mismatched Host and SNI")
    upgrade = runner.run(
        [*websocket, f"https://{domain}{path}"],
        timeout=4,
        check=False,
        redact=frozenset({len(websocket)}),
    )
    # A socket intentionally kept open after 101 reaches curl's timeout.
    if upgrade.returncode not in {0, 28} or upgrade.stdout.strip() != "101":
        raise CaddyError(f"trusted HTTPS WebSocket upgrade failed at {domain}")
    return True


def verify_singbox_https(
    runner: Runner, domains: tuple[str, str], *, paths: tuple[str, str]
) -> bool:
    """Verify both sites with host trust through loopback only, with no public DNS."""
    domains = validate_domains(domains)
    paths = caddy._singbox_paths(paths)
    vless = _verify_https_site(runner, domains[0], paths[0], domains[1], paths[1])
    trojan = _verify_https_site(runner, domains[1], paths[1], domains[0], paths[0])
    return vless and trojan


def _route_text(prior: CaddySnapshot, paths: tuple[str, str] | None) -> str:
    base = prior.config.base if prior.config else None
    return caddy._ManagedConfig(base, prior.domains if paths is not None else None, paths).render()


def verify_singbox_transition(prior: CaddySnapshot, current: CaddySnapshot) -> None:
    """Recheck the full Caddyfile and preserved service state before lifecycle commit."""
    if current.domains != prior.domains or current.present == prior.present:
        raise CaddyError("unexpected Caddy profile transition")
    paths = caddy._singbox_paths(current.paths) if current.present else None
    if current.text != _route_text(prior, paths):
        raise CaddyError("Caddyfile changed outside the owned route pair")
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
    if present or paths is not None:
        paths = caddy._singbox_paths(paths)
    if prior.present and paths is not None and paths != prior.paths:
        raise CaddyError("Caddy preflight paths do not match the requested paths")
    path = caddy.CADDYFILE
    with ExitStack() as locks:
        try:
            with caddy._trusted_dir(path.parent):
                pass
        except FileNotFoundError:
            have_directory = False
        else:
            have_directory = True
            locks.enter_context(locked_target(path))
        current = inspect_singbox_route(runner, domains, present=prior.present, paths=prior.paths)
        if current != prior:
            raise CaddyError("Caddy configuration or service changed after preflight; retry")
        if present == prior.present:
            if not present:
                return CaddyProof(False)
            if prior.fingerprint is None:
                raise CaddyError("could not verify running Caddy")
            https_ready = verify_singbox_https(runner, domains, paths=caddy._singbox_paths(paths))
            caddy._verify_runtime(runner, prior.fingerprint, require_enabled=True)
            return CaddyProof(https_ready)
        desired = _route_text(prior, paths if present else None)
        previous, held = prior.text, prior.held
        backend = AptBackend(runner)
        if present:
            have_curl = backend.pkg_installed("curl")
            if not prior.installed:
                caddy._set_hold(runner, held=True)
                held = True
                backend.install([caddy.PACKAGE] if have_curl else [caddy.PACKAGE, "curl"])
                caddy._verify_held(runner)
                if not have_directory:
                    locks.enter_context(locked_target(path))
                installed_text = caddy._read(path)
                if installed_text != previous and (
                    previous is not None
                    or installed_text is None
                    or not caddy._packaged_default(runner, installed_text)
                ):
                    raise CaddyError(f"refusing unmanaged {path} after package installation")
                previous = installed_text
            elif not have_curl:
                backend.install(["curl"])
        return _publish(
            runner,
            prior,
            previous=previous,
            desired=desired,
            held=held,
            paths=paths if present else None,
        )


def _publish(
    runner: Runner,
    prior: CaddySnapshot,
    *,
    previous: str | None,
    desired: str,
    held: bool,
    paths: tuple[str, str] | None,
) -> CaddyProof:
    path = caddy.CADDYFILE
    backup = None
    boot_enable = None
    attempted = jail_stopped = False
    try:
        if held:
            caddy._verify_held(runner)
            caddy._verify_binary()
        else:
            caddy._verify_exec(runner)
        if prior.config is not None and prior.config.base is not None:
            caddy._prepare_log(runner)
        with caddy._staged(desired) as staged:
            expected = caddy._validate_staged(runner, staged)
            if (
                caddy._read(path) != previous
                or caddy._installation_held() != held
                or (not held and caddy._service(runner) != prior.service)
            ):
                raise CaddyError("Caddy configuration or service changed during validation")
            if prior.fingerprint is not None:
                caddy._verify_runtime(runner, prior.fingerprint)
            jail_stopped = fail2ban.stop_managed_caddy_access(runner, revoke=True)
            if previous is not None:
                backup = backup_file(path)
                if caddy._read(backup) != previous:
                    raise CaddyError("Caddy backup differs from preflight; refusing publish")
            if caddy._read(path) != previous:
                raise CaddyError("Caddyfile changed after preflight; refusing publish")
            attempted = True
            if previous is None:
                try:
                    os.link(staged, path)
                except FileExistsError as exc:
                    attempted = False
                    raise CaddyError(
                        "Caddyfile appeared after preflight; refusing publish"
                    ) from exc
                staged.unlink()
            else:
                os.replace(staged, path)
            caddy._sync_dir(path.parent)
            notify_file_change("created" if previous is None else "modified", path, secret=True)
        if held:
            caddy._set_hold(runner, held=False)
        fragment = caddy._verify_exec(runner)
        if paths is None and caddy._service(runner) != prior.service:
            raise CaddyError(f"{caddy.UNIT} changed before route removal could be activated")
        if prior.service.active or paths is not None:
            runner.run(["systemctl", "reload" if prior.service.active else "start", caddy.UNIT])
            caddy._verify_runtime(runner, expected)
        https_ready = False
        if paths is not None:
            _verify_http(runner, prior.domains[0], paths[0], paths[1])
            _verify_http(runner, prior.domains[1], paths[1], paths[0])
            https_ready = verify_singbox_https(runner, prior.domains, paths=paths)
            boot = caddy._service(runner).enable
            if boot != "enabled":
                boot_enable = caddy._BootEnable.snapshot(boot, fragment)
                try:
                    runner.run(["systemctl", "enable", "--no-reload", caddy.UNIT])
                finally:
                    boot_enable.mark_created()
                runner.run(["systemctl", "daemon-reload"])
                caddy._verify_exec(runner)
                if caddy._service(runner).enable != "enabled":
                    raise CaddyError(f"could not verify enabled boot state of {caddy.UNIT}")
        if prior.service.active or paths is not None:
            caddy._verify_runtime(runner, expected, require_enabled=paths is not None)
        if paths is None and caddy._service(runner) != prior.service:
            raise CaddyError(f"{caddy.UNIT} changed during route removal")
        if caddy._read(path) != desired:
            raise CaddyError(f"{path} changed during activation")
        return CaddyProof(https_ready)
    except (CommandError, OSError, ValueError, KeyboardInterrupt) as exc:
        detail = str(exc) or "Caddy activation interrupted"
        if jail_stopped:
            detail += "; managed Caddy file jail requires re-attestation"
        if attempted:
            try:
                caddy._restore(
                    runner,
                    backup=backup,
                    previous=previous,
                    desired=desired,
                    before=prior.service,
                    previous_fingerprint=prior.fingerprint,
                    was_held=held,
                    boot_enable=boot_enable,
                    restore_service=paths is not None,
                )
            except (CommandError, OSError, ValueError, KeyboardInterrupt) as rollback:
                raise CaddyError(f"{detail}; Caddy rollback failed: {rollback}") from exc
            detail += "; prior Caddy configuration restored"
        raise CaddyError(detail) from exc
