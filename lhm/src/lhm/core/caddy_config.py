"""Canonical LHM Caddyfile format and exact ownership checks."""

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path

from lhm.core.files import render_template

ROLL_SIZE = "100MiB"
ROLL_KEEP = 10
MARKER = "# lhm-managed Caddyfile"
_EMPTY_MARKER = "# lhm-managed Caddyfile (no base site)"
SINGBOX_MARKER = "# lhm-managed sing-box route: "
_SINGBOX_UPSTREAMS = ("127.0.0.1:10001", "127.0.0.1:10002")
_WS_PATH = re.compile(r"/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_SITE = re.compile(rf"(?:{_LABEL}\.)+{_LABEL}", re.ASCII | re.IGNORECASE)
_UPSTREAM = re.compile(r"(?:http://)?(localhost|[0-9.]+|\[[0-9a-f:]+\]):([0-9]{1,5})", re.I)


class CaddyError(ValueError):
    """An unsafe configuration or service state."""


def validate_domain(value: str) -> str:
    if len(value) > 253 or not _SITE.fullmatch(value) or value.rsplit(".", 1)[-1].isdigit():
        raise CaddyError("site must be a DNS hostname (no scheme, port, wildcard or path)")
    return value.lower()


def validate_upstream(value: str) -> str:
    match = _UPSTREAM.fullmatch(value)
    if match is not None:
        host, raw_port = match.groups()
        port = int(raw_port)
        try:
            address = ipaddress.ip_address(
                "127.0.0.1" if host.lower() == "localhost" else host.strip("[]")
            )
        except ValueError:
            pass
        else:
            if address.is_loopback and 1 <= port <= 65535:
                return f"[{address}]:{port}" if address.version == 6 else f"{address}:{port}"
    raise CaddyError("upstream must be a loopback host:port (e.g. 127.0.0.1:8080 or [::1]:8080)")


def check_base_upstream(upstream: str) -> None:
    port = validate_upstream(upstream).rsplit(":", 1)[1]
    if any(port == reserved.rsplit(":", 1)[1] for reserved in _SINGBOX_UPSTREAMS):
        raise CaddyError("Caddy base upstream uses a reserved sing-box loopback port")


def desired_conf(*, site: str, upstream: str, admin_socket: Path, access_log: Path) -> str:
    return render_template(
        "Caddyfile.tmpl",
        site=validate_domain(site),
        upstream=validate_upstream(upstream),
        admin_socket=str(admin_socket),
        access_log=str(access_log),
        roll_size=ROLL_SIZE,
        roll_keep=str(ROLL_KEEP),
    )


def validate_paths(paths: tuple[str, str] | None) -> tuple[str, str]:
    if (
        paths is None
        or len(paths) != 2
        or paths[0] == paths[1]
        or not all(_WS_PATH.fullmatch(path) for path in paths)
    ):
        raise CaddyError("sing-box route requires two distinct canonical /UUIDv4 paths")
    return paths


def validate_domains(domains: tuple[str, str]) -> tuple[str, str]:
    if len(domains) != 2:
        raise CaddyError("sing-box requires VLESS and Trojan domains")
    vless, trojan = map(validate_domain, domains)
    if vless == trojan:
        raise CaddyError("VLESS and Trojan domains must be distinct")
    return vless, trojan


def _singbox_site(domain: str, path: str, upstream: str) -> str:
    # Match the original request URI, not Caddy's normalized path. Do not
    # strip the prefix or rewrite the query before proxying.
    match = f'({{http.request.uri}} == "{path}" || {{http.request.uri}}.startsWith("{path}?"))'
    return (
        f"\nhttp://{domain} {{\n\t@ws expression `{match}`\n\theader -Server\n"
        f"\troute {{\n\t\tredir @ws https://{domain}{{uri}} 308\n\t\trespond 404\n\t}}\n}}\n\n"
        f"{domain} {{\n"
        "\ttls {\n\t\tprotocols tls1.2 tls1.3\n\t}\n"
        f'\t@wrong_sni expression `{{http.request.tls.server_name}} != "{domain}"`\n'
        f"\t@ws expression `{match}`\n"
        "\theader -Server\n"
        "\trequest_header -Forwarded\n\trequest_header -X-Real-IP\n"
        "\trequest_header -X-Forwarded-*\n"
        "\troute {\n\t\trespond @wrong_sni 421\n"
        f"\t\treverse_proxy @ws {upstream}\n\t\trespond 404\n\t}}\n}}\n"
    )


@dataclass(frozen=True)
class ManagedConfig:
    base: tuple[str, str] | None
    singbox_domains: tuple[str, str] | None
    singbox_paths: tuple[str, str] | None = None

    def render(self, *, admin_socket: Path, access_log: Path) -> str:
        if self.base is None:
            base = (
                f"{_EMPTY_MARKER}\n{{\n\tadmin unix/{admin_socket}|0600\n"
                "\tauto_https disable_redirects\n}\n\n"
                "http:// {\n\theader -Server\n\trespond 404\n}\n\n"
                "https:// {\n\theader -Server\n\trespond 404\n}\n"
            )
        else:
            site, upstream = self.base
            base = desired_conf(
                site=site, upstream=upstream, admin_socket=admin_socket, access_log=access_log
            )
        if self.singbox_domains is None:
            return base
        domains = validate_domains(self.singbox_domains)
        paths = validate_paths(self.singbox_paths)
        if self.base is not None:
            if validate_domain(self.base[0]) in domains:
                raise CaddyError("Caddy base site collides with a managed sing-box domain")
            check_base_upstream(self.base[1])
        sites = "".join(
            _singbox_site(domain, path, upstream)
            for domain, path, upstream in zip(domains, paths, _SINGBOX_UPSTREAMS, strict=True)
        )
        return f"{base}\n{SINGBOX_MARKER}{' '.join((*domains, *paths))}\n{sites}"


def parse(text: str | None, *, admin_socket: Path, access_log: Path) -> ManagedConfig | None:
    if not text:
        return None
    lines = text.splitlines()
    if lines[0] == _EMPTY_MARKER:
        base = None
    elif len(lines) >= 3 and lines[0] == MARKER:
        base = (lines[1].removeprefix("# site: "), lines[2].removeprefix("# upstream: "))
    else:
        return None
    route = next(
        (line.removeprefix(SINGBOX_MARKER) for line in lines if line.startswith(SINGBOX_MARKER)),
        None,
    )
    if route is None:
        config = ManagedConfig(base, None)
    else:
        parts = route.split()
        if len(parts) != 4:
            return None
        config = ManagedConfig(base, (parts[0], parts[1]), (parts[2], parts[3]))
    try:
        current = config.render(admin_socket=admin_socket, access_log=access_log)
        admin = f"\tadmin unix/{admin_socket}"
        if text in (current, current.replace(f"{admin}|0600\n", f"{admin}\n", 1)):
            return config
    except CaddyError:
        pass
    return None


def legacy_admin(text: str | None, *, admin_socket: Path, access_log: Path) -> bool:
    config = parse(text, admin_socket=admin_socket, access_log=access_log)
    return config is not None and text != config.render(
        admin_socket=admin_socket, access_log=access_log
    )


def managed_settings(
    text: str | None, *, admin_socket: Path, access_log: Path
) -> tuple[str, str] | None:
    config = parse(text, admin_socket=admin_socket, access_log=access_log)
    return config.base if config is not None else None
