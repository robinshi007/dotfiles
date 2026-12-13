"""Loopback HTTP and HTTPS checks for Caddy-managed routes."""

import re

from lhm.core import caddy_config
from lhm.core.caddy_config import CaddyError
from lhm.core.report import Status, StepResult
from lhm.core.runner import Runner

_CURL = ("curl", "--disable", "--noproxy", "*", "--connect-timeout", "1", "--max-time", "3", "-sS")
_ROUTE_PROBE = "/_lhm-caddy-check/segment%2Fleaf?next=https%3A%2F%2Fexample.invalid%2F&n=2"
_UNASSIGNED = "/_lhm-unassigned"


def verify_route(runner: Runner, site: str) -> None:
    result = runner.run(
        [
            *_CURL,
            "--ipv4",
            "--head",
            "--path-as-is",
            "--output",
            "/dev/null",
            "--header",
            f"Host: {site}",
            "--write-out",
            "%{http_code}\n%{redirect_url}",
            f"http://127.0.0.1{_ROUTE_PROBE}",
        ],
        timeout=4.0,
        check=False,
    )
    if not result.ok or result.stdout.strip() != f"308\nhttps://{site}{_ROUTE_PROBE}":
        raise CaddyError("local Caddy HTTP route did not return the expected HTTPS redirect")


def probe_backend(runner: Runner, *, site: str, upstream: str) -> StepResult:
    result = runner.run(
        [
            *_CURL,
            "--head",
            "--output",
            "/dev/null",
            "--header",
            f"Host: {site}",
            "--write-out",
            "%{http_code}",
            f"http://{upstream}/",
        ],
        timeout=4.0,
        check=False,
    )
    code = result.stdout.strip()
    if not result.ok or not re.fullmatch(r"[1-5][0-9]{2}", code):
        return StepResult(
            "verify upstream", Status.FAIL, "proxy verified; loopback backend unavailable"
        )
    if code.startswith("5"):
        return StepResult(
            "verify upstream", Status.FAIL, f"proxy verified; backend returned HTTP {code}"
        )
    return StepResult("verify upstream", Status.OK, f"HTTP {code} from loopback backend")


def verify_singbox_http(runner: Runner, domain: str, path: str, wrong_path: str) -> None:
    query = f"{path}?lhm=check%2Fpath"
    for target, expected in ((query, f"308\nhttps://{domain}{query}"), (wrong_path, "404")):
        command = [
            *_CURL,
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
        *_CURL,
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
    domains = caddy_config.validate_domains(domains)
    paths = caddy_config.validate_paths(paths)
    vless = _verify_https_site(runner, domains[0], paths[0], domains[1], paths[1])
    trojan = _verify_https_site(runner, domains[1], paths[1], domains[0], paths[0])
    return vless and trojan
