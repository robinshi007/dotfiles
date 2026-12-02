"""Bounded activation-only proof of the literal IPv4 REALITY handshake target."""

import ipaddress
import json
import sys
from dataclasses import replace
from time import monotonic

from lhm.core.app_identity import _ENV
from lhm.core.mutations import mutations_allowed
from lhm.core.runner import Runner
from lhm.core.singbox_reality import HANDSHAKE_PORT, REALITY_PORT, is_fqdn

_MAX_ANSWERS = 64
_DEADLINE = 12.0
_Address = ipaddress.IPv4Address | ipaddress.IPv6Address

# libc DNS/NSS has no dependable per-call timeout. Bound it with a child that
# Runner can kill, and do not set AI_ADDRCONFIG (which can hide an unsafe AAAA).
_DNS = """\
import json, socket, sys

names = []
for name in sys.argv[1:]:
    addresses = set()
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            rows = socket.getaddrinfo(name + ".", 443, family, socket.SOCK_STREAM,
                                      socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            if exc.errno not in (socket.EAI_NONAME, socket.EAI_NODATA):
                raise
        else:
            addresses.update(row[4][0] for row in rows)
    if not 0 < len(addresses) <= 64:
        sys.exit(1)
    names.append(sorted(addresses))
print(json.dumps(names))
"""

_TLS = """\
import socket, ssl, sys

address, server_name, timeout = sys.argv[1:]
context = ssl.create_default_context()
context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
    tcp.settimeout(float(timeout))
    tcp.connect((address, 443))
    with context.wrap_socket(tcp, server_hostname=server_name) as connection:
        if connection.version() != "TLSv1.3" or connection.getpeername() != (address, 443):
            sys.exit(1)
"""


class TargetError(ValueError):
    """The operator's handshake target could not be proven safe."""


def _hostname(value: str) -> str:
    if not is_fqdn(value):
        raise TargetError("REALITY requires an ASCII fully qualified DNS name")
    return value.lower()


def parse_target(value: str) -> str:
    """Parse an operator-supplied FQDN:443 without probing or modifying the host."""
    host, separator, port = value.partition(":")
    if not separator or port != str(HANDSHAKE_PORT):
        raise TargetError("REALITY handshake target must be a DNS name followed by :443")
    return _hostname(host)


def _address(value: object) -> _Address:
    if not isinstance(value, str) or "%" in value:
        raise TargetError("REALITY address evidence is malformed")
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        raise TargetError("REALITY address evidence is malformed") from None


def _comparable(ip: _Address) -> _Address:
    return (ip.ipv4_mapped or ip) if isinstance(ip, ipaddress.IPv6Address) else ip


def is_public(ip: _Address) -> bool:
    """Test global unicast, excluding special-purpose and embedded IPv4 addresses."""
    return (
        ip.is_global
        and not (ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local)
        and (
            not isinstance(ip, ipaddress.IPv6Address)
            or not (ip.ipv4_mapped or ip.sixtofour or ip.teredo or ip.is_site_local)
        )
    )


def _remaining(deadline: float) -> float:
    timeout = deadline - monotonic()
    if timeout <= 0:
        raise TargetError("REALITY target preflight timed out")
    return timeout


def _json(runner: Runner, argv: tuple[str, ...], deadline: float, evidence: str) -> list[object]:
    result = runner.run(argv, timeout=min(5.0, _remaining(deadline)), check=False)
    _remaining(deadline)
    if not result.ok or len(result.stdout) > 262_144:
        raise TargetError(f"could not verify REALITY {evidence}")
    try:
        rows: object = json.loads(result.stdout)
    except (ValueError, RecursionError):
        raise TargetError(f"could not verify REALITY {evidence}") from None
    if not isinstance(rows, list) or not rows:
        raise TargetError(f"could not verify REALITY {evidence}")
    return rows


def _resolve(runner: Runner, names: tuple[str, ...], deadline: float) -> dict[str, set[_Address]]:
    rows = _json(runner, (*_ENV, sys.executable, "-I", "-c", _DNS, *names), deadline, "DNS answers")
    if len(rows) != len(names):
        raise TargetError("incomplete REALITY DNS evidence")
    answers: dict[str, set[_Address]] = {}
    for name, row in zip(names, rows, strict=True):
        if not isinstance(row, list) or not 0 < len(row) <= _MAX_ANSWERS:
            raise TargetError("incomplete REALITY DNS evidence")
        answers[name] = {_address(value) for value in row}
    return answers


def _interfaces(runner: Runner, deadline: float) -> set[_Address]:
    rows = _json(
        runner, (*_ENV, "/usr/sbin/ip", "-j", "address", "show"), deadline, "interface addresses"
    )
    addresses: set[_Address] = set()
    for row in rows:
        if not isinstance(row, dict) or not isinstance(items := row.get("addr_info"), list):
            raise TargetError("incomplete REALITY interface evidence")
        for item in items:
            if not isinstance(item, dict):
                raise TargetError("incomplete REALITY interface evidence")
            family = item.get("family")
            ip = _address(item.get("local"))
            if (family, ip.version) not in {("inet", 4), ("inet6", 6)}:
                raise TargetError("incomplete REALITY interface evidence")
            addresses.add(_comparable(ip))
    if not addresses:
        raise TargetError("incomplete REALITY interface evidence")
    return addresses


def preflight(
    runner: Runner,
    target: str,
    *,
    endpoint: str,
    domains: tuple[str, str],
    server_name: str | None = None,
) -> str:
    """Prove all target answers are safe, then return the exact TLS-tested dial address."""
    if runner.dry_run or not mutations_allowed():
        raise TargetError("REALITY target preflight is unavailable in dry-run")
    host = parse_target(target)
    sni = _hostname(server_name) if server_name is not None else host
    if ":" in endpoint:
        endpoint, _, port = endpoint.rpartition(":")
        if port != str(REALITY_PORT) or ":" in endpoint:
            raise TargetError("REALITY requires a service endpoint on :8443")
    excluded = {_hostname(domain) for domain in domains}
    endpoint_ip: _Address | None = None
    try:
        endpoint_ip = _address(endpoint)
    except TargetError:
        excluded.add(_hostname(endpoint))
    if host in excluded:
        raise TargetError("REALITY target overlaps the service endpoint or managed domains")

    private = replace(runner, history=[], planned=[], verbose=False)
    deadline = monotonic() + _DEADLINE
    try:
        answers = _resolve(private, (host, *sorted(excluded)), deadline)
        target_ips = answers.pop(host)
        if not all(is_public(ip) for ip in target_ips):
            raise TargetError("every REALITY target address must be public unicast")
        local = _interfaces(private, deadline)
        unsafe = local | {_comparable(ip) for group in answers.values() for ip in group}
        if endpoint_ip is not None:
            unsafe.add(_comparable(endpoint_ip))
        if target_ips & unsafe:
            raise TargetError("REALITY target addresses overlap the service or local interfaces")
        address = next(
            (str(ip) for ip in sorted(target_ips, key=int) if ip.version == 4),
            None,
        )
        if address is None:
            raise TargetError("REALITY target requires a public IPv4 address")
        timeout = min(5.0, _remaining(deadline))
        result = private.run(
            (*_ENV, sys.executable, "-I", "-c", _TLS, address, sni, str(timeout)),
            timeout=timeout,
            check=False,
        )
        _remaining(deadline)
        if not result.ok:
            raise TargetError("REALITY target failed trusted TLS 1.3 with the original SNI")
        return address
    except (OSError, UnicodeError):
        raise TargetError("could not verify the REALITY target") from None
