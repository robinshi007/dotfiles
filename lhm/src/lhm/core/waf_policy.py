"""Read a single-site WAF policy and compare trusted observations; no enforcement."""

import hashlib
import json
import os
import re
import socket
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from lhm.core import maintenance

POLICY_PATH = Path("/etc/lhm/waf.json")
APPSEC_ADDRESS = "127.0.0.1:7422"
# The Caddy setup commonly uses 8080 for the application upstream.
LAPI_ADDRESS = "127.0.0.1:8081"
EVIDENCE_MAX_AGE = timedelta(minutes=1)
_MAX_POLICY_BYTES = 16_384
_MAX_INT64 = 2**63 - 1
_MAX_WINDOW_SECONDS = _MAX_INT64 // 1_000_000_000
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_SITE = re.compile(rf"(?:{_LABEL}\.)+{_LABEL}")
_ROUTE = re.compile(r"/(?:[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*/?)?")
_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
_HASH = re.compile(r"[0-9a-f]{64}")
_MODULE_ID = re.compile(r"[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)*")
_REQUIRED = {
    "version",
    "site",
    "route",
    "method",
    "limit",
    "window_seconds",
    "body_max_bytes",
    "artifact_sha256",
    "expected_modules",
}

WafStatus = Literal["missing", "stale", "mismatched", "unverifiable", "evidence-match"]


class PolicyError(ValueError):
    """The WAF policy was not safely readable or does not match the v1 schema."""


def _is_ipv4_literal(site: str) -> bool:
    # Unlike ipaddress, inet_aton also recognizes legacy IPv4 spellings without DNS.
    try:
        socket.inet_aton(site)
    except OSError:
        return False
    return True


def _digest(value: object) -> bool:
    return isinstance(value, str) and _HASH.fullmatch(value) is not None


def _modules(value: object) -> bool:
    return (
        isinstance(value, tuple)
        and all(
            isinstance(name, str) and len(name) <= 128 and _MODULE_ID.fullmatch(name)
            for name in value
        )
        and len(value) == len(set(value))
    )


@dataclass(frozen=True, kw_only=True, repr=False)
class WafPolicy:
    version: int
    site: str
    route: str
    method: str
    limit: int
    window_seconds: int
    body_max_bytes: int
    artifact_sha256: str
    expected_modules: tuple[str, ...]
    peer_mode: Literal["direct"] = "direct"

    def __post_init__(self) -> None:
        if type(self.version) is not int or self.version != 1:
            raise PolicyError("unsupported WAF policy version")
        if (
            not isinstance(self.site, str)
            or len(self.site) > 253
            or not _SITE.fullmatch(self.site)
            or self.site.rsplit(".", 1)[-1].isdigit()
            or _is_ipv4_literal(self.site)
        ):
            raise PolicyError("WAF site must be one canonical DNS hostname")
        if (
            not isinstance(self.route, str)
            or len(self.route) > 2048
            or not _ROUTE.fullmatch(self.route)
            or {".", ".."}.intersection(self.route.split("/"))
        ):
            raise PolicyError("WAF route must be a literal absolute URL path")
        if self.method not in _METHODS:
            raise PolicyError("unsupported WAF method")
        if self.peer_mode != "direct":
            raise PolicyError("WAF v1 supports direct socket peers only")
        for value, maximum in (
            (self.limit, _MAX_INT64),
            (self.window_seconds, _MAX_WINDOW_SECONDS),
            (self.body_max_bytes, _MAX_INT64),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise PolicyError("WAF limits, window and body size must be positive integers")
        if not _digest(self.artifact_sha256):
            raise PolicyError("WAF policy requires a pinned lowercase SHA-256 digest")
        if not self.expected_modules or not _modules(self.expected_modules):
            raise PolicyError("WAF policy requires distinct expected module IDs")
        object.__setattr__(self, "expected_modules", tuple(sorted(self.expected_modules)))

    def matches(self, *, site: str, path: str, method: str) -> bool:
        """Compare a canonical hostname and raw path (not decoded, excluding the query)."""
        return (site, path, method) == (self.site, self.route, self.method)

    @property
    def fingerprint(self) -> str:
        """Bind evidence to all effective policy inputs, including fixed listeners."""
        values = (
            self.version,
            self.site,
            self.route,
            self.method,
            self.limit,
            self.window_seconds,
            self.body_max_bytes,
            self.artifact_sha256,
            self.expected_modules,
            self.peer_mode,
            APPSEC_ADDRESS,
            LAPI_ADDRESS,
        )
        return hashlib.sha256(json.dumps(values, separators=(",", ":")).encode("ascii")).hexdigest()


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise PolicyError("duplicate WAF policy field")
    return fields


def _decode(data: bytes) -> WafPolicy:
    if len(data) > _MAX_POLICY_BYTES:
        raise PolicyError("WAF policy is too large")
    try:
        fields: object = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_fields)
    except PolicyError:
        raise
    except (ValueError, RecursionError):
        raise PolicyError("invalid WAF policy JSON") from None
    if not isinstance(fields, dict) or not _REQUIRED <= fields.keys() <= _REQUIRED | {"peer_mode"}:
        raise PolicyError("unexpected or missing WAF policy fields")
    modules = fields["expected_modules"]
    if not isinstance(modules, list):
        raise PolicyError("expected WAF modules must be a list")
    return WafPolicy(
        version=fields["version"],
        site=fields["site"],
        route=fields["route"],
        method=fields["method"],
        limit=fields["limit"],
        window_seconds=fields["window_seconds"],
        body_max_bytes=fields["body_max_bytes"],
        artifact_sha256=fields["artifact_sha256"],
        expected_modules=tuple(modules),
        peer_mode=fields.get("peer_mode", "direct"),
    )


def _read_policy(parent: int, name: str) -> bytes | None:
    try:
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not maintenance._trusted_file(named):
        raise PolicyError("untrusted WAF policy file")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(name, flags, dir_fd=parent), "rb") as handle:
        opened = os.fstat(handle.fileno())
        if not os.path.samestat(named, opened) or not maintenance._trusted_file(opened):
            raise PolicyError("untrusted WAF policy file")
        data = handle.read(_MAX_POLICY_BYTES + 1)
        after = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if not os.path.samestat(opened, after) or opened.st_ctime_ns != after.st_ctime_ns:
            raise PolicyError("WAF policy file changed during read")
    return data


def read_policy(path: Path = POLICY_PATH) -> WafPolicy | None:
    """Read bounded JSON from a root-owned, non-writable-by-others file and ancestry."""
    try:
        with maintenance._trusted_parent(path) as parent:
            data = _read_policy(parent, path.name) if parent is not None else None
    except PolicyError:
        raise
    except (OSError, ValueError):
        raise PolicyError("cannot safely read WAF policy") from None
    return None if data is None else _decode(data)


@dataclass(frozen=True, kw_only=True, repr=False)
class WafEvidence:
    """Measurements from a trusted runtime observer, never from policy JSON.

    The observer must verify live provenance and policy identity before setting
    verified; copying expected values or inspecting disk configuration is not verification.
    """

    observed_at: datetime
    policy_fingerprint: str
    artifact_sha256: str
    modules: tuple[str, ...]
    verified: bool = False


def evidence_status(
    policy: WafPolicy | None, evidence: WafEvidence | None, *, now: datetime
) -> WafStatus:
    """Compare recent, policy-bound observations; a match never proves protection."""
    if policy is None or evidence is None:
        return "missing"
    if (
        evidence.verified is not True
        or not _digest(evidence.policy_fingerprint)
        or not _digest(evidence.artifact_sha256)
        or not _modules(evidence.modules)
    ):
        return "unverifiable"
    try:
        observed_at = evidence.observed_at
        if now.utcoffset() is None or observed_at.utcoffset() is None:
            return "unverifiable"
        age = now.astimezone(UTC) - observed_at.astimezone(UTC)
    except (AttributeError, OverflowError, TypeError, ValueError):
        return "unverifiable"
    if age < timedelta(0):
        return "unverifiable"
    if age >= EVIDENCE_MAX_AGE:
        return "stale"
    if (
        evidence.policy_fingerprint != policy.fingerprint
        or evidence.artifact_sha256 != policy.artifact_sha256
        or tuple(sorted(evidence.modules)) != policy.expected_modules
    ):
        return "mismatched"
    return "evidence-match"
