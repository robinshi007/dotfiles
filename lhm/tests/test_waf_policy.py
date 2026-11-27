import json
import os
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from lhm.core import maintenance, waf_policy
from lhm.core.waf_policy import PolicyError, WafEvidence, WafPolicy, evidence_status, read_policy

_FIELDS: dict[str, object] = {
    "version": 1,
    "site": "example.com",
    "route": "/api/Login",
    "method": "POST",
    "limit": 12,
    "window_seconds": 60,
    "body_max_bytes": 4096,
    "artifact_sha256": "a" * 64,
    "expected_modules": ["http.handlers.rate_limit", "http.handlers.crowdsec", "http"],
}
_JSON = json.dumps(_FIELDS).encode()
_NOW = datetime(2026, 11, 25, tzinfo=UTC)


@pytest.fixture
def policy_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(maintenance, "_ROOT_UID", os.geteuid())
    monkeypatch.setattr(
        maintenance, "_open_root", lambda: os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    )
    (tmp_path / "etc").mkdir(mode=0o755)
    (tmp_path / "etc/lhm").mkdir(mode=0o755)
    return tmp_path / "etc/lhm/waf.json"


def _write_policy(path: Path, data: bytes = _JSON) -> None:
    path.write_bytes(data)
    path.chmod(0o644)


@pytest.fixture
def policy(policy_path: Path) -> WafPolicy:
    _write_policy(policy_path)
    result = read_policy()
    assert result is not None
    return result


@pytest.fixture
def evidence(policy: WafPolicy) -> WafEvidence:
    return WafEvidence(
        observed_at=_NOW,
        artifact_sha256=policy.artifact_sha256,
        policy_fingerprint=policy.fingerprint,
        modules=tuple(reversed(policy.expected_modules)),
        verified=True,
    )


def test_reads_v1_with_fixed_listener_addresses_and_direct_socket_default(
    policy: WafPolicy,
) -> None:
    assert policy.peer_mode == "direct"
    assert (policy.limit, policy.window_seconds, policy.body_max_bytes) == (12, 60, 4096)
    assert policy.artifact_sha256 == "a" * 64
    assert policy.expected_modules == ("http", "http.handlers.crowdsec", "http.handlers.rate_limit")
    assert waf_policy.APPSEC_ADDRESS == "127.0.0.1:7422"
    assert waf_policy.LAPI_ADDRESS == "127.0.0.1:8081"


@pytest.mark.parametrize(
    ("site", "path", "method", "matched"),
    [
        ("example.com", "/api/Login", "POST", True),
        ("other.example.com", "/api/Login", "POST", False),
        ("example.com", "/api/Login", "GET", False),
        ("example.com", "/api/Login", "post", False),
        ("example.com", "/api/login", "POST", False),
        ("example.com", "/api/Login/", "POST", False),
        ("example.com", "/api/%4Cogin", "POST", False),
        ("example.com", "/api/Login/more", "POST", False),
    ],
)
def test_route_is_exact(
    policy: WafPolicy, site: str, path: str, method: str, matched: bool
) -> None:
    assert policy.matches(site=site, path=path, method=method) is matched


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("version", 2),
        ("version", True),
        ("site", "*.example.com"),
        ("site", "https://example.com"),
        ("site", "127.0.0.1"),
        ("site", "127.1"),
        ("site", "0177.0.0.1"),
        ("site", "127.0x1"),
        ("site", "0177.0x1"),
        ("site", "0x7f.0x1"),
        ("site", "127.00.0x1"),
        ("site", "0x7f000001"),
        ("site", ["example.com", "other.example.com"]),
        ("route", "api/Login"),
        ("route", "/api/*"),
        ("route", "/api/Login?hello"),
        ("route", "/api//Login"),
        ("route", "/api/../Login"),
        ("route", "/api/%4Cogin"),
        ("method", ["GET", "POST"]),
        ("method", "post"),
        ("method", "*"),
        ("peer_mode", "proxy"),
        ("peer_mode", None),
        ("trusted_proxies", ["127.0.0.1"]),
        ("appsec_address", "0.0.0.0:7422"),
        ("lapi_address", "127.0.0.1:9000"),
        ("limit", 0),
        ("limit", True),
        ("limit", 2**63),
        ("window_seconds", -1),
        ("window_seconds", 10**10),
        ("window_seconds", 1.0),
        ("body_max_bytes", 0),
        ("body_max_bytes", "4096"),
        ("artifact_sha256", "latest"),
        ("artifact_sha256", "A" * 64),
        ("expected_modules", []),
        ("expected_modules", ["http", "http"]),
        ("expected_modules", ["http.handlers.*"]),
        ("expected_modules", "http.handlers.crowdsec"),
    ],
)
def test_rejects_invalid_and_unsupported_policy_fields(
    policy_path: Path, key: str, value: object
) -> None:
    _write_policy(policy_path, json.dumps({**_FIELDS, key: value}).encode())
    with pytest.raises(PolicyError):
        read_policy()


@pytest.mark.parametrize("site", ["app.0x1", "0x7f.example", "127.0x1.example"])
def test_keeps_dns_hostnames_with_numeric_looking_labels(policy: WafPolicy, site: str) -> None:
    assert replace(policy, site=site).site == site


@pytest.mark.parametrize(
    "data",
    [
        b"{}",
        b'{"version":1,"version":1}',
        b"\xff",
        b" " * 16_385 + _JSON,
        b"[" * 2000 + b"]" * 2000,
        _JSON + b"{}",
    ],
)
def test_refuses_malformed_or_oversized_json(policy_path: Path, data: bytes) -> None:
    _write_policy(policy_path, data)
    with pytest.raises(PolicyError):
        read_policy()


@pytest.mark.parametrize("key", ["version", "artifact_sha256", "expected_modules"])
def test_requires_explicit_version_and_artifact_pins(policy_path: Path, key: str) -> None:
    fields = {name: value for name, value in _FIELDS.items() if name != key}
    _write_policy(policy_path, json.dumps(fields).encode())
    with pytest.raises(PolicyError, match="missing WAF policy fields"):
        read_policy()


def test_rejects_secret_fields_without_echoing_input(policy_path: Path) -> None:
    sentinel = "FAKE-SECRET-DO-NOT-ECHO"
    _write_policy(policy_path, json.dumps({**_FIELDS, "lapi_token": sentinel}).encode())
    with pytest.raises(PolicyError) as exc:
        read_policy()
    assert sentinel not in str(exc.value)
    assert "lapi_token" not in str(exc.value)


def test_no_policy_when_file_or_directory_is_missing(policy_path: Path) -> None:
    assert read_policy() is None
    policy_path.parent.rmdir()
    assert read_policy() is None


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "writable", "writable-parent"])
def test_rejects_unsafe_policy_file(policy_path: Path, kind: str) -> None:
    target = policy_path.with_name("other.json")
    if kind in {"symlink", "hardlink"}:
        _write_policy(target)
        if kind == "symlink":
            policy_path.symlink_to(target.name)
        else:
            policy_path.hardlink_to(target)
    elif kind == "fifo":
        os.mkfifo(policy_path)
    else:
        _write_policy(policy_path)
        target = policy_path.parent if kind == "writable-parent" else policy_path
        target.chmod(0o777 if kind == "writable-parent" else 0o666)
    with pytest.raises(PolicyError):
        read_policy()


def test_rejects_symlink_ancestor(policy_path: Path) -> None:
    etc = policy_path.parent.parent
    etc.rename(etc.with_name("real-etc"))
    etc.symlink_to("real-etc", target_is_directory=True)
    _write_policy(policy_path)
    with pytest.raises(PolicyError):
        read_policy()


def test_explicit_direct_and_module_order_do_not_change_policy(
    policy: WafPolicy, policy_path: Path
) -> None:
    _write_policy(
        policy_path,
        json.dumps(
            {**_FIELDS, "peer_mode": "direct", "expected_modules": policy.expected_modules}
        ).encode(),
    )
    equivalent = read_policy()
    assert equivalent is not None and equivalent.fingerprint == policy.fingerprint


def test_fresh_matching_evidence_is_not_a_claim_of_protection(
    policy: WafPolicy, evidence: WafEvidence
) -> None:
    before_expiry = _NOW + waf_policy.EVIDENCE_MAX_AGE - timedelta(microseconds=1)
    assert evidence_status(policy, evidence, now=before_expiry) == "evidence-match"


def test_missing_and_stale_evidence_fail_closed(policy: WafPolicy, evidence: WafEvidence) -> None:
    assert evidence_status(policy, None, now=_NOW) == "missing"
    assert evidence_status(None, evidence, now=_NOW) == "missing"
    assert evidence_status(policy, evidence, now=_NOW + waf_policy.EVIDENCE_MAX_AGE) == "stale"


def test_evidence_requires_provenance_and_verifiable_time(
    policy: WafPolicy, evidence: WafEvidence
) -> None:
    for invalid in (
        replace(evidence, verified=False),
        replace(evidence, observed_at=_NOW + timedelta(microseconds=1)),
        replace(evidence, observed_at=_NOW.replace(tzinfo=None)),
        replace(evidence, artifact_sha256="fake-secret"),
        replace(evidence, modules=("http", "http")),
    ):
        assert evidence_status(policy, invalid, now=_NOW) == "unverifiable"
    assert evidence_status(policy, evidence, now=_NOW.replace(tzinfo=None)) == "unverifiable"


def test_mismatched_policy_artifact_or_modules_fail_closed(
    policy: WafPolicy, evidence: WafEvidence
) -> None:
    different_policy = replace(policy, limit=policy.limit + 1)
    assert evidence_status(different_policy, evidence, now=_NOW) == "mismatched"
    for invalid in (
        replace(evidence, artifact_sha256="b" * 64),
        replace(evidence, modules=()),
        replace(evidence, modules=(*evidence.modules, "http.handlers.other")),
    ):
        assert evidence_status(policy, invalid, now=_NOW) == "mismatched"
