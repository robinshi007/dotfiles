"""Offline tests of GitHub discovery and release attestation policy."""

import json
import os
import stat
import sys
from io import BytesIO
from pathlib import Path
from typing import cast

import pytest

from lhm.core import singbox_artifact as artifacts
from lhm.core import singbox_release as releases
from lhm.core.singbox_release import SingBoxArtifactError, SingBoxRelease

RELEASE = SingBoxRelease("1.15.2", "amd64", 1234, "a" * 64, 123, 456)
API = "https://api.github.com/repos/SagerNet/sing-box/releases"
PREDICATE_VERSIONS = [
    ("https://in-toto.io/attestation/release/v0.1", "releaseId"),
    ("https://in-toto.io/attestation/release/v0.2", "databaseId"),
]


def _asset(release: SingBoxRelease) -> dict[str, object]:
    return {
        "id": release.asset_id,
        "name": release.asset_name,
        "state": "uploaded",
        "size": release.archive_size,
        "digest": f"sha256:{release.archive_sha256}",
        "url": release.asset_url,
        "browser_download_url": release.browser_download_url,
    }


def _metadata() -> tuple[dict[str, object], dict[str, object], list[dict[str, object]]]:
    asset = _asset(RELEASE)
    assets = [asset, _asset(SingBoxRelease(RELEASE.version, "arm64", 99, "b" * 64, 123, 457))]
    release = {
        "id": RELEASE.release_id,
        "tag_name": RELEASE.tag,
        "url": RELEASE.metadata_url,
        "draft": False,
        "prerelease": False,
        "immutable": True,
        "assets": assets,
    }
    return release, asset, assets


def _statement(
    uri: str, id_field: str, release: SingBoxRelease = RELEASE
) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
    predicate: dict[str, object] = {
        "repository": "sagernet/SING-box",
        id_field: str(release.release_id),
        "tag": release.tag,
    }
    subject: dict[str, object] = {
        "name": release.asset_name,
        "digest": {"sha256": release.archive_sha256},
    }
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": uri,
        "predicate": predicate,
        "subject": [
            {"uri": f"pkg:github/SagerNet/sing-box@{release.tag}", "digest": {"sha1": "a" * 40}},
            subject,
        ],
    }
    return statement, predicate, subject


def _proof(statement: dict[str, object]) -> bytes:
    return json.dumps({"verificationResult": {"statement": statement}}).encode()


@pytest.mark.parametrize(
    "version",
    [
        "v1.2.3",
        "1.2",
        "01.2.3",
        "1.02.3",
        "1.2.03",
        "1.2.3-rc.1",
        "1.2.3+build",
        "1.2.3\n",
        "１.2.3",
        "1.2.3 ",
    ],
)
def test_numeric_stable_semver_is_strict(version: str) -> None:
    with pytest.raises(SingBoxArtifactError, match="numeric"):
        releases.version_key(version)


def test_numeric_stable_semver_sorts_components() -> None:
    assert releases.version_key("0.0.0") == (0, 0, 0)
    assert releases.version_key("1.10.0") > releases.version_key("1.9.99")


@pytest.mark.parametrize(("status", "valid"), [(b"200", True), (b"302", False)])
def test_discovery_is_one_bounded_official_request(
    monkeypatch: pytest.MonkeyPatch, status: bytes, valid: bool
) -> None:
    calls: list[list[str]] = []
    metadata, _, _ = _metadata()
    monkeypatch.setattr(releases, "linux_arch", lambda: "amd64")

    def run(command: list[str], **kwargs: object) -> bytes:
        calls.append(command)
        assert kwargs["env"] == {"LC_ALL": "C"}
        assert kwargs["timeout"] == 16
        return json.dumps(metadata).encode() + b"\n" + status

    monkeypatch.setattr(releases, "_run_bounded", run)
    if valid:
        assert releases.discover_latest_stable() == RELEASE
    else:
        with pytest.raises(SingBoxArtifactError, match="HTTP 200"):
            releases.discover_latest_stable()
    assert len(calls) == 1
    command = calls[0]
    assert command[:2] == ["/usr/bin/curl", "-q"]
    assert command[-2:] == ["--url", f"{API}/latest"]
    assert "--location" not in command and "--retry" not in command
    assert command[command.index("--proto") + 1] == "=https"
    assert int(command[command.index("--max-filesize") + 1]) <= 1024**2


@pytest.mark.parametrize("flow", ["discovery", "download"])
@pytest.mark.parametrize(
    ("unsafe_path", "mode", "uid"),
    [
        (Path("/usr"), stat.S_IFLNK | 0o777, 0),
        (Path("/usr/bin"), stat.S_IFDIR | 0o775, 0),
        (Path("/usr/bin"), stat.S_IFDIR | 0o755, 1000),
        (Path("/usr/bin/curl"), stat.S_IFLNK | 0o777, 0),
        (Path("/usr/bin/curl"), stat.S_IFREG | 0o775, 0),
        (Path("/usr/bin/curl"), stat.S_IFREG | 0o755, 1000),
        (Path("/usr/bin/curl"), stat.S_IFREG | 0o644, 0),
    ],
)
def test_rejects_untrusted_curl_before_executing(
    monkeypatch: pytest.MonkeyPatch, flow: str, unsafe_path: Path, mode: int, uid: int
) -> None:
    def lstat(path: Path) -> os.stat_result:
        kind = stat.S_IFREG if path == Path("/usr/bin/curl") else stat.S_IFDIR
        selected_mode, selected_uid = (mode, uid) if path == unsafe_path else (kind | 0o755, 0)
        return os.stat_result((selected_mode, 0, 0, 0, selected_uid, 0, 0, 0, 0, 0))

    def unexpected(*args: object, **kwargs: object) -> None:
        pytest.fail("attempted to run untrusted curl")

    monkeypatch.setattr(Path, "lstat", lstat)
    monkeypatch.setattr(releases, "linux_arch", lambda: "amd64")
    monkeypatch.setattr(releases, "_run_bounded", unexpected)
    monkeypatch.setattr(artifacts.subprocess, "Popen", unexpected)
    with pytest.raises(SingBoxArtifactError, match="curl.*not root-trusted"):
        if flow == "discovery":
            releases.discover_latest_stable()
        else:
            artifacts._download(RELEASE, BytesIO())


@pytest.mark.parametrize(
    ("target", "key", "value"),
    [
        ("release", "tag_name", "1.15.2"),
        ("release", "tag_name", "v1.15.2-alpha"),
        ("release", "draft", 0),
        ("release", "prerelease", True),
        ("release", "immutable", False),
        ("release", "id", True),
        ("release", "url", "https://example.org/releases/123"),
        ("asset", "id", "456"),
        ("asset", "id", 457),
        ("asset", "id", 0),
        ("asset", "name", RELEASE.asset_name.removesuffix(".tar.gz") + "-glibc.tar.gz"),
        ("asset", "size", True),
        ("asset", "size", 0),
        ("asset", "size", 1 << 30),
        ("asset", "digest", None),
        ("asset", "digest", f"sha1:{'a' * 40}"),
        ("asset", "digest", f"sha256:{'g' * 64}"),
        ("asset", "state", "new"),
        ("asset", "url", f"{API}/assets/999"),
        ("asset", "browser_download_url", "http://example.org/archive"),
    ],
)
def test_rejects_invalid_release_metadata(target: str, key: str, value: object) -> None:
    release, asset, _ = _metadata()
    (release if target == "release" else asset)[key] = value
    with pytest.raises(SingBoxArtifactError, match="invalid GitHub latest stable"):
        releases._parse_release(json.dumps(release).encode(), "amd64")


def test_rejects_duplicate_platform_assets_or_json_fields() -> None:
    metadata, asset, assets = _metadata()
    assets.append(asset | {"id": 458})
    with pytest.raises(SingBoxArtifactError):
        releases._parse_release(json.dumps(metadata).encode(), "amd64")
    assets.pop()
    raw = json.dumps(metadata)
    with pytest.raises(SingBoxArtifactError):
        releases._parse_release(
            raw.replace('"draft": false', '"draft": true, "draft": false').encode(), "amd64"
        )
    assert releases._parse_release(raw.encode(), "arm64").asset_id == 457


@pytest.mark.parametrize(("uri", "id_field"), PREDICATE_VERSIONS)
def test_verified_statement_allows_unnamed_tag_subject(uri: str, id_field: str) -> None:
    statement, _, _ = _statement(uri, id_field)
    releases._verify_statement(_proof(statement), RELEASE)


def test_verified_statement_accepts_observed_v02_release_identity() -> None:
    release = SingBoxRelease(
        "1.14.6",
        "amd64",
        31993729,
        "273e16c1c7881bee94d71e2e38f5bbb5e14971995fd8dd4e145394bf6d23311b",
        460843657,
        801232137,
    )
    statement, _, _ = _statement(*PREDICATE_VERSIONS[1], release)
    releases._verify_statement(_proof(statement), release)


@pytest.mark.parametrize(("uri", "id_field"), PREDICATE_VERSIONS)
@pytest.mark.parametrize(
    ("target", "key", "value"),
    [
        ("statement", "_type", "unsupported"),
        ("statement", "predicateType", "https://slsa.dev/provenance/v1"),
        ("statement", "predicateType", "https://in-toto.io/attestation/release/v0.3"),
        ("statement", "predicateType", "release/v0.2"),
        ("statement", "predicateType", ["https://in-toto.io/attestation/release/v0.2"]),
        ("predicate", "repository", "other/sing-box"),
        ("predicate", "tag", "v1.15.1"),
        ("subject", "name", "other.tar.gz"),
        ("subject", "digest", {"sha256": "b" * 64}),
    ],
)
def test_verified_statement_must_bind_exact_release_and_asset(
    uri: str, id_field: str, target: str, key: str, value: object
) -> None:
    statement, predicate, subject = _statement(uri, id_field)
    {"statement": statement, "predicate": predicate, "subject": subject}[target][key] = value
    with pytest.raises(SingBoxArtifactError, match="mismatched"):
        releases._verify_statement(_proof(statement), RELEASE)


@pytest.mark.parametrize(("uri", "id_field"), PREDICATE_VERSIONS)
@pytest.mark.parametrize("wrong_id", ["124", "0123", 123, True, None])
def test_verified_statement_rejects_wrong_id_even_with_other_field(
    uri: str, id_field: str, wrong_id: object
) -> None:
    statement, predicate, _ = _statement(uri, id_field)
    predicate[id_field] = wrong_id
    other_field = "databaseId" if id_field == "releaseId" else "releaseId"
    predicate[other_field] = str(RELEASE.release_id)
    with pytest.raises(SingBoxArtifactError, match="mismatched"):
        releases._verify_statement(_proof(statement), RELEASE)
    del predicate[id_field]
    with pytest.raises(SingBoxArtifactError, match="mismatched"):
        releases._verify_statement(_proof(statement), RELEASE)


@pytest.mark.parametrize(("uri", "id_field"), PREDICATE_VERSIONS)
def test_verified_statement_rejects_duplicate_named_asset(uri: str, id_field: str) -> None:
    statement, _, subject = _statement(uri, id_field)
    statement["subject"] = [subject, subject | {"digest": {"sha256": "b" * 64}}]
    with pytest.raises(SingBoxArtifactError, match="mismatched"):
        releases._verify_statement(_proof(statement), RELEASE)


@pytest.mark.parametrize(
    "output",
    [
        b"verification succeeded",
        b"[]",
        b'{"attestation":{}}',
        b'{"verificationResult":{"statement":null}}',
    ],
)
def test_unstructured_or_unverified_outputs_are_not_proof(output: bytes) -> None:
    with pytest.raises(SingBoxArtifactError, match="unsupported"):
        releases._verify_statement(output, RELEASE)


def test_verifier_uses_exact_command_and_isolated_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    verifier = Path("/usr/bin/gh")
    archive = tmp_path / RELEASE.asset_name
    monkeypatch.setattr(releases, "_trusted_gh", lambda: verifier)
    monkeypatch.setenv("GH_TOKEN", "fake-token")
    for name in ("GH_DEBUG", "GH_REPO", "GITHUB_TOKEN", "HTTPS_PROXY", "GH_CONFIG_DIR"):
        monkeypatch.setenv(name, "do-not-inherit")
    calls: list[list[str]] = []

    def run(command: list[str], **kwargs: object) -> bytes:
        calls.append(command)
        env = cast(dict[str, str], kwargs["env"])
        home = Path(env["HOME"])
        assert kwargs["timeout"] == 60
        assert kwargs["cwd"] == home
        assert home.parent == tmp_path and home.is_dir() and not list(home.iterdir())
        assert env["GH_HOST"] == "github.com"
        assert env["GH_CONFIG_DIR"] == env["XDG_DATA_HOME"] == str(home)
        assert env["GH_PROMPT_DISABLED"] == env["GH_NO_UPDATE_NOTIFIER"] == "1"
        assert env["GH_TOKEN"] == "fake-token"
        assert not env.keys() & {"GH_DEBUG", "GH_REPO", "GITHUB_TOKEN", "HTTPS_PROXY"}
        return _proof(_statement(*PREDICATE_VERSIONS[1])[0])

    monkeypatch.setattr(releases, "_run_bounded", run)
    releases.verify_release_asset(RELEASE, archive)
    assert calls == [
        [
            str(verifier),
            "release",
            "verify-asset",
            RELEASE.tag,
            str(archive),
            "-R",
            "SagerNet/sing-box",
            "--format",
            "json",
        ]
    ]
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    ("unsafe_path", "mode", "uid"),
    [
        (Path("/usr/bin"), stat.S_IFDIR | 0o775, 0),
        (Path("/usr/bin/gh"), stat.S_IFLNK | 0o777, 0),
        (Path("/usr/bin/gh"), stat.S_IFREG | 0o755, 1000),
        (Path("/usr/bin/gh"), stat.S_IFREG | 0o644, 0),
    ],
)
def test_verifier_rejects_untrusted_executable_or_ancestor(
    monkeypatch: pytest.MonkeyPatch, unsafe_path: Path, mode: int, uid: int
) -> None:
    def lstat(path: Path) -> os.stat_result:
        kind = stat.S_IFREG if path == Path("/usr/bin/gh") else stat.S_IFDIR
        selected_mode, selected_uid = (mode, uid) if path == unsafe_path else (kind | 0o755, 0)
        return os.stat_result((selected_mode, 0, 0, 0, selected_uid, 0, 0, 0, 0, 0))

    monkeypatch.setattr(Path, "lstat", lstat)
    with pytest.raises(SingBoxArtifactError, match="not root-trusted"):
        releases._trusted_gh()


@pytest.mark.parametrize(
    ("script", "reason"),
    [
        ("print('x' * 64)", "oversized output"),
        ("import sys; sys.exit(1)", "failed"),
        ("import time; time.sleep(60)", "timed out"),
    ],
)
def test_subprocess_rejects_oversized_failed_or_stalled_output(
    monkeypatch: pytest.MonkeyPatch, script: str, reason: str
) -> None:
    monkeypatch.setattr(releases, "_MAX_JSON_BYTES", 32)
    with pytest.raises(SingBoxArtifactError, match=reason):
        releases._run_bounded([sys.executable, "-c", script], purpose="fake", timeout=1, env={})
