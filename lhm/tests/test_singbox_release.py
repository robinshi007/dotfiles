"""Offline tests of GitHub discovery and release attestation policy."""

import errno
import grp
import json
import os
import pwd
import stat
import subprocess
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from typing import cast
from unittest.mock import MagicMock

import pytest

from lhm.core import fs_trust
from lhm.core import singbox_artifact as artifacts
from lhm.core import singbox_release as releases
from lhm.core.runner import Runner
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


def _unsafe_entry(monkeypatch: pytest.MonkeyPatch, path: Path, mode: int, uid: int) -> None:
    unsafe = os.stat_result((mode, 0, 0, 0, uid, 0, 0, 0, 0, 0))

    def named(name: str, *, dir_fd: int, follow_symlinks: bool) -> os.stat_result:
        if name == path.name:
            return unsafe
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    def opened(fd: int) -> os.stat_result:
        if os.readlink(f"/proc/self/fd/{fd}") == str(path):
            return unsafe
        return os.fstat(fd)

    fake = SimpleNamespace(**vars(os))
    fake.stat = named
    fake.fstat = opened
    monkeypatch.setattr(fs_trust, "os", fake)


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
        (Path("/usr/bin/curl"), stat.S_IFREG | 0o4755, 0),
        (Path("/usr/bin/curl"), stat.S_IFREG | 0o2755, 0),
    ],
)
def test_rejects_untrusted_curl_before_executing(
    monkeypatch: pytest.MonkeyPatch, flow: str, unsafe_path: Path, mode: int, uid: int
) -> None:
    def unexpected(*args: object, **kwargs: object) -> None:
        pytest.fail("attempted to run untrusted curl")

    _unsafe_entry(monkeypatch, unsafe_path, mode, uid)
    monkeypatch.setattr(releases, "linux_arch", lambda: "amd64")
    monkeypatch.setattr(releases, "_run_bounded", unexpected)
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


@pytest.mark.parametrize("failure", [None, KeyboardInterrupt, SingBoxArtifactError])
def test_verifier_uses_exact_command_and_isolated_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, failure: type[BaseException] | None
) -> None:
    verifier = Path("/usr/bin/gh")
    archive = tmp_path / "private" / RELEASE.asset_name
    archive.parent.mkdir(mode=0o700)
    archive.write_bytes(b"archive")
    owners: dict[Path, tuple[int, int]] = {}
    sentinel = archive.parent / "sentinel"
    sentinel.write_bytes(b"untouched")
    caches: set[Path] = set()

    def chown(path: Path, uid: int, gid: int) -> None:
        if path.name == "cache":
            assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
            assert stat.S_IMODE(path.stat().st_mode) == 0o700
        owners[path] = (uid, gid)

    monkeypatch.setattr(os, "chown", chown)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(releases, "_fetch_identity", lambda: (901, 902))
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
        copy = Path(command[4])
        assert copy.parent == home.parent and copy.parent.parent == tmp_path
        assert copy.name == archive.name and copy.read_bytes() == archive.read_bytes()
        assert not copy.samefile(archive)
        assert stat.S_IMODE(copy.stat().st_mode) == 0o440
        assert stat.S_IMODE(copy.parent.stat().st_mode) == 0o710
        assert stat.S_IMODE(home.stat().st_mode) == 0o750 and not list(home.iterdir())
        cache = Path(env["XDG_CACHE_HOME"])
        assert cache == home.parent / "cache" and cache not in caches
        caches.add(cache)
        assert stat.S_IMODE(cache.stat().st_mode) == 0o700 and not list(cache.iterdir())
        assert owners == {home: (0, 902), copy: (0, 902), copy.parent: (0, 902), cache: (901, 902)}
        (cache / "entry").write_bytes(b"cached")
        (cache / "external").symlink_to(sentinel.parent, target_is_directory=True)
        assert kwargs["identity"] == (901, 902)
        assert env["GH_HOST"] == "github.com"
        assert env["GH_CONFIG_DIR"] == env["XDG_DATA_HOME"] == str(home)
        assert env["XDG_CONFIG_HOME"] == str(home)
        assert env["GH_PROMPT_DISABLED"] == env["GH_NO_UPDATE_NOTIFIER"] == "1"
        assert "GH_TOKEN" not in env
        assert not env.keys() & {"GH_DEBUG", "GH_REPO", "GITHUB_TOKEN", "HTTPS_PROXY"}
        if failure:
            raise failure
        return _proof(_statement(*PREDICATE_VERSIONS[1])[0])

    monkeypatch.setattr(releases, "_run_bounded", run)
    if failure:
        with pytest.raises(failure):
            releases.verify_release_asset(RELEASE, archive)
    else:
        releases.verify_release_asset(RELEASE, archive)
    assert calls == [
        [
            str(verifier),
            "release",
            "verify-asset",
            RELEASE.tag,
            calls[0][4],
            "-R",
            "SagerNet/sing-box",
            "--format",
            "json",
        ]
    ]
    assert list(tmp_path.iterdir()) == [archive.parent]
    if not failure:
        owners.clear()
        releases.verify_release_asset(RELEASE, archive)
        assert len(caches) == 2
        assert list(tmp_path.iterdir()) == [archive.parent]
    assert sentinel.read_bytes() == b"untouched"
    assert archive.read_bytes() == b"archive"


@pytest.mark.parametrize(
    ("unsafe_path", "mode", "uid"),
    [
        (Path("/usr/bin"), stat.S_IFDIR | 0o775, 0),
        (Path("/usr/bin/gh"), stat.S_IFLNK | 0o777, 0),
        (Path("/usr/bin/gh"), stat.S_IFREG | 0o755, 1000),
        (Path("/usr/bin/gh"), stat.S_IFREG | 0o644, 0),
        (Path("/usr/bin/gh"), stat.S_IFREG | 0o4755, 0),
    ],
)
def test_verifier_rejects_untrusted_executable_or_ancestor(
    monkeypatch: pytest.MonkeyPatch, unsafe_path: Path, mode: int, uid: int
) -> None:
    _unsafe_entry(monkeypatch, unsafe_path, mode, uid)
    with pytest.raises(SingBoxArtifactError, match="not root-trusted"):
        releases._trusted_gh()


@pytest.mark.parametrize("error", [None, errno.EPERM, errno.ENOTSUP])
def test_reject_capabilities_or_unknown(monkeypatch: pytest.MonkeyPatch, error: int | None) -> None:
    def getxattr(fd: int, name: str) -> bytes:
        assert name == "security.capability" and stat.S_ISREG(os.fstat(fd).st_mode)
        if error:
            raise OSError(error, "unknown")
        return b"caps"

    monkeypatch.setattr(os, "getxattr", getxattr)
    with pytest.raises(SingBoxArtifactError):
        releases.trusted_curl()
    with pytest.raises(SingBoxArtifactError):
        releases._trusted_executable(Path("curl"), "curl")


@pytest.fixture
def apt_nss(monkeypatch: pytest.MonkeyPatch) -> None:
    user = pwd.struct_passwd(("_apt", "", 42, 65534, "", "/nonexistent", "/usr/sbin/nologin"))
    group = grp.struct_group(("nogroup", "", 65534, []))

    def lookup(name: str) -> pwd.struct_passwd:
        assert name == "_apt"
        return user

    monkeypatch.setattr(pwd, "getpwnam", lookup)
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: {42: user}[uid])
    monkeypatch.setattr(pwd, "getpwall", lambda: [user])
    monkeypatch.setattr(grp, "getgrgid", lambda gid: {65534: group}[gid])
    monkeypatch.setattr(grp, "getgrnam", lambda name: {"nogroup": group}[name])
    monkeypatch.setattr(grp, "getgrall", lambda: [group])


@pytest.mark.parametrize(
    ("uid", "gid", "shell", "name", "shared"),
    [
        (0, 902, "/usr/sbin/nologin", "_apt", ""),
        (901, 0, "/usr/sbin/nologin", "_apt", ""),
        (-1, 902, "/usr/sbin/nologin", "_apt", ""),
        (901, -1, "/usr/sbin/nologin", "_apt", ""),
        (1000, 902, "/usr/sbin/nologin", "_apt", ""),
        (901, 902, "/bin/bash", "_apt", ""),
        (901, 27, "/usr/sbin/nologin", "sudo", ""),
        (901, 27, "/usr/sbin/nologin", "_apt", ""),
        (901, 902, "/usr/sbin/nologin", "sandbox", ""),
        (901, 902, "/usr/sbin/nologin", "nogroup", ""),
        (901, 65534, "/usr/sbin/nologin", "_apt", ""),
        (901, 902, "/usr/sbin/nologin", "_apt", "member"),
        (901, 902, "/usr/sbin/nologin", "_apt", "primary"),
    ],
)
def test_no_root_fallback(
    monkeypatch: pytest.MonkeyPatch, uid: int, gid: int, shell: str, name: str, shared: str
) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    user = pwd.struct_passwd(("_apt", "", uid, gid, "", "", shell))
    group = grp.struct_group((name, "", gid, ["other"] if shared == "member" else []))
    users = [user]
    if shared == "primary":
        users.append(pwd.struct_passwd(("other", "", 905, gid, "", "", shell)))
    monkeypatch.setattr(pwd, "getpwnam", lambda name: user)
    monkeypatch.setattr(pwd, "getpwuid", lambda key: user)
    monkeypatch.setattr(pwd, "getpwall", lambda: users)
    monkeypatch.setattr(grp, "getgrnam", lambda name: group)
    monkeypatch.setattr(grp, "getgrgid", lambda key: group)
    monkeypatch.setattr(grp, "getgrall", lambda: [group])
    runner = Runner(stream_fn=lambda _: pytest.fail("launched"))
    with pytest.raises(SingBoxArtifactError):
        releases.discover_latest_stable(runner=runner)


@pytest.mark.parametrize("collision", ["uid", "user", "gid", "group", "reverse", "forward"])
def test_apt_nss_identity_conflicts(
    monkeypatch: pytest.MonkeyPatch, apt_nss: None, collision: str
) -> None:
    users = pwd.getpwall()
    groups = grp.getgrall()
    alias = pwd.struct_passwd(("other", "", 42, 65534, "", "", "/usr/sbin/nologin"))
    conflict = grp.struct_group(("nogroup", "", 111, []))
    if collision == "reverse":
        monkeypatch.setattr(pwd, "getpwuid", lambda uid: alias)
    elif collision == "forward":
        monkeypatch.setattr(grp, "getgrnam", lambda name: conflict)
    elif collision in {"uid", "user"}:
        users.append(
            alias if collision == "uid" else pwd.struct_passwd(("_apt", "", 99, 1, "", "", ""))
        )
    else:
        groups.append(
            conflict if collision == "group" else grp.struct_group(("other", "", 65534, []))
        )
    monkeypatch.setattr(pwd, "getpwall", lambda: users)
    monkeypatch.setattr(grp, "getgrall", lambda: groups)
    with pytest.raises(SingBoxArtifactError, match="_apt"):
        releases._fetch_identity()


@pytest.mark.parametrize("failure", ["missing account", "drop failed", "auth required"])
def test_anonymous_verifier_never_retries(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, failure: str, apt_nss: None
) -> None:
    archive = tmp_path / "staging" / RELEASE.asset_name
    archive.parent.mkdir()
    archive.write_bytes(b"archive")
    monkeypatch.setattr(releases, "_trusted_gh", lambda: Path("/usr/bin/gh"))
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "chown", lambda *_: None)
    monkeypatch.setenv("GH_TOKEN", "do-not-inherit")
    monkeypatch.setenv("GITHUB_TOKEN", "do-not-inherit")

    if failure == "missing account":
        monkeypatch.setattr(pwd, "getpwnam", MagicMock(side_effect=KeyError))
    stream = MagicMock(return_value=subprocess.CompletedProcess([], 1, b"", b"do-not-expose"))
    if failure == "drop failed":
        stream.side_effect = PermissionError("do-not-expose")
    expected = "_apt" if failure == "missing account" else "anonymous only; authentication"
    with pytest.raises(SingBoxArtifactError, match=expected) as error:
        releases.verify_release_asset(RELEASE, archive, runner=Runner(stream_fn=stream))
    assert "do-not-" not in str(error.value)
    assert list(tmp_path.iterdir()) == [archive.parent]
    if failure == "missing account":
        stream.assert_not_called()
    else:
        stream.assert_called_once()
        opts = stream.call_args.args[0]
        assert opts.uid == 42 and opts.gid == 65534
        assert opts.groups == () and opts.umask == 0o077
        assert opts.timeout == 60 and opts.cwd == Path(opts.env["HOME"])
        assert not {"GH_TOKEN", "GITHUB_TOKEN"} & opts.env.keys()


@pytest.mark.parametrize("reason", ["oversized output", "failed", "timed out", "interrupt"])
def test_subprocess_rejects_oversized_failed_or_stalled_output(
    monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(releases, "_fetch_identity", lambda: (901, 902))
    monkeypatch.setattr(releases, "_MAX_JSON_BYTES", 32)
    output = b"\xff" * 33 if reason == "oversized output" else b"x"
    stream = MagicMock(return_value=subprocess.CompletedProcess([], 1, output, b""))
    runner = Runner(stream_fn=stream)
    if reason == "timed out":
        stream.side_effect = subprocess.TimeoutExpired([], 16)
    if reason == "interrupt":
        stream.side_effect = KeyboardInterrupt
        with pytest.raises(KeyboardInterrupt):
            releases.discover_latest_stable(runner=runner)
    else:
        with pytest.raises(SingBoxArtifactError, match=reason):
            releases.discover_latest_stable(runner=runner)
    opts = stream.call_args.args[0]
    assert (opts.uid, opts.gid, opts.groups, opts.umask) == (901, 902, (), 63)
    assert opts.env == {"LC_ALL": "C"} and opts.timeout == 16
    assert opts.max_stdout == 32 and opts.stdin is None


@pytest.fixture
def unprivileged_sleep() -> Path:
    if 0 in (os.getuid(), os.geteuid(), os.getgid(), os.getegid(), *os.getgroups()):
        pytest.skip("requires an unprivileged test runner")
    return releases._trusted_executable(Path("/usr/bin/sleep"), "sleep")


def test_real_child_timeout(unprivileged_sleep: Path) -> None:
    with pytest.raises(SingBoxArtifactError, match="timed out"):
        releases._run_bounded([str(unprivileged_sleep), "10"], purpose="sleep", timeout=1, env={})
