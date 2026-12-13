"""Offline verification and extraction tests for sing-box acquisition."""

import grp
import gzip
import hashlib
import json
import os
import pwd
import stat
import struct
import subprocess
import tarfile
from collections.abc import Buffer
from dataclasses import replace
from io import BytesIO
from pathlib import Path

import pytest

from lhm.core import singbox_artifact as artifacts
from lhm.core import singbox_release as releases
from lhm.core.mutations import mutation_mode
from lhm.core.runner import Runner
from lhm.core.runner_process import StreamRequest
from lhm.core.singbox_artifact import SingBoxArtifactError, SingBoxRelease

RELEASE = SingBoxRelease("1.2.3", "amd64", 0, "")
MEMBER = RELEASE.member_name


def _elf(machine: int = 62) -> bytes:
    ident = b"\x7fELF\x02\x01\x01".ljust(16, b"\0")
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, machine, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    return header + bytes(56)


def _entry(
    name: str, data: bytes = b"", kind: bytes = tarfile.REGTYPE
) -> tuple[tarfile.TarInfo, bytes]:
    member = tarfile.TarInfo(name)
    member.type = kind
    member.size = len(data)
    if kind in (tarfile.LNKTYPE, tarfile.SYMTYPE):
        member.linkname = "/etc/passwd"
    return member, data


def _archive(*entries: tuple[tarfile.TarInfo, bytes]) -> bytes:
    stream = BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for member, data in entries:
            archive.addfile(member, BytesIO(data))
    return stream.getvalue()


class Curl:
    """A fake curl subprocess that feeds bytes without network access."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, payload: bytes, *, status: int = 0) -> None:
        self.payload = payload
        self.status = status
        self.command: list[str] = []
        self.runner = Runner(stream_fn=self.start)
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        user = pwd.struct_passwd(("_apt", "", 901, 902, "", "/nonexistent", "/usr/sbin/nologin"))
        group = grp.struct_group(("_apt", "", 902, []))
        monkeypatch.setattr(pwd, "getpwnam", lambda name: {"_apt": user}[name])
        monkeypatch.setattr(pwd, "getpwuid", lambda uid: {901: user}[uid])
        monkeypatch.setattr(pwd, "getpwall", lambda: [user])
        monkeypatch.setattr(grp, "getgrgid", lambda gid: {902: group}[gid])
        monkeypatch.setattr(grp, "getgrnam", lambda name: {"_apt": group}[name])
        monkeypatch.setattr(grp, "getgrall", lambda: [group])

    def start(self, request: StreamRequest) -> subprocess.CompletedProcess[bytes]:
        self.command = request.cmd
        self.request = request
        return subprocess.CompletedProcess(request.cmd, self.status, self.payload, b"")


def _pin(payload: bytes) -> SingBoxRelease:
    return replace(
        RELEASE, archive_size=len(payload), archive_sha256=hashlib.sha256(payload).hexdigest()
    )


@pytest.mark.parametrize(("machine", "arch"), [("x86_64", "amd64"), ("aarch64", "arm64")])
def test_stable_release_matches_linux_architecture(
    monkeypatch: pytest.MonkeyPatch, machine: str, arch: str
) -> None:
    monkeypatch.setattr(releases.platform, "system", lambda: "Linux")
    monkeypatch.setattr(releases.platform, "machine", lambda: machine)
    release = artifacts.stable_release()
    assert release.arch == arch
    assert release.asset_url == (
        f"https://github.com/SagerNet/sing-box/releases/download/v{release.version}/"
        f"sing-box-{release.version}-linux-{arch}.tar.gz"
    )
    assert len(bytes.fromhex(release.archive_sha256)) == 32
    assert release.archive_size > 0


@pytest.mark.parametrize(("system", "machine"), [("Linux", "i686"), ("Darwin", "aarch64")])
def test_unsupported_platform(monkeypatch: pytest.MonkeyPatch, system: str, machine: str) -> None:
    monkeypatch.setattr(releases.platform, "system", lambda: system)
    monkeypatch.setattr(releases.platform, "machine", lambda: machine)
    with pytest.raises(SingBoxArtifactError, match="unsupported"):
        artifacts.stable_release()


def test_acquire_stages_only_verified_binary_and_provenance(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    binary = _elf()
    directory = MEMBER.split("/")[0]
    payload = _archive(
        _entry(directory + "/", kind=tarfile.DIRTYPE),
        _entry(MEMBER, binary),
        _entry(directory + "/libcronet.so", b"not extracted"),
    )
    release = _pin(payload)
    curl = Curl(monkeypatch, payload)
    monkeypatch.setattr(artifacts, "stable_release", lambda: release)
    monkeypatch.setattr(artifacts, "_staging_parent", lambda: tmp_path)

    with artifacts.acquire_singbox(runner=curl.runner) as artifact:
        path = artifact.binary_path
        assert path.read_bytes() == binary
        assert stat.S_IMODE(path.stat().st_mode) == 0o500
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
        assert list(path.parent.iterdir()) == [path]
        assert json.loads(artifact.manifest.to_json()) == {
            "version": release.version,
            "arch": release.arch,
            "asset_url": release.asset_url,
            "metadata_url": release.metadata_url,
            "archive_size": release.archive_size,
            "archive_sha256": release.archive_sha256,
            "binary_sha256": hashlib.sha256(binary).hexdigest(),
            "release_id": None,
            "asset_id": None,
            "verification": "pinned-sha256",
        }
    assert list(tmp_path.iterdir()) == []
    assert curl.command[:2] == ["/usr/bin/curl", "-q"]
    assert curl.command[-2:] == ["--url", release.asset_url]
    for flag, value in (
        ("--proto", "=https"),
        ("--proto-redir", "=https"),
        ("--max-redirs", "2"),
        ("--connect-timeout", "10"),
        ("--max-time", "90"),
    ):
        assert curl.command[curl.command.index(flag) + 1] == value
    request = curl.request
    assert request.env == {"LC_ALL": "C"}
    assert request.uid == 901 and request.gid == 902
    assert request.groups == () and request.umask == 0o077
    assert request.stdin is None and request.cwd == Path("/")
    assert request.timeout == 95 and request.max_stdout == len(payload)


@pytest.mark.parametrize("short", [True, False])
def test_download_sink_failure_is_not_launch_failure(
    monkeypatch: pytest.MonkeyPatch, short: bool
) -> None:
    curl = Curl(monkeypatch, b"abc")

    class FullDisk(BytesIO):
        def write(self, data: Buffer, /) -> int:
            if short:
                return 1
            raise OSError("disk full")

    with pytest.raises(SingBoxArtifactError, match="write.*archive"):
        artifacts._download(_pin(b"abc"), FullDisk(), runner=curl.runner)


@pytest.mark.parametrize("proof_ok", [True, False])
def test_explicit_release_must_prove_archive_before_extraction(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, proof_ok: bool
) -> None:
    binary = _elf()
    payload = _archive(_entry(MEMBER, binary))
    release = replace(_pin(payload), release_id=123, asset_id=456)
    curl = Curl(monkeypatch, payload)
    monkeypatch.setattr(artifacts, "_staging_parent", lambda: tmp_path)
    monkeypatch.setattr(releases, "linux_arch", lambda: "amd64")
    monkeypatch.setattr(artifacts, "stable_release", lambda: pytest.fail("fell back to pin"))
    monkeypatch.setattr(
        artifacts, "discover_latest_stable", lambda: pytest.fail("rediscovered the release")
    )

    def verify(candidate: SingBoxRelease, archive: Path, *, runner: Runner) -> None:
        assert runner is curl.runner
        assert candidate is release
        assert archive.name == release.asset_name
        assert archive.read_bytes() == payload
        assert not (archive.parent / "sing-box").exists()
        if not proof_ok:
            raise SingBoxArtifactError("proof unavailable")

    monkeypatch.setattr(artifacts, "verify_release_asset", verify)
    if proof_ok:
        with artifacts.acquire_singbox(release, runner=curl.runner) as artifact:
            assert artifact.binary_path.read_bytes() == binary
            assert list(artifact.binary_path.parent.iterdir()) == [artifact.binary_path]
            assert artifact.manifest.release_id == 123
            assert artifact.manifest.asset_id == 456
            assert artifact.manifest.verification == "github-immutable-release"
    else:
        with pytest.raises(SingBoxArtifactError, match="proof unavailable"):
            with artifacts.acquire_singbox(release, runner=curl.runner):
                pytest.fail("exposed an archive without a proof")
    assert curl.command[-4:] == [
        "--header",
        "Accept: application/octet-stream",
        "--url",
        "https://api.github.com/repos/SagerNet/sing-box/releases/assets/456",
    ]
    assert list(tmp_path.iterdir()) == []


def test_explicit_pin_cannot_bypass_release_verification(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(artifacts, "_download", lambda *_: pytest.fail("unexpected download"))
    with (
        pytest.raises(SingBoxArtifactError, match="missing immutable"),
        artifacts.acquire_singbox(_pin(b"archive")),
    ):
        pytest.fail("accepted an explicit release without immutable identity")


@pytest.mark.parametrize(
    ("payload", "status", "message"),
    [
        (b"bad", 0, "pinned size and SHA-256"),
        (b"ab", 0, "pinned size and SHA-256"),
        (b"abcd", 0, "exceeds its pinned size"),
        (b"abc", 28, "curl status 28"),
    ],
)
def test_download_fails_before_any_extraction(
    monkeypatch: pytest.MonkeyPatch, payload: bytes, status: int, message: str, tmp_path: Path
) -> None:
    curl = Curl(monkeypatch, payload, status=status)
    monkeypatch.setattr(artifacts, "stable_release", lambda: _pin(b"abc"))
    monkeypatch.setattr(artifacts, "_staging_parent", lambda: tmp_path)
    with (
        pytest.raises(SingBoxArtifactError, match=message),
        artifacts.acquire_singbox(runner=curl.runner),
    ):
        pytest.fail("exposed an unverified artifact")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("../sing-box", tarfile.REGTYPE),
        (f"{MEMBER}/../../sing-box", tarfile.REGTYPE),
        (f"/{MEMBER}", tarfile.REGTYPE),
        (MEMBER, tarfile.SYMTYPE),
        (MEMBER, tarfile.LNKTYPE),
        (MEMBER, tarfile.FIFOTYPE),
    ],
)
def test_unsafe_tar_member_is_rejected(tmp_path: Path, name: str, kind: bytes) -> None:
    archive = BytesIO(_archive(_entry(name, kind=kind)))
    with pytest.raises(SingBoxArtifactError, match="unsafe member"):
        artifacts._extract(archive, RELEASE, tmp_path / "sing-box")
    assert list(tmp_path.iterdir()) == []


def test_duplicate_executable_is_rejected_even_after_a_valid_entry(tmp_path: Path) -> None:
    archive = BytesIO(_archive(_entry(MEMBER, _elf()), _entry(MEMBER, _elf())))
    with pytest.raises(SingBoxArtifactError, match="ambiguous executable"):
        artifacts._extract(archive, RELEASE, tmp_path / "sing-box")


@pytest.mark.parametrize(
    ("limit", "match"),
    [
        ("_MAX_TAR_BYTES", "decompressed size limit"),
        ("_CHUNK_SIZE", "oversized sing-box tar read"),
    ],
)
def test_rejects_oversized_pax_before_reading_metadata(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, limit: str, match: str
) -> None:
    member, binary = _entry(MEMBER, _elf())
    member.pax_headers = {"comment": "benign metadata " * 80}
    archive = _archive((member, binary))
    assert artifacts._extract(BytesIO(archive), RELEASE, tmp_path / "baseline")
    monkeypatch.setattr(artifacts, limit, 2 * tarfile.BLOCKSIZE)
    read1 = gzip.GzipFile.read1
    bytes_read = 0

    def track_read(stream: gzip.GzipFile, size: int = -1) -> bytes:
        nonlocal bytes_read
        data = read1(stream, size)
        bytes_read += len(data)
        return data

    monkeypatch.setattr(gzip.GzipFile, "read1", track_read)
    target = tmp_path / "sing-box"
    with pytest.raises(SingBoxArtifactError, match=match):
        artifacts._extract(BytesIO(archive), RELEASE, target)
    assert bytes_read == tarfile.BLOCKSIZE
    assert not target.exists()


def test_decompressed_limit_includes_trailing_gzip_data(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    payload = _archive(_entry(MEMBER, _elf()))
    monkeypatch.setattr(artifacts, "_MAX_TAR_BYTES", len(gzip.decompress(payload)))
    assert artifacts._extract(BytesIO(payload), RELEASE, tmp_path / "baseline")
    payload += gzip.compress(b"extra byte")
    with pytest.raises(SingBoxArtifactError, match="decompressed size limit"):
        artifacts._extract(BytesIO(payload), RELEASE, tmp_path / "sing-box")


def test_large_executable_does_not_trigger_tarfile_readahead(tmp_path: Path) -> None:
    # Reader readahead must not cause a large member to exceed the per-read cap.
    binary = _elf() + b"\xa5" * (256 * 1024 + 3)
    target = tmp_path / "sing-box"
    archive = BytesIO(_archive(_entry(MEMBER, binary)))
    assert artifacts._extract(archive, RELEASE, target) == hashlib.sha256(binary).hexdigest()
    assert target.read_bytes() == binary


@pytest.mark.parametrize(
    ("machine", "arch", "valid"),
    [(62, "amd64", True), (183, "arm64", True), (183, "amd64", False)],
)
def test_expected_elf_architecture(tmp_path: Path, machine: int, arch: str, valid: bool) -> None:
    release = replace(RELEASE, arch=arch)
    binary = _elf(machine)
    archive = BytesIO(_archive(_entry(release.member_name, binary)))
    target = tmp_path / "sing-box"
    if valid:
        assert artifacts._extract(archive, release, target) == hashlib.sha256(binary).hexdigest()
        assert target.read_bytes() == binary
    else:
        with pytest.raises(SingBoxArtifactError, match="not an executable ELF64"):
            artifacts._extract(archive, release, target)
        assert not target.exists()


def test_rejects_script(tmp_path: Path) -> None:
    script = b"#!/bin/sh\n" + b"echo not-elf\n" * 10
    archive = BytesIO(_archive(_entry(MEMBER, script)))
    with pytest.raises(SingBoxArtifactError, match="not an executable ELF64"):
        artifacts._extract(archive, RELEASE, tmp_path / "sing-box")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("global_dry_run", [True, False])
@pytest.mark.parametrize("operation", ["acquire", "verify"])
def test_dry_run_blocks_staging_and_verification_before_mutation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, global_dry_run: bool, operation: str
) -> None:
    def unexpected(*args: object, **kwargs: object) -> None:
        pytest.fail("filesystem mutation in dry-run mode")

    monkeypatch.setattr(artifacts, "_staging_parent", lambda: tmp_path)
    monkeypatch.setattr(artifacts, "stable_release", lambda: RELEASE)
    monkeypatch.setattr(releases, "_trusted_gh", lambda: Path("/usr/bin/gh"))
    monkeypatch.setattr(releases, "_fetch_identity", lambda: (901, 902))
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(artifacts, "TemporaryDirectory", unexpected)
    monkeypatch.setattr(releases, "TemporaryDirectory", unexpected)
    monkeypatch.setattr(releases.shutil, "copyfile", unexpected)
    monkeypatch.setattr(os, "chown", unexpected)
    monkeypatch.setattr(Path, "mkdir", unexpected)
    monkeypatch.setattr(Path, "chmod", unexpected)
    runner = Runner(dry_run=not global_dry_run)
    with (
        mutation_mode(dry_run=global_dry_run),
        pytest.raises(SingBoxArtifactError, match="dry-run"),
    ):
        if operation == "verify":
            releases.verify_release_asset(RELEASE, tmp_path / "archive", runner=runner)
        else:
            with artifacts.acquire_singbox(runner=runner):
                pytest.fail("acquisition ran in dry-run mode")


def test_non_root_and_dry_run_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(artifacts.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(artifacts, "stable_release", lambda: RELEASE)
    with pytest.raises(SingBoxArtifactError, match="effective root"), artifacts.acquire_singbox():
        pytest.fail("acquisition ran without root")
    with (
        mutation_mode(dry_run=True),
        pytest.raises(SingBoxArtifactError, match="dry-run"),
        artifacts.acquire_singbox(),
    ):
        pytest.fail("acquisition ran in dry-run mode")


@pytest.mark.parametrize(
    "mode",
    [stat.S_IFDIR | 0o777, stat.S_IFLNK | 0o755],
)
def test_unsafe_staging_ancestor_refused(monkeypatch: pytest.MonkeyPatch, mode: int) -> None:
    monkeypatch.setattr(artifacts.os, "geteuid", lambda: 0)

    def lstat(path: Path) -> os.stat_result:
        mode_for_path = mode if path == Path("/var") else stat.S_IFDIR | 0o755
        return os.stat_result((mode_for_path, 0, 0, 0, 0, 0, 0, 0, 0, 0))

    monkeypatch.setattr(Path, "lstat", lstat)
    with pytest.raises(SingBoxArtifactError, match="unsafe sing-box staging directory"):
        artifacts._staging_parent()
