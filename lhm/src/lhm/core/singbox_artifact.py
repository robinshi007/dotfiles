"""Stage pinned or release-attested SagerNet binaries without installing them."""

import gzip
import hashlib
import io
import json
import os
import stat
import struct
import subprocess
import tarfile
import zlib
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile
from types import MappingProxyType
from typing import BinaryIO, Literal

from lhm.core.mutations import mutations_allowed
from lhm.core.singbox_release import SingBoxArtifactError as SingBoxArtifactError
from lhm.core.singbox_release import SingBoxRelease as SingBoxRelease
from lhm.core.singbox_release import discover_latest_stable as discover_latest_stable
from lhm.core.singbox_release import (
    linux_arch,
    trusted_curl,
    validate_discovered_release,
    verify_release_asset,
)
from lhm.core.singbox_release import version_key as version_key

_STAGING_PARENT = Path("/var/lib")
_CHUNK_SIZE = 64 * 1024
_MAX_TAR_BYTES = 128 * 1024 * 1024
_ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")


# GitHub's SagerNet/sing-box tag API reports immutable=true, draft=false,
# prerelease=false for v1.14.5 (release 459694537); both assets are uploaded.
_RELEASES = MappingProxyType(
    {
        "amd64": SingBoxRelease(
            "1.14.5",
            "amd64",
            31466443,
            "ca57e405be6b7dc79a0efa91823a0cc4d81138cbe4a9aacbfd749c65e6fca3b2",
        ),
        "arm64": SingBoxRelease(
            "1.14.5",
            "arm64",
            28867170,
            "1bd0560b1afd4695fb29a28f86131f8426f6cd3ac5f6e844cafae0ab6f493023",
        ),
    }
)


@dataclass(frozen=True)
class SingBoxManifest:
    version: str
    arch: str
    metadata_url: str
    asset_url: str
    archive_size: int
    archive_sha256: str
    binary_sha256: str
    release_id: int | None = None
    asset_id: int | None = None
    verification: Literal["pinned-sha256", "github-immutable-release"] = "pinned-sha256"

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, sort_keys=True) + "\n"


@dataclass(frozen=True)
class SingBoxArtifact:
    binary_path: Path
    manifest: SingBoxManifest


def stable_release() -> SingBoxRelease:
    """Return the local platform's release pin without network access."""
    return _RELEASES[linux_arch()]


def _staging_parent() -> Path:
    if os.geteuid() != 0:
        raise SingBoxArtifactError("sing-box acquisition requires effective root")
    for path in (*reversed(_STAGING_PARENT.parents), _STAGING_PARENT):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise SingBoxArtifactError(f"unsafe sing-box staging directory: {path}")
    return _STAGING_PARENT


def _download(release: SingBoxRelease, archive: BinaryIO) -> None:
    command = [
        str(trusted_curl()),
        "-q",
        "--fail",
        "--silent",
        "--location",
        "--max-redirs",
        "2",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--connect-timeout",
        "10",
        "--max-time",
        "90",
        "--max-filesize",
        str(release.archive_size),
    ]
    if release.asset_id is not None:
        command.extend(("--header", "Accept: application/octet-stream"))
    command.extend(("--url", release.asset_url))
    digest = hashlib.sha256()
    size = 0
    # No inherited proxy, TLS override, or curlrc; never log signed redirect URLs.
    with subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={"LC_ALL": "C"},
    ) as proc:
        assert proc.stdout is not None
        try:
            while chunk := proc.stdout.read(min(_CHUNK_SIZE, release.archive_size + 1 - size)):
                size += len(chunk)
                # curl < 8.4 does not enforce --max-filesize on unknown-length transfers.
                if size > release.archive_size:
                    raise SingBoxArtifactError("sing-box archive exceeds its pinned size")
                digest.update(chunk)
                archive.write(chunk)
            status = proc.wait(timeout=5)
            if status != 0:
                raise SingBoxArtifactError(f"sing-box HTTPS download failed (curl status {status})")
        finally:
            if proc.poll() is None:
                proc.kill()
    if size != release.archive_size or digest.hexdigest() != release.archive_sha256:
        raise SingBoxArtifactError("sing-box archive does not match its pinned size and SHA-256")
    archive.seek(0)


def _validate_elf(header: bytes, size: int, arch: str) -> None:
    if len(header) != _ELF_HEADER.size:
        raise SingBoxArtifactError("sing-box binary has a truncated ELF header")
    ident, kind, machine, version, _, phoff, _, _, ehsize, phsize, phnum, *_ = _ELF_HEADER.unpack(
        header
    )
    if (
        ident[:7] != b"\x7fELF\x02\x01\x01"
        or kind not in (2, 3)  # ET_EXEC or PIE
        or machine != {"amd64": 62, "arm64": 183}[arch]
        or version != 1
        or ehsize != _ELF_HEADER.size
        or phnum == 0
        or phsize != 56
        or phoff < ehsize
        or phoff + phnum * phsize > size
    ):
        raise SingBoxArtifactError(f"sing-box binary is not an executable ELF64 for {arch}")


class _BoundedTarStream(io.RawIOBase):
    """Provide only bounded, forward reads to the tar parser."""

    def __init__(self, source: gzip.GzipFile) -> None:
        super().__init__()
        self._source = source
        self._offset = 0

    def read(self, size: int = -1, /) -> bytes:
        if not 0 <= size <= _CHUNK_SIZE:
            raise SingBoxArtifactError("unbounded or oversized sing-box tar read")
        if size > _MAX_TAR_BYTES - self._offset:
            raise SingBoxArtifactError("sing-box tar exceeds its decompressed size limit")
        data = bytearray()
        while len(data) < size:
            chunk = self._source.read1(size - len(data))
            if not chunk:
                break
            data.extend(chunk)
        self._offset += len(data)
        return bytes(data)

    def tell(self) -> int:
        return self._offset

    def seek(self, offset: int, whence: int = os.SEEK_SET, /) -> int:
        if whence != os.SEEK_SET or offset < self._offset:
            raise SingBoxArtifactError("unsupported seek in sing-box tar")
        if offset > _MAX_TAR_BYTES:
            raise SingBoxArtifactError("sing-box tar exceeds its decompressed size limit")
        while self._offset < offset:
            if not self.read(min(_CHUNK_SIZE, offset - self._offset)):
                raise SingBoxArtifactError("truncated sing-box tar")
        return self._offset

    def finish(self) -> None:
        # Tar can finish before gzip padding or another gzip member; bound those too.
        while self._offset < _MAX_TAR_BYTES:
            if not self.read(min(_CHUNK_SIZE, _MAX_TAR_BYTES - self._offset)):
                return
        if self._source.read1(1):
            raise SingBoxArtifactError("sing-box tar exceeds its decompressed size limit")


def _extract(archive: BinaryIO, release: SingBoxRelease, target: Path) -> str:
    digest = hashlib.sha256()
    found = False
    member_name = release.member_name
    root = member_name.split("/")[0]
    with (
        gzip.GzipFile(fileobj=archive, mode="rb") as compressed,
        _BoundedTarStream(compressed) as stream,
        tarfile.TarFile(fileobj=stream, stream=True) as tar,
    ):
        for member in tar:
            parts = member.name.split("/")
            if (
                any(part in ("", ".", "..") for part in parts)
                or "\\" in member.name
                or parts[0] != root
                or member.size < 0
                or member.offset_data + member.size > _MAX_TAR_BYTES
                or (member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE))
                or member.issparse()
                or (member.isdir() and member.size != 0)
            ):
                raise SingBoxArtifactError("unsafe member in sing-box archive")
            if member.name != member_name:
                continue
            if found or not member.isfile():
                raise SingBoxArtifactError("sing-box archive has an ambiguous executable member")
            found = True
            # A regular, non-sparse member is contiguous. Read only its extent
            # to avoid extractfile()'s implicit readahead exceeding our read cap.
            stream.seek(member.offset_data)
            header = stream.read(min(_ELF_HEADER.size, member.size))
            _validate_elf(header, member.size, release.arch)
            remaining = member.size - len(header)
            with target.open("xb") as binary:
                binary.write(header)
                digest.update(header)
                while remaining:
                    size = min(_CHUNK_SIZE, remaining)
                    chunk = stream.read(size)
                    if len(chunk) != size:
                        raise SingBoxArtifactError("truncated executable in sing-box tar")
                    binary.write(chunk)
                    digest.update(chunk)
                    remaining -= size
                os.fchmod(binary.fileno(), 0o500)
        stream.finish()
    if not found:
        raise SingBoxArtifactError("sing-box archive is missing the expected executable")
    return digest.hexdigest()


@contextmanager
def acquire_singbox(release: SingBoxRelease | None = None) -> Iterator[SingBoxArtifact]:
    """Stage the bootstrap pin or attest an explicit release, without rediscovery."""
    if not mutations_allowed():
        raise SingBoxArtifactError("cannot acquire sing-box in dry-run mode")
    attest = release is not None
    if release is None:
        release = stable_release()
    else:
        validate_discovered_release(release)

    with ExitStack() as staging:
        try:
            directory = staging.enter_context(
                TemporaryDirectory(dir=_staging_parent(), prefix=".lhm-sing-box-")
            )
            binary = Path(directory) / "sing-box"
            archive_path = Path(directory) / release.asset_name
            with archive_path.open("x+b") if attest else TemporaryFile(dir=directory) as archive:
                _download(release, archive)
                if attest:
                    archive.flush()
                    verify_release_asset(release, archive_path)
                binary_sha256 = _extract(archive, release, binary)
            if attest:
                archive_path.unlink()
        except (OSError, EOFError, tarfile.TarError, zlib.error, subprocess.TimeoutExpired) as exc:
            raise SingBoxArtifactError(f"could not stage sing-box: {exc}") from exc
        yield SingBoxArtifact(
            binary,
            SingBoxManifest(
                release.version,
                release.arch,
                release.metadata_url,
                release.asset_url,
                release.archive_size,
                release.archive_sha256,
                binary_sha256,
                release.release_id,
                release.asset_id,
                "github-immutable-release" if attest else "pinned-sha256",
            ),
        )
