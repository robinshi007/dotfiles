"""Resolve and authenticate immutable SagerNet releases on GitHub."""

import json
import os
import platform
import re
import selectors
import stat
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

_REPOSITORY = "SagerNet/sing-box"
_RELEASES_URL = f"https://api.github.com/repos/{_REPOSITORY}/releases"
_LATEST_URL = f"{_RELEASES_URL}/latest"
_ARCHES = {"x86_64": "amd64", "aarch64": "arm64"}
_VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_MAX_JSON_BYTES = 1024 * 1024
_MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
_CURL = Path("/usr/bin/curl")
_GH = Path("/usr/bin/gh")


class SingBoxArtifactError(RuntimeError):
    """The sing-box binary could not be safely acquired."""


@dataclass(frozen=True)
class SingBoxRelease:
    version: str
    arch: str
    archive_size: int
    archive_sha256: str
    release_id: int | None = None
    asset_id: int | None = None

    @property
    def tag(self) -> str:
        return f"v{self.version}"

    @property
    def metadata_url(self) -> str:
        if self.release_id is not None:
            return f"{_RELEASES_URL}/{self.release_id}"
        return f"{_RELEASES_URL}/tags/{self.tag}"

    @property
    def asset_url(self) -> str:
        if self.asset_id is not None:
            return f"{_RELEASES_URL}/assets/{self.asset_id}"
        return self.browser_download_url

    @property
    def browser_download_url(self) -> str:
        return f"https://github.com/{_REPOSITORY}/releases/download/{self.tag}/{self.asset_name}"

    @property
    def asset_name(self) -> str:
        return f"{self._archive_stem}.tar.gz"

    @property
    def member_name(self) -> str:
        return f"{self._archive_stem}/sing-box"

    @property
    def _archive_stem(self) -> str:
        return f"sing-box-{self.version}-linux-{self.arch}"


def version_key(version: str) -> tuple[int, int, int]:
    """Parse a bounded stable semver without a tag prefix or leading zeroes."""
    match = _VERSION.fullmatch(version) if len(version) <= 255 else None
    if match is None:
        raise SingBoxArtifactError("invalid numeric sing-box version")
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch)


def linux_arch() -> str:
    system, machine = platform.system(), platform.machine()
    if system != "Linux" or machine not in _ARCHES:
        raise SingBoxArtifactError(f"unsupported sing-box platform: {system}/{machine}")
    return _ARCHES[machine]


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("expected an object")
    return value


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate JSON key")
    return value


def _github_id(value: object) -> int:
    if type(value) is not int or not 0 < value < 2**63:
        raise ValueError("invalid GitHub ID")
    return value


def _run_bounded(
    command: list[str],
    *,
    purpose: str,
    timeout: int,
    env: dict[str, str],
    cwd: Path | None = None,
) -> bytes:
    deadline = time.monotonic() + timeout

    def remaining() -> float:
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise subprocess.TimeoutExpired(command, timeout)
        return seconds

    try:
        with subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd=cwd,
            env=env,
        ) as proc:
            assert proc.stdout is not None
            try:
                data = bytearray()
                with selectors.DefaultSelector() as reads:
                    fd = proc.stdout.fileno()
                    reads.register(fd, selectors.EVENT_READ)
                    while True:
                        if not reads.select(remaining()):
                            raise subprocess.TimeoutExpired(command, timeout)
                        chunk = os.read(fd, min(64 * 1024, _MAX_JSON_BYTES + 1 - len(data)))
                        if not chunk:
                            break
                        data.extend(chunk)
                        if len(data) > _MAX_JSON_BYTES:
                            raise SingBoxArtifactError(f"{purpose}: oversized output")
                if proc.wait(timeout=remaining()) != 0:
                    raise SingBoxArtifactError(f"{purpose} failed")
            finally:
                if proc.poll() is None:
                    proc.kill()
        return bytes(data)
    except subprocess.TimeoutExpired:
        raise SingBoxArtifactError(f"{purpose} timed out") from None
    except OSError:
        raise SingBoxArtifactError(f"could not run {purpose}") from None


def _parse_release(data: bytes, arch: str) -> SingBoxRelease:
    try:
        release = _object(json.loads(data.decode(), object_pairs_hook=_unique_object))
        tag = release["tag_name"]
        if not isinstance(tag, str) or not tag.startswith("v"):
            raise ValueError("invalid release tag")
        version = tag[1:]
        version_key(version)
        if (
            release["draft"] is not False
            or release["prerelease"] is not False
            or release["immutable"] is not True
        ):
            raise ValueError("release is not stable and immutable")
        release_id = _github_id(release["id"])
        assets = release["assets"]
        if not isinstance(assets, list):
            raise ValueError("invalid release assets")
        assets = [_object(asset) for asset in assets]
        name = f"sing-box-{version}-linux-{arch}.tar.gz"
        matches = [asset for asset in assets if asset.get("name") == name]
        if len(matches) != 1:
            raise ValueError("expected exactly one asset for the current architecture")
        asset = matches[0]
        asset_id = _github_id(asset["id"])
        size, digest = asset["size"], asset["digest"]
        if (
            asset["state"] != "uploaded"
            or type(size) is not int
            or not 0 < size <= _MAX_ARCHIVE_BYTES
            or not isinstance(digest, str)
            or not digest.startswith("sha256:")
            or not _SHA256.fullmatch(digest[7:])
            or sum(other.get("id") == asset_id for other in assets) != 1
        ):
            raise ValueError("invalid immutable asset metadata")
        resolved = SingBoxRelease(version, arch, size, digest[7:], release_id, asset_id)
        if (
            release["url"] != resolved.metadata_url
            or asset["url"] != resolved.asset_url
            or asset["browser_download_url"] != resolved.browser_download_url
        ):
            raise ValueError("unexpected release or asset URL")
        return resolved
    except (ValueError, KeyError, RecursionError, SingBoxArtifactError):
        raise SingBoxArtifactError(
            "invalid GitHub latest stable immutable sing-box release"
        ) from None


def discover_latest_stable() -> SingBoxRelease:
    """Read the official latest endpoint once; do not download or verify the archive."""
    arch = linux_arch()
    response = _run_bounded(
        [
            str(trusted_curl()),
            "-q",
            "--fail",
            "--silent",
            "--proto",
            "=https",
            "--connect-timeout",
            "5",
            "--max-time",
            "15",
            "--max-filesize",
            str(_MAX_JSON_BYTES),
            "--header",
            "Accept: application/vnd.github+json",
            "--write-out",
            "\n%{http_code}",
            "--url",
            _LATEST_URL,
        ],
        purpose="GitHub latest release discovery",
        timeout=16,
        env={"LC_ALL": "C"},
    )
    if not response.endswith(b"\n200"):
        raise SingBoxArtifactError("GitHub latest release discovery did not return HTTP 200")
    return _parse_release(response[:-4], arch)


def validate_discovered_release(release: SingBoxRelease) -> None:
    """Require acquisition input to carry an immutable release and asset identity."""
    version_key(release.version)
    try:
        _github_id(release.release_id)
        _github_id(release.asset_id)
    except ValueError:
        raise SingBoxArtifactError("missing immutable GitHub release or asset ID") from None
    if (
        release.arch != linux_arch()
        or type(release.archive_size) is not int
        or not 0 < release.archive_size <= _MAX_ARCHIVE_BYTES
        or not _SHA256.fullmatch(release.archive_sha256)
    ):
        raise SingBoxArtifactError("invalid immutable sing-box release asset")


def _trusted_executable(executable: Path, description: str) -> Path:
    try:
        for path in (*reversed(executable.parents), executable):
            info = path.lstat()
            final = path == executable
            expected = stat.S_ISREG if final else stat.S_ISDIR
            if (
                not expected(info.st_mode)
                or info.st_uid != 0
                or info.st_mode & 0o022
                or (final and not info.st_mode & stat.S_IXUSR)
            ):
                raise SingBoxArtifactError(f"{description} is not root-trusted")
    except OSError:
        raise SingBoxArtifactError(f"root-trusted {description} is unavailable") from None
    return executable


def trusted_curl() -> Path:
    return _trusted_executable(_CURL, "curl")


def _trusted_gh() -> Path:
    return _trusted_executable(_GH, "GitHub CLI verifier")


def _verify_statement(output: bytes, release: SingBoxRelease) -> None:
    """Bind the cryptographically verified statement, not an unverified bundle."""
    try:
        result = _object(json.loads(output.decode(), object_pairs_hook=_unique_object))
        verified = _object(result["verificationResult"])
        statement = _object(verified["statement"])
        match statement["predicateType"]:
            case "https://in-toto.io/attestation/release/v0.1":
                id_field = "releaseId"
            case "https://in-toto.io/attestation/release/v0.2":
                id_field = "databaseId"
            case _:
                raise ValueError("unsupported release predicate type")
        predicate = _object(statement["predicate"])
        repository = predicate["repository"]
        release_id = _github_id(release.release_id)
        predicate_id = predicate[id_field]
        subjects = statement["subject"]
        if (
            statement["_type"] != "https://in-toto.io/Statement/v1"
            or not isinstance(repository, str)
            or repository.lower() != _REPOSITORY.lower()
            or predicate["tag"] != release.tag
            or not isinstance(predicate_id, str)
            or predicate_id != str(release_id)
            or not isinstance(subjects, list)
        ):
            raise ValueError("unexpected release statement")
        matches = [
            subject
            for item in subjects
            if (subject := _object(item)).get("name") == release.asset_name
        ]
        if len(matches) != 1 or _object(matches[0]["digest"])["sha256"] != release.archive_sha256:
            raise ValueError("asset missing from verified statement")
    except (ValueError, KeyError, RecursionError):
        raise SingBoxArtifactError("unsupported or mismatched GitHub release attestation") from None


def verify_release_asset(release: SingBoxRelease, archive: Path) -> None:
    """Require GitHub's signed release attribution; this is not build provenance."""
    verifier = _trusted_gh()
    with TemporaryDirectory(dir=archive.parent, prefix="gh-") as home:
        env = {
            "LC_ALL": "C",
            "PATH": "/usr/bin:/bin",
            "HOME": home,
            "XDG_CONFIG_HOME": home,
            "XDG_DATA_HOME": home,
            "XDG_CACHE_HOME": home,
            "GH_CONFIG_DIR": home,
            "GH_HOST": "github.com",
            "GH_PROMPT_DISABLED": "1",
            "GH_NO_UPDATE_NOTIFIER": "1",
            "GH_NO_EXTENSION_UPDATE_NOTIFIER": "1",
        }
        # gh requires authentication; do not inherit the caller's other gh or Git settings.
        if token := os.environ.get("GH_TOKEN"):
            env["GH_TOKEN"] = token
        # Detect support by invoking the built-in command and requiring its verified JSON.
        # Never retry with a weaker command, an unverified digest, or the bootstrap pin.
        output = _run_bounded(
            [
                str(verifier),
                "release",
                "verify-asset",
                release.tag,
                str(archive),
                "-R",
                _REPOSITORY,
                "--format",
                "json",
            ],
            purpose="GitHub release verifier (verify-asset, GH_TOKEN, and valid proof required)",
            timeout=60,
            env=env,
            cwd=Path(home),
        )
    _verify_statement(output, release)
