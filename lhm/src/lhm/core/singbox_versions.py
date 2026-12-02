"""One verified previous sing-box generation, stored in a private atomic file.

The lifecycle owns the per-mode lock, pending guard and safe file operations.
Read through a pinned root-owned 0600 descriptor; publish the encoded record
atomically and durably under the same lock. Never write this over a pending
transaction's only copy of either executable.
"""

import hashlib
import json
import os
import re
from dataclasses import dataclass, field

_SCHEMA = "lhm/sing-box/versions/v1"
_VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_MAX_HEADER = 4096
_MAX_BINARY = 128 * 1024 * 1024


class VersionError(ValueError):
    """The version history or requested transition could not be verified."""


def _version(value: object) -> tuple[int, int, int]:
    match = _VERSION.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise VersionError("invalid sing-box stable version")
    return int(match[1]), int(match[2]), int(match[3])


def _sha256(value: object) -> str:
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise VersionError("invalid sing-box version digest")
    return value


@dataclass(frozen=True)
class Release:
    version: str
    archive: str
    binary: str

    def __post_init__(self) -> None:
        _version(self.version)
        _sha256(self.archive)
        _sha256(self.binary)

    @property
    def number(self) -> tuple[int, int, int]:
        return _version(self.version)


@dataclass(frozen=True)
class Generation:
    release: Release
    unit: str | None
    payload: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if self.unit is not None:
            _sha256(self.unit)
        if (
            not 0 < len(self.payload) <= _MAX_BINARY
            or hashlib.sha256(self.payload).hexdigest() != self.release.binary
        ):
            raise VersionError("previous sing-box executable does not match its recorded digest")


@dataclass(frozen=True)
class History:
    current: Release
    high_water: Release
    previous: Generation | None

    def __post_init__(self) -> None:
        releases = (self.current,)
        if self.previous is not None:
            previous = self.previous.release
            if previous.number == self.current.number:
                raise VersionError("current and previous sing-box versions must be distinct")
            releases += (previous,)
        if self.high_water != max(releases, key=lambda release: release.number):
            raise VersionError("inconsistent sing-box high-water release")

    @classmethod
    def initial(cls, current: Release) -> "History":
        """Bootstrap from an ownership-verified receipt; no previous is implied."""
        return cls(current, current, None)

    def check_update(self, version: str, archive: str) -> None:
        number = _version(version)
        _sha256(archive)
        if number < self.high_water.number:
            raise VersionError(
                f"refusing sing-box downgrade from high-water {self.high_water.version} "
                f"to {version}; use --rollback for the verified previous generation"
            )
        if number == self.high_water.number and archive != self.high_water.archive:
            raise VersionError(f"refusing replacement archive for sing-box {version}")

    def switched(self, old: Generation, target: Release, *, rollback: bool = False) -> "History":
        """Compute the state to publish only after successful switch verification."""
        if old.release != self.current or target.number == self.current.number:
            raise VersionError("invalid sing-box generation switch")
        if rollback:
            if self.previous is None or target != self.previous.release:
                raise VersionError("rollback target is not the verified previous sing-box release")
            return History(target, self.high_water, old)
        self.check_update(target.version, target.archive)
        if target.number == self.high_water.number and target.binary != self.high_water.binary:
            raise VersionError(f"refusing replacement executable for sing-box {target.version}")
        return History(target, target, old)


def _release_data(release: Release) -> dict[str, object]:
    return {
        "version": release.version,
        "archive_sha256": release.archive,
        "binary_sha256": release.binary,
    }


def _release(value: object) -> Release:
    if not isinstance(value, dict) or value.keys() != {
        "version",
        "archive_sha256",
        "binary_sha256",
    }:
        raise VersionError("invalid sing-box version release schema")
    version = value["version"]
    if not isinstance(version, str):
        raise VersionError("invalid sing-box stable version")
    return Release(version, _sha256(value["archive_sha256"]), _sha256(value["binary_sha256"]))


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise VersionError("duplicate sing-box version field")
        obj[key] = value
    return obj


def _check_mode(mode: str, unit: str | None) -> None:
    if mode not in {"client", "service"} or (mode == "service") != (unit is not None):
        raise VersionError("invalid mode or unit for previous sing-box generation")


def encode(history: History, mode: str) -> bytes:
    """Pack strict JSON metadata and raw executable together for one atomic write."""
    if mode not in {"client", "service"}:
        raise VersionError("invalid sing-box version store mode")
    previous, payload = None, b""
    if history.previous is not None:
        _check_mode(mode, history.previous.unit)
        payload = history.previous.payload
        previous = {
            "release": _release_data(history.previous.release),
            "unit_sha256": history.previous.unit,
            "size": len(payload),
        }
    header = {
        "schema": _SCHEMA,
        "mode": mode,
        "current": _release_data(history.current),
        "high_water": _release_data(history.high_water),
        "previous": previous,
    }
    return json.dumps(header, sort_keys=True).encode("ascii") + b"\n" + payload


def read(fd: int | None, mode: str) -> History | None:
    """Read the current mode's history from an already checked file descriptor."""
    if mode not in {"client", "service"}:
        raise VersionError("invalid sing-box version store mode")
    if fd is None:
        return None
    with os.fdopen(fd, "rb", closefd=False) as stream:
        header = stream.readline(_MAX_HEADER + 1)
        if len(header) > _MAX_HEADER or not header.endswith(b"\n"):
            raise VersionError("invalid sing-box version history header")
        try:
            data: object = json.loads(header.decode("ascii"), object_pairs_hook=_pairs)
        except (ValueError, RecursionError):
            raise VersionError("invalid sing-box version history JSON") from None
        if (
            not isinstance(data, dict)
            or data.keys() != {"schema", "mode", "current", "high_water", "previous"}
            or data["schema"] != _SCHEMA
            or data["mode"] != mode
        ):
            raise VersionError("invalid sing-box version history schema or mode")
        current, high_water = _release(data["current"]), _release(data["high_water"])
        previous = data["previous"]
        if previous is None:
            if stream.read(1):
                raise VersionError("unexpected sing-box previous executable")
            return History(current, high_water, None)
        if not isinstance(previous, dict) or previous.keys() != {"release", "unit_sha256", "size"}:
            raise VersionError("invalid sing-box previous generation schema")
        size = previous["size"]
        if type(size) is not int or not 0 < size <= _MAX_BINARY:
            raise VersionError("invalid sing-box previous executable size")
        unit = previous["unit_sha256"]
        if unit is not None:
            unit = _sha256(unit)
        _check_mode(mode, unit)
        release = _release(previous["release"])
        payload = stream.read(size)
        if len(payload) != size or stream.read(1):
            raise VersionError("sing-box previous executable size does not match its record")
        return History(current, high_water, Generation(release, unit, payload))
