"""Exercise the private generation schema without systemd or network access."""

import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest

from lhm.core.singbox_versions import Generation, History, Release, VersionError, encode, read


def _release(version: str, payload: bytes) -> Release:
    return Release(
        version,
        hashlib.sha256(version.encode()).hexdigest(),
        hashlib.sha256(payload).hexdigest(),
    )


def _read(tmp_path: Path, data: bytes, mode: str = "client") -> History | None:
    path = tmp_path / "versions"
    path.write_bytes(data)
    with path.open("rb") as stream:
        return read(stream.fileno(), mode)


def test_history_round_trips_current_and_previous(tmp_path: Path) -> None:
    payload = b"old\n\x00executable"
    old = _release("1.9.0", payload)
    new = _release("1.10.0", b"new")
    generation = Generation(old, "a" * 64, payload)
    history = History.initial(old).switched(generation, new)
    assert _read(tmp_path, encode(history, "service"), "service") == history
    with pytest.raises(VersionError):
        _read(tmp_path, encode(history, "service"), "client")


def test_bootstrap_does_not_invent_a_previous_generation(tmp_path: Path) -> None:
    release = _release("1.9.0", b"old")
    history = History.initial(release)
    assert read(None, "client") is None
    assert history.previous is None and history.high_water == release
    assert _read(tmp_path, encode(history, "client")) == history
    with pytest.raises(VersionError):
        history.switched(
            Generation(release, None, b"old"), _release("1.8.0", b"older"), rollback=True
        )


def test_rollback_swaps_generations_without_lowering_high_water(tmp_path: Path) -> None:
    old = Generation(_release("1.9.0", b"old"), None, b"old")
    new = Generation(_release("1.10.0", b"new"), None, b"new")
    upgraded = History.initial(old.release).switched(old, new.release)
    restored = upgraded.switched(new, old.release, rollback=True)
    assert restored.current == old.release
    assert restored.previous == new
    assert restored.high_water == new.release
    assert _read(tmp_path, encode(restored, "client")) == restored
    with pytest.raises(VersionError):
        restored.check_update(old.release.version, old.release.archive)
    with pytest.raises(VersionError):
        restored.check_update(new.release.version, "f" * 64)
    with pytest.raises(VersionError):
        restored.switched(old, replace(new.release, binary="f" * 64))
    with pytest.raises(VersionError):
        upgraded.switched(new, replace(old.release, archive="f" * 64), rollback=True)
    restored.check_update(new.release.version, new.release.archive)
    forward = restored.switched(old, new.release)
    assert forward == upgraded
    assert _read(tmp_path, encode(forward, "client")) == upgraded


@pytest.mark.parametrize("with_previous", [False, True])
@pytest.mark.parametrize(
    ("field", "value"),
    [("version", "1.11.0"), ("archive_sha256", "f" * 64), ("binary_sha256", "f" * 64)],
)
def test_unreachable_high_water_is_refused(
    tmp_path: Path, with_previous: bool, field: str, value: str
) -> None:
    old = Generation(_release("1.9.0", b"old"), None, b"old")
    history = History.initial(old.release)
    if with_previous:
        history = history.switched(old, _release("1.10.0", b"new"))
    header, _, payload = encode(history, "client").partition(b"\n")
    data = json.loads(header)
    data["high_water"][field] = value
    with pytest.raises(VersionError, match="high-water"):
        _read(tmp_path, json.dumps(data).encode() + b"\n" + payload)


@pytest.mark.parametrize("fault", ["truncated", "extra", "tampered", "size", "duplicate", "mode"])
def test_corrupt_history_is_refused(tmp_path: Path, fault: str) -> None:
    old = Generation(_release("1.9.0", b"old"), None, b"old")
    history = History.initial(old.release).switched(old, _release("1.10.0", b"new"))
    header, _, payload = encode(history, "client").partition(b"\n")
    if fault == "truncated":
        payload = payload[:-1]
    elif fault == "extra":
        payload += b"x"
    elif fault == "tampered":
        payload = b"xxx"
    elif fault == "duplicate":
        header = b'{"mode":"client",' + header[1:]
    else:
        data = json.loads(header)
        if fault == "size":
            data["previous"]["size"] = True
        else:
            data["previous"]["unit_sha256"] = "a" * 64
        header = json.dumps(data).encode()
    with pytest.raises(VersionError):
        _read(tmp_path, header + b"\n" + payload)


@pytest.mark.parametrize("version", ["1.09.0", "v1.9.0", "1.9", "1.9.0-beta", "1.9.0+build"])
def test_noncanonical_versions_are_refused(version: str) -> None:
    with pytest.raises(VersionError):
        _release(version, b"executable")
