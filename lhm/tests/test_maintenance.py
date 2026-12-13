import os
import stat
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from lhm.core import maintenance
from lhm.core.maintenance import PolicyError, parse_policy, read_policy, write_policy
from lhm.core.mutations import mutation_mode

WINDOW = "Sun 03:00-04:00"
START = datetime(2026, 11, 29, 3, tzinfo=UTC)
END = START + timedelta(hours=1)
SERVICE = "example-worker.service"
VALID_JSON = b'{"timezone":"UTC","weekday":"Sun","start":"03:00","end":"04:00"}'


@pytest.fixture
def policy_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(maintenance, "_ROOT_UID", os.geteuid())
    monkeypatch.setattr(
        maintenance, "_open_root", lambda: os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    )
    (tmp_path / "etc").mkdir(mode=0o755)
    return tmp_path / "etc/lhm/updates-window.json"


def _write_bytes(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    path.chmod(0o644)


@pytest.mark.parametrize(
    ("now", "inside", "next_start"),
    [
        (START - timedelta(microseconds=1), False, START),
        (START, True, START),
        (END - timedelta(microseconds=1), True, START),
        (END, False, START + timedelta(days=7)),
        (START + timedelta(days=6), False, START + timedelta(days=7)),
    ],
)
def test_utc_window_bounds_and_next_window(
    now: datetime, inside: bool, next_start: datetime
) -> None:
    policy = parse_policy(WINDOW, "UTC", (SERVICE,))
    assert policy.calendar == "Sun *-*-* 03:00:00 UTC"
    assert policy.window == WINDOW
    assert policy.in_window(clock=lambda: now) is inside
    assert policy.next_window(clock=lambda: now) == (next_start, next_start + timedelta(hours=1))


def test_clock_converts_to_utc_and_rejects_naive_datetime() -> None:
    policy = parse_policy(WINDOW, "UTC", (SERVICE,))
    local = START.astimezone(timezone(timedelta(hours=-5)))
    assert local.weekday() == 5  # Saturday locally, Sunday in UTC.
    assert policy.in_window(clock=lambda: local)
    with pytest.raises(PolicyError, match="timezone-aware"):
        policy.in_window(clock=lambda: local.replace(tzinfo=None))


@pytest.mark.parametrize(
    ("window", "zone"),
    [
        (WINDOW, "Etc/UTC"),
        (WINDOW, "Europe/Paris"),
        ("Holiday 03:00-04:00", "UTC"),
        ("Mon,Sun 03:00-04:00", "UTC"),
        ("Sun 3:00-04:00", "UTC"),
        ("Sun 03:60-04:00", "UTC"),
        ("Sun 23:00-24:00", "UTC"),
        ("Sun 23:00-01:00", "UTC"),
        ("Sun 03:00-03:00", "UTC"),
        (f"{WINDOW}\n", "UTC"),
    ],
)
def test_rejects_invalid_windows(window: str, zone: str) -> None:
    with pytest.raises(PolicyError):
        parse_policy(window, zone)


@pytest.mark.parametrize(
    "service",
    [
        "example",
        "example.timer",
        "--example.service",
        "x/*.service",
        "x*.service",
        "example@.service",
        "example@instance.service",
        r"foo\x2dbar.service",
        "example.service\n",
        "ssh.service",
        "sshd.service",
        "dropbear.service",
        "Dropbear.service",
        "dropbear-initramfs.service",
        "dropbear.ssh.service",
        "dropbear_ssh.service",
        "dropbear@management.service",
        "NetworkManager.service",
        "systemd-networkd.service",
        "dbus-org.freedesktop.resolve1.service",
        "nftables.service",
        "docker.service",
        "lhm-apt-security.service",
    ],
)
def test_rejects_noncanonical_or_protected_services(service: str) -> None:
    with pytest.raises(PolicyError):
        parse_policy(WINDOW, "UTC", (service,))


def test_duplicate_services_are_rejected() -> None:
    with pytest.raises(PolicyError, match="duplicate"):
        parse_policy(WINDOW, "UTC", (SERVICE, SERVICE))


def test_creation_does_not_recreate_etc(policy_path: Path) -> None:
    policy_path.parent.parent.rmdir()
    with pytest.raises(PolicyError):
        write_policy(parse_policy(WINDOW, "UTC"))
    assert not policy_path.parent.parent.exists()


def test_missing_and_empty_allowlist_are_report_only(policy_path: Path) -> None:
    assert read_policy() is None
    policy_path.parent.mkdir(mode=0o755)
    _write_bytes(policy_path, VALID_JSON)
    policy = read_policy()
    assert policy == parse_policy(WINDOW, "UTC")
    assert policy is not None and policy.in_window(clock=lambda: START)
    assert policy.restart_services == ()


def test_atomic_creation_and_idempotent_no_clobber(policy_path: Path) -> None:
    policy = parse_policy(WINDOW, "UTC", (SERVICE,))
    with mutation_mode(dry_run=True):
        assert write_policy(policy) == "planned"
    assert not policy_path.parent.exists()
    assert write_policy(policy) == "written"
    before = policy_path.stat()
    data = policy_path.read_bytes()
    assert before.st_nlink == 1
    assert stat.S_IMODE(before.st_mode) == 0o644
    assert read_policy() == policy
    assert write_policy(policy) == "skipped"
    with pytest.raises(PolicyError, match="conflict"):
        write_policy(parse_policy(WINDOW, "UTC"))
    assert policy_path.read_bytes() == data
    assert policy_path.stat().st_ino == before.st_ino
    assert list(policy_path.parent.iterdir()) == [policy_path]


def test_concurrent_conflict_does_not_get_overwritten(
    policy_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rename = maintenance._rename_noreplace

    def install_first(parent: int, source: str, target: str) -> None:
        _write_bytes(policy_path, VALID_JSON)
        rename(parent, source, target)

    monkeypatch.setattr(maintenance, "_rename_noreplace", install_first)
    with pytest.raises(PolicyError, match="conflict"):
        write_policy(parse_policy(WINDOW, "UTC", (SERVICE,)))
    assert policy_path.read_bytes() == VALID_JSON
    assert list(policy_path.parent.iterdir()) == [policy_path]


def test_policy_is_trusted_on_publication_before_directory_fsync(
    policy_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy_path.parent.mkdir(mode=0o755)
    policy = parse_policy(WINDOW, "UTC")
    fsync = os.fsync
    observed: list[str] = []

    def record_sync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            assert read_policy() == policy
            assert list(policy_path.parent.iterdir()) == [policy_path]
            observed.append("directory")
        else:
            assert read_policy() is None
            observed.append("file")
        fsync(fd)

    monkeypatch.setattr(maintenance.os, "fsync", record_sync)
    assert write_policy(policy) == "written"
    assert observed == ["file", "directory"]


def test_unavailable_noreplace_fails_closed(
    policy_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(maintenance.ctypes, "CDLL", lambda *_args, **_kwargs: object())
    with pytest.raises(PolicyError, match="atomic no-replace rename is unavailable"):
        write_policy(parse_policy(WINDOW, "UTC"))
    assert list(policy_path.parent.iterdir()) == []


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\xff",
        b"null",
        b"1" * 10_000,
        b"{" + b" " * 16_384,
        VALID_JSON.replace(b'"timezone":"UTC"', b'"timezone":"UTC","timezone":"UTC"'),
        VALID_JSON.replace(b'"UTC"', b'"LOCAL"'),
        VALID_JSON.replace(b'"Sun"', b"3"),
        VALID_JSON[:-1] + b',"reboot":true}',
        VALID_JSON[:-1] + b',"restart_services":"example.service"}',
        VALID_JSON[:-1] + b',"restart_services":["sshd.service"]}',
    ],
)
def test_malformed_existing_policy_is_not_ignored_or_overwritten(
    policy_path: Path, data: bytes
) -> None:
    policy_path.parent.mkdir(mode=0o755)
    _write_bytes(policy_path, data)
    with pytest.raises(PolicyError):
        read_policy()
    with pytest.raises(PolicyError):
        write_policy(parse_policy(WINDOW, "UTC"))
    assert policy_path.read_bytes() == data


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "directory", "shared-write"])
def test_untrusted_policy_file_fails_closed(policy_path: Path, kind: str) -> None:
    policy_path.parent.mkdir(mode=0o755)
    other = policy_path.with_name("other")
    _write_bytes(other, VALID_JSON)
    if kind == "symlink":
        policy_path.symlink_to(other)
    elif kind == "hardlink":
        os.link(other, policy_path)
    elif kind == "fifo":
        os.mkfifo(policy_path)
    elif kind == "directory":
        policy_path.mkdir()
    else:
        policy_path.write_bytes(VALID_JSON)
        policy_path.chmod(0o664)
    with pytest.raises(PolicyError, match="untrusted policy file"):
        read_policy()
    with pytest.raises(PolicyError, match="untrusted policy file"):
        write_policy(parse_policy(WINDOW, "UTC"))


@pytest.mark.parametrize("kind", ["symlink", "shared-write"])
def test_untrusted_directory_is_not_treated_as_missing(policy_path: Path, kind: str) -> None:
    if kind == "symlink":
        other = policy_path.parent.with_name("other")
        other.mkdir()
        policy_path.parent.symlink_to(other, target_is_directory=True)
    else:
        policy_path.parent.mkdir()
        policy_path.parent.chmod(0o777)
    with pytest.raises(PolicyError):
        read_policy()
    with pytest.raises(PolicyError):
        write_policy(parse_policy(WINDOW, "UTC"))
    assert not policy_path.exists()
