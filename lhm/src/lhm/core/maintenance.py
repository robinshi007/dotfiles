"""Trusted, report-only-by-default policy for weekly update maintenance."""

import ctypes
import json
import os
import re
import stat
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from lhm.core.files import WriteOutcome
from lhm.core.mutations import mutations_allowed

POLICY_PATH = Path("/etc/lhm/updates-window.json")
_ROOT_UID = 0
_MAX_POLICY_BYTES = 16_384
_WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_TIME = r"(?:[01][0-9]|2[0-3]):[0-5][0-9]"
_SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,246}\.service")
_PROTECTED = frozenset(
    {
        "apparmor",
        "apt",
        "auditd",
        "caddy",
        "connman",
        "containerd",
        "cron",
        "dbus",
        "dhclient",
        "dhcpcd",
        "docker",
        "dropbear",
        "fail2ban",
        "firewalld",
        "getty",
        "halt",
        "init",
        "ip6tables",
        "iptables",
        "kexec",
        "kubelet",
        "lhm",
        "netfilter-persistent",
        "netplan",
        "network",
        "networkd",
        "networking",
        "networkmanager",
        "nftables",
        "polkit",
        "poweroff",
        "reboot",
        "resolved",
        "resolvconf",
        "shutdown",
        "ssh",
        "sshd",
        "sudo",
        "systemd",
        "ufw",
        "unattended-upgrades",
        "wpa_supplicant",
    }
)
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
_RENAME_NOREPLACE = 1


class PolicyError(ValueError):
    """The policy is invalid, untrusted, or conflicts with existing configuration."""


def validate_service_name(name: str) -> str:
    """Accept only literal static service names; reject known critical names."""
    if not isinstance(name, str) or not _SERVICE.fullmatch(name):
        raise PolicyError(f"expected a canonical static .service name: {name!r}")
    stem = name.removesuffix(".service").lower()
    if any(
        stem == family or stem.startswith((f"{family}-", f"{family}.", f"{family}_"))
        for family in _PROTECTED
    ):
        raise PolicyError(f"protected service cannot be restarted: {name}")
    return name


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _instant(clock: Callable[[], datetime]) -> datetime:
    now = clock()
    if now.utcoffset() is None:
        raise PolicyError("maintenance clock must be timezone-aware")
    return now.astimezone(UTC)


@dataclass(frozen=True)
class MaintenancePolicy:
    weekday: str
    start: str
    end: str
    restart_services: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.weekday not in _WEEKDAYS:
            raise PolicyError("maintenance weekday must be Mon, Tue, Wed, Thu, Fri, Sat or Sun")
        if not all(
            isinstance(value, str) and re.fullmatch(_TIME, value)
            for value in (self.start, self.end)
        ):
            raise PolicyError("maintenance start and end must be HH:MM")
        if self.start >= self.end:
            raise PolicyError("maintenance end must follow start on the same UTC day")
        if not isinstance(self.restart_services, tuple):
            raise PolicyError("restart_services must be a tuple of service names")
        for name in self.restart_services:
            validate_service_name(name)
        if len(set(self.restart_services)) != len(self.restart_services):
            raise PolicyError("restart_services contains duplicate service names")

    @property
    def window(self) -> str:
        return f"{self.weekday} {self.start}-{self.end}"

    @property
    def calendar(self) -> str:
        """A systemd OnCalendar expression for the start of the window."""
        return f"{self.weekday} *-*-* {self.start}:00 UTC"

    def _bounds(self, day: datetime) -> tuple[datetime, datetime]:
        return (
            day.replace(hour=int(self.start[:2]), minute=int(self.start[3:])),
            day.replace(hour=int(self.end[:2]), minute=int(self.end[3:])),
        )

    def in_window(self, *, clock: Callable[[], datetime] = _utc_now) -> bool:
        now = _instant(clock)
        if now.weekday() != _WEEKDAYS.index(self.weekday):
            return False
        start, end = self._bounds(now.replace(second=0, microsecond=0))
        return start <= now < end

    def next_window(self, *, clock: Callable[[], datetime] = _utc_now) -> tuple[datetime, datetime]:
        """Return the current window if open, otherwise the next one, in UTC."""
        now = _instant(clock)
        days = (_WEEKDAYS.index(self.weekday) - now.weekday()) % 7
        day = now.replace(second=0, microsecond=0) + timedelta(days=days)
        start, end = self._bounds(day)
        if now >= end:
            return start + timedelta(days=7), end + timedelta(days=7)
        return start, end

    def allows_restart(self, service: str, *, clock: Callable[[], datetime] = _utc_now) -> bool:
        """Policy permission only; the caller must verify the host unit identity."""
        return service in self.restart_services and self.in_window(clock=clock)


def parse_policy(
    window: str, timezone: str, restart_services: tuple[str, ...] = ()
) -> MaintenancePolicy:
    """Parse 'Sun 03:00-04:00' plus an explicitly chosen UTC timezone."""
    if timezone != "UTC":
        raise PolicyError("maintenance timezone must be UTC")
    match = re.fullmatch(rf"([A-Za-z]{{3}}) ({_TIME})-({_TIME})", window)
    if match is None:
        raise PolicyError("maintenance window must be in 'Sun 03:00-04:00' format")
    return MaintenancePolicy(match[1], match[2], match[3], restart_services)


def _open_root() -> int:
    return os.open("/", _DIR_FLAGS)


@contextmanager
def _trusted_parent(path: Path, *, create: bool = False) -> Iterator[int | None]:
    if path.anchor != "/" or ".." in path.parts or not path.name:
        raise PolicyError(f"invalid policy path: {path}")
    fd = _open_root()
    try:
        parents = path.parts[1:-1]
        for index in range(len(parents) + 1):
            info = os.fstat(fd)
            if info.st_uid != _ROOT_UID or info.st_mode & 0o022:
                raise PolicyError(f"untrusted policy directory: {Path(*path.parts[: index + 1])}")
            if index == len(parents):
                yield fd
                return
            component = parents[index]
            try:
                child = os.open(component, _DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    yield None
                    return
                if index != len(parents) - 1:
                    raise
                try:
                    os.mkdir(component, 0o755, dir_fd=fd)
                except FileExistsError:
                    pass
                else:
                    os.fsync(fd)
                child = os.open(component, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
    finally:
        os.close(fd)


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise PolicyError("duplicate maintenance policy field")
    return fields


def _decode(data: bytes) -> MaintenancePolicy:
    if len(data) > _MAX_POLICY_BYTES:
        raise PolicyError("maintenance policy is too large")
    try:
        fields: object = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_fields)
    except PolicyError:
        raise
    except (ValueError, RecursionError) as exc:
        raise PolicyError("invalid maintenance policy JSON") from exc
    required = {"timezone", "weekday", "start", "end"}
    if not isinstance(fields, dict) or not required <= fields.keys() <= required | {
        "restart_services"
    }:
        raise PolicyError("unexpected or missing maintenance policy fields")
    if fields["timezone"] != "UTC":
        raise PolicyError("maintenance timezone must be UTC")
    weekday, start, end = fields["weekday"], fields["start"], fields["end"]
    if not isinstance(weekday, str) or not isinstance(start, str) or not isinstance(end, str):
        raise PolicyError("maintenance weekday, start and end must be strings")
    services = fields.get("restart_services", [])
    if not isinstance(services, list) or not all(isinstance(name, str) for name in services):
        raise PolicyError("restart_services must be a list of service names")
    return MaintenancePolicy(weekday, start, end, tuple(services))


def _trusted_file(info: os.stat_result) -> bool:
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == _ROOT_UID
        and not info.st_mode & 0o022
        and info.st_nlink == 1
    )


def _read_policy(
    parent: int,
    path: Path,
    *,
    durable: MaintenancePolicy | None = None,
) -> MaintenancePolicy | None:
    try:
        named = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not _trusted_file(named):
        raise PolicyError(f"untrusted policy file: {path}")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path.name, flags, dir_fd=parent)
    with os.fdopen(fd, "rb") as handle:
        before = os.fstat(fd)
        if not _trusted_file(before):
            raise PolicyError(f"untrusted policy file: {path}")
        if not os.path.samestat(named, before):
            raise PolicyError(f"policy changed during open: {path}")
        data = handle.read(_MAX_POLICY_BYTES + 1)
        if os.fstat(fd).st_ctime_ns != before.st_ctime_ns:
            raise PolicyError(f"policy changed during read: {path}")
        policy = _decode(data)
        if durable is not None:
            _existing(policy, durable, path)
            os.fsync(fd)
            os.fsync(parent)
            after = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            if (
                not _trusted_file(after)
                or not os.path.samestat(before, after)
                or before.st_ctime_ns != after.st_ctime_ns
            ):
                raise PolicyError(f"policy changed during durability verification: {path}")
        return policy


def read_policy(path: Path = POLICY_PATH) -> MaintenancePolicy | None:
    """Return None only for an absent policy; invalid or unsafe files raise."""
    try:
        with _trusted_parent(path) as parent:
            return _read_policy(parent, path) if parent is not None else None
    except OSError as exc:
        raise PolicyError(f"cannot read maintenance policy: {path}: {exc}") from exc


def ensure_policy_durable(policy: MaintenancePolicy, path: Path = POLICY_PATH) -> None:
    """Fsync the existing matching file and its trusted parent before committing."""
    try:
        with _trusted_parent(path) as parent:
            if parent is None or _read_policy(parent, path, durable=policy) is None:
                raise PolicyError(f"trusted maintenance policy is missing: {path}")
    except OSError as exc:
        raise PolicyError(f"cannot verify maintenance policy durability: {path}: {exc}") from exc


def _existing(
    current: MaintenancePolicy | None, requested: MaintenancePolicy, path: Path
) -> WriteOutcome:
    if current != requested:
        raise PolicyError(f"existing maintenance policy conflict; left unchanged: {path}")
    return "skipped"


def _rename_noreplace(parent: int, source: str, target: str) -> None:
    try:
        renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError as exc:
        raise PolicyError("atomic no-replace rename is unavailable") from exc
    renameat2.argtypes = (
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    )
    renameat2.restype = ctypes.c_int
    if renameat2(parent, os.fsencode(source), parent, os.fsencode(target), _RENAME_NOREPLACE) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), source, None, target)


def _publish(parent: int, name: str, data: bytes) -> None:
    temporary = f".updates-window-{uuid4().hex}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open(temporary, flags, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fchmod(fd, 0o644)
            os.fsync(fd)
        _rename_noreplace(parent, temporary, name)
    except BaseException:
        os.unlink(temporary, dir_fd=parent)
        raise
    os.fsync(parent)


def write_policy(policy: MaintenancePolicy, path: Path = POLICY_PATH) -> WriteOutcome:
    """Create the policy atomically, skip an identical one, never replace another."""
    fields = {
        "timezone": "UTC",
        "weekday": policy.weekday,
        "start": policy.start,
        "end": policy.end,
        "restart_services": policy.restart_services,
    }
    data = (json.dumps(fields, indent=2) + "\n").encode("ascii")
    if len(data) > _MAX_POLICY_BYTES:
        raise PolicyError("maintenance policy is too large")
    current = read_policy(path)
    if current is not None:
        return _existing(current, policy, path)
    if not mutations_allowed():
        return "planned"
    if os.geteuid() != _ROOT_UID:
        raise PolicyError("writing maintenance policy requires root")
    try:
        with _trusted_parent(path, create=True) as parent:
            assert parent is not None  # create either opens the directory or raises
            try:
                _publish(parent, path.name, data)
            except FileExistsError:
                return _existing(_read_policy(parent, path), policy, path)
    except OSError as exc:
        raise PolicyError(f"cannot write maintenance policy: {path}: {exc}") from exc
    return "written"
