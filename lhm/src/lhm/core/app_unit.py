"""Read-only, fail-closed eligibility oracle for a local systemd application unit."""

import errno
import hashlib
import json
import os
import re
import stat
import struct
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field, replace
from enum import StrEnum
from itertools import pairwise
from pathlib import Path, PurePosixPath
from typing import Protocol

from lhm.core.runner import Runner

_UNIT_DIR = PurePosixPath("/etc/systemd/system")
_STATE_DIR = PurePosixPath("/var/lib")
_DROPIN = "99-lhm-app-sandbox.conf"
_BUS = "org.freedesktop.systemd1"
_MANAGER = "/org/freedesktop/systemd1"
_BUS_ADDRESS = "--address=unix:path=/run/dbus/system_bus_socket"
_SYSTEMD_VERSIONS = {249, 252, 255, 257, 258, 259}
_VERSION = re.compile(
    r"([0-9]{3})(?:[.+~-][A-Za-z0-9][A-Za-z0-9.+:~_-]*)?"
    r"(?: \(([0-9]{3})(?:[.+~-][A-Za-z0-9][A-Za-z0-9.+:~_-]*)?\))?"
)
_STOP_EDGES = (
    "RequiredBy",
    "RequisiteOf",
    "BoundBy",
    "ConsistsOf",
    "PropagatesStopTo",
    "ConflictedBy",
    "PartOf",
    "StopPropagatedFrom",
    "Requisite",
    "BindsTo",
    "PropagatesReloadTo",
    "ReloadPropagatedFrom",
    "JoinsNamespaceOf",
    "OnFailure",
    "OnSuccess",
    "OnFailureOf",
    "OnSuccessOf",
    "Triggers",
    "TriggeredBy",
)
_MOUNT_DEPS = {"-.mount", "tmp.mount", "var.mount", "var-lib.mount", "var-tmp.mount"}
_PROP_TYPES = {
    **dict.fromkeys(
        (
            *_STOP_EDGES,
            "Requires",
            "Wants",
            "WantedBy",
            "Conflicts",
            "Upholds",
            "UpheldBy",
            "UnitPath",
            "Before",
            "After",
            "Names",
            "DropInPaths",
        ),
        "as",
    ),
    "MainPID": "u",
    "ControlPID": "u",
    "Job": "(uo)",
    "InvocationID": "ay",
    "Version": "s",
}
_ROOT_UID = 0
_BASENAME = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
_PATH = re.compile(r"/[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)*")
_PROTECTED = re.compile(
    r"(?:systemd|dbus|ssh[d]?|sudo|apt|unattended-upgrades|cron|anacron|"
    r"networking|network-manager|networkmanager|resolved|polkit|auditd|rsyslog|"
    r"local-fs|remote-fs|emergency|rescue|reboot|poweroff|shutdown|"
    r"getty|serial-getty|login|udev|snapd|ufw|firewalld|nftables|"
    r"nginx|caddy|fail2ban|docker|containerd|lhm)(?:-|$)",
    re.IGNORECASE,
)
_INTERPRETER = re.compile(
    r"(?:sh|bash|dash|zsh|fish|ksh|ash|busybox|toybox|env|"
    r"python|pypy|perl|ruby|node|nodejs|php|lua|luajit|java|js|"
    r"tclsh|wish|awk|gawk|mawk|sed|make|deno|bun)(?:[0-9.]*)",
    re.IGNORECASE,
)
_LOCAL_BIN = tuple(PurePosixPath(f"/usr/local/{part}") for part in ("bin", "sbin", "libexec"))
_VENDOR_DIRS = tuple(
    PurePosixPath(path)
    for path in ("/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")
)
_ENROLL_LOOKUP = tuple(
    PurePosixPath(path)
    for path in (
        "/etc/systemd/system.control",
        "/etc/systemd/system.attached",
        "/run/systemd/system.control",
        "/run/systemd/transient",
        "/run/systemd/generator.early",
        "/run/systemd/system",
        "/run/systemd/system.attached",
        "/run/systemd/generator",
        "/run/systemd/generator.late",
    )
)
_LIBEXEC = PurePosixPath("/usr/local/libexec")
_DBUS_PATH = re.compile(r"/(?:[a-zA-Z0-9_]+(?:/[a-zA-Z0-9_]+)*)?")
_ACTIVATION_SUFFIXES = (".service", ".socket", ".timer", ".path")
_DPKG_DIR = PurePosixPath("/var/lib/dpkg")
_PACKAGE = rb"[a-z0-9][a-z0-9+.-]+"
_ARCH = rb"[a-z0-9][a-z0-9-]*"
_DPKG_LIST = re.compile(rb"%s(?::%s)?\.list" % (_PACKAGE, _ARCH))
_EMPTY_ARRAYS = (
    "ExecCondition",
    "ExecStartPre",
    "ExecStartPost",
    "ExecReload",
    "ExecStop",
    "ExecStopPost",
    "Environment",
    "EnvironmentFiles",
    "PassEnvironment",
    "UnsetEnvironment",
    "SupplementaryGroups",
    "RuntimeDirectory",
    "CacheDirectory",
    "LogsDirectory",
    "ConfigurationDirectory",
    "ReadWritePaths",
    "ReadOnlyPaths",
    "InaccessiblePaths",
    "BindPaths",
    "BindReadOnlyPaths",
)
_SANDBOX = {
    "NoNewPrivileges": "yes",
    "PrivateTmp": "yes",
    "ProtectSystem": "strict",
    "ProtectHome": "yes",
    "StateDirectoryMode": "0750",
    "UMask": "0027",
    "CapabilityBoundingSet": "",
    "AmbientCapabilities": "",
}


class AppUnitError(ValueError):
    """The unit is unsupported, unverifiable, or has unknown drift."""


class AppUnitDisposition(StrEnum):
    APPLY = "apply"
    CONFIGURED = "configured"
    CURRENT = "current"


@dataclass(frozen=True)
class AppProcess:
    pid: int
    start_ticks: int
    invocation_id: str


@dataclass(frozen=True)
class AppUnit:
    basename: str
    unit: str
    dropin_path: Path
    dropin: str
    disposition: AppUnitDisposition
    active_state: str
    evidence: str = field(default="", repr=False)
    process: AppProcess | None = None
    enrolled_base: bool = False


@dataclass(frozen=True)
class EnrollmentPlan:
    basename: str
    unit: str
    fragment_path: Path
    base: str
    dropin_path: Path
    dropin: str
    evidence: str = field(repr=False)


class EnrollmentManagerCall(Protocol):
    """Manager methods on the caller's durable, transaction-scoped D-Bus connection."""

    def __call__(self, method: str, reply_signature: str, /, *args: str) -> object: ...


def normalize_app_name(service: str) -> str:
    """Accept a plain lowercase app/account basename, optionally with .service."""
    name = service.removesuffix(".service")
    if (
        name == "private"
        or len(name) > 32
        or not _BASENAME.fullmatch(name)
        or _PROTECTED.match(name)
    ):
        raise AppUnitError("unsupported or protected application service name")
    return name


def _sandbox_properties(name: str) -> dict[str, str]:
    return {"User": name, "Group": name, "StateDirectory": name, **_SANDBOX}


def _dropin(name: str) -> str:
    return "[Service]\n" + "".join(f"{k}={v}\n" for k, v in _sandbox_properties(name).items())


def _enrollment_base(name: str) -> str:
    return (
        f"[Service]\nUser={name}\nGroup={name}\n"
        f"Type=exec\nRestart=no\nExecStart={_LIBEXEC / name}\n"
    )


def _logical_path(value: str) -> PurePosixPath:
    path = PurePosixPath(value)
    if not _PATH.fullmatch(value) or str(path) != value or ".." in path.parts:
        raise AppUnitError("unsupported application/systemd path")
    return path


def _host(root: Path, path: PurePosixPath) -> Path:
    return root.joinpath(*path.parts[1:])


def _lstat(path: Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def _trusted(path: Path, *, directory: bool, mode: int = 0) -> os.stat_result:
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if (
        not kind(info.st_mode)
        or info.st_uid != _ROOT_UID
        or info.st_mode & 0o022
        or info.st_mode & mode != mode
        or (not directory and (info.st_nlink != 1 or info.st_mode & 0o7000))
    ):
        raise AppUnitError("application path is not a trusted root-owned file or directory")
    return info


def _trusted_path(
    root: Path, path: PurePosixPath, *, directory: bool = False, public: bool = False, mode: int = 0
) -> Path:
    for parent in reversed(path.parents):
        _trusted(_host(root, parent), directory=True, mode=0o001 if public else 0)
    actual = _host(root, path)
    _trusted(actual, directory=directory, mode=mode)
    return actual


def _read(path: Path) -> str:
    data = _read_prefix(path, 65_537)
    if len(data) > 65_536:
        raise AppUnitError("application unit or drop-in exceeds the supported size")
    return data.decode("utf-8")


def _read_prefix(path: Path, length: int) -> bytes:
    with os.fdopen(os.open(path, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY), "rb") as file:
        if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            raise AppUnitError("application path is no longer a regular file")
        return file.read(length)


def _file_identity(info: os.stat_result) -> tuple[int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns


def _enrollment_elf(fd: int, header: bytes, length: int) -> None:
    # Enrollment only accepts reviewed native 64-bit Linux ELF ABIs. An ELF
    # magic number, ET_DYN shared object, or header-only stub is not sufficient.
    abi = {
        "x86_64": (62, b"/lib64/ld-linux-x86-64.so.2\0"),
        "aarch64": (183, b"/lib/ld-linux-aarch64.so.1\0"),
    }.get(os.uname().machine)
    if (
        len(header) != 64
        or header[:7] != b"\x7fELF\x02\x01\x01"
        or header[7:9] not in (b"\x00\x00", b"\x03\x00")
        or abi is None
    ):
        raise AppUnitError("enrollment requires a supported native Linux ELF executable")
    _, kind, arch, version, entry, phoff, _, _, ehsize, phsize, phnum, *_ = struct.unpack(
        "<16sHHIQQQIHHHHHH", header
    )
    if (
        kind not in (2, 3)
        or arch != abi[0]
        or version != 1
        or entry == 0
        or ehsize != 64
        or phsize != 56
        or not 1 <= phnum <= 128
        or not ehsize <= phoff <= length - phsize * phnum
    ):
        raise AppUnitError("enrollment requires a supported native Linux ELF executable")
    table = os.pread(fd, phsize * phnum, phoff)
    if len(table) != phsize * phnum:
        raise AppUnitError("incomplete enrollment ELF program headers")
    entry_backed = False
    interpreter = False
    page_size = os.sysconf("SC_PAGE_SIZE")
    for segment, flags, offset, vaddr, _, filesz, memsz, align in struct.iter_unpack(
        "<IIQQQQQQ", table
    ):
        if segment == 3:  # PT_INTERP
            if (
                interpreter
                or filesz != len(abi[1])
                or offset + filesz > length
                or os.pread(fd, filesz, offset) != abi[1]
            ):
                raise AppUnitError("unsupported enrollment ELF interpreter")
            interpreter = True
        if segment != 1:  # PT_LOAD
            continue
        if (
            filesz > memsz
            or offset + filesz > length
            or vaddr + memsz >= 2**64
            or (vaddr - offset) % page_size
            or (align > 1 and (align & (align - 1) or (vaddr - offset) % align))
        ):
            raise AppUnitError("invalid enrollment ELF load segment")
        if (
            flags & 1
            and vaddr <= entry < vaddr + filesz
            and offset + (entry - vaddr) >= phoff + len(table)
        ):
            entry_backed = True
    if not entry_backed:
        raise AppUnitError("enrollment ELF has no file-backed executable entry")


def _native_executable(
    root: Path, value: str, *, enrollment: bool = False
) -> tuple[Path, os.stat_result, str]:
    logical = _logical_path(value)
    if not any(logical.is_relative_to(parent) for parent in _LOCAL_BIN):
        raise AppUnitError("ExecStart must use a local administrator executable")
    if _INTERPRETER.fullmatch(logical.name):
        raise AppUnitError("ExecStart cannot use a shell or interpreter")
    executable = _trusted_path(root, logical, public=True, mode=0o005)
    trusted = _trusted(executable, directory=False, mode=0o005)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(executable, flags), "rb") as handle:
        fd = handle.fileno()
        opened = os.fstat(fd)
        if _file_identity(opened) != _file_identity(trusted):
            raise AppUnitError("application ELF changed during inspection")
        header = handle.read(64)
        try:
            os.getxattr(fd, "security.capability")
        except OSError as exc:
            if exc.errno != errno.ENODATA:
                raise
        else:
            raise AppUnitError("ExecStart executable has file capabilities")
        if enrollment:
            _enrollment_elf(fd, header, opened.st_size)
            handle.seek(0)
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
        else:
            digest = ""
        if _file_identity(os.fstat(fd)) != _file_identity(opened):
            raise AppUnitError("application ELF changed during inspection")
    if _file_identity(_trusted(executable, directory=False, mode=0o005)) != _file_identity(opened):
        raise AppUnitError("application ELF path changed during inspection")
    if (
        len(header) < 52
        or header[:4] != b"\x7fELF"
        or header[4] not in (1, 2)
        or header[5] not in (1, 2)
        or header[6] != 1
    ):
        raise AppUnitError("ExecStart must be a native ELF executable")
    order = "little" if header[5] == 1 else "big"
    size = 4 if header[4] == 1 else 8
    if (
        len(header) < (52 if size == 4 else 64)
        or int.from_bytes(header[16:18], order) not in (2, 3)
        or int.from_bytes(header[24 : 24 + size], order) == 0
    ):
        raise AppUnitError("ExecStart must be a native ELF executable")
    return executable, opened, digest


@dataclass(frozen=True)
class _StaticService:
    unit_type: str
    restart: str
    description: str
    argv: list[str]
    executable: Path
    elf: os.stat_result
    config: Path | None
    dedicated: bool


def _static_service(root: Path, name: str, text: str) -> _StaticService:
    # Inline identity is allowed only for the exact enrollment-generated base.
    if text == _enrollment_base(name):
        argv = [str(_LIBEXEC / name)]
        exe, elf, _ = _native_executable(root, argv[0], enrollment=True)
        return _StaticService("exec", "no", "", argv, exe, elf, None, True)
    # An allowlist, not an INI approximation of systemd's full syntax.
    sections = {
        "Unit": {"Description"},
        "Service": {"Type", "ExecStart", "Restart"},
        "Install": {"WantedBy"},
    }
    values: dict[str, dict[str, str]] = {}
    current = ""
    if any(ord(ch) < 32 and ch not in "\n\t" for ch in text) or any(
        line.rstrip().endswith("\\") for line in text.split("\n")
    ):
        raise AppUnitError("unsupported application unit syntax")
    for line in text.split("\n"):
        line = line.strip(" \t")
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            if current not in sections or current in values:
                raise AppUnitError("unsupported or repeated application unit section")
            values[current] = {}
            continue
        key, sep, value = line.partition("=")
        key, value = key.strip(" \t"), value.strip(" \t")
        if not sep or key not in sections.get(current, ()) or key in values[current]:
            raise AppUnitError("unsupported or repeated application unit directive")
        values[current][key] = value
    service = values.get("Service", {})
    unit_type = service.get("Type", "simple")
    restart = service.get("Restart", "no")
    install = values.get("Install", {})
    description = values.get("Unit", {}).get("Description", "")
    if (
        unit_type not in {"simple", "exec"}
        or restart not in {"no", "on-failure"}
        or (install and install != {"WantedBy": "multi-user.target"})
        or any(ch in description for ch in "\\%")
    ):
        raise AppUnitError("unsupported application unit settings")
    argv = service.get("ExecStart", "").split()
    if not argv:
        raise AppUnitError("application unit needs a single static ExecStart")
    if len(argv) == 1:
        config = None
    elif len(argv) == 2 and argv[1].startswith("--config="):
        config = argv[1].removeprefix("--config=")
    elif len(argv) == 3 and argv[1] == "--config":
        config = argv[2]
    else:
        raise AppUnitError("ExecStart accepts only an optional static --config path")
    executable, elf, _ = _native_executable(root, argv[0])
    config_path = None
    if config is not None:
        path = _logical_path(config)
        if (
            not path.is_relative_to("/etc")
            or path == PurePosixPath("/etc")
            or path.is_relative_to("/etc/systemd")
        ):
            raise AppUnitError("ExecStart configuration must be a trusted file under /etc")
        config_path = _trusted_path(root, path, public=True, mode=0o004)
    return _StaticService(
        unit_type, restart, description, argv, executable, elf, config_path, False
    )


def _properties(
    runner: Runner,
    path: str,
    interface: str,
    props: tuple[str, ...],
    *,
    types: dict[str, str] | None = None,
) -> dict[str, object]:
    cmd = [
        "/usr/bin/busctl",
        _BUS_ADDRESS,
        "--json=short",
        "get-property",
        _BUS,
        path,
        f"{_BUS}.{interface}",
    ]
    # Do not retain ExecStart, Environment, or untrusted stderr in caller-visible history.
    result = replace(runner, history=[], planned=[]).run([*cmd, *props], check=False)
    if not result.ok:
        raise AppUnitError("could not query live systemd properties")
    lines = result.stdout.rstrip("\n").split("\n")
    if len(lines) != len(props):
        raise AppUnitError("missing required systemd properties")
    observed: dict[str, object] = {}
    for key, line in zip(props, lines, strict=True):
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            raise AppUnitError("invalid systemd property output") from None
        if (
            not isinstance(value, dict)
            or value.keys() != {"type", "data"}
            or not isinstance(value["type"], str)
            or (key in _PROP_TYPES and value["type"] != _PROP_TYPES[key])
            or (types is not None and key in types and value["type"] != types[key])
        ):
            raise AppUnitError("invalid systemd property output")
        observed[key] = value["data"]
    return observed


def _manager(runner: Runner) -> tuple[int, tuple[PurePosixPath, ...]]:
    manager = _properties(runner, _MANAGER, "Manager", ("Version", "UnitPath"))
    version, value = manager["Version"], manager["UnitPath"]
    match = _VERSION.fullmatch(version) if isinstance(version, str) else None
    if (
        match is None
        or match[2] not in (None, match[1])
        or (major := int(match[1])) not in _SYSTEMD_VERSIONS
    ):
        raise AppUnitError("systemd version has no supported dependency evidence")
    if not isinstance(value, list) or not all(isinstance(path, str) for path in value):
        raise AppUnitError("invalid systemd unit lookup paths")
    paths = tuple(_logical_path(path) for path in value)
    if _UNIT_DIR not in paths:
        raise AppUnitError("local system unit directory not in live systemd lookup paths")
    return major, tuple(dict.fromkeys((*paths, *_VENDOR_DIRS)))


def _manager_call(runner: Runner, method: str, result_type: str, *args: str) -> object:
    cmd = [
        "/usr/bin/busctl",
        _BUS_ADDRESS,
        "--json=short",
        "--auto-start=no",
        "call",
        _BUS,
        _MANAGER,
        f"{_BUS}.Manager",
        method,
        *args,
    ]
    result = replace(runner, history=[], planned=[]).run(cmd, check=False, timeout=5)
    if not result.ok:
        raise AppUnitError(f"could not query systemd {method}")
    try:
        reply = json.loads(result.stdout)
    except json.JSONDecodeError:
        raise AppUnitError(f"invalid systemd {method} response") from None
    if (
        not isinstance(reply, dict)
        or reply.keys() != {"type", "data"}
        or reply["type"] != result_type
        or not isinstance(reply["data"], list)
        or len(reply["data"]) != 1
    ):
        raise AppUnitError(f"invalid systemd {method} response")
    return reply["data"][0]


def _unit_object(unit: str) -> str:
    # sd-bus escapes punctuation and leading digits in unit-name path labels.
    label = "".join(
        chr(byte)
        if (65 <= byte <= 90 or 97 <= byte <= 122 or (index > 0 and 48 <= byte <= 57))
        else f"_{byte:02x}"
        for index, byte in enumerate(unit.encode("ascii"))
    )
    return f"{_MANAGER}/unit/{label}"


def _manager_rows(runner: Runner, method: str, fields: str) -> Iterator[list[object]]:
    reply = _manager_call(runner, method, f"a({fields})")
    if not isinstance(reply, list):
        raise AppUnitError(f"invalid systemd {method} rows")
    for row in reply:
        if not isinstance(row, list) or len(row) != len(fields):
            raise AppUnitError(f"invalid systemd {method} row")
        for kind, value in zip(fields, row, strict=True):
            if kind == "u":
                valid = type(value) is int and 0 <= value < 2**32
            else:
                valid = type(value) is str and (
                    "\x00" not in value if kind == "s" else _DBUS_PATH.fullmatch(value) is not None
                )
            if not valid:
                raise AppUnitError(f"invalid systemd {method} row data")
        yield row


def _check_no_manager_job(runner: Runner, unit: str) -> None:
    for row in _manager_rows(runner, "ListJobs", "usssoo"):
        job_id, primary, kind, state, job_path, unit_path = row
        if (
            not job_id
            or not isinstance(primary, str)
            or not primary
            or not kind
            or not state
            or job_path != f"{_MANAGER}/job/{job_id}"
            or unit_path != _unit_object(primary)
        ):
            raise AppUnitError("incomplete systemd job evidence")
        if primary == unit:
            raise AppUnitError("application unit has a job in the systemd manager")


def _check_absent_manager(runner: Runner, unit: str) -> None:
    # ListUnits includes not-found stubs kept by dependency/activation edges.
    # Its rows carry only primary names; independently inspect activation aliases.
    name = unit.removesuffix(".service")
    related = {f"{name}{suffix}" for suffix in _ACTIVATION_SUFFIXES}
    for row in _manager_rows(runner, "ListUnits", "ssssssouso"):
        primary, following, path = row[0], row[5], row[6]
        if not isinstance(primary, str) or not primary or not isinstance(path, str):
            raise AppUnitError("invalid systemd unit listing")
        if primary in related or following in related or path == _unit_object(unit):
            raise AppUnitError(
                "application or activation unit already known to the systemd manager"
            )
        if path != _unit_object(primary):
            raise AppUnitError("systemd listing has an unexpected unit object path")
        if primary.endswith(_ACTIVATION_SUFFIXES):
            names = _properties(runner, path, "Unit", ("Names",))["Names"]
            if (
                not isinstance(names, list)
                or not all(type(alias) is str for alias in names)
                or primary not in names
            ):
                raise AppUnitError("invalid systemd unit alias evidence")
            if related.intersection(names):
                raise AppUnitError("application or activation alias known to the systemd manager")
    _check_no_manager_job(runner, unit)


def _enrollment_property_types(expected: dict[str, object]) -> dict[str, str]:
    types = {bool: "b", int: "u", list: "as", str: "s"}
    return {key: types[type(value)] for key, value in expected.items() if key not in _PROP_TYPES}


def _matches(live: dict[str, object], expected: dict[str, object]) -> None:
    for key, value in expected.items():
        if type(live[key]) is not type(value) or live[key] != value:
            raise AppUnitError(f"unverified live application unit property: {key}")


def _check_live(
    runner: Runner,
    name: str,
    logical: str,
    dropin: str | None,
    static: _StaticService,
    major: int,
    *,
    prestart: bool = False,
) -> tuple[str, dict[str, object], int, str]:
    argv = static.argv
    unit = f"{name}.service"
    path = _unit_object(unit)
    expected_unit: dict[str, object] = {
        "Id": unit,
        "Names": [unit],
        "LoadState": "loaded",
        "FragmentPath": logical,
        "Description": static.description or unit,
        "Transient": False,
        "NeedDaemonReload": False,
        "DropInPaths": [dropin] if dropin else [],
        "SourcePath": "",
        "DefaultDependencies": True,
        "ActiveState": "inactive" if prestart else "active",
        "SubState": "dead" if prestart else "running",
        "Job": [0, "/"],
        "Conflicts": ["shutdown.target"],
        **dict.fromkeys(_STOP_EDGES, []),
    }
    if major != 249:  # v249 does not export Upholds/UpheldBy.
        expected_unit.update(Upholds=[], UpheldBy=[])
    ordering = ("Before", "After") if prestart else ()
    live = _properties(
        runner,
        path,
        "Unit",
        (
            *expected_unit,
            "UnitFileState",
            "InvocationID",
            "Requires",
            "Wants",
            "WantedBy",
            *ordering,
        ),
        types=(
            {**_enrollment_property_types(expected_unit), "UnitFileState": "s"}
            if prestart
            else None
        ),
    )
    _matches(live, expected_unit)
    job = live["Job"]
    if not isinstance(job, list) or type(job[0]) is not int:
        raise AppUnitError("live application job state is unverifiable")
    # These are direct, live edges, not a guarantee of future transaction isolation.
    dependencies = (
        (
            "Requires",
            {"sysinit.target", "system.slice", *_MOUNT_DEPS}
            if dropin
            else {"sysinit.target", "system.slice", "-.mount"},
        ),
        ("Wants", _MOUNT_DEPS if dropin else set()),
        ("WantedBy", set() if static.dedicated else {"multi-user.target"}),
    )
    if prestart:
        dependencies += (
            ("Before", {"shutdown.target"}),
            (
                "After",
                {
                    "basic.target",
                    "sysinit.target",
                    "system.slice",
                    "systemd-journald.socket",
                    "systemd-remount-fs.service",
                    "systemd-tmpfiles-setup.service",
                    *_MOUNT_DEPS,
                },
            ),
        )
    for key, allowed in dependencies:
        deps = live[key]
        if not isinstance(deps, list) or any(
            type(dep) is not str or dep not in allowed for dep in deps
        ):
            raise AppUnitError(f"unverified live application dependency: {key}")
    requires = live["Requires"]
    if not isinstance(requires, list) or "sysinit.target" not in requires:
        raise AppUnitError("required systemd default dependency evidence is missing")
    file_states = ("static",) if static.dedicated else ("enabled", "disabled", "static")
    if live["UnitFileState"] not in file_states:
        raise AppUnitError("unsupported live application unit file state")
    if prestart:
        if live["InvocationID"] != []:
            raise AppUnitError("inactive application unit already has an invocation ID")
        invocation = ""
    else:
        invocation = _invocation(live["InvocationID"])
    expected_service: dict[str, object] = {
        "Type": static.unit_type,
        "Restart": static.restart,
        "DynamicUser": False,
        "RemainAfterExit": False,
        "WorkingDirectory": "",
        "RootDirectory": "",
        "RootImage": "",
        **dict.fromkeys(_EMPTY_ARRAYS, []),
        "User": name if dropin or static.dedicated else "",
        "Group": name if dropin or static.dedicated else "",
        "StateDirectory": [name] if dropin else [],
        "NoNewPrivileges": bool(dropin),
        "PrivateTmp": bool(dropin),
        "ProtectSystem": "strict" if dropin else "no",
        "ProtectHome": "yes" if dropin else "no",
        "AmbientCapabilities": 0,
        "StateDirectoryMode": 0o750 if dropin else 0o755,
        "UMask": 0o027 if dropin else 0o022,
        "ControlPID": 0,
    }
    if dropin:
        expected_service["CapabilityBoundingSet"] = 0
    service_types = None
    if prestart:
        if major >= 257:
            expected_service["PrivateTmpEx"] = "connected"
        service_types = {
            **_enrollment_property_types(expected_service),
            **dict.fromkeys(
                (key for key in _EMPTY_ARRAYS if key.startswith("Exec")), "a(sasbttttuii)"
            ),
            "EnvironmentFiles": "a(sb)",
            "BindPaths": "a(ssbt)",
            "BindReadOnlyPaths": "a(ssbt)",
            "AmbientCapabilities": "t",
            "CapabilityBoundingSet": "t",
            "ExecStartEx": "a(sasasttttuii)",
        }
    service = _properties(
        runner, path, "Service", (*expected_service, "ExecStartEx", "MainPID"), types=service_types
    )
    _matches(service, expected_service)
    pid = service["MainPID"]
    if type(pid) is not int or (pid != 0 if prestart else not 1 < pid < 2**31):
        raise AppUnitError("live application MainPID is unavailable")
    commands = service["ExecStartEx"]
    if (
        not isinstance(commands, list)
        or len(commands) != 1
        or not isinstance(commands[0], list)
        or len(commands[0]) != 10
        or commands[0][:3] != [argv[0], argv, []]
        or (prestart and any(type(value) is not int or value for value in commands[0][3:]))
    ):
        raise AppUnitError("live ExecStart differs from the supported static command")
    return path, live, pid, invocation


def _invocation(value: object) -> str:
    if (
        not isinstance(value, list)
        or len(value) != 16
        or any(type(byte) is not int or not 0 <= byte <= 255 for byte in value)
        or not any(value)
    ):
        raise AppUnitError("live application invocation ID is unverifiable")
    return bytes(value).hex()


@contextmanager
def _fd(path: str | Path, flags: int, *, parent: int | None = None) -> Iterator[int]:
    fd = os.open(path, flags, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


_DIR_FLAGS = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW


def _proc_file(proc: int, name: str, limit: int = 65_536) -> bytes:
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(name, flags, dir_fd=proc), "rb") as handle:
        data = handle.read(limit + 1)
    if not data or len(data) > limit:
        raise AppUnitError("missing or oversized application process evidence")
    return data


def _proc_start(proc: int, pid: int) -> int:
    head, marker, tail = _proc_file(proc, "stat").rpartition(b") ")
    fields = tail.split()
    if (
        not marker
        or not head.startswith(f"{pid} (".encode())
        or len(fields) <= 19
        or fields[0] not in (b"R", b"S", b"D", b"I")
        or not fields[19].isdigit()
        or len(fields[19]) > 20
        or (ticks := int(fields[19])) == 0
    ):
        raise AppUnitError("unverifiable application process generation")
    return ticks


def _check_status(proc: int, pid: int, owner: tuple[int, int]) -> None:
    uid, gid = (str(value).encode() for value in owner)
    expected = {
        b"Pid": [str(pid).encode()],
        b"Tgid": [str(pid).encode()],
        b"Uid": [uid] * 4,
        b"Gid": [gid] * 4,
        b"Umask": [b"0027"],
        b"NoNewPrivs": [b"1"],
        **dict.fromkeys((b"CapInh", b"CapPrm", b"CapEff", b"CapBnd", b"CapAmb"), [b"0" * 16]),
    }
    seen: set[bytes] = set()
    for line in _proc_file(proc, "status").splitlines():
        key, _, value = line.partition(b":")
        if key in expected:
            if key in seen or value.split() != expected[key]:
                raise AppUnitError("running application credentials or sandbox flags differ")
            seen.add(key)
    if seen != expected.keys():
        raise AppUnitError("running application credentials or sandbox flags unavailable")


@dataclass(frozen=True)
class _Mount:
    mount_id: str
    device: str
    root: PurePosixPath
    fs: str
    mount_mode: str
    super_mode: str

    @property
    def writable(self) -> bool:
        return self.mount_mode == self.super_mode == "rw"


def _mount_path(token: str) -> PurePosixPath:
    if re.search(r"\\(?!040|011|012|134)", token):
        raise AppUnitError("unverifiable proc mount path")
    name = re.sub(r"\\(040|011|012|134)", lambda match: chr(int(match[1], 8)), token)
    path = PurePosixPath(name)
    if path.root != "/" or str(path) != name or ".." in path.parts or "\x00" in name:
        raise AppUnitError("unverifiable proc mount path")
    return path


def _mountinfo(data: bytes) -> dict[PurePosixPath, list[_Mount]]:
    mounts: dict[PurePosixPath, list[_Mount]] = {}
    ids: set[str] = set()
    for line in data.decode("utf-8").split("\n"):
        if not line:
            continue
        fields = line.split(" ")
        split = fields.index("-") if "-" in fields else -1
        if (
            split < 6
            or len(fields) != split + 4
            or not re.fullmatch(r"[1-9][0-9]*", fields[0])
            or not re.fullmatch(r"[0-9]+", fields[1])
            or not re.fullmatch(r"[0-9]+:[0-9]+", fields[2])
            or fields[0] in ids
        ):
            raise AppUnitError("unverifiable proc mount table")
        ids.add(fields[0])
        point, root = _mount_path(fields[4]), _mount_path(fields[3])
        mount_mode = [mode for mode in fields[5].split(",") if mode in ("ro", "rw")]
        super_mode = [mode for mode in fields[-1].split(",") if mode in ("ro", "rw")]
        if len(mount_mode) != 1 or len(super_mode) != 1:
            raise AppUnitError("unverifiable proc mount mode")
        mounts.setdefault(point, []).append(
            _Mount(fields[0], fields[2], root, fields[split + 1], mount_mode[0], super_mode[0])
        )
    if PurePosixPath("/") not in mounts:
        raise AppUnitError("proc mount table has no root")
    return mounts


@contextmanager
def _root_fd(root_fd: int, path: PurePosixPath, *, file_ok: bool = False) -> Iterator[int]:
    fd = os.dup(root_fd)
    try:
        for index, part in enumerate(path.parts[1:], 1):
            flags = (
                os.O_PATH | os.O_NOFOLLOW
                if file_ok and index == len(path.parts) - 1
                else _DIR_FLAGS
            )
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _root_stat(root_fd: int, path: PurePosixPath) -> os.stat_result:
    with _root_fd(root_fd, path) as fd:
        return os.fstat(fd)


def _fd_mount_id(fd: int) -> str:
    with _fd("/proc/self/fdinfo", _DIR_FLAGS) as fdinfo:
        fields = [
            line.partition(b":")[2].strip()
            for line in _proc_file(fdinfo, str(fd)).splitlines()
            if line.startswith(b"mnt_id:")
        ]
    if len(fields) != 1 or not re.fullmatch(rb"[1-9][0-9]*", fields[0]):
        raise AppUnitError("unverifiable proc fd mount ID")
    return fields[0].decode("ascii")


def _visible_mounts(
    root_fd: int, mounts: dict[PurePosixPath, list[_Mount]]
) -> dict[PurePosixPath, _Mount]:
    if all(len(rows) == 1 for rows in mounts.values()):
        return {point: rows[0] for point, rows in mounts.items()}

    # In component order, a point's strict descendants form a block right after it.
    points = sorted(mounts, key=lambda point: point.parts)
    for point, successor in pairwise(points):
        if len(mounts[point]) > 1:
            parts = point.parts
            if successor.parts[: len(parts)] == parts:
                raise AppUnitError("ambiguous proc mount stack covers a mounted subtree")

    visible: dict[PurePosixPath, _Mount] = {}
    for point, rows in mounts.items():
        if len(rows) == 1:
            visible[point] = rows[0]
            continue
        # O_PATH pins the lookup without opening a file or device for I/O.
        with _root_fd(root_fd, point, file_ok=True) as fd:
            mode = os.fstat(fd).st_mode
            if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                raise AppUnitError("unverifiable visible mount path")
            mount_id = _fd_mount_id(fd)
        matching = [row for row in rows if row.mount_id == mount_id]
        if len(matching) != 1:
            raise AppUnitError("visible mount ID does not match the expected mountpoint")
        visible[point] = matching[0]
    return visible


def _same_proc_root(proc: int, pinned: int) -> bool:
    with _fd("root", os.O_PATH | os.O_DIRECTORY, parent=proc) as current:
        return os.path.samestat(os.fstat(pinned), os.fstat(current)) and (
            _fd_mount_id(pinned) == _fd_mount_id(current)
        )


def _check_private_tmp(
    point: PurePosixPath,
    mount: _Mount,
    host: dict[PurePosixPath, _Mount],
    host_fd: int,
    proc_fd: int,
    unit: str,
) -> os.stat_result:
    private = _root_stat(proc_fd, point)
    public = _root_stat(host_fd, point)
    if not mount.writable or private.st_mode & 0o003 != 0o003 or os.path.samestat(private, public):
        raise AppUnitError("application temp directory is not a writable private mount")
    # A tmpfs missing from PID 1's mount table may still be shared by other units.
    # Require the actual directory to match systemd's protected backing for this unit.
    parent = next(candidate for candidate in (point, *point.parents) if candidate in host)
    host_mount = host[parent]
    prefix = host_mount.root / point.relative_to(parent)
    relative = mount.root.relative_to(prefix) if mount.root.is_relative_to(prefix) else None
    if (
        (mount.device, mount.fs) != (host_mount.device, host_mount.fs)
        or relative is None
        or len(relative.parts) != 2
        or relative.name != "tmp"
        or not re.fullmatch(
            rf"systemd-private-[0-9a-f]{{32}}-{re.escape(unit)}-[a-zA-Z0-9]{{6}}", relative.parts[0]
        )
    ):
        raise AppUnitError("unverified private application temp mount backing")
    wrapper = _root_stat(host_fd, point / relative.parent)
    backing = _root_stat(host_fd, point / relative)
    if (
        wrapper.st_uid != _ROOT_UID
        or stat.S_IMODE(wrapper.st_mode) != 0o700
        or not os.path.samestat(private, backing)
    ):
        raise AppUnitError("unverified private application temp mount backing")
    return private


@contextmanager
def _check_mounts(
    root: Path,
    proc: int,
    unit: str,
    state: os.stat_result,
) -> Iterator[None]:
    scope = PurePosixPath("/")
    state_path = _STATE_DIR / unit.removesuffix(".service")
    home_paths = tuple(PurePosixPath(p) for p in ("/home", "/root", "/run/user"))
    temp_paths = tuple(PurePosixPath(p) for p in ("/tmp", "/var/tmp"))
    api_paths = tuple(PurePosixPath(p) for p in ("/dev", "/proc", "/sys"))
    read_limit = 1_048_576
    with (
        _fd(root / "proc/1", _DIR_FLAGS) as host,
        _fd("ns/mnt", os.O_PATH, parent=host) as host_ns,
        _fd("ns/mnt", os.O_PATH, parent=proc) as proc_ns,
        _fd("root", os.O_PATH | os.O_DIRECTORY, parent=host) as host_fs,
        _fd("root", os.O_PATH | os.O_DIRECTORY, parent=proc) as proc_fs,
    ):
        host_namespace, namespace = os.fstat(host_ns), os.fstat(proc_ns)
        mount_data = _proc_file(proc, "mountinfo", read_limit)
        host_data = _proc_file(host, "mountinfo", read_limit)
        if (
            os.path.samestat(namespace, host_namespace)
            or not os.path.samestat(root.stat(), os.fstat(host_fs))
            or not os.path.samestat(os.fstat(host_fs), _root_stat(proc_fs, scope))
        ):
            raise AppUnitError("unverifiable private application mount namespace or root")
        rows, host_rows = _mountinfo(mount_data), _mountinfo(host_data)
        mounts = _visible_mounts(proc_fs, rows)
        host_mounts = _visible_mounts(host_fs, host_rows)
        if mounts[scope].writable or state_path not in mounts or not mounts[state_path].writable:
            raise AppUnitError("application root is not read-only or state is not mounted writable")
        allowed_writes = (*temp_paths, state_path)
        isolated = (*home_paths, *allowed_writes)
        for point, mount in mounts.items():
            if any(point != parent and point.is_relative_to(parent) for parent in isolated):
                raise AppUnitError("unverified nested application sandbox mount")
            if mount.writable and point not in allowed_writes:
                other = host_mounts.get(point)
                if (
                    not any(point.is_relative_to(api) for api in api_paths)
                    or other is None
                    or (mount.device, mount.root, mount.fs) != (other.device, other.root, other.fs)
                ):
                    raise AppUnitError("unexpected writable mount in application sandbox")
        for point in home_paths:
            if point not in mounts or mounts[point].writable:
                raise AppUnitError("application home paths are not masked")
            mask = _root_stat(proc_fs, point)
            if mask.st_uid != _ROOT_UID or stat.S_IMODE(mask.st_mode) != 0:
                raise AppUnitError("application home paths are not inaccessible")
        tmp = [
            _check_private_tmp(point, mounts[point], host_mounts, host_fs, proc_fs, unit)
            for point in temp_paths
            if point in mounts
        ]
        if len(tmp) != 2 or os.path.samestat(*tmp):
            raise AppUnitError("application private temp mounts are missing or aliased")
        actual_state = _root_stat(proc_fs, state_path)
        if any(not _root_stat(proc_fs, parent).st_mode & 0o001 for parent in state_path.parents):
            raise AppUnitError("running application state directory is not traversable")
        if not os.path.samestat(state, actual_state) or (
            state.st_uid,
            state.st_gid,
            stat.S_IMODE(state.st_mode),
        ) != (actual_state.st_uid, actual_state.st_gid, stat.S_IMODE(actual_state.st_mode)):
            raise AppUnitError("running application state mount has a different identity")
        relevant_host_points = {
            point
            for point in (scope, state_path, *temp_paths, *home_paths)
            if point in host_mounts
        } | {
            point
            for point in mounts
            if point in host_mounts and any(point.is_relative_to(api) for api in api_paths)
        }
        yield
        host_after_rows = _mountinfo(_proc_file(host, "mountinfo", read_limit))
        host_after_mounts = _visible_mounts(host_fs, host_after_rows)
        if (
            mounts != _visible_mounts(proc_fs, rows)
            or any(
                host_after_mounts.get(point) != host_mounts.get(point)
                for point in relevant_host_points
            )
            or mount_data != _proc_file(proc, "mountinfo", read_limit)
            or not _same_proc_root(proc, proc_fs)
            or not _same_proc_root(host, host_fs)
            or not os.path.samestat(root.stat(), os.fstat(host_fs))
            or not os.path.samestat(namespace, os.stat("ns/mnt", dir_fd=proc))
            or not os.path.samestat(host_namespace, os.stat("ns/mnt", dir_fd=host))
        ):
            raise AppUnitError("application mount evidence changed during inspection")


def _check_process(
    root: Path,
    runner: Runner,
    unit: str,
    target: tuple[str, dict[str, object], int, str],
    executable: os.stat_result,
    *,
    hardened: bool,
    state: os.stat_result | None,
    state_owner: tuple[int, int] | None,
) -> AppProcess:
    path, live, pid, invocation = target
    with _fd(root / "proc" / str(pid), _DIR_FLAGS) as proc, ExitStack() as evidence:
        start = _proc_start(proc, pid)
        if not os.path.samestat(executable, os.stat("exe", dir_fd=proc)):
            raise AppUnitError("running application executable differs from verified ELF")
        if hardened:
            if state_owner is None or state is None:
                raise AppUnitError("running application state ownership is unverifiable")
            _check_status(proc, pid, state_owner)
            evidence.enter_context(_check_mounts(root, proc, unit, state))
        final_unit = _properties(runner, path, "Unit", tuple(live))
        _matches(final_unit, live)
        final_service = _properties(runner, path, "Service", ("MainPID", "ControlPID"))
        _matches(final_service, {"MainPID": pid, "ControlPID": 0})
        if start != _proc_start(proc, pid) or not os.path.samestat(
            executable, os.stat("exe", dir_fd=proc)
        ):
            raise AppUnitError("application process evidence changed during inspection")
    return AppProcess(pid, start, invocation)


def _check_disk_overrides(
    root: Path,
    paths: tuple[PurePosixPath, ...],
    name: str,
    managed: Path | None,
    *,
    enrollment: bool = False,
) -> None:
    unit = f"{name}.service"
    legacy = PurePosixPath("/etc/init.d")
    init_dir = _lookup_dir(root, legacy) if enrollment else _host(root, legacy)
    if init_dir is not None and _lstat(init_dir / name) is not None:
        raise AppUnitError("competing legacy service definition")
    suffixes = (".wants", ".requires", ".upholds")
    companions = {f"{name}{suffix}" for suffix in _ACTIVATION_SUFFIXES} - {unit}
    alias_suffixes = _ACTIVATION_SUFFIXES if enrollment else (".service",)
    dropin_dirs = ["service.d", f"{unit}.d"]
    dropin_dirs.extend(f"{name[: i + 1]}.service.d" for i, char in enumerate(name) if char == "-")
    for logical in paths:
        directory = _lookup_dir(root, logical)
        if directory is None:
            continue
        for entry in directory.iterdir():
            if entry.name == unit:
                if logical != _UNIT_DIR or managed is None:
                    raise AppUnitError("competing application service fragment")
            elif entry.name in companions:
                raise AppUnitError("companion activation unit is unsupported")
            elif entry.suffix in alias_suffixes and stat.S_ISLNK(entry.lstat().st_mode):
                target = os.readlink(entry)
                target_name = Path(os.path.normpath(target)).name
                if (
                    target_name == unit
                    or (enrollment and target_name in companions)
                    or (not enrollment and entry.resolve().name == unit)
                ):
                    raise AppUnitError("application service alias is unsupported")
            elif enrollment and entry.suffix in suffixes and entry.stem != unit:
                _trusted(entry, directory=True)
                for dependency in entry.iterdir():
                    if dependency.name == unit or (
                        stat.S_ISLNK(dependency.lstat().st_mode)
                        and Path(os.readlink(dependency)).name == unit
                    ):
                        raise AppUnitError("incoming application service dependency override")
        for suffix in suffixes:
            if _lstat(directory / f"{unit}{suffix}") is not None:
                raise AppUnitError("application service dependency overrides are unsupported")
        for dirname in dropin_dirs:
            target_dir = directory / dirname
            info = _lstat(target_dir)
            if info is None:
                continue
            if (
                enrollment
                and dirname == f"{unit}.d"
                and (managed is None or target_dir != managed.parent)
            ):
                raise AppUnitError("competing application service drop-in directory")
            _trusted(target_dir, directory=True)
            for entry in target_dir.iterdir():
                if entry.suffix == ".conf" and entry != managed:
                    raise AppUnitError("competing application service drop-in")


def _lookup_dir(root: Path, path: PurePosixPath) -> Path | None:
    # Debian/Ubuntu merged-/usr systems keep this root-owned vendor search alias.
    legacy = PurePosixPath("/lib/systemd/system")
    if path == legacy:
        link = _host(root, PurePosixPath("/lib"))
        info = _lstat(link)
        if info is not None and stat.S_ISLNK(info.st_mode):
            if info.st_uid != _ROOT_UID or os.readlink(link) not in ("/usr/lib", "usr/lib"):
                raise AppUnitError("untrusted systemd vendor lookup path")
            path = PurePosixPath("/usr/lib/systemd/system")
    for prefix in (*reversed(path.parents), path):
        actual = _host(root, prefix)
        if _lstat(actual) is None:
            return None
        _trusted(actual, directory=True)
    return _host(root, path)


def _check_state(
    root: Path, name: str, *, current: bool, state_owner: tuple[int, int] | None
) -> os.stat_result | None:
    parent = _trusted_path(root, _STATE_DIR, directory=True)
    private = parent / "private"
    if _lstat(private) is not None:
        _trusted(private, directory=True)
        if _lstat(private / name) is not None:
            raise AppUnitError("private systemd state directory would conflict")
    info = _lstat(parent / name)
    if info is None:
        return None
    if (
        not current
        or state_owner is None
        or min(state_owner) <= 0
        or (info.st_uid, info.st_gid) != state_owner
        or not stat.S_ISDIR(info.st_mode)
        or stat.S_IMODE(info.st_mode) != 0o750
    ):
        raise AppUnitError("pre-existing application state directory is unsupported or drifted")
    return info


def _enrollment_name(unit: str) -> str:
    name = normalize_app_name(unit)
    if unit != f"{name}.service":
        raise AppUnitError("enrollment requires the exact canonical .service unit name")
    return name


def plan_enrollment(unit: str, *, root: Path = Path("/")) -> EnrollmentPlan:
    """Render the fixed deployment after checking the trusted native executable."""
    name = _enrollment_name(unit)
    try:
        _, info, digest = _native_executable(root, str(_LIBEXEC / name), enrollment=True)
    except (OSError, UnicodeError, RuntimeError):
        raise AppUnitError("could not verify the fixed enrollment executable") from None
    return EnrollmentPlan(
        name,
        unit,
        _host(root, _UNIT_DIR / unit),
        _enrollment_base(name),
        _host(root, _UNIT_DIR / f"{unit}.d" / _DROPIN),
        _dropin(name),
        hashlib.sha256(repr((_file_identity(info), digest)).encode()).hexdigest(),
    )


def _dpkg_file(path: Path, stamps: dict[Path, tuple[int, int, int, int]]) -> bytes:
    stamp = _file_identity(_trusted(path, directory=False))
    if not 0 < stamp[2] <= 32 * 1024 * 1024:
        raise AppUnitError("empty or oversized dpkg ownership metadata")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        if _file_identity(os.fstat(file.fileno())) != stamp:
            raise AppUnitError("dpkg ownership metadata changed")
        data = file.read(stamp[2] + 1)
        if len(data) != stamp[2] or _file_identity(os.fstat(file.fileno())) != stamp:
            raise AppUnitError("dpkg ownership metadata changed")
    if not data.endswith(b"\n") or b"\x00" in data or b"\r" in data:
        raise AppUnitError("malformed dpkg ownership metadata")
    stamps[path] = stamp
    return data


def _dpkg_status(data: bytes, lists: set[bytes], check_path: Callable[[bytes], None]) -> None:
    seen: set[tuple[bytes, bytes]] = set()
    installed = False
    for record in data.rstrip(b"\n").split(b"\n\n"):
        fields: dict[bytes, bytes] = {}
        key = b""
        for line in record.split(b"\n"):
            if line.startswith((b" ", b"\t")) and key:
                if key == b"conffiles":
                    match = re.fullmatch(rb"[ \t]+(/.+) [a-f0-9]{32}(?: obsolete)?", line)
                    if match is None:
                        raise AppUnitError("malformed dpkg conffile evidence")
                    check_path(match[1])
                elif key in {b"package", b"architecture", b"status", b"multi-arch"}:
                    raise AppUnitError("malformed dpkg package identity")
                continue
            raw_key, sep, value = line.partition(b":")
            key = raw_key.lower()
            if not sep or not re.fullmatch(rb"[a-z0-9][a-z0-9-]*", key) or key in fields:
                raise AppUnitError("malformed dpkg package status database")
            fields[key] = value.strip()
        package, arch, status = (
            fields.get(key, b"") for key in (b"package", b"architecture", b"status")
        )
        multiarch = fields.get(b"multi-arch", b"no")
        if (
            not re.fullmatch(_PACKAGE, package)
            or not re.fullmatch(_ARCH, arch)
            or not re.fullmatch(
                rb"(?:unknown|install|hold|deinstall|purge) ok "
                rb"(?:installed|config-files|not-installed)",
                status,
            )
            or multiarch not in {b"no", b"same", b"foreign", b"allowed"}
            or fields.get(b"conffiles", b"")
            or (package, arch) in seen
        ):
            raise AppUnitError("unsupported or incomplete dpkg package status")
        seen.add((package, arch))
        if status.endswith(b" installed"):
            installed = True
            candidates = {package + b":" + arch + b".list"}
            if multiarch != b"same":
                candidates.add(package + b".list")
            if not candidates & lists:
                raise AppUnitError("installed package is missing its dpkg file list")
    if not installed:
        raise AppUnitError("missing installed package ownership evidence")


def _dpkg_unowned(root: Path, name: str, paths: tuple[PurePosixPath, ...]) -> str:
    info = _trusted_path(root, _DPKG_DIR / "info", directory=True)
    updates = _trusted_path(root, _DPKG_DIR / "updates", directory=True)
    dirs = (info.parent, info, updates)
    dir_stamps = [_file_identity(_trusted(path, directory=True)) for path in dirs]
    if any(updates.iterdir()):
        raise AppUnitError("dpkg has pending ownership database updates")
    unit = f"{name}.service"
    names = {f"{name}{suffix}" for suffix in _ACTIVATION_SUFFIXES}
    exact = {
        os.fsencode(path)
        for path in (
            PurePosixPath("/etc/init.d") / name,
            _LIBEXEC / name,
            _STATE_DIR / name,
            _STATE_DIR / "private" / name,
            _UNIT_DIR / f".{unit}.d.lhm.lock",
            *(path / basename for path in paths for basename in names),
        )
    }
    dependency_suffixes = (b".wants", b".requires", b".upholds")
    containers = {
        os.fsencode(path / f"{basename}{suffix}")
        for path in paths
        for basename in names
        for suffix in (".d", ".wants", ".requires", ".upholds")
    }
    container_prefixes = tuple(path + b"/" for path in containers)
    directories = {os.fsencode(path) for path in paths}
    type_dropins = {
        os.fsencode(path / dirname)
        for path in paths
        for dirname in (
            "service.d",
            *(f"{name[: i + 1]}.service.d" for i, char in enumerate(name) if char == "-"),
        )
    }
    owned_names = {os.fsencode(basename) for basename in names}

    def check_path(path: bytes) -> None:
        if path in (b"/", b"/."):
            return
        if not path.startswith(b"/") or set(path.split(b"/")[1:]) & {b"", b".", b".."}:
            raise AppUnitError("malformed path in dpkg ownership metadata")
        parent, _, basename = path.rpartition(b"/")
        if (
            path in exact
            or path in containers
            or path.startswith(container_prefixes)
            or (basename.endswith(b".conf") and parent in type_dropins)
            or (
                basename in owned_names
                and parent.endswith(dependency_suffixes)
                and parent.rpartition(b"/")[0] in directories
            )
        ):
            raise AppUnitError("dpkg records ownership of an application enrollment path")

    file_lists = sorted(path for path in info.iterdir() if path.name.endswith(".list"))
    list_names = {os.fsencode(path.name) for path in file_lists}
    if not list_names or any(not _DPKG_LIST.fullmatch(filename) for filename in list_names):
        raise AppUnitError("unverifiable dpkg package file lists")
    status = _trusted_path(root, _DPKG_DIR / "status")
    stamps: dict[Path, tuple[int, int, int, int]] = {}
    _dpkg_status(_dpkg_file(status, stamps), list_names, check_path)
    for package_list in file_lists:
        for path in _dpkg_file(package_list, stamps).split(b"\n")[:-1]:
            check_path(path)
    if dir_stamps != [_file_identity(_trusted(path, directory=True)) for path in dirs] or any(
        _file_identity(_trusted(path, directory=False)) != stamp for path, stamp in stamps.items()
    ):
        raise AppUnitError("dpkg ownership database changed during enrollment inspection")
    return hashlib.sha256(repr((dir_stamps, stamps)).encode()).hexdigest()


def verify_app_unit_absent(
    runner: Runner, unit: str, *, root: Path = Path("/")
) -> tuple[int, tuple[PurePosixPath, ...], str]:
    """Require positive absence evidence; a missing query result is not absence."""
    name = _enrollment_name(unit)
    try:
        manager = _manager(runner)
        paths = tuple(dict.fromkeys((*manager[1], *_ENROLL_LOOKUP)))
        _check_disk_overrides(root, paths, name, None, enrollment=True)
        _check_absent_manager(runner, unit)
        if manager != _manager(runner):
            raise AppUnitError("systemd lookup evidence changed during enrollment inspection")
        _check_disk_overrides(root, paths, name, None, enrollment=True)
        ownership = _dpkg_unowned(root, name, paths)
    except (OSError, UnicodeError, RuntimeError):
        raise AppUnitError(
            "could not prove absence or dpkg non-ownership of the enrollment unit"
        ) from None
    return *manager, ownership


def _input_stamps(files: list[Path]) -> list[tuple[int, int, int, int]]:
    return [_file_identity(_trusted(path, directory=False)) for path in files]


def _input_evidence(text: str, stamps: list[tuple[int, int, int, int]]) -> str:
    evidence = hashlib.sha256(text.encode())
    evidence.update(repr(stamps).encode())
    return evidence.hexdigest()


def verify_app_unit_prestart(
    runner: Runner,
    unit: str,
    *,
    state_owner: tuple[int, int],
    manager_call: EnrollmentManagerCall | None = None,
    root: Path = Path("/"),
) -> AppUnit:
    """Verify inactive config while the caller's connection pins it through StartUnit."""
    if manager_call is None:
        raise AppUnitError("enrollment requires a durable systemd connection to pin the unit")
    name = _enrollment_name(unit)
    logical = _UNIT_DIR / unit
    dropin = _UNIT_DIR / f"{unit}.d" / _DROPIN
    desired = _dropin(name)
    text = _enrollment_base(name)
    try:
        fragment = _trusted_path(root, logical)
        managed = _trusted_path(root, dropin)
        static = _static_service(root, name, text)
        files = [fragment, static.executable, managed]
        stamps = _input_stamps(files)
        if (
            any(stat.S_IMODE(path.lstat().st_mode) != 0o644 for path in (fragment, managed))
            or _read(fragment) != text
            or _read(managed) != desired
            or stamps[1] != _file_identity(static.elf)
        ):
            raise AppUnitError("installed enrollment artifacts differ from the canonical files")
        manager = _manager(runner)
        paths = tuple(dict.fromkeys((*manager[1], *_ENROLL_LOOKUP)))
        _check_disk_overrides(root, paths, name, managed, enrollment=True)
        state = _check_state(root, name, current=True, state_owner=state_owner)
        if state is None:
            raise AppUnitError("enrollment state directory is missing")
        _check_no_manager_job(runner, unit)
        if manager_call("RefUnit", "", "s", unit) is not None:
            raise AppUnitError("unexpected systemd enrollment reference response")
        if manager_call("GetUnit", "o", "s", unit) != _unit_object(unit):
            raise AppUnitError("systemd referenced a different unit for enrollment")
        _check_live(runner, name, str(logical), str(dropin), static, manager[0], prestart=True)
        _check_disk_overrides(root, paths, name, managed, enrollment=True)
        final_state = _check_state(root, name, current=True, state_owner=state_owner)
        if (
            stamps != _input_stamps(files)
            or final_state is None
            or not os.path.samestat(state, final_state)
            or manager != _manager(runner)
        ):
            raise AppUnitError("enrollment inputs changed during prestart inspection")
        _check_no_manager_job(runner, unit)
        _check_live(runner, name, str(logical), str(dropin), static, manager[0], prestart=True)
        if manager_call("GetUnit", "o", "s", unit) != _unit_object(unit):
            raise AppUnitError("systemd enrollment reference was lost during prestart inspection")
    except (OSError, UnicodeError, RuntimeError):
        raise AppUnitError("could not verify the inactive enrollment configuration") from None
    return AppUnit(
        name,
        unit,
        managed,
        desired,
        AppUnitDisposition.CONFIGURED,
        "inactive",
        _input_evidence(text, stamps[:2]),
        enrolled_base=True,
    )


def inspect_app_unit(
    runner: Runner,
    service: str,
    *,
    state_owner: tuple[int, int] | None = None,
    root: Path = Path("/"),
) -> AppUnit:
    """Check disk, manager and MainPID without changing them.

    CURRENT additionally requires kernel evidence for the running sandbox.
    PrivateTmp verification is limited to unit-named systemd backing binds with
    no declared namespace joins; it does not prove host-wide mount exclusivity.
    An unanchored temp mount cannot earn CURRENT; the configuration can still
    be checked separately with verify_app_unit_configuration().
    Mount stacks with descendant mounts (including a stacked / with submounts)
    cannot earn CURRENT. The mount checks compare snapshots, not atomic state.
    The dependency evidence is a snapshot; it cannot guarantee isolation from
    concurrent jobs, dynamically loaded units, or future manager transactions.
    """
    return _inspect(runner, service, state_owner, root, configuration_only=False)


def _inspect(
    runner: Runner,
    service: str,
    state_owner: tuple[int, int] | None,
    root: Path,
    *,
    configuration_only: bool,
) -> AppUnit:
    name = normalize_app_name(service)
    unit = f"{name}.service"
    logical = _UNIT_DIR / unit
    managed_dir = _UNIT_DIR / f"{unit}.d"
    managed = _host(root, managed_dir / _DROPIN)
    desired = _dropin(name)
    try:
        fragment = _trusted_path(root, logical)
        text = _read(fragment)
        static = _static_service(root, name, text)
        files = [fragment, static.executable]
        if static.config is not None:
            files.append(static.config)
        stamps = _input_stamps(files)
        if stamps[1] != _file_identity(static.elf):
            raise AppUnitError("application ELF changed during inspection")
        if _lstat(managed.parent) is not None:
            _trusted(managed.parent, directory=True)
        current = _lstat(managed) is not None
        if current:
            info = _trusted(managed, directory=False)
            if stat.S_IMODE(info.st_mode) != 0o644 or _read(managed) != desired:
                raise AppUnitError("managed application drop-in has unknown drift")
        major, paths = _manager(runner)
        if static.dedicated:
            paths = tuple(dict.fromkeys((*paths, *_ENROLL_LOOKUP)))
        _check_disk_overrides(root, paths, name, managed, enrollment=static.dedicated)
        state = _check_state(root, name, current=current, state_owner=state_owner)
        target = _check_live(
            runner,
            name,
            str(logical),
            str(managed_dir / _DROPIN) if current else None,
            static,
            major,
        )
        process = _check_process(
            root,
            runner,
            unit,
            target,
            static.elf,
            hardened=current and not configuration_only,
            state=state,
            state_owner=state_owner,
        )
        if stamps != _input_stamps(files):
            raise AppUnitError("application inputs changed during process inspection")
    except (OSError, UnicodeError, RuntimeError):
        raise AppUnitError("could not verify application files, systemd state or process") from None
    disposition = AppUnitDisposition.APPLY
    if current:
        disposition = (
            AppUnitDisposition.CONFIGURED if configuration_only else AppUnitDisposition.CURRENT
        )
    return AppUnit(
        name,
        unit,
        managed,
        desired,
        disposition,
        "active",
        _input_evidence(text, stamps),
        process,
        enrolled_base=static.dedicated,
    )


def verify_app_unit_configuration(
    runner: Runner,
    service: str,
    *,
    state_owner: tuple[int, int] | None = None,
    root: Path = Path("/"),
) -> AppUnit:
    """Check the reloaded configuration and the old executable before restart."""
    plan = _inspect(runner, service, state_owner, root, configuration_only=True)
    if plan.disposition is not AppUnitDisposition.CONFIGURED:
        raise AppUnitError("application sandbox is not configured")
    return plan


def verify_app_unit(
    runner: Runner,
    service: str,
    *,
    state_owner: tuple[int, int] | None = None,
    root: Path = Path("/"),
) -> AppUnit:
    """Require the configured sandbox and proof that the MainPID runs inside it."""
    plan = inspect_app_unit(runner, service, state_owner=state_owner, root=root)
    if plan.disposition is not AppUnitDisposition.CURRENT:
        raise AppUnitError("application sandbox is not installed")
    return plan
