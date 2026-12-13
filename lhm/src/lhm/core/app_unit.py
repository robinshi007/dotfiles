"""Read-only, fail-closed eligibility oracle for a local systemd application unit."""

import errno
import hashlib
import os
import re
import stat
import struct
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Protocol

from lhm.core import unit_paths
from lhm.core.app_manager import (
    StaticService,
    check_absent_manager,
    check_live,
    check_no_manager_job,
    manager_evidence,
    unit_object,
)
from lhm.core.app_package import dpkg_unowned
from lhm.core.app_process import AppProcess, check_process
from lhm.core.runner import Runner
from lhm.core.unit_paths import (
    ENROLL_LOOKUP,
    LIBEXEC,
    STATE_DIR,
    UNIT_DIR,
    AppUnitError,
    check_disk_overrides,
    file_identity,
    host,
    logical_path,
    trusted_file,
    trusted_stat,
)

_DROPIN = "99-lhm-app-sandbox.conf"
_BASENAME = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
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


class AppUnitDisposition(StrEnum):
    APPLY = "apply"
    CONFIGURED = "configured"
    CURRENT = "current"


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
        f"[Service]\nUser={name}\nGroup={name}\nType=exec\nRestart=no\nExecStart={LIBEXEC / name}\n"
    )


def _read(root: Path, path: Path) -> str:
    with trusted_file(root, path) as (fd, _), os.fdopen(fd, "rb", closefd=False) as file:
        data = file.read(65_537)
    if len(data) > 65_536:
        raise AppUnitError("application unit or drop-in exceeds the supported size")
    return data.decode("utf-8")


def enrollment_elf(fd: int, header: bytes, length: int) -> None:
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
    logical = logical_path(value)
    if not any(logical.is_relative_to(parent) for parent in _LOCAL_BIN):
        raise AppUnitError("ExecStart must use a local administrator executable")
    if _INTERPRETER.fullmatch(logical.name):
        raise AppUnitError("ExecStart cannot use a shell or interpreter")
    executable = host(root, logical)
    with (
        trusted_file(root, executable, mode=0o005) as (fd, opened),
        os.fdopen(fd, "rb", closefd=False) as handle,
    ):
        header = handle.read(64)
        try:
            os.getxattr(fd, "security.capability")
        except OSError as exc:
            if exc.errno != errno.ENODATA:
                raise
        else:
            raise AppUnitError("ExecStart executable has file capabilities")
        if enrollment:
            enrollment_elf(fd, header, opened.st_size)
            handle.seek(0)
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
        else:
            digest = ""
        if file_identity(os.fstat(fd)) != file_identity(opened):
            raise AppUnitError("application ELF changed during inspection")
    if file_identity(trusted_stat(root, executable, mode=0o005)) != file_identity(opened):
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


def _static_service(root: Path, name: str, text: str) -> StaticService:
    # Inline identity is allowed only for the exact enrollment-generated base.
    if text == _enrollment_base(name):
        argv = [str(LIBEXEC / name)]
        exe, elf, _ = _native_executable(root, argv[0], enrollment=True)
        return StaticService("exec", "no", "", argv, exe, elf, None, True)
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
        path = logical_path(config)
        if (
            not path.is_relative_to("/etc")
            or path == PurePosixPath("/etc")
            or path.is_relative_to("/etc/systemd")
        ):
            raise AppUnitError("ExecStart configuration must be a trusted file under /etc")
        config_path = host(root, path)
        trusted_stat(root, config_path, mode=0o004)
    return StaticService(unit_type, restart, description, argv, executable, elf, config_path, False)


def _check_state(
    root: Path, name: str, *, current: bool, state_owner: tuple[int, int] | None
) -> os.stat_result | None:
    parent = host(root, STATE_DIR)
    trusted_stat(root, parent, directory=True)
    private = parent / "private"
    if unit_paths.lstat(private) is not None:
        trusted_stat(root, private, directory=True)
        if unit_paths.lstat(private / name) is not None:
            raise AppUnitError("private systemd state directory would conflict")
    info = unit_paths.lstat(parent / name)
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
        _, info, digest = _native_executable(root, str(LIBEXEC / name), enrollment=True)
    except (OSError, UnicodeError, RuntimeError):
        raise AppUnitError("could not verify the fixed enrollment executable") from None
    return EnrollmentPlan(
        name,
        unit,
        host(root, UNIT_DIR / unit),
        _enrollment_base(name),
        host(root, UNIT_DIR / f"{unit}.d" / _DROPIN),
        _dropin(name),
        hashlib.sha256(repr((file_identity(info), digest)).encode()).hexdigest(),
    )


def verify_app_unit_absent(
    runner: Runner, unit: str, *, root: Path = Path("/")
) -> tuple[int, tuple[PurePosixPath, ...], str]:
    """Require positive absence evidence; a missing query result is not absence."""
    name = _enrollment_name(unit)
    try:
        manager = manager_evidence(runner)
        paths = tuple(dict.fromkeys((*manager[1], *ENROLL_LOOKUP)))
        check_disk_overrides(root, paths, name, None, enrollment=True)
        check_absent_manager(runner, unit)
        if manager != manager_evidence(runner):
            raise AppUnitError("systemd lookup evidence changed during enrollment inspection")
        check_disk_overrides(root, paths, name, None, enrollment=True)
        ownership = dpkg_unowned(root, name, paths)
    except (OSError, UnicodeError, RuntimeError):
        raise AppUnitError(
            "could not prove absence or dpkg non-ownership of the enrollment unit"
        ) from None
    return *manager, ownership


def _input_stamps(root: Path, files: list[Path]) -> list[tuple[int, int, int, int]]:
    return [file_identity(trusted_stat(root, path)) for path in files]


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
    logical = UNIT_DIR / unit
    dropin = UNIT_DIR / f"{unit}.d" / _DROPIN
    desired = _dropin(name)
    text = _enrollment_base(name)
    try:
        fragment = host(root, logical)
        managed = host(root, dropin)
        static = _static_service(root, name, text)
        files = [fragment, static.executable, managed]
        stamps = _input_stamps(root, files)
        if (
            any(stat.S_IMODE(trusted_stat(root, p).st_mode) != 0o644 for p in (fragment, managed))
            or _read(root, fragment) != text
            or _read(root, managed) != desired
            or stamps[1] != file_identity(static.elf)
        ):
            raise AppUnitError("installed enrollment artifacts differ from the canonical files")
        manager = manager_evidence(runner)
        paths = tuple(dict.fromkeys((*manager[1], *ENROLL_LOOKUP)))
        check_disk_overrides(root, paths, name, managed, enrollment=True)
        state = _check_state(root, name, current=True, state_owner=state_owner)
        if state is None:
            raise AppUnitError("enrollment state directory is missing")
        check_no_manager_job(runner, unit)
        if manager_call("RefUnit", "", "s", unit) is not None:
            raise AppUnitError("unexpected systemd enrollment reference response")
        if manager_call("GetUnit", "o", "s", unit) != unit_object(unit):
            raise AppUnitError("systemd referenced a different unit for enrollment")
        check_live(runner, name, str(logical), str(dropin), static, manager[0], prestart=True)
        check_disk_overrides(root, paths, name, managed, enrollment=True)
        final_state = _check_state(root, name, current=True, state_owner=state_owner)
        if (
            stamps != _input_stamps(root, files)
            or final_state is None
            or not os.path.samestat(state, final_state)
            or manager != manager_evidence(runner)
        ):
            raise AppUnitError("enrollment inputs changed during prestart inspection")
        check_no_manager_job(runner, unit)
        check_live(runner, name, str(logical), str(dropin), static, manager[0], prestart=True)
        if manager_call("GetUnit", "o", "s", unit) != unit_object(unit):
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
    logical = UNIT_DIR / unit
    managed_dir = UNIT_DIR / f"{unit}.d"
    managed = host(root, managed_dir / _DROPIN)
    desired = _dropin(name)
    try:
        fragment = host(root, logical)
        text = _read(root, fragment)
        static = _static_service(root, name, text)
        files = [fragment, static.executable]
        if static.config is not None:
            files.append(static.config)
        stamps = _input_stamps(root, files)
        if stamps[1] != file_identity(static.elf):
            raise AppUnitError("application ELF changed during inspection")
        if unit_paths.lstat(managed.parent) is not None:
            trusted_stat(root, managed.parent, directory=True)
        current = unit_paths.lstat(managed) is not None
        if current:
            info = trusted_stat(root, managed)
            if stat.S_IMODE(info.st_mode) != 0o644 or _read(root, managed) != desired:
                raise AppUnitError("managed application drop-in has unknown drift")
        major, paths = manager_evidence(runner)
        if static.dedicated:
            paths = tuple(dict.fromkeys((*paths, *ENROLL_LOOKUP)))
        check_disk_overrides(root, paths, name, managed, enrollment=static.dedicated)
        state = _check_state(root, name, current=current, state_owner=state_owner)
        target = check_live(
            runner,
            name,
            str(logical),
            str(managed_dir / _DROPIN) if current else None,
            static,
            major,
        )
        process = check_process(
            root,
            runner,
            unit,
            target,
            static.elf,
            hardened=current and not configuration_only,
            state=state,
            state_owner=state_owner,
        )
        if stamps != _input_stamps(root, files):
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
