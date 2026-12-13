"""Trusted application paths and systemd unit search rules."""

import errno
import os
import re
import stat
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path, PurePosixPath

from lhm.core import fs_trust

UNIT_DIR = PurePosixPath("/etc/systemd/system")
STATE_DIR = PurePosixPath("/var/lib")
ROOT_UID = 0
_PATH = re.compile(r"/[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)*")
VENDOR_DIRS = tuple(
    PurePosixPath(path)
    for path in ("/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")
)
ENROLL_LOOKUP = tuple(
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
LIBEXEC = PurePosixPath("/usr/local/libexec")
ACTIVATION_SUFFIXES = (".service", ".socket", ".timer", ".path")


class AppUnitError(ValueError):
    """The unit is unsupported, unverifiable, or has unknown drift."""


def logical_path(value: str) -> PurePosixPath:
    path = PurePosixPath(value)
    if not _PATH.fullmatch(value) or str(path) != value or ".." in path.parts:
        raise AppUnitError("unsupported application/systemd path")
    return path


def host(root: Path, path: PurePosixPath) -> Path:
    return root.joinpath(*path.parts[1:])


def lstat(path: Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def _check_trust(info: os.stat_result, *, directory: bool, mode: int) -> None:
    if (
        info.st_uid != ROOT_UID
        or info.st_mode & 0o022
        or info.st_mode & mode != mode
        or (not directory and (info.st_nlink != 1 or info.st_mode & 0o7000))
    ):
        raise AppUnitError("application path is not a trusted root-owned file or directory")


@contextmanager
def trusted_dir(
    root: Path, path: Path, *, public: bool = False, mode: int = 0
) -> Iterator[tuple[int, os.stat_result]]:
    parts = path.relative_to(root).parts

    def check(depth: int, info: os.stat_result) -> None:
        required = mode if depth == len(parts) else 0
        _check_trust(info, directory=True, mode=required | (0o001 if public else 0))

    with ExitStack() as stack:
        try:
            base = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, base)
            opened = stack.enter_context(fs_trust.open_dir(base, parts, check=check))
        except NotADirectoryError as exc:
            raise AppUnitError("application path is not a trusted directory") from exc
        yield opened


@contextmanager
def trusted_file(root: Path, path: Path, *, mode: int = 0) -> Iterator[tuple[int, os.stat_result]]:
    def check(info: os.stat_result) -> None:
        _check_trust(info, directory=False, mode=mode)

    with trusted_dir(root, path.parent, public=bool(mode)) as (parent, _), ExitStack() as stack:
        try:
            opened = stack.enter_context(fs_trust.open_regular(parent, path.name, check=check))
        except OSError as exc:
            if exc.errno != errno.EINVAL:
                raise
            raise AppUnitError("application path is not a trusted regular file") from exc
        yield opened


def trusted_stat(
    root: Path, path: Path, *, directory: bool = False, mode: int = 0
) -> os.stat_result:
    opener = trusted_dir if directory else trusted_file
    with opener(root, path, mode=mode) as (_, st):
        return st


def file_identity(info: os.stat_result) -> tuple[int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns


def _entries(root: Path, directory: Path) -> Iterator[Path]:
    with trusted_dir(root, directory) as (fd, _):
        for name in os.listdir(fd):
            yield directory / name


def check_disk_overrides(
    root: Path,
    paths: tuple[PurePosixPath, ...],
    name: str,
    managed: Path | None,
    *,
    enrollment: bool = False,
) -> None:
    unit = f"{name}.service"
    legacy = PurePosixPath("/etc/init.d")
    init_dir = lookup_dir(root, legacy) if enrollment else host(root, legacy)
    if init_dir is not None and lstat(init_dir / name) is not None:
        raise AppUnitError("competing legacy service definition")
    suffixes = (".wants", ".requires", ".upholds")
    companions = {f"{name}{suffix}" for suffix in ACTIVATION_SUFFIXES} - {unit}
    alias_suffixes = ACTIVATION_SUFFIXES if enrollment else (".service",)
    dropin_dirs = ["service.d", f"{unit}.d"]
    dropin_dirs.extend(f"{name[: i + 1]}.service.d" for i, char in enumerate(name) if char == "-")
    for logical in paths:
        directory = lookup_dir(root, logical)
        if directory is None:
            continue
        for entry in _entries(root, directory):
            if entry.name == unit:
                if logical != UNIT_DIR or managed is None:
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
                for dependency in _entries(root, entry):
                    if dependency.name == unit or (
                        stat.S_ISLNK(dependency.lstat().st_mode)
                        and Path(os.readlink(dependency)).name == unit
                    ):
                        raise AppUnitError("incoming application service dependency override")
        for suffix in suffixes:
            if lstat(directory / f"{unit}{suffix}") is not None:
                raise AppUnitError("application service dependency overrides are unsupported")
        for dirname in dropin_dirs:
            target_dir = directory / dirname
            info = lstat(target_dir)
            if info is None:
                continue
            if (
                enrollment
                and dirname == f"{unit}.d"
                and (managed is None or target_dir != managed.parent)
            ):
                raise AppUnitError("competing application service drop-in directory")
            for entry in _entries(root, target_dir):
                if entry.suffix == ".conf" and entry != managed:
                    raise AppUnitError("competing application service drop-in")


def lookup_dir(root: Path, path: PurePosixPath) -> Path | None:
    # Debian/Ubuntu merged-/usr systems keep this root-owned vendor search alias.
    legacy = PurePosixPath("/lib/systemd/system")
    if path == legacy:
        link = host(root, PurePosixPath("/lib"))
        info = lstat(link)
        if info is not None and stat.S_ISLNK(info.st_mode):
            if info.st_uid != ROOT_UID or os.readlink(link) not in ("/usr/lib", "usr/lib"):
                raise AppUnitError("untrusted systemd vendor lookup path")
            path = PurePosixPath("/usr/lib/systemd/system")
    actual = host(root, path)
    try:
        trusted_stat(root, actual, directory=True)
    except FileNotFoundError:
        return None
    return actual
