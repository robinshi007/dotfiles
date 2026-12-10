"""Opt-in provisioning of a supplemental local swap file."""

from __future__ import annotations

import os
import re
import stat
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from subprocess import TimeoutExpired

from lhm.core.confirm import confirm_once, is_root
from lhm.core.files import locked_target
from lhm.core.mutations import mutations_allowed
from lhm.core.report import Status, StepResult
from lhm.core.runner import Runner

_GIB = 1 << 30
_OWNER = (0, 0)
_PROC = Path("/proc")
_SWAP = Path("/swapfile.lhm")
_FSTAB = Path("/etc/fstab")
_SAFE_OPEN = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_ENV = ("/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C")
_PROBE_TIMEOUT = 5.0
_UNIT_INVENTORY_TIMEOUT = 20.0
_ALLOC_TIMEOUT = 180.0
_MIN_SWAP_PAGES = 10
_FSTAB_LIMIT = 1 << 20
_MEMINFO_LIMIT = 64 << 10
_SWAPS_LIMIT = 128 << 10
_MOUNTINFO_LIMIT = 2 << 20
_UNITS_LIMIT = 1 << 20
_TAGS = {
    b"UUID": b"by-uuid",
    b"LABEL": b"by-label",
    b"PARTUUID": b"by-partuuid",
    b"PARTLABEL": b"by-partlabel",
}
_SWAP_UNIT_STATES = {
    b"disabled",
    b"enabled",
    b"enabled-runtime",
    b"generated",
    b"indirect",
    b"linked",
    b"linked-runtime",
    b"static",
    b"transient",
}


class _Unsafe(ValueError):
    pass


class _InventoryTimeout(_Unsafe):
    def __init__(self) -> None:
        super().__init__(
            f"systemd .swap inventory timed out after {_UNIT_INVENTORY_TIMEOUT:g}s; "
            "check host load and the local systemd unit-file inventory"
        )


@dataclass(frozen=True)
class _Fstab:
    content: bytes
    info: os.stat_result
    attrs: dict[str, bytes]

    @property
    def stamp(self) -> tuple[int, int, int]:
        return self.info.st_dev, self.info.st_ino, self.info.st_ctime_ns

    def same_as(self, other: _Fstab) -> bool:
        return (
            self.stamp == other.stamp
            and self.content == other.content
            and self.attrs == other.attrs
            and (self.info.st_mode, self.info.st_uid, self.info.st_gid)
            == (other.info.st_mode, other.info.st_uid, other.info.st_gid)
        )


@dataclass(frozen=True)
class _State:
    ram: int
    target: int
    active: dict[bytes, int]
    units: dict[bytes, bytes]
    fstab: _Fstab
    size: int
    page: int = 0
    fs: bytes = b""
    reserve: int = 0
    expected_fstab: bytes = b""


def _target(ram: int) -> int:
    if ram <= 2 * _GIB:
        return ram
    if ram <= 8 * _GIB:
        return 2 * _GIB
    if ram <= 32 * _GIB:
        return 4 * _GIB
    return 8 * _GIB


def _read_inventory(path: Path, limit: int) -> bytes:
    with path.open("rb") as file:
        data = file.read(limit + 1)
    if len(data) > limit:
        raise _Unsafe(f"{path.name} inventory exceeds the safe byte limit")
    return data


def _ram() -> int:
    lines = [
        line
        for line in _read_inventory(_PROC / "meminfo", _MEMINFO_LIMIT).splitlines()
        if line.startswith(b"MemTotal:")
    ]
    match = (
        re.fullmatch(rb"MemTotal:\s+([1-9][0-9]{0,19}) kB", lines[0]) if len(lines) == 1 else None
    )
    if match is None:
        raise _Unsafe("cannot determine RAM from /proc/meminfo")
    return int(match[1]) * 1024


def _unescape(value: bytes) -> bytes:
    return re.sub(rb"\\([0-3][0-7]{2})", lambda match: bytes([int(match[1], 8)]), value)


def _active() -> dict[bytes, int]:
    lines = _read_inventory(_PROC / "swaps", _SWAPS_LIMIT).splitlines()
    if not lines or lines[0].split() != [b"Filename", b"Type", b"Size", b"Used", b"Priority"]:
        raise _Unsafe("cannot read the active swap inventory")
    active: dict[bytes, int] = {}
    for line in lines[1:]:
        match = re.fullmatch(
            rb"(\S+)\s+(?:file|partition)\s+([0-9]{1,20})\s+([0-9]{1,20})\s+-?[0-9]+", line
        )
        if match is None:
            raise _Unsafe("invalid active swap inventory")
        source = _unescape(match[1])
        size = int(match[2])
        if not source.startswith(b"/") or b"\0" in source or source in active:
            raise _Unsafe("ambiguous active swap source")
        if size == 0 or int(match[3]) > size:
            raise _Unsafe("invalid active swap capacity")
        active[source] = size * 1024
    return active


def _swap_unit_path(name: bytes) -> bytes:
    match = re.fullmatch(rb"((?:[A-Za-z0-9:_.-]|\\x[0-9a-f]{2})+)\.swap", name)
    if match is None:
        raise _Unsafe("unrecognized systemd .swap unit name")
    relative = re.sub(
        rb"\\x([0-9a-f]{2})",
        lambda escape: bytes([int(escape[1], 16)]),
        match[1].replace(b"-", b"/"),
    )
    canonical = re.sub(
        rb"^\.|[^A-Za-z0-9:_./]", lambda char: b"\\x%02x" % char[0][0], relative
    ).replace(b"/", b"-")
    if (
        b"\0" in relative
        or any(part in {b"", b".", b".."} for part in relative.split(b"/"))
        or canonical != match[1]
    ):
        raise _Unsafe("noncanonical systemd .swap unit name")
    return b"/" + relative


def _unit_sources(runner: Runner) -> dict[bytes, bytes]:
    # --root reads the local unit-file inventory without invoking the system manager.
    # This fixed read-only probe may run even under Runner's mutation guard.
    # Filter here: systemctl can fail on zero matches when filtered on the command line.
    # FD 3 passes stdout to the outer pipeline; the inner pipeline caps stderr separately.
    cmd = [
        *_ENV,
        "/bin/bash",
        "-o",
        "pipefail",
        "-c",
        '{ /usr/bin/systemctl --root="$1" --no-pager --no-legend --full list-unit-files'
        f" 2>&1 1>&3 | /usr/bin/head -c {_UNITS_LIMIT + 1} >&2; }} 3>&1"
        f" | /usr/bin/head -c {_UNITS_LIMIT + 1}",
        "lhm-swap-inventory",
        str(_SWAP.parent),
    ]
    try:
        result = runner.exec_fn(cmd, _UNIT_INVENTORY_TIMEOUT)
    except TimeoutExpired as exc:
        raise _InventoryTimeout() from exc
    if result.returncode == 124:
        raise _InventoryTimeout()
    output = result.stdout.encode("ascii")
    if len(output) > _UNITS_LIMIT or len(result.stderr) > _UNITS_LIMIT:
        raise _Unsafe("systemd .swap inventory exceeds the safe byte limit")
    if result.returncode != 0 or result.stderr:
        raise _Unsafe("cannot establish the local systemd .swap inventory")
    if output and not output.endswith(b"\n"):
        raise _Unsafe("incomplete systemd unit-file inventory")
    sources: dict[bytes, bytes] = {}
    for line in output.splitlines():
        fields = line.split()
        if not 2 <= len(fields) <= 3:
            raise _Unsafe("invalid systemd unit-file inventory")
        name, state, *preset = fields
        if not re.fullmatch(rb"(?:[A-Za-z0-9:_.@-]|\\x[0-9a-f]{2})+\.[a-z]+", name):
            raise _Unsafe("invalid systemd unit-file name")
        if not name.endswith(b".swap"):
            continue
        path = _swap_unit_path(name)
        if (
            state not in _SWAP_UNIT_STATES
            or (preset and preset[0] not in {b"-", b"enabled", b"disabled", b"ignored"})
            or path in sources
        ):
            raise _Unsafe("unverifiable systemd .swap unit; inspect its configuration")
        sources[path] = state
    return sources


@contextmanager
def _directory(path: Path, *, parent: int | None = None) -> Iterator[int]:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | _SAFE_OPEN, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if info.st_uid != _OWNER[0] or info.st_mode & 0o022:
            raise _Unsafe("swap or fstab parent directory is not trusted")
        yield fd
    finally:
        os.close(fd)


def _read_fstab(etc: int) -> _Fstab:
    if any(_unescape(fields[4]) == os.fsencode(_FSTAB) for fields in _mounts()):
        raise _Unsafe("fstab is a mountpoint; cannot update it atomically")
    fd = os.open(_FSTAB.name, os.O_RDONLY | _SAFE_OPEN, dir_fd=etc)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != _OWNER[0]
            or info.st_nlink != 1
            or info.st_mode & 0o7022
            or info.st_dev != os.fstat(etc).st_dev
        ):
            raise _Unsafe("fstab is not a trusted regular file")
        content = file.read(_FSTAB_LIMIT + 1)
        if b"\0" in content or len(content) > _FSTAB_LIMIT:
            raise _Unsafe("fstab is invalid or too large to safely update")
        attrs = {name: os.getxattr(fd, name) for name in os.listxattr(fd)}
        snap = _Fstab(content, info, attrs)
        _check_fstab(etc, snap)
    return snap


def _check_fstab(etc: int, old: _Fstab) -> None:
    parent = _FSTAB.parent.lstat()
    opened = os.fstat(etc)
    if (parent.st_dev, parent.st_ino) != (opened.st_dev, opened.st_ino):
        raise _Unsafe("fstab parent changed during inspection or apply")
    named = os.stat(_FSTAB.name, dir_fd=etc, follow_symlinks=False)
    if (named.st_dev, named.st_ino, named.st_ctime_ns) != old.stamp:
        raise _Unsafe("fstab changed during inspection or apply; not overwriting it")


def _verify_fstab_snapshot(etc: int, old: _Fstab) -> None:
    if not _read_fstab(etc).same_as(old):
        raise _Unsafe("fstab changed during inspection or apply; not overwriting it")


def _fstab_sources(content: bytes) -> set[bytes]:
    sources: set[bytes] = set()
    for line in content.split(b"\n"):
        line = line.strip(b" \t\r")
        if not line or line.startswith(b"#"):
            continue
        fields = re.split(rb"[ \t]+", line)
        if len(fields) < 4:
            raise _Unsafe("invalid fstab record")
        source, destination, kind = map(_unescape, fields[:3])
        if kind == b"swap":
            if b"noauto" in _unescape(fields[3]).strip(b'"').split(b","):
                raise _Unsafe("fstab swap uses noauto; automatic activation at boot is not proven")
            sources.add(source)
        elif os.fsencode(_SWAP) in (source, destination):
            raise _Unsafe("the fixed swap path is referenced by a non-swap fstab entry")
    return sources


def _block_device(source: bytes) -> int | None:
    if not source.startswith(b"/dev/"):
        tag, _, value = source.partition(b"=")
        directory = _TAGS.get(tag)
        value = value.removeprefix(b'"').removesuffix(b'"')
        if directory is None or not value or value in {b".", b".."} or b"/" in value:
            return None
        # udev encodes characters not allowed in by-label and by-partlabel symlinks.
        value = re.sub(rb"[^a-zA-Z0-9#+.:=@_-]", lambda match: b"\\x%02x" % match[0][0], value)
        source = b"/dev/disk/" + directory + b"/" + value
    try:
        info = os.stat(source)
    except FileNotFoundError:
        return None
    return info.st_rdev if stat.S_ISBLK(info.st_mode) else None


def _check_persistent(
    active: dict[bytes, int], fstab: set[bytes], units: dict[bytes, bytes]
) -> None:
    unmatched = fstab.union(units).difference(active)
    if unmatched:
        devices = {_block_device(source) for source in active} - {None}
        if any(_block_device(source) not in devices for source in unmatched):
            raise _Unsafe("an inactive or unverifiable persistent swap exists (fstab or .swap)")
    if os.fsencode(_SWAP) in active and os.fsencode(_SWAP) not in fstab:
        raise _Unsafe("the fixed swap file is active but not persistent; inspect partial state")
    # A unit-file state proves presence, not a dependency from a boot target.
    unproven = units.keys() - fstab
    if unproven:
        boot_devices = {_block_device(source) for source in fstab} - {None}
        if any(_block_device(source) not in boot_devices for source in unproven):
            raise _Unsafe("systemd .swap exists but boot persistence is not proven by fstab")


def _space(root: int, *, allocation: int = 0) -> int:
    fs = os.fstatvfs(root)
    total, available = fs.f_blocks * fs.f_frsize, fs.f_bavail * fs.f_frsize
    reserve = max(2 * _GIB, (total + 9) // 10)
    if fs.f_flag & os.ST_RDONLY or not 0 <= available <= total or available - allocation < reserve:
        raise _Unsafe("insufficient available space for swap and the filesystem reserve")
    return reserve


def _mounts() -> list[list[bytes]]:
    data = _read_inventory(_PROC / "self" / "mountinfo", _MOUNTINFO_LIMIT)
    mounts = [line.split() for line in data.splitlines()]
    if not mounts or any(len(fields) < 10 or b"-" not in fields[6:-3] for fields in mounts):
        raise _Unsafe("invalid mountinfo inventory")
    return mounts


def _filesystem(root: int) -> bytes:
    mounts = [fields for fields in _mounts() if fields[4] == b"/"]
    info = os.fstat(root)
    device = f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}".encode()
    if len(mounts) == 1 and mounts[0][2] == device:
        fields = mounts[0]
        separator = fields.index(b"-", 6)
        if len(fields) == separator + 4 and fields[separator + 1] == b"ext4":
            modes = [
                [opt for opt in field.split(b",") if opt in {b"rw", b"ro"}]
                for field in (fields[5], fields[separator + 3])
            ]
            if modes == [[b"rw"], [b"rw"]]:
                return b"ext4"
    raise _Unsafe("swap provisioning requires a verified writable local ext4 filesystem")


def _inspect(runner: Runner, root: int, etc: int) -> _State:
    ram = _ram()
    target = _target(ram)
    active = _active()
    fstab = _read_fstab(etc)
    fstab_sources = _fstab_sources(fstab.content)
    deficit = target - sum(active.values())
    size = page = reserve = 0
    fs = _filesystem(root)
    expected_fstab = b""
    if deficit > 0:
        separator = b"\n" if fstab.content and not fstab.content.endswith(b"\n") else b""
        expected_fstab = fstab.content + separator + _fstab_entry()
        if len(expected_fstab) > _FSTAB_LIMIT:
            raise _Unsafe("appended fstab would exceed the safe byte limit")
        try:
            os.stat(_SWAP.name, dir_fd=root, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise _Unsafe("the fixed swap path already exists; refusing to adopt or overwrite it")
        page = os.sysconf("SC_PAGE_SIZE")
        if page < 1024 or page & (page - 1):
            raise _Unsafe("unsupported system page size")
        # mkswap requires at least ten pages; the header page is not usable swap.
        pages = max(_MIN_SWAP_PAGES, (deficit + page - 1) // page + 1)
        size = pages * page
        reserve = _space(root, allocation=size)
    units = _unit_sources(runner)
    _check_persistent(active, fstab_sources, units)
    return _State(ram, target, active, units, fstab, size, page, fs, reserve, expected_fstab)


def _plan(state: _State) -> list[str]:
    return [
        "Plan: apply swap",
        f"  - RAM: {state.ram} B; target: {state.target} B; "
        f"active swap: {sum(state.active.values())} B",
        f"  - Add {state.size - state.page} B usable swap at {_SWAP} "
        f"({state.fs.decode('ascii')}); allocate {state.size} B including header",
        f"  - Keep at least {state.reserve} B available on the filesystem",
        f"  - Activate and verify only {_SWAP}; leave existing swap unchanged",
        f"  - Back up {_FSTAB}, then atomically append: {_fstab_entry().decode('ascii').strip()}",
    ]


def _fstab_entry() -> bytes:
    return os.fsencode(_SWAP) + b" none swap sw 0 0\n"


def _fd_path(fd: int) -> str:
    return f"/proc/{os.getpid()}/fd/{fd}"


def _run(runner: Runner, action: str, *cmd: str, timeout: float = _PROBE_TIMEOUT) -> None:
    result = runner.run([*_ENV, *cmd], timeout=timeout, check=False)
    if not result.ok:
        raise _Unsafe(f"{action} failed (exit {result.returncode})")


def _same_file(root: int, fd: int) -> os.stat_result:
    actual = os.fstat(fd)
    named = os.stat(_SWAP.name, dir_fd=root, follow_symlinks=False)
    published = _SWAP.lstat()
    if (
        not stat.S_ISREG(actual.st_mode)
        or stat.S_IMODE(actual.st_mode) != 0o600
        or (actual.st_uid, actual.st_gid) != _OWNER
        or actual.st_nlink != 1
        or (actual.st_dev, actual.st_ino) != (named.st_dev, named.st_ino)
        or (actual.st_dev, actual.st_ino) != (published.st_dev, published.st_ino)
    ):
        raise _Unsafe("the new swap file is no longer the expected private inode")
    return actual


def _check_file(root: int, fd: int, size: int) -> None:
    info = _same_file(root, fd)
    if info.st_size != size or info.st_blocks * 512 < size or os.lseek(fd, 0, os.SEEK_HOLE) != size:
        raise _Unsafe("swap file has an unexpected size or is sparse")


@contextmanager
def _stage(etc: int, old: _Fstab, content: bytes) -> Iterator[tuple[str, int]]:
    fd, path = tempfile.mkstemp(dir=_fd_path(etc), prefix=".fstab.lhm-")
    name = os.path.basename(path)
    with os.fdopen(fd, "wb") as file:
        created = os.fstat(fd)
        try:
            if file.write(content) != len(content):
                raise _Unsafe("short write while staging fstab")
            file.flush()
            os.fchown(fd, old.info.st_uid, old.info.st_gid)
            for attr in set(os.listxattr(fd)) - old.attrs.keys():
                os.removexattr(fd, attr)
            for attr, value in old.attrs.items():
                os.setxattr(fd, attr, value)
            os.fchmod(fd, stat.S_IMODE(old.info.st_mode))
            os.utime(fd, ns=(old.info.st_atime_ns, old.info.st_mtime_ns))
            os.fsync(fd)
            yield name, fd
        finally:
            try:
                named = os.stat(name, dir_fd=etc, follow_symlinks=False)
            except FileNotFoundError:
                pass  # The staged fstab was renamed into place.
            else:
                if (named.st_dev, named.st_ino) == (created.st_dev, created.st_ino):
                    os.unlink(name, dir_fd=etc)


def _backup(etc: int, old: _Fstab) -> str:
    with _stage(etc, old, old.content) as (staged, _):
        for index in range(1000):
            name = f"{_FSTAB.name}.bak" + (f".{index}" if index else "")
            try:
                os.link(staged, name, src_dir_fd=etc, dst_dir_fd=etc, follow_symlinks=False)
            except FileExistsError:
                continue
            break
        else:
            raise _Unsafe("no unused fstab backup name is available")
    os.fsync(etc)
    return name


def _check_before_activation(runner: Runner, root: int, etc: int, state: _State) -> None:
    if _active() != state.active or _unit_sources(runner) != state.units:
        raise _Unsafe("active swap or persistent systemd units changed; re-run to review")
    _verify_fstab_snapshot(etc, state.fstab)
    if _filesystem(root) != state.fs:
        raise _Unsafe("the swap filesystem changed; re-run to review")
    if _space(root) != state.reserve:
        raise _Unsafe("the filesystem reserve changed; re-run to review")


def _discard_unactivated(runner: Runner, root: int, etc: int, fd: int, state: _State) -> bool:
    try:
        _same_file(root, fd)
        if _active() != state.active or _unit_sources(runner) != state.units:
            return False
        _verify_fstab_snapshot(etc, state.fstab)
        _same_file(root, fd)
        os.unlink(_SWAP.name, dir_fd=root)
        os.fsync(root)
    except (OSError, ValueError, TimeoutExpired):
        return False
    return True


def _provision(runner: Runner, root: int, etc: int, state: _State) -> list[StepResult]:
    results: list[StepResult] = []
    step = "allocate swap file"
    fd = os.open(_SWAP.name, os.O_RDWR | os.O_CREAT | os.O_EXCL | _SAFE_OPEN, 0o600, dir_fd=root)
    attempted = False
    backup = ""
    try:
        os.fchown(fd, *_OWNER)
        os.fchmod(fd, 0o600)
        _same_file(root, fd)
        pinned = _fd_path(fd)
        _run(
            runner,
            "swap allocation",
            "/usr/bin/dd",
            "if=/dev/zero",
            f"of={pinned}",
            "bs=1M",
            "iflag=count_bytes,fullblock",
            f"count={state.size}",
            "conv=notrunc,fsync",
            "status=none",
            timeout=_ALLOC_TIMEOUT,
        )
        _check_file(root, fd, state.size)
        _space(root)
        _run(runner, "mkswap", "/usr/sbin/mkswap", "--", pinned)
        _check_file(root, fd, state.size)
        os.fsync(fd)
        os.fsync(root)
        step = "prepare persistent swap"
        old = state.fstab
        expected = state.expected_fstab
        with _stage(etc, old, expected) as (staged, staged_fd):
            _run(
                runner,
                "fstab validation",
                "/usr/bin/findmnt",
                "--verify",
                "--tab-file",
                _fd_path(staged_fd),
            )
            _verify_fstab_snapshot(etc, old)
            backup = _backup(etc, old)
            _check_before_activation(runner, root, etc, state)
            _check_file(root, fd, state.size)
            step = "activate swap"
            attempted = True
            _run(runner, "swapon", "/usr/sbin/swapon", "--", pinned)
            _same_file(root, fd)
            active = _active()
            expected_active = state.active | {os.fsencode(_SWAP): state.size - state.page}
            if active != expected_active:
                raise _Unsafe("the kernel swap inventory does not match the expected active state")
            results.append(StepResult(step, Status.CHANGED, str(_SWAP)))
            step = "persist swap"
            _space(root)
            if _unit_sources(runner) != state.units:
                raise _Unsafe("persistent systemd units changed; not updating fstab")
            staged_info = os.fstat(staged_fd)
            named_info = os.stat(staged, dir_fd=etc, follow_symlinks=False)
            if (named_info.st_dev, named_info.st_ino) != (staged_info.st_dev, staged_info.st_ino):
                raise _Unsafe("the validated fstab stage was replaced")
            # Advisory locking serializes LHM writers; do not overwrite detected
            # changes from other editors. Rename is not an inode compare-and-swap.
            _verify_fstab_snapshot(etc, old)
            os.replace(staged, _FSTAB.name, src_dir_fd=etc, dst_dir_fd=etc)
            os.fsync(etc)
            saved = _read_fstab(etc)
            if (
                saved.content != expected
                or saved.attrs != old.attrs
                or saved.info.st_mode != old.info.st_mode
                or (saved.info.st_uid, saved.info.st_gid) != (old.info.st_uid, old.info.st_gid)
            ):
                raise _Unsafe("persistent swap could not be verified after the fstab update")
        results.append(
            StepResult(step, Status.CHANGED, f"{_FSTAB}, backup: {_FSTAB.with_name(backup)}")
        )
        step = "verify active swap"
        if _active() != expected_active:
            raise _Unsafe("active swap changed after the fstab update")
    except (OSError, ValueError, TimeoutExpired, KeyboardInterrupt) as exc:
        retained = (
            attempted
            or isinstance(exc, _InventoryTimeout)
            or not _discard_unactivated(runner, root, etc, fd, state)
        )
        if backup and not retained:
            try:
                os.unlink(backup, dir_fd=etc)
                os.fsync(etc)
                backup = ""
            except OSError:
                pass
        evidence = f"; inspect {_SWAP} and {_FSTAB}; no swap was disabled" if retained else ""
        if backup:
            evidence += f"; backup: {_FSTAB.with_name(backup)}"
        if isinstance(exc, KeyboardInterrupt):
            if evidence:
                print(f"lhm: interrupted{evidence}", file=sys.stderr)
            raise
        results.append(StepResult(step, Status.FAIL, f"{exc}{evidence}"))
    finally:
        os.close(fd)
    return results


def apply(runner: Runner) -> list[StepResult]:
    """Plan or provision swap; FAIL is exit 1, refused confirmation is exit 3."""
    dry_run = runner.dry_run or not mutations_allowed()
    if not dry_run and not is_root():
        return [StepResult("swap", Status.FAIL, "requires root; use --dry-run to plan")]
    try:
        with (
            _directory(_SWAP.parent) as root,
            _directory(Path(_FSTAB.parent.name), parent=root) as etc,
        ):
            state = _inspect(runner, root, etc)
            if not state.size:
                return [StepResult("swap", Status.SKIPPED, "active swap meets the target")]
            plan = _plan(state)
            if dry_run:
                print("\n".join(plan))
                return [StepResult("swap", Status.PLANNED, "no changes made")]
            if not confirm_once(plan, allow_bypass=False):
                return [StepResult("swap", Status.ABORTED, "confirmation not granted")]
            with locked_target(_FSTAB):
                current = _inspect(runner, root, etc)
                if (
                    current.ram != state.ram
                    or current.active != state.active
                    or current.units != state.units
                    or not current.fstab.same_as(state.fstab)
                    or _plan(current) != plan
                ):
                    raise _Unsafe("swap plan changed after confirmation; re-run to review")
                return _provision(runner, root, etc, current)
    except (OSError, ValueError, TimeoutExpired) as exc:
        return [StepResult("swap", Status.FAIL, str(exc))]
