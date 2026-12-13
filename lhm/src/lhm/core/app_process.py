"""Process identity and pinned mount namespace evidence."""

import os
import re
import stat
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path, PurePosixPath

from lhm.core import unit_paths
from lhm.core.app_manager import recheck_process
from lhm.core.runner import Runner
from lhm.core.unit_paths import STATE_DIR, AppUnitError


@dataclass(frozen=True)
class AppProcess:
    pid: int
    start_ticks: int
    invocation_id: str


@contextmanager
def fd(path: str | Path, flags: int, *, parent: int | None = None) -> Iterator[int]:
    opened = os.open(path, flags, dir_fd=parent)
    try:
        yield opened
    finally:
        os.close(opened)


_DIR_FLAGS = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW


def proc_file(proc: int, name: str, limit: int = 65_536) -> bytes:
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(name, flags, dir_fd=proc), "rb") as handle:
        data = handle.read(limit + 1)
    if not data or len(data) > limit:
        raise AppUnitError("missing or oversized application process evidence")
    return data


def proc_start(proc: int, pid: int) -> int:
    head, marker, tail = proc_file(proc, "stat").rpartition(b") ")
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


def check_status(proc: int, pid: int, owner: tuple[int, int]) -> None:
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
    for line in proc_file(proc, "status").splitlines():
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


def _fd_mount_id(descriptor: int) -> str:
    with fd("/proc/self/fdinfo", _DIR_FLAGS) as fdinfo:
        fields = [
            line.partition(b":")[2].strip()
            for line in proc_file(fdinfo, str(descriptor)).splitlines()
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
    with fd("root", os.O_PATH | os.O_DIRECTORY, parent=proc) as current:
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
        wrapper.st_uid != unit_paths.ROOT_UID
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
    state_path = STATE_DIR / unit.removesuffix(".service")
    home_paths = tuple(PurePosixPath(p) for p in ("/home", "/root", "/run/user"))
    temp_paths = tuple(PurePosixPath(p) for p in ("/tmp", "/var/tmp"))
    api_paths = tuple(PurePosixPath(p) for p in ("/dev", "/proc", "/sys"))
    read_limit = 1_048_576
    with (
        fd(root / "proc/1", _DIR_FLAGS) as host,
        fd("ns/mnt", os.O_PATH, parent=host) as host_ns,
        fd("ns/mnt", os.O_PATH, parent=proc) as proc_ns,
        fd("root", os.O_PATH | os.O_DIRECTORY, parent=host) as host_fs,
        fd("root", os.O_PATH | os.O_DIRECTORY, parent=proc) as proc_fs,
    ):
        host_namespace, namespace = os.fstat(host_ns), os.fstat(proc_ns)
        mount_data = proc_file(proc, "mountinfo", read_limit)
        host_data = proc_file(host, "mountinfo", read_limit)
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
            if mask.st_uid != unit_paths.ROOT_UID or stat.S_IMODE(mask.st_mode) != 0:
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
        yield
        if (
            mounts != _visible_mounts(proc_fs, rows)
            or host_mounts != _visible_mounts(host_fs, host_rows)
            or mount_data != proc_file(proc, "mountinfo", read_limit)
            or host_data != proc_file(host, "mountinfo", read_limit)
            or not _same_proc_root(proc, proc_fs)
            or not _same_proc_root(host, host_fs)
            or not os.path.samestat(root.stat(), os.fstat(host_fs))
            or not os.path.samestat(namespace, os.stat("ns/mnt", dir_fd=proc))
            or not os.path.samestat(host_namespace, os.stat("ns/mnt", dir_fd=host))
        ):
            raise AppUnitError("application mount evidence changed during inspection")


def check_process(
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
    with fd(root / "proc" / str(pid), _DIR_FLAGS) as proc, ExitStack() as evidence:
        start = proc_start(proc, pid)
        if not os.path.samestat(executable, os.stat("exe", dir_fd=proc)):
            raise AppUnitError("running application executable differs from verified ELF")
        if hardened:
            if state_owner is None or state is None:
                raise AppUnitError("running application state ownership is unverifiable")
            check_status(proc, pid, state_owner)
            evidence.enter_context(_check_mounts(root, proc, unit, state))
        recheck_process(runner, path, live, pid)
        if start != proc_start(proc, pid) or not os.path.samestat(
            executable, os.stat("exe", dir_fd=proc)
        ):
            raise AppUnitError("application process evidence changed during inspection")
    return AppProcess(pid, start, invocation)
