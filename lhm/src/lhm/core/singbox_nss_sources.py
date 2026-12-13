"""Observe the narrow NSS source policy for sing-box's static service identity."""

import ctypes as c
import hashlib
import os
import re
import socket
import stat
import struct
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from time import monotonic

from lhm.core import app_identity, app_start, fs_trust

_ROOT_UID = 0
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

_DATABASES = (b"passwd", b"group", b"shadow", b"gshadow", b"initgroups")
_FILES = (b"files",)
_SYSTEMD = (b"files", b"systemd")
_DROP_INS = (
    "/etc/userdb",
    "/run/userdb",
    "/run/host/userdb",
    "/usr/local/lib/userdb",
    "/usr/lib/userdb",
    "/lib/userdb",
)
_ARCH = {"x86_64": ("amd64", "x86_64-linux-gnu"), "aarch64": ("arm64", "aarch64-linux-gnu")}
_RELEASES = {
    ("debian", "12"): ("bookworm", "252", "36", r"(?:~|\+)deb12u[0-9]+"),
    ("debian", "13"): ("trixie", "257", "41", r"(?:~|\+)deb13u[0-9]+"),
    ("ubuntu", "22.04"): ("jammy", "249", "35", r"ubuntu[0-9]+(?:\.[0-9]+)*"),
    ("ubuntu", "24.04"): ("noble", "255", "39", r"ubuntu[0-9]+(?:\.[0-9]+)*"),
}
_PROVIDER = "io.systemd.DynamicUser"
_USERDB = "/run/systemd/userdb"
_MANAGER_DIR = "/run/systemd"
_TIMEOUT = 3.0
_NAME = re.compile(rb"[A-Za-z_][A-Za-z0-9_.-]{0,255}")
_MAX_DYNAMIC_USERS = 8192
_NSS_SONAME = b"libnss_systemd.so.2"
_CACHE_HEADER = struct.Struct("<17s3sIIB3xI12x")
_CACHE_ENTRY = struct.Struct("<iIIIQ")
_RTLD_DI_LINKMAP = 2
_RTLD_DI_SERINFO = 4
_RTLD_DI_SERINFOSIZE = 5
type _FileID = tuple[int, int, int]
type _Source = tuple[str, _FileID | None]
type _Rule = tuple[bytes, tuple[bytes, ...]]

STALE_PID1_MESSAGE = (
    "Service operation refused: PID 1 is running a deleted executable after a possible "
    "systemd upgrade. Verify independently, schedule an approved daemon-reexec or reboot, "
    "then retry."
)
_PID1_MISMATCH = "PID 1 is not the observed Debian systemd build and namespace"


class SourceError(app_identity.UnsupportedNSSError):
    """The observed configuration does not establish the supported source subset."""


class StalePID1Error(SourceError):
    def __init__(self) -> None:
        super().__init__(STALE_PID1_MESSAGE)


@dataclass(frozen=True)
class SourceProof:
    """Comparable snapshot of observed sources and realized PID 1 DynamicUsers.

    A DynamicUser observation covers the names and shared UID/GID values
    returned by PID 1 at query time. A non-None systemd_version means this
    limited policy requires explicit caller opt-in. It does not cover
    built-in synthetic identities, exclude offline or future providers,
    reserve an identity, or replace local-file and effective identity or
    membership checks. Re-observe at authorization boundaries.

    The loader and nscd checks cover this Python process's glibc lookups.
    They do not attest the separate account tools or remote PID 1.
    """

    rules: tuple[_Rule, ...]
    systemd_version: str | None
    sources: tuple[_Source, ...]
    dynamic_users: tuple[tuple[str, int], ...]

    @property
    def dynamic_names(self) -> frozenset[str]:
        return frozenset(name for name, _ in self.dynamic_users)

    @property
    def dynamic_ids(self) -> frozenset[int]:
        return frozenset(uid for _, uid in self.dynamic_users)


def _identity(info: os.stat_result) -> _FileID:
    return info.st_dev, info.st_ino, info.st_ctime_ns


def _trusted(info: os.stat_result) -> None:
    if info.st_uid != _ROOT_UID or info.st_mode & 0o022:
        raise SourceError("untrusted sing-box NSS source path")


@contextmanager
def _directory(root: int, path: str) -> Iterator[int | None]:
    with ExitStack() as stack:
        try:
            fd, _ = stack.enter_context(
                fs_trust.open_dir(root, path.split("/")[1:], check=lambda _, st: _trusted(st))
            )
        except FileNotFoundError:
            yield None
            return
        yield fd


def _read(parent: int, name: str, limit: int) -> tuple[bytes, _FileID]:
    def check(info: os.stat_result) -> None:
        _trusted(info)
        if info.st_nlink != 1:
            raise SourceError("untrusted sing-box NSS input links")

    with fs_trust.open_regular(parent, name, check=check) as (fd, info):
        observed = _identity(info)
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(limit + 1)
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if len(data) > limit or _identity(named) != observed or _identity(os.fstat(fd)) != observed:
            raise SourceError("oversized or changed sing-box NSS input")
    return data, observed


def _file(root: int, path: str, limit: int) -> tuple[bytes, _FileID]:
    directory, name = path.rsplit("/", 1)
    with _directory(root, directory) as parent:
        if parent is None:
            raise SourceError("required sing-box NSS input is absent")
        return _read(parent, name, limit)


def _rules(data: bytes) -> tuple[_Rule, ...]:
    config: dict[bytes, tuple[bytes, ...]] = {}
    for line in data.split(b"\n"):
        if any(byte < 32 and byte != 9 for byte in line):
            raise SourceError("unsupported control character in nsswitch.conf")
        content = line.partition(b"#")[0].strip(b" \t")
        if not content:
            continue
        db, colon, services = content.partition(b":")
        db = db.rstrip(b" \t")
        if not colon or not re.fullmatch(rb"[a-z][a-z0-9_]*", db):
            raise SourceError("unsupported nsswitch.conf syntax")
        if db in _DATABASES:
            if db in config:
                raise SourceError("duplicate NSS identity database")
            config[db] = tuple(re.findall(rb"[^ \t]+", services))
    if any(config.get(db) not in (_FILES, _SYSTEMD) for db in _DATABASES[:4]):
        raise SourceError("unsupported ordering or provider for NSS identity databases")
    if config.get(b"initgroups", _FILES) not in (_FILES, _SYSTEMD):
        raise SourceError("unsupported ordering or provider for NSS initgroups")
    if _SYSTEMD in config.values() and (
        config[b"passwd"] != _SYSTEMD
        or config[b"group"] != _SYSTEMD
        or config[b"shadow"] != config[b"gshadow"]
    ):
        raise SourceError("unsupported Debian files/systemd NSS database combination")
    return tuple((db, config[db]) for db in _DATABASES if db in config)


def _release(data: bytes) -> tuple[str, str, str, str]:
    fields: dict[bytes, str] = {}
    for line in data.split(b"\n"):
        key, _, value = line.partition(b"=")
        if key in (b"ID", b"VERSION_ID", b"VERSION_CODENAME"):
            if key in fields or not re.fullmatch(rb'(?:"[a-z0-9.]+"|[a-z0-9.]+)', value):
                raise SourceError("unsupported Debian os-release")
            fields[key] = value.strip(b'"').decode("ascii")
    distro = fields.get(b"ID", "")
    release = fields.get(b"VERSION_ID", "")
    supported = _RELEASES.get((distro, release))
    if supported is None or fields.get(b"VERSION_CODENAME") != supported[0]:
        raise SourceError("systemd NSS is restricted to supported Debian releases")
    return release, supported[1], supported[2], supported[3]


def _versions(status: bytes, arch: bytes) -> dict[bytes, str]:
    packages = {b"systemd", b"libnss-systemd", b"libc6"}
    versions: dict[bytes, str] = {}
    fields_used = {b"Package", b"Architecture", b"Status", b"Version"}
    for stanza in status.split(b"\n\n"):
        fields: dict[bytes, bytes] = {}
        for line in stanza.split(b"\n"):
            field, _, value = line.partition(b": ")
            if field in fields_used:
                if field in fields:
                    raise SourceError("ambiguous dpkg package status")
                fields[field] = value
        package = fields.get(b"Package", b"")
        if package not in packages or fields.get(b"Architecture") != arch:
            continue
        if package in versions or fields.get(b"Status") not in (
            b"install ok installed",
            b"hold ok installed",
        ):
            raise SourceError("unavailable or ambiguous Debian NSS build")
        versions[package] = fields.get(b"Version", b"").decode("ascii")
    if versions.keys() != packages:
        raise SourceError("required Debian NSS builds are not installed")
    return versions


def _canonical_lib(root: int) -> tuple[str, _Source]:
    info = os.stat("lib", dir_fd=root, follow_symlinks=False)
    if stat.S_ISLNK(info.st_mode):
        if info.st_uid != _ROOT_UID or os.readlink("lib", dir_fd=root) != "usr/lib":
            raise SourceError("unsupported Debian /lib alias")
        return "/usr/lib", ("/lib", _identity(info))
    return "/lib", ("/lib", _identity(info))


def _package_file(root: int, package: str, lib: str, relative: str) -> _Source:
    # This is a consistency check against trusted local dpkg state, not a
    # signature or an attestation against a hostile root.
    sums, _ = _file(root, f"/var/lib/dpkg/info/{package}.md5sums", 1024 * 1024)
    paths = {f"{prefix}/{relative}".encode("ascii") for prefix in ("usr/lib", "lib")}
    entries = [
        (digest, path)
        for line in sums.splitlines()
        for digest, _, path in (line.partition(b"  "),)
        if path in paths
    ]
    if len(entries) != 1:
        raise SourceError("unknown Debian NSS package file")
    digest, path = entries[0]
    path = "/" + path.decode("ascii")
    if lib == "/usr/lib":
        path = f"{lib}/{relative}"
    data, info = _file(root, path, 16 * 1024 * 1024)
    if hashlib.md5(data, usedforsecurity=False).hexdigest().encode("ascii") != digest:
        raise SourceError("installed Debian NSS package file is modified")
    return path, info


@dataclass(frozen=True)
class _Build:
    version: str
    manager: _Source
    nss: _Source
    libc: _Source
    sources: tuple[_Source, ...]


def _build(root: int, etc: int, lib: str) -> _Build:
    release_path = "/usr/lib/os-release"
    data, release_info = _file(root, release_path, 64 * 1024)
    release, manager, libc, revision = _release(data)
    try:
        override = os.stat("os-release", dir_fd=etc, follow_symlinks=False)
    except FileNotFoundError:
        override_info = None
    else:
        override_info = _identity(override)
        if stat.S_ISLNK(override.st_mode):
            if override.st_uid != _ROOT_UID or os.readlink("os-release", dir_fd=etc) not in (
                "../usr/lib/os-release",
                release_path,
            ):
                raise SourceError("unsupported Debian os-release alias")
        elif _release(_read(etc, "os-release", 64 * 1024)[0]) != (
            release,
            manager,
            libc,
            revision,
        ):
            raise SourceError("conflicting Debian os-release files")
    arch, triplet = _ARCH[os.uname().machine]
    status_path = "/var/lib/dpkg/status"
    status, status_info = _file(root, status_path, 32 * 1024 * 1024)
    versions = _versions(status, arch.encode("ascii"))
    version = versions[b"systemd"]
    if (
        versions[b"libnss-systemd"] != version
        or not re.fullmatch(rf"{manager}(?:\.[0-9]+)*-[0-9]+(?:{revision})?", version)
        or not re.fullmatch(rf"2\.{libc}-[0-9]+(?:{revision})?", versions[b"libc6"])
    ):
        raise SourceError("unsupported Debian systemd/libc package builds")
    binary = _package_file(root, "systemd", lib, "systemd/systemd")
    nss = _package_file(root, f"libnss-systemd:{arch}", lib, f"{triplet}/libnss_systemd.so.2")
    return _Build(
        version,
        binary,
        nss,
        _package_file(root, f"libc6:{arch}", lib, f"{triplet}/libc.so.6"),
        (
            (release_path, release_info),
            ("/etc/os-release", override_info),
            (status_path, status_info),
            binary,
        ),
    )


def _endpoint(parent: int, name: str) -> _FileID:
    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != _ROOT_UID:
        raise SourceError("untrusted systemd NSS socket")
    return _identity(info)


def _pid1_context(root: int) -> tuple[_FileID, _FileID]:
    mount = os.stat("/proc/1/ns/mnt")
    user = os.stat("/proc/1/ns/user")
    if (
        not os.path.samestat(os.stat("/proc/1/root"), os.fstat(root))
        or not os.path.samestat(mount, os.stat("/proc/self/ns/mnt"))
        or not os.path.samestat(user, os.stat("/proc/self/ns/user"))
    ):
        raise SourceError(_PID1_MISMATCH)
    return _identity(mount), _identity(user)


def _pid1(root: int, binary: _Source) -> None:
    path, expected = binary
    try:
        context = _pid1_context(root)
        executable = os.stat("/proc/1/exe")
        observed = _identity(executable)
        if observed == expected:
            return
        # A deleted path is only a diagnostic hint, never authorization.
        if (
            expected is not None
            and observed[:2] != expected[:2]
            and executable.st_nlink == 0
            and os.readlink("/proc/1/exe") == path + " (deleted)"
            and _identity(os.stat(path[1:], dir_fd=root, follow_symlinks=False)) == expected
            and os.readlink("/proc/1/exe") == path + " (deleted)"
            and _identity(current := os.stat("/proc/1/exe")) == observed
            and current.st_nlink == 0
            and _pid1_context(root) == context
        ):
            raise StalePID1Error()
    except OSError:
        raise SourceError(_PID1_MISMATCH) from None
    raise SourceError(_PID1_MISMATCH)


def _proc_bytes(path: str, limit: int) -> bytes:
    with open(path, "rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise SourceError("oversized NSS lookup process evidence")
    return data


def _loader_environment() -> None:
    for entries in (
        os.environb.keys(),
        _proc_bytes("/proc/self/environ", 1024 * 1024).split(b"\0"),
        _proc_bytes("/proc/1/environ", 1024 * 1024).split(b"\0"),
    ):
        for entry in entries:
            key = entry.partition(b"=")[0]
            if key.startswith(b"LD_") or key == b"GLIBC_TUNABLES":
                raise SourceError("loader environment overrides are unsupported for systemd NSS")
            if key.startswith(b"SYSTEMD_NSS_") or (
                key.startswith(b"SYSTEMD_") and b"USERDB" in key
            ):
                raise SourceError("systemd NSS provider environment overrides are unsupported")


def _cache_candidates(data: bytes) -> tuple[bytes, ...]:
    if len(data) < _CACHE_HEADER.size:
        raise SourceError("unresolved systemd NSS loader cache")
    magic, version, count, size, flags, extensions = _CACHE_HEADER.unpack_from(data)
    start = _CACHE_HEADER.size + count * _CACHE_ENTRY.size
    end = start + size
    # Debian's native little-endian glibc 1.1 format. Unknown formats are
    # refused rather than guessing a cache selection or a CPU capability.
    if (
        (magic, version) != (b"glibc-ld.so.cache", b"1.1")
        or flags not in (0, 2)
        or end > len(data)
        or (extensions and not end <= extensions < len(data))
    ):
        raise SourceError("unsupported systemd NSS loader cache")

    def string(offset: int, limit: int) -> bytes:
        stop = data.find(b"\0", offset, min(end, offset + limit + 1))
        if not start <= offset < end or stop <= offset:
            raise SourceError("invalid systemd NSS loader cache string")
        return data[offset:stop]

    paths: set[bytes] = set()
    for offset in range(_CACHE_HEADER.size, start, _CACHE_ENTRY.size):
        _, key, value, _, _ = _CACHE_ENTRY.unpack_from(data, offset)
        if string(key, 255) == _NSS_SONAME:
            paths.add(string(value, 4096))
    if not paths:
        raise SourceError("no systemd NSS candidate in the glibc loader cache")
    return tuple(sorted(paths))


def _map_identity(device: bytes, inode: bytes) -> tuple[int, int]:
    major, minor = (int(part, 16) for part in device.split(b":"))
    return os.makedev(major, minor), int(inode)


def _mapped_file(address: int) -> tuple[int, int]:
    for line in _proc_bytes("/proc/self/maps", 8 * 1024 * 1024).splitlines():
        bounds, _, _, device, inode, *_ = line.split(None, 5)
        lo, hi = (int(part, 16) for part in bounds.split(b"-"))
        if lo <= address < hi:
            if int(inode) > 0:
                return _map_identity(device, inode)
            break
    raise SourceError("mapped systemd NSS module has no verifiable file identity")


class _LinkMap(c.Structure):
    # The public struct link_map prefix from glibc's <link.h>.
    _fields_ = [("base", c.c_size_t), ("name", c.c_void_p), ("dynamic", c.c_void_p)]


@contextmanager
def _no_load(soname: bytes | None) -> Iterator[tuple[c.CDLL, int] | None]:
    libc = c.CDLL(None)
    libc.dlopen.argtypes, libc.dlopen.restype = (c.c_char_p, c.c_int), c.c_void_p
    libc.dlinfo.argtypes, libc.dlinfo.restype = (c.c_void_p, c.c_int, c.c_void_p), c.c_int
    libc.dlclose.argtypes, libc.dlclose.restype = (c.c_void_p,), c.c_int
    handle = libc.dlopen(soname, os.RTLD_NOLOAD | os.RTLD_LAZY)
    if not handle:
        yield None
        return
    try:
        yield libc, handle
    finally:
        if libc.dlclose(handle) != 0:
            raise SourceError("cannot release the NSS loader inspection handle")


def _loaded_file(libc: c.CDLL, handle: int) -> tuple[int, int]:
    link = c.POINTER(_LinkMap)()
    if (
        libc.dlinfo(handle, _RTLD_DI_LINKMAP, c.byref(link)) != 0
        or not link
        or not link.contents.dynamic
    ):
        raise SourceError("cannot identify the loaded NSS lookup library")
    return _mapped_file(link.contents.dynamic)


def _resident_nss() -> tuple[int, int] | None:
    # Match the actual mapping, not a pathname that may have been replaced.
    with _no_load(_NSS_SONAME) as handle:
        return None if handle is None else _loaded_file(*handle)


class _SearchPath(c.Structure):
    _fields_ = [("name", c.c_void_p), ("flags", c.c_uint)]


class _SearchInfo(c.Structure):
    _fields_ = [("size", c.c_size_t), ("count", c.c_uint), ("paths", _SearchPath * 0)]


def _search_paths(libc: c.CDLL, handle: int) -> tuple[str, ...]:
    header = _SearchInfo()
    if libc.dlinfo(handle, _RTLD_DI_SERINFOSIZE, c.byref(header)) != 0 or not (
        0 < header.count <= 128
        and c.sizeof(header) + header.count * c.sizeof(_SearchPath) <= header.size <= 65536
    ):
        raise SourceError("cannot resolve the glibc NSS library search paths")
    raw = c.create_string_buffer(header.size)
    c.memmove(raw, c.byref(header), c.sizeof(header))
    if libc.dlinfo(handle, _RTLD_DI_SERINFO, raw) != 0:
        raise SourceError("cannot read the glibc NSS library search paths")
    start = c.addressof(raw)
    entries = (_SearchPath * header.count).from_buffer(raw, _SearchInfo.paths.offset)
    strings = start + _SearchInfo.paths.offset + header.count * c.sizeof(_SearchPath)
    end = start + len(raw)
    paths: list[str] = []
    for entry in entries:
        if not entry.name or not strings <= entry.name < end:
            raise SourceError("invalid glibc NSS library search path")
        name, sep, _ = c.string_at(entry.name, end - entry.name).partition(b"\0")
        if not sep:
            raise SourceError("unterminated glibc NSS library search path")
        paths.append(os.fsdecode(name))
    return tuple(paths)


def _libc_search_paths(candidate: _FileID) -> tuple[str, ...]:
    # glibc loads NSS modules relative to libc, and can fall back to the
    # main executable's RPATH. Check both rather than guessing from cache.
    with _no_load(b"libc.so.6") as libc, _no_load(None) as main:
        if libc is None or _loaded_file(*libc) != candidate[:2]:
            raise SourceError("the NSS lookup context is not using the trusted Debian glibc")
        if main is None:
            raise SourceError("cannot resolve the main executable's glibc search paths")
        return tuple(dict.fromkeys((*_search_paths(*libc), *_search_paths(*main))))


def _lookup_root(root: int) -> None:
    if not os.path.samestat(os.fstat(root), os.stat("/proc/self/root")):
        raise SourceError("NSS lookup process is rooted in a different filesystem")
    # Do not accept an explicitly invoked ld.so with command-line options
    # (for example --glibc-hwcaps-prepend) hidden from environ and SERINFO.
    entry = struct.Struct("@LL")
    raw = _proc_bytes("/proc/self/auxv", 8192)
    at_base = 7
    if len(raw) % entry.size:
        raise SourceError("malformed glibc auxiliary vector")
    if not any(tag == at_base and value for tag, value in entry.iter_unpack(raw)):
        raise SourceError("unsupported explicit or missing glibc interpreter")


def _cold_search(root: int, lib: str, build: _Build) -> None:
    if build.libc[1] is None or build.nss[1] is None:
        raise SourceError("trusted glibc or systemd NSS module identity is missing")

    def check(parent: int) -> None:
        try:
            info = os.stat(_NSS_SONAME, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return
        if _identity(info) != build.nss[1] or not stat.S_ISREG(info.st_mode):
            raise SourceError("an alternate systemd NSS module is on the glibc search path")

    for path in _libc_search_paths(build.libc[1]):
        path = path.rstrip("/")
        if not path.startswith("/") or any(part in {"", ".", ".."} for part in path.split("/")[1:]):
            raise SourceError("unsupported noncanonical glibc library search path")
        if lib == "/usr/lib" and (path == "/lib" or path.startswith("/lib/")):
            path = "/usr" + path
        with _directory(root, path) as parent:
            if parent is None:
                continue
            check(parent)
        with _directory(root, path + "/glibc-hwcaps") as caps:
            if caps is not None:
                with os.scandir(caps) as entries:
                    for entry in entries:
                        with _directory(root, f"{path}/glibc-hwcaps/{entry.name}") as parent:
                            if parent is not None:
                                check(parent)


def _cold_lookup(
    root: int, etc: int, lib: str, build: _Build, config: bytes, cache_id: _FileID | None
) -> None:
    _cold_search(root, lib, build)
    if cache_id is None:
        raise SourceError("trusted glibc loader cache identity is missing")
    for line in _proc_bytes("/proc/self/maps", 8 * 1024 * 1024).splitlines():
        _, _, _, device, inode, *path = line.split(None, 5)
        if path and path[0].removesuffix(b" (deleted)") == b"/etc/ld.so.cache":
            if _map_identity(device, inode) != cache_id[:2]:
                raise SourceError("the lookup process has a stale glibc loader cache mapping")
    if _read(etc, "nsswitch.conf", 1024 * 1024)[0] != config:
        raise SourceError("nsswitch.conf changed before the controlled NSS lookup")
    data, _ = _read(etc, "passwd", 8 * 1024 * 1024)
    names = {line.partition(b":")[0] for line in data.split(b"\n")}
    for suffix in range(16):
        candidate = f"lhm-nss-probe-{suffix}"
        if candidate.encode("ascii") not in names:
            # Same libc wrapper as availability and identity readbacks, not
            # a subprocess or an assertion that DynamicUsers cannot exist.
            if app_identity.effective_user(candidate) is not None:
                raise SourceError("controlled NSS lookup unexpectedly resolved a user")
            return
    raise SourceError("no known files-absent username for the controlled NSS lookup")


def _reject_nscd(root: int) -> None:
    # Even a warm NSS module can be bypassed by a live nscd endpoint or
    # an nscd shared cache still mapped after the socket was removed.
    paths = ["/run/nscd"]
    with _directory(root, "/var") as var:
        info = None
        if var is not None:
            try:
                info = os.stat("run", dir_fd=var, follow_symlinks=False)
            except FileNotFoundError:
                pass
        if info is not None:
            if stat.S_ISLNK(info.st_mode):
                if info.st_uid != _ROOT_UID or os.readlink("run", dir_fd=var) not in (
                    "/run",
                    "../run",
                ):
                    raise SourceError("untrusted nscd endpoint directory alias")
            else:
                paths.append("/var/run/nscd")
    for path in paths:
        with _directory(root, path) as parent:
            if parent is None:
                continue
            try:
                os.stat("socket", dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise SourceError("nscd endpoint can bypass the systemd NSS source checks")
    for line in _proc_bytes("/proc/self/maps", 8 * 1024 * 1024).splitlines():
        parts = line.split(None, 5)
        if len(parts) == 6 and b"nscd" in parts[5].split(b"/"):
            raise SourceError("mapped nscd cache can bypass the systemd NSS source checks")


def _loader(root: int, etc: int, lib: str, build: _Build) -> tuple[_Source, ...]:
    path, known = build.nss
    if known is None:
        raise SourceError("trusted Debian NSS module identity is missing")
    _loader_environment()
    _reject_nscd(root)
    try:
        preloads, preload_id = _read(etc, "ld.so.preload", 64 * 1024)
    except FileNotFoundError:
        preload_id = None
    else:
        if preloads:
            raise SourceError("system-wide loader preloads are unsupported for systemd NSS")
    data, cache_id = _read(etc, "ld.so.cache", 8 * 1024 * 1024)
    paths = {path.encode("ascii")}
    if lib == "/usr/lib":
        paths.add(os.fsencode(path.removeprefix("/usr")))
    for candidate in _cache_candidates(data):
        if candidate not in paths:
            raise SourceError("loader cache contains an alternate systemd NSS module path")
        info = os.stat(candidate[1:], dir_fd=root)
        if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != known[:2]:
            raise SourceError("loader cache resolves a different systemd NSS module")
    return ("/etc/ld.so.cache", cache_id), ("/etc/ld.so.preload", preload_id)


def _effective_module(
    root: int, etc: int, lib: str, build: _Build, config: bytes, cache_id: _FileID | None
) -> None:
    known = build.nss[1]
    if known is None:
        raise SourceError("trusted systemd NSS module identity is missing")
    _lookup_root(root)
    resident = _resident_nss()
    if resident is None:
        _cold_lookup(root, etc, lib, build, config, cache_id)
        resident = _resident_nss()
    if resident is None:
        raise SourceError("controlled lookup did not resolve the systemd NSS module")
    if resident != known[:2]:
        raise SourceError("glibc loaded a different systemd NSS module")


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise SourceError("systemd DynamicUser observation timed out")
    return remaining


@contextmanager
def _connect(parent: int, name: str, expected: _FileID, deadline: float) -> Iterator[socket.socket]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(_remaining(deadline))
        stream.connect(f"/proc/self/fd/{parent}/{name}")
        credentials = stream.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
        )
        if struct.unpack("3i", credentials) != (1, 0, 0) or _endpoint(parent, name) != expected:
            raise SourceError("systemd NSS socket is not served by root PID 1")
        yield stream


def _dynamic_users(stream: socket.socket, deadline: float) -> tuple[tuple[str, int], ...]:
    lib = app_start._library()
    p, i, s, u = c.c_void_p, c.c_int, c.c_char_p, c.c_uint64
    for name, (result, args) in {
        "set_fd": (i, (p, i, i)),
        "message_new_method_call": (i, (p, c.POINTER(p), s, s, s, s)),
        "call_async": (i, (p, p, p, app_start._CALLBACK, p, u)),
        "message_ref": (p, (p,)),
        "message_enter_container": (i, (p, c.c_char, s)),
        "message_exit_container": (i, (p,)),
        "message_at_end": (i, (p, i)),
    }.items():
        function = getattr(lib, f"sd_bus_{name}")
        function.restype, function.argtypes = result, args
    bus, request, reply = p(), p(), p()
    checked = app_start._checked
    checked(lib.sd_bus_new(c.byref(bus)), "DynamicUser connection")

    @app_start._CALLBACK
    def receive(message: int, _userdata: int, _error: int) -> int:
        reply.value = lib.sd_bus_message_ref(message)
        return 1

    try:
        fd = os.dup(stream.fileno())
        if lib.sd_bus_set_fd(bus, fd, fd) < 0:
            os.close(fd)
            raise SourceError("cannot attach authenticated systemd manager socket")
        checked(lib.sd_bus_start(bus), "DynamicUser connection")
        checked(
            lib.sd_bus_message_new_method_call(
                bus,
                c.byref(request),
                app_start._SYSTEMD,
                app_start._MANAGER,
                app_start._MANAGER_IFACE,
                b"GetDynamicUsers",
            ),
            "GetDynamicUsers request",
        )
        checked(
            lib.sd_bus_call_async(
                bus, None, request, receive, None, max(1, int(_remaining(deadline) * 1_000_000))
            ),
            "GetDynamicUsers",
        )
        while not reply:
            _remaining(deadline)
            if checked(lib.sd_bus_process(bus, None), "DynamicUser processing") == 0:
                checked(
                    lib.sd_bus_wait(bus, max(1, int(_remaining(deadline) * 1_000_000))),
                    "DynamicUser wait",
                )
        if (
            lib.sd_bus_message_has_signature(reply, b"a(us)") != 1
            or lib.sd_bus_message_enter_container(reply, b"a", b"(us)") != 1
        ):
            raise SourceError("unknown systemd GetDynamicUsers reply")
        users: dict[str, int] = {}
        ids: set[int] = set()
        while checked(lib.sd_bus_message_enter_container(reply, b"r", b"us"), "DynamicUser row"):
            uid = app_start._scalar(lib, reply, b"u", c.c_uint32).value
            user = app_start._scalar(lib, reply, b"s", c.c_char_p).value
            if (
                len(users) >= _MAX_DYNAMIC_USERS
                or uid in {65535, 2**32 - 1}
                or uid in ids
                or not user
                or not _NAME.fullmatch(user)
                or user.decode("ascii") in users
                or lib.sd_bus_message_exit_container(reply) < 0
            ):
                raise SourceError("invalid or oversized systemd DynamicUser inventory")
            users[user.decode("ascii")] = uid
            ids.add(uid)
        if lib.sd_bus_message_exit_container(reply) < 0 or lib.sd_bus_message_at_end(reply, 1) != 1:
            raise SourceError("incomplete systemd DynamicUser inventory")
        _remaining(deadline)
        return tuple(sorted(users.items()))
    finally:
        lib.sd_bus_message_unref(reply)
        lib.sd_bus_message_unref(request)
        lib.sd_bus_close_unref(bus)


def _drop_ins(root: int, lib: str) -> tuple[_Source, ...]:
    sources: list[_Source] = []
    for path in _DROP_INS:
        actual = f"{lib}/userdb" if path == "/lib/userdb" else path
        with _directory(root, actual) as directory:
            if directory is None:
                sources.append((path, None))
                continue
            before = _identity(os.fstat(directory))
            # Refuse all record types, including membership records and links
            # which could be active under a different precedence or build.
            with os.scandir(directory) as entries:
                if next(entries, None) is not None:
                    raise SourceError(f"systemd userdb drop-ins or memberships present: {path}")
            if _identity(os.fstat(directory)) != before:
                raise SourceError("systemd userdb drop-in directory changed")
            sources.append((path, before))
    return tuple(sources)


def _provider_identity(root: int, directory: _FileID, provider: _FileID) -> None:
    with _directory(root, _USERDB) as current:
        if (
            current is None
            or _identity(os.fstat(current)) != directory
            or _endpoint(current, _PROVIDER) != provider
        ):
            raise SourceError("systemd userdb provider set changed")


def _systemd(
    root: int, etc: int, config: bytes
) -> tuple[str, tuple[_Source, ...], tuple[tuple[str, int], ...]]:
    lib, alias = _canonical_lib(root)
    build = _build(root, etc, lib)
    drop_ins = _drop_ins(root, lib)
    _pid1(root, build.manager)
    loader = _loader(root, etc, lib, build)
    with _directory(root, _USERDB) as userdb, _directory(root, _MANAGER_DIR) as manager:
        if userdb is None or manager is None:
            raise SourceError("systemd DynamicUser sockets are unavailable")
        directory = _identity(os.fstat(userdb))
        with os.scandir(userdb) as entries:
            if next(entries, None) is None or next(entries, None) is not None:
                raise SourceError("systemd userdb must contain only the PID 1 DynamicUser provider")
        provider, private = _endpoint(userdb, _PROVIDER), _endpoint(manager, "private")
        deadline = monotonic() + _TIMEOUT
        with (
            _connect(userdb, _PROVIDER, provider, deadline),
            _connect(manager, "private", private, deadline) as stream,
        ):
            users = _dynamic_users(stream, deadline)
        _provider_identity(root, directory, provider)
        if _drop_ins(root, lib) != drop_ins or _loader(root, etc, lib, build) != loader:
            raise SourceError("NSS sources changed before the controlled lookup")
        _effective_module(root, etc, lib, build, config, dict(loader)["/etc/ld.so.cache"])
        _provider_identity(root, directory, provider)
        with _directory(root, _MANAGER_DIR) as current:
            if current is None or _endpoint(current, "private") != private:
                raise SourceError("systemd manager socket changed")
    if (
        _drop_ins(root, lib) != drop_ins
        or _canonical_lib(root) != (lib, alias)
        or _build(root, etc, lib) != build
        or _loader(root, etc, lib, build) != loader
    ):
        raise SourceError("Debian systemd NSS sources changed during observation")
    try:
        _pid1(root, build.manager)
    except StalePID1Error:
        raise SourceError("Debian systemd NSS sources changed during observation") from None
    return (
        build.version,
        (
            alias,
            *build.sources,
            build.nss,
            build.libc,
            *loader,
            *drop_ins,
            (_USERDB, directory),
            (f"{_USERDB}/{_PROVIDER}", provider),
            (f"{_MANAGER_DIR}/private", private),
        ),
        users,
    )


def inspect_sources(etc: int, *, root: Path = Path("/")) -> SourceProof:
    """Read trusted NSS sources with no mutation; refuse unknown/unavailable evidence."""
    try:
        fd = os.open(root, _DIR)
        try:
            with _directory(fd, "/etc") as current:
                if current is None or not os.path.samestat(os.fstat(current), os.fstat(etc)):
                    raise SourceError("sing-box NSS inspection has a different /etc")
            data, info = _read(etc, "nsswitch.conf", 1024 * 1024)
            rules = _rules(data)
            config = ("/etc/nsswitch.conf", info)
            if not any(rule == _SYSTEMD for _, rule in rules):
                return SourceProof(rules, None, (config,), ())
            version, sources, users = _systemd(fd, etc, data)
            with _directory(fd, "/etc") as current:
                if current is None or _read(current, "nsswitch.conf", 1024 * 1024) != (data, info):
                    raise SourceError("nsswitch.conf changed during DynamicUser observation")
            return SourceProof(rules, version, (config, *sources), users)
        finally:
            os.close(fd)
    except SourceError:
        raise
    except (OSError, ValueError, KeyError, AttributeError):
        raise SourceError("cannot establish trusted sing-box NSS sources or DynamicUsers") from None
