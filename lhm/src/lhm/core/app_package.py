"""Enrollment non-ownership evidence from the dpkg database."""

import hashlib
import os
import re
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from lhm.core.unit_paths import (
    ACTIVATION_SUFFIXES,
    LIBEXEC,
    STATE_DIR,
    UNIT_DIR,
    AppUnitError,
    file_identity,
    host,
    trusted_dir,
    trusted_file,
    trusted_stat,
)

_DPKG_DIR = PurePosixPath("/var/lib/dpkg")
_PACKAGE = rb"[a-z0-9][a-z0-9+.-]+"
_ARCH = rb"[a-z0-9][a-z0-9-]*"
_DPKG_LIST = re.compile(rb"%s(?::%s)?\.list" % (_PACKAGE, _ARCH))


def _dpkg_file(root: Path, path: Path, stamps: dict[Path, tuple[int, int, int, int]]) -> bytes:
    with trusted_file(root, path) as (fd, opened), os.fdopen(fd, "rb", closefd=False) as file:
        stamp = file_identity(opened)
        if not 0 < stamp[2] <= 32 * 1024 * 1024:
            raise AppUnitError("empty or oversized dpkg ownership metadata")
        data = file.read(stamp[2] + 1)
        if len(data) != stamp[2] or file_identity(os.fstat(file.fileno())) != stamp:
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
                    match = re.fullmatch(
                        rb"[ \t]+(/.+) (?:[a-f0-9]{32}(?: obsolete)?(?: remove-on-upgrade)?"
                        rb"|newconffile remove-on-upgrade)",
                        line,
                    )
                    if (
                        match is None
                        or len(match[1]) >= 4096
                        or re.search(
                            rb"\s$|\s(?:[a-f0-9]{32}|newconffile|obsolete|remove-on-upgrade)$",
                            match[1],
                        )
                    ):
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


def dpkg_unowned(root: Path, name: str, paths: tuple[PurePosixPath, ...]) -> str:
    info = host(root, _DPKG_DIR / "info")
    updates = host(root, _DPKG_DIR / "updates")
    dirs = (info.parent, info, updates)
    dir_stamps = [file_identity(trusted_stat(root, path, directory=True)) for path in dirs]
    with trusted_dir(root, updates) as (fd, _):
        if os.listdir(fd):
            raise AppUnitError("dpkg has pending ownership database updates")
    unit = f"{name}.service"
    names = {f"{name}{suffix}" for suffix in ACTIVATION_SUFFIXES}
    exact = {
        os.fsencode(path)
        for path in (
            PurePosixPath("/etc/init.d") / name,
            LIBEXEC / name,
            STATE_DIR / name,
            STATE_DIR / "private" / name,
            UNIT_DIR / f".{unit}.d.lhm.lock",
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

    def check_conffile(path: bytes) -> None:
        check_path(path)
        # Fixed targets contain no whitespace. Drop-in and dependency names can.
        prefix = re.split(rb"\s", path, maxsplit=1)[0]
        if prefix in exact or prefix in containers:
            check_path(prefix)
        dropin = re.search(rb"/[^/]*\.conf(?=\s)", path)
        if dropin and path[: dropin.start()] in type_dropins:
            check_path(path[: dropin.end()])
        dependency = re.search(rb"\.(?:wants|requires|upholds)/[^/\s]+(?=\s)", path)
        if dependency and path[: dependency.end()].rpartition(b"/")[2] in owned_names:
            check_path(path[: dependency.end()])

    with trusted_dir(root, info) as (fd, _):
        file_lists = sorted(info / item for item in os.listdir(fd) if item.endswith(".list"))
    list_names = {os.fsencode(path.name) for path in file_lists}
    if not list_names or any(not _DPKG_LIST.fullmatch(filename) for filename in list_names):
        raise AppUnitError("unverifiable dpkg package file lists")
    status = host(root, _DPKG_DIR / "status")
    stamps: dict[Path, tuple[int, int, int, int]] = {}
    _dpkg_status(_dpkg_file(root, status, stamps), list_names, check_conffile)
    for package_list in file_lists:
        for path in _dpkg_file(root, package_list, stamps).split(b"\n")[:-1]:
            check_path(path)
    if dir_stamps != [
        file_identity(trusted_stat(root, path, directory=True)) for path in dirs
    ] or any(file_identity(trusted_stat(root, path)) != stamp for path, stamp in stamps.items()):
        raise AppUnitError("dpkg ownership database changed during enrollment inspection")
    return hashlib.sha256(repr((dir_stamps, stamps)).encode()).hexdigest()
