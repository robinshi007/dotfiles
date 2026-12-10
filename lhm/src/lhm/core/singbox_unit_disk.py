"""Bounded, read-only disk evidence for sing-box's dedicated system identity."""

import hashlib
import json
import os
import re
import stat
from collections import defaultdict, deque
from collections.abc import Collection, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import astuple, dataclass
from enum import StrEnum
from pathlib import Path, PurePosixPath
from time import monotonic

_ROOT_UID = 0
_MAX_PATHS = 64
_MAX_PATH = 4096
_MAX_DEPTH = 32
_MAX_LINKS = 16
_MAX_ENTRIES = 8192
_MAX_FILE = 131_072
_MAX_BYTES = 32 * 1024 * 1024
_MAX_METADATA = 16 * 1024 * 1024
_MAX_EXPANSIONS = 65_536
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NOCTTY
_EXEC_TYPES = {"service", "socket", "mount", "swap"}
_TYPES = _EXEC_TYPES | {"target", "device", "automount", "timer", "path", "slice", "scope"}
_DEPENDENCIES = {
    "After",
    "Before",
    "BindsTo",
    "Conflicts",
    "JoinsNamespaceOf",
    "OnFailure",
    "OnSuccess",
    "PartOf",
    "PropagatesReloadTo",
    "PropagatesStopTo",
    "ReloadPropagatedFrom",
    "Requires",
    "Requisite",
    "Upholds",
    "Wants",
}
_ACTIVATION = {("Path", "Unit"), ("Timer", "Unit"), ("Socket", "Service"), ("Service", "Sockets")}
_DEP_DIRS = (".wants", ".requires", ".upholds")
_UNIT = re.compile(
    r"(?:[A-Za-z0-9:_.-]|\\x[0-9a-fA-F]{2})+(?:@(?:[A-Za-z0-9:@_.-]|"
    r"\\x[0-9a-fA-F]{2})*)?"
)
_LOGIN = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,30}")
_DECIMAL = re.compile(r"(?:0|[1-9][0-9]{0,9})")
_HASH_LOGIN = re.compile(r"_du[0-9a-f]{16}")
_OWNED_FRAGMENT = "/etc/systemd/system/sing-box.service"
_SPACE = " \t"


class DiskFailure(StrEnum):
    CONFLICT = "conflict"
    UNSUPPORTED = "unsupported"
    UNTRUSTED = "untrusted"
    LIMIT = "limit"
    CHANGED = "changed"
    IO = "io"


class DiskInspectionError(ValueError):
    def __init__(self, kind: DiskFailure, path: str, reason: str) -> None:
        self.kind = kind
        self.path = path
        super().__init__(f"{path}: {reason}")


@dataclass(frozen=True)
class DiskEntry:
    path: str
    kind: str
    resolved: str
    links: tuple[tuple[str, str], ...]
    sha256: str | None = None


@dataclass(frozen=True)
class DiskInventory:
    unit_paths: tuple[str, ...]
    entries: tuple[DiskEntry, ...]
    digest: str
    configured_instances: tuple[str, ...]


@dataclass(frozen=True)
class _Location:
    parent: int
    name: str
    info: os.stat_result | None
    path: str
    links: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class _Rule:
    path: str
    key: str
    token: str


def _changed(path: str) -> DiskInspectionError:
    return DiskInspectionError(DiskFailure.CHANGED, path, "unit evidence changed while reading")


def _check_deadline(deadline: float | None, path: str) -> None:
    if deadline is not None and monotonic() >= deadline:
        raise DiskInspectionError(DiskFailure.LIMIT, path, "unit evidence deadline exceeded")


def _same(path: str, before: os.stat_result, after: os.stat_result) -> None:
    if not os.path.samestat(before, after) or before.st_ctime_ns != after.st_ctime_ns:
        raise _changed(path)


def _trusted(path: str, info: os.stat_result, kind: str) -> None:
    mode = info.st_mode
    if info.st_uid == _ROOT_UID and (
        (kind == "link" and stat.S_ISLNK(mode))
        or (kind == "directory" and stat.S_ISDIR(mode) and not mode & 0o022)
        or (kind == "file" and stat.S_ISREG(mode) and not mode & 0o7022 and info.st_nlink == 1)
    ):
        return
    raise DiskInspectionError(DiskFailure.UNTRUSTED, path, f"not a trusted {kind}")


def _stat_at(parent: int, name: str) -> os.stat_result:
    return os.stat(name, dir_fd=parent, follow_symlinks=False)


def _mask(loc: _Location) -> bool:
    return bool(
        loc.links
        and loc.path == "/dev/null"
        and loc.info is not None
        and loc.info.st_uid == _ROOT_UID
        and stat.S_ISCHR(loc.info.st_mode)
        and loc.info.st_rdev == os.makedev(1, 3)
    )


def _open_dir(
    parent: int, name: str, path: str, info: os.stat_result, deadline: float | None
) -> int:
    _trusted(path, info, "directory")
    _check_deadline(deadline, path)
    fd = os.open(name, _DIR, dir_fd=parent)
    try:
        _check_deadline(deadline, path)
        _same(path, info, os.fstat(fd))
        _check_deadline(deadline, path)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _parts(path: str) -> list[str]:
    if len(os.fsencode(path)) > _MAX_PATH or len(parts := path.split("/")) > _MAX_DEPTH + 1:
        raise DiskInspectionError(DiskFailure.LIMIT, path, "pathname exceeds disk inspection bound")
    if not path or any(ord(ch) < 32 or 127 <= ord(ch) < 160 for ch in path):
        raise DiskInspectionError(DiskFailure.UNSUPPORTED, path, "unsupported pathname")
    return parts


def _unit(name: str) -> tuple[str, str] | None:
    stem, _, kind = name.rpartition(".")
    if len(name) <= 255 and kind in _TYPES and _UNIT.fullmatch(stem):
        return stem, kind
    return None


def _checked_unit(name: str, path: str) -> tuple[str, str] | None:
    unit = _unit(name)
    _, sep, suffix = name.rpartition(".")
    if unit is None and sep and suffix in _TYPES:
        raise DiskInspectionError(DiskFailure.UNSUPPORTED, path, "unsupported unit name")
    return unit


def _instance(name: str) -> tuple[str, str, str]:
    stem, _, kind = name.rpartition(".")
    prefix, _, instance = stem.partition("@")
    return prefix, instance, kind


def _template(name: str) -> bool:
    _, at, instance = name.rpartition(".")[0].partition("@")
    return bool(at and not instance)


def _scopes(name: str) -> Iterator[str]:
    stem, _, kind = name.rpartition(".")
    yield name
    yield kind
    for i, ch in enumerate(stem):
        if ch == "-":
            yield f"{stem[: i + 1]}.{kind}"


def _logical_lines(text: str, path: str, deadline: float | None) -> Iterator[str]:
    pending: list[str] = []
    for physical in text.split("\n"):
        _check_deadline(deadline, path)
        physical = physical.removesuffix("\r")
        line = physical.strip(_SPACE)
        if line.startswith(("#", ";")):
            continue
        if not line:
            if pending:
                raise DiskInspectionError(DiskFailure.UNSUPPORTED, path, "ambiguous continuation")
            continue
        if line.endswith("\\"):
            if not physical.endswith("\\") or line.endswith("\\\\"):
                raise DiskInspectionError(
                    DiskFailure.UNSUPPORTED, path, "ambiguous unit continuation"
                )
            pending.append(line[:-1])
            continue
        if pending:
            pending.append(line)
            line = " ".join(pending)
            pending.clear()
        yield line
    if pending:
        raise DiskInspectionError(DiskFailure.UNSUPPORTED, path, "unterminated continuation")


def _assignments(data: bytes, path: str, deadline: float | None) -> Iterator[tuple[str, str, str]]:
    _check_deadline(deadline, path)
    try:
        text = data.decode("utf-8")
    except UnicodeError as exc:
        raise DiskInspectionError(DiskFailure.UNSUPPORTED, path, "unit is not UTF-8") from exc
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f]", text.replace("\r\n", "\n")):
        raise DiskInspectionError(DiskFailure.UNSUPPORTED, path, "unsupported unit control byte")
    section = ""
    for line in _logical_lines(text, path, deadline):
        if match := re.fullmatch(r"\[([A-Za-z0-9_.-]+)\]", line):
            section = match[1]
            continue
        key, sep, value = line.partition("=")
        key = key.strip(_SPACE)
        if not section or not sep or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]*", key):
            raise DiskInspectionError(DiskFailure.UNSUPPORTED, path, "unsupported unit syntax")
        yield section, key, value.strip(_SPACE)


def _valid_id(value: int) -> bool:
    return 0 <= value < 2**32 - 1 and value != 65535


def _identity(value: str, path: str) -> str | int:
    if _LOGIN.fullmatch(value):
        return value
    if _DECIMAL.fullmatch(value) and _valid_id(number := int(value)):
        return number
    raise DiskInspectionError(DiskFailure.UNSUPPORTED, path, "non-literal or unsupported identity")


class _Scan:
    def __init__(
        self,
        root: int,
        candidate: str,
        uid: int,
        gid: int,
        owned_digest: str | None,
        deadline: float | None,
    ) -> None:
        self.root = root
        self.candidate = candidate
        self.uid = uid
        self.gid = gid
        self.owned_digest = owned_digest
        self.deadline = deadline
        self.count = self.bytes = self.metadata = 0
        self.entries: list[DiskEntry] = []
        self.names: dict[str, set[str]] = defaultdict(set)
        self.dynamic: dict[str, str] = {}
        self.direct: set[str] = set()
        self.fragments: set[str] = set()
        self.rules: dict[str, list[_Rule]] = defaultdict(list)
        self.directories: dict[tuple[int, int], tuple[os.stat_result, list[str]]] = {}
        self.contents: dict[tuple[int, int], tuple[os.stat_result, bytes, str]] = {}
        self.interpreted: set[tuple[int, int, str, str, bool]] = set()

    def _check_time(self, path: str) -> None:
        _check_deadline(self.deadline, path)

    @contextmanager
    def locate(self, path: str) -> Iterator[_Location]:
        """Resolve under the root fd; never let the kernel follow a symlink."""
        pending = deque(_parts(path)[1:])
        dirs = [(self.root, "")]
        links: list[tuple[str, str]] = []
        try:
            while pending:
                self._check_time(path)
                name = pending.popleft()
                if name in ("", "."):
                    continue
                if name == "..":
                    if len(dirs) == 1:
                        raise DiskInspectionError(DiskFailure.UNTRUSTED, path, "link escapes root")
                    os.close(dirs.pop()[0])
                    continue
                parent = dirs[-1][0]
                at = "/".join([*(part for _, part in dirs), name])
                try:
                    info = _stat_at(parent, name)
                except FileNotFoundError:
                    self._check_time(path)
                    yield _Location(parent, name, None, at, tuple(links))
                    return
                self._check_time(path)
                if stat.S_ISLNK(info.st_mode):
                    _trusted(at, info, "link")
                    target = os.readlink(name, dir_fd=parent)
                    self._check_time(path)
                    _same(at, info, _stat_at(parent, name))
                    links.append((at, target))
                    if len(links) > _MAX_LINKS:
                        raise DiskInspectionError(DiskFailure.LIMIT, path, "too many symlinks")
                    parts = _parts(target)
                    if target.startswith("/"):
                        while len(dirs) > 1:
                            os.close(dirs.pop()[0])
                    pending.extendleft(reversed(parts))
                elif pending:
                    if len(dirs) > _MAX_DEPTH:
                        raise DiskInspectionError(DiskFailure.LIMIT, path, "too many directories")
                    dirs.append((_open_dir(parent, name, at, info, self.deadline), name))
                else:
                    yield _Location(parent, name, info, at, tuple(links))
                    return
            parent = dirs[-1][0]
            at = "/".join(part for _, part in dirs) or "/"
            self._check_time(path)
            info = os.fstat(parent)
            self._check_time(path)
            yield _Location(parent, ".", info, at, tuple(links))
        finally:
            for fd, _ in dirs[1:]:
                os.close(fd)

    def record(self, path: str, loc: _Location, kind: str, digest: str | None = None) -> None:
        self.metadata += (
            len(os.fsencode(path))
            + len(os.fsencode(loc.path))
            + sum(len(os.fsencode(link)) + len(os.fsencode(target)) for link, target in loc.links)
        )
        if self.metadata > _MAX_METADATA:
            raise DiskInspectionError(DiskFailure.LIMIT, path, "unit inventory exceeds bound")
        self.entries.append(DiskEntry(path, kind, loc.path, loc.links, digest))

    @contextmanager
    def directory(self, path: str, *, optional: bool = False) -> Iterator[int | None]:
        with self.locate(path) as loc:
            if loc.info is None:
                if not optional:
                    raise _changed(path)
                self.record(path, loc, "missing")
                yield None
                return
            fd = _open_dir(loc.parent, loc.name, path, loc.info, self.deadline)
            try:
                self.record(path, loc, "directory")
                yield fd
                self._check_time(path)
                _same(path, loc.info, _stat_at(loc.parent, loc.name))
                self._check_time(path)
            finally:
                os.close(fd)

    def children(self, path: str, fd: int) -> list[str]:
        self._check_time(path)
        info = os.fstat(fd)
        self._check_time(path)
        key = info.st_dev, info.st_ino
        if saved := self.directories.get(key):
            _same(path, saved[0], info)
            return saved[1]
        names: list[str] = []
        with os.scandir(fd) as items:
            while True:
                self._check_time(path)
                item = next(items, None)
                if item is None:
                    break
                self.count += 1
                if self.count > _MAX_ENTRIES:
                    raise DiskInspectionError(DiskFailure.LIMIT, path, "too many directory entries")
                names.append(item.name)
        self._check_time(path)
        _same(path, info, os.fstat(fd))
        self._check_time(path)
        names.sort()
        self.directories[key] = info, names
        return names

    def _aliases(self, scope: str, links: tuple[tuple[str, str], ...]) -> None:
        for link, target in links:
            left, right = PurePosixPath(link).name, PurePosixPath(target).name
            left_unit, right_unit = _unit(left), _unit(right)
            if left_unit and right_unit and left_unit[1] == right_unit[1] == _instance(scope)[2]:
                left_inst, right_inst = _instance(left)[1], _instance(right)[1]
                if ("@" in left_unit[0]) != ("@" in right_unit[0]) or (
                    left_inst and right_inst and left_inst != right_inst
                ):
                    raise DiskInspectionError(
                        DiskFailure.UNSUPPORTED, link, "cannot establish alias instance"
                    )
                self.names[scope].add(left)
                self.names[left].update((right, scope))
                self.names[right].add(left)

    def _read(self, path: str, loc: _Location, info: os.stat_result) -> tuple[bytes, str]:
        self._check_time(path)
        _trusted(path, info, "file")
        key = info.st_dev, info.st_ino
        if saved := self.contents.get(key):
            _same(path, saved[0], _stat_at(loc.parent, loc.name))
            self._check_time(path)
            return saved[1:]
        limit = min(_MAX_FILE, _MAX_BYTES - self.bytes)
        if info.st_size > limit:
            raise DiskInspectionError(DiskFailure.LIMIT, path, "unit content exceeds bound")
        content = bytearray()
        with os.fdopen(os.open(loc.name, _FILE, dir_fd=loc.parent), "rb", buffering=0) as stream:
            self._check_time(path)
            _same(path, info, os.fstat(stream.fileno()))
            while len(content) <= limit:
                self._check_time(path)
                chunk = stream.read(min(65_536, limit + 1 - len(content)))
                if chunk is None:
                    raise DiskInspectionError(DiskFailure.IO, path, "incomplete unit read")
                if not chunk:
                    break
                content.extend(chunk)
            self._check_time(path)
            _same(path, info, os.fstat(stream.fileno()))
            self._check_time(path)
            _same(path, info, _stat_at(loc.parent, loc.name))
        self._check_time(path)
        if len(content) > limit:
            raise DiskInspectionError(DiskFailure.LIMIT, path, "unit content exceeds bound")
        data = bytes(content)
        self.bytes += len(data)
        digest = hashlib.sha256(data).hexdigest()
        self._check_time(path)
        self.contents[key] = info, data, digest
        return data, digest

    def _check_identity(self, key: str, token: str, path: str) -> None:
        requested = self.uid if key in {"User", "SocketUser"} else self.gid
        if _identity(token, path) in (self.candidate, requested):
            raise DiskInspectionError(
                DiskFailure.CONFLICT, path, f"{key} claims the candidate identity"
            )

    def _dependency(self, scope: str, token: str, path: str) -> None:
        if _template(token) and (_template(scope) or _instance(scope)[1]):
            token = token.replace("@.", "@%i.")
        if "%i" in token and _unit(token.replace("%i", "lhm")):
            self.rules[scope].append(_Rule(path, "", token))
        elif not _unit(token):
            raise DiskInspectionError(DiskFailure.UNSUPPORTED, path, "unsupported unit dependency")
        elif not _template(token):
            self.direct.add(token)

    def dependency_links(self, path: str, source: str, fd: int) -> None:
        for name in self.children(path, fd):
            at = f"{path}/{name}"
            self._check_time(at)
            if not _checked_unit(name, at):
                continue
            info = _stat_at(fd, name)
            self._check_time(at)
            _trusted(at, info, "link")
            target = PurePosixPath(os.readlink(name, dir_fd=fd)).name
            with self.locate(at) as loc:
                _same(at, info, _stat_at(fd, name))
                if not loc.links:
                    raise _changed(at)
                if not _mask(loc) and loc.path != "/dev/null":
                    if not _unit(target) or _instance(target)[2] != _instance(name)[2]:
                        raise DiskInspectionError(
                            DiskFailure.UNSUPPORTED, at, "unsupported dependency link target"
                        )
                    if loc.info is not None:
                        _trusted(at, loc.info, "file")
                    self._aliases(name, loc.links)
                self.record(at, loc, "dependency")
                if _template(name):
                    if not (_template(source) or _instance(source)[1]):
                        raise DiskInspectionError(
                            DiskFailure.UNSUPPORTED, at, "template dependency has no instance"
                        )
                    self._dependency(source, name, at)
                else:
                    self.direct.add(name)

    def file(self, path: str, scope: str, unit_type: str, *, fragment: bool = False) -> None:
        with self.locate(path) as loc:
            if fragment:
                # A dangling in-path alias may resolve by unit name at another priority.
                self._aliases(scope, loc.links)
            if loc.info is None:
                if not loc.links:
                    raise _changed(path)
                self.record(path, loc, "dangling")
                return
            if fragment:
                self.fragments.add(scope)
            if _mask(loc):
                self.record(path, loc, "mask")
                return
            data, digest = self._read(path, loc, loc.info)
            self.record(path, loc, "file" if data else "mask", digest)
            owned = path == _OWNED_FRAGMENT and not loc.links and digest == self.owned_digest
            # The merged-/usr view has the same bytes and scope. A differently
            # named alias still needs its own interpretation of those bytes.
            context = loc.info.st_dev, loc.info.st_ino, scope, unit_type, owned
            if context in self.interpreted:
                return
            self.interpreted.add(context)
            for section, key, value in _assignments(data, path, self.deadline):
                if (section == "Unit" and key in _DEPENDENCIES) or (section, key) in _ACTIVATION:
                    for token in re.split(r"[ \t]+", value) if value else ():
                        self._check_time(path)
                        self._dependency(scope, token, path)
                if unit_type not in _EXEC_TYPES or section != unit_type.capitalize():
                    continue
                if key == "DynamicUser":
                    val = value.lower()
                    if val in {"yes", "true", "t", "y", "on", "1"}:
                        self.dynamic[scope] = path
                    elif val not in {"no", "false", "f", "n", "off", "0"}:
                        raise DiskInspectionError(
                            DiskFailure.UNSUPPORTED, path, "unsupported DynamicUser value"
                        )
                elif key in {"User", "Group", "SupplementaryGroups", "SocketUser", "SocketGroup"}:
                    if not value or (
                        owned and key in {"User", "Group"} and value == self.candidate
                    ):
                        continue
                    tokens = (
                        re.split(r"[ \t]+", value) if key == "SupplementaryGroups" else (value,)
                    )
                    for token in tokens:
                        self._check_time(path)
                        if "%i" in token and re.fullmatch(r"(?:[A-Za-z0-9_-]|%i)+", token):
                            self.rules[scope].append(_Rule(path, key, token))
                        else:
                            self._check_identity(key, token, path)

    def scan(self, paths: tuple[str, ...], loaded_units: Collection[str]) -> DiskInventory:
        for directory in paths:
            with self.directory(directory, optional=True) as fd:
                if fd is None:
                    continue
                for name in self.children(directory, fd):
                    path = f"{directory}/{name}"
                    self._check_time(path)
                    if match := _checked_unit(name, path):
                        self.names[name]
                        if not _template(name):
                            self.direct.add(name)
                        self.file(path, name, match[1], fragment=True)
                    elif name.endswith(".d"):
                        scope = name[:-2]
                        match = _checked_unit(scope, path)
                        if not match and scope not in _TYPES:
                            continue
                        if match:
                            self.names[scope]
                            if _instance(scope)[1]:
                                self.direct.add(scope)
                        with self.directory(path) as dropin:
                            assert dropin is not None
                            for override in self.children(path, dropin):
                                self._check_time(path)
                                if override.endswith(".conf"):
                                    self.file(
                                        f"{path}/{override}", scope, match[1] if match else scope
                                    )
                    elif suffix := next((part for part in _DEP_DIRS if name.endswith(part)), ""):
                        source = name.removesuffix(suffix)
                        if _checked_unit(source, path):
                            if _instance(source)[1]:
                                self.direct.add(source)
                            with self.directory(path) as dependencies:
                                assert dependencies is not None
                                self.dependency_links(path, source, dependencies)
        self._check_time("/")
        configured = self.check_expansions(loaded_units)
        self.check_dynamic()
        self._check_time("/")
        entries = tuple(self.entries)
        digest = hashlib.sha256(
            json.dumps((paths, tuple(astuple(entry) for entry in entries))).encode()
        ).hexdigest()
        self._check_time("/")
        return DiskInventory(paths, entries, digest, configured)

    def _equivalent(self, name: str) -> Iterator[str]:
        """Lift template aliases only for the same instance; exact aliases are local."""
        prefix, instance, kind = _instance(name)
        template = f"{prefix}@.{kind}"
        for source in (name, template) if instance else (name,):
            for alias in self.names.get(source, ()):
                self._check_time(alias)
                alias_prefix, alias_instance, alias_kind = _instance(alias)
                if instance and _template(alias):
                    yield f"{alias_prefix}@{instance}.{alias_kind}"
                elif alias_instance == instance and not _template(alias):
                    yield alias

    def check_expansions(self, loaded_units: Collection[str]) -> tuple[str, ...]:
        for name in loaded_units:
            self._check_time(name)
            if not _unit(name) or _template(name):
                raise DiskInspectionError(
                    DiskFailure.UNSUPPORTED, name, "unsupported loaded unit name"
                )
        pending = deque(sorted(self.direct.union(loaded_units)))
        seen: set[str] = set()
        instances: set[str] = set()
        expansions = 0
        while pending:
            name = pending.popleft()
            self._check_time(name)
            if name in seen:
                continue
            equivalents = deque([name])
            scopes: set[str] = set()
            covered = False
            _, instance, kind = _instance(name)
            while equivalents:
                alias = equivalents.popleft()
                self._check_time(alias)
                expansions += 1
                if expansions > _MAX_EXPANSIONS:
                    raise DiskInspectionError(DiskFailure.LIMIT, alias, "unit expansion bound")
                if alias in seen:
                    continue
                seen.add(alias)
                self.names[alias]
                equivalents.extend(self._equivalent(alias))
                scopes.update(_scopes(alias))
                covered |= alias in self.fragments
                if instance:
                    prefix = _instance(alias)[0]
                    template = f"{prefix}@.{kind}"
                    scopes.update(_scopes(template))
                    covered |= template in self.fragments
                    if kind in _EXEC_TYPES:
                        instances.add(alias)
                    if kind in {"timer", "path", "socket"}:
                        # These units can trigger a same-stem service without
                        # a Unit=/Service= directive. No concrete name is
                        # synthesized for a future instance of a template.
                        default = f"{prefix}@{instance}.service"
                        if default in self.names or f"{prefix}@.service" in self.names:
                            pending.append(default)
            if instance and kind in _EXEC_TYPES and not covered:
                raise DiskInspectionError(
                    DiskFailure.UNSUPPORTED, name, "no trusted fragment for configured instance"
                )
            for scope in sorted(scopes):
                for rule in self.rules.get(scope, ()):
                    self._check_time(rule.path)
                    expansions += 1
                    if expansions > _MAX_EXPANSIONS:
                        raise DiskInspectionError(
                            DiskFailure.LIMIT, rule.path, "unit expansion bound"
                        )
                    if not instance:
                        raise DiskInspectionError(
                            DiskFailure.UNSUPPORTED,
                            rule.path,
                            "specifier lacks a concrete instance",
                        )
                    expanded = rule.token.replace("%i", instance)
                    if rule.key:
                        self._check_identity(rule.key, expanded, rule.path)
                    elif not _unit(expanded) or _template(expanded):
                        raise DiskInspectionError(
                            DiskFailure.UNSUPPORTED, rule.path, "cannot expand unit dependency"
                        )
                    else:
                        pending.append(expanded)
        return tuple(sorted(instances))

    def check_dynamic(self) -> None:
        if not self.dynamic:
            return
        # Use union, not the currently winning file: an instance may load its
        # template, and a unit may load drop-ins under any of its alias names.
        for name in tuple(self.names):
            self._check_time(name)
            stem, _, kind = name.rpartition(".")
            if "@" in stem:
                template = f"{stem.partition('@')[0]}@.{kind}"
                self.names[name].add(template)
                self.names[template].add(name)
        reachable: set[str] = set()
        todo: deque[str] = deque()
        for name in self.names:
            self._check_time(name)
            stem, _, _ = name.rpartition(".")
            head, at, _ = stem.partition("@")
            if (
                stem == self.candidate
                or (
                    at
                    and (
                        head == self.candidate
                        or self.candidate.startswith(f"{head.removesuffix('-')}-")
                    )
                )
                or (_HASH_LOGIN.fullmatch(self.candidate) and not _LOGIN.fullmatch(stem))
            ):
                todo.append(name)
        while todo:
            name = todo.popleft()
            self._check_time(name)
            if name in reachable:
                continue
            reachable.add(name)
            todo.extend(self.names[name] - reachable)
            for scope in _scopes(name):
                if path := self.dynamic.get(scope):
                    raise DiskInspectionError(
                        DiskFailure.CONFLICT, path, "DynamicUser may derive the candidate name"
                    )


def inspect_disk(
    root: Path,
    unit_paths: Sequence[str | PurePosixPath],
    candidate_user: str,
    uid: int,
    gid: int,
    *,
    owned_fragment_sha256: str | None = None,
    loaded_units: Collection[str] = (),
    deadline: float | None = None,
) -> DiskInventory:
    """Inspect the caller's complete system manager UnitPath, in manager order.

    All priorities are checked independently. Only exact, independently
    authenticated bytes at the canonical LHM fragment can be exempted for
    literal User=/Group= matches. The digest is evidence to recheck, not an
    atomic snapshot or evidence of the manager's loaded state. Supply the
    manager's complete loaded name inventory when used against a running host.
    The optional absolute monotonic deadline is shared with the full proof.
    """
    _check_deadline(deadline, "/")
    if not (
        _LOGIN.fullmatch(candidate_user)
        and type(uid) is int
        and type(gid) is int
        and all(_valid_id(x) and x and not 61184 <= x <= 65519 for x in (uid, gid))
    ):
        raise DiskInspectionError(DiskFailure.UNSUPPORTED, "/", "unsupported candidate identity")
    if owned_fragment_sha256 is not None and not re.fullmatch(
        r"[0-9a-f]{64}", owned_fragment_sha256
    ):
        raise DiskInspectionError(DiskFailure.UNSUPPORTED, _OWNED_FRAGMENT, "unsupported digest")
    if not unit_paths or isinstance(unit_paths, (str, bytes)):
        raise DiskInspectionError(DiskFailure.UNSUPPORTED, "/", "UnitPath is empty")
    if len(unit_paths) > _MAX_PATHS:
        raise DiskInspectionError(DiskFailure.LIMIT, "/", "too many UnitPath directories")
    if isinstance(loaded_units, (str, bytes)):
        raise DiskInspectionError(DiskFailure.UNSUPPORTED, "/", "unsupported loaded unit list")
    if len(loaded_units) > _MAX_ENTRIES:
        raise DiskInspectionError(DiskFailure.LIMIT, "/", "too many loaded units")
    paths = tuple(str(path) for path in unit_paths)
    for path in paths:
        _check_deadline(deadline, path)
        parts = _parts(path)
        if parts[0] or any(part in ("", ".", "..") for part in parts[1:]):
            raise DiskInspectionError(DiskFailure.UNSUPPORTED, path, "unsupported UnitPath")
    try:
        _check_deadline(deadline, "/")
        fd = os.open(root, _DIR)
        try:
            _check_deadline(deadline, "/")
            _trusted("/", os.fstat(fd), "directory")
            return _Scan(fd, candidate_user, uid, gid, owned_fragment_sha256, deadline).scan(
                paths, loaded_units
            )
        finally:
            os.close(fd)
    except OSError as exc:
        raise DiskInspectionError(
            DiskFailure.IO, str(exc.filename or root), "disk inspection failed"
        ) from exc
