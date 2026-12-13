"""Plan an in-place migration of the traditional Debian primary sources.list."""

import os
import re
import shlex
import stat
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from lhm.core.apt_security import (
    DEBIAN_MOVING_SECURITY,
    AptSecurity,
    Release,
    _canonical_uri,
    _deb822,
    _list_line_options,
    _list_options,
    _source_is_scoped,
)
from lhm.core.backup import access_acl
from lhm.core.distro import DistroError
from lhm.core.files import _atomic_write, locked_target, write_dropin
from lhm.core.fs_trust import open_dir, open_regular
from lhm.core.mutations import mutations_allowed
from lhm.core.runner import CommandError

APT_DIR = Path("/etc/apt")
_TRUST_ROOT = Path("/")
_ROOT_UID = 0
_TENCENT = {"mirrors.cloud.tencent.com", "mirrors.tencentyun.com", "mirrors.tencent.com"}
_SOURCE_NAME = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*\.(?:list|sources)")
_LINE = re.compile(
    r"(?P<type>deb(?:-src)?)[ \t]+(?:\[(?P<options>[^]\n]*)\][ \t]+)?"
    r"(?P<uri>[^ \t]+)[ \t]+(?P<suite>[^ \t]+)(?P<components>(?:[ \t]+.*)?)"
)
_MULTIVALUE = re.compile(r"(?:arch|lang)[+-]?")
_SAFE_VALUES = {
    "allow-insecure": {"no", "false", "0"},
    "allow-weak": {"no", "false", "0"},
    "allow-downgrade-to-insecure": {"no", "false", "0"},
    "check-date": {"yes", "true", "1"},
    "check-valid-until": {"yes", "true", "1"},
}
_ERRORS = (CommandError, DistroError, OSError, ValueError)


def redact(text: str) -> str:
    """Hide URL credentials and escape terminal controls in migration diagnostics."""
    text = re.sub(r"(?<=://)[^/\s]*@", "[redacted]@", text)
    text = re.sub(r"(\w+://[^\s?#]+)[?#]\S*", r"\1[redacted]", text)
    return "".join(
        char if char.isprintable() or char in "\n\t" else repr(char)[1:-1] for char in text
    )


def _uri_key(uri: str) -> str | None:
    normalized = _canonical_uri(uri)
    return normalized.removesuffix("/") if normalized is not None else None


def _destination(release: Release, uri: str, suite: str) -> str | None:
    normalized = _uri_key(uri)
    if normalized is None:
        return None
    parsed = urlsplit(normalized)
    if (
        suite == release.codename
        and parsed.path == "/debian"
        and parsed.hostname in _TENCENT | {"deb.debian.org", "ftp.debian.org"}
    ):
        return uri if parsed.hostname == "deb.debian.org" else release.base_uri
    if suite == release.suite and (
        release.official_uri(uri)
        or (parsed.path == "/debian-security" and parsed.hostname in _TENCENT)
    ):
        return uri if parsed.hostname in {"security.debian.org", "deb.debian.org"} else release.uri
    return None


def _competing(release: Release, suite: str, uri: str) -> bool:
    return suite in {release.codename, release.suite} | DEBIAN_MOVING_SECURITY or (
        suite.endswith("-security") and release.official_uri(uri)
    )


@dataclass(frozen=True)
class _File:
    path: Path
    identity: tuple[int, ...]
    text: str
    link: tuple[int, ...]

    @property
    def mode(self) -> int:
        return stat.S_IMODE(self.identity[2])

    @property
    def owner(self) -> tuple[int, int]:
        return self.identity[3], self.identity[4]


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid


def _file_identity(info: os.stat_result) -> tuple[int, ...]:
    return (*_identity(info), info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read(path: Path, *, trusted: bool = True, reject_acl: bool = False) -> _File:
    def check(info: os.stat_result) -> None:
        if info.st_uid != _ROOT_UID or info.st_mode & 0o7022 or info.st_nlink != 1:
            raise DistroError(f"unsafe APT source file: {path}")

    with ExitStack() as stack:
        if trusted:
            parent, _ = stack.enter_context(_directories(path.parent))
            fd, info = stack.enter_context(open_regular(parent, path.name, check=check))
            link = _file_identity(info)
        else:
            # Read-only probes may follow vendor links; snapshot both link and target.
            link = _file_identity(path.lstat())
            fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise DistroError(f"unsafe APT source file: {path}")
        if reject_acl and access_acl(fd) is not None:
            raise DistroError(f"APT source has an unsupported access ACL: {path}")
        identity = _file_identity(info)
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read()
        if identity != _file_identity(path.stat()) or link != _file_identity(path.lstat()):
            raise DistroError(f"APT source changed while reading: {path}")
    try:
        text = data.decode("utf-8", errors="strict" if trusted else "surrogateescape")
    except UnicodeError as exc:
        raise DistroError(f"non-UTF-8 APT source file: {path}") from exc
    return _File(path, identity, text, link)


@contextmanager
def _directories(parts: Path) -> Iterator[tuple[int, tuple[tuple[int, ...], ...]]]:
    if not parts.is_relative_to(_TRUST_ROOT):
        raise DistroError(f"unexpected APT source directory: {parts}")
    names = parts.relative_to(_TRUST_ROOT).parts
    identities: list[tuple[int, ...]] = []

    def check(depth: int, info: os.stat_result) -> None:
        if info.st_uid != _ROOT_UID or info.st_mode & 0o022:
            path = _TRUST_ROOT.joinpath(*names[:depth])
            raise DistroError(f"unsafe APT source directory: {path}")
        identities.append(_identity(info))

    root = os.open(_TRUST_ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        with open_dir(root, names, check=check) as (fd, _):
            yield fd, tuple(reversed(identities))
    finally:
        os.close(root)


def _snapshot(
    trusted_siblings: frozenset[Path] = frozenset(),
) -> tuple[tuple[tuple[int, ...], ...], _File, tuple[_File, ...]]:
    parts = APT_DIR / "sources.list.d"
    with _directories(parts) as (fd, dirs), os.scandir(fd) as entries:
        paths = sorted(
            parts / entry.name
            for entry in entries
            if _SOURCE_NAME.fullmatch(entry.name) and entry.is_file()
        )
        siblings = tuple(_read(path, trusted=path in trusted_siblings) for path in paths)
        primary = _read(APT_DIR / "sources.list", reject_acl=True)
    with _directories(parts) as (_, after):
        if after != dirs:
            raise DistroError(f"APT source directories changed while reading: {parts}")
    return dirs, primary, siblings


def _layout(apt: AptSecurity) -> None:
    raw = apt.runner.capture(
        [
            "apt-config",
            "shell",
            "MAIN",
            "Dir::Etc::sourcelist/f",
            "PARTS",
            "Dir::Etc::sourceparts/d",
        ]
    )
    words = shlex.split(raw)
    primary, parts = APT_DIR / "sources.list", APT_DIR / "sources.list.d"
    if (
        len(words) != 2
        or f"MAIN={primary}" not in words
        or not ({f"PARTS={parts}", f"PARTS={parts}/"} & set(words))
    ):
        raise DistroError(
            f"unexpected effective APT source paths; expected {primary} and {parts}: "
            + redact(raw.strip()).replace("\n", "; ")
        )
    path_keys = {
        f"binary::apt-get::{key}"
        for key in ("rootdir", "dir", "dir::etc", "dir::etc::sourcelist", "dir::etc::sourceparts")
    }
    dump = apt.runner.capture(
        [
            "apt-config",
            "dump",
            "-o",
            "APT::Config::Dump::Format=%F%n",
            "-o",
            "APT::Config::Dump::EmptyValue=true",
        ]
    )
    overrides = [key for key in dump.splitlines() if key.casefold() in path_keys]
    if overrides:
        # apt-get merges its subtree after apt-config resolves the generic paths.
        # Even an empty ancestor in the dump can replace a generic prefix.
        raise DistroError(f"unsupported apt-get source path overrides: {', '.join(overrides)}")


def _potential_competitor(release: Release, content: str) -> bool:
    try:
        tokens = shlex.split(content, comments=True)
    except ValueError:
        return bool(
            set(re.findall(r"[a-zA-Z0-9-]+", content))
            & ({release.codename, release.suite} | DEBIAN_MOVING_SECURITY)
        )
    fields = iter(tokens[1:])
    uri = next(fields, "")
    if uri.startswith("["):
        while uri and not uri.endswith("]"):
            uri = next(fields, "")
        uri = next(fields, "")
    if uri.startswith("cdrom:["):
        while uri and "]" not in uri:
            uri = next(fields, "")
    return _competing(release, next(fields, ""), uri)


def _entries(
    source: _File, release: Release, *, required: frozenset[int] = frozenset()
) -> list[tuple[int, re.Match[str]]]:
    entries = []
    for number, line in enumerate(source.text.split("\n"), 1):
        content = line.partition("#")[0].strip(" \t\r")
        if not content:
            continue
        match = _LINE.fullmatch(content)
        if (
            match is None
            or not content.isascii()
            or re.search(r"[\x00-\x08\x0b-\x1f\x7f'\"\\]", content)
        ):
            if number in required or _potential_competitor(release, content):
                raise DistroError(f"unsupported APT source syntax: {source.path}:{number}")
            continue
        entries.append((number, match))
    return entries


def _sibling_records(source: _File, release: Release) -> Iterator[tuple[int, dict[str, str]]]:
    if source.path.suffix == ".list":
        for number, entry in _entries(source, release):
            record = _list_options(entry["options"] or "")
            for option, field in (
                ("arch", "architectures"),
                ("arch+", "architectures-add"),
                ("arch-", "architectures-remove"),
            ):
                record[field] = record.get(option, "").replace(",", " ")
            record.update(
                types=entry["type"],
                suites=entry["suite"],
                uris=entry["uri"],
                components=entry["components"],
            )
            yield number, record
        return
    try:
        records = _deb822(source.text)
    except DistroError as exc:
        raise DistroError(f"cannot inspect APT sources: {source.path}") from exc
    for number, record in enumerate(records, 1):
        if record.get("enabled", "").casefold() != "no":
            yield number, record


def _has_scoped_non_free_base(release: Release, targets: list[dict[str, str]]) -> bool:
    """Probe only effective base candidates before initiating a component-only migration."""
    for target in targets:
        location = target.get("sourcesentry", "")
        filename, _, number = location.rpartition(":")
        path = Path(filename)
        if path != APT_DIR / "sources.list" and (
            path.parent != APT_DIR / "sources.list.d" or not _SOURCE_NAME.fullmatch(path.name)
        ):
            continue
        uri = target.get("repo-uri", "")
        uri_key = _uri_key(uri)
        if uri_key is None:
            continue
        try:
            for line, options in _sibling_records(_read(path), release):
                if (
                    number == str(line)
                    and "deb" in options.get("types", "").split()
                    and release.codename in options.get("suites", "").split()
                    and "non-free" in options.get("components", "").split()
                    and _source_is_scoped(release, uri, options)
                    and any(_uri_key(item) == uri_key for item in options.get("uris", "").split())
                ):
                    return True
        except (DistroError, OSError):
            # An untrusted candidate is not evidence; the full migration revalidates
            # all declared sources if another candidate qualifies.
            continue
    return False


_SiblingTarget = tuple[str, str, str | None, str]


def _check_siblings(
    apt: AptSecurity, siblings: tuple[_File, ...], primary_suites: set[str]
) -> tuple[dict[_SiblingTarget, dict[str, str]], frozenset[Path]]:
    release = apt.release
    pockets = {release.codename, release.suite}
    complementary = {}
    scopes: dict[tuple[str, str], list[tuple[str, dict[str, str]]]] = {}
    trusted: set[Path] = set()
    for source in siblings:
        for number, record in _sibling_records(source, release):
            location = f"{source.path}:{number}"
            for suite in record.get("suites", "").split():
                for uri in record.get("uris", "").split():
                    if suite in primary_suites or (
                        suite not in pockets and _competing(release, suite, uri)
                    ):
                        raise DistroError(f"competing Debian source: {location}")
                    if suite not in pockets or "deb" not in record.get("types", "").split():
                        continue
                    if source.path not in trusted:
                        if source.link != source.identity:
                            raise DistroError(f"unsafe APT source link: {source.path}")
                        if _read(source.path) != source:
                            raise DistroError(f"APT source changed while planning: {source.path}")
                        trusted.add(source.path)
                    for component in record.get("components", "").split():
                        scopes.setdefault((suite, component), []).append((location, record))
                        complementary[location, suite, _uri_key(uri), component] = record

    # APT can collapse identical declarations before reporting indextargets.
    # Check the actual binary declarations, independent of their URI.
    defaults: set[str] | None = None
    for (suite, component), declarations in scopes.items():
        if len(declarations) < 2:
            continue
        locations: dict[str, str] = {}
        for location, record in declarations:
            arches = set(record.get("architectures", "").split())
            if not arches:
                if defaults is None:
                    dump = apt.runner.capture(["apt-config", "dump"])
                    defaults = set(
                        re.findall(r'^APT::Architectures::\S* "([a-z0-9-]+)";$', dump, re.MULTILINE)
                    )
                    if not defaults:
                        raise DistroError(f"cannot determine APT architectures for {location}")
                arches = defaults.copy()
            arches.update(record.get("architectures-add", "").split())
            arches.difference_update(record.get("architectures-remove", "").split())
            for arch in sorted(arches):
                if arch in locations:
                    raise DistroError(
                        f"overlapping Debian binary targets ({suite}/{component}/{arch}): "
                        f"{locations[arch]}, {location}"
                    )
                locations[arch] = location
    return complementary, frozenset(trusted)


def _rewrite(
    entry: re.Match[str], line: str, uri: str, release: Release, location: str, *, non_free: bool
) -> str:
    seen = set()
    for option in (entry["options"] or "").split():
        key, _, value = option.partition("=")
        safe = (
            (key == "signed-by" and value == str(release.keyring))
            or (_MULTIVALUE.fullmatch(key) and re.fullmatch(r"[\w-]+(?:,[\w-]+)*", value, re.ASCII))
            or value.casefold() in _SAFE_VALUES.get(key, ())
        )
        if not safe or key in seen:
            raise DistroError(f"unsafe, divergent or unknown APT source option: {location}")
        seen.add(key)
    offset = len(line) - len(line.lstrip(" \t"))
    if non_free:
        end = offset + entry.end("components")
        line = line[:end] + " non-free" + line[end:]
    start, end = entry.span("uri")
    updated = line[: offset + start] + uri + line[offset + end :]
    if "signed-by" in seen:
        return updated
    signed_by = f"signed-by={release.keyring}"
    if entry["options"] is None:
        return updated[: offset + start] + f"[{signed_by}] " + updated[offset + start :]
    end = offset + entry.end("options")
    options = entry["options"]
    separator = "" if not options or options.endswith((" ", "\t")) else " "
    return updated[:end] + separator + signed_by + updated[end:]


_Target = tuple[str, str, str | None, str, str]


def _targets(release: Release, targets: list[dict[str, str]]) -> tuple[_Target, ...]:
    selected = [
        (
            target.get("sourcesentry", ""),
            target.get("release", ""),
            _uri_key(target.get("repo-uri", "")),
            target.get("architecture", ""),
            target.get("component", ""),
        )
        for target in targets
        if _competing(release, target.get("release", ""), target.get("repo-uri", ""))
    ]
    return tuple(sorted(selected, key=repr))


@dataclass(frozen=True)
class PrimaryMigration:
    directories: tuple[tuple[int, ...], ...]
    source: _File
    siblings: tuple[_File, ...]
    trusted_siblings: frozenset[Path]
    updated: str
    changes: tuple[tuple[int, str, str, Path | None, bool], ...]
    expected: tuple[_Target, ...]
    added: tuple[_Target, ...]

    def consent(self) -> list[str]:
        path = self.source.path
        plan = [
            "Plan (Debian APT source migration):",
            f"  - edit {path} in place",
            f"  - create a private numbered backup: {path}.bak (or .bak.N)",
        ]
        for number, old_uri, new_uri, keyring, non_free in self.changes:
            plan.append(f"  {path}:{number}")
            if old_uri != new_uri:
                plan.append(f"    URI: {old_uri} -> {new_uri}")
            if keyring is not None:
                plan.append(f"    add signed-by={keyring}")
            if non_free:
                plan.append("    Components: +non-free")
        return plan


def plan_primary_migration(apt: AptSecurity) -> PrimaryMigration | None:
    if apt.release.distro != "debian" or apt.runner.dry_run or not mutations_allowed():
        return None
    release = apt.release
    targets = apt._targets(configured=True)
    primary = APT_DIR / "sources.list"
    native = [target for target in targets if target.get("architecture") == release.arch]
    non_free_bases = [
        target
        for target in native
        if release.codename == "trixie"
        and target.get("release") == release.codename
        and target.get("component") == "non-free"
    ]
    existing_non_free = {
        target.get("sourcesentry")
        for target in native
        if target.get("release") == release.suite and target.get("component") == "non-free"
    }
    candidates = set()
    for target in native:
        location = target.get("sourcesentry", "")
        filename, _, number = location.rpartition(":")
        uri = target.get("repo-uri", "")
        suite = target.get("release", "")
        if (
            filename == str(primary)
            and _destination(release, uri, suite)
            and number.isascii()
            and number.isdecimal()
        ):
            candidates.add((int(number), uri, suite))
    if not candidates:
        return None

    probe = _read(primary, trusted=False)
    original = probe.text.splitlines()
    locations = set()
    non_free_candidates = set()
    for number, uri, suite in sorted(candidates):
        options = _list_line_options(original[number - 1]) if 0 < number <= len(original) else None
        if options is None:
            raise DistroError(f"cannot identify the active Debian source: {primary}:{number}")
        scoped = _source_is_scoped(release, uri, options)
        if not scoped:
            locations.add(number)
        if (
            non_free_bases
            and suite == release.suite
            and (release.official_uri(uri) or not scoped)
            and not existing_non_free
        ):
            non_free_candidates.add(number)
    component_only = (
        not locations
        and bool(non_free_candidates)
        and _has_scoped_non_free_base(release, non_free_bases)
    )
    if not locations and not component_only:
        return None

    source = _read(primary)
    if source != probe:
        raise DistroError(f"APT source changed while planning: {primary}")
    listed = _entries(source, release, required=frozenset(locations | non_free_candidates))
    replacements = {}
    for number, entry in listed:
        if number in locations and entry["type"] == "deb":
            uri, suite = entry["uri"], entry["suite"]
            desired = _destination(release, uri, suite)
            options = _list_options(entry["options"] or "")
            if desired and not _source_is_scoped(release, uri, options):
                replacements[suite] = desired
    if not replacements and not component_only:
        return None

    _layout(apt)
    directories, current, siblings = _snapshot()
    if current != source:
        raise DistroError(f"APT source changed while planning: {primary}")
    entries: dict[tuple[str, str], tuple[str, str | None]] = {}
    expected: dict[str, tuple[str, str | None, str | None, set[str]]] = {}
    non_free_number = None
    for number, entry in listed:
        kind, uri, suite = entry["type"], entry["uri"], entry["suite"]
        if not _competing(release, suite, uri):
            continue
        location = f"{source.path}:{number}"
        options = _list_options(entry["options"] or "")
        desired = replacements.get(suite, uri)
        dest = _destination(release, uri, suite)
        if (
            (suite in replacements and (dest is None or _uri_key(dest) != _uri_key(desired)))
            or (
                kind == "deb"
                and suite not in replacements
                and not _source_is_scoped(release, uri, options)
            )
            or suite not in {release.codename, release.suite}
        ):
            raise DistroError(f"divergent Debian source: {location}")
        if (kind, suite) in entries:
            raise DistroError(f"duplicate Debian source: {entries[kind, suite][0]}, {location}")
        entries[kind, suite] = location, _uri_key(uri)
        components = entry["components"].split()
        if (
            not components
            or len(components) != len(set(components))
            or not set(components) <= release.supported_components
        ):
            raise DistroError(f"unsupported Debian source components: {location}")
        if kind == "deb":
            expected[location] = suite, _uri_key(uri), _uri_key(desired), set(components)
            if (
                number in non_free_candidates
                and suite == release.suite
                and release.official_uri(desired)
                and "non-free" not in components
            ):
                non_free_number = number

    primary_suites = {suite for _, suite in entries}
    for (kind, suite), (location, uri) in entries.items():
        if kind == "deb-src" and entries.get(("deb", suite), ("", None))[1] != uri:
            raise DistroError(f"divergent Debian deb-src entry: {location}")
    complementary, trusted_siblings = _check_siblings(apt, siblings, primary_suites)
    effective = _targets(release, targets)
    remaining = {location: spec[3].copy() for location, spec in expected.items()}
    replacement = []
    for target in effective:
        location, suite, uri, arch, component = target
        spec = expected.get(location)
        options = complementary.get((location, suite, uri, component))
        if (
            spec is None
            and options is not None
            and uri is not None
            and _source_is_scoped(release, uri, options)
        ):
            replacement.append(target)
            continue
        if spec is None or (suite, uri) != spec[:2] or component not in spec[3]:
            raise DistroError(f"effective APT source/layout conflict: {location or source.path}")
        if arch == release.arch:
            remaining[location].discard(component)
        replacement.append((location, suite, spec[2], arch, component))
    missing = [location for location, components in remaining.items() if components]
    if not effective or len(effective) != len(set(effective)) or missing:
        raise DistroError(f"divergent effective APT targets: {', '.join(missing) or source.path}")
    if not any(
        suite == release.codename
        and arch == release.arch
        and component in release.supported_components
        for _, suite, _, arch, component in replacement
    ):
        raise DistroError(f"no effective scoped Debian base source for {source.path}")
    added = ()
    if non_free_number is not None and any(
        suite == release.codename and arch == release.arch and component == "non-free"
        for _, suite, _, arch, component in replacement
    ):
        location = f"{primary}:{non_free_number}"
        added = tuple(
            sorted(
                {
                    (entry, suite, uri, arch, "non-free")
                    for entry, suite, uri, arch, _ in replacement
                    if entry == location
                },
                key=repr,
            )
        )
    lines = source.text.split("\n")
    changes = []
    for number, entry in listed:
        suite, uri = entry["suite"], entry["uri"]
        non_free = bool(added) and number == non_free_number
        if suite not in replacements and not non_free:
            continue
        desired = replacements.get(suite, uri)
        original = lines[number - 1]
        location = f"{source.path}:{number}"
        rewritten = _rewrite(entry, original, desired, release, location, non_free=non_free)
        if rewritten != original:
            options = _list_options(entry["options"] or "")
            keyring = None if "signed-by" in options else release.keyring
            changes.append((number, uri, desired, keyring, non_free))
            lines[number - 1] = rewritten
    if not changes:
        return None
    return PrimaryMigration(
        directories,
        source,
        siblings,
        trusted_siblings,
        "\n".join(lines),
        tuple(changes),
        tuple(sorted(replacement, key=repr)),
        added,
    )


def apply_primary_migration(apt: AptSecurity, plan: PrimaryMigration) -> tuple[Path, set[str]]:
    path = plan.source.path
    backup = None

    def unchanged() -> None:
        if _snapshot(plan.trusted_siblings) != (plan.directories, plan.source, plan.siblings):
            raise DistroError(f"APT sources changed since migration consent: {path}")

    def backed_up(saved: Path) -> None:
        nonlocal backup
        backup = saved

    def safe_to_replace() -> None:
        if backup is None:
            raise DistroError(f"missing required APT source backup: {path}")
        copy = _read(backup)
        if (
            copy.text != plan.source.text
            or copy.mode != (plan.source.mode & 0o600)
            or copy.owner != plan.source.owner
        ):
            raise DistroError(f"APT backup does not match the approved snapshot: {backup}")
        _layout(apt)
        unchanged()

    if apt.release.distro != "debian" or apt.runner.dry_run or not mutations_allowed():
        raise DistroError("Debian source migration requires interactive apply")
    written = False
    restored = False
    try:
        unchanged()
        with locked_target(path):
            try:
                if plan_primary_migration(apt) != plan:
                    raise DistroError(f"APT source migration plan changed since consent: {path}")
                unchanged()
                result = write_dropin(
                    path,
                    plan.updated,
                    mode=plan.source.mode,
                    secret=True,
                    on_backup=backed_up,
                    require_backup=True,
                    backup_mode=0o600,
                    owner=plan.source.owner,
                    before_replace=safe_to_replace,
                )
                written = result == "written"
                directories, source, siblings = _snapshot(plan.trusted_siblings)
                if (
                    result != "written"
                    or backup is None
                    or source.text != plan.updated
                    or source.mode != plan.source.mode
                    or source.owner != plan.source.owner
                    or (directories, siblings) != (plan.directories, plan.siblings)
                ):
                    raise DistroError(f"APT migration file postcondition failed: {path}")
                _layout(apt)
                actual = _targets(apt.release, apt._targets(configured=True))
                added = ()
                if plan.added:
                    location = plan.added[0][0]
                    added = tuple(
                        target
                        for target in actual
                        if target[0] == location and target[-1] == "non-free"
                    )
                    actual = tuple(target for target in actual if target not in added)
                if actual != plan.expected:
                    raise DistroError(f"migrated APT sources are not effective: {path}")
                if added != plan.added:
                    raise DistroError(f"migrated APT non-free targets are not effective: {path}")
                uris = apt.sources()
                expected_uris = {
                    uri
                    for _, suite, uri, arch, _ in plan.expected
                    if suite == apt.release.suite and arch == apt.release.arch
                }
                expected_components = {
                    component
                    for _, suite, _, arch, component in plan.expected
                    if suite == apt.release.codename and arch == apt.release.arch
                } & apt.release.supported_components
                if (
                    {_uri_key(uri) for uri in uris} != expected_uris
                    or set(apt.components) != expected_components
                    or _snapshot(plan.trusted_siblings) != (directories, source, siblings)
                ):
                    raise DistroError(
                        f"APT source trust or layout changed during verification: {path}"
                    )
                return backup, uris
            except _ERRORS:
                if backup is not None and written:
                    try:
                        current_after = _read(path)
                        if current_after.text == plan.updated:
                            _atomic_write(
                                path,
                                plan.source.text,
                                mode=plan.source.mode,
                                owner=plan.source.owner,
                            )
                            restored = True
                    except _ERRORS:
                        pass
                raise
    except _ERRORS as exc:
        if backup is not None:
            detail = redact(str(exc))
            prefix = f"{detail}; restored original; " if restored else f"{detail}; "
            message = f"{prefix}backup at {backup}; no upgrade"
            raise DistroError(message) from exc
        if isinstance(exc, CommandError):
            raise DistroError(redact(str(exc))) from exc
        raise
