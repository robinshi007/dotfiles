"""Bounded PID 1 unit evidence for the separate sing-box disk and identity proof."""

import json
import os
import re
import selectors
import subprocess
from collections.abc import Collection, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from pathlib import PurePosixPath
from time import monotonic

from lhm.core.runner import Runner, _default_exec, _kill_tree

_BUS = "org.freedesktop.systemd1"
_MANAGER = "/org/freedesktop/systemd1"
_DBUS = "org.freedesktop.DBus"
_DBUS_PATH = "/org/freedesktop/DBus"
_OWNER = re.compile(r":[0-9]+\.[0-9]+")
_OBJECT = re.compile(r"/(?:[A-Za-z0-9_]+(?:/[A-Za-z0-9_]+)*)?")
_NAME = re.compile(r"[A-Za-z0-9:_.\\-][A-Za-z0-9:@_.\\-]*")
_EXEC_TYPES = {"service", "socket", "mount", "swap"}
_UNIT_TYPES = _EXEC_TYPES | {"target", "device", "automount", "timer", "path", "slice", "scope"}
_MASKS = {"masked", "masked-runtime"}
_FILE_STATES = _MASKS | {
    "alias",
    "bad",
    "disabled",
    "enabled",
    "enabled-runtime",
    "generated",
    "indirect",
    "linked",
    "linked-runtime",
    "static",
    "transient",
}
_LOAD_STATES = {"bad-setting", "error", "loaded", "masked", "merged", "not-found", "stub"}
_ACTIVE_STATES = {
    "active",
    "activating",
    "deactivating",
    "failed",
    "inactive",
    "maintenance",
    "refreshing",
    "reloading",
}
_MAX_PATHS = 64
_MAX_ROWS = 4096
_MAX_UNITS = 512
_MAX_OUTPUT = 2 * 1024 * 1024
_MAX_PROOF_OUTPUT = 16 * 1024 * 1024
# Four 8-call inventories, plus up to three calls per execution candidate.
_MAX_PROOF_CALLS = 1600
_INVENTORY_TIMEOUT = 30.0
# Debian 13.8 TCG: ~38s for PID 1 and ~47s for the whole cold proof.
_PROOF_TIMEOUT = 70.0
_CALL_TIMEOUT = 5.0
_INVALID_ID = 2**32 - 1  # systemd UID_INVALID / GID_INVALID (uint32_t -1).

type Credential = str | int


class ManagerEvidenceError(ValueError):
    """PID 1 did not provide complete, stable evidence."""


@dataclass(frozen=True)
class UnitFile:
    path: PurePosixPath
    state: str

    @property
    def name(self) -> str:
        return self.path.name


@dataclass(frozen=True)
class ListedUnit:
    name: str
    object_path: str
    load_state: str
    active_state: str
    sub_state: str
    following: str
    job: int


@dataclass(frozen=True)
class ManagerInventory:
    """Read-only file and relevant runtime listings; not identity or disk proof."""

    unit_paths: tuple[PurePosixPath, ...]
    unit_files: tuple[UnitFile, ...]
    units: tuple[ListedUnit, ...]
    _owner: str
    _load_epoch: int


@dataclass(frozen=True)
class KernelMount:
    """PID 1's mountinfo-derived tuple for a fragmentless active mount."""

    where: PurePosixPath
    what: str
    filesystem_type: str


@dataclass(frozen=True)
class UnitIdentity:
    name: str
    names: frozenset[str]
    fragment_path: PurePosixPath | None
    source_path: PurePosixPath | None
    drop_in_paths: tuple[PurePosixPath, ...]
    transient: bool
    dynamic_user: bool
    user: Credential | None
    group: Credential | None
    supplementary_groups: tuple[Credential, ...]
    socket_user: Credential | None = None
    socket_group: Credential | None = None
    runtime_uid: int | None = None
    runtime_gid: int | None = None
    kernel_mount: KernelMount | None = None

    @property
    def implicit_group_user(self) -> Credential | None:
        """User whose primary group the caller must resolve against its NSS proof."""
        return self.user if self.group is None else None

    @property
    def implicit_socket_group_user(self) -> Credential | None:
        """SocketUser whose primary group is used when SocketGroup is unset."""
        return self.socket_user if self.socket_group is None else None


def _invalid() -> ManagerEvidenceError:
    return ManagerEvidenceError("invalid or ambiguous PID 1 unit evidence")


def _text(value: object) -> str:
    if not isinstance(value, str) or "\x00" in value:
        raise _invalid()
    return value


def _number(value: object, bits: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < 2**bits:
        raise _invalid()
    return value


def _bool(value: object) -> bool:
    if not isinstance(value, bool):
        raise _invalid()
    return value


def _strings(value: object, limit: int) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > limit:
        raise _invalid()
    return tuple(map(_text, value))


def _path(value: str) -> PurePosixPath:
    path = PurePosixPath(value)
    if (
        path == PurePosixPath("/")
        or path.root != "/"
        or str(path) != value
        or ".." in path.parts
        or any(not char.isprintable() for char in value)
    ):
        raise _invalid()
    return path


def _unit_name(value: object) -> str:
    name = _text(value)
    stem, _, suffix = name.rpartition(".")
    if len(name) >= 256 or not _NAME.fullmatch(stem) or suffix not in _UNIT_TYPES:
        raise _invalid()
    return name


def _execution_candidate(name: str) -> bool:
    stem, _, suffix = name.rpartition(".")
    _, separator, instance = stem.partition("@")
    return (not separator or bool(instance)) and suffix in _EXEC_TYPES


def _object_path(name: str) -> str:
    label = "".join(
        char if char.isalpha() or (index and char.isdigit()) else f"_{ord(char):02x}"
        for index, char in enumerate(name)
    )
    return f"{_MANAGER}/unit/{label}"


def _credential(value: str) -> Credential | None:
    if not value:
        return None
    if re.fullmatch(r"[0-9]+", value):
        if re.fullmatch(r"0|[1-9][0-9]{0,9}", value):
            number = int(value)
            if number != 65535 and number < 2**32 - 1:
                return number
    elif re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}\$?", value):
        return value
    raise _invalid()


def _runtime_id(value: object) -> int | None:
    number = _number(value, 32)
    if number == 65535:
        raise _invalid()
    return None if number == _INVALID_ID else number


def _json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise _invalid()
    return result


def _decode(output: str, signatures: tuple[str, ...]) -> tuple[object, ...]:
    # Older busctl versions can concatenate short JSON property replies.
    decoder = json.JSONDecoder(object_pairs_hook=_json_object)
    offset = 0
    results: list[object] = []
    for signature in signatures:
        while offset < len(output) and output[offset] in " \t\r\n":
            offset += 1
        try:
            message, offset = decoder.raw_decode(output, offset)
        except (ValueError, RecursionError):
            raise _invalid() from None
        if not isinstance(message, dict) or message.keys() != {"type", "data"}:
            raise _invalid()
        if message["type"] != signature:
            raise _invalid()
        results.append(message["data"])
    if output[offset:].strip(" \t\r\n"):
        raise _invalid()
    return tuple(results)


def _time_left(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise ManagerEvidenceError("PID 1 unit evidence deadline exceeded")
    return remaining


def _stream_capture(
    argv: list[str], timeout: float | None, *, max_output: int | None = None
) -> subprocess.CompletedProcess[str]:
    if timeout is None:
        raise ManagerEvidenceError("PID 1 unit evidence requires a deadline")
    deadline = monotonic() + timeout
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    assert proc.stdout is not None and proc.stderr is not None
    buffers = (bytearray(), bytearray())
    budget = _MAX_OUTPUT if max_output is None else max_output
    try:
        with selectors.DefaultSelector() as pipes:
            pipes.register(proc.stdout, selectors.EVENT_READ, buffers[0])
            pipes.register(proc.stderr, selectors.EVENT_READ, buffers[1])
            while pipes.get_map():
                events = pipes.select(_time_left(deadline))
                if not events:
                    raise ManagerEvidenceError("PID 1 unit evidence deadline exceeded")
                for key, _ in events:
                    chunk = os.read(key.fd, min(65536, budget + 1))
                    if not chunk:
                        pipes.unregister(key.fileobj)
                    elif len(chunk) > budget:
                        raise ManagerEvidenceError("PID 1 unit evidence output exceeds its bound")
                    else:
                        key.data.extend(chunk)
                        budget -= len(chunk)
        try:
            result = proc.wait(timeout=_time_left(deadline))
        except subprocess.TimeoutExpired:
            raise ManagerEvidenceError("PID 1 unit evidence deadline exceeded") from None
    except BaseException:
        _kill_tree(proc)
        raise
    finally:
        proc.stdout.close()
        proc.stderr.close()
    return subprocess.CompletedProcess(
        argv, result, buffers[0].decode("utf-8"), buffers[1].decode("utf-8")
    )


@dataclass
class _ProofWindow:
    deadline: float
    bytes_left: int
    calls_left: int


_ACTIVE_PROOF: ContextVar[_ProofWindow | None] = ContextVar("singbox_pid1_proof", default=None)


def active_proof_deadline() -> float | None:
    """Absolute monotonic deadline shared with the disk side of a full proof."""
    window = _ACTIVE_PROOF.get()
    return window.deadline if window is not None else None


class ProofBudget:
    """One operation's monotonic time allowance, spent only inside full proofs."""

    def __init__(self, max_proofs: int) -> None:
        # The first two proofs share 110s (~2 * 47s on cold TCG plus margin);
        # later mandatory rechecks can each use the entire 70s window.
        self.remaining = 110.0 + (max_proofs - 2) * _PROOF_TIMEOUT

    def require(self, proofs: int) -> None:
        if self.remaining <= 0 or self.remaining < proofs * _PROOF_TIMEOUT:
            raise ManagerEvidenceError("sing-box identity operation budget exhausted")

    @contextmanager
    def proof(self) -> Iterator[None]:
        self.require(0)
        start = monotonic()
        window = _ProofWindow(
            start + min(_PROOF_TIMEOUT, self.remaining), _MAX_PROOF_OUTPUT, _MAX_PROOF_CALLS
        )
        token = _ACTIVE_PROOF.set(window)
        try:
            yield
        finally:
            end = monotonic()
            self.remaining -= end - start
            _ACTIVE_PROOF.reset(token)
        if end >= window.deadline:
            raise ManagerEvidenceError("PID 1 unit evidence deadline exceeded")


class _Bus:
    def __init__(self, runner: Runner, *, timeout: float = _INVENTORY_TIMEOUT) -> None:
        self.window = _ACTIVE_PROOF.get() or _ProofWindow(
            monotonic() + timeout, _MAX_PROOF_OUTPUT, _MAX_PROOF_CALLS
        )
        # Keep the explicit exec_fn test seam, but never use unbounded capture in production.
        execute = self._capture if runner.exec_fn is _default_exec else runner.exec_fn
        self.runner = replace(runner, exec_fn=execute, history=[], planned=[], verbose=False)

    def _capture(self, argv: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        return _stream_capture(argv, timeout, max_output=min(_MAX_OUTPUT, self.window.bytes_left))

    def check_deadline(self) -> float:
        return _time_left(self.window.deadline)

    def _query(self, *args: str) -> str:
        if self.window.calls_left <= 0:
            raise ManagerEvidenceError("PID 1 unit evidence call count exceeds its bound")
        if self.window.bytes_left <= 0:
            raise ManagerEvidenceError("PID 1 unit evidence output exceeds its bound")
        self.window.calls_left -= 1
        call_deadline = min(monotonic() + _CALL_TIMEOUT, self.window.deadline)
        timeout = min(_CALL_TIMEOUT, _time_left(call_deadline))
        try:
            result = self.runner.run(
                [
                    "/usr/bin/env",
                    "-i",
                    "LC_ALL=C",
                    "/usr/bin/busctl",
                    "--address=unix:path=/run/dbus/system_bus_socket",
                    "--json=short",
                    "--auto-start=no",
                    "--allow-interactive-authorization=no",
                    *args,
                ],
                check=False,
                timeout=timeout,
                preserve_newlines=True,
            )
        except ManagerEvidenceError:
            raise
        except subprocess.TimeoutExpired:
            raise ManagerEvidenceError("PID 1 unit evidence deadline exceeded") from None
        except (OSError, ValueError):
            raise ManagerEvidenceError("could not query PID 1 unit evidence") from None
        _time_left(call_deadline)
        self.runner.history.clear()
        size = len(result.stdout.encode("utf-8")) + len(result.stderr.encode("utf-8"))
        if size > min(_MAX_OUTPUT, self.window.bytes_left):
            raise ManagerEvidenceError("PID 1 unit evidence output exceeds its bound")
        self.window.bytes_left -= size
        if not result.ok or result.stderr:
            raise ManagerEvidenceError("could not query PID 1 unit evidence")
        return result.stdout

    def call(
        self, dest: str, path: str, interface: str, method: str, signature: str, *args: str
    ) -> object:
        (data,) = _decode(self._query("call", dest, path, interface, method, *args), (signature,))
        if not isinstance(data, list) or len(data) != 1:
            raise _invalid()
        return data[0]

    def properties(
        self, owner: str, path: str, interface: str, *fields: tuple[str, str]
    ) -> tuple[object, ...]:
        output = self._query(
            "get-property", owner, path, f"{_BUS}.{interface}", *(name for name, _ in fields)
        )
        return _decode(output, tuple(sig for _, sig in fields))


def _owner(bus: _Bus) -> str:
    owner = _text(bus.call(_DBUS, _DBUS_PATH, _DBUS, "GetNameOwner", "s", "s", _BUS))
    if not _OWNER.fullmatch(owner):
        raise _invalid()
    pid = bus.call(_DBUS, _DBUS_PATH, _DBUS, "GetConnectionUnixProcessID", "u", "s", owner)
    if _number(pid, 32) != 1:
        raise ManagerEvidenceError("the systemd bus owner is not PID 1")
    return owner


def _rows(bus: _Bus, owner: str, method: str, fields: str) -> list[list[object]]:
    data = bus.call(owner, _MANAGER, f"{_BUS}.Manager", method, f"a({fields})")
    if not isinstance(data, list) or len(data) > _MAX_ROWS:
        raise ManagerEvidenceError("PID 1 unit inventory exceeds its bound or is invalid")
    for row in data:
        if not isinstance(row, list) or len(row) != len(fields):
            raise _invalid()
        for value, sig in zip(row, fields, strict=True):
            if sig == "u":
                _number(value, 32)
            elif sig == "o":
                if not _OBJECT.fullmatch(_text(value)):
                    raise _invalid()
            else:
                _text(value)
    return data


_EPOCH = ("UnitsLoadTimestampMonotonic", "t")


def _inventory(bus: _Bus) -> ManagerInventory:
    owner = _owner(bus)
    raw_paths, raw_epoch = bus.properties(owner, _MANAGER, "Manager", ("UnitPath", "as"), _EPOCH)
    epoch = _number(raw_epoch, 64)
    paths = tuple(map(_path, _strings(raw_paths, _MAX_PATHS)))
    if PurePosixPath("/etc/systemd/system") not in paths or len(set(paths)) != len(paths):
        raise _invalid()

    files: dict[str, UnitFile] = {}
    for raw_path, raw_state in _rows(bus, owner, "ListUnitFiles", "ss"):
        path = _path(_text(raw_path))
        name = _unit_name(path.name)
        state = _text(raw_state)
        if name in files or state not in _FILE_STATES or path.parent not in paths:
            raise _invalid()
        if state == "bad" and _execution_candidate(name):
            raise _invalid()
        files[name] = UnitFile(path, state)

    units: dict[str, ListedUnit] = {}
    seen: set[str] = set()
    for raw_name, _, load, active, sub, follow, path, job, job_kind, job_path in _rows(
        bus, owner, "ListUnits", "ssssssouso"
    ):
        name = _unit_name(raw_name)
        following = _unit_name(follow) if follow else ""
        number = _number(job, 32)
        load_state = _text(load)
        active_state = _text(active)
        if (
            name in seen
            or path != _object_path(name)
            or load_state not in _LOAD_STATES
            or active_state not in _ACTIVE_STATES
            or not sub
            or following == name
            or bool(job_kind) != bool(number)
            # No job has no job kind, and uses the unit path or the root sentinel.
            or (job_path != f"{_MANAGER}/job/{number}" if number else job_path not in (path, "/"))
        ):
            raise _invalid()
        seen.add(name)
        if _execution_candidate(name):
            if load_state not in {"loaded", "masked", "not-found"} or (
                load_state != "loaded" and (active != "inactive" or number)
            ):
                raise _invalid()
            units[name] = ListedUnit(
                name, _text(path), load_state, active_state, _text(sub), following, number
            )
    if any(unit.following and unit.following not in units for unit in units.values()):
        raise _invalid()
    (end_epoch,) = bus.properties(owner, _MANAGER, "Manager", _EPOCH)
    if _number(end_epoch, 64) != epoch or _owner(bus) != owner:
        raise ManagerEvidenceError("PID 1 manager changed during unit inventory")
    return ManagerInventory(
        paths,
        tuple(files[key] for key in sorted(files)),
        tuple(units[key] for key in sorted(units)),
        owner,
        epoch,
    )


def read_inventory(runner: Runner) -> ManagerInventory:
    """Read UnitPath and unit listings only; even unit-object property reads can load."""
    bus = _Bus(runner)
    inventory = _inventory(bus)
    bus.check_deadline()
    return inventory


def _kernel_mount(bus: _Bus, owner: str, path: str) -> KernelMount:
    where, what, filesystem_type = map(
        _text, bus.properties(owner, path, "Mount", ("Where", "s"), ("What", "s"), ("Type", "s"))
    )
    if not what or not filesystem_type:
        raise _invalid()
    return KernelMount(PurePosixPath("/") if where == "/" else _path(where), what, filesystem_type)


def _identity(
    bus: _Bus, owner: str, path: str, requested: str, listed: ListedUnit | None
) -> UnitIdentity:
    interface = requested.rsplit(".", 1)[1].capitalize()
    fields = (
        ("User", "s"),
        ("Group", "s"),
        ("SupplementaryGroups", "as"),
        ("DynamicUser", "b"),
        ("UID", "u"),
        ("GID", "u"),
    )
    socket_fields = (("SocketUser", "s"), ("SocketGroup", "s")) if interface == "Socket" else ()
    user, group, supplementary, dynamic, uid, gid, *socket_owners = bus.properties(
        owner, path, interface, *fields, *socket_fields
    )
    socket_user, socket_group = (
        tuple(_credential(_text(value)) for value in socket_owners)
        if socket_owners
        else (None, None)
    )
    name, names, state, fragment, source, dropins, transient, reload = bus.properties(
        owner,
        path,
        "Unit",
        ("Id", "s"),
        ("Names", "as"),
        ("LoadState", "s"),
        ("FragmentPath", "s"),
        ("SourcePath", "s"),
        ("DropInPaths", "as"),
        ("Transient", "b"),
        ("NeedDaemonReload", "b"),
    )
    primary = _unit_name(name)
    aliases = _strings(names, _MAX_PATHS)
    if (
        primary not in aliases
        or requested not in aliases
        or len(set(aliases)) != len(aliases)
        or any(
            not _execution_candidate(_unit_name(alias))
            or alias.rsplit(".", 1)[1].capitalize() != interface
            for alias in aliases
        )
        or path != _object_path(primary)
        or state != "loaded"
        or _bool(reload)
    ):
        raise ManagerEvidenceError("PID 1 unit is ambiguous, not loaded, or needs daemon reload")
    user_ref = _credential(_text(user))
    group_ref = _credential(_text(group))
    is_dynamic = _bool(dynamic)
    if is_dynamic and (user_ref is None or group_ref is None):
        raise _invalid()
    groups: list[Credential] = []
    for item in _strings(supplementary, _MAX_PATHS):
        value = _credential(item)
        if value is None:
            raise _invalid()
        groups.append(value)
    frag = _text(fragment)
    src = _text(source)
    is_transient = _bool(transient)
    kernel_mount = None
    # With no fragment, What and Type for an active mounted unit come from mountinfo.
    # Drop-ins still need independent disk proof, even for these mounts.
    if (
        interface == "Mount"
        and not frag
        and src in ("", "/proc/self/mountinfo")
        and not is_transient
        and listed is not None
        and (listed.active_state, listed.sub_state, listed.job) == ("active", "mounted", 0)
    ):
        kernel_mount = _kernel_mount(bus, owner, path)
    return UnitIdentity(
        primary,
        frozenset(aliases),
        _path(frag) if frag else None,
        _path(src) if src else None,
        tuple(map(_path, _strings(dropins, _MAX_PATHS))),
        is_transient,
        is_dynamic,
        user_ref,
        group_ref,
        tuple(groups),
        socket_user,
        socket_group,
        runtime_uid=_runtime_id(uid),
        runtime_gid=_runtime_id(gid),
        kernel_mount=kernel_mount,
    )


def inspect_identities(
    runner: Runner,
    inventory: ManagerInventory,
    *,
    confirmed: bool,
    concrete_units: Collection[str] = (),
) -> tuple[UnitIdentity, ...]:
    """Inspect every concrete execution unit, including extra names from the disk proof.

    Only after confirmation: LoadUnit can populate PID 1's cache, even though
    this never requests a job, enables units, or reloads the manager.
    """
    if confirmed is not True:
        raise ManagerEvidenceError("confirmation is required for effective PID 1 unit evidence")
    bus = _Bus(runner, timeout=_PROOF_TIMEOUT)
    if len(concrete_units) > _MAX_UNITS:
        raise ManagerEvidenceError("PID 1 execution inventory exceeds its bound")
    candidates = {_unit_name(name) for name in concrete_units}
    if any(not _execution_candidate(name) for name in candidates):
        raise _invalid()
    candidates.update(
        file.name
        for file in inventory.unit_files
        if _execution_candidate(file.name) and file.state not in _MASKS
    )
    listed = {unit.name: unit for unit in inventory.units}
    loaded = {name for name, unit in listed.items() if unit.load_state == "loaded"}
    candidates.update(loaded)
    if len(candidates) > _MAX_UNITS:
        raise ManagerEvidenceError("PID 1 execution inventory exceeds its bound")
    if any(name in listed and name not in loaded for name in candidates):
        raise ManagerEvidenceError("PID 1 unit file and load state disagree")
    if _inventory(bus) != inventory:
        raise ManagerEvidenceError("PID 1 unit inventory changed before inspection")

    observed: dict[str, UnitIdentity] = {}
    aliases: dict[str, str] = {}
    for name in (*sorted(loaded), *sorted(candidates - loaded)):
        if name in aliases and name not in loaded:
            continue
        path = (
            _object_path(name)
            if name in loaded
            else _text(
                bus.call(inventory._owner, _MANAGER, f"{_BUS}.Manager", "LoadUnit", "o", "s", name)
            )
        )
        if not path.startswith(f"{_MANAGER}/unit/") or not _OBJECT.fullmatch(path):
            raise _invalid()
        identity = _identity(bus, inventory._owner, path, name, listed.get(name))
        if name in loaded and identity.name != name:
            raise _invalid()
        if identity.name in observed or identity.names.intersection(aliases):
            raise _invalid()
        observed[identity.name] = identity
        aliases.update(dict.fromkeys(identity.names, identity.name))

    # LoadUnit can add an audited inactive object, and PID 1 can collect that
    # object again. It must not change any original row, file, or reload epoch.
    end = _inventory(bus)
    if (
        replace(end, units=inventory.units) != inventory
        or any(listed.get(unit.name) != unit for unit in end.units if unit.name in listed)
        or not listed.keys() <= {unit.name for unit in end.units}
        or any(
            unit.name not in observed
            or unit.load_state != "loaded"
            or unit.active_state != "inactive"
            or unit.job
            for unit in end.units
            if unit.name not in listed
        )
    ):
        raise ManagerEvidenceError("PID 1 unit inventory changed during inspection")
    bus.check_deadline()
    return tuple(observed[key] for key in sorted(observed))
