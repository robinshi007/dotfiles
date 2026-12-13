"""Correlate a start job and its process on one subscribed systemd connection."""

import ctypes as c
import errno
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from time import monotonic_ns
from typing import Protocol

from lhm.core import app_manager, app_unit

_SYSTEMD = b"org.freedesktop.systemd1"
_MANAGER = b"/org/freedesktop/systemd1"
_MANAGER_IFACE = _SYSTEMD + b".Manager"
_DBUS = b"org.freedesktop.DBus"
_DBUS_PATH = b"/org/freedesktop/DBus"
_JOB_PATH = re.compile(rb"/org/freedesktop/systemd1/job/([1-9][0-9]{0,9})")
_CALLBACK = c.CFUNCTYPE(c.c_int, c.c_void_p, c.c_void_p, c.c_void_p)
_USEC = 1_000_000
_METHOD_TIMEOUT_USEC = 3 * _USEC
_RELOAD_TIMEOUT_USEC = 30 * _USEC


class StartError(ValueError):
    """There is insufficient evidence to attribute this running process to enrollment."""


def _checked(result: int, operation: str) -> int:
    if result < 0:
        raise StartError(f"systemd {operation} failed")
    return result


def _library() -> c.CDLL:
    p, s, i, u = c.c_void_p, c.c_char_p, c.c_int, c.c_uint64
    try:
        lib = c.CDLL("libsystemd.so.0")
        signatures = {
            "new": (i, (c.POINTER(p),)),
            "set_address": (i, (p, s)),
            "set_bus_client": (i, (p, i)),
            "set_method_call_timeout": (i, (p, u)),
            "start": (i, (p,)),
            "close_unref": (p, (p,)),
            "add_match": (i, (p, p, s, _CALLBACK, p)),
            "call_method": (i, (p, s, s, s, s, p, c.POINTER(p), s)),
            "get_property": (i, (p, s, s, s, s, p, c.POINTER(p), s)),
            "process": (i, (p, p)),
            "wait": (i, (p, u)),
            "message_unref": (p, (p,)),
            "message_has_signature": (i, (p, s)),
            "message_is_signal": (i, (p, s, s)),
            "message_read_basic": (i, (p, c.c_char, p)),
            "message_read_array": (i, (p, c.c_char, c.POINTER(p), c.POINTER(c.c_size_t))),
        }
        for name, (result_type, args) in signatures.items():
            function = getattr(lib, f"sd_bus_{name}")
            function.restype = result_type
            function.argtypes = args
        return lib
    except (OSError, AttributeError):
        raise StartError("systemd job observation transport is unavailable") from None


def _scalar[T: (c.c_char_p, c.c_uint32, c.c_uint64)](
    lib: c.CDLL, message: int | c.c_void_p, sig: bytes, field: type[T]
) -> T:
    value = field()
    if lib.sd_bus_message_read_basic(message, sig, c.byref(value)) != 1:
        raise StartError("invalid systemd job or process evidence")
    return value


@dataclass(frozen=True)
class Generation:
    pid: int
    invocation_id: str
    start_usec: int


@dataclass(frozen=True)
class _Event:
    path: bytes
    result: bytes | None  # None denotes JobNew.


class _Observation(Protocol):
    unit: bytes
    events: list[_Event]
    manager_id: str

    def fence(self) -> None: ...
    def manager(
        self, method: bytes, result: bytes, signature: bytes, *args: bytes
    ) -> bytes | None: ...
    def drain(self) -> None: ...
    def wait(self, remaining_usec: int) -> None: ...
    def generation(self) -> Generation: ...


class _Bus:
    def __init__(self, lib: c.CDLL, bus: c.c_void_p, unit: str) -> None:
        self.lib, self.bus = lib, bus
        self.unit = unit.encode("ascii")
        self.unit_path = app_manager.unit_object(unit).encode("ascii")
        self.events: list[_Event] = []
        self.invalid = False
        self.callback = _CALLBACK(self._signal)
        self.owner = self._owner()
        with self._method(_DBUS, _DBUS_PATH, _DBUS, b"GetId", b"s", b"") as msg:
            bus_id = _scalar(self.lib, msg, b"s", c.c_char_p).value
        if bus_id is None or not re.fullmatch(rb"[0-9a-f]{32}", bus_id):
            raise StartError("systemd bus identity is unverifiable")
        self.manager_id = (bus_id + self.owner).decode("ascii")
        self._check_protocol()
        for member in (b"JobNew", b"JobRemoved"):
            rule = (
                b"type='signal',sender='"
                + self.owner
                + b"',path='"
                + _MANAGER
                + b"',interface='"
                + _MANAGER_IFACE
                + b"',member='"
                + member
                + b"'"
            )
            _checked(lib.sd_bus_add_match(bus, None, rule, self.callback, None), "job match")
        self.manager(b"Subscribe", b"", b"")

    def _check_protocol(self) -> None:
        with self._method(
            self.owner, _MANAGER, b"org.freedesktop.DBus.Introspectable", b"Introspect", b"s", b""
        ) as msg:
            xml = _scalar(self.lib, msg, b"s", c.c_char_p).value
        try:
            node = ET.fromstring(xml) if xml is not None and len(xml) <= 256_000 else None
        except ET.ParseError:
            node = None
        manager = (
            None if node is None else node.find(f"interface[@name='{_MANAGER_IFACE.decode()}']")
        )
        if manager is None:
            raise StartError("systemd enrollment manager protocol is unavailable")
        for kind, name, inputs, outputs in (
            ("method", "Subscribe", "", ""),
            ("method", "Reload", "", ""),
            ("method", "RefUnit", "s", ""),
            ("method", "UnrefUnit", "s", ""),
            ("method", "GetUnit", "s", "o"),
            ("method", "StartUnit", "ss", "o"),
            ("signal", "JobNew", "", "uos"),
            ("signal", "JobRemoved", "", "uoss"),
        ):
            members = manager.findall(f"{kind}[@name='{name}']")
            if len(members) != 1:
                raise StartError(f"systemd enrollment lacks supported {name}")
            args = members[0].findall("arg")
            default = "in" if kind == "method" else "out"
            observed = {"in": "", "out": ""}
            for arg in args:
                direction, signature = arg.get("direction", default), arg.get("type", "")
                if direction not in observed or not signature:
                    raise StartError(f"systemd enrollment lacks supported {name}")
                observed[direction] += signature
            if observed != {"in": inputs, "out": outputs}:
                raise StartError(f"systemd enrollment lacks supported {name}")

    @contextmanager
    def _method(
        self,
        owner: bytes,
        path: bytes,
        interface: bytes,
        method: bytes,
        result: bytes,
        signature: bytes,
        *args: bytes,
    ) -> Iterator[c.c_void_p]:
        reply = c.c_void_p()
        reload = method == b"Reload"
        if reload:
            # The manager replies only after it has finished reloading.
            _checked(
                self.lib.sd_bus_set_method_call_timeout(self.bus, _RELOAD_TIMEOUT_USEC),
                "Reload timeout configuration",
            )
        try:
            status = self.lib.sd_bus_call_method(
                self.bus,
                owner,
                path,
                interface,
                method,
                None,
                c.byref(reply),
                signature,
                *(c.c_char_p(arg) for arg in args),
            )
            if reload and status < 0:
                # This call returns errno for both local failures and error replies.
                code = errno.errorcode.get(-status, f"errno {-status}")
                if status in (-errno.ETIMEDOUT, -errno.ETIME):
                    raise StartError(f"systemd Reload timed out ({code}); completion unknown")
                raise StartError(f"systemd Reload reply not confirmed ({code}); completion unknown")
            _checked(status, method.decode("ascii"))
            if self.lib.sd_bus_message_has_signature(reply, result) != 1:
                raise StartError("unexpected systemd method reply")
            yield reply
        finally:
            self.lib.sd_bus_message_unref(reply)
            if reload:
                _checked(
                    self.lib.sd_bus_set_method_call_timeout(self.bus, _METHOD_TIMEOUT_USEC),
                    "method timeout restoration",
                )

    def _owner(self) -> bytes:
        with self._method(_DBUS, _DBUS_PATH, _DBUS, b"GetNameOwner", b"s", b"s", _SYSTEMD) as msg:
            value = _scalar(self.lib, msg, b"s", c.c_char_p).value
            if value is None or not re.fullmatch(rb":[0-9]+(?:\.[0-9]+)+", value):
                raise StartError("systemd manager bus owner is unverifiable")
            return value

    def manager(self, method: bytes, result: bytes, signature: bytes, *args: bytes) -> bytes | None:
        with self._method(
            self.owner, _MANAGER, _MANAGER_IFACE, method, result, signature, *args
        ) as msg:
            return _scalar(self.lib, msg, b"o", c.c_char_p).value if result == b"o" else None

    def _signal(self, message: int, _userdata: int, _error: int) -> int:
        try:
            removed = self.lib.sd_bus_message_is_signal(message, _MANAGER_IFACE, b"JobRemoved")
            if (
                removed not in (0, 1)
                or self.lib.sd_bus_message_has_signature(message, b"uoss" if removed else b"uos")
                != 1
            ):
                raise StartError("invalid systemd job signal")
            number = _scalar(self.lib, message, b"u", c.c_uint32).value
            path = _scalar(self.lib, message, b"o", c.c_char_p).value
            unit = _scalar(self.lib, message, b"s", c.c_char_p).value
            status = _scalar(self.lib, message, b"s", c.c_char_p).value if removed else None
            if unit != self.unit:
                return 0
            match = _JOB_PATH.fullmatch(path) if path is not None else None
            if (
                path is None
                or match is None
                or int(match[1]) != number
                or (removed and status is None)
                or len(self.events) >= 2
            ):
                raise StartError("ambiguous systemd job history")
            self.events.append(_Event(path, status))
        except (StartError, ValueError):
            self.invalid = True
        return 1

    def drain(self) -> None:
        for _ in range(4096):
            processed = _checked(self.lib.sd_bus_process(self.bus, None), "job observation")
            if self.invalid:
                raise StartError("ambiguous systemd job history")
            if processed == 0:
                return
        raise StartError("systemd job observation did not quiesce")

    def fence(self) -> None:
        # A reply from the same sender follows any signals it already emitted.
        with self._method(self.owner, _MANAGER, b"org.freedesktop.DBus.Peer", b"Ping", b"", b""):
            pass
        if self._owner() != self.owner:
            raise StartError("systemd manager bus owner changed")
        self.drain()

    def wait(self, remaining_usec: int) -> None:
        _checked(self.lib.sd_bus_wait(self.bus, remaining_usec), "job wait")

    @contextmanager
    def _property(self, interface: bytes, name: bytes, signature: bytes) -> Iterator[c.c_void_p]:
        reply = c.c_void_p()
        try:
            _checked(
                self.lib.sd_bus_get_property(
                    self.bus,
                    self.owner,
                    self.unit_path,
                    _SYSTEMD + b"." + interface,
                    name,
                    None,
                    c.byref(reply),
                    signature,
                ),
                name.decode("ascii"),
            )
            yield reply
        finally:
            self.lib.sd_bus_message_unref(reply)

    def generation(self) -> Generation:
        with self._property(b"Service", b"MainPID", b"u") as msg:
            pid = _scalar(self.lib, msg, b"u", c.c_uint32).value
        with self._property(b"Service", b"ExecMainStartTimestampMonotonic", b"t") as msg:
            start_usec = _scalar(self.lib, msg, b"t", c.c_uint64).value
        with self._property(b"Unit", b"InvocationID", b"ay") as msg:
            address = c.c_void_p()
            length = c.c_size_t()
            if (
                self.lib.sd_bus_message_read_array(msg, b"y", c.byref(address), c.byref(length))
                != 1
                or length.value != 16
                or not address.value
            ):
                raise StartError("systemd start invocation ID is missing")
            invocation = c.string_at(address, length.value).hex()
        if not 1 < pid < 2**31 or invocation == "0" * 32:
            raise StartError("systemd start invocation is not running")
        return Generation(pid, invocation, start_usec)


class Start:
    """Observe the returned job and pinned invocation without claiming who queued it."""

    def __init__(self, bus: _Observation) -> None:
        self._bus = bus
        self._job: bytes | None = None
        self._prestart_usec = 0
        self._referenced = False

    @property
    def manager_id(self) -> str:
        return self._bus.manager_id

    def manager_call(self, method: str, signature: str, /, *args: str) -> object:
        unit = self._bus.unit
        if args != ("s", unit.decode("ascii")):
            raise StartError("systemd enrollment reference requires its exact unit")
        if (method, signature) == ("RefUnit", "") and not self._referenced:
            self._prestart_usec = monotonic_ns() // 1000
            self._bus.manager(b"RefUnit", b"", b"s", unit)
            self._referenced = True
            return None
        if (method, signature) == ("GetUnit", "o") and self._referenced:
            path = self._bus.manager(b"GetUnit", b"o", b"s", unit)
            if path is not None:
                return path.decode("ascii")
        raise StartError("unexpected systemd enrollment reference operation")

    def release(self) -> None:
        if self._referenced:
            try:
                self._bus.manager(b"UnrefUnit", b"", b"s", self._bus.unit)
            except (StartError, KeyboardInterrupt):
                pass  # Closing this same connection also releases the reference.
            finally:
                self._referenced = False

    def verify_idle(self) -> None:
        self._bus.fence()
        if self._bus.events:
            raise StartError("competing systemd job was observed before start")

    def reload(self) -> None:
        self._bus.manager(b"Reload", b"", b"")

    def submit(self) -> str:
        if not self._referenced:
            raise StartError("application unit is not pinned on the start connection")
        self._bus.fence()
        # StartUnit may return an existing compatible job; the reply and done
        # event identify the job, not the caller that caused activation.
        if len(self._bus.events) > 1 or any(event.result is not None for event in self._bus.events):
            raise StartError("a competing systemd job completed before submission")
        job = self._bus.manager(b"StartUnit", b"o", b"ss", self._bus.unit, b"fail")
        match = _JOB_PATH.fullmatch(job) if job is not None else None
        if job is None or match is None or int(match[1]) >= 2**32:
            raise StartError("systemd did not identify the submitted start job")
        self._job = job
        return job.decode("ascii")

    def _check_events(self) -> bool:
        events = self._bus.events
        if len(events) > 2 or any(event.path != self._job for event in events):
            raise StartError("competing systemd job was observed")
        if not events or events[-1].result is None:
            if len(events) == 2:
                raise StartError("ambiguous systemd job history")
            return False
        if (len(events) == 2 and events[0].result is not None) or events[-1].result != b"done":
            raise StartError("the exact systemd start job did not complete with result done")
        return True

    def completed(self) -> Generation:
        deadline = monotonic_ns() // 1000 + 15 * _USEC
        while True:
            self._bus.drain()
            if self._check_events():
                break
            remaining = deadline - monotonic_ns() // 1000
            if remaining <= 0:
                raise StartError("exact systemd start job completion was not observed")
            self._bus.wait(remaining)
        observed = self._bus.generation()
        self.verify(observed)
        return observed

    def verify(self, expected: Generation) -> None:
        if not self._prestart_usec < expected.start_usec <= monotonic_ns() // 1000:
            raise StartError("running invocation is stale relative to the inactive prestart check")
        if self._bus.generation() != expected:
            raise StartError("systemd invocation changed after the exact start job")
        self._bus.fence()
        if not self._check_events():
            raise StartError("exact start job completion evidence was lost")


@contextmanager
def observe(unit: str) -> Iterator[Start]:
    """Subscribe before prestart inspection and keep the same connection until commit."""
    if unit != f"{app_unit.normalize_app_name(unit)}.service":
        raise StartError("systemd job observation requires a canonical service")
    lib = _library()
    bus = c.c_void_p()
    _checked(lib.sd_bus_new(c.byref(bus)), "job observation connection")
    try:
        _checked(lib.sd_bus_set_address(bus, b"unix:path=/run/dbus/system_bus_socket"), "address")
        _checked(lib.sd_bus_set_bus_client(bus, 1), "bus client")
        _checked(lib.sd_bus_set_method_call_timeout(bus, _METHOD_TIMEOUT_USEC), "method timeout")
        _checked(lib.sd_bus_start(bus), "job observation connection")
        start = Start(_Bus(lib, bus, unit))
        try:
            start.verify_idle()
            yield start
        finally:
            start.release()
    finally:
        lib.sd_bus_close_unref(bus)
