"""Exercise real enrollment decisions with no host systemd, NSS or sockets.

The doubles supply command responses, credentials, state ownership metadata,
a proc/mount view and HTTP bytes. Planning, prestart, identity/probe
verification and receipts are real.
"""

from __future__ import annotations

import ctypes as c
import errno
import fcntl
import hashlib
import json
import os
import socket
import subprocess
import sys
from collections.abc import Iterator
from functools import partial
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import TYPE_CHECKING
from unittest.mock import MagicMock

import pytest
from test_app_enroll_unit import BASE, BUS, EXEC, MANAGER, OBJECT, EnrollmentHost, _elf
from test_app_unit import DROPIN_PATH, INVOCATION, LOCAL, MANAGED, NAME, PID, STATE, UNIT, UNIT_PATH

from lhm import cli
from lhm.core import app_health, app_identity, app_process, app_start, app_unit, unit_paths
from lhm.core.runner import Runner
from lhm.modules import app_enroll, app_service

if TYPE_CHECKING:
    from _ctypes import _CArgObject

ARGS = ["apply", "app-service", UNIT, "--enroll", "--json"]
DBUS = b"org.freedesktop.DBus"
DBUS_PATH = b"/org/freedesktop/DBus"
BUS_ID = b"561cf9183efa4b28a1d407c773b50a91"
REPLACEMENT_BUS_ID = b"52170c9194aa4e128ed3918aca496d10"
SYSTEMD_OWNER = b":1.5"
MANAGER_XML = b"""<node><interface name="org.freedesktop.systemd1.Manager">
<method name="Subscribe"/><method name="Reload"/>
<method name="RefUnit"><arg type="s"/></method>
<method name="UnrefUnit"><arg type="s"/></method>
<method name="GetUnit"><arg type="s"/><arg type="o" direction="out"/></method>
<method name="StartUnit"><arg type="s"/><arg type="s"/><arg type="o" direction="out"/></method>
<signal name="JobNew"><arg type="u"/><arg type="o"/><arg type="s"/></signal>
<signal name="JobRemoved"><arg type="u"/><arg type="o"/><arg type="s"/><arg type="s"/></signal>
</interface></node>"""
JOB = f"{MANAGER}/job/42"
PROC = f"/proc/{PID}"
PROBE = f"/etc/lhm/app-service/{NAME}.probe"
DPKG_STATUS = "/var/lib/dpkg/status"
DPKG_LIST = "/var/lib/dpkg/info/systemd.list"
APPLIED = f"{UNIT_PATH}.d/.lhm-app-service.applied"
APPLIED_PROOF = f"{UNIT_PATH}.d/.lhm-app-service.applied-proof"
PENDING = f"{UNIT_PATH}.d/.lhm-app-service.pending"
XATTRS = {
    "trusted.lhm_app_state": "user.lhm_app_enroll_state",
    "trusted.lhm_app_receipt": "user.lhm_app_enroll_receipt",
}
type StatPath = str | bytes | os.PathLike[str] | os.PathLike[bytes]


class Host(EnrollmentHost):
    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self.uid, self.gid = 998, 997
        self.state_inode: tuple[int, int] | None = None
        self.state_owner = (self.uid, self.gid)
        self.events: list[str] = []
        self.bus_trace: list[str] = []
        self.body = b"ok\n"
        self.reload_usec = 0
        self.reload_error = 0
        self.reload_timeouts: list[int] = []
        self.job_result = b"done"
        self.removed_job = 42
        self.replace_manager_after_job = False
        self.replace_bus_after_health = False
        self.bus_id = BUS_ID
        self.prestart_drift = False
        self.wrong_state_owner = False
        self.private = self.path("/process-root")
        self.binds: dict[PurePosixPath, Path] = {}
        self.mkdir(self.path(LOCAL))
        self.mkdir(self.path(STATE).parent)
        self.write(EXEC, _elf(), 0o755)
        self.write(PROBE, '{"port":8080,"path":"/healthz","expected_body":"ok\\n"}')
        self.write(
            DPKG_STATUS,
            "Package: systemd\nStatus: install ok installed\nArchitecture: amd64\n\n"
            "Package: procps\nStatus: install ok installed\nArchitecture: amd64\n"
            "Conffiles:\n /etc/sysctl.conf newconffile remove-on-upgrade\n"
            " /etc/init.d/procps f9903aa0d9f2f10714269befb4cdba8f\n"
            " /etc/sysctl.d/README.sysctl 93eda3f215e9d29316f5597cb4551082\n",
        )
        self.write("/var/lib/dpkg/info/procps.list", "/.\n/usr/bin/ps\n")
        self.write(DPKG_LIST, "/.\n/usr/lib/systemd/system/systemd-networkd.service\n")
        self.mkdir(self.path("/var/lib/dpkg/updates"))
        self.write(
            "/etc/nsswitch.conf", "passwd: files\ngroup: files\nshadow: files\ngshadow: files\n"
        )
        self.write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
        self.write("/etc/group", "root:x:0:\n")
        self.write("/etc/shadow", "root:!:1:0:99999:7:::\n", 0o600)
        self.write("/etc/gshadow", "root:!::\n", 0o600)

    def append(self, file: str, record: str) -> None:
        with self.path(f"/etc/{file}").open("a", encoding="ascii") as handle:
            handle.write(record + "\n")

    def nss_user(self, key: str | int) -> app_identity._User | None:
        for row in self.path("/etc/passwd").read_text().splitlines():
            name, password, uid, gid, comment, home, shell = row.split(":")
            if key in {name, int(uid)}:
                return app_identity._User(
                    name, int(uid), int(gid), comment, home, shell, password == "x"
                )
        return None

    def nss_group(self, key: str | int) -> app_identity._Group | None:
        for row in self.path("/etc/group").read_text().splitlines():
            name, password, gid, members = row.split(":")
            if key in {name, int(gid)}:
                return app_identity._Group(
                    name, int(gid), tuple(filter(None, members.split(","))), password == "x"
                )
        return None

    def approve(self, prompt: str) -> str:
        assert "type 'y'" in prompt
        assert not list(self.path(LOCAL).iterdir())
        self.events.append("approve")
        return "y"

    def open_system_dir(self) -> int:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(self.root, flags)
        try:
            for part in Path(LOCAL).parts[1:]:
                app_service._trusted_dir(fd)
                child = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = child
            app_service._trusted_dir(fd)
            return fd
        except BaseException:
            os.close(fd)
            raise

    def account_command(self, args: list[str]) -> None:
        assert args[:3] == ["-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"]
        assert args[-2:] == ["--", NAME]
        assert self.path(PENDING).is_file() and not self.path(UNIT_PATH).exists()
        assert int(args[args.index("--gid") + 1]) == self.gid
        command = args[3]
        if command == "/usr/sbin/groupadd":
            self.events.append("groupadd")
            password = args[args.index("--password") + 1]
            self.append("group", f"{NAME}:x:{self.gid}:")
            self.append("gshadow", f"{NAME}:{password}::")
        else:
            assert command == "/usr/sbin/useradd"
            assert int(args[args.index("--uid") + 1]) == self.uid
            self.events.append("useradd")
            comment = args[args.index("--comment") + 1]
            self.append(
                "passwd", f"{NAME}:x:{self.uid}:{self.gid}:{comment}:/nonexistent:/usr/sbin/nologin"
            )
            self.append("shadow", f"{NAME}:!:1:0:99999:7:::")

    def reload(self) -> None:
        assert self.path(UNIT_PATH).read_text() == BASE
        assert self.path(DROPIN_PATH).read_text() == MANAGED
        self.events.append("Reload")
        if self.wrong_state_owner:
            assert self.state_inode is not None
            self.state_owner = (self.uid - 1, self.gid)
        self.unit.update(
            ActiveState="inactive",
            SubState="dead",
            InvocationID=[],
            UnitFileState="static",
            Description=UNIT,
            Before=["shutdown.target"],
            After=["sysinit.target", "basic.target"],
            DropInPaths=[DROPIN_PATH],
        )
        self.service.update(
            MainPID=0,
            User=NAME,
            Group=NAME,
            StateDirectory=[NAME],
            NoNewPrivileges=True,
            PrivateTmp=True,
            ProtectSystem="strict",
            ProtectHome="yes",
            StateDirectoryMode=0o750,
            UMask=0o027,
        )
        self.argv(EXEC)
        if self.prestart_drift:
            self.service["NoNewPrivileges"] = False

    def start(self) -> None:
        self.events.append("StartUnit")
        self.unit.update(ActiveState="active", SubState="running", InvocationID=INVOCATION)
        self.service["MainPID"] = PID
        self.write(f"{PROC}/stat", f"{PID} (worker) S 1 {PID} {'0 ' * 16}52\n")
        uid, gid = self.uid, self.gid
        caps = "".join(
            f"{key}:\t{'0' * 16}\n" for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
        )
        self.write(
            f"{PROC}/status",
            f"Pid:\t{PID}\nTgid:\t{PID}\nUid:\t{f'{uid} ' * 4}\nGid:\t{f'{gid} ' * 4}\n"
            f"Groups:\t{gid}\nUmask:\t0027\nNoNewPrivs:\t1\n{caps}",
        )
        self.path(f"{PROC}/exe").symlink_to(self.path(EXEC))
        self.mkdir(self.path(f"{PROC}/ns"))
        self.path(f"{PROC}/ns/net").hardlink_to(self.write("/proc/self/ns/net", ""))
        self.mkdir(self.path(f"{PROC}/fd"))
        self.path(f"{PROC}/fd/3").symlink_to("socket:[8101]")
        self.path(f"{PROC}/fd/4").symlink_to("socket:[8102]")
        loopback = int.from_bytes(b"\x7f\x00\x00\x01", sys.byteorder)
        self.write(
            "/proc/net/tcp",
            "sl local_address rem_address st\n"
            f"0: {loopback:08X}:1F90 00000000:0000 0A 0 0 0 0 0 8101\n"
            f"1: {loopback:08X}:1F90 {loopback:08X}:8707 01 0 0 0 0 0 8102\n",
        )
        self.mounts()

    def mounts(self) -> None:
        self.write(f"{PROC}/ns/mnt", "")
        self.write("/proc/1/ns/mnt", "")
        self.write("/proc/1/mountinfo", "5 1 8:1 / / rw - ext4 /dev/root rw\n")
        self.path("/proc/1/root").symlink_to(self.root)
        self.mkdir(self.private)
        self.path(f"{PROC}/root").symlink_to(self.private)
        self.binds.update({PurePosixPath("/"): self.root, PurePosixPath(STATE): self.path(STATE)})
        self.mkdir(self.private / "var/lib")
        lines = ["10 9 8:1 / / ro - ext4 /dev/root rw"]
        for i, point in enumerate(("/home", "/root", "/run/user"), 11):
            mask = self.private / point[1:]
            self.mkdir(mask)
            mask.chmod(0)
            lines.append(f"{i} 10 0:9 /mask {point} ro - tmpfs tmpfs rw")
        for i, point in enumerate(("/tmp", "/var/tmp"), 14):
            source = f"{point}/systemd-private-{'a' * 32}-{UNIT}-ABC123/tmp"
            path = self.path(source)
            self.mkdir(path)
            path.parent.chmod(0o700)
            path.chmod(0o1777)
            self.binds[PurePosixPath(point)] = path
            lines.append(f"{i} 10 8:1 {source} {point} rw - ext4 /dev/root rw")
        lines.append(f"16 10 8:1 {STATE} {STATE} rw - ext4 /dev/root rw")
        self.write(f"{PROC}/mountinfo", "\n".join(lines) + "\n")

    def http_socket(self, family: int, kind: int) -> MagicMock:
        assert (family, kind) == (socket.AF_INET, socket.SOCK_STREAM)
        conn = MagicMock(spec=socket.socket)
        conn.__enter__.return_value = conn
        conn.family = family
        conn.getsockname.return_value = ("127.0.0.1", 34567)
        conn.getpeername.return_value = ("127.0.0.1", 8080)

        def request(data: bytes) -> None:
            conn.connect.assert_called_once_with(("127.0.0.1", 8080))
            assert data.startswith(b"GET /healthz HTTP/1.0\r\n")
            assert self.path(PENDING).is_file()
            assert not any(self.path(path).exists() for path in (APPLIED, APPLIED_PROOF))
            assert "JobRemoved" in self.bus_trace and "close" not in self.bus_trace
            self.events.append("HTTP")
            if self.replace_bus_after_health:
                self.bus_id = REPLACEMENT_BUS_ID

        conn.sendall.side_effect = request
        conn.recv.side_effect = [b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\n" + self.body, b""]
        return conn

    def execute(self, cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        assert timeout is not None and timeout > 0
        command, *args = cmd
        if command == "/usr/bin/env":
            self.account_command(args)
        elif command == "/usr/bin/systemctl":
            if args[:2] == ["--system", "--no-ask-password"]:
                args = args[2:]
            assert args.pop(0) == "show" and args[-2:] == ["--", UNIT]
            if args[0] == "--all":
                args.pop(0)
            prop, sep, keys = args[0].partition("=")
            assert (prop, sep) == ("--property", "=")
            invocation = self.unit["InvocationID"]
            assert isinstance(invocation, list)
            data = {
                **self.unit,
                **self.service,
                "Names": UNIT,
                "StateDirectory": NAME,
                "Job": "0",
                "InvocationID": bytes(invocation).hex(),
                "UMask": "0027",
            }
            return subprocess.CompletedProcess(
                cmd, 0, "".join(f"{key}={data[key]}\n" for key in keys.split(","))
            )
        else:
            assert command == "/usr/bin/busctl", cmd
            return super().execute(cmd, timeout)
        return subprocess.CompletedProcess(cmd, 0, "", "")


class JobBus:
    """Model only the external sd-bus ABI; run subscription and event checks for real."""

    def __init__(self, host: Host) -> None:
        self.host = host
        self.callbacks = {}
        self.events: list[bytes] = []
        self.signature = b""
        self.values: list[int | bytes] = []
        self.last: int | bytes = 0
        self.invocation = c.create_string_buffer(bytes(INVOCATION))
        self.usec = 0
        self.timeout_usec = 0
        self.subscribed = False
        self.referenced = False
        self.connection = 0xB5
        self.open = False

    def clock(self) -> int:
        self.usec += 1
        return self.usec * 1000

    def configure(self, library: MagicMock) -> None:
        for name in ("set_address", "set_bus_client", "message_unref"):
            getattr(library, f"sd_bus_{name}").return_value = 0
        library.sd_bus_set_method_call_timeout.side_effect = self.set_timeout
        library.sd_bus_new.side_effect = self.connect
        library.sd_bus_start.side_effect = self.check_connection
        library.sd_bus_close_unref.side_effect = self.disconnect
        library.sd_bus_add_match.side_effect = self.add_match
        library.sd_bus_call_method.side_effect = self.call_method
        library.sd_bus_get_property.side_effect = self.get_property
        library.sd_bus_process.side_effect = self.process
        library.sd_bus_wait.side_effect = self.wait
        library.sd_bus_message_has_signature.side_effect = lambda _, signature: int(
            signature == self.signature
        )
        library.sd_bus_message_is_signal.side_effect = lambda _, interface, member: int(
            interface == b"org.freedesktop.systemd1.Manager"
            and member == b"JobRemoved"
            and self.signature == b"uoss"
        )
        library.sd_bus_message_read_basic.side_effect = self.read_basic
        library.sd_bus_message_read_array.side_effect = self.read_array

    def connect(self, out: _CArgObject) -> int:
        assert self.host.bus_trace == [], "a second connection would release the original pin"
        self.open = True
        self.connected_bus_id = self.host.bus_id
        c.cast(out, c.POINTER(c.c_void_p)).contents.value = self.connection
        self.host.bus_trace.append("open")
        return 0

    def check_connection(self, bus: c.c_void_p) -> int:
        assert self.open and bus.value == self.connection
        return 0

    def disconnect(self, bus: c.c_void_p) -> None:
        self.check_connection(bus)
        assert self.timeout_usec == 3_000_000
        self.open = self.referenced = False
        self.host.bus_trace.append("close")

    def set_timeout(self, bus: c.c_void_p, timeout_usec: int) -> int:
        self.check_connection(bus)
        self.timeout_usec = timeout_usec
        return 0

    def add_match(
        self, bus: c.c_void_p, _slot: object, rule: bytes, callback: object, _: object
    ) -> int:
        self.check_connection(bus)
        assert b"sender='" + SYSTEMD_OWNER + b"'" in rule
        assert f"path='{MANAGER}',interface='{BUS}.Manager'".encode() in rule
        member = rule.split(b"member='")[1].split(b"'")[0]
        assert member in {b"JobNew", b"JobRemoved"} and callable(callback)
        self.callbacks[member] = callback
        return 1

    def call_method(
        self,
        bus: c.c_void_p,
        owner: bytes,
        path: bytes,
        interface: bytes,
        method: bytes,
        _error: object,
        _reply: object,
        signature: bytes,
        *args: c.c_char_p,
    ) -> int:
        self.check_connection(bus)
        if method != b"Reload":
            assert self.timeout_usec == 3_000_000
        if self.connected_bus_id != self.host.bus_id:
            # A replacement daemon can reuse the unique name but cannot inherit this socket.
            return -errno.ECONNRESET
        if owner == DBUS:
            assert interface == DBUS and path == DBUS_PATH
            if method == b"GetId":
                assert not signature and not args
                self.signature = b"s"
                self.values = [self.host.bus_id]
                self.host.bus_trace.append("GetId")
            else:
                assert method == b"GetNameOwner" and signature == b"s"
                assert [arg.value for arg in args] == [BUS.encode()]
                replaced = (
                    self.host.replace_manager_after_job and "JobRemoved" in self.host.bus_trace
                )
                self.signature = b"s"
                self.values = [b":1.6" if replaced else SYSTEMD_OWNER]
        else:
            assert owner == SYSTEMD_OWNER and path == MANAGER.encode()
            self.signature, self.values = b"", []
            if method == b"Introspect":
                assert interface == b"org.freedesktop.DBus.Introspectable" and not args
                self.signature = b"s"
                self.values = [MANAGER_XML]
            elif method == b"Ping":
                assert interface == b"org.freedesktop.DBus.Peer" and not args
            elif method == b"Subscribe":
                assert interface == f"{BUS}.Manager".encode() and not args
                assert set(self.callbacks) == {b"JobNew", b"JobRemoved"}
                self.subscribed = True
            elif method == b"Reload":
                assert interface == f"{BUS}.Manager".encode() and not signature and not args
                assert self.subscribed
                self.host.reload_timeouts.append(self.timeout_usec)
                self.host.reload()
                self.usec += min(self.host.reload_usec, self.timeout_usec)
                if self.host.reload_usec > self.timeout_usec:
                    return -errno.ETIMEDOUT
                if self.host.reload_error:
                    return self.host.reload_error
            elif method in {b"RefUnit", b"GetUnit", b"UnrefUnit"}:
                assert interface == f"{BUS}.Manager".encode()
                assert signature == b"s" and [arg.value for arg in args] == [UNIT.encode()]
                self.host.bus_trace.append(method.decode())
                if method == b"RefUnit":
                    assert self.subscribed and not self.referenced
                    self.referenced = True
                elif method == b"GetUnit":
                    assert self.referenced
                    self.signature = b"o"
                    self.values = [OBJECT.encode()]
                else:
                    assert self.referenced
                    self.referenced = False
            else:
                assert method == b"StartUnit" and interface == f"{BUS}.Manager".encode()
                assert signature == b"ss" and [arg.value for arg in args] == [
                    UNIT.encode(),
                    b"fail",
                ]
                assert (
                    self.referenced and b"start-submission" in self.host.path(PENDING).read_bytes()
                )
                self.host.bus_trace.append("StartUnit")
                self.host.start()
                self.clock()
                self.started = self.usec
                self.events.append(b"JobNew")
                self.signature = b"o"
                self.values = [JOB.encode()]
        return 1

    def wait(self, bus: c.c_void_p, timeout_usec: int) -> int:
        self.check_connection(bus)
        assert self.referenced and timeout_usec > 0 and not self.events
        assert self.host.bus_trace[-1] == "JobNew"
        self.host.bus_trace.append("wait")
        self.events.append(b"JobRemoved")
        return 1

    def process(self, bus: c.c_void_p, _reply: object) -> int:
        self.check_connection(bus)
        if not self.events:
            return 0
        assert self.referenced
        assert {"start_job": JOB} in [
            json.loads(line) for line in self.host.path(PENDING).read_bytes().splitlines()
        ]
        member = self.events.pop(0)
        number = self.host.removed_job if member == b"JobRemoved" else 42
        self.values = [number, f"{MANAGER}/job/{number}".encode(), UNIT.encode()]
        self.signature = b"uos"
        if member == b"JobRemoved":
            self.values.append(self.host.job_result)
            self.signature = b"uoss"
        assert self.callbacks[member](1, None, None) == 1
        self.host.bus_trace.append(member.decode())
        return 1

    def get_property(
        self,
        bus: c.c_void_p,
        owner: bytes,
        path: bytes,
        interface: bytes,
        name: bytes,
        _error: object,
        _reply: object,
        signature: bytes,
    ) -> int:
        self.check_connection(bus)
        assert self.timeout_usec == 3_000_000
        if self.connected_bus_id != self.host.bus_id:
            return -errno.ECONNRESET
        assert self.referenced and "JobRemoved" in self.host.bus_trace
        assert owner == SYSTEMD_OWNER and path == OBJECT.encode()
        data: dict[bytes, tuple[bytes, bytes, list[int | bytes]]] = {
            b"MainPID": (b".Service", b"u", [PID]),
            b"ExecMainStartTimestampMonotonic": (b".Service", b"t", [self.started]),
            b"InvocationID": (b".Unit", b"ay", []),
        }
        suffix, expected, self.values = data[name]
        assert interface == BUS.encode() + suffix and signature == expected
        return 1

    def read_basic(self, _msg: object, signature: bytes, out: _CArgObject) -> int:
        self.last = self.values.pop(0)
        field = {b"u": c.c_uint32, b"t": c.c_uint64, b"s": c.c_char_p, b"o": c.c_char_p}[signature]
        c.cast(out, c.POINTER(field)).contents.value = self.last
        return 1

    def read_array(
        self, _msg: object, signature: bytes, out: _CArgObject, length: _CArgObject
    ) -> int:
        assert signature == b"y"
        c.cast(out, c.POINTER(c.c_void_p)).contents.value = c.addressof(self.invocation)
        c.cast(length, c.POINTER(c.c_size_t)).contents.value = len(INVOCATION)
        return 1


@pytest.fixture
def host(monkeypatch: pytest.MonkeyPatch) -> Iterator[Host]:
    with TemporaryDirectory(dir="/var/tmp", prefix="lhm-enroll-") as root:
        yield configure(Path(root), monkeypatch)


def configure(root: Path, patch: pytest.MonkeyPatch) -> Host:
    host = Host(root)
    root.chmod(0o755)
    patch.setattr(unit_paths, "ROOT_UID", os.geteuid())
    for module in (app_identity, app_health, app_service):
        patch.setattr(module, "_ROOT_UID", os.geteuid())
    for module in (cli, app_enroll):
        patch.setattr(module, "is_root", lambda: True)
    patch.setattr(cli, "Runner", partial(Runner, exec_fn=host.execute))
    patch.setattr(sys.stdin, "isatty", lambda: True)
    patch.setattr("builtins.input", host.approve)
    bus = JobBus(host)
    library = MagicMock()
    bus.configure(library)
    patch.setattr(app_start, "_library", lambda: library)
    patch.setattr(app_start, "monotonic_ns", bus.clock)

    for name in (
        "plan_enrollment",
        "verify_app_unit_absent",
        "verify_app_unit_prestart",
        "verify_app_unit",
    ):
        patch.setattr(app_unit, name, partial(getattr(app_unit, name), root=root))
    patch.setattr(app_service, "_UNIT_ROOT", host.path(LOCAL))
    patch.setattr(app_service, "_open_system_dir", host.open_system_dir)
    for module in (app_identity, app_health):
        patch.setattr(module, "_open_root", lambda: os.open(root, os.O_DIRECTORY))
    patch.setattr(app_identity, "_SYSTEM_IDS", tuple(sorted({host.uid, host.gid})))
    if host.uid != host.gid:
        host.append("passwd", f"reserved:x:{host.gid}:0::/nonexistent:/usr/sbin/nologin")
        host.append("group", f"reserved:x:{host.uid}:")
    patch.setattr(app_identity, "_effective_user", host.nss_user)
    patch.setattr(app_identity, "_effective_group", host.nss_group)
    patch.setattr(app_identity, "_effective_gids", lambda name, primary: (primary,))
    patch.setattr(app_health, "_PROC", host.path("/proc"))
    patch.setattr(
        app_health,
        "socket",
        SimpleNamespace(
            AF_INET=socket.AF_INET, SOCK_STREAM=socket.SOCK_STREAM, socket=host.http_socket
        ),
    )

    # Substitute the user xattr namespace and model bind mount inode identity
    # without requiring capabilities or making actual mounts.
    getxattr, setxattr, root_stat = os.getxattr, os.setxattr, app_process._root_stat
    real_stat, real_lstat, real_fstat = os.stat, os.lstat, os.fstat

    def read_xattr(path: int | Path, name: str, *, follow_symlinks: bool = True) -> bytes:
        if name in XATTRS:
            assert isinstance(path, int) and follow_symlinks
            name = XATTRS[name]
        return getxattr(path, name, follow_symlinks=follow_symlinks)

    def write_xattr(fd: int, name: str, value: bytes, flags: int) -> None:
        assert name in XATTRS and flags == os.XATTR_CREATE
        setxattr(fd, XATTRS[name], value, flags)

    def chown_state(fd: int, uid: int, gid: int) -> None:
        assert (uid, gid) == (host.uid, host.gid)
        info = real_fstat(fd)
        assert any(
            os.path.samestat(info, real_lstat(path))
            for path in host.path(STATE).parent.glob(".lhm-app-*/state")
        )
        # A single-ID user namespace cannot chown to synthetic NSS IDs. Model
        # only the staged inode's IDs, including after its real atomic rename.
        assert host.state_inode is None
        host.state_inode = (info.st_dev, info.st_ino)
        host.state_owner = (uid, gid)

    def with_state_owner(info: os.stat_result) -> os.stat_result:
        if (info.st_dev, info.st_ino) != host.state_inode:
            return info
        # CPython keeps nanosecond timestamps and other attributes out of the tuple.
        _, (_, extra) = info.__reduce__()
        assert isinstance(extra, dict)
        return os.stat_result((*info[:4], *host.state_owner, *info[6:]), extra)

    def stat_path(
        path: StatPath | int, *, dir_fd: int | None = None, follow_symlinks: bool = True
    ) -> os.stat_result:
        return with_state_owner(real_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks))

    def lstat_path(path: StatPath, *, dir_fd: int | None = None) -> os.stat_result:
        return with_state_owner(real_lstat(path, dir_fd=dir_fd))

    def fstat_fd(fd: int) -> os.stat_result:
        return with_state_owner(real_fstat(fd))

    def namespace_stat(fd: int, path: PurePosixPath) -> os.stat_result:
        if path in host.binds and os.path.samestat(os.fstat(fd), host.private.stat()):
            return host.binds[path].stat()
        return root_stat(fd, path)

    patch.setattr(os, "getxattr", read_xattr)
    patch.setattr(os, "setxattr", write_xattr)
    patch.setattr(os, "fchown", chown_state)
    patch.setattr(os, "stat", stat_path)
    patch.setattr(os, "lstat", lstat_path)
    patch.setattr(os, "fstat", fstat_fd)
    patch.setattr(app_process, "_root_stat", namespace_stat)
    return host


def report(capsys: pytest.CaptureFixture[str]) -> dict[str, str]:
    (step,) = json.loads(capsys.readouterr().out)
    return step


def test_enroll_accepts_reload_past_the_ordinary_probe_deadline(
    host: Host, capsys: pytest.CaptureFixture[str]
) -> None:
    host.reload_usec = 3_506_000
    assert cli.main(ARGS) == cli.EXIT_OK, report(capsys)
    assert host.reload_timeouts == [30_000_000]
    assert host.events == ["approve", "groupadd", "useradd", "Reload", "StartUnit", "HTTP"]
    assert not host.path(PENDING).exists()


@pytest.mark.parametrize(
    ("delay_usec", "error", "diagnostic"),
    [
        (30_000_001, 0, "Reload timed out (ETIMEDOUT); completion unknown"),
        (0, -errno.ECONNRESET, "Reload reply not confirmed (ECONNRESET); completion unknown"),
        (0, -errno.EACCES, "Reload reply not confirmed (EACCES); completion unknown"),
    ],
)
def test_enroll_retains_pending_and_never_retries_or_starts_after_reload_failure(
    host: Host,
    capsys: pytest.CaptureFixture[str],
    delay_usec: int,
    error: int,
    diagnostic: str,
) -> None:
    host.reload_usec, host.reload_error = delay_usec, error
    assert cli.main(ARGS) == cli.EXIT_FAIL
    detail = report(capsys)["detail"]
    assert diagnostic in detail and "do not retry enrollment" in detail
    assert "enrollment lock retained" in detail
    assert host.reload_timeouts == [30_000_000]
    assert host.events == ["approve", "groupadd", "useradd", "Reload"]
    assert host.bus_trace == ["open", "GetId", "close"]
    assert json.loads(host.path(PENDING).read_bytes())["unit"] == UNIT
    assert host.path(UNIT_PATH).is_file() and host.path(DROPIN_PATH).is_file()
    assert host.path(STATE).is_dir()
    assert host.nss_user(NAME) is not None and host.nss_group(NAME) is not None
    assert not any(host.path(path).exists() for path in (APPLIED, APPLIED_PROOF))


@pytest.mark.parametrize(
    "failure", [None, "prestart", "ownership", "job", "different-job", "owner", "health", "bus"]
)
def test_enroll_only_commits_after_verified_start_and_health(
    host: Host, capsys: pytest.CaptureFixture[str], failure: str | None
) -> None:
    host.prestart_drift = failure == "prestart"
    host.wrong_state_owner = failure == "ownership"
    if failure == "job":
        host.job_result = b"failed"
    if failure == "different-job":
        host.removed_job = 43
    host.replace_manager_after_job = failure == "owner"
    host.replace_bus_after_health = failure == "bus"
    if failure == "health":
        host.body = b"no\n"
    code = cli.main(ARGS)
    step = report(capsys)
    assert host.events[:4] == ["approve", "groupadd", "useradd", "Reload"], step
    state = host.path(STATE).stat()
    assert state.st_mode & 0o777 == 0o750
    if failure is None:
        assert code == cli.EXIT_OK and step["status"] == "OK", step
        assert (state.st_uid, state.st_gid) == (host.uid, host.gid)
        assert host.path(APPLIED).stat().st_uid == os.geteuid()
        assert host.events[4:] == ["StartUnit", "HTTP"]
        trace = host.bus_trace
        assert trace[:3] == ["open", "GetId", "RefUnit"]
        assert trace[-2:] == ["UnrefUnit", "close"]
        assert trace.index("GetUnit") < trace.index("StartUnit")
        assert trace.index("StartUnit") < trace.index("JobNew") < trace.index("wait")
        assert trace.index("wait") < trace.index("JobRemoved")
        assert not host.path(PENDING).exists()
        receipt = host.path(APPLIED).read_bytes()
        data = json.loads(receipt)
        assert (data["version"], data["unit"]) == (2, UNIT)
        assert data["observed_healthy"] == {
            "manager": (BUS_ID + SYSTEMD_OWNER).decode(),
            "pid": PID,
            "invocation": bytes(INVOCATION).hex(),
            "start_ticks": 52,
        }
        assert host.path(APPLIED).stat().st_mode & 0o777 == 0o600
        generation = os.getxattr(host.path(APPLIED), XATTRS["trusted.lhm_app_receipt"])
        digest = hashlib.sha256(receipt).hexdigest()
        assert host.path(APPLIED_PROOF).read_text() == (
            f"lhm-app-service-v2 {UNIT} {generation.hex()} {digest}\n"
        )
    else:
        assert code == cli.EXIT_FAIL and step["status"] == "FAIL", step
        assert host.path(PENDING).is_file()
        assert not any(host.path(path).exists() for path in (APPLIED, APPLIED_PROOF))
        if failure == "prestart":
            assert "NoNewPrivileges" in step["detail"]
            assert host.events[4:] == []
        elif failure == "ownership":
            assert "state directory is unsupported or drifted" in step["detail"]
            assert (state.st_uid, state.st_gid) == (host.uid - 1, host.gid)
            assert host.events[4:] == []
        elif failure in {"job", "different-job", "owner"}:
            reasons = {
                "job": "did not complete with result done",
                "different-job": "competing systemd job",
                "owner": "systemd manager bus owner changed",
            }
            assert reasons[failure] in step["detail"]
            assert host.events[4:] == ["StartUnit"]
            assert "JobRemoved" in host.bus_trace
        elif failure == "health":
            assert "body did not match" in step["detail"]
            assert host.events[4:] == ["StartUnit", "HTTP"]
        else:
            assert "systemd MainPID failed" in step["detail"]
            assert host.events[4:] == ["StartUnit", "HTTP"]
            assert host.bus_id == REPLACEMENT_BUS_ID and host.bus_trace[-1] == "close"


@pytest.mark.parametrize(
    ("case", "diagnostic"),
    [
        ("no-native-input", "executable"),
        ("no-probe", "probe"),
        ("no-manager-evidence", "could not query"),
        ("no-dpkg-evidence", "dpkg"),
        ("untrusted-dpkg-evidence", "trusted"),
        ("package-owned", "dpkg records ownership"),
        ("legacy-account", "lacks per-unit identity proof"),
        ("legacy-state", "state"),
        ("legacy-unit", "already exists"),
    ],
)
def test_preflight_refuses_missing_evidence_and_adoption_without_writes(
    host: Host, capsys: pytest.CaptureFixture[str], case: str, diagnostic: str
) -> None:
    if case == "no-native-input":
        host.path(EXEC).unlink()
    elif case == "no-probe":
        host.path(PROBE).unlink()
    elif case == "no-manager-evidence":
        host.deny.add("ListJobs")
    elif case == "no-dpkg-evidence":
        host.path(DPKG_STATUS).unlink()
    elif case == "untrusted-dpkg-evidence":
        host.path(DPKG_STATUS).chmod(0o666)
    elif case == "package-owned":
        host.write(DPKG_LIST, f"/.\n/usr/lib/systemd/system/{UNIT}\n")
    elif case == "legacy-account":
        host.append("passwd", f"{NAME}:x:{host.uid}:{host.gid}::/nonexistent:/usr/sbin/nologin")
    elif case == "legacy-state":
        host.mkdir(host.path(STATE))
        host.write(f"{STATE}/existing-data", "keep")
    else:
        host.write(UNIT_PATH, "[Service]\nExecStart=/bin/true\n")

    def snapshot() -> dict[Path, tuple[int, int, bytes | None]]:
        return {
            path: (
                path.stat().st_mode,
                path.stat().st_ctime_ns,
                path.read_bytes() if path.is_file() else None,
            )
            for path in host.root.rglob("*")
        }

    before = snapshot()
    assert cli.main(ARGS) == cli.EXIT_FAIL
    step = report(capsys)
    assert step["status"] == "FAIL" and diagnostic in step["detail"], step
    assert host.events == [] and snapshot() == before
    assert not host.path(APPLIED).exists()


def test_identity_proven_by_another_actor_after_preflight_is_not_adopted(
    host: Host, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    receipt = host.path(f"/etc/lhm/app-identities/{UNIT}")
    flock = fcntl.flock
    winner: tuple[bytes, int] | None = None

    def competing_flock(fd: int, flags: int) -> None:
        nonlocal winner
        if (
            flags == fcntl.LOCK_EX | fcntl.LOCK_NB
            and receipt.parent.exists()
            and os.path.samestat(os.fstat(fd), receipt.parent.stat())
            and not receipt.exists()
        ):
            # A concurrent actor finishes provisioning just before enrollment
            # obtains the creation lock. Only the lock timing is simulated.
            with monkeypatch.context() as isolated:
                isolated.setattr(fcntl, "flock", flock)
                app_identity.ensure_identity(NAME, unit=UNIT, runner=host.runner, confirmed=True)
            winner = (receipt.read_bytes(), host.path(STATE).stat().st_ino)
        flock(fd, flags)

    monkeypatch.setattr(fcntl, "flock", competing_flock)
    assert cli.main(ARGS) == cli.EXIT_FAIL
    step = report(capsys)
    assert step["status"] == "FAIL" and "existing identity proof" in step["detail"], step
    assert winner == (receipt.read_bytes(), host.path(STATE).stat().st_ino)
    assert host.events == ["approve", "groupadd", "useradd"]  # Only the competing actor wrote NSS.
    assert host.path(PENDING).is_file()
    assert not any(host.path(path).exists() for path in (UNIT_PATH, DROPIN_PATH, APPLIED))
