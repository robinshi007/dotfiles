"""Exercise the registered CLI against an isolated systemd, NSS and loopback view."""

import hashlib
import json
import os
import socket
import stat
import subprocess
import sys
from functools import partial
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from app_state_fixture import state_chown

from lhm import cli
from lhm.core import app_health, app_identity, app_process, app_unit, unit_paths
from lhm.core.runner import Runner
from lhm.modules import app_service

APP = "acme-worker"
UNIT = f"{APP}.service"
SYSTEM = "/etc/systemd/system"
UNIT_PATH = f"{SYSTEM}/{UNIT}"
EXEC = f"/usr/local/bin/{APP}"
DROPIN = f"{UNIT_PATH}.d/99-lhm-app-sandbox.conf"
PORT, CLIENT_PORT = 8080, 34567
BASE_PID, MANAGED_PID = 123, 456
APPLY = ["apply", "app-service", UNIT, "--json"]
MANAGED = (
    f"[Service]\nUser={APP}\nGroup={APP}\nStateDirectory={APP}\n"
    "NoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=strict\nProtectHome=yes\n"
    "StateDirectoryMode=0750\nUMask=0027\nCapabilityBoundingSet=\nAmbientCapabilities=\n"
)


class Host:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.state = self.path(f"/var/lib/{APP}")
        self.state.parent.mkdir(parents=True)
        self.uid, self.gid = (os.geteuid(), os.getegid()) if os.geteuid() else (998, 997)
        self.pid = BASE_PID
        self.loaded = False
        self.seeding = False
        self.events: list[str] = []
        self.commands: list[list[str]] = []
        self.chowns: list[tuple[int, int]] = []
        self.body = b"ok\n"
        self.extra_groups = ""
        self.write(UNIT_PATH, f"[Service]\nType=exec\nExecStart={EXEC}\n")
        elf = bytearray(64)
        elf[:7] = b"\x7fELF\x02\x01\x01"
        elf[16], elf[24] = 3, 1  # ET_DYN with a nonzero entry point.
        self.write(EXEC, bytes(elf)).chmod(0o755)
        self.write(
            f"/etc/lhm/app-service/{APP}.probe",
            json.dumps(
                {
                    "port": PORT,
                    "path": "/healthz",
                    "expected_body": "ok\n",
                }
            ),
        )
        self.write(
            "/etc/nsswitch.conf",
            "passwd: files\ngroup: files\nshadow: files\ngshadow: files\n",
        )
        self.write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
        self.write("/etc/group", "root:x:0:\n")
        self.write("/etc/shadow", "root:!:1:0:99999:7:::\n")
        self.write("/etc/gshadow", "root:!::\n")
        self.write("/proc/self/ns/net", "")
        self.process()
        for path in root.rglob("*"):
            if path.is_symlink():
                continue
            if path.is_dir():
                path.chmod(0o755)
            elif path.is_file() and path != self.path(EXEC):
                path.chmod(0o644)

    def path(self, logical: str) -> Path:
        return self.root / logical.lstrip("/")

    def write(self, logical: str, content: str | bytes) -> Path:
        path = self.path(logical)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode("ascii") if isinstance(content, str) else content)
        return path

    def append(self, db: str, record: str) -> None:
        with self.path(f"/etc/{db}").open("a", encoding="ascii") as stream:
            stream.write(record + "\n")

    def effective_user(self, key: str | int) -> app_identity._User | None:
        users = app_identity._users(self.path("/etc/passwd").read_text().splitlines())
        return next((user for user in users if key in (user.name, user.uid)), None)

    def effective_group(self, key: str | int) -> app_identity._Group | None:
        groups = app_identity._groups(self.path("/etc/group").read_text().splitlines())
        return next((group for group in groups if key in (group.name, group.gid)), None)

    def effective_gids(self, name: str, primary: int) -> tuple[int, ...]:
        groups = app_identity._groups(self.path("/etc/group").read_text().splitlines())
        return (primary, *(group.gid for group in groups if name in group.members))

    def process(self) -> None:
        proc = f"/proc/{self.pid}"
        uid, gid = (self.uid, self.gid) if self.loaded else (0, 0)
        ns = self.path(f"{proc}/ns/net")
        ns.parent.mkdir(parents=True, exist_ok=True)
        if not ns.exists():
            ns.hardlink_to(self.path("/proc/self/ns/net"))
            self.path(f"{proc}/exe").symlink_to(self.path(EXEC))
        ticks = 20 if self.loaded else 10
        self.write(f"{proc}/stat", f"{self.pid} (worker) S 1 {self.pid} {'0 ' * 16}{ticks}\n")
        uids, gids = (" ".join([str(value)] * 4) for value in (uid, gid))
        caps = "".join(
            f"{key}:\t{'0' * 16}\n" for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
        )
        self.write(
            f"{proc}/status",
            f"Pid:\t{self.pid}\nTgid:\t{self.pid}\nUid:\t{uids}\nGid:\t{gids}\n"
            f"Groups:\t{gid}{self.extra_groups}\nUmask:\t0027\nNoNewPrivs:\t1\n{caps}",
        )
        for fd, offset in ((3, 0), (4, 1)):
            path = self.path(f"{proc}/fd/{fd}")
            path.parent.mkdir(exist_ok=True)
            if not path.is_symlink():
                path.symlink_to(f"socket:[{self.pid + offset}]")
        loopback = int.from_bytes(b"\x7f\x00\x00\x01", sys.byteorder)
        local = f"{loopback:08X}:{PORT:04X}"
        client = f"{loopback:08X}:{CLIENT_PORT:04X}"
        self.write(
            "/proc/net/tcp",
            "sl local_address rem_address st\n"
            f"0: {local} 00000000:0000 0A 0 0 0 0 0 {self.pid}\n"
            f"1: {local} {client} 01 0 0 0 0 0 {self.pid + 1}\n",
        )

    def http_socket(self, family: int, kind: int) -> MagicMock:
        assert (family, kind) == (socket.AF_INET, socket.SOCK_STREAM)
        conn = MagicMock(spec=socket.socket)
        conn.__enter__.return_value = conn
        conn.family = socket.AF_INET
        conn.getsockname.return_value = ("127.0.0.1", CLIENT_PORT)
        conn.getpeername.return_value = ("127.0.0.1", PORT)

        def request(data: bytes) -> None:
            conn.connect.assert_called_once_with(("127.0.0.1", PORT))
            assert data.startswith(b"GET /healthz HTTP/1.0\r\n")
            self.events.append(f"health:{self.pid}")

        conn.sendall.side_effect = request
        conn.recv.side_effect = [b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\n" + self.body, b""]
        return conn

    def bus(self, interface: str) -> dict[str, object]:
        if interface == "Manager":
            return {"Version": "252 (252.39-1~deb12u1)", "UnitPath": [SYSTEM]}
        if interface == "Unit":
            return {
                "Id": UNIT,
                "Names": [UNIT],
                "LoadState": "loaded",
                "FragmentPath": UNIT_PATH,
                "Description": UNIT,
                "Transient": False,
                "NeedDaemonReload": False,
                "DropInPaths": [DROPIN] if self.loaded else [],
                "SourcePath": "",
                "UnitFileState": "disabled",
                "ActiveState": "active",
                "SubState": "running",
                "DefaultDependencies": True,
                "Job": [0, "/"],
                "InvocationID": list(self.pid.to_bytes(16, "big")),
                "Requires": ["sysinit.target", "system.slice", "-.mount"],
                "Wants": [],
                "WantedBy": [],
                "Conflicts": ["shutdown.target"],
                **dict.fromkeys(
                    (
                        "RequiredBy RequisiteOf BoundBy ConsistsOf PropagatesStopTo ConflictedBy "
                        "PartOf StopPropagatedFrom Requisite BindsTo PropagatesReloadTo "
                        "ReloadPropagatedFrom JoinsNamespaceOf OnFailure OnSuccess OnFailureOf "
                        "OnSuccessOf Triggers TriggeredBy Upholds UpheldBy"
                    ).split(),
                    [],
                ),
            }
        assert interface == "Service"
        return {
            **dict.fromkeys(
                (
                    "ExecCondition ExecStartPre ExecStartPost ExecReload ExecStop ExecStopPost "
                    "Environment EnvironmentFiles PassEnvironment UnsetEnvironment "
                    "SupplementaryGroups RuntimeDirectory CacheDirectory LogsDirectory "
                    "ConfigurationDirectory ReadWritePaths ReadOnlyPaths InaccessiblePaths "
                    "BindPaths BindReadOnlyPaths"
                ).split(),
                [],
            ),
            "ExecStartEx": [[EXEC, [EXEC], [], *([0] * 7)]],
            "Type": "exec",
            "Restart": "no",
            "DynamicUser": False,
            "RemainAfterExit": False,
            "WorkingDirectory": "",
            "RootDirectory": "",
            "RootImage": "",
            "User": APP if self.loaded else "",
            "Group": APP if self.loaded else "",
            "StateDirectory": [APP] if self.loaded else [],
            "NoNewPrivileges": self.loaded,
            "PrivateTmp": self.loaded,
            "ProtectSystem": "strict" if self.loaded else "no",
            "ProtectHome": "yes" if self.loaded else "no",
            "AmbientCapabilities": 0,
            "CapabilityBoundingSet": 0,
            "StateDirectoryMode": 0o750 if self.loaded else 0o755,
            "UMask": 0o027 if self.loaded else 0o022,
            "MainPID": self.pid,
            "ControlPID": 0,
        }

    def systemctl(self, args: list[str]) -> str:
        if args[:2] == ["--system", "--no-ask-password"]:
            args = args[2:]
        action, *options = args
        assert action == "show", f"unexpected systemd mutation: {args!r}"
        if options[:1] == ["--all"]:
            options = options[1:]
        fields, separator, target = options
        assert fields.startswith("--property=") and (separator, target) == ("--", UNIT)
        props = {
            "Id": UNIT,
            "Names": UNIT,
            "FragmentPath": UNIT_PATH,
            "LoadState": "loaded",
            "ActiveState": "active",
            "SubState": "running",
            "MainPID": str(self.pid),
            "ControlPID": "0",
            "Job": "0",
            "InvocationID": f"{self.pid:032x}",
            "User": APP if self.loaded else "",
            "Group": APP if self.loaded else "",
            "StateDirectory": APP if self.loaded else "",
            "UMask": "0027" if self.loaded else "0022",
        }
        return "".join(f"{key}={props[key]}\n" for key in fields.split("=")[1].split(","))

    def execute(self, argv: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        assert timeout is not None and timeout > 0
        self.commands.append(argv)
        cmd, *args = argv
        stdout = ""
        if cmd == "/usr/bin/systemctl":
            stdout = self.systemctl(args)
        elif cmd == "/usr/bin/busctl":
            assert args[:4] == [
                "--address=unix:path=/run/dbus/system_bus_socket",
                "--json=short",
                "get-property",
                "org.freedesktop.systemd1",
            ]
            path, interface, *fields = args[4:]
            prefix, _, kind = interface.rpartition(".")
            manager = "/org/freedesktop/systemd1"
            assert prefix == "org.freedesktop.systemd1"
            unit = f"{manager}/unit/acme_2dworker_2eservice"
            assert path == (manager if kind == "Manager" else unit)
            data = self.bus(kind)
            types = {"InvocationID": "ay", "Job": "(uo)", "MainPID": "u", "ControlPID": "u"}
            for key in fields:
                value = data[key]
                signature = types.get(key, "as" if isinstance(value, list) else "s")
                stdout += json.dumps({"type": signature, "data": value}) + "\n"
        else:
            assert self.seeding and cmd == "/usr/bin/env", f"unexpected command: {argv!r}"
            assert args[:3] == ["-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"]
            command, *opts = args[3:]
            assert opts[-2:] == ["--", APP]
            self.events.append(Path(command).name)
            assert opts[opts.index("--gid") + 1] == str(self.gid)
            if command == "/usr/sbin/groupadd":
                password = opts[opts.index("--password") + 1]
                assert password.startswith("!lhm-")
                self.append("group", f"{APP}:x:{self.gid}:")
                self.append("gshadow", f"{APP}:{password}::")
            else:
                assert command == "/usr/sbin/useradd"
                assert opts[opts.index("--uid") + 1] == str(self.uid)
                comment = opts[opts.index("--comment") + 1]
                self.append(
                    "passwd",
                    f"{APP}:x:{self.uid}:{self.gid}:{comment}:/nonexistent:/usr/sbin/nologin",
                )
                self.append("shadow", f"{APP}:!:1:0:99999:7:::")
        return subprocess.CompletedProcess(argv, 0, stdout, "")

    def confirm(self, lines: list[str], *, allow_bypass: bool) -> bool:
        assert not allow_bypass
        assert UNIT in lines[0]
        self.events.append("confirm")
        return True


@pytest.fixture
def managed_host(host: Host, monkeypatch: pytest.MonkeyPatch) -> Host:
    """Model a deployment already managed on entry, not an online bootstrap."""
    host.seeding = True
    try:
        identity = app_identity.ensure_identity(
            APP,
            unit=UNIT,
            runner=Runner(exec_fn=host.execute),
            confirmed=True,
        )
    finally:
        host.seeding = False
    assert (identity.uid, identity.gid) == (host.uid, host.gid)
    host.write(f"{SYSTEM}/.{UNIT}.d.lhm.lock", "").chmod(0o600)
    dropin = host.write(DROPIN, MANAGED)
    dropin.parent.chmod(0o755)
    dropin.chmod(0o644)
    (dropin.parent / ".lhm-app-service.applied").write_bytes(
        hashlib.sha256(MANAGED.encode("ascii")).hexdigest().encode("ascii") + b"\n"
    )
    (dropin.parent / ".lhm-app-service.applied").chmod(0o600)
    host.loaded = True
    host.pid = MANAGED_PID
    host.process()

    proc = f"/proc/{host.pid}"
    host.write(f"{proc}/ns/mnt", "")
    host.write("/proc/1/ns/mnt", "")
    host.write("/proc/1/mountinfo", "5 1 8:1 / / rw - ext4 /dev/root rw\n")
    host.path("/proc/1/root").symlink_to(host.root)
    private = host.path("/process-root")
    private.mkdir()
    host.path(f"{proc}/root").symlink_to(private)
    state_path = PurePosixPath("/var/lib") / APP
    masked = {PurePosixPath(p) for p in ("/home", "/root", "/run/user")}
    temps = {PurePosixPath("/tmp"), PurePosixPath("/var/tmp")}
    lines = ["10 9 8:1 / / ro - ext4 /dev/root rw"]
    for i, point in enumerate(sorted(masked), 11):
        target = private / str(point).lstrip("/")
        target.mkdir(parents=True)
        target.chmod(0o000)
        lines.append(f"{i} 10 0:9 /mask {point} ro - tmpfs tmpfs rw")
    backing: dict[PurePosixPath, Path] = {}
    wrapper = f"systemd-private-{'a' * 32}-{UNIT}-ABC123"
    for i, point in enumerate(sorted(temps), 14):
        logical = point / wrapper / "tmp"
        target = host.path(str(logical))
        target.mkdir(parents=True)
        target.parent.chmod(0o700)
        target.chmod(0o1777)
        backing[point] = target
        lines.append(f"{i} 10 8:1 {logical} {point} rw - ext4 /dev/root rw")
    lines.append(f"16 10 8:1 {state_path} {state_path} rw - ext4 /dev/root rw")
    host.write(f"{proc}/mountinfo", "\n".join(lines) + "\n")
    real_root_stat = app_process._root_stat

    def root_stat(fd: int, path: PurePosixPath) -> os.stat_result:
        # Model bind mounts without ever entering or modifying a real mount namespace.
        if os.path.samestat(os.fstat(fd), private.stat()):
            if path == PurePosixPath("/"):
                return host.root.stat()
            if path in backing:
                return backing[path].stat()
            if path == state_path or path in state_path.parents:
                return host.path(str(path)).stat()
        return real_root_stat(fd, path)

    monkeypatch.setattr(app_process, "_root_stat", root_stat)
    host.events.clear()
    host.commands.clear()
    host.chowns.clear()
    return host


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Host:
    host = Host(tmp_path)
    tmp_path.chmod(0o755)
    monkeypatch.setattr(unit_paths, "ROOT_UID", os.geteuid())
    for module in (app_health, app_identity, app_service):
        monkeypatch.setattr(module, "_ROOT_UID", os.geteuid())
    monkeypatch.setattr(app_identity, "_SYSTEM_IDS", tuple(sorted({host.uid, host.gid})))
    # Reserve the other fixture ID in each database to keep UID/GID allocation distinct.
    if host.uid != host.gid:
        host.append("passwd", f"reserved:x:{host.gid}:0::/nonexistent:/usr/sbin/nologin")
        host.append("group", f"reserved:x:{host.uid}:")
    for module in (app_identity, app_health):
        monkeypatch.setattr(module, "_open_root", lambda: os.open(tmp_path, os.O_DIRECTORY))
    monkeypatch.setattr(app_identity, "_effective_user", host.effective_user)
    monkeypatch.setattr(app_identity, "_effective_group", host.effective_group)
    monkeypatch.setattr(app_identity, "_effective_gids", host.effective_gids)
    monkeypatch.setattr(app_health, "_PROC", host.path("/proc"))
    monkeypatch.setattr(
        app_health,
        "socket",
        SimpleNamespace(
            AF_INET=socket.AF_INET,
            SOCK_STREAM=socket.SOCK_STREAM,
            socket=host.http_socket,
        ),
    )
    for name in ("inspect_app_unit", "verify_app_unit"):
        monkeypatch.setattr(app_unit, name, partial(getattr(app_unit, name), root=tmp_path))
    monkeypatch.setattr(app_service, "_UNIT_ROOT", host.path(SYSTEM))
    monkeypatch.setattr(
        app_service,
        "_open_system_dir",
        lambda: os.open(
            host.path(SYSTEM),
            os.O_DIRECTORY,
        ),
    )
    monkeypatch.setattr(app_service, "is_root", lambda: True)
    monkeypatch.setattr(cli, "is_root", lambda: True)
    monkeypatch.setattr(app_service, "confirm_once", host.confirm)
    monkeypatch.setattr(cli, "Runner", partial(Runner, exec_fn=host.execute))
    chown = state_chown(monkeypatch)
    real_getxattr, real_setxattr = os.getxattr, os.setxattr

    def getxattr(path: Path | int, name: str, *, follow_symlinks: bool = True) -> bytes:
        if name == "trusted.lhm_app_state":
            assert isinstance(path, int) and follow_symlinks
            return real_getxattr(path, "user.lhm_app_integration")
        return real_getxattr(path, name, follow_symlinks=follow_symlinks)

    def setxattr(fd: int, name: str, value: bytes, flags: int) -> None:
        assert host.seeding and name == "trusted.lhm_app_state" and flags == os.XATTR_CREATE
        real_setxattr(fd, "user.lhm_app_integration", value, flags)

    monkeypatch.setattr(os, "getxattr", getxattr)
    monkeypatch.setattr(os, "setxattr", setxattr)

    def fchown(fd: int, uid: int, gid: int) -> None:
        opened = os.fstat(fd)
        assert host.seeding, "apply must never change ownership"
        assert (uid, gid) == (host.uid, host.gid)
        assert stat.S_ISDIR(opened.st_mode)
        assert not host.state.exists()
        assert any(
            os.path.samestat(opened, path.lstat())
            for path in host.state.parent.glob(".lhm-app-*/state")
        )
        host.chowns.append((uid, gid))
        host.events.append("fchown")
        chown(fd, uid, gid)

    def reject_chown(*args: object, **kwargs: object) -> None:
        pytest.fail("ownership changes must be confined to the new state directory fd")

    monkeypatch.setattr(os, "fchown", fchown)
    monkeypatch.setattr(os, "chown", reject_chown)
    monkeypatch.setattr(os, "lchown", reject_chown)
    return host


def test_registered_query_and_dry_run_do_not_probe_or_mutate(
    host: Host,
    capsys: pytest.CaptureFixture[str],
) -> None:
    query = ["query", "app-service", UNIT, "--json"]
    assert cli.main(query) == cli.EXIT_OK
    observed = json.loads(capsys.readouterr().out)
    assert (observed["status"], observed["health"], observed["MainPID"]) == (
        "observed",
        "not_checked",
        str(BASE_PID),
    )
    assert len(host.commands) == 1 and host.commands[0][0] == "/usr/bin/systemctl"
    host.commands.clear()
    assert cli.main([*query, "--dry-run"]) == cli.EXIT_OK
    dry = json.loads(capsys.readouterr().out)
    assert (dry["status"], dry["health"]) == ("unknown", "not_checked")
    assert cli.main([*APPLY, "--dry-run"]) == cli.EXIT_OK
    (plan,) = json.loads(capsys.readouterr().out)
    assert plan["status"] == "PLANNED"
    assert not host.commands and not host.events and not host.chowns
    assert not host.state.exists() and not host.path(DROPIN).exists()


def test_online_root_conversion_refuses_before_writing(
    host: Host,
    capsys: pytest.CaptureFixture[str],
) -> None:
    watched = [host.path(path) for path in (SYSTEM, UNIT_PATH, "/etc", "/etc/lhm", "/var/lib")]
    before = [path.stat().st_ctime_ns for path in watched]
    assert cli.main(APPLY) == cli.EXIT_FAIL
    (step,) = json.loads(capsys.readouterr().out)
    assert step["status"] == "FAIL" and "online" in step["detail"] and "root" in step["detail"]
    assert host.events == [] and host.chowns == []
    assert [path.stat().st_ctime_ns for path in watched] == before
    assert list(host.path(SYSTEM).iterdir()) == [host.path(UNIT_PATH)]
    assert not host.state.exists() and not host.path("/etc/lhm/app-identities").exists()


def test_registered_apply_verifies_simulated_preexisting_managed_service(
    managed_host: Host,
    capsys: pytest.CaptureFixture[str],
) -> None:
    result = cli.main(APPLY)
    (step,) = json.loads(capsys.readouterr().out)
    assert result == cli.EXIT_OK, step
    assert step["status"] == "OK" and "health verified" in step["detail"]
    assert managed_host.events == ["confirm", f"health:{MANAGED_PID}"]
    assert not managed_host.chowns


def test_managed_service_with_wrong_groups_refuses_without_sending_health_request(
    managed_host: Host,
    capsys: pytest.CaptureFixture[str],
) -> None:
    managed_host.extra_groups = f" {managed_host.gid + 1}"
    managed_host.process()
    assert cli.main(APPLY) == cli.EXIT_FAIL
    (step,) = json.loads(capsys.readouterr().out)
    assert step["status"] == "FAIL" and "groups" in step["detail"]
    assert managed_host.events == ["confirm"]
    assert not managed_host.chowns


def test_managed_state_wrong_owner_refused_before_confirmation_without_repair(
    managed_host: Host,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host = managed_host
    state = host.state.stat()
    real_stat = os.stat

    def wrong_owner(
        path: int | str | bytes | os.PathLike[str] | os.PathLike[bytes],
        *,
        dir_fd: int | None = None,
        follow_symlinks: bool = True,
    ) -> os.stat_result:
        info = real_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        if os.path.samestat(info, state):
            fields = list(info)
            fields[stat.ST_UID] = host.uid + 1
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(os, "stat", wrong_owner)
    assert cli.main(APPLY) == cli.EXIT_FAIL
    (step,) = json.loads(capsys.readouterr().out)
    assert step["status"] == "FAIL" and "0750 directory" in step["detail"]
    assert host.events == [] and host.chowns == []
    assert real_stat(host.state) == state


def test_mismatched_managed_health_is_not_reported_success(
    managed_host: Host,
    capsys: pytest.CaptureFixture[str],
) -> None:
    host = managed_host
    host.body = b"no\n"
    dropin = host.path(DROPIN)
    applied = dropin.parent / ".lhm-app-service.applied"

    def snapshot(path: Path) -> tuple[bytes, tuple[int, ...]]:
        info = path.lstat()
        # Verification may read these files and advance atime without modifying them.
        return path.read_bytes(), (
            info.st_dev,
            info.st_ino,
            info.st_mode,
            info.st_nlink,
            info.st_uid,
            info.st_gid,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )

    before = (snapshot(dropin), snapshot(applied))
    assert cli.main(APPLY) == cli.EXIT_FAIL
    (step,) = json.loads(capsys.readouterr().out)
    assert step["status"] == "FAIL" and "body did not match" in step["detail"]
    assert host.events == ["confirm", f"health:{MANAGED_PID}"] and not host.chowns
    assert (snapshot(dropin), snapshot(applied)) == before
    assert not (dropin.parent / ".lhm-app-service.pending").exists()


def test_apply_all_does_not_dispatch_app_service(
    host: Host,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolved: list[str] = []
    resolve = cli.resolve

    def isolate_other_modules(name: str) -> object:
        resolved.append(name)
        if name == "app-service":
            return resolve(name)
        return SimpleNamespace(apply=lambda *_args, **_kwargs: [])

    monkeypatch.setattr(cli, "resolve", isolate_other_modules)
    assert (
        cli.main(
            [
                "apply",
                "all",
                "--dry-run",
                "--webhook",
                "https://example.invalid/hook",
                "--target",
                str(host.path("/backup")),
            ]
        )
        == cli.EXIT_OK
    )
    assert "updates" in resolved and "backup" in resolved and "app-service" not in resolved
    assert not host.commands and not host.events and not host.path(DROPIN).exists()
