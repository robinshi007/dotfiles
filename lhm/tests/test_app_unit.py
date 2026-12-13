"""The app-unit oracle must never mutate files or invoke a live system service."""

import errno
import json
import os
import subprocess
from collections.abc import Sequence
from pathlib import Path, PurePosixPath

import pytest

from lhm.core import app_process, app_unit, unit_paths
from lhm.core.app_unit import (
    AppUnitDisposition,
    AppUnitError,
    inspect_app_unit,
    normalize_app_name,
    verify_app_unit,
    verify_app_unit_configuration,
)
from lhm.core.runner import Runner

NAME = "acme-worker"
UNIT = f"{NAME}.service"
LOCAL = "/etc/systemd/system"
UNIT_PATH = f"{LOCAL}/{UNIT}"
DROPIN_PATH = f"{UNIT_PATH}.d/99-lhm-app-sandbox.conf"
EXEC = "/usr/local/bin/acme-worker"
CONFIG = "/etc/acme/worker.conf"
PID = 1234
STATE = f"/var/lib/{NAME}"
OWNER = (1500, 1600)
INVOCATION = [17] * 16
BASE = f"[Unit]\nDescription=Application worker\n[Service]\nType=exec\nExecStart={EXEC}\n"
MANAGED = (
    f"[Service]\nUser={NAME}\nGroup={NAME}\nStateDirectory={NAME}\n"
    "NoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=strict\nProtectHome=yes\n"
    "StateDirectoryMode=0750\nUMask=0027\nCapabilityBoundingSet=\nAmbientCapabilities=\n"
)


class Host:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.runner = Runner(exec_fn=self.execute)
        self.paths = [LOCAL, "/run/systemd/system", "/run/systemd/generator"]
        self.version = "252 (252.39-1~deb12u1)"
        self.unit = {
            "Id": UNIT,
            "Names": [UNIT],
            "LoadState": "loaded",
            "FragmentPath": UNIT_PATH,
            "Description": "Application worker",
            "Transient": False,
            "NeedDaemonReload": False,
            "DropInPaths": [],
            "SourcePath": "",
            "OnFailure": [],
            "OnSuccess": [],
            "Triggers": [],
            "TriggeredBy": [],
            "UnitFileState": "disabled",
            "ActiveState": "active",
            "SubState": "running",
            "Job": [0, "/"],
            "InvocationID": INVOCATION,
            "DefaultDependencies": True,
            "Requires": ["sysinit.target", "system.slice", "-.mount"],
            "Wants": [],
            "WantedBy": [],
            "Conflicts": ["shutdown.target"],
            **dict.fromkeys(
                (
                    "RequiredBy RequisiteOf BoundBy ConsistsOf PropagatesStopTo ConflictedBy "
                    "PartOf StopPropagatedFrom Requisite BindsTo PropagatesReloadTo "
                    "ReloadPropagatedFrom JoinsNamespaceOf OnFailureOf OnSuccessOf Upholds UpheldBy"
                ).split(),
                [],
            ),
        }
        self.service = {
            "Type": "exec",
            "Restart": "no",
            "DynamicUser": False,
            "RemainAfterExit": False,
            "WorkingDirectory": "",
            "RootDirectory": "",
            "RootImage": "",
            "User": "",
            "Group": "",
            "StateDirectory": [],
            "NoNewPrivileges": False,
            "PrivateTmp": False,
            "ProtectSystem": "no",
            "ProtectHome": "no",
            "StateDirectoryMode": 0o755,
            "AmbientCapabilities": 0,
            "CapabilityBoundingSet": 0,
            "UMask": 0o022,
            "MainPID": PID,
            "ControlPID": 0,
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
        }
        self.argv(EXEC)
        self.calls: list[list[str]] = []

    def argv(self, command: str, *args: str, flags: tuple[str, ...] = ()) -> None:
        self.service["ExecStartEx"] = [[command, [command, *args], list(flags), *([0] * 7)]]

    def execute(self, cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        self.calls.append(cmd)
        assert cmd[:5] == [
            "/usr/bin/busctl",
            "--address=unix:path=/run/dbus/system_bus_socket",
            "--json=short",
            "get-property",
            "org.freedesktop.systemd1",
        ]
        assert timeout is not None
        if cmd[6].endswith(".Manager"):
            assert cmd[5] == "/org/freedesktop/systemd1"
            data = {"Version": self.version, "UnitPath": self.paths}
        else:
            assert cmd[5] == "/org/freedesktop/systemd1/unit/acme_2dworker_2eservice"
            data = self.unit if cmd[6].endswith(".Unit") else self.service
        types = {"Job": "(uo)", "InvocationID": "ay", "MainPID": "u", "ControlPID": "u"}
        output = ""
        for key in cmd[7:]:
            if key not in data:
                return subprocess.CompletedProcess(cmd, 1, "", "missing mock property")
            kind = types.get(key, "as" if isinstance(data[key], list) else "s")
            output += json.dumps({"type": kind, "data": data[key]}) + "\n"
        return subprocess.CompletedProcess(cmd, 0, output, "")

    def path(self, value: str) -> Path:
        return self.root / value.lstrip("/")

    def mkdir(self, actual: Path) -> None:
        if not actual.exists():
            self.mkdir(actual.parent)
            actual.mkdir()
            actual.chmod(0o755)

    def write(self, path: str, text: str | bytes, mode: int = 0o644) -> Path:
        actual = self.path(path)
        self.mkdir(actual.parent)
        actual.write_bytes(text.encode() if isinstance(text, str) else text)
        actual.chmod(mode)
        return actual

    def manage(self) -> None:
        self.write(DROPIN_PATH, MANAGED)
        self.unit["DropInPaths"] = [DROPIN_PATH]
        self.service.update(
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

    def proc_stat(self, ticks: int = 52) -> None:
        self.write(f"/proc/{PID}/stat", f"{PID} (ACME ) worker) S {'0 ' * 18}{ticks} 0\n")

    def inspect(self, state_owner: tuple[int, int] | None = None) -> app_unit.AppUnit:
        return inspect_app_unit(self.runner, NAME, root=self.root, state_owner=state_owner)


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Host:
    monkeypatch.setattr(unit_paths, "ROOT_UID", os.getuid())
    tmp_path.chmod(0o755)
    host = Host(tmp_path)
    host.mkdir(host.path("/var/lib"))
    host.write(UNIT_PATH, BASE)
    elf = bytearray(64)
    elf[:7] = b"\x7fELF\x02\x01\x01"
    elf[16] = 3  # ET_DYN, a position-independent executable with an entry point.
    elf[24] = 1
    host.write(EXEC, bytes(elf), 0o755)
    host.proc_stat()
    host.path(f"/proc/{PID}/exe").symlink_to(host.path(EXEC))
    return host


def _status() -> str:
    uid, gid = OWNER
    return (
        f"Name:\tacme\nPid:\t{PID}\nTgid:\t{PID}\nUid:\t{f'{uid} ' * 4}\n"
        f"Gid:\t{f'{gid} ' * 4}\nUmask:\t0027\nNoNewPrivs:\t1\n"
        + "".join(
            f"{key}:\t{'0' * 16}\n" for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
        )
    )


def _mounts() -> str:
    wrapper = f"systemd-private-{'a' * 32}-{UNIT}-ABC123"
    return (
        "10 9 8:1 / / ro - ext4 /dev/root rw\n"
        "11 10 0:3 / /dev rw - tmpfs tmpfs rw\n"
        "12 10 0:9 /systemd/inaccessible/dir /home ro - tmpfs tmpfs rw\n"
        "13 10 0:9 /systemd/inaccessible/dir /root ro - tmpfs tmpfs rw\n"
        "14 10 0:9 /systemd/inaccessible/dir /run/user ro - tmpfs tmpfs rw\n"
        f"15 10 8:1 /tmp/{wrapper}/tmp /tmp rw - ext4 /dev/root rw\n"
        f"16 10 8:1 /var/tmp/{wrapper}/tmp /var/tmp rw - ext4 /dev/root rw\n"
        f"17 10 8:1 {STATE} {STATE} rw - ext4 /dev/root rw\n"
    )


@pytest.fixture
def hardened_host(host: Host, monkeypatch: pytest.MonkeyPatch) -> Host:
    host.manage()
    host.unit["Wants"] = ["tmp.mount"]
    host.unit["InvocationID"] = [18] * 16
    host.proc_stat(ticks=53)
    proc = f"/proc/{PID}"
    host.write(f"{proc}/status", _status())
    host.write(f"{proc}/mountinfo", _mounts())
    host.write(f"{proc}/ns/mnt", "")
    host.write("/proc/1/ns/mnt", "")
    host.write(
        "/proc/1/mountinfo",
        "5 1 8:1 / / rw - ext4 /dev/root rw\n6 5 0:3 / /dev rw - tmpfs tmpfs rw\n",
    )
    host.path("/proc/1/root").symlink_to(host.root)
    virtual = host.path("/mock-process-root")
    host.mkdir(virtual)
    host.path(f"{proc}/root").symlink_to(virtual)
    for point in ("home", "root", "run/user", "var/lib"):
        host.mkdir(virtual / point)
    backing = {}
    for point in ("/tmp", "/var/tmp"):
        wrapper = host.path(f"{point}/systemd-private-{'a' * 32}-{UNIT}-ABC123")
        private = wrapper / "tmp"
        host.mkdir(private)
        private.chmod(0o1777)
        wrapper.chmod(0o700)
        backing[point] = private
    state_path = host.path(STATE)
    host.mkdir(state_path)
    state_path.chmod(0o750)
    actual_stat = state_path.stat()
    attrs = list(actual_stat)
    attrs[4:6] = OWNER
    state = os.stat_result(attrs)
    lstat = unit_paths.lstat
    monkeypatch.setattr(
        unit_paths, "lstat", lambda path: state if path == state_path else lstat(path)
    )
    root_stat = app_process._root_stat

    def namespace_stat(fd: int, path: PurePosixPath) -> os.stat_result:
        if os.path.samestat(os.fstat(fd), virtual.stat()):
            if path == PurePosixPath("/"):
                return host.root.stat()
            if path == PurePosixPath(STATE):
                return state
            if str(path) in backing:
                return backing[str(path)].stat()
            if str(path) in {"/home", "/root", "/run/user"}:
                info = root_stat(fd, path)
                attrs = list(info)
                attrs[0] = info.st_mode & ~0o777
                return os.stat_result(attrs)
        return root_stat(fd, path)

    monkeypatch.setattr(app_process, "_root_stat", namespace_stat)
    return host


@pytest.mark.parametrize(
    "value", ["../acme", "acme@demo", "acme.timer", " ssh", "SSH", "ssh", "lhm-job", "private"]
)
def test_rejects_unfit_names(value: str) -> None:
    with pytest.raises(AppUnitError, match="name"):
        normalize_app_name(value)


def test_plans_simple_native_app_without_mutating(host: Host) -> None:
    plan = inspect_app_unit(host.runner, UNIT, root=host.root)
    assert (plan.basename, plan.unit, plan.active_state) == (NAME, UNIT, "active")
    assert plan.disposition is AppUnitDisposition.APPLY
    assert plan.dropin_path == host.path(DROPIN_PATH)
    assert plan.dropin == MANAGED
    assert not plan.dropin_path.exists()
    with pytest.raises(AppUnitError, match="not installed"):
        verify_app_unit(host.runner, UNIT, root=host.root)


@pytest.mark.parametrize("separator", ["=", " "])
def test_accepts_a_static_readable_config(host: Host, separator: str) -> None:
    host.write(CONFIG, "contents never read by oracle")
    host.write(UNIT_PATH, BASE.replace(EXEC, f"{EXEC} --config{separator}{CONFIG}"))
    if separator == "=":
        host.argv(EXEC, f"--config={CONFIG}")
    else:
        host.argv(EXEC, "--config", CONFIG)
    assert host.inspect().disposition is AppUnitDisposition.APPLY


def test_reinspection_detects_file_changes_without_exporting_content(host: Host) -> None:
    host.write(CONFIG, "original")
    host.write(UNIT_PATH, BASE.replace(EXEC, f"{EXEC} --config={CONFIG}"))
    host.argv(EXEC, f"--config={CONFIG}")
    before = host.inspect()
    host.write(CONFIG, "different")
    assert host.inspect() != before


@pytest.mark.parametrize(
    "addition",
    [
        "ExecStop=/bin/true\n",
        "ExecStart=/bin/false\n",
        "Environment=PRIVATE=secret\n",
        "WorkingDirectory=/home/operator\n",
        "ReadWritePaths=/var/lib\n",
        "StateDirectory=existing\n",
        "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n",
        "User=someone\n",
        "Type=forking\n",
        "[Socket]\n",
        "[Install]\nAlias=other.service\n",
    ],
)
def test_refuses_unlisted_or_ambiguous_directives(host: Host, addition: str) -> None:
    host.write(UNIT_PATH, BASE + addition)
    with pytest.raises(AppUnitError):
        host.inspect()
    assert not host.calls


@pytest.mark.parametrize(
    "value",
    [
        f"+{EXEC}",
        f"!{EXEC}",
        f"-{EXEC}",
        f":{EXEC}",
        f"@{EXEC}",
        f"|{EXEC}",
        f"{EXEC} --config=$CONFIG",
        f"{EXEC} --config=%h/worker.conf",
        f'{EXEC} --config="{CONFIG}"',
        f"{EXEC} --config=/home/operator/config",
        f"{EXEC} --config=/etc/../etc/worker.conf",
        f"{EXEC} --arg=secret",
        f"{EXEC} \\\n --config={CONFIG}",
        "/usr/bin/true",
    ],
)
def test_refuses_commands_outside_static_shape(host: Host, value: str) -> None:
    host.write(UNIT_PATH, BASE.replace(EXEC, value))
    with pytest.raises(AppUnitError):
        host.inspect()


def test_refuses_script_interpreter_privileged_executable_and_file_caps(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    elf = host.path(EXEC).read_bytes()
    host.write(EXEC, "#!/bin/sh\nexit 0\n", 0o755)
    with pytest.raises(AppUnitError, match="ELF"):
        host.inspect()
    interpreter = "/usr/local/bin/python3.13"
    host.write(interpreter, elf, 0o755)
    host.write(UNIT_PATH, BASE.replace(EXEC, interpreter))
    with pytest.raises(AppUnitError, match="interpreter"):
        host.inspect()
    host.write(UNIT_PATH, BASE)
    host.write(EXEC, elf, 0o4755)
    with pytest.raises(AppUnitError, match="trusted"):
        host.inspect()
    host.write(EXEC, elf, 0o755)
    monkeypatch.setattr(os, "getxattr", lambda *a, **kw: b"file capabilities")
    with pytest.raises(AppUnitError, match="file capabilities"):
        host.inspect()


@pytest.mark.parametrize("path", [UNIT_PATH, EXEC, "/etc/acme", CONFIG])
def test_refuses_writable_paths(host: Host, path: str) -> None:
    host.write(CONFIG, "not read")
    host.write(UNIT_PATH, BASE.replace(EXEC, f"{EXEC} --config={CONFIG}"))
    host.path(path).chmod(host.path(path).stat().st_mode | 0o020)
    with pytest.raises(AppUnitError, match="trusted"):
        host.inspect()


@pytest.mark.parametrize(
    ("path", "mode"),
    [
        ("/usr/local", 0o750),
        (EXEC, 0o751),
        (EXEC, 0o754),
        (EXEC, 0o1755),
        ("/etc/acme", 0o750),
        (CONFIG, 0o640),
    ],
)
def test_public_inputs_require_traversal_read_and_native_execute(
    host: Host, path: str, mode: int
) -> None:
    host.write(CONFIG, "not read")
    host.write(UNIT_PATH, BASE.replace(EXEC, f"{EXEC} --config={CONFIG}"))
    host.argv(EXEC, f"--config={CONFIG}")
    host.path(path).chmod(mode)
    with pytest.raises(AppUnitError, match="trusted"):
        host.inspect()


def test_trusted_directory_requires_mode_only_on_terminal(host: Host) -> None:
    directory = host.path(LOCAL)
    directory.parent.chmod(0o750)
    directory.chmod(0o750)
    with pytest.raises(AppUnitError, match="trusted"):
        unit_paths.trusted_stat(host.root, directory, directory=True, mode=0o005)
    directory.chmod(0o755)
    unit_paths.trusted_stat(host.root, directory, directory=True, mode=0o005)


def test_fragment_replacement_during_open_fails_closed(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = os.open
    replacement = host.path(f"{LOCAL}/replacement")
    host.write(f"{LOCAL}/replacement", BASE)

    def swap(path: str | Path, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        if path == UNIT and dir_fd is not None:
            replacement.replace(host.path(UNIT_PATH))
        return original(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", swap)
    with pytest.raises(AppUnitError, match="could not verify"):
        host.inspect()
    assert not replacement.exists()


@pytest.mark.parametrize(
    "path",
    [
        f"/usr/lib/systemd/system/{UNIT}",
        f"/lib/systemd/system/{UNIT}",
        f"/run/systemd/generator/{UNIT}",
        f"/etc/init.d/{NAME}",
        f"{UNIT_PATH}.d/override.conf",
        "/run/systemd/system/acme-.service.d/override.conf",
        "/usr/lib/systemd/system/service.d/override.conf",
        f"{LOCAL}/{NAME}.socket",
        f"{UNIT_PATH}.wants/dependency.service",
    ],
)
def test_refuses_competing_disk_units_and_overrides(host: Host, path: str) -> None:
    host.write(path, "")
    with pytest.raises(AppUnitError):
        host.inspect()


def test_refuses_disk_alias_and_linked_fragment(host: Host) -> None:
    alias = host.path(f"{LOCAL}/other.service")
    alias.symlink_to(UNIT)
    with pytest.raises(AppUnitError, match="alias"):
        host.inspect()
    alias.unlink()
    fragment = host.path(UNIT_PATH)
    fragment.rename(alias)
    fragment.symlink_to(alias)
    with pytest.raises(AppUnitError, match="trusted"):
        host.inspect()


def test_supports_merged_usr_but_refuses_an_untrusted_lookup_dir(host: Host) -> None:
    host.mkdir(host.path("/usr/lib/systemd/system"))
    host.path("/lib").symlink_to("usr/lib")
    assert host.inspect().disposition is AppUnitDisposition.APPLY
    host.paths.append("/custom/systemd/system")
    host.mkdir(host.path("/custom"))
    host.path("/custom").chmod(0o777)
    with pytest.raises(AppUnitError, match="trusted"):
        host.inspect()


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("NeedDaemonReload", True),
        ("FragmentPath", f"/usr/lib/systemd/system/{UNIT}"),
        ("Names", [UNIT, "alias.service"]),
        ("SourcePath", "/etc/init.d/legacy"),
        ("UnitFileState", "generated"),
        ("Transient", True),
        ("LoadState", "masked"),
        ("DropInPaths", [DROPIN_PATH]),
        ("TriggeredBy", [f"{NAME}.socket"]),
        ("OnFailure", ["notify.service"]),
        ("ActiveState", "activating"),
    ],
)
def test_refuses_unknown_effective_unit_state(host: Host, key: str, value: object) -> None:
    host.unit[key] = value
    with pytest.raises(AppUnitError):
        host.inspect()


def test_disagrees_with_live_exec_and_never_exports_secrets(
    host: Host, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    host.runner.verbose = True
    host.argv(EXEC, "--token=secret_value")
    with pytest.raises(AppUnitError, match="live ExecStart") as refused:
        host.inspect()
    output = capsys.readouterr()
    assert "secret_value" not in f"{refused.value}{output.out}{output.err}{caplog.text}"
    assert host.runner.history == []
    host.argv(EXEC, flags=("fully-privileged",))
    with pytest.raises(AppUnitError, match="live ExecStart"):
        host.inspect()
    host.argv(EXEC)
    host.service["Environment"] = ["PASSWORD=secret_value"]
    with pytest.raises(AppUnitError, match="property: Environment") as refused:
        host.inspect()
    assert "secret_value" not in str(refused.value)


def test_noop_requires_exact_managed_bytes_and_effective_settings(hardened_host: Host) -> None:
    host = hardened_host
    assert (
        verify_app_unit(host.runner, NAME, root=host.root, state_owner=OWNER).disposition
        is AppUnitDisposition.CURRENT
    )
    host.service["ProtectHome"] = "no"
    with pytest.raises(AppUnitError, match="ProtectHome"):
        host.inspect(OWNER)
    host.service.update(ProtectHome="yes", CapabilityBoundingSet=1)
    with pytest.raises(AppUnitError, match="CapabilityBoundingSet"):
        host.inspect(OWNER)
    host.write(DROPIN_PATH, MANAGED + "# unknown local edit\n")
    with pytest.raises(AppUnitError, match="unknown drift"):
        host.inspect(OWNER)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("ConsistsOf", ["other.service"]),
        ("BoundBy", ["other.service"]),
        ("PropagatesStopTo", ["other.service"]),
        ("RequiredBy", ["other.service"]),
        ("RequisiteOf", ["other.service"]),
        ("ConflictedBy", ["other.service"]),
        ("JoinsNamespaceOf", ["other.service"]),
        ("Requires", ["sysinit.target", "other.service"]),
        ("Wants", ["other.service"]),
        ("Conflicts", ["shutdown.target", "other.service"]),
        ("PropagatesStopTo", None),
    ],
)
def test_refuses_restart_propagation_and_unknown_edges(host: Host, key: str, value: object) -> None:
    host.unit[key] = value
    with pytest.raises(AppUnitError):
        host.inspect()


def test_missing_or_unreviewed_dependency_schema_fails_closed(host: Host) -> None:
    del host.unit["RequiredBy"]
    with pytest.raises(AppUnitError, match="could not query"):
        host.inspect()
    host.version = "999"
    with pytest.raises(AppUnitError, match="no supported dependency evidence"):
        host.inspect()


@pytest.mark.parametrize("fixture", ["host", "hardened_host"])
def test_rejects_nonmatching_running_executable(
    request: pytest.FixtureRequest, fixture: str
) -> None:
    host = request.getfixturevalue(fixture)
    assert isinstance(host, Host)
    # The same bytes at a different inode are not proof of the verified executable.
    alternative = host.write("/usr/local/bin/other", host.path(EXEC).read_bytes(), 0o755)
    exe = host.path(f"/proc/{PID}/exe")
    exe.unlink()
    exe.symlink_to(alternative)
    with pytest.raises(AppUnitError, match="different|differs"):
        host.inspect(OWNER)


@pytest.mark.parametrize("change", ["pid", "start_ticks", "invocation", "dependency"])
def test_rejects_process_or_dependencies_that_change_during_inspection(
    host: Host, change: str
) -> None:
    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        if cmd[6].endswith(".Unit") and any(c[6].endswith(".Service") for c in host.calls):
            if change == "pid":
                host.service["MainPID"] = PID + 1
            elif change == "start_ticks":
                host.proc_stat(ticks=99)
            elif change == "invocation":
                host.unit["InvocationID"] = [19] * 16
            else:
                host.unit["ConsistsOf"] = ["other.service"]
        return host.execute(cmd, timeout)

    host.runner.exec_fn = execute
    with pytest.raises(AppUnitError, match="process evidence changed|unverified live"):
        host.inspect()


def test_reload_without_restart_is_only_configured(hardened_host: Host) -> None:
    host = hardened_host
    host.unit["InvocationID"] = INVOCATION
    host.proc_stat()
    host.write(f"/proc/{PID}/status", _status().replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"))
    configured = verify_app_unit_configuration(host.runner, NAME, root=host.root, state_owner=OWNER)
    assert configured.disposition is AppUnitDisposition.CONFIGURED
    assert configured.process == app_unit.AppProcess(PID, 52, "11" * 16)
    with pytest.raises(AppUnitError, match="sandbox flags differ"):
        host.inspect(OWNER)
    with pytest.raises(AppUnitError, match="sandbox flags differ"):
        verify_app_unit(host.runner, NAME, root=host.root, state_owner=OWNER)


@pytest.mark.parametrize(
    ("original", "changed"),
    [
        ("NoNewPrivs:\t1", ""),
        ("CapEff:\t0000000000000000", "CapEff:\t0000000000000001"),
        ("CapAmb:\t0000000000000000", "CapAmb:\t0000000000000001"),
        ("CapBnd:\t0000000000000000", "CapBnd:\t0000000000000001"),
        ("CapInh:\t0000000000000000", "CapInh:\t0000000000000001"),
        ("CapPrm:\t0000000000000000", "CapPrm:\t0000000000000001"),
    ],
)
def test_rejects_unknown_or_nonempty_runtime_caps(
    hardened_host: Host, original: str, changed: str
) -> None:
    hardened_host.write(f"/proc/{PID}/status", _status().replace(original, changed))
    with pytest.raises(AppUnitError, match="sandbox flags"):
        hardened_host.inspect(OWNER)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        (" / / ro ", " / / rw ", "root is not read-only"),
        (f" {STATE} rw ", f" {STATE} ro ", "state is not mounted writable"),
        (
            f"{STATE} rw - ext4 /dev/root rw",
            f"{STATE} rw - ext4 /dev/root ro",
            "state is not mounted writable",
        ),
        (" /home ro ", " /home rw ", "writable mount"),
        (" /home ro ", " /home ro,rw ", "unverifiable proc mount mode"),
        (
            " /home ro - tmpfs tmpfs rw",
            " /home ro - tmpfs tmpfs nodev",
            "unverifiable proc mount mode",
        ),
        (" /run/user ro ", " /elsewhere ro ", "home paths are not masked"),
        (" /tmp rw ", " /tmp ro ", "not a writable private mount"),
        ("-ABC123/tmp /tmp", "-OTHER1/tmp /tmp", "could not verify"),
        (" /dev rw ", " /etc rw ", "unexpected writable mount"),
        (" /dev rw ", " /home/foreign ro ", "nested application sandbox mount"),
    ],
)
def test_rejects_incomplete_or_unsafe_mounts(
    hardened_host: Host, old: str, new: str, message: str
) -> None:
    hardened_host.write(f"/proc/{PID}/mountinfo", _mounts().replace(old, new))
    with pytest.raises(AppUnitError, match=message):
        hardened_host.inspect(OWNER)


def _stack_probe(monkeypatch: pytest.MonkeyPatch, point: Path, visible: str) -> None:
    mount_id = app_process._fd_mount_id
    monkeypatch.setattr(
        app_process,
        "_fd_mount_id",
        lambda fd: visible if os.path.samestat(os.fstat(fd), point.stat()) else mount_id(fd),
    )


@pytest.mark.parametrize(("visible", "hidden"), [("61", "99"), ("99", "61")])
@pytest.mark.parametrize("reverse", [False, True])
def test_leaf_stack_uses_visible_mount_not_row_order_or_id(
    hardened_host: Host, monkeypatch: pytest.MonkeyPatch, visible: str, hidden: str, reverse: bool
) -> None:
    host = hardened_host
    point = host.path("/mock-process-root/etc")
    host.mkdir(point)
    rows = [
        f"{visible} {hidden} 8:1 / /etc rw - ext4 /dev/root ro\n",
        f"{hidden} 10 8:1 / /etc rw - ext4 /dev/root rw\n",
    ]
    if reverse:
        rows.reverse()
    host.write(
        f"/proc/{PID}/mountinfo",
        _mounts() + "".join(rows) + "41 10 8:1 / /etc-other ro - ext4 /dev/root rw\n",
    )
    _stack_probe(monkeypatch, point, visible)
    assert host.inspect(OWNER).disposition is AppUnitDisposition.CURRENT


@pytest.mark.parametrize(
    ("visible", "extra", "message"),
    [
        ("61", "", "unexpected writable mount"),
        ("99", "41 10 8:1 / /etc-other rw - ext4 /dev/root rw\n", "unexpected writable mount"),
        ("11", "", "visible mount ID does not match"),
        ("101", "", "visible mount ID does not match"),
        (
            "99",
            "41 10 8:1 / /etc-other ro - ext4 /dev/root rw\n"
            "42 61 8:1 / /etc/ssh ro - ext4 /dev/root rw\n",
            "covers a mounted subtree",
        ),
    ],
)
def test_leaf_stack_does_not_hide_visible_writes_or_ambiguous_evidence(
    hardened_host: Host, monkeypatch: pytest.MonkeyPatch, visible: str, extra: str, message: str
) -> None:
    host = hardened_host
    point = host.path("/mock-process-root/etc")
    host.mkdir(point)
    host.write(
        f"/proc/{PID}/mountinfo",
        _mounts()
        + "99 61 8:1 / /etc ro - ext4 /dev/root rw\n"
        + "61 10 8:1 / /etc rw - ext4 /dev/root rw\n"
        + extra,
    )
    _stack_probe(monkeypatch, point, visible)
    with pytest.raises(AppUnitError, match=message):
        host.inspect(OWNER)


@pytest.mark.parametrize("with_stack", [False, True])
def test_deep_mount_names_do_not_expand_ancestors(
    hardened_host: Host, monkeypatch: pytest.MonkeyPatch, with_stack: bool
) -> None:
    host = hardened_host
    parents = PurePosixPath.parents

    def shallow_parents(path: PurePosixPath) -> Sequence[PurePosixPath]:
        assert path.parts[1:2] != ("deep-mount",), "must not expand deep mount ancestors"
        return parents.__get__(path)

    monkeypatch.setattr(PurePosixPath, "parents", property(shallow_parents))
    deep = "/deep-mount" + "/dir" * 128
    rows = f"61 5 8:1 / {deep} ro - ext4 /dev/root rw\n"
    if with_stack:
        point = host.path("/etc")
        host.mkdir(point)
        rows += "70 5 8:1 / /etc rw - ext4 /dev/root rw\n"
        rows += "71 70 8:1 / /etc ro - ext4 /dev/root rw\n"
        _stack_probe(monkeypatch, point, "71")
    table = host.path("/proc/1/mountinfo")
    table.write_text(table.read_text() + rows)
    assert host.inspect(OWNER).disposition is AppUnitDisposition.CURRENT


def test_pid1_api_stack_uses_the_pid1_root(
    hardened_host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = hardened_host
    point = host.path("/dev")
    host.mkdir(point)
    host.write(
        "/proc/1/mountinfo",
        "5 1 8:1 / / rw - ext4 /dev/root rw\n"
        "6 88 0:3 / /dev rw - tmpfs tmpfs rw\n"
        "88 5 0:81 / /dev rw - tmpfs tmpfs rw\n",
    )
    _stack_probe(monkeypatch, point, "6")
    assert host.inspect(OWNER).disposition is AppUnitDisposition.CURRENT
    _stack_probe(monkeypatch, point, "88")
    with pytest.raises(AppUnitError, match="unexpected writable mount"):
        host.inspect(OWNER)


@pytest.mark.parametrize("pid", [1, PID])
def test_root_stack_with_submounts_is_not_resolved(hardened_host: Host, pid: int) -> None:
    table = hardened_host.path(f"/proc/{pid}/mountinfo")
    table.write_text(table.read_text() + "91 2 8:1 / / ro - ext4 /dev/root rw\n")
    with pytest.raises(AppUnitError, match="covers a mounted subtree"):
        hardened_host.inspect(OWNER)


@pytest.mark.parametrize("path", ["/etc", "/etc/file"])
def test_stack_probe_never_follows_symlink_components(hardened_host: Host, path: str) -> None:
    host = hardened_host
    host.mkdir(host.path("/outside"))
    host.write("/outside/file", "")
    host.path("/mock-process-root/etc").symlink_to(host.path("/outside"))
    host.write(
        f"/proc/{PID}/mountinfo",
        _mounts()
        + f"61 10 8:1 / {path} ro - ext4 /dev/root rw\n"
        + f"99 61 8:1 / {path} ro - ext4 /dev/root rw\n",
    )
    with pytest.raises(AppUnitError, match="unverifiable visible mount path|could not verify"):
        host.inspect(OWNER)


@pytest.mark.parametrize("pid", [1, PID])
@pytest.mark.parametrize("change", ["mountinfo", "namespace", "root"])
def test_hardened_mount_evidence_must_stay_stable_through_final_manager_check(
    hardened_host: Host, pid: int, change: str
) -> None:
    host = hardened_host
    replacement = host.path("/other")
    host.mkdir(replacement)

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        if cmd[6].endswith(".Service") and cmd[7:] == ["MainPID", "ControlPID"]:
            proc = f"/proc/{pid}"
            if change == "mountinfo":
                table = host.path(f"{proc}/mountinfo")
                table.write_text(table.read_text() + "91 2 8:1 / /other ro - ext4 /dev/root rw\n")
            elif change == "namespace":
                host.path(f"{proc}/ns/mnt").unlink()
                host.write(f"{proc}/ns/mnt", "")
            else:
                host.path(f"{proc}/root").unlink()
                host.path(f"{proc}/root").symlink_to(replacement)
        return host.execute(cmd, timeout)

    host.runner.exec_fn = execute
    with pytest.raises(AppUnitError, match="application mount evidence changed"):
        host.inspect(OWNER)


def test_rejects_changed_visible_mount_id_even_with_unchanged_tables(
    hardened_host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = hardened_host
    point = host.write("/mock-process-root/file", "")
    host.write(
        f"/proc/{PID}/mountinfo",
        _mounts()
        + "61 10 8:1 /file /file ro - ext4 /dev/root rw\n"
        + "99 61 8:1 /file /file ro - ext4 /dev/root rw\n",
    )
    _stack_probe(monkeypatch, point, "99")

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        if cmd[6].endswith(".Service") and cmd[7:] == ["MainPID", "ControlPID"]:
            _stack_probe(monkeypatch, point, "61")
        return host.execute(cmd, timeout)

    host.runner.exec_fn = execute
    with pytest.raises(AppUnitError, match="application mount evidence changed"):
        host.inspect(OWNER)


def test_rejects_shared_mount_namespace_and_missing_proc_evidence(hardened_host: Host) -> None:
    host = hardened_host
    ns = host.path(f"/proc/{PID}/ns/mnt")
    ns.unlink()
    ns.symlink_to(host.path("/proc/1/ns/mnt"))
    with pytest.raises(AppUnitError, match="private application mount namespace"):
        host.inspect(OWNER)
    host.path(f"/proc/{PID}/mountinfo").unlink()
    with pytest.raises(AppUnitError, match="could not verify"):
        host.inspect(OWNER)


def test_tmpfs_shared_by_two_services_outside_pid1_is_not_verified(hardened_host: Host) -> None:
    host = hardened_host
    mounts = _mounts().splitlines()
    mounts[5:7] = [
        "15 10 0:77 / /tmp rw - tmpfs tmpfs rw",
        "16 10 0:78 / /var/tmp rw - tmpfs tmpfs rw",
    ]
    shared_mounts = "\n".join(mounts) + "\n"
    host.write(f"/proc/{PID}/mountinfo", shared_mounts)
    other = PID + 1  # Another service using the same mounts, invisible to PID 1.
    host.write(f"/proc/{other}/mountinfo", shared_mounts)
    host.mkdir(host.path(f"/proc/{other}/ns"))
    host.path(f"/proc/{other}/ns/mnt").symlink_to(host.path(f"/proc/{PID}/ns/mnt"))
    host.path(f"/proc/{other}/root").symlink_to(host.path(f"/proc/{PID}/root"))

    configured = verify_app_unit_configuration(host.runner, NAME, root=host.root, state_owner=OWNER)
    assert configured.disposition is AppUnitDisposition.CONFIGURED
    with pytest.raises(AppUnitError, match="unverified private application temp mount backing"):
        host.inspect(OWNER)


@pytest.mark.parametrize(
    ("point", "message"),
    [(STATE, "state mount has a different identity"), ("/home", "home paths are not inaccessible")],
)
def test_mount_flags_do_not_substitute_for_path_evidence(
    hardened_host: Host, monkeypatch: pytest.MonkeyPatch, point: str, message: str
) -> None:
    host = hardened_host
    root_stat = app_process._root_stat

    def unrelated_directory(fd: int, path: PurePosixPath) -> os.stat_result:
        return host.path("/var/lib").stat() if str(path) == point else root_stat(fd, path)

    monkeypatch.setattr(app_process, "_root_stat", unrelated_directory)
    with pytest.raises(AppUnitError, match=message):
        host.inspect(OWNER)


def test_preexisting_and_private_state_refused(host: Host) -> None:
    state = host.path(f"/var/lib/{NAME}")
    state.mkdir(mode=0o750)
    owner = (os.getuid(), os.getgid())
    with pytest.raises(AppUnitError, match="pre-existing"):
        host.inspect(owner)
    host.manage()
    with pytest.raises(AppUnitError, match="pre-existing"):
        host.inspect()
    state.rmdir()
    state.symlink_to(host.path("/var/lib"))
    with pytest.raises(AppUnitError, match="pre-existing"):
        host.inspect(owner)
    private = host.path(f"/var/lib/private/{NAME}")
    host.mkdir(private)
    with pytest.raises(AppUnitError, match="private systemd state"):
        host.inspect(owner)


def test_unavailable_property_or_capability_check_fails_closed(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failed(*args: object, **kwargs: object) -> bytes:
        raise OSError(errno.EACCES, "private internal detail")

    with monkeypatch.context() as local:
        local.setattr(os, "getxattr", failed)
        with pytest.raises(AppUnitError, match="could not verify"):
            host.inspect()
    host.runner.exec_fn = lambda cmd, timeout: subprocess.CompletedProcess(cmd, 1, "", "secret")
    with pytest.raises(AppUnitError, match="could not query") as refused:
        host.inspect()
    assert "secret" not in str(refused.value)
    host.runner.exec_fn = lambda cmd, timeout: subprocess.CompletedProcess(cmd, 0, "{}\n{}", "")
    with pytest.raises(AppUnitError, match="invalid systemd"):
        host.inspect()
