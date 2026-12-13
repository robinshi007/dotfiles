"""Fresh enrollment evidence uses only a fake filesystem and fake systemd D-Bus."""

import errno
import json
import os
import struct
import subprocess
from pathlib import Path, PurePosixPath

import pytest
from test_app_unit import (
    DROPIN_PATH,
    INVOCATION,
    LOCAL,
    NAME,
    OWNER,
    PID,
    STATE,
    UNIT,
    UNIT_PATH,
    Host,
)

from lhm.core import app_unit, unit_paths
from lhm.core.app_unit import (
    AppUnitDisposition,
    AppUnitError,
    plan_enrollment,
    verify_app_unit_absent,
    verify_app_unit_configuration,
    verify_app_unit_prestart,
)

EXEC = f"/usr/local/libexec/{NAME}"
BASE = f"[Service]\nUser={NAME}\nGroup={NAME}\nType=exec\nRestart=no\nExecStart={EXEC}\n"
BUS = "org.freedesktop.systemd1"
MANAGER = "/org/freedesktop/systemd1"
BUS_ARGS = ["/usr/bin/busctl", "--address=unix:path=/run/dbus/system_bus_socket", "--json=short"]
OBJECT = f"{MANAGER}/unit/acme_2dworker_2eservice"
OTHER = f"{MANAGER}/unit/other_2eservice"


class EnrollmentHost(Host):
    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self.units: list[list[object]] = []
        self.jobs: list[list[object]] = []
        self.other_names = ["other.service"]
        self.names_by_path = {OTHER: self.other_names}
        self.deny: set[str] = set()
        self.types: dict[str, str] = {}
        self.referenced = False
        self.get_unit_result = OBJECT
        self.refused_methods: set[str] = set()
        self.pinned_calls: list[str] = []
        self.gc_during_prestart = False

    def manager_call(self, method: str, signature: str, *args: str) -> object:
        self.pinned_calls.append(method)
        assert args == ("s", UNIT)
        if method in self.refused_methods:
            raise AppUnitError("persistent method refused")
        if method == "RefUnit":
            assert signature == ""
            self.referenced = True
            return None
        assert method == "GetUnit" and signature == "o"
        return self.get_unit_result if self.referenced else None

    def execute(self, cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        assert cmd[:3] == BUS_ARGS and timeout is not None
        self.calls.append(cmd)
        if cmd[3:5] == ["--auto-start=no", "call"]:
            assert cmd[5:8] == [BUS, MANAGER, f"{BUS}.Manager"]
            method, *args = cmd[8:]
            signatures = {"ListUnits": "a(ssssssouso)", "ListJobs": "a(usssoo)"}
            responses = {"ListUnits": self.units, "ListJobs": self.jobs}
            assert args == []
            if method in self.deny:
                return subprocess.CompletedProcess(cmd, 1, "", "private manager error")
            output = json.dumps({"type": signatures[method], "data": [responses[method]]})
            return subprocess.CompletedProcess(cmd, 0, output + "\n", "")

        assert cmd[3:5] == ["get-property", BUS]
        path, interface, *props = cmd[5:]
        if path == MANAGER:
            assert interface == f"{BUS}.Manager"
            data = {"Version": self.version, "UnitPath": self.paths}
        elif path in self.names_by_path:
            assert interface == f"{BUS}.Unit" and props == ["Names"]
            data = {"Names": self.names_by_path[path]}
        else:
            assert path == OBJECT and interface in (f"{BUS}.Unit", f"{BUS}.Service")
            data = self.unit if interface.endswith(".Unit") else self.service
        output = []
        for key in props:
            if key not in data or key in self.deny:
                return subprocess.CompletedProcess(cmd, 1, "", "private property error")
            value = data[key]
            special = {
                "Job": "(uo)",
                "InvocationID": "ay",
                "ExecStartEx": "a(sasasttttuii)",
                "EnvironmentFiles": "a(sb)",
                "BindPaths": "a(ssbt)",
                "BindReadOnlyPaths": "a(ssbt)",
                "CapabilityBoundingSet": "t",
                "AmbientCapabilities": "t",
            }
            if key.startswith("Exec") and key != "ExecStartEx":
                special[key] = "a(sasbttttuii)"
            kind = special.get(key, {list: "as", str: "s", int: "u", bool: "b"}[type(value)])
            output.append(json.dumps({"type": self.types.get(key, kind), "data": value}))
        if self.gc_during_prestart and path == OBJECT and interface.endswith(".Service"):
            self.referenced = False
        return subprocess.CompletedProcess(cmd, 0, "\n".join(output) + "\n", "")

    def absent(self) -> tuple[int, tuple[PurePosixPath, ...], str]:
        return verify_app_unit_absent(self.runner, UNIT, root=self.root)

    def install(self) -> None:
        self.write(UNIT_PATH, BASE)
        self.manage()
        state_dir = self.path(STATE)
        self.mkdir(state_dir)
        state_dir.chmod(0o750)
        self.argv(EXEC)
        self.unit.update(
            ActiveState="inactive",
            SubState="dead",
            InvocationID=[],
            UnitFileState="static",
            Description=UNIT,
            Before=["shutdown.target"],
            After=["sysinit.target", "basic.target", "systemd-journald.socket", "tmp.mount"],
        )
        self.service["MainPID"] = 0

    def prestart(self) -> app_unit.AppUnit:
        return verify_app_unit_prestart(
            self.runner, UNIT, state_owner=OWNER, manager_call=self.manager_call, root=self.root
        )


def _elf() -> bytes:
    # Minimal, file-backed machine code; tests never execute it.
    if os.uname().machine == "aarch64":
        machine, code = 183, b"\x00\x00\x80\xd2\xa8\x0b\x80\xd2\x01\x00\x00\xd4"
    else:
        machine, code = 62, b"\x31\xff\xb8\x3c\x00\x00\x00\x0f\x05"
    base, offset = 0x400000, 120
    length = offset + len(code)
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01",
        2,
        machine,
        1,
        base + offset,
        64,
        0,
        0,
        64,
        56,
        1,
        0,
        0,
        0,
    )
    segment = struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, length, length, 4096)
    return header + segment + code


@pytest.fixture
def fresh(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> EnrollmentHost:
    monkeypatch.setattr(unit_paths, "ROOT_UID", os.getuid())
    tmp_path.chmod(0o755)
    host = EnrollmentHost(tmp_path)
    host.mkdir(host.path(LOCAL))
    host.write(EXEC, _elf(), 0o755)
    host.write(
        "/var/lib/dpkg/status",
        "Package: systemd\nStatus: install ok installed\nArchitecture: amd64\n",
    )
    host.write(
        "/var/lib/dpkg/info/systemd.list", "/.\n/usr/lib/systemd/system/systemd-networkd.service\n"
    )
    host.mkdir(host.path("/var/lib/dpkg/updates"))
    return host


@pytest.fixture
def installed(fresh: EnrollmentHost, monkeypatch: pytest.MonkeyPatch) -> EnrollmentHost:
    fresh.install()
    lstat = unit_paths.lstat

    def state_lstat(path: Path) -> os.stat_result | None:
        info = lstat(path)
        if path == fresh.path(STATE) and info is not None:
            attrs = list(info)
            attrs[4:6] = OWNER
            return os.stat_result(attrs)
        return info

    monkeypatch.setattr(unit_paths, "lstat", state_lstat)
    return fresh


def _unit_row(unit: str, path: str, *, load: str = "loaded") -> list[object]:
    return [unit, unit, load, "inactive", "dead", "", path, 0, "", path]


def _job(unit: str, path: str) -> list[object]:
    return [17, unit, "start", "waiting", f"{MANAGER}/job/17", path]


def test_fixed_absent_plan_is_read_only(fresh: EnrollmentHost) -> None:
    fresh.units.append(_unit_row("other.service", OTHER))
    fresh.units.append(_unit_row("0.device", f"{MANAGER}/unit/_30_2edevice"))
    fresh.jobs.append(_job("other.service", OTHER))
    before = plan_enrollment(UNIT, root=fresh.root)
    assert before.base == BASE
    assert before.fragment_path == fresh.path(UNIT_PATH)
    assert before.dropin_path == fresh.path(DROPIN_PATH)
    assert before == plan_enrollment(UNIT, root=fresh.root)
    assert fresh.absent() == fresh.absent()
    assert not before.fragment_path.exists()
    assert not before.dropin_path.parent.exists()
    assert not fresh.runner.history
    assert not any("LoadUnit" in call for call in fresh.calls)


def test_native_plan_changes_on_byte_identical_executable_replacement(
    fresh: EnrollmentHost,
) -> None:
    before = plan_enrollment(UNIT, root=fresh.root)
    original = fresh.path(EXEC)
    copy = original.with_name("copy")
    copy.write_bytes(original.read_bytes())
    copy.chmod(0o755)
    os.replace(copy, original)
    assert plan_enrollment(UNIT, root=fresh.root).evidence != before.evidence


@pytest.mark.parametrize(
    "artifact",
    [
        UNIT_PATH,
        f"/usr/lib/systemd/system/{UNIT}",
        f"/usr/local/lib/systemd/system/{UNIT}",
        f"/lib/systemd/system/{UNIT}",
        f"/run/systemd/generator.early/{UNIT}",
        f"/run/systemd/transient/{UNIT}",
        f"/etc/systemd/system.attached/{UNIT}",
        f"/etc/init.d/{NAME}",
        f"{LOCAL}/{NAME}.socket",
        f"{LOCAL}/{NAME}.path",
        f"{LOCAL}/{NAME}.timer",
        f"{LOCAL}/multi-user.target.wants/{UNIT}",
        f"{LOCAL}/other.service.requires/{UNIT}",
        f"{LOCAL}/other.service.upholds/{UNIT}",
        "/run/systemd/system/acme-.service.d/unsafe.conf",
        f"{LOCAL}/service.d/default.conf",
    ],
)
def test_absence_refuses_disk_conflicts(fresh: EnrollmentHost, artifact: str) -> None:
    fresh.write(artifact, "")
    with pytest.raises(AppUnitError):
        fresh.absent()


@pytest.mark.parametrize(
    "entry", [f"{LOCAL}/other.service", f"{LOCAL}/target.target.wants/a.service"]
)
def test_dangling_reverse_symlinks_are_conflicts(fresh: EnrollmentHost, entry: str) -> None:
    alias = fresh.path(entry)
    fresh.mkdir(alias.parent)
    alias.symlink_to(UNIT_PATH)
    with pytest.raises(AppUnitError, match="alias|incoming"):
        fresh.absent()


def test_empty_direct_dropin_conflicts(fresh: EnrollmentHost) -> None:
    fresh.mkdir(fresh.path(f"{UNIT_PATH}.d"))
    with pytest.raises(AppUnitError, match="drop-in directory"):
        fresh.absent()


@pytest.mark.parametrize("mode", ["not-found", "alias", "job", "companion", "malformed"])
def test_absence_rejects_existing_or_invalid_manager_evidence(
    fresh: EnrollmentHost, mode: str
) -> None:
    if mode == "not-found":
        fresh.units.append(_unit_row(UNIT, OBJECT, load="not-found"))
    elif mode == "alias":
        fresh.units.append(_unit_row("other.service", OTHER))
        fresh.other_names.append(UNIT)
    elif mode == "job":
        fresh.jobs.append(_job(UNIT, OBJECT))
    elif mode == "companion":
        fresh.units.append(_unit_row(f"{NAME}.timer", f"{MANAGER}/unit/acme_2dworker_2etimer"))
    else:
        fresh.jobs.append([True, "other.service", "start", "waiting", "/", OTHER])
    with pytest.raises(AppUnitError):
        fresh.absent()


@pytest.mark.parametrize("denied", ["Version", "ListUnits", "Names", "ListJobs"])
def test_absence_fails_closed_on_unavailable_manager_evidence(
    fresh: EnrollmentHost, denied: str
) -> None:
    fresh.units.append(_unit_row("other.service", OTHER))
    fresh.deny.add(denied)
    with pytest.raises(AppUnitError, match="could not query") as refused:
        fresh.absent()
    assert "private" not in str(refused.value)


@pytest.mark.parametrize("suffix", ["service", "timer", "socket", "path"])
def test_absence_rejects_loaded_activation_aliases(fresh: EnrollmentHost, suffix: str) -> None:
    primary = f"renamed.{suffix}"
    object_path = f"{MANAGER}/unit/renamed_2e{suffix}"
    fresh.units.append(_unit_row(primary, object_path))
    fresh.names_by_path[object_path] = [primary, f"{NAME}.{suffix}"]
    with pytest.raises(AppUnitError, match="alias known"):
        fresh.absent()


@pytest.mark.parametrize(
    "owned",
    [
        UNIT_PATH,
        DROPIN_PATH,
        f"{LOCAL}/.{UNIT}.d.lhm.lock",
        f"/lib/systemd/system/{UNIT}",
        f"/usr/lib/systemd/system/{UNIT}",
        f"/lib/systemd/system/multi-user.target.wants/{UNIT}",
        f"/usr/lib/systemd/system/{NAME}.timer",
    ],
)
def test_absence_checks_missing_files_listed_by_dpkg_even_under_merged_usr(
    fresh: EnrollmentHost, owned: str
) -> None:
    fresh.mkdir(fresh.path("/usr/lib/systemd/system"))
    fresh.path("/lib").symlink_to("usr/lib")
    fresh.write("/var/lib/dpkg/info/retired:amd64.list", f"/.\n{owned}\n")
    assert not fresh.path(owned).exists()
    with pytest.raises(AppUnitError, match="dpkg records ownership"):
        fresh.absent()


def test_merged_usr_lookup_checks_the_target_and_its_ancestors(fresh: EnrollmentHost) -> None:
    legacy = PurePosixPath("/lib/systemd/system")
    vendor = fresh.path("/usr/lib/systemd/system")
    fresh.path("/lib").symlink_to("usr/lib")
    assert unit_paths.lookup_dir(fresh.root, legacy) is None
    fresh.mkdir(vendor)
    assert unit_paths.lookup_dir(fresh.root, legacy) == vendor
    vendor.parent.chmod(0o777)
    with pytest.raises(AppUnitError, match="not a trusted"):
        unit_paths.lookup_dir(fresh.root, legacy)


@pytest.mark.parametrize(
    "unknown",
    [
        "missing-status",
        "missing-list",
        "unsafe-list",
        "linked-list",
        "special-status",
        "writable-info",
        "truncated-list",
        "dirty-updates",
        "bad-path",
    ],
)
def test_absence_fails_closed_without_trusted_dpkg_evidence(
    fresh: EnrollmentHost, unknown: str
) -> None:
    file_list = fresh.path("/var/lib/dpkg/info/systemd.list")
    if unknown == "missing-status":
        fresh.path("/var/lib/dpkg/status").unlink()
    elif unknown == "missing-list":
        file_list.unlink()
        fresh.write("/var/lib/dpkg/info/unrelated.list", "/.\n")
    elif unknown == "unsafe-list":
        file_list.rename(file_list.with_suffix(".backup"))
        file_list.symlink_to("systemd.backup")
    elif unknown == "linked-list":
        file_list.with_suffix(".backup").hardlink_to(file_list)
    elif unknown == "special-status":
        fresh.path("/var/lib/dpkg/status").chmod(0o2644)
    elif unknown == "writable-info":
        file_list.parent.chmod(0o775)
    elif unknown == "truncated-list":
        file_list.write_bytes(b"/.\n/truncated")
    elif unknown == "bad-path":
        file_list.write_bytes(b"/usr/lib/../lib/whatever.service\n")
    else:
        fresh.write("/var/lib/dpkg/updates/0001", "pending transaction")
    assert not fresh.path(UNIT_PATH).exists()
    with pytest.raises(AppUnitError, match="dpkg|trusted"):
        fresh.absent()


@pytest.mark.parametrize(
    "suffix",
    [
        "a" * 32,
        "a" * 32 + " obsolete",
        "a" * 32 + " remove-on-upgrade",
        "a" * 32 + " obsolete remove-on-upgrade",
        "newconffile remove-on-upgrade",
    ],
)
def test_absence_checks_dpkg_conffile_ownership(fresh: EnrollmentHost, suffix: str) -> None:
    with fresh.path("/var/lib/dpkg/status").open("a") as status:
        status.write(
            "\nPackage: procps\nStatus: install ok installed\nArchitecture: amd64\n"
            f"Conffiles:\n /etc/sysctl.conf {suffix}\n"
        )
    fresh.write("/var/lib/dpkg/info/procps.list", "/.\n/usr/bin/ps\n")
    fresh.absent()
    with fresh.path("/var/lib/dpkg/status").open("a") as status:
        status.write(
            "\nPackage: removed\nStatus: deinstall ok config-files\nArchitecture: all\n"
            f"Conffiles:\n {UNIT_PATH} {suffix}\n"
        )
    with pytest.raises(AppUnitError, match="dpkg records ownership"):
        fresh.absent()


@pytest.mark.parametrize(
    "suffix",
    [
        "a" * 31 + " remove-on-upgrade",
        "a" * 32 + " unknown",
        "a" * 32 + " obsolete obsolete",
        "a" * 32 + " remove-on-upgrade remove-on-upgrade",
        "a" * 32 + " remove-on-upgrade obsolete",
        "newconffile",
        "newconffile obsolete remove-on-upgrade",
        "newconffile newconffile remove-on-upgrade",
        " " + "a" * 32,
        "obsolete " + "a" * 32,
        "a" * 32 + " " + "b" * 32,
    ],
)
def test_absence_refuses_malformed_dpkg_conffile(fresh: EnrollmentHost, suffix: str) -> None:
    with fresh.path("/var/lib/dpkg/status").open("a") as status:
        status.write(f"Conffiles:\n /etc/sysctl.conf {suffix}\n")
    with pytest.raises(AppUnitError, match="malformed dpkg conffile"):
        fresh.absent()


@pytest.mark.parametrize(
    "extra", [" ", "\t", " newconffile", " remove-on-upgrade", " unknown", " extra words"]
)
def test_absence_refuses_ambiguous_dpkg_target(fresh: EnrollmentHost, extra: str) -> None:
    with fresh.path("/var/lib/dpkg/status").open("a") as status:
        status.write(f"Conffiles:\n {UNIT_PATH}{extra} newconffile remove-on-upgrade\n")
    with pytest.raises(AppUnitError, match="malformed dpkg conffile|dpkg records ownership"):
        fresh.absent()


@pytest.mark.parametrize(
    "path", [f"{LOCAL}/service.d/my config.conf", f"{LOCAL}/my target.wants/{UNIT}"]
)
def test_absence_refuses_disguised_dpkg_target_with_spaces(
    fresh: EnrollmentHost, path: str
) -> None:
    with fresh.path("/var/lib/dpkg/status").open("a") as status:
        status.write(f"Conffiles:\n {path} extra words {'a' * 32}\n")
    with pytest.raises(AppUnitError, match="dpkg records ownership"):
        fresh.absent()


@pytest.mark.parametrize(
    "path", ["/etc/other package/config file", "/etc/my obsolete config", "/etc/pkg/ config"]
)
def test_absence_allows_spaces_in_dpkg_conffile(fresh: EnrollmentHost, path: str) -> None:
    with fresh.path("/var/lib/dpkg/status").open("a") as status:
        status.write(f"Conffiles:\n {path} {'a' * 32}\n")
    fresh.absent()


def test_absence_refuses_overlong_dpkg_conffile(fresh: EnrollmentHost) -> None:
    path = "/etc/" + "a " * 2045 + "a"
    with fresh.path("/var/lib/dpkg/status").open("a") as status:
        status.write(f"Conffiles:\n {path} {'a' * 32}\n")
    with pytest.raises(AppUnitError, match="malformed dpkg conffile"):
        fresh.absent()


@pytest.mark.parametrize(
    "version",
    ["252 unexpected", "252 (255.4-1)", "252.", "２５２", "252 (252.6-1) trailing", "999"],
)
def test_malformed_or_unreviewed_manager_version_refuses_prestart(
    installed: EnrollmentHost, version: str
) -> None:
    installed.version = version
    with pytest.raises(AppUnitError, match="no supported dependency evidence"):
        installed.prestart()
    assert installed.pinned_calls == []


@pytest.mark.parametrize("change", ["script", "truncated", "foreign", "no-entry-segment", "setuid"])
def test_plan_rejects_non_native_or_untrusted_file(fresh: EnrollmentHost, change: str) -> None:
    value = bytearray(_elf())
    if change == "script":
        value = bytearray(b"#!/bin/sh\n")
    elif change == "truncated":
        del value[64:]
    elif change == "foreign":
        value[18:20] = b"\x00\x00"
    elif change == "no-entry-segment":
        value[68:72] = (4).to_bytes(4, "little")
    fresh.write(EXEC, bytes(value), 0o4755 if change == "setuid" else 0o755)
    with pytest.raises(AppUnitError, match="ELF|trusted"):
        plan_enrollment(UNIT, root=fresh.root)


def test_plan_rejects_capabilities_and_unverifiable_xattr(
    fresh: EnrollmentHost, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(os, "getxattr", lambda *args: b"present")
    with pytest.raises(AppUnitError, match="file capabilities"):
        plan_enrollment(UNIT, root=fresh.root)

    def denied(*args: object) -> bytes:
        raise OSError(errno.EACCES, "private attribute error")

    monkeypatch.setattr(os, "getxattr", denied)
    with pytest.raises(AppUnitError, match="could not verify"):
        plan_enrollment(UNIT, root=fresh.root)


def test_plan_will_not_follow_symlink_out_of_libexec(fresh: EnrollmentHost) -> None:
    actual = fresh.path(EXEC)
    actual.unlink()
    actual.symlink_to(fresh.write(f"/usr/local/bin/{NAME}", _elf(), 0o755))
    with pytest.raises(AppUnitError, match="trusted"):
        plan_enrollment(UNIT, root=fresh.root)


def test_prestart_and_existing_read_only_verifier_agree_on_evidence(
    installed: EnrollmentHost,
) -> None:
    prestart = installed.prestart()
    assert prestart.disposition is AppUnitDisposition.CONFIGURED
    assert prestart.active_state == "inactive"
    assert prestart.process is None
    assert installed.referenced
    assert installed.pinned_calls == ["RefUnit", "GetUnit", "GetUnit"]
    assert not installed.path("/proc").exists()
    installed.unit.update(ActiveState="active", SubState="running", InvocationID=INVOCATION)
    installed.service["MainPID"] = PID
    installed.proc_stat()
    installed.path(f"/proc/{PID}/exe").symlink_to(installed.path(EXEC))
    configured = verify_app_unit_configuration(
        installed.runner, UNIT, root=installed.root, state_owner=OWNER
    )
    assert configured.evidence == prestart.evidence
    assert configured.process is not None


@pytest.mark.parametrize(
    ("interface", "prop", "value"),
    [
        ("unit", "LoadState", "not-found"),
        ("unit", "Names", [UNIT, "other.service"]),
        ("unit", "FragmentPath", f"/usr/lib/systemd/system/{UNIT}"),
        ("unit", "DropInPaths", []),
        ("unit", "NeedDaemonReload", True),
        ("unit", "ActiveState", "active"),
        ("unit", "SubState", "start"),
        ("unit", "Job", [17, f"{MANAGER}/job/17"]),
        ("unit", "InvocationID", INVOCATION),
        ("unit", "TriggeredBy", ["other.timer"]),
        ("unit", "RequiredBy", ["other.service"]),
        ("unit", "WantedBy", ["multi-user.target"]),
        ("unit", "After", ["other.service"]),
        ("service", "User", ""),
        ("service", "Group", "root"),
        ("service", "Type", "simple"),
        ("service", "Restart", "always"),
        ("service", "Environment", ["TOKEN=private"]),
        ("service", "StateDirectory", []),
        ("service", "NoNewPrivileges", False),
        ("service", "ProtectSystem", "full"),
        ("service", "CapabilityBoundingSet", 4),
        ("service", "ControlPID", 123),
        ("service", "MainPID", 321),
    ],
)
def test_prestart_refuses_effective_drift(
    installed: EnrollmentHost, interface: str, prop: str, value: object
) -> None:
    data: dict[str, object] = installed.unit if interface == "unit" else installed.service
    data[prop] = value
    with pytest.raises(AppUnitError):
        installed.prestart()


def test_prestart_rejects_wrong_flags_signature_and_out_of_band_jobs(
    installed: EnrollmentHost,
) -> None:
    installed.argv(EXEC, flags=("fully-privileged",))
    with pytest.raises(AppUnitError, match="ExecStart"):
        installed.prestart()
    installed.argv(EXEC)
    installed.types["ExecStartEx"] = "as"
    with pytest.raises(AppUnitError, match="invalid systemd property"):
        installed.prestart()
    del installed.types["ExecStartEx"]
    installed.jobs.append(_job(UNIT, OBJECT))
    with pytest.raises(AppUnitError, match="job"):
        installed.prestart()


@pytest.mark.parametrize("path", [UNIT_PATH, DROPIN_PATH])
def test_prestart_rejects_disk_byte_drift(installed: EnrollmentHost, path: str) -> None:
    actual = installed.path(path)
    actual.write_bytes(actual.read_bytes() + b"# extra\n")
    with pytest.raises(AppUnitError, match="canonical"):
        installed.prestart()


def test_prestart_requires_the_exact_loaded_object_and_state_owner(
    installed: EnrollmentHost,
) -> None:
    installed.get_unit_result = OTHER
    with pytest.raises(AppUnitError, match="referenced a different unit"):
        installed.prestart()
    installed.get_unit_result = OBJECT
    with pytest.raises(AppUnitError, match="state directory"):
        verify_app_unit_prestart(
            installed.runner,
            UNIT,
            state_owner=(OWNER[0], 1),
            manager_call=installed.manager_call,
            root=installed.root,
        )


def test_prestart_fails_on_connection_loss_and_does_not_fall_back_to_loadunit(
    installed: EnrollmentHost,
) -> None:
    with pytest.raises(AppUnitError, match="durable systemd"):
        verify_app_unit_prestart(installed.runner, UNIT, state_owner=OWNER, root=installed.root)
    assert installed.calls == []
    installed.refused_methods.add("RefUnit")
    with pytest.raises(AppUnitError, match="persistent method refused"):
        installed.prestart()
    assert not any("LoadUnit" in call for call in installed.calls)


def test_prestart_rejects_gc_even_if_read_only_property_queries_reload_unit(
    installed: EnrollmentHost,
) -> None:
    installed.gc_during_prestart = True
    with pytest.raises(AppUnitError, match="reference was lost"):
        installed.prestart()
    assert installed.pinned_calls == ["RefUnit", "GetUnit", "GetUnit"]


def test_prestart_checks_the_private_tmp_mode_on_new_systemd(installed: EnrollmentHost) -> None:
    installed.version = "257"
    installed.service["PrivateTmpEx"] = "connected"
    assert installed.prestart().process is None
    installed.service["PrivateTmpEx"] = "disconnected"
    with pytest.raises(AppUnitError, match="PrivateTmpEx"):
        installed.prestart()
