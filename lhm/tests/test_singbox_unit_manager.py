"""Exercise the PID 1 evidence interface with no real D-Bus or systemd calls."""

import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import PurePosixPath

import pytest

from lhm.core import singbox_unit_manager as manager
from lhm.core.runner import Runner

BUS = "org.freedesktop.systemd1"
ROOT = "/org/freedesktop/systemd1"
DBUS = "org.freedesktop.DBus"
OWNER = ":1.12"
LOCAL = "/etc/systemd/system"
GENERATOR = "/run/systemd/generator"
TRANSIENT = "/run/systemd/transient"
EPOCH = "UnitsLoadTimestampMonotonic"
INVALID_ID = 4294967295


def object_path(name: str) -> str:
    translated = name.translate(str.maketrans({".": "_2e", "@": "_40", "-": "_2d"}))
    return f"{ROOT}/unit/{translated}"


def listed(
    name: str, load: str = "loaded", active: str = "inactive", sub: str = "dead"
) -> list[object]:
    path = object_path(name)
    return [name, "", load, active, sub, "", path, 0, "", path]


def variant(signature: str, value: object) -> str:
    return json.dumps({"type": signature, "data": value})


class FakePID1:
    def __init__(self) -> None:
        self.runner = Runner(exec_fn=self.execute)
        self.calls: list[tuple[str, ...]] = []
        self.timeouts: list[float] = []
        self.files: list[list[str]] = []
        self.units: list[list[object]] = []
        self.props: dict[str, dict[str, tuple[str, object]]] = {}
        self.aliases: dict[str, str] = {}
        self.epoch = 123456
        self.pid = 1
        self.failure: str | None = None
        self.on_identity: Callable[[], None] = lambda: None
        self.allow_identity = False
        self.separator = "\n"

    def add(
        self,
        name: str,
        *,
        directory: str = LOCAL,
        state: str | None = None,
        loaded: bool = False,
        user: str = "",
        group: str = "",
        supplementary: tuple[str, ...] = (),
        aliases: tuple[str, ...] = (),
        dynamic: bool = False,
    ) -> None:
        fragment = f"{directory}/{name}"
        if state is not None:
            self.files.append([fragment, state])
        if loaded:
            self.units.append(listed(name))
        self.aliases.update(dict.fromkeys(aliases, name))
        self.props[object_path(name)] = {
            "Id": ("s", name),
            "Names": ("as", [name, *aliases]),
            "LoadState": ("s", "loaded"),
            "FragmentPath": ("s", fragment),
            "SourcePath": ("s", "/etc/fstab" if state == "generated" else ""),
            "DropInPaths": ("as", []),
            "Transient": ("b", state == "transient" or directory == TRANSIENT),
            "NeedDaemonReload": ("b", False),
            "User": ("s", user),
            "Group": ("s", group),
            "SupplementaryGroups": ("as", list(supplementary)),
            "DynamicUser": ("b", dynamic),
            "UID": ("u", INVALID_ID),
            "GID": ("u", INVALID_ID),
        }

    def execute(self, argv: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        assert timeout is not None and 0 < timeout <= 5
        self.timeouts.append(timeout)
        assert argv[:8] == [
            "/usr/bin/env",
            "-i",
            "LC_ALL=C",
            "/usr/bin/busctl",
            "--address=unix:path=/run/dbus/system_bus_socket",
            "--json=short",
            "--auto-start=no",
            "--allow-interactive-authorization=no",
        ]
        verb, dest, path, interface, *args = argv[8:]
        self.calls.append(tuple(argv[8:]))
        if self.failure in args:
            return subprocess.CompletedProcess(argv, 1, "", "foreign private error")
        if verb == "call":
            method, *arguments = args
            if method == "GetNameOwner":
                assert (dest, path, interface) == (DBUS, "/org/freedesktop/DBus", DBUS)
                assert arguments == ["s", BUS]
                reply = variant("s", [OWNER])
            elif method == "GetConnectionUnixProcessID":
                assert (dest, path, interface) == (DBUS, "/org/freedesktop/DBus", DBUS)
                assert arguments == ["s", OWNER]
                reply = variant("u", [self.pid])
            else:
                assert (dest, path, interface) == (OWNER, ROOT, f"{BUS}.Manager")
                if method == "ListUnitFiles":
                    assert not arguments
                    reply = variant("a(ss)", [self.files])
                elif method == "ListUnits":
                    assert not arguments
                    reply = variant("a(ssssssouso)", [self.units])
                else:
                    assert method == "LoadUnit" and self.allow_identity
                    assert len(arguments) == 2 and arguments[0] == "s"
                    name = self.aliases.get(arguments[1], arguments[1])
                    target = object_path(name)
                    assert target in self.props
                    if not any(row[0] == name for row in self.units):
                        self.units.append(listed(name))
                    reply = variant("o", [target])
        else:
            assert verb == "get-property" and dest == OWNER
            if path == ROOT:
                assert interface == f"{BUS}.Manager"
                properties: dict[str, tuple[str, object]] = {
                    "UnitPath": ("as", [LOCAL, GENERATOR, TRANSIENT]),
                    EPOCH: ("t", self.epoch),
                }
            else:
                assert self.allow_identity
                properties = self.props[path]
                if interface == f"{BUS}.Unit":
                    assert "User" not in args
                    self.on_identity()
                else:
                    suffix = str(properties["Id"][1]).rsplit(".", 1)[1].capitalize()
                    assert interface == f"{BUS}.{suffix}"
            reply = self.separator.join(variant(*properties[arg]) for arg in args)
        return subprocess.CompletedProcess(argv, 0, reply + "\n", "")

    def inspect(self, *, concrete_units: tuple[str, ...] = ()) -> tuple[manager.UnitIdentity, ...]:
        inventory = manager.read_inventory(self.runner)
        self.allow_identity = True
        return manager.inspect_identities(
            self.runner, inventory, confirmed=True, concrete_units=concrete_units
        )


def test_preconsent_uses_only_manager_listings() -> None:
    host = FakePID1()
    host.add("other.service", state="disabled", loaded=True)
    inventory = manager.read_inventory(host.runner)
    assert inventory.unit_paths == tuple(map(PurePosixPath, (LOCAL, GENERATOR, TRANSIENT)))
    assert inventory.unit_files == (
        manager.UnitFile(PurePosixPath(f"{LOCAL}/other.service"), "disabled"),
    )
    assert inventory.units[0].name == "other.service"
    calls = tuple(host.calls)
    with pytest.raises(manager.ManagerEvidenceError, match="confirmation"):
        manager.inspect_identities(host.runner, inventory, confirmed=False)
    assert tuple(host.calls) == calls
    assert not any("LoadUnit" in call or call[2].startswith(f"{ROOT}/unit/") for call in calls)
    assert host.runner.history == []


@pytest.mark.parametrize(
    ("job", "job_kind", "job_path", "valid"),
    [
        (0, "", object_path("unit.service"), True),
        (0, "", "/", True),
        (3, "start", f"{ROOT}/job/3", True),
        (0, "", object_path("other.service"), False),
        (0, "start", object_path("unit.service"), False),
        (3, "start", object_path("unit.service"), False),
        (3, "", f"{ROOT}/job/3", False),
    ],
)
def test_list_units_validates_job_tuple(
    job: int, job_kind: str, job_path: str, valid: bool
) -> None:
    host = FakePID1()
    row = listed("unit.service")
    row[7:] = [job, job_kind, job_path]
    host.units.append(row)
    if valid:
        assert manager.read_inventory(host.runner).units[0].job == job
    else:
        with pytest.raises(manager.ManagerEvidenceError, match="ambiguous"):
            manager.read_inventory(host.runner)


def test_confirmed_inspects_concrete_units_and_typed_execution_credentials() -> None:
    host = FakePID1()
    host.separator = ""
    host.add("disabled.service", state="disabled", user="203", supplementary=("singbox", "404"))
    host.add("data.mount", directory=GENERATOR, state="generated", group="404")
    host.add(
        "worker.service",
        directory=TRANSIENT,
        state="transient",
        loaded=True,
        user="singbox",
        group="worker",
    )
    host.add("ephemeral.service", loaded=True, user="singbox", group="singbox", dynamic=True)
    host.add("launch@.service", state="disabled")
    host.add("launch@edge@.service", user="singbox")
    host.add("feed.socket", state="static", aliases=("alt.socket",), group="singbox")
    host.props[object_path("feed.socket")].update(SocketUser=("s", "204"), SocketGroup=("s", ""))
    host.files.append([f"{LOCAL}/alt.socket", "alias"])
    host.add("device.swap", loaded=True, user="singbox")
    host.add("masked.service", state="masked")
    host.units.append(listed("absent.service", "not-found"))
    host.units.append(listed("timer.timer"))

    identities = {
        identity.name: identity
        for identity in host.inspect(concrete_units=("launch@edge@.service",))
    }
    assert set(identities) == {
        "disabled.service",
        "data.mount",
        "worker.service",
        "ephemeral.service",
        "launch@edge@.service",
        "feed.socket",
        "device.swap",
    }
    assert (
        identities["disabled.service"].user
        == identities["disabled.service"].implicit_group_user
        == 203
    )
    assert identities["disabled.service"].supplementary_groups == ("singbox", 404)
    assert identities["data.mount"].group == 404
    assert identities["data.mount"].source_path == PurePosixPath("/etc/fstab")
    assert identities["data.mount"].implicit_group_user is None
    assert identities["worker.service"].transient and identities["worker.service"].group == "worker"
    assert identities["worker.service"].implicit_group_user is None
    assert identities["ephemeral.service"].dynamic_user
    assert identities["feed.socket"].names == frozenset({"feed.socket", "alt.socket"})
    assert identities["feed.socket"].implicit_socket_group_user == 204
    assert identities["feed.socket"].socket_user == 204
    assert (
        identities["feed.socket"].group
        == identities["device.swap"].implicit_group_user
        == "singbox"
    )
    assert {call[-1] for call in host.calls if "LoadUnit" in call} == {
        "alt.socket",
        "data.mount",
        "disabled.service",
        "launch@edge@.service",
    }


def test_runtime_ids_keep_numeric_evidence_for_deleted_principal() -> None:
    host = FakePID1()
    host.add("old.service", user="deleted-account", loaded=True)
    host.units[0] = listed("old.service", active="active", sub="running")
    host.props[object_path("old.service")].update(UID=("u", 203), GID=("u", 0))
    host.add("inactive.service", state="disabled")
    inactive, running = host.inspect()
    assert (running.user, running.runtime_uid, running.runtime_gid) == ("deleted-account", 203, 0)
    assert inactive.runtime_uid is inactive.runtime_gid is None


@pytest.mark.parametrize("uid", [("s", "203"), ("u", True), ("u", -1), ("u", 65535)])
def test_runtime_ids_refuse_invalid_type_or_reserved_value(uid: tuple[str, object]) -> None:
    host = FakePID1()
    host.add("old.service", loaded=True)
    host.props[object_path("old.service")]["UID"] = uid
    with pytest.raises(manager.ManagerEvidenceError, match="ambiguous"):
        host.inspect()


@pytest.mark.parametrize(
    ("where", "source", "active", "transient", "kernel"),
    [
        ("/", "", "active", False, True),
        ("/sys/fs/cgroup", "", "active", False, True),
        ("/proc", "/proc/self/mountinfo", "active", False, True),
        ("/", "/etc/fstab", "active", False, False),
        ("/proc", "/proc/1/mountinfo", "active", False, False),
        ("/proc", "/proc/self/mountinfo.old", "active", False, False),
        ("/proc", "/proc/self/mountinfo", "inactive", False, False),
        ("/proc", "/proc/self/mountinfo", "active", True, False),
    ],
)
def test_fragmentless_mount_attests_kernel_tuple_without_hiding_disk_evidence(
    where: str, source: str, active: str, transient: bool, kernel: bool
) -> None:
    host = FakePID1()
    name, what, fs = {
        "/": ("-.mount", "/dev/vda1", "ext4"),
        "/proc": ("proc.mount", "proc", "proc"),
        "/sys/fs/cgroup": ("sys-fs-cgroup.mount", "cgroup2", "cgroup2"),
    }[where]
    host.add(name, loaded=True)
    host.units[0] = listed(name, active=active, sub="mounted" if active == "active" else "dead")
    dropin = f"{LOCAL}/{name}.d/20-local.conf"
    host.props[object_path(name)].update(
        FragmentPath=("s", ""),
        SourcePath=("s", source),
        DropInPaths=("as", [dropin]),
        Transient=("b", transient),
        Where=("s", where),
        What=("s", what),
        Type=("s", fs),
    )
    (unit,) = host.inspect()
    assert unit.fragment_path is None
    assert unit.source_path == (PurePosixPath(source) if source else None)
    assert unit.drop_in_paths == (PurePosixPath(dropin),)
    assert unit.kernel_mount == (
        manager.KernelMount(PurePosixPath(where), what, fs) if kernel else None
    )


@pytest.mark.parametrize(("field", "value"), [("Where", "proc"), ("What", ""), ("Type", "")])
def test_exact_mountinfo_source_does_not_cover_invalid_kernel_fields(
    field: str, value: str
) -> None:
    host = FakePID1()
    name = "proc.mount"
    host.add(name, loaded=True)
    host.units[0] = listed(name, active="active", sub="mounted")
    props = host.props[object_path(name)]
    props.update(
        FragmentPath=("s", ""),
        SourcePath=("s", "/proc/self/mountinfo"),
        Where=("s", "/proc"),
        What=("s", "proc"),
        Type=("s", "proc"),
    )
    props[field] = ("s", value)
    with pytest.raises(manager.ManagerEvidenceError, match="ambiguous"):
        host.inspect()


@pytest.mark.parametrize("change", ["new-loaded", "new-file", "reload", "need-reload", "bad-names"])
def test_refuses_ambiguous_or_changed_inventory(change: str) -> None:
    host = FakePID1()
    host.add("old.service", state="disabled", loaded=True)
    properties = host.props[object_path("old.service")]

    def mutate() -> None:
        if change == "new-loaded":
            host.units.append(listed("new.service"))
        elif change == "new-file":
            host.files.append([f"{LOCAL}/new.service", "disabled"])
        elif change == "reload":
            host.epoch += 1
        elif change == "need-reload":
            properties["NeedDaemonReload"] = ("b", True)
        elif change == "bad-names":
            properties["Names"] = ("as", ["different.service"])

    host.on_identity = mutate
    with pytest.raises(manager.ManagerEvidenceError, match="inventory changed|ambiguous"):
        host.inspect()


def test_refuses_change_between_disk_proof_and_confirmation() -> None:
    host = FakePID1()
    host.add("old.service", state="disabled")
    inventory = manager.read_inventory(host.runner)
    host.add("new.service", state="disabled")
    with pytest.raises(manager.ManagerEvidenceError, match="changed before"):
        manager.inspect_identities(host.runner, inventory, confirmed=True)
    assert all("LoadUnit" not in call for call in host.calls)


@pytest.mark.parametrize(
    ("failure", "message"),
    [
        ("wrong-pid", "not PID 1"),
        ("ListUnitFiles", "could not query"),
        ("LoadUnit", "could not query"),
        ("User", "could not query"),
        ("bad-load-state", "ambiguous"),
        ("duplicate-row", "ambiguous"),
        ("nonloaded-active", "ambiguous"),
        ("wrong-signature", "ambiguous"),
    ],
)
def test_refuses_manager_errors_without_disclosing_foreign_output(
    failure: str, message: str
) -> None:
    host = FakePID1()
    host.add("old.service", state="disabled")
    if failure == "wrong-pid":
        host.pid = 2
    elif failure == "bad-load-state":
        host.units.append(listed("broken.service", "bad-setting"))
    elif failure == "nonloaded-active":
        host.units.append(listed("broken.service", "masked", "active"))
    elif failure == "duplicate-row":
        host.files.append(host.files[0])
    elif failure == "wrong-signature":
        host.props[object_path("old.service")]["Group"] = ("u", 1)
    else:
        host.failure = failure
    with pytest.raises(manager.ManagerEvidenceError, match=message) as error:
        host.inspect()
    assert "foreign private error" not in str(error.value)


def test_bounds_inventory_and_execution_candidates(monkeypatch: pytest.MonkeyPatch) -> None:
    host = FakePID1()
    host.add("first.service", state="disabled")
    host.add("second.service", state="disabled")
    monkeypatch.setattr(manager, "_MAX_ROWS", 1)
    with pytest.raises(manager.ManagerEvidenceError, match="exceeds its bound"):
        manager.read_inventory(host.runner)
    monkeypatch.setattr(manager, "_MAX_ROWS", 2)
    monkeypatch.setattr(manager, "_MAX_UNITS", 1)
    inventory = manager.read_inventory(host.runner)
    with pytest.raises(manager.ManagerEvidenceError, match="exceeds its bound"):
        manager.inspect_identities(host.runner, inventory, confirmed=True)
    assert all("LoadUnit" not in call for call in host.calls)


@pytest.mark.parametrize("slow_last_reply", [False, True])
def test_complete_debian_sized_proof(
    monkeypatch: pytest.MonkeyPatch, slow_last_reply: bool
) -> None:
    host = FakePID1()
    for number in range(136):
        host.add(f"agent{number:03}.service", state="disabled", loaded=number < 105)
    now = 0.0
    execute = host.runner.exec_fn

    def timed(argv: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        nonlocal now
        result = execute(argv, timeout)
        if len(host.calls) > 8:
            now += 0.215 if slow_last_reply else 0.115
            if slow_last_reply and len(host.calls) == 327:
                now += 2
        return result

    monkeypatch.setattr(manager, "monotonic", lambda: now)
    host.runner.exec_fn = timed
    if slow_last_reply:
        with pytest.raises(manager.ManagerEvidenceError, match="deadline"):
            host.inspect()
        assert 0 < host.timeouts[-1] < 2
    else:
        identities = host.inspect()
        assert len(identities) == 136 and identities[-1].name == "agent135.service"
        assert 36 < now < 38
    assert len(host.calls) == 327
    assert sum("LoadUnit" in call for call in host.calls) == 31


@pytest.mark.parametrize(
    ("bound", "limit", "message"),
    [
        ("_MAX_PROOF_CALLS", 25, "call count exceeds"),
        ("_MAX_PROOF_OUTPUT", 4_096, "output exceeds"),
    ],
)
def test_aggregate_bound_refuses_instead_of_returning_partial_evidence(
    monkeypatch: pytest.MonkeyPatch, bound: str, limit: int, message: str
) -> None:
    host = FakePID1()
    for number in range(10):
        host.add(f"agent{number:03}.service", state="disabled", loaded=True)
    inventory = manager.read_inventory(host.runner)
    host.allow_identity = True
    monkeypatch.setattr(manager, bound, limit, raising=False)
    with pytest.raises(manager.ManagerEvidenceError, match=message):
        manager.inspect_identities(host.runner, inventory, confirmed=True)
    assert any(call[2] == object_path("agent000.service") for call in host.calls)


def test_zero_output_budget_never_requests_load_unit(monkeypatch: pytest.MonkeyPatch) -> None:
    host = FakePID1()
    host.add("agent.service", state="disabled")
    size = 0
    execute = host.runner.exec_fn

    def measure(argv: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        nonlocal size
        result = execute(argv, timeout)
        size += len(result.stdout.encode())
        return result

    host.runner.exec_fn = measure
    inventory = manager.read_inventory(host.runner)
    monkeypatch.setattr(manager, "_MAX_PROOF_OUTPUT", size)
    host.allow_identity = True
    host.calls.clear()
    with pytest.raises(manager.ManagerEvidenceError, match="output exceeds"):
        manager.inspect_identities(host.runner, inventory, confirmed=True)
    assert len(host.calls) == 8 and not any("LoadUnit" in call for call in host.calls)


def test_empty_operation_budget_cannot_start_a_proof(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 0.0
    monkeypatch.setattr(manager, "monotonic", lambda: now)
    budget = manager.ProofBudget(max_proofs=3)
    with pytest.raises(manager.ManagerEvidenceError, match="deadline"):
        with budget.proof():
            now += 180
    with pytest.raises(manager.ManagerEvidenceError, match="operation budget"):
        with budget.proof():
            pytest.fail("started a proof with no remaining time")


def test_bounds_all_calls_by_a_single_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    host = FakePID1()
    now = 0.0
    execute = host.runner.exec_fn

    def timed(argv: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        nonlocal now
        result = execute(argv, timeout)
        now += 4.75
        return result

    monkeypatch.setattr(manager, "monotonic", lambda: now)
    host.runner.exec_fn = timed
    with pytest.raises(manager.ManagerEvidenceError, match="deadline"):
        manager.read_inventory(host.runner)
    assert host.timeouts == [5.0] * 6 + [1.5]


def test_production_runner_uses_streaming_capture() -> None:
    bus = manager._Bus(Runner())
    assert bus.runner.exec_fn == bus._capture


def test_stream_capture_reads_both_pipes_under_the_bound(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(manager, "_MAX_OUTPUT", 64)
    command = [sys.executable, "-c", "import os; os.write(1,b'a'*32); os.write(2,b'b'*32)"]
    result = manager._stream_capture(command, 3)
    assert (result.returncode, result.stdout, result.stderr) == (0, "a" * 32, "b" * 32)


@pytest.mark.parametrize(
    ("script", "timeout", "message"),
    [
        ("os.write(1,b'a'*65); time.sleep(30)", 3, "output exceeds"),
        ("os.write(2,b'b'*65); time.sleep(30)", 3, "output exceeds"),
        ("os.write(1,b'a'*32); os.write(2,b'b'*33); time.sleep(30)", 3, "output exceeds"),
        ("time.sleep(30)", 0.3, "deadline"),
        ("os.close(1); os.close(2); time.sleep(30)", 0.3, "deadline"),
    ],
)
def test_stream_capture_aborts_and_reaps_child(
    monkeypatch: pytest.MonkeyPatch, script: str, timeout: float, message: str
) -> None:
    monkeypatch.setattr(manager, "_MAX_OUTPUT", 64)
    kill = manager._kill_tree
    reaped: list[int | None] = []

    def observe_cleanup(child: subprocess.Popen[bytes]) -> None:
        kill(child)
        reaped.append(child.returncode)
        assert child.stdout is not None and child.stdout.closed
        assert child.stderr is not None and child.stderr.closed

    monkeypatch.setattr(manager, "_kill_tree", observe_cleanup)
    command = [sys.executable, "-c", f"import os, time; {script}"]
    with pytest.raises(manager.ManagerEvidenceError, match=message):
        manager._stream_capture(command, timeout)
    assert len(reaped) == 1 and reaped[0] is not None
