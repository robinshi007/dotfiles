"""Systemd manager, dependency and live unit evidence."""

import json
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath

from lhm.core.runner import Runner
from lhm.core.unit_paths import (
    ACTIVATION_SUFFIXES,
    UNIT_DIR,
    VENDOR_DIRS,
    AppUnitError,
    logical_path,
)

_BUS = "org.freedesktop.systemd1"
MANAGER = "/org/freedesktop/systemd1"
_BUS_ADDRESS = "--address=unix:path=/run/dbus/system_bus_socket"
_SYSTEMD_VERSIONS = {249, 252, 255, 257, 258, 259}
_VERSION = re.compile(
    r"([0-9]{3})(?:[.+~-][A-Za-z0-9][A-Za-z0-9.+:~_-]*)?"
    r"(?: \(([0-9]{3})(?:[.+~-][A-Za-z0-9][A-Za-z0-9.+:~_-]*)?\))?"
)
_STOP_EDGES = (
    "RequiredBy",
    "RequisiteOf",
    "BoundBy",
    "ConsistsOf",
    "PropagatesStopTo",
    "ConflictedBy",
    "PartOf",
    "StopPropagatedFrom",
    "Requisite",
    "BindsTo",
    "PropagatesReloadTo",
    "ReloadPropagatedFrom",
    "JoinsNamespaceOf",
    "OnFailure",
    "OnSuccess",
    "OnFailureOf",
    "OnSuccessOf",
    "Triggers",
    "TriggeredBy",
)
_MOUNT_DEPS = {"-.mount", "tmp.mount", "var.mount", "var-lib.mount", "var-tmp.mount"}
_PROP_TYPES = {
    **dict.fromkeys(
        (
            *_STOP_EDGES,
            "Requires",
            "Wants",
            "WantedBy",
            "Conflicts",
            "Upholds",
            "UpheldBy",
            "UnitPath",
            "Before",
            "After",
            "Names",
            "DropInPaths",
        ),
        "as",
    ),
    "MainPID": "u",
    "ControlPID": "u",
    "Job": "(uo)",
    "InvocationID": "ay",
    "Version": "s",
}
_DBUS_PATH = re.compile(r"/(?:[a-zA-Z0-9_]+(?:/[a-zA-Z0-9_]+)*)?")
_EMPTY_ARRAYS = (
    "ExecCondition",
    "ExecStartPre",
    "ExecStartPost",
    "ExecReload",
    "ExecStop",
    "ExecStopPost",
    "Environment",
    "EnvironmentFiles",
    "PassEnvironment",
    "UnsetEnvironment",
    "SupplementaryGroups",
    "RuntimeDirectory",
    "CacheDirectory",
    "LogsDirectory",
    "ConfigurationDirectory",
    "ReadWritePaths",
    "ReadOnlyPaths",
    "InaccessiblePaths",
    "BindPaths",
    "BindReadOnlyPaths",
)


@dataclass(frozen=True)
class StaticService:
    unit_type: str
    restart: str
    description: str
    argv: list[str]
    executable: Path
    elf: os.stat_result
    config: Path | None
    dedicated: bool


def properties(
    runner: Runner,
    path: str,
    interface: str,
    props: tuple[str, ...],
    *,
    types: dict[str, str] | None = None,
) -> dict[str, object]:
    cmd = [
        "/usr/bin/busctl",
        _BUS_ADDRESS,
        "--json=short",
        "get-property",
        _BUS,
        path,
        f"{_BUS}.{interface}",
    ]
    # Do not retain ExecStart, Environment, or untrusted stderr in caller-visible history.
    result = replace(runner, history=[], planned=[]).run([*cmd, *props], check=False)
    if not result.ok:
        raise AppUnitError("could not query live systemd properties")
    lines = result.stdout.rstrip("\n").split("\n")
    if len(lines) != len(props):
        raise AppUnitError("missing required systemd properties")
    observed: dict[str, object] = {}
    for key, line in zip(props, lines, strict=True):
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            raise AppUnitError("invalid systemd property output") from None
        if (
            not isinstance(value, dict)
            or value.keys() != {"type", "data"}
            or not isinstance(value["type"], str)
            or (key in _PROP_TYPES and value["type"] != _PROP_TYPES[key])
            or (types is not None and key in types and value["type"] != types[key])
        ):
            raise AppUnitError("invalid systemd property output")
        observed[key] = value["data"]
    return observed


def manager_evidence(runner: Runner) -> tuple[int, tuple[PurePosixPath, ...]]:
    manager = properties(runner, MANAGER, "Manager", ("Version", "UnitPath"))
    version, value = manager["Version"], manager["UnitPath"]
    match = _VERSION.fullmatch(version) if isinstance(version, str) else None
    if (
        match is None
        or match[2] not in (None, match[1])
        or (major := int(match[1])) not in _SYSTEMD_VERSIONS
    ):
        raise AppUnitError("systemd version has no supported dependency evidence")
    if not isinstance(value, list) or not all(isinstance(path, str) for path in value):
        raise AppUnitError("invalid systemd unit lookup paths")
    paths = tuple(logical_path(path) for path in value)
    if UNIT_DIR not in paths:
        raise AppUnitError("local system unit directory not in live systemd lookup paths")
    return major, tuple(dict.fromkeys((*paths, *VENDOR_DIRS)))


def _manager_call(runner: Runner, method: str, result_type: str, *args: str) -> object:
    cmd = [
        "/usr/bin/busctl",
        _BUS_ADDRESS,
        "--json=short",
        "--auto-start=no",
        "call",
        _BUS,
        MANAGER,
        f"{_BUS}.Manager",
        method,
        *args,
    ]
    result = replace(runner, history=[], planned=[]).run(cmd, check=False, timeout=5)
    if not result.ok:
        raise AppUnitError(f"could not query systemd {method}")
    try:
        reply = json.loads(result.stdout)
    except json.JSONDecodeError:
        raise AppUnitError(f"invalid systemd {method} response") from None
    if (
        not isinstance(reply, dict)
        or reply.keys() != {"type", "data"}
        or reply["type"] != result_type
        or not isinstance(reply["data"], list)
        or len(reply["data"]) != 1
    ):
        raise AppUnitError(f"invalid systemd {method} response")
    return reply["data"][0]


def unit_object(unit: str) -> str:
    # sd-bus escapes punctuation and leading digits in unit-name path labels.
    label = "".join(
        chr(byte)
        if (65 <= byte <= 90 or 97 <= byte <= 122 or (index > 0 and 48 <= byte <= 57))
        else f"_{byte:02x}"
        for index, byte in enumerate(unit.encode("ascii"))
    )
    return f"{MANAGER}/unit/{label}"


def _manager_rows(runner: Runner, method: str, fields: str) -> Iterator[list[object]]:
    reply = _manager_call(runner, method, f"a({fields})")
    if not isinstance(reply, list):
        raise AppUnitError(f"invalid systemd {method} rows")
    for row in reply:
        if not isinstance(row, list) or len(row) != len(fields):
            raise AppUnitError(f"invalid systemd {method} row")
        for kind, value in zip(fields, row, strict=True):
            if kind == "u":
                valid = type(value) is int and 0 <= value < 2**32
            else:
                valid = type(value) is str and (
                    "\x00" not in value if kind == "s" else _DBUS_PATH.fullmatch(value) is not None
                )
            if not valid:
                raise AppUnitError(f"invalid systemd {method} row data")
        yield row


def check_no_manager_job(runner: Runner, unit: str) -> None:
    for row in _manager_rows(runner, "ListJobs", "usssoo"):
        job_id, primary, kind, state, job_path, unit_path = row
        if (
            not job_id
            or not isinstance(primary, str)
            or not primary
            or not kind
            or not state
            or job_path != f"{MANAGER}/job/{job_id}"
            or unit_path != unit_object(primary)
        ):
            raise AppUnitError("incomplete systemd job evidence")
        if primary == unit:
            raise AppUnitError("application unit has a job in the systemd manager")


def check_absent_manager(runner: Runner, unit: str) -> None:
    # ListUnits includes not-found stubs kept by dependency/activation edges.
    # Its rows carry only primary names; independently inspect activation aliases.
    name = unit.removesuffix(".service")
    related = {f"{name}{suffix}" for suffix in ACTIVATION_SUFFIXES}
    for row in _manager_rows(runner, "ListUnits", "ssssssouso"):
        primary, following, path = row[0], row[5], row[6]
        if not isinstance(primary, str) or not primary or not isinstance(path, str):
            raise AppUnitError("invalid systemd unit listing")
        if primary in related or following in related or path == unit_object(unit):
            raise AppUnitError(
                "application or activation unit already known to the systemd manager"
            )
        if path != unit_object(primary):
            raise AppUnitError("systemd listing has an unexpected unit object path")
        if primary.endswith(ACTIVATION_SUFFIXES):
            names = properties(runner, path, "Unit", ("Names",))["Names"]
            if (
                not isinstance(names, list)
                or not all(type(alias) is str for alias in names)
                or primary not in names
            ):
                raise AppUnitError("invalid systemd unit alias evidence")
            if related.intersection(names):
                raise AppUnitError("application or activation alias known to the systemd manager")
    check_no_manager_job(runner, unit)


def _enrollment_property_types(expected: dict[str, object]) -> dict[str, str]:
    types = {bool: "b", int: "u", list: "as", str: "s"}
    return {key: types[type(value)] for key, value in expected.items() if key not in _PROP_TYPES}


def _matches(live: dict[str, object], expected: dict[str, object]) -> None:
    for key, value in expected.items():
        if type(live[key]) is not type(value) or live[key] != value:
            raise AppUnitError(f"unverified live application unit property: {key}")


def check_live(
    runner: Runner,
    name: str,
    logical: str,
    dropin: str | None,
    static: StaticService,
    major: int,
    *,
    prestart: bool = False,
) -> tuple[str, dict[str, object], int, str]:
    argv = static.argv
    unit = f"{name}.service"
    path = unit_object(unit)
    expected_unit: dict[str, object] = {
        "Id": unit,
        "Names": [unit],
        "LoadState": "loaded",
        "FragmentPath": logical,
        "Description": static.description or unit,
        "Transient": False,
        "NeedDaemonReload": False,
        "DropInPaths": [dropin] if dropin else [],
        "SourcePath": "",
        "DefaultDependencies": True,
        "ActiveState": "inactive" if prestart else "active",
        "SubState": "dead" if prestart else "running",
        "Job": [0, "/"],
        "Conflicts": ["shutdown.target"],
        **dict.fromkeys(_STOP_EDGES, []),
    }
    if major != 249:  # v249 does not export Upholds/UpheldBy.
        expected_unit.update(Upholds=[], UpheldBy=[])
    ordering = ("Before", "After") if prestart else ()
    live = properties(
        runner,
        path,
        "Unit",
        (
            *expected_unit,
            "UnitFileState",
            "InvocationID",
            "Requires",
            "Wants",
            "WantedBy",
            *ordering,
        ),
        types=(
            {**_enrollment_property_types(expected_unit), "UnitFileState": "s"}
            if prestart
            else None
        ),
    )
    _matches(live, expected_unit)
    job = live["Job"]
    if not isinstance(job, list) or type(job[0]) is not int:
        raise AppUnitError("live application job state is unverifiable")
    # These are direct, live edges, not a guarantee of future transaction isolation.
    dependencies = (
        (
            "Requires",
            {"sysinit.target", "system.slice", *_MOUNT_DEPS}
            if dropin
            else {"sysinit.target", "system.slice", "-.mount"},
        ),
        ("Wants", _MOUNT_DEPS if dropin else set()),
        ("WantedBy", set() if static.dedicated else {"multi-user.target"}),
    )
    if prestart:
        dependencies += (
            ("Before", {"shutdown.target"}),
            (
                "After",
                {
                    "basic.target",
                    "sysinit.target",
                    "system.slice",
                    "systemd-journald.socket",
                    "systemd-remount-fs.service",
                    "systemd-tmpfiles-setup.service",
                    *_MOUNT_DEPS,
                },
            ),
        )
    for key, allowed in dependencies:
        deps = live[key]
        if not isinstance(deps, list) or any(
            type(dep) is not str or dep not in allowed for dep in deps
        ):
            raise AppUnitError(f"unverified live application dependency: {key}")
    requires = live["Requires"]
    if not isinstance(requires, list) or "sysinit.target" not in requires:
        raise AppUnitError("required systemd default dependency evidence is missing")
    file_states = ("static",) if static.dedicated else ("enabled", "disabled", "static")
    if live["UnitFileState"] not in file_states:
        raise AppUnitError("unsupported live application unit file state")
    if prestart:
        if live["InvocationID"] != []:
            raise AppUnitError("inactive application unit already has an invocation ID")
        invocation = ""
    else:
        invocation = _invocation(live["InvocationID"])
    expected_service: dict[str, object] = {
        "Type": static.unit_type,
        "Restart": static.restart,
        "DynamicUser": False,
        "RemainAfterExit": False,
        "WorkingDirectory": "",
        "RootDirectory": "",
        "RootImage": "",
        **dict.fromkeys(_EMPTY_ARRAYS, []),
        "User": name if dropin or static.dedicated else "",
        "Group": name if dropin or static.dedicated else "",
        "StateDirectory": [name] if dropin else [],
        "NoNewPrivileges": bool(dropin),
        "PrivateTmp": bool(dropin),
        "ProtectSystem": "strict" if dropin else "no",
        "ProtectHome": "yes" if dropin else "no",
        "AmbientCapabilities": 0,
        "StateDirectoryMode": 0o750 if dropin else 0o755,
        "UMask": 0o027 if dropin else 0o022,
        "ControlPID": 0,
    }
    if dropin:
        expected_service["CapabilityBoundingSet"] = 0
    service_types = None
    if prestart:
        if major >= 257:
            expected_service["PrivateTmpEx"] = "connected"
        service_types = {
            **_enrollment_property_types(expected_service),
            **dict.fromkeys(
                (key for key in _EMPTY_ARRAYS if key.startswith("Exec")), "a(sasbttttuii)"
            ),
            "EnvironmentFiles": "a(sb)",
            "BindPaths": "a(ssbt)",
            "BindReadOnlyPaths": "a(ssbt)",
            "AmbientCapabilities": "t",
            "CapabilityBoundingSet": "t",
            "ExecStartEx": "a(sasasttttuii)",
        }
    service = properties(
        runner, path, "Service", (*expected_service, "ExecStartEx", "MainPID"), types=service_types
    )
    _matches(service, expected_service)
    pid = service["MainPID"]
    if type(pid) is not int or (pid != 0 if prestart else not 1 < pid < 2**31):
        raise AppUnitError("live application MainPID is unavailable")
    commands = service["ExecStartEx"]
    if (
        not isinstance(commands, list)
        or len(commands) != 1
        or not isinstance(commands[0], list)
        or len(commands[0]) != 10
        or commands[0][:3] != [argv[0], argv, []]
        or (prestart and any(type(value) is not int or value for value in commands[0][3:]))
    ):
        raise AppUnitError("live ExecStart differs from the supported static command")
    return path, live, pid, invocation


def _invocation(value: object) -> str:
    if (
        not isinstance(value, list)
        or len(value) != 16
        or any(type(byte) is not int or not 0 <= byte <= 255 for byte in value)
        or not any(value)
    ):
        raise AppUnitError("live application invocation ID is unverifiable")
    return bytes(value).hex()


def recheck_process(runner: Runner, path: str, live: dict[str, object], pid: int) -> None:
    final_unit = properties(runner, path, "Unit", tuple(live))
    _matches(final_unit, live)
    final_service = properties(runner, path, "Service", ("MainPID", "ControlPID"))
    _matches(final_service, {"MainPID": pid, "ControlPID": 0})
