"""Report stale services and inspect restart candidates without submitting jobs.

The updates owner must pass NEEDRESTART_APT_ENV in the actual environment of
each mutating APT invocation under the policy (including bootstrap and
scheduled APT), after any env -i or privilege boundary. Noble's stock
99needrestart Post-Invoke calls apt-pinvoke with -m u, which defaults to
automatic service restarts even with a noninteractive frontend.
NEEDRESTART_SUSPEND bypasses the stock wrapper for that APT invocation on
Noble and Debian, not for unrelated APT runs or custom hooks. Package
maintainer scripts/triggers can still stop, start or restart services.
The owner must account for those separately and keep auto-reboot disabled.
Run this policy after successful APT completion, not from a dpkg hook.
"""

import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from lhm.core.maintenance import PolicyError, validate_service_name
from lhm.core.runner import Runner

NEEDRESTART_APT_ENV = ("NEEDRESTART_SUSPEND=1",)

_REBOOT_REQUIRED = Path("/run/reboot-required")
_ENV = ("/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C")
# Skip local executable Perl configuration, and explicitly avoid Noble's
# Ubuntu APT mode. Distro binaries, libraries and stock scan hooks are trusted.
_NEEDRESTART = (
    *_ENV,
    "/usr/sbin/needrestart",
    "-c",
    "/dev/null",
    "-b",
    "-r",
    "l",
    "-m",
    "a",
    "-k",
    "-l",
)
_SYSTEMCTL = (*_ENV, "/usr/bin/systemctl", "--system", "--no-ask-password", "--no-pager")
_UNIT_PROPERTIES = ("Id", "Names", "LoadState", "ActiveState", "SubState", "Result", "MainPID")
_DEPENDENCY_PROPERTIES = (
    "ConsistsOf",
    "BoundBy",
    "PropagatesStopTo",
    "StopPropagatedFrom",
    "Requires",
    "RequiredBy",
    "Requisite",
    "RequisiteOf",
    "Wants",
    "WantedBy",
    "BindsTo",
    "PartOf",
    "Conflicts",
    "ConflictedBy",
    "OnSuccess",
    "OnFailure",
    "Triggers",
    "TriggeredBy",
    "Upholds",
    "UpheldBy",
    "RequiresMountsFor",
)
_SCAN_TIMEOUT = 60.0
_UNIT_TIMEOUT = 5.0
_BATCH_RECORD = re.compile(r"NEEDRESTART-([A-Z0-9]+): ([ -~]*)")
_BATCH_SERVICE = re.compile(r"(?:[A-Za-z0-9:_.@-]|\\x[0-9A-Fa-f]{2})+")
_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+)+[-+~.a-zA-Z0-9]*")

type _ProbeStatus = Literal["ok", "unknown", "unavailable", "permission-denied"]
type _KernelHint = Literal["unknown", "current", "abi-upgrade-pending", "version-upgrade-pending"]
type _RebootMarker = Literal["unknown", "permission-denied", "required", "not-required"]
type _Outcome = Literal[
    "not-running",
    "not-canonical",
    "unsafe-alias",
    "probe-failed",
    "permission-denied",
    "window-closed",
    "dependency-effects",
    "dependency-unknown",
    "scope-unverified",
]

_KERNEL_HINTS: dict[str, _KernelHint] = {
    "1": "current",
    "2": "abi-upgrade-pending",
    "3": "version-upgrade-pending",
}


@dataclass(frozen=True)
class RestartReport:
    """None means no usable service observation; () means no SVC records observed.

    Needrestart batch mode has no end marker. Even a usable report is not
    proof against truncation at a record boundary.
    """

    scan_status: _ProbeStatus
    stale_services: tuple[str, ...] | None
    kernel_hint: _KernelHint
    reboot_required: _RebootMarker


@dataclass(frozen=True)
class RestartAction:
    unit: str
    outcome: _Outcome


@dataclass(frozen=True)
class RestartResult:
    report: RestartReport
    actions: tuple[RestartAction, ...]


def _run(runner: Runner, argv: tuple[str, ...], timeout: float) -> tuple[_ProbeStatus, str]:
    try:
        result = runner.run(argv, timeout=timeout, check=False, preserve_newlines=True)
    except PermissionError:
        return "permission-denied", ""
    except (OSError, UnicodeError):
        return "unknown", ""
    stderr = result.stderr.strip().lower()
    if any(
        message in stderr
        for message in (
            "permission denied",
            "operation not permitted",
            "access denied",
            "authentication is required",
        )
    ):
        return "permission-denied", ""
    if result.returncode == 127:
        return "unavailable", ""
    if not result.ok or stderr:
        return "unknown", ""
    return "ok", result.stdout


def _parse_batch(stdout: str) -> tuple[tuple[str, ...], _KernelHint] | None:
    if not stdout.endswith("\n"):
        return None
    lines = iter(stdout[:-1].split("\n"))
    version = _BATCH_RECORD.fullmatch(next(lines))
    if not version or version[1] != "VER" or not _VERSION.fullmatch(version[2]):
        return None
    services: set[str] = set()
    kernel = None
    other_evidence = False
    for line in lines:
        record = _BATCH_RECORD.fullmatch(line)
        if not record or record[1] == "VER":
            return None
        field, value = record.groups()
        if field == "SVC":
            if not _BATCH_SERVICE.fullmatch(value):
                return None
            services.add(value)
        elif field == "KSTA":
            if kernel is not None or not re.fullmatch(r"[0-9]+", value):
                return None
            kernel = value
        elif field in {"CONT", "SESS"}:
            if not value.strip():
                return None
            other_evidence = True
    # A quiet scan with skipped kernel checks can emit only the version, which
    # is indistinguishable from an early cutoff. Report unknown, not zero stale.
    if not services and kernel is None and not other_evidence:
        return None
    hint = _KERNEL_HINTS.get(kernel, "unknown") if kernel is not None else "unknown"
    return tuple(sorted(services)), hint


def _reboot_marker() -> _RebootMarker:
    try:
        info = _REBOOT_REQUIRED.lstat()
    except FileNotFoundError:
        return "not-required"
    except PermissionError:
        return "permission-denied"
    except OSError:
        return "unknown"
    return "required" if stat.S_ISREG(info.st_mode) else "unknown"


def collect_restart_report(runner: Runner) -> RestartReport:
    """Read local observations independently; an unprivileged scan is incomplete."""
    reboot = _reboot_marker()
    if os.geteuid() != 0:
        return RestartReport("permission-denied", None, "unknown", reboot)
    status, stdout = _run(runner, _NEEDRESTART, _SCAN_TIMEOUT)
    if status != "ok":
        return RestartReport(status, None, "unknown", reboot)
    batch = _parse_batch(stdout)
    if batch is None:
        return RestartReport("unknown", None, "unknown", reboot)
    stale, hint = batch
    return RestartReport("ok", stale, hint, reboot)


def _inspect_candidate(runner: Runner, unit: str) -> _Outcome:
    fields = (*_UNIT_PROPERTIES, *_DEPENDENCY_PROPERTIES)
    status, stdout = _run(
        runner,
        (*_SYSTEMCTL, "show", "--all", f"--property={','.join(fields)}", "--", unit),
        _UNIT_TIMEOUT,
    )
    if status == "permission-denied":
        return status
    if status != "ok":
        return "probe-failed"
    props: dict[str, str] = {}
    for line in stdout.rstrip("\n").split("\n"):
        key, sep, value = line.partition("=")
        if not sep or key not in fields or key in props:
            return "probe-failed"
        props[key] = value
    if not all(props.get(field) for field in _UNIT_PROPERTIES) or not re.fullmatch(
        r"[0-9]+", props["MainPID"]
    ):
        return "probe-failed"
    names = set(props["Names"].split())
    try:
        for name in (*names, props["Id"]):
            validate_service_name(name)
    except PolicyError:
        return "unsafe-alias"
    if props["Id"] != unit or names != {unit}:
        return "not-canonical"
    if not (
        props["LoadState"] == "loaded"
        and props["ActiveState"] == "active"
        and props["SubState"] == "running"
        and props["Result"] == "success"
        and props["MainPID"].strip("0")
    ):
        return "not-running"
    if any(props.get(field) for field in _DEPENDENCY_PROPERTIES):
        return "dependency-effects"
    if not all(field in props for field in _DEPENDENCY_PROPERTIES):
        return "dependency-unknown"
    # Even an explicitly empty snapshot cannot prove what the manager will
    # enqueue at submission time or constrain service commands.
    return "scope-unverified"


def apply_restart_policy(
    runner: Runner,
    *,
    restart_services: tuple[str, ...] = (),
    window_open: Callable[[], bool] | None = None,
) -> RestartResult:
    """Report why configured stale units cannot be restarted with a proven scope."""
    allowed = frozenset(validate_service_name(unit) for unit in restart_services)
    report = collect_restart_report(runner)
    actions: list[RestartAction] = []
    if not allowed or report.scan_status != "ok" or not report.stale_services:
        return RestartResult(report, ())
    for unit in report.stale_services:
        if unit not in allowed:
            continue
        outcome = _inspect_candidate(runner, unit)
        if outcome == "scope-unverified" and (window_open is None or window_open() is not True):
            outcome = "window-closed"
        actions.append(RestartAction(unit, outcome))
        if outcome in {"probe-failed", "permission-denied", "window-closed"}:
            break
    return RestartResult(report, tuple(actions))
