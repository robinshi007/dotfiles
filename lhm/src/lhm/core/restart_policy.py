"""Report stale services without submitting jobs.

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
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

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
_SCAN_TIMEOUT = 60.0
_BATCH_RECORD = re.compile(r"NEEDRESTART-([A-Z0-9]+): ([ -~]*)")
_BATCH_SERVICE = re.compile(r"(?:[A-Za-z0-9:_.@-]|\\x[0-9A-Fa-f]{2})+")
_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+)+[-+~.a-zA-Z0-9]*")

type _ProbeStatus = Literal["ok", "unknown", "unavailable", "permission-denied"]
type _KernelHint = Literal["unknown", "current", "abi-upgrade-pending", "version-upgrade-pending"]
type _RebootMarker = Literal["unknown", "permission-denied", "required", "not-required"]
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
