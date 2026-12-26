"""Sandbox module: systemd hardening drop-ins for a fixed service whitelist."""

import re
import stat
from collections.abc import Sequence
from pathlib import Path
from typing import TypedDict

from lhm.core.backup import rollback_file
from lhm.core.confirm import confirm_once
from lhm.core.files import notify_file_change, remove_file, write_dropin
from lhm.core.report import Status, StepResult
from lhm.core.runner import CommandError, Runner

UNIT_DIR = Path("/etc/systemd/system")
UNIT_SUFFIX = ".service"
_PENDING_NAME = ".99-lhm-sandbox.pending"

# Fixed whitelist (DESIGN.md module row 5). Anything else is refused.
# NOTE: ssh.service is intentionally excluded — systemd unit sandboxing
# (NoNewPrivileges / ProtectSystem=strict / ProtectHome=read-only) is inherited
# by interactive SSH login shells and permanently breaks sudo and writes to
# /home and /etc, causing remote administrative lockout. OpenSSH provides its
# own privilege-separation sandbox.
WHITELIST: dict[str, tuple[tuple[str, str], ...]] = {
    # nginx uses ProtectSystem=full instead of strict: its master process reads
    # /etc/nginx and legitimately writes to /var/log/nginx and /var/lib/nginx,
    # which would require an ever-growing ReadWritePaths list under strict.
    # full (read-only /usr, /boot, /etc) is the conservative middle ground.
    "nginx": (
        ("NoNewPrivileges", "yes"),
        ("ProtectSystem", "full"),
        ("PrivateTmp", "yes"),
        ("ProtectKernelTunables", "yes"),
        ("ProtectKernelModules", "yes"),
        ("ProtectControlGroups", "yes"),
        ("RestrictSUIDSGID", "yes"),
        ("ReadWritePaths", "/var/log/nginx /var/lib/nginx"),
        ("RuntimeDirectory", "nginx"),
    ),
    "fail2ban": (
        ("NoNewPrivileges", "yes"),
        ("ProtectSystem", "full"),
        ("PrivateTmp", "yes"),
        ("ReadWritePaths", "/var/lib/fail2ban /var/log/fail2ban"),
    ),
}

ALLOWED = tuple(WHITELIST)


class SandboxError(ValueError):
    """Raised for a service outside the fixed whitelist."""


def check_whitelist(services: Sequence[str]) -> list[str]:
    """Return the requested services or raise ``SandboxError`` on the first stranger."""
    for service in services:
        if service not in WHITELIST:
            raise SandboxError(
                f"refusing sandbox for {service!r}: allowed services are " + ", ".join(ALLOWED)
            )
    return list(dict.fromkeys(services))


def unit_name(service: str) -> str:
    return f"{service}{UNIT_SUFFIX}"


def dropin_path(service: str) -> Path:
    return UNIT_DIR / f"{unit_name(service)}.d" / "99-lhm-sandbox.conf"


def pending_marker_path(service: str) -> Path:
    return UNIT_DIR / f"{unit_name(service)}.d" / _PENDING_NAME


def desired_dropin(service: str) -> str:
    lines = [
        f"# ===== lhm sandbox for {unit_name(service)} =====",
        "# Managed by lhm (/etc/systemd/system/<unit>.d/99-lhm-sandbox.conf).",
        "[Service]",
    ]
    lines.extend(f"{key}={value}" for key, value in WHITELIST[service])
    return "\n".join(lines) + "\n"


def _read_state(path: Path) -> tuple[str | None, str | None]:
    """Return ``(content, error)``; absent returns ``(None, None)``."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, f"{path} unreadable: {exc.strerror or exc}"
    if not stat.S_ISREG(info.st_mode):
        return None, f"{path} is not a regular file"
    try:
        return path.read_text(encoding="utf-8"), None
    except UnicodeDecodeError:
        return None, f"{path} is not valid UTF-8"
    except OSError as exc:
        return None, f"{path} unreadable: {exc.strerror or exc}"


def _marker_present(service: str) -> bool | None:
    text, err = _read_state(pending_marker_path(service))
    if err is not None:
        return None
    return text is not None


def _installed(runner: Runner, service: str) -> bool | None:
    """Return True if unit is loaded/masked, False if not-found, None on probe failure."""
    result = runner.run(
        ["systemctl", "show", "-p", "LoadState", "--value", unit_name(service)], check=False
    )
    if not result.ok:
        return None
    state = result.stdout.strip()
    if state in {"loaded", "masked"}:
        return True
    if state == "not-found":
        return False
    return None


def _needs_reload(runner: Runner, service: str) -> bool | None:
    """Return True if systemd reports NeedDaemonReload=yes, False for no, None if unknown."""
    result = runner.run(
        ["systemctl", "show", "-p", "NeedDaemonReload", "--value", unit_name(service)],
        check=False,
    )
    if not result.ok:
        return None
    value = result.stdout.strip().lower()
    if value == "yes":
        return True
    if value == "no":
        return False
    return None


_SCORE_RE = re.compile(r"Overall exposure level for .*?:\s*(.+)$")


def _exposure(runner: Runner, service: str) -> str:
    result = runner.run(["systemd-analyze", "security", unit_name(service)], check=False)
    if not result.ok:
        return "systemd-analyze security unavailable"
    for line in result.stdout.splitlines():
        match = _SCORE_RE.search(line.strip())
        if match:
            return match.group(1).strip()
    return "score unavailable"


def _rollback_all(
    runner: Runner,
    changes: dict[str, Path | None],
    restarted: set[str],
    failed_service: str | None = None,
    preexisting_markers: set[str] | None = None,
) -> str:
    """Restore every drop-in changed during this run and reload/restart affected units.

    Activation markers are cleared only after drop-in restore, recovery
    ``daemon-reload``, and any required recovery ``restart`` succeed.
    """
    notes: list[str] = []
    rolled_back: list[str] = []
    keep_markers = preexisting_markers or set()
    for svc, backup in changes.items():
        try:
            note = _rollback_dropin(svc, backup)
            rolled_back.append(svc)
            notes.append(f"{unit_name(svc)}: {note}" if len(changes) > 1 else note)
        except OSError as exc:
            notes.append(f"{unit_name(svc)}: rollback failed ({exc})")
    if rolled_back:
        reload_res = runner.run(["systemctl", "daemon-reload"], check=False)
        if not reload_res.ok:
            detail = f"recovery daemon-reload failed (rc={reload_res.returncode})"
            if reload_res.stderr.strip():
                detail += f": {reload_res.stderr.strip()}"
            notes.append(f"{detail}; activation markers retained")
            return "; ".join(notes)
        to_restart = {
            svc for svc in rolled_back if svc in restarted or svc == failed_service
        }
        for svc in rolled_back:
            if svc in to_restart:
                retry = runner.run(["systemctl", "restart", unit_name(svc)], check=False)
                if not retry.ok:
                    notes.append(
                        f"{unit_name(svc)}: recovery restart failed "
                        "(activation marker retained); inspect service from the console"
                    )
                    continue
            if svc not in keep_markers:
                try:
                    remove_file(pending_marker_path(svc), missing_ok=True)
                except OSError as exc:
                    notes.append(f"{unit_name(svc)}: failed to clear activation marker ({exc})")
    return "; ".join(notes) if notes else "no drop-in change to undo"


def apply_sandbox(runner: Runner, *, services: Sequence[str] = ()) -> list[StepResult]:
    requested = list(services) or list(ALLOWED)
    try:
        targets = check_whitelist(requested)
    except SandboxError as exc:
        return [StepResult("sandbox", Status.FAIL, str(exc))]

    present: dict[str, bool | None]
    if runner.dry_run:
        present = {service: True for service in targets}
    else:
        present = {service: _installed(runner, service) for service in targets}
        unverified = [unit_name(s) for s in targets if present[s] is None]
        if unverified:
            return [
                StepResult(
                    "sandbox",
                    Status.FAIL,
                    f"cannot determine unit LoadState for {', '.join(unverified)}",
                )
            ]
    usable = [service for service in targets if present[service] is True]
    missing = [service for service in targets if present[service] is False]

    pending_write: list[str] = []
    pending_activate: list[str] = []
    preexisting_markers: set[str] = set()
    for service in usable:
        content, err = _read_state(dropin_path(service))
        if err is not None:
            return [StepResult("sandbox", Status.FAIL, err)]
        marker = _marker_present(service)
        if marker is None:
            return [
                StepResult(
                    "sandbox",
                    Status.FAIL,
                    f"activation marker unreadable: {pending_marker_path(service)}",
                )
            ]
        if marker:
            preexisting_markers.add(service)
        needs_write = content != desired_dropin(service)
        reload_state = False if runner.dry_run else _needs_reload(runner, service)
        if reload_state is None:
            return [
                StepResult(
                    "sandbox",
                    Status.FAIL,
                    f"cannot determine NeedDaemonReload for {unit_name(service)}",
                )
            ]
        if needs_write:
            pending_write.append(service)
        if needs_write or marker or reload_state:
            pending_activate.append(service)

    for service in missing:
        print(f"lhm: warning: {unit_name(service)} not installed, skipping sandbox", flush=True)

    plan = ["Plan (sandbox):"]
    for service in targets:
        if present[service] is False:
            plan.append(f"  - skip {unit_name(service)}: unit not installed (warning)")
        elif service in pending_write:
            plan.append(f"  - write {dropin_path(service)} (backup existing file)")
        elif service in pending_activate:
            plan.append(f"  - {dropin_path(service)} already on disk (activation pending)")
        else:
            plan.append(f"  - {dropin_path(service)} already current (skip)")
    plan.append("  - systemctl daemon-reload")
    for service in usable:
        plan.append(f"  - systemctl restart {unit_name(service)}")
    plan.append("  - risk: a too-strict sandbox can break a service; check its logs on failure")

    if runner.dry_run:
        for line in plan:
            print(line)
        results = [
            StepResult(f"skip {unit_name(s)}", Status.SKIPPED, "unit not installed")
            for s in missing
        ]
        for service in usable:
            results.append(
                StepResult(
                    f"write {dropin_path(service)}",
                    Status.PLANNED if service in pending_write else Status.SKIPPED,
                    "" if service in pending_write else "already current",
                )
            )
        runner.run(["systemctl", "daemon-reload"])
        results.append(StepResult("daemon-reload", Status.PLANNED))
        for service in usable:
            runner.run(["systemctl", "restart", unit_name(service)])
            results.append(StepResult(f"restart {unit_name(service)}", Status.PLANNED))
        return results

    if not pending_activate:
        results = [
            StepResult(f"skip {unit_name(s)}", Status.SKIPPED, "unit not installed")
            for s in missing
        ]
        results.extend(
            StepResult(f"write {dropin_path(s)}", Status.SKIPPED, "already current") for s in usable
        )
        results.append(StepResult("daemon-reload", Status.SKIPPED, "no drop-in changed"))
        return [*results, *_verify_all(runner, usable)]

    if not confirm_once(plan):
        return [StepResult("sandbox", Status.ABORTED, "aborted; no changes made")]

    results = [
        StepResult(f"skip {unit_name(s)}", Status.SKIPPED, "unit not installed") for s in missing
    ]
    changes: dict[str, Path | None] = {}
    restarted: set[str] = set()
    try:
        for service in usable:
            if service in pending_write:
                write_dropin(pending_marker_path(service), "pending\n", mode=0o600)
                backups: list[Path] = []
                outcome = write_dropin(
                    dropin_path(service), desired_dropin(service), on_backup=backups.append
                )
                if outcome == "written":
                    changes[service] = backups[0] if backups else None
                results.append(
                    StepResult(
                        f"write {dropin_path(service)}",
                        Status.CHANGED if outcome == "written" else Status.SKIPPED,
                    )
                )
            else:
                if service in pending_activate:
                    write_dropin(pending_marker_path(service), "pending\n", mode=0o600)
                results.append(
                    StepResult(f"write {dropin_path(service)}", Status.SKIPPED, "already current")
                )
        reload_res = runner.run(["systemctl", "daemon-reload"], check=False)
        if not reload_res.ok:
            restored = _rollback_all(
                runner, changes, restarted, preexisting_markers=preexisting_markers
            )
            detail = f"daemon-reload failed (rc={reload_res.returncode})"
            if reload_res.stderr.strip():
                detail += f": {reload_res.stderr.strip()}"
            detail += f"; {restored}"
            results.append(StepResult("daemon-reload", Status.FAIL, detail))
            return results
        results.append(StepResult("daemon-reload", Status.CHANGED))
        for service in usable:
            if service not in pending_activate:
                results.append(
                    StepResult(f"restart {unit_name(service)}", Status.SKIPPED, "already active")
                )
                continue
            restart = runner.run(["systemctl", "restart", unit_name(service)], check=False)
            if not restart.ok:
                # A broken unit would leave the service down or leave other
                # unverified drop-ins behind: roll back every change from this run.
                restored = _rollback_all(
                    runner,
                    changes,
                    restarted,
                    failed_service=service,
                    preexisting_markers=preexisting_markers,
                )
                detail = f"restart failed (rc={restart.returncode})"
                if restart.stderr.strip():
                    detail += f": {restart.stderr.strip()}"
                detail += f"; {restored}"
                results.append(StepResult(f"restart {unit_name(service)}", Status.FAIL, detail))
                return results
            restarted.add(service)
            results.append(StepResult(f"restart {unit_name(service)}", Status.CHANGED))
        for service in restarted:
            remove_file(pending_marker_path(service), missing_ok=True)
    except (CommandError, OSError, ValueError) as exc:
        restored = (
            _rollback_all(runner, changes, restarted, preexisting_markers=preexisting_markers)
            if changes or restarted
            else ""
        )
        detail = f"{exc}; {restored}" if restored else str(exc)
        results.append(StepResult("sandbox", Status.FAIL, detail))
        for service in usable:
            if dropin_path(service).exists():
                print(f"lhm: rollback hint: lhm rollback {dropin_path(service)}", flush=True)
                break
        return results

    return [*results, *_verify_all(runner, usable)]


def _rollback_dropin(service: str, backup: Path | None) -> str:
    """Restore this run's backup of the drop-in, or delete a newly created one."""
    path = dropin_path(service)
    if backup is not None:
        rollback_file(path, backup=backup)
        return f"restored {backup.name}"
    if path.exists():
        try:
            old = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            old = None
        if not remove_file(path):
            return "drop-in removal suppressed"
        notify_file_change("deleted", path, old=old)
        return "removed the new drop-in"
    return "no drop-in to roll back"


def _verify_all(runner: Runner, services: Sequence[str]) -> list[StepResult]:
    steps: list[StepResult] = []
    for service in services:
        path = dropin_path(service)
        content, err = _read_state(path)
        if err is not None:
            steps.append(StepResult(f"verify {unit_name(service)}", Status.FAIL, err))
            continue
        if content is None:
            steps.append(StepResult(f"verify {unit_name(service)}", Status.FAIL, f"{path} missing"))
            continue
        if content != desired_dropin(service):
            steps.append(
                StepResult(f"verify {unit_name(service)}", Status.FAIL, f"{path} differs")
            )
            continue
        marker = _marker_present(service)
        reload_state = _needs_reload(runner, service)
        if marker is None:
            steps.append(
                StepResult(
                    f"verify {unit_name(service)}",
                    Status.FAIL,
                    f"activation marker unreadable: {pending_marker_path(service)}",
                )
            )
            continue
        if reload_state is None:
            steps.append(
                StepResult(
                    f"verify {unit_name(service)}",
                    Status.FAIL,
                    f"cannot determine NeedDaemonReload for {unit_name(service)}",
                )
            )
            continue
        if marker or reload_state:
            steps.append(
                StepResult(
                    f"verify {unit_name(service)}",
                    Status.FAIL,
                    "sandbox activation pending (daemon-reload/restart required)",
                )
            )
            continue
        steps.append(
            StepResult(
                f"verify {unit_name(service)}",
                Status.OK,
                f"exposure {_exposure(runner, service)}",
            )
        )
    return steps


class _ServiceState(TypedDict):
    unit: str
    dropin: str
    installed: bool | None
    current: bool | None
    activation_pending: bool | None


def inspect(runner: Runner | None = None) -> dict[str, _ServiceState]:
    """Read-only state used by ``check`` (whitelist and drop-in currency)."""
    result: dict[str, _ServiceState] = {}
    for service in ALLOWED:
        installed: bool | None = _installed(runner, service) if runner is not None else True
        content, err = _read_state(dropin_path(service))
        current: bool | None = None if err is not None else content == desired_dropin(service)
        marker = _marker_present(service)
        reload_needed = (
            _needs_reload(runner, service) if runner is not None and installed is True else False
        )
        pending: bool | None
        if marker is None or reload_needed is None:
            pending = None
        elif marker or reload_needed:
            pending = True
        else:
            pending = False
        result[service] = {
            "unit": unit_name(service),
            "dropin": str(dropin_path(service)),
            "installed": installed,
            "current": current,
            "activation_pending": pending,
        }
    return result


class SandboxModule:
    name = "sandbox"
    description = "systemd sandboxing drop-ins for a fixed service whitelist"
    implemented = True

    def apply(self, runner: Runner, *, services: Sequence[str] = ()) -> list[StepResult]:
        return apply_sandbox(runner, services=services)
