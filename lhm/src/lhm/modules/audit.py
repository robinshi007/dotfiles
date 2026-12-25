"""Audit module: auditd, /etc/audit/rules.d/99-lhm.rules and augenrules."""

import stat
from pathlib import Path
from typing import TypedDict

from lhm.core.checks import probe_service
from lhm.core.confirm import confirm_once
from lhm.core.distro import AptBackend, DistroError
from lhm.core.files import render_template, write_dropin
from lhm.core.report import Status, StepResult
from lhm.core.runner import CommandError, Runner

PACKAGE = "auditd"
TEMPLATE = "audit-rules.tmpl"
RULES_DROPIN = Path("/etc/audit/rules.d/99-lhm.rules")
LOAD_TIMEOUT = 120.0
REQUIRED_LIVE_MARKERS = (
    "/etc/passwd",
    "identity",
    "scope",
    "sshd",
    "auditconfig",
    "modules",
    "root-cmd",
)


def desired_rules() -> str:
    return render_template(TEMPLATE)


def _read_rules_state() -> tuple[str | None, str | None]:
    """Return ``(content, error)``; absent returns ``(None, None)``."""
    try:
        info = RULES_DROPIN.lstat()
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, f"{RULES_DROPIN} unreadable: {exc.strerror or exc}"
    if not stat.S_ISREG(info.st_mode):
        return None, f"{RULES_DROPIN} is not a regular file"
    try:
        return RULES_DROPIN.read_text(encoding="utf-8"), None
    except UnicodeDecodeError:
        return None, f"{RULES_DROPIN} is not valid UTF-8"
    except OSError as exc:
        return None, f"{RULES_DROPIN} unreadable: {exc.strerror or exc}"


def _read_rules() -> str | None:
    content, _ = _read_rules_state()
    return content


def _auditctl_status(runner: Runner) -> tuple[bool | None, str]:
    """Return ``(immutable, raw_status)`` from ``auditctl -s``.

    ``True`` means ``enabled 2`` (immutable), ``False`` means ``enabled 0`` or
    ``enabled 1``, and ``None`` means status evidence is unavailable.
    """
    result = runner.run(["auditctl", "-s"], timeout=15.0, check=False)
    if not result.ok:
        return None, ""
    raw = result.stdout.strip()
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == "enabled":
            if fields[-1] == "2":
                return True, raw
            if fields[-1] in {"0", "1"}:
                return False, raw
            return None, raw
    return None, raw


def _rules_immutable(runner: Runner) -> bool | None:
    """Tri-state immutability check: True for enabled 2, False for 0/1, None if unverified."""
    immutable, _ = _auditctl_status(runner)
    return immutable


def _live_rules_match(runner: Runner) -> bool | None:
    """Check whether live kernel rules from ``auditctl -l`` include lhm's managed rules."""
    result = runner.run(["auditctl", "-l"], timeout=15.0, check=False)
    if not result.ok:
        return None
    out = result.stdout.strip()
    if not out:
        return None
    if out == "No rules" or "No rules" in out.splitlines():
        return False
    return all(marker in out for marker in REQUIRED_LIVE_MARKERS)


def _verify(runner: Runner) -> StepResult:
    check = runner.run(["augenrules", "--check"], timeout=LOAD_TIMEOUT, check=False)
    if not check.ok:
        detail = f"augenrules --check rc={check.returncode}"
        if check.stderr.strip():
            detail += f": {check.stderr.strip()}"
        return StepResult("verify", Status.FAIL, detail)
    immutable = _rules_immutable(runner)
    live_match = _live_rules_match(runner)
    problems: list[str] = []
    if immutable is False:
        problems.append("kernel audit rules are not immutable (enabled != 2)")
    elif immutable is None:
        problems.append("kernel audit immutability unverifiable (auditctl -s)")
    if live_match is False:
        problems.append("live kernel audit rules do not match 99-lhm.rules")
    elif live_match is None:
        problems.append("live kernel audit rules unverifiable (auditctl -l)")
    if problems:
        return StepResult("verify", Status.FAIL, "; ".join(problems))
    return StepResult(
        "verify",
        Status.OK,
        "augenrules --check passed; live kernel rules match and are immutable (-e 2)",
    )


def apply_audit(runner: Runner) -> list[StepResult]:
    backend = AptBackend(runner)
    try:
        installed = False if runner.dry_run else backend.pkg_installed(PACKAGE)
    except DistroError as exc:
        return [StepResult("audit", Status.FAIL, str(exc))]

    desired = desired_rules()
    rules_text, rules_err = _read_rules_state()
    if rules_err is not None:
        return [StepResult("audit", Status.FAIL, rules_err)]
    file_needed = rules_text != desired
    if runner.dry_run:
        active = False
        enabled = False
        immutable: bool | None = None
        live_match: bool | None = None
    else:
        service_state = probe_service(runner, PACKAGE)
        active = service_state.active is True
        enabled = service_state.enabled is True
        immutable = _rules_immutable(runner)
        live_match = _live_rules_match(runner)

    # The rules end with `-e 2` (immutable). Skip loading ONLY when the on-disk
    # drop-in is current, auditd is active, AND live kernel evidence confirms
    # both `-e 2` and matching rules.
    skip_load = not file_needed and active and immutable is True and live_match is True
    locked_mismatch = immutable is True and (file_needed or live_match is not True)

    plan = ["Plan (audit):"]
    plan.append(f"  - install {PACKAGE}" if not installed else f"  - {PACKAGE} already installed")
    plan.append(
        f"  - write {RULES_DROPIN} (backup existing file)"
        if file_needed
        else f"  - {RULES_DROPIN} already current (skip write)"
    )
    if skip_load:
        plan.append("  - skip augenrules --load: live kernel rules already match and immutable")
    elif locked_mismatch:
        plan.append(
            "  - WARNING: kernel audit rules are already immutable (-e 2) with mismatched "
            "live rules; manual recovery or reboot is required before rules can take effect"
        )
    else:
        plan.append("  - augenrules --load")
    plan.append(f"  - systemctl enable --now {PACKAGE}")
    plan.append("  - verify: augenrules --check + auditctl -l + auditctl -s (enabled 2)")

    if runner.dry_run:
        for line in plan:
            print(line)
        results: list[StepResult] = []
        if not installed:
            backend.install([PACKAGE])
            results.append(StepResult(f"install {PACKAGE}", Status.PLANNED))
        results.append(
            StepResult(
                f"write {RULES_DROPIN}",
                Status.PLANNED if file_needed else Status.SKIPPED,
                "" if file_needed else "already current",
            )
        )
        if not skip_load:
            runner.run(["augenrules", "--load"], timeout=LOAD_TIMEOUT)
        results.append(
            StepResult(
                "augenrules --load",
                Status.SKIPPED if skip_load else Status.PLANNED,
                "already loaded (immutable, -e 2)" if skip_load else "",
            )
        )
        runner.run(["systemctl", "enable", "--now", PACKAGE])
        results.append(StepResult(f"enable --now {PACKAGE}", Status.PLANNED))
        return results

    if locked_mismatch and not file_needed:
        return [
            StepResult(
                "augenrules --load",
                Status.FAIL,
                "kernel audit rules are locked immutable (-e 2) but live rules do not match "
                "99-lhm.rules; reboot or recover manually to load the rules",
            )
        ]

    if not file_needed and installed and active and enabled and skip_load:
        return [
            StepResult(f"install {PACKAGE}", Status.SKIPPED, "installed"),
            StepResult(f"write {RULES_DROPIN}", Status.SKIPPED, "already current"),
            StepResult("augenrules --load", Status.SKIPPED, "already loaded (immutable, -e 2)"),
            StepResult(f"enable --now {PACKAGE}", Status.SKIPPED, "already enabled and active"),
            _verify(runner),
        ]

    if not confirm_once(plan):
        return [StepResult("audit", Status.ABORTED, "aborted; no changes made")]

    results = []
    try:
        if installed:
            results.append(StepResult(f"install {PACKAGE}", Status.SKIPPED, "installed"))
        else:
            backend.install([PACKAGE])
            results.append(StepResult(f"install {PACKAGE}", Status.CHANGED))
        if file_needed:
            outcome = write_dropin(RULES_DROPIN, desired)
            results.append(
                StepResult(
                    f"write {RULES_DROPIN}",
                    Status.CHANGED if outcome == "written" else Status.SKIPPED,
                )
            )
        else:
            results.append(StepResult(f"write {RULES_DROPIN}", Status.SKIPPED, "already current"))
        if skip_load:
            results.append(
                StepResult("augenrules --load", Status.SKIPPED, "already loaded (immutable, -e 2)")
            )
        elif locked_mismatch:
            results.append(
                StepResult(
                    "augenrules --load",
                    Status.FAIL,
                    "kernel audit rules are locked immutable (-e 2); "
                    "reboot or recover manually to load updated 99-lhm.rules",
                )
            )
            return results
        else:
            load = runner.run(["augenrules", "--load"], timeout=LOAD_TIMEOUT, check=False)
            if load.ok:
                results.append(StepResult("augenrules --load", Status.CHANGED))
            elif (
                not file_needed
                and _rules_immutable(runner) is True
                and _live_rules_match(runner) is True
            ):
                # Identical file, kernel confirms `-e 2` AND live rules match.
                results.append(
                    StepResult(
                        "augenrules --load",
                        Status.OK,
                        f"warning: rc={load.returncode} "
                        "(matching rules already loaded immutable)",
                    )
                )
            else:
                detail = f"rc={load.returncode}"
                if _rules_immutable(runner) is True:
                    detail += (
                        " (kernel audit rules are immutable -e 2 with mismatched live rules; "
                        "reboot or recover manually)"
                    )
                elif not file_needed:
                    detail += " (immutability not confirmed by auditctl -s enabled=2)"
                if load.stderr.strip():
                    detail += f": {load.stderr.strip()}"
                results.append(StepResult("augenrules --load", Status.FAIL, detail))
                print(f"lhm: rollback hint: lhm rollback {RULES_DROPIN}", flush=True)
                return results
        runner.run(["systemctl", "enable", "--now", PACKAGE])
        results.append(StepResult(f"enable --now {PACKAGE}", Status.CHANGED))
    except (CommandError, OSError) as exc:
        results.append(StepResult("audit", Status.FAIL, str(exc)))
        print(f"lhm: rollback hint: lhm rollback {RULES_DROPIN}", flush=True)
        return results

    results.append(_verify(runner))
    return results


class _Inspection(TypedDict):
    package: str
    installed: bool | None
    active: bool | None
    rules: str
    rules_current: bool | None
    immutable: bool | None
    live_rules_match: bool | None
    auditctl_status: str


def inspect(runner: Runner, *, probe_package: bool = True) -> _Inspection:
    """Read-only state used by ``query audit`` and ``check``."""
    try:
        installed = AptBackend(runner).pkg_installed(PACKAGE) if probe_package else None
    except DistroError:
        installed = None
    state = probe_service(runner, PACKAGE)
    rules_text, rules_err = _read_rules_state()
    rules_current: bool | None = None if rules_err is not None else rules_text == desired_rules()
    immutable, raw_status = _auditctl_status(runner)
    live_match = _live_rules_match(runner)
    return {
        "package": PACKAGE,
        "installed": installed,
        "active": state.active,
        "rules": str(RULES_DROPIN),
        "rules_current": rules_current,
        "immutable": immutable,
        "live_rules_match": live_match,
        "auditctl_status": raw_status,
    }


class AuditModule:
    name = "audit"
    description = "auditd rules drop-in and augenrules check"
    implemented = True

    def apply(self, runner: Runner, **options: object) -> list[StepResult]:
        return apply_audit(runner)
