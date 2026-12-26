"""Audit module: auditd, /etc/audit/rules.d/99-lhm.rules and augenrules."""

import platform
import shlex
import stat
from dataclasses import dataclass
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

_X86_MACHINES = frozenset({"x86_64", "amd64", "i386", "i686"})
_ARCH_ALIASES: dict[str, str] = {
    "b64": "b64",
    "x86_64": "b64",
    "c000003e": "b64",
    "0xc000003e": "b64",
    "aarch64": "b64",
    "c00000b7": "b64",
    "0xc00000b7": "b64",
    "b32": "b32",
    "i386": "b32",
    "i686": "b32",
    "40000003": "b32",
    "0x40000003": "b32",
    "40000028": "b32",
    "0x40000028": "b32",
}
_CONTROL_FLAGS = frozenset({"-D", "-b", "-f", "-e", "-r", "--backlog_wait_time"})


@dataclass(frozen=True)
class _WatchRule:
    path: str
    perms: frozenset[str]
    key: str | None


@dataclass(frozen=True)
class _SyscallRule:
    action_list: frozenset[str]
    arch: str | None
    syscall: str
    filters: frozenset[str]
    key: str | None


AuditRule = _WatchRule | _SyscallRule


def _norm_watch_path(raw: str) -> str:
    path = raw.rstrip("/") or "/"
    if path == "/var/run":
        return "/run"
    if path.startswith("/var/run/"):
        return "/run/" + path[len("/var/run/") :]
    return path


def _norm_arch(raw: str) -> str:
    return _ARCH_ALIASES.get(raw.lower(), raw.lower())


def _norm_filter(expr: str) -> str:
    compact = expr.replace(" ", "")
    if compact in {"auid!=-1", "auid!=4294967295", "auid!=unset"}:
        return "auid!=unset"
    return compact


def _parse_audit_line(line: str) -> list[AuditRule] | None:
    """Parse one ``auditctl -l`` or rules-file line into normalized rules.

    Returns ``[]`` for comments/blank lines/control directives (when allowed by
    caller), a non-empty list of normalized rules for valid ``-w``/``-a`` lines,
    or ``None`` if the line is malformed or uses an unsupported output format.
    """
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return []
    try:
        tokens = shlex.split(stripped)
    except ValueError:
        return None
    if not tokens:
        return []
    if tokens[0] in _CONTROL_FLAGS:
        return []
    if tokens[0] == "-w":
        path: str | None = None
        perms: frozenset[str] | None = None
        key: str | None = None
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            if tok == "-w" and i + 1 < len(tokens):
                path = _norm_watch_path(tokens[i + 1])
                i += 2
            elif tok == "-p" and i + 1 < len(tokens):
                raw_p = tokens[i + 1]
                if not raw_p or any(c not in "rwxa" for c in raw_p):
                    return None
                perms = frozenset(raw_p)
                i += 2
            elif tok == "-k" and i + 1 < len(tokens):
                key = tokens[i + 1]
                i += 2
            elif tok == "-F" and i + 1 < len(tokens) and tokens[i + 1].startswith("key="):
                key = tokens[i + 1][4:]
                i += 2
            else:
                return None
        if path is None or perms is None:
            return None
        return [_WatchRule(path=path, perms=perms, key=key)]
    if tokens[0] == "-a":
        if len(tokens) < 2 or "," not in tokens[1]:
            return None
        action_list = frozenset(part.strip() for part in tokens[1].split(",") if part.strip())
        if len(action_list) != 2:
            return None
        arch: str | None = None
        key = None
        syscalls: list[str] = []
        other_filters: set[str] = set()
        all_filters: set[str] = set()
        watch_path: str | None = None
        watch_path_count = 0
        watch_perms: frozenset[str] | None = None
        watch_perm_count = 0
        i = 2
        while i < len(tokens):
            tok = tokens[i]
            if tok == "-S" and i + 1 < len(tokens):
                syscalls.extend(s.strip() for s in tokens[i + 1].split(",") if s.strip())
                i += 2
            elif tok == "-k" and i + 1 < len(tokens):
                key = tokens[i + 1]
                i += 2
            elif tok == "-F" and i + 1 < len(tokens):
                expr = tokens[i + 1]
                if expr.startswith("arch="):
                    if arch is not None:
                        return None
                    arch = _norm_arch(expr[5:])
                elif expr.startswith("key="):
                    key = expr[4:]
                elif expr.startswith(("path=", "dir=")):
                    kind, raw_path = expr.split("=", 1)
                    norm_path = _norm_watch_path(raw_path)
                    watch_path = norm_path
                    watch_path_count += 1
                    all_filters.add(f"{kind}={norm_path}")
                elif expr.startswith("perm="):
                    raw_p = expr[5:]
                    if not raw_p or any(c not in "rwxa" for c in raw_p):
                        return None
                    watch_perms = frozenset(raw_p)
                    watch_perm_count += 1
                    all_filters.add(f"perm={''.join(sorted(watch_perms))}")
                else:
                    norm_expr = _norm_filter(expr)
                    other_filters.add(norm_expr)
                    all_filters.add(norm_expr)
                i += 2
            else:
                return None
        # Audit 4.x prints watch rules as `-a always,exit -S all -F path=/dir=... -F perm=...`
        # without arch or extra filters. Any arch/filter restriction changes semantics and must
        # stay a _SyscallRule with all filters preserved.
        if (
            action_list == frozenset({"always", "exit"})
            and arch is None
            and watch_path is not None
            and watch_perms is not None
            and watch_path_count == 1
            and watch_perm_count == 1
            and not other_filters
            and (not syscalls or syscalls == ["all"])
        ):
            return [_WatchRule(path=watch_path, perms=watch_perms, key=key)]
        if not syscalls:
            if all_filters or arch is not None:
                return [
                    _SyscallRule(
                        action_list=action_list,
                        arch=arch,
                        syscall="all",
                        filters=frozenset(all_filters),
                        key=key,
                    )
                ]
            return None
        return [
            _SyscallRule(
                action_list=action_list,
                arch=arch,
                syscall=sc,
                filters=frozenset(all_filters),
                key=key,
            )
            for sc in syscalls
        ]
    return None


def parse_audit_rules_ordered(
    text: str, *, allow_control: bool = False
) -> list[AuditRule] | None:
    """Parse ``auditctl -l`` output or a rules file into ordered normalized rules.

    Returns ``None`` if any non-empty line is malformed or unsupported.
    """
    rules: list[AuditRule] = []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not allow_control:
            try:
                head = shlex.split(stripped)[0]
            except (ValueError, IndexError):
                return None
            if head in _CONTROL_FLAGS:
                return None
        parsed = _parse_audit_line(stripped)
        if parsed is None:
            return None
        rules.extend(parsed)
    return rules


def parse_audit_rules(text: str, *, allow_control: bool = False) -> set[AuditRule] | None:
    """Parse ``auditctl -l`` output or a rules file into normalized rules.

    Returns ``None`` if any non-empty line is malformed or unsupported.
    """
    ordered = parse_audit_rules_ordered(text, allow_control=allow_control)
    return set(ordered) if ordered is not None else None


def required_rules(*, machine: str | None = None) -> set[AuditRule]:
    """Normalized rules from ``desired_rules()`` required on ``machine``.

    Every watch rule in ``audit-rules.tmpl`` is required. The ``arch=b32``
    syscall rule is required on x86/x86_64 hosts and optional on non-x86
    architectures (e.g. pure 64-bit aarch64 kernels without 32-bit compat).
    """
    parsed = parse_audit_rules(desired_rules(), allow_control=True)
    if parsed is None:
        raise ValueError("audit-rules.tmpl contains an unparseable rule")
    host_arch = (machine if machine is not None else platform.machine()).lower()
    if host_arch in _X86_MACHINES:
        return parsed
    return {
        rule
        for rule in parsed
        if not (isinstance(rule, _SyscallRule) and rule.arch == "b32")
    }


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


def live_rules_match_text(out: str, *, machine: str | None = None) -> bool | None:
    """Compare raw ``auditctl -l`` stdout against required normalized rules.

    Returns ``True`` only when every required rule is present AND no ``never``
    exclusion rule can short-circuit or suppress it. Returns ``None`` when
    parsing fails or an exclusion rule prevents proving coverage.
    """
    stripped = out.strip()
    if not stripped:
        return None
    if stripped == "No rules" or "No rules" in stripped.splitlines():
        return False
    ordered_live = parse_audit_rules_ordered(stripped, allow_control=False)
    if ordered_live is None:
        return None
    expected = required_rules(machine=machine)
    first_index: dict[AuditRule, int] = {}
    for idx, rule in enumerate(ordered_live):
        if rule not in first_index:
            first_index[rule] = idx
    if not expected.issubset(first_index):
        return False
    last_required_idx = max(first_index[rule] for rule in expected)
    for idx, rule in enumerate(ordered_live):
        if not isinstance(rule, _SyscallRule) or "never" not in rule.action_list:
            continue
        if "task" in rule.action_list or "exclude" in rule.action_list:
            return None
        if "exit" in rule.action_list and idx < last_required_idx:
            return None
    return True


def _live_rules_match(runner: Runner) -> bool | None:
    """Check whether live kernel rules from ``auditctl -l`` include all required rules."""
    result = runner.run(["auditctl", "-l"], timeout=15.0, check=False)
    if not result.ok:
        return None
    return live_rules_match_text(result.stdout)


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
