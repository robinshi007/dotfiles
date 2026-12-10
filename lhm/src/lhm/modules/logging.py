"""Logging module: persistent journald and logrotate for the audit log."""

import re
from collections.abc import Sequence
from pathlib import Path
from stat import S_ISREG
from typing import Literal, TypedDict

from lhm.core.confirm import confirm_once
from lhm.core.files import ensure_dir, locked_target, remove_file, render_template, write_dropin
from lhm.core.mutations import mutations_allowed
from lhm.core.report import RowColor, Status, StepResult
from lhm.core.runner import CommandError, Runner

JOURNALD_TEMPLATE = "journald.conf.tmpl"
SERVER_TEMPLATE = "journald-server.conf.tmpl"
LOGROTATE_TEMPLATE = "logrotate-audit.tmpl"
JOURNALD_DROPIN = Path("/etc/systemd/journald.conf.d/99-lhm.conf")
LOGROTATE_CONF = Path("/etc/logrotate.d/lhm-audit")
JOURNAL_DIR = Path("/var/log/journal")
RUNTIME_JOURNAL_DIR = Path("/run/log/journal")
PROC_DIR = Path("/proc")

Profile = Literal["default", "server"]
LiveStorage = Literal["persistent", "runtime"]

_RESTART = ("systemctl", "restart", "systemd-journald")
_FLUSH = ("journalctl", "--flush")
_ACTIVATION_STEPS = ((_RESTART, "restart systemd-journald"), (_FLUSH, "flush journal"))
_CAT_CONFIG = ("systemd-analyze", "--no-pager", "cat-config", "systemd/journald.conf")
_MAIN_PID = ("systemctl", "show", "--property=MainPID", "--value", "systemd-journald.service")
_DISK_USAGE = ("env", "LC_ALL=C", "journalctl", "--no-pager", "--quiet", "--disk-usage")
_LIMITS = ("SystemMaxUse", "SystemKeepFree", "MaxRetentionSec")
_POLICY_KEYS = ("Storage", "Compress", "RateLimitIntervalSec", "RateLimitBurst", *_LIMITS)
_CONFIG_HEADER = re.compile(r"# /\S*/(?:journald\.conf|journald\.conf\.d/[^/]+\.conf)")
_DURATION_PART = re.compile(r"[ \t]*(\+?[0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:[ \t]*([A-Za-zµμ]+))?")
_USEC_INFINITY = (1 << 64) - 1
_TIME_UNITS_US = {
    unit: multiplier
    for units, multiplier in (
        ("us usec μs µs", 1),
        ("ms msec", 1000),
        ("s sec second seconds", 1_000_000),
        ("m min minute minutes", 60_000_000),
        ("h hr hour hours", 3_600_000_000),
        ("d day days", 86_400_000_000),
        ("w week weeks", 604_800_000_000),
        ("M month months", 2_629_800_000_000),
        ("y year years", 31_557_600_000_000),
    )
    for unit in units.split()
}


class LoggingState(TypedDict):
    journald_dropin: str
    journald_current: bool | None
    profile: Profile | None
    activation_pending: bool | None
    merged_config: dict[str, str] | None
    merged_current: bool | None
    limits: dict[str, str | None]
    limits_scope: str
    live_storage: LiveStorage | None
    journal_persistent: bool | None
    disk_usage: str | None
    disk_usage_scope: str
    logrotate: str
    logrotate_current: bool | None


def desired_journald(profile: Literal["server"] | None = None) -> str:
    template = SERVER_TEMPLATE if profile == "server" else JOURNALD_TEMPLATE
    return render_template(template)


def desired_logrotate() -> str:
    return render_template(LOGROTATE_TEMPLATE)


def _read(path: Path) -> str | None:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return None
    if not S_ISREG(mode):
        raise OSError(f"refusing non-regular configuration file: {path}")
    content = path.read_text(encoding="utf-8")
    if "\0" in content:
        raise ValueError(f"configuration file contains NUL: {path}")
    return content


def _pending_path() -> Path:
    return JOURNALD_DROPIN.with_name(f".{JOURNALD_DROPIN.name}.pending")


def _read_pending() -> Profile | None:
    path = _pending_path()
    try:
        content = _read(path)
    except (OSError, ValueError) as exc:
        raise OSError(f"cannot read journald activation marker {path}: {exc}") from exc
    if content is None:
        return None
    if content == "default\n":
        return "default"
    if content in {"server\n", "small-server\n"}:  # The former name can remain on disk.
        return "server"
    raise OSError(f"malformed journald activation marker {path}; inspect it before retrying")


def _retry_command(profile: Profile) -> str:
    return "lhm apply logging" + (" --profile server" if profile == "server" else "")


def _installed_profile(content: str | None) -> Profile | None:
    # The server template renders the same bytes as before the rename.
    if content == desired_journald("server"):
        return "server"
    if content == desired_journald():
        return "default"
    return None


def _pending_recovery(pending: Profile, installed: Profile | None) -> str:
    retry = f"retry `{_retry_command(pending)}`"
    if pending == "default" and installed == "server":
        return (
            "pending default activation conflicts with installed server profile; "
            f"review and preserve a copy of {JOURNALD_DROPIN}. If the recorded default is still "
            f"intended, manually restore the exact default from the installed {JOURNALD_TEMPLATE}, "
            f"leave {_pending_path()} intact, then {retry}"
        )
    return f"journald activation pending; {retry}"


def _read_journald() -> str | None:
    journal = _read(JOURNALD_DROPIN)
    if journal is not None and _journal_settings(journal) is None:
        raise ValueError(f"malformed journald configuration: {JOURNALD_DROPIN}")
    return journal


def guard_rollback_locked(path: Path) -> None:
    """Refuse generic journald rollback during activation; caller holds the target lock."""
    if path == JOURNALD_DROPIN and (pending := _read_pending()) is not None:
        try:
            installed = _installed_profile(_read_journald())
        except (OSError, ValueError) as exc:
            raise OSError(f"cannot assess pending journald activation: {exc}") from exc
        raise OSError(_pending_recovery(pending, installed))


def _snapshot() -> tuple[str | None, str | None, Profile | None]:
    return _read_journald(), _read(LOGROTATE_CONF), _read_pending()


def apply_logging(runner: Runner, *, profile: Literal["server"] | None = None) -> list[StepResult]:
    if profile is not None and profile != "server":
        return [StepResult("logging", Status.FAIL, f"unsupported logging profile: {profile!r}")]
    results: list[StepResult] = []
    replaced: list[tuple[Path, Path]] = []
    staged: Profile | None = None
    try:
        snapshot = _snapshot()
        journal, audit, pending = snapshot
        installed = _installed_profile(journal)
        selected = profile or installed or "default"
        if pending is not None and pending != selected:
            raise ValueError(_pending_recovery(pending, installed))
        desired = desired_journald("server" if selected == "server" else None)
        rotation = desired_logrotate()
        changes = (
            (JOURNALD_DROPIN, desired, journal != desired),
            (LOGROTATE_CONF, rotation, audit != rotation),
        )
        activate = journal != desired or pending is not None
        dry_run = runner.dry_run or not mutations_allowed()
        plan = [f"Plan (logging; journald profile: {selected}):"]
        plan.extend(
            f"  - write {path} (backup existing file)" if needed else f"  - {path} already current"
            for path, _, needed in changes
        )
        if activate:
            plan.append("  - restart systemd-journald (briefly interrupts logging)")
            plan.append("  - journalctl --flush")

        if dry_run:
            print("\n".join(plan))
        elif activate or audit != rotation:
            if not confirm_once(plan):
                return [StepResult("logging", Status.ABORTED, "aborted; no changes made")]

        def apply_changes() -> None:
            nonlocal staged
            changed = Status.PLANNED if dry_run else Status.CHANGED
            if not dry_run and activate:
                if pending is None:
                    # Publish intent before replacing the drop-in and keep it on failure.
                    write_dropin(_pending_path(), f"{selected}\n", mode=0o600)
                staged = selected
            for path, content, needed in changes:
                status = Status.SKIPPED
                if needed and dry_run:
                    status = Status.PLANNED
                elif needed:
                    backup: list[Path] = []
                    if write_dropin(path, content, on_backup=backup.append) == "written":
                        status = Status.CHANGED
                        if backup:
                            replaced.append((path, backup[0]))
                results.append(StepResult(f"write {path}", status))
            for command, step in _ACTIVATION_STEPS:
                if activate:
                    runner.run(command)
                results.append(StepResult(step, changed if activate else Status.SKIPPED))
            if not dry_run and activate:
                remove_file(_pending_path())
                staged = None

        if dry_run:
            apply_changes()
        else:
            ensure_dir(JOURNALD_DROPIN.parent)
            ensure_dir(LOGROTATE_CONF.parent)
            with locked_target(JOURNALD_DROPIN), locked_target(LOGROTATE_CONF):
                if _snapshot() != snapshot:
                    raise ValueError("logging configuration changed after planning; retry apply")
                apply_changes()
                results.append(_verify(inspect(runner), selected=selected, desired=desired))
    except (CommandError, OSError, ValueError) as exc:
        results.append(StepResult("logging", Status.FAIL, str(exc)))
    if any(result.status is Status.FAIL for result in results):
        if staged is not None:
            print(f"lhm: journald activation pending; retry `{_retry_command(staged)}`", flush=True)
        for path, backup in replaced:
            if path == JOURNALD_DROPIN and staged is not None:
                print(f"lhm: backup for {path}: {backup}; rollback blocked until retry", flush=True)
            else:
                print(f"lhm: rollback hint: lhm rollback {path} (backup: {backup})", flush=True)
    return results


def _probe(runner: Runner, command: Sequence[str]) -> str | None:
    try:
        result = runner.run(command, timeout=5.0, check=False)
    except (OSError, UnicodeError):
        return None
    return result.stdout if result.ok and not result.stderr.strip() else None


def _journal_settings(text: str) -> dict[str, str] | None:
    """Read the last textual assignments in the [Journal] section of each file."""
    if "\0" in text:
        return None
    settings: dict[str, str] = {}
    section = ""
    continued = ""
    for line in text.splitlines():
        if _CONFIG_HEADER.fullmatch(line):
            if continued:
                return None
            section = ""
            continue
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.endswith("\\"):
            continued += line[:-1] + " "
            continue
        line = continued + line
        continued = ""
        if line.startswith("["):
            if not re.fullmatch(r"\[[^\[\]]+\]", line):
                return None
            section = line
        elif section == "[Journal]":
            key, sep, value = line.partition("=")
            if not sep or not key.strip():
                return None
            key = key.strip()
            if key == "RateLimitInterval":
                key = "RateLimitIntervalSec"
            if key in _POLICY_KEYS:
                settings[key] = value.strip()
    return None if continued else settings


def _duration_us(value: str) -> int | None:
    if value == "infinity":
        return _USEC_INFINITY
    total = offset = 0
    while offset < len(value):
        part = _DURATION_PART.match(value, offset)
        if part is None:
            return None
        amount, unit = part.groups()
        offset = part.end()
        if unit is None and offset < len(value) and value[offset] not in " \t":
            return None
        multiplier = _TIME_UNITS_US.get(unit or "s")
        integer, _, fraction = amount.partition(".")
        if multiplier is None or len(integer) > 20 or len(fraction) > 20:
            return None
        total += int(integer or "0") * multiplier
        if fraction:
            total += int(fraction) * multiplier // 10 ** len(fraction)
        if total >= _USEC_INFINITY:
            return None
    return total if offset else None


def _policy_value(key: str, value: str) -> int | str | None:
    """Normalize unambiguous systemd spellings; other raw values are unverified."""
    if key == "Storage":
        return value if value in {"auto", "persistent", "volatile", "none"} else None
    if key == "Compress":
        token = value.lower()
        if token in {"yes", "true", "on", "1", "y", "t"}:
            return 1
        if token in {"no", "false", "off", "0", "n", "f"}:
            return 0
        return None
    if key in {"RateLimitIntervalSec", "MaxRetentionSec"}:
        return _duration_us(value)
    match = re.fullmatch(r"(0|[1-9][0-9]{0,19})\s*([a-zA-Z]*)", value)
    if match is None:
        return None
    amount, suffix = int(match[1]), match[2]
    size_units = "BKMGTPE"
    if key in {"SystemMaxUse", "SystemKeepFree"} and len(suffix) <= 1 and suffix in size_units:
        power = size_units.index(suffix or "B")
        result = amount * (1024**power)
        return result if result < (2**64 - 1) else None
    if key == "RateLimitBurst" and not suffix and amount < 2**32:
        return amount
    return None


def _merged_matches(merged: dict[str, str], expected: dict[str, str]) -> bool | None:
    verified = True
    for key, value in expected.items():
        if key in merged and merged[key] == "" and value != "":
            return False
        current = _policy_value(key, merged.get(key, ""))
        wanted = _policy_value(key, value)
        if current is None or wanted is None:
            verified = False
        elif current != wanted:
            return False
    return True if verified else None


def _managed_journald_current(
    settings: dict[str, str] | None, profile: Profile | None
) -> bool | None:
    if settings is None or any(
        value and _policy_value(key, value) is None for key, value in settings.items()
    ):
        return None
    return profile is not None


def _live_storage(runner: Runner) -> LiveStorage | None:
    """Look for journald's writable, active system journal, not old files on disk."""
    pid = (_probe(runner, _MAIN_PID) or "").strip()
    if not re.fullmatch(r"[1-9][0-9]{0,9}", pid):
        return None
    proc = PROC_DIR / pid
    found: set[LiveStorage] = set()
    locations: tuple[tuple[Path, LiveStorage], ...] = (
        (JOURNAL_DIR, "persistent"),
        (RUNTIME_JOURNAL_DIR, "runtime"),
    )
    try:
        for fd in (proc / "fd").iterdir():
            try:
                path = fd.readlink()
            except FileNotFoundError:  # An unrelated fd may close during enumeration.
                continue
            if path.name != "system.journal" or not re.fullmatch(r"[0-9a-f]{32}", path.parent.name):
                continue
            for directory, storage in locations:
                if path.parent.parent != directory:
                    continue
                info = (proc / "fdinfo" / fd.name).read_text(encoding="ascii")
                flags = re.search(r"^flags:\s*([0-7]+)$", info, re.MULTILINE)
                if flags is None:
                    return None
                writable = (int(flags[1], 8) & 0o3) in {0o1, 0o2}
                if writable and fd.readlink() == path:
                    found.add(storage)
    except (OSError, UnicodeError):
        return None
    if len(found) == 1 and (_probe(runner, _MAIN_PID) or "").strip() == pid:
        return found.pop()
    return None


def _read_for_query(path: Path) -> tuple[str | None, bool]:
    try:
        return _read(path), True
    except (OSError, ValueError):
        return None, False


def inspect(runner: Runner | None = None) -> LoggingState:
    """Read-only managed policy, merged on-disk policy, live storage and visible usage."""
    runner = runner if runner is not None else Runner()
    installed, journald_readable = _read_for_query(JOURNALD_DROPIN)
    rotation, logrotate_readable = _read_for_query(LOGROTATE_CONF)
    profile = _installed_profile(installed)
    settings = _journal_settings(installed) if installed is not None else {}
    try:
        activation_pending = _read_pending() is not None
    except OSError:
        activation_pending = None
    merged = _journal_settings(_probe(runner, _CAT_CONFIG) or "") or None
    merged_current = (
        _merged_matches(merged, settings)
        if merged is not None and profile is not None and settings
        else None
    )

    live = _live_storage(runner)
    storage = merged.get("Storage") if merged else None
    persistent = None
    if activation_pending is False:
        if live == "persistent" and storage in {"persistent", "auto"}:
            persistent = True
        elif live == "runtime" and storage in {"volatile", "auto"}:
            persistent = False
    usage = re.fullmatch(
        r"Archived and active journals take up "
        r"([0-9]+(?:\.[0-9]+)?(?:B|[KMGTPE])) in the file system\.",
        (_probe(runner, _DISK_USAGE) or "").strip(),
    )
    return {
        "journald_dropin": str(JOURNALD_DROPIN),
        "journald_current": _managed_journald_current(settings, profile)
        if journald_readable
        else None,
        "profile": profile,
        "activation_pending": activation_pending,
        "merged_config": merged,
        "merged_current": merged_current,
        "limits": {key: (merged.get(key) or None) if merged else None for key in _LIMITS},
        "limits_scope": "explicit on-disk values only; defaults and loaded limits not probed",
        "live_storage": live,
        "journal_persistent": persistent,
        "disk_usage": usage[1] if usage else None,
        "disk_usage_scope": "rounded total for accessible active and archived journals, "
        "not persistent-only usage or filesystem free space",
        "logrotate": str(LOGROTATE_CONF),
        "logrotate_current": (rotation == desired_logrotate()) if logrotate_readable else None,
    }


def query(runner: Runner) -> tuple[list[str], list[list[str]], dict[str, object], list[RowColor]]:
    """Return the logging query table and its JSON payload, without changing the host."""
    state = inspect(runner)
    rows = [
        ["managed journald profile", state["profile"] or "unknown"],
        ["managed journald drop-in", state["journald_dropin"]],
        ["managed journald drop-in current", _flag(state["journald_current"])],
        ["activation pending", _flag(state["activation_pending"])],
        ["merged on-disk policy matches", _flag(state["merged_current"])],
        ["on-disk Storage", (state["merged_config"] or {}).get("Storage") or "unknown"],
        ["live journal storage", state["live_storage"] or "unknown"],
        ["active journal persistent", _flag(state["journal_persistent"])],
        ["journal disk usage", state["disk_usage"] or "unknown"],
        ["disk usage scope", state["disk_usage_scope"]],
        *[[key, value or "unknown/unset"] for key, value in state["limits"].items()],
        ["limits scope", state["limits_scope"]],
        ["audit logrotate current", _flag(state["logrotate_current"])],
    ]
    return ["key", "value"], rows, dict(state), []


def _flag(value: bool | None) -> str:
    return {True: "yes", False: "no", None: "unknown"}[value]


def _verify(state: LoggingState, *, selected: Profile, desired: str) -> StepResult:
    failures: list[str] = []
    if state["journald_current"] is not None and state["profile"] != selected:
        failures.append(f"managed journald drop-in missing or differs from selected {selected}")
    if state["logrotate_current"] is False:
        failures.append(f"{LOGROTATE_CONF} missing or differs")
    merged = state["merged_config"]
    expected = _journal_settings(desired)
    merged_current = _merged_matches(merged, expected) if merged is not None and expected else None
    if merged_current is False:
        failures.append("merged on-disk journald policy overrides the managed profile")
    if failures:
        return StepResult("verify", Status.FAIL, "; ".join(failures))
    unknown: list[str] = []
    if state["journald_current"] is None:
        unknown.append("managed journald drop-in unreadable or malformed")
    if state["logrotate_current"] is None:
        unknown.append("audit logrotate configuration unreadable or malformed")
    if merged_current is None:
        unknown.append("merged on-disk journald policy not confirmed")
    if state["journal_persistent"] is not True:
        unknown.append("active persistent journal not confirmed")
    usage = state["disk_usage"]
    if usage is None:
        unknown.append("journal disk usage unavailable")
    if unknown:
        return StepResult("verify", Status.SKIPPED, "unknown: " + "; ".join(unknown))
    return StepResult(
        "verify",
        Status.OK,
        f"on-disk policy matches; active persistent journal observed; "
        f"visible journal usage {usage}; loaded limits not measured",
    )


class LoggingModule:
    name = "logging"
    description = "Persistent journald and logrotate configuration"
    implemented = True

    def apply(self, runner: Runner, **options: object) -> list[StepResult]:
        profile = options.get("profile")
        if profile is not None and profile != "server":
            return [StepResult("logging", Status.FAIL, f"unsupported logging profile: {profile!r}")]
        return apply_logging(runner, profile="server" if profile == "server" else None)
