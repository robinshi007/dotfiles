"""Manage the apt-daily upgrade entry point without trusting a checkout."""

import os
import re
import shlex
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path

from lhm.core.apt_runtime import LAUNCHER, runtime_identity, verify_runtime_tree
from lhm.core.distro import DistroError
from lhm.core.files import ensure_dir, locked_target, remove_file, write_dropin
from lhm.core.fs_trust import open_dir, open_regular
from lhm.core.runner import CommandError, Runner

HELPER = Path("/usr/local/libexec/lhm-apt-security")
_TRUST_ROOT = Path("/")
_ROOT_UID = 0
DROPIN = Path("/etc/systemd/system/apt-daily-upgrade.service.d/51-lhm.conf")
DOWNLOAD_DROPIN = Path("/etc/systemd/system/apt-daily.service.d/51-lhm.conf")
UNIT = "apt-daily-upgrade.service"
DOWNLOAD_UNIT = "apt-daily.service"
STOCK = "/usr/lib/apt/apt.systemd.daily"
DOWNLOAD = "/usr/bin/apt-get"
TIMER = "apt-daily-upgrade.timer"
DOWNLOAD_TIMER = "apt-daily.timer"
TIMER_DROPIN = Path(f"/etc/systemd/system/{TIMER}.d/51-lhm.conf")
DOWNLOAD_TIMER_DROPIN = Path(f"/etc/systemd/system/{DOWNLOAD_TIMER}.d/51-lhm.conf")
_TIMERS = (DOWNLOAD_TIMER, TIMER)
_SYSTEMD_BUS = "org.freedesktop.systemd1"
_USEC_INFINITY = (1 << 64) - 1
_WEEKLY = r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) \*-\*-\* (?:[01][0-9]|2[0-3]):[0-5][0-9]:00 UTC"
_TIMER_CONF = (
    "[Timer]\nOnCalendar=\nOnCalendar={calendar}\n"
    "Persistent=false\nRandomizedDelaySec=0\nAccuracySec=1s\n"
)
_DOWNLOAD_TIMER_CONF = "[Timer]\nPersistent=false\n"


@contextmanager
def _trusted_open(path: Path, *, executable: bool = False, file: bool = False) -> Iterator[int]:
    def check_directory(depth: int, info: os.stat_result) -> None:
        if info.st_uid != _ROOT_UID or info.st_mode & 0o022:
            raise DistroError(f"untrusted systemd/helper directory for {path}")

    def check_file(info: os.stat_result) -> None:
        if (
            info.st_uid != _ROOT_UID
            or info.st_mode & 0o022
            or info.st_nlink != 1
            or (executable and not info.st_mode & 0o100)
        ):
            raise DistroError(f"untrusted systemd/helper path: {path}")

    with ExitStack() as stack:
        try:
            root = os.open(_TRUST_ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            stack.callback(os.close, root)
            parent = path.parent if executable or file else path
            parts = parent.relative_to(_TRUST_ROOT).parts
            fd, _ = stack.enter_context(open_dir(root, parts, check=check_directory))
            if executable or file:
                fd, _ = stack.enter_context(open_regular(fd, path.name, check=check_file))
        except FileNotFoundError:
            raise
        except (OSError, ValueError) as exc:
            raise DistroError(f"untrusted systemd/helper path: {path}") from exc
        yield fd


def _trusted_path(path: Path, *, executable: bool = False, file: bool = False) -> None:
    with _trusted_open(path, executable=executable, file=file):
        pass


def _exec_start(runner: Runner, unit: str) -> tuple[str, str] | None:
    text = runner.capture(["systemctl", "show", "--property=ExecStart", "--value", unit])
    commands = re.findall(
        r"\{\s*path=([^;]+);\s*argv\[\]=([^;]+);\s*ignore_errors=no\s*;",
        text,
    )
    if len(commands) != 1 or len(re.findall(r"\{\s*path=", text)) != 1:
        return None
    executable, argv = commands[0]
    return executable.strip(), argv.strip()


def _verify_helper(runner: Runner, *, windowed: bool = False) -> None:
    try:
        _check_worker(runner, windowed=windowed)
    except (DistroError, OSError, UnicodeError, CommandError) as exc:
        raise DistroError(
            f"{exc}; verify the installed release before upgrading with "
            "scripts/install-apt-security.sh --upgrade --from <reviewed-old-commit>; "
            "do not replace an unknown helper"
        ) from exc


def _check_worker(runner: Runner, *, windowed: bool) -> None:
    with _trusted_open(HELPER, executable=True) as fd:
        with os.fdopen(fd, "rb", closefd=False) as contents:
            script = contents.read(4096).decode("ascii")
    prefix = re.escape(str(HELPER.parent / ".lhm-apt-security."))
    match = re.search(rf'^runtime="({prefix}[a-zA-Z0-9]{{8}})"$', script, re.MULTILINE)
    if not match or script != LAUNCHER.format(runtime=match[1]):
        raise DistroError("APT helper does not match the dedicated installer's launcher")
    runtime = Path(match[1])
    with _trusted_open(runtime) as fd:
        observed = verify_runtime_tree(runtime, fd)
    expected = runtime_identity()
    if observed != expected:
        raise DistroError("APT worker release fingerprint differs")
    for mode in (windowed, not windowed):
        probe = [str(HELPER), "--probe"]
        if mode:
            probe.append("--windowed")
        if runner.capture(probe, timeout=30.0) != f"{expected}\n":
            raise DistroError("APT worker release fingerprint differs")


def preflight_timer(runner: Runner) -> None:
    _verify_helper(runner)
    for action, expected in (("is-enabled", "enabled"), ("is-active", "active")):
        timer = runner.run(["systemctl", action, TIMER], check=False)
        if not timer.ok or timer.stdout.strip() != expected:
            raise DistroError(f"{TIMER} is not {expected}; left unchanged")
    triggers = runner.capture(
        [
            "systemctl",
            "show",
            "--property=Triggers",
            "--value",
            TIMER,
        ]
    )
    if triggers.strip() != UNIT:
        raise DistroError(f"{TIMER} does not trigger the isolated upgrade unit")


def verify_timer(runner: Runner) -> None:
    preflight_timer(runner)
    if _exec_start(runner, UNIT) != (str(HELPER), str(HELPER)):
        raise DistroError(f"{UNIT} does not execute the trusted isolated APT helper")
    if _exec_start(runner, DOWNLOAD_UNIT) != (DOWNLOAD, f"{DOWNLOAD} -q update"):
        raise DistroError(f"{DOWNLOAD_UNIT} may prefetch unisolated packages")


def configure_timer(runner: Runner) -> bool:
    """Replace only the verified distro ExecStart, never an unknown local command."""
    preflight_timer(runner)
    pending = []
    for unit, path, stock, executable, argv in (
        # The stock "update" script also invokes unattended-upgrade --download-only.
        (DOWNLOAD_UNIT, DOWNLOAD_DROPIN, "update", DOWNLOAD, f"{DOWNLOAD} -q update"),
        (UNIT, DROPIN, "install", str(HELPER), str(HELPER)),
    ):
        current = _exec_start(runner, unit)
        if current == (executable, argv):
            continue
        if current != (STOCK, f"{STOCK} {stock}") or path.exists() or path.is_symlink():
            raise DistroError(f"local {unit} ExecStart or managed drop-in conflict; left unchanged")
        _trusted_path(path.parent.parent)
        pending.append((path, argv))
    if not pending:
        verify_timer(runner)
        return False
    written = []
    try:
        for path, argv in pending:
            ensure_dir(path.parent)
            _trusted_path(path.parent)
            with locked_target(path):
                if path.exists():
                    raise DistroError(f"concurrent systemd drop-in conflict: {path}")
                write_dropin(path, f"[Service]\nExecStart=\nExecStart={argv}\n", mode=0o644)
                written.append(path)
        runner.run(["systemctl", "daemon-reload"])
        verify_timer(runner)
    except (CommandError, DistroError, OSError):
        for path in written:
            remove_file(path)
        if written:
            runner.run(["systemctl", "daemon-reload"])
        raise
    return True


def _service_conf(argv: str) -> str:
    return f"[Service]\nExecStart=\nExecStart={argv}\n"


def _dropin_text(path: Path) -> str | None:
    try:
        with _trusted_open(path, file=True) as fd:
            with os.fdopen(fd, "rb", closefd=False) as contents:
                return contents.read().decode("ascii")
    except FileNotFoundError:
        return None


def _pending_path() -> Path:
    return TIMER_DROPIN.parent.parent / ".lhm-apt-maintenance.pending"


def _guard_path(service_dropin: Path) -> Path:
    return service_dropin.with_name("50-lhm-maintenance-guard.conf")


def _guard_text() -> str:
    return f"[Unit]\nConditionPathExists=!{_pending_path()}\n"


def _guard_paths() -> tuple[Path, Path]:
    return _guard_path(DOWNLOAD_DROPIN), _guard_path(DROPIN)


def _has_guard(path: Path) -> bool:
    text = _dropin_text(path)
    if text is None:
        return False
    if text != _guard_text():
        raise DistroError(f"unknown APT maintenance guard: {path}")
    return True


def _pending() -> tuple[str, tuple[str, str]] | None:
    text = _dropin_text(_pending_path())
    if text is None:
        return None
    match = re.fullmatch(rf"v1\n({_WEEKLY})\n(enabled|disabled) (active|inactive)\n", text)
    if match is None:
        raise DistroError(f"unrecognized APT timer transaction: {_pending_path()}")
    return match[1], (match[2], match[3])


def maintenance_timer_pending() -> bool:
    """Whether maintenance applications/workers must treat the timer as uncommitted."""
    return _pending() is not None


def maintenance_timer_guarded() -> bool:
    """Recognize a maintenance installation even if its policy or marker is missing."""
    guards = tuple(_has_guard(path) for path in _guard_paths())
    return (
        any(guards)
        or _calendar(_dropin_text(TIMER_DROPIN)) is not None
        or _dropin_text(DROPIN) == _service_conf(f"{HELPER} --windowed")
    )


def _sync_path(path: Path, *, directory: bool = False) -> None:
    with _trusted_open(path, file=not directory) as fd:
        os.fsync(fd)


def _sync_dropin(path: Path) -> None:
    _sync_path(path)
    _sync_path(path.parent, directory=True)
    _sync_path(path.parent.parent, directory=True)


def _set_pending(calendar: str, download: tuple[str, str]) -> None:
    path = _pending_path()
    _trusted_path(path.parent)
    write_dropin(path, f"v1\n{calendar}\n{' '.join(download)}\n", mode=0o600)
    _sync_path(path)
    _sync_path(path.parent, directory=True)


def _observe_unit(runner: Runner, unit: str, *names: str) -> dict[str, str]:
    properties = ["FragmentPath", "LoadState", "NeedDaemonReload", "DropInPaths", *names]
    text = runner.capture(
        ["systemctl", "show", "--all", f"--property={','.join(properties)}", unit]
    )
    entries = [line.partition("=") for line in text.splitlines()]
    values = {key: value for key, _, value in entries}
    if "Job" in properties and "Job" not in values:
        values["Job"] = ""
    fragments = {f"/{prefix}lib/systemd/system/{unit}" for prefix in ("", "usr/")}
    if (
        any(not sep for _, sep, _ in entries)
        or len(entries) != len({key for key, _, _ in entries})
        or values.keys() != set(properties)
        or values["FragmentPath"] not in fragments
        or values["LoadState"] != "loaded"
    ):
        raise DistroError(f"local {unit} override or unloaded change; left unchanged")
    return values


def _unit_properties(
    runner: Runner, unit: str, dropins: tuple[Path, ...], *names: str
) -> dict[str, str]:
    values = _observe_unit(runner, unit, *names)
    if values["NeedDaemonReload"] != "no" or values["DropInPaths"] != " ".join(map(str, dropins)):
        raise DistroError(f"local {unit} override or unloaded change; left unchanged")
    return values


def _typed_properties(runner: Runner, unit: str, interface: str, *names: str) -> list[list[str]]:
    label = unit.replace("-", "_2d").replace(".", "_2e")
    output = runner.capture(
        [
            "busctl",
            "--system",
            "get-property",
            _SYSTEMD_BUS,
            f"/org/freedesktop/systemd1/unit/{label}",
            f"{_SYSTEMD_BUS}.{interface}",
            *names,
        ]
    )
    return [shlex.split(line) for line in output.splitlines()]


def _timer_next_elapse(runner: Runner, unit: str, calendar: str) -> int:
    properties = _typed_properties(
        runner,
        unit,
        "Timer",
        "TimersCalendar",
        "TimersMonotonic",
        "OnClockChange",
        "OnTimezoneChange",
    )
    if len(properties) == 4:
        realtime, monotonic, clock, timezone = properties
        if (
            len(realtime) == 5
            and realtime[:4] == ["a(sst)", "1", "OnCalendar", calendar]
            and re.fullmatch(r"[0-9]{1,20}", realtime[4])
            and int(realtime[4]) <= _USEC_INFINITY
            and monotonic == ["a(stt)", "0"]
            and clock == timezone == ["b", "false"]
        ):
            return int(realtime[4])
    raise DistroError(f"unknown effective {unit} triggers; left unchanged")


def _verify_guard(runner: Runner, unit: str) -> None:
    properties = _typed_properties(runner, unit, "Unit", "Conditions")
    if len(properties) == 1:
        fields = properties[0]
        if (
            len(fields) >= 2
            and fields[0] == "a(sbbsi)"
            and fields[1].isascii()
            and fields[1].isdigit()
            and int(fields[1]) >= 1
            and len(fields) == 2 + 5 * int(fields[1])
        ):
            conditions = [fields[i : i + 5] for i in range(2, len(fields), 5)]
            expected = ["ConditionPathExists", "false", "true", str(_pending_path())]
            # Require our non-trigger ConditionPathExists guard and forbid any
            # trigger ("|") condition that could OR-bypass it.
            if sum(condition[:4] == expected for condition in conditions) == 1 and all(
                condition[1] == "false" and condition[4] in {"-1", "0", "1"}
                for condition in conditions
            ):
                return
    raise DistroError(f"{unit} lacks the verified pending-transaction condition")


def _download_timer_text() -> str | None:
    previous = _dropin_text(DOWNLOAD_TIMER_DROPIN)
    if previous not in {None, _DOWNLOAD_TIMER_CONF}:
        raise DistroError(f"unknown managed {DOWNLOAD_TIMER} drop-in; left unchanged")
    return previous


def _schedule(runner: Runner, calendar: str | None, unit: str = TIMER) -> tuple[str, str]:
    dropins: tuple[Path, ...] = ()
    if unit == DOWNLOAD_TIMER:
        expression, persistent, delay, accuracy = "*-*-* 06,18:00:00", "yes", "12h", "1min"
        if _download_timer_text() is not None:
            persistent = "no"
            dropins = (DOWNLOAD_TIMER_DROPIN,)
    elif calendar is None:
        expression, persistent, delay, accuracy = "*-*-* 06:00:00", "yes", "1h", "1min"
    else:
        expression, persistent, delay, accuracy = calendar, "no", "0", "1s"
        dropins = (TIMER_DROPIN,)
    state = _unit_properties(
        runner,
        unit,
        dropins,
        "UnitFileState",
        "ActiveState",
        "SubState",
        "Job",
        "Triggers",
        "Persistent",
        "RandomizedDelayUSec",
        "AccuracyUSec",
    )
    if state["Triggers"] != (UNIT if unit == TIMER else DOWNLOAD_UNIT) or (
        state["Persistent"],
        state["RandomizedDelayUSec"],
        state["AccuracyUSec"],
    ) != (persistent, delay, accuracy):
        raise DistroError(f"unknown effective {unit} schedule; left unchanged")
    next_elapse = _timer_next_elapse(runner, unit, expression)
    pair = state["UnitFileState"], state["ActiveState"]
    if (
        pair[0] not in {"enabled", "disabled"}
        or (pair[1], state["SubState"])
        not in {("active", "waiting"), ("active", "running"), ("inactive", "dead")}
        or state["Job"] not in {"", "0"}
        or (state["SubState"] == "waiting" and next_elapse in {0, _USEC_INFINITY})
    ):
        raise DistroError(f"unknown {unit} state; left unchanged")
    return pair


def _service_specs() -> tuple[tuple[str, Path, str, tuple[str, ...]], ...]:
    download = f"{DOWNLOAD} -q update"
    windowed = f"{HELPER} --windowed"
    return (
        (DOWNLOAD_UNIT, DOWNLOAD_DROPIN, f"{STOCK} update", (download,)),
        (UNIT, DROPIN, f"{STOCK} install", (str(HELPER), windowed)),
    )


def _service_binding(path: Path, stock: str, managed: tuple[str, ...]) -> tuple[str | None, str]:
    text = _dropin_text(path)
    if text is None:
        return None, stock
    for argv in managed:
        if text == _service_conf(argv):
            return text, argv
    raise DistroError(f"unknown APT service drop-in: {path}")


def _services(
    runner: Runner, *, idle: bool = False, guarded: bool = False
) -> tuple[tuple[str | None, str], tuple[str | None, str]]:
    """Recognize the distro and exact lhm bindings, and derive the desired bindings."""
    result = []
    for unit, path, stock, managed in _service_specs():
        previous, argv = _service_binding(path, stock, managed)
        guard = _guard_path(path)
        has_guard = _has_guard(guard)
        if guarded and not has_guard:
            raise DistroError(f"{unit} is missing its durable maintenance guard")
        dropins = ((guard,) if has_guard else ()) + ((path,) if previous is not None else ())
        state = _unit_properties(runner, unit, dropins, "ActiveState", "Job")
        if has_guard:
            _verify_guard(runner, unit)
        if _exec_start(runner, unit) != (argv.split()[0], argv):
            raise DistroError(f"unknown effective {unit} ExecStart or drop-in; left unchanged")
        if idle and (state["ActiveState"] != "inactive" or state["Job"] not in {"", "0"}):
            raise DistroError(f"{unit} is not idle; wait for APT to finish")
        result.append((previous, _service_conf(managed[-1])))
    return result[0], result[1]


def _calendar(text: str | None) -> str | None:
    if text is None:
        return None
    match = re.fullmatch(re.escape(_TIMER_CONF).replace(r"\{calendar\}", f"({_WEEKLY})"), text)
    if match is None:
        raise DistroError(f"unknown managed {TIMER} drop-in; left unchanged")
    return match[1]


def _reconcile_interrupted(runner: Runner, *, pending: bool) -> None:
    """Reload only recognized partial publications, not an unknown override."""
    guards = _guard_paths()
    known = tuple(_has_guard(path) for path in guards)
    if pending and not all(known):
        raise DistroError("pending APT timer transaction lacks its durable service guards")
    if not any(known):
        return
    for _, path, stock, managed in _service_specs():
        _service_binding(path, stock, managed)
    _calendar(_dropin_text(TIMER_DROPIN))
    _download_timer_text()
    if pending:
        _verify_guard(runner, DOWNLOAD_UNIT)
        _verify_guard(runner, UNIT)

    reload_needed = False
    for unit, paths in (
        (DOWNLOAD_UNIT, (guards[0], DOWNLOAD_DROPIN)),
        (UNIT, (guards[1], DROPIN)),
        (DOWNLOAD_TIMER, (DOWNLOAD_TIMER_DROPIN,)),
        (TIMER, (TIMER_DROPIN,)),
    ):
        observed = _observe_unit(runner, unit)
        loaded = set(observed["DropInPaths"].split())
        disk = {str(path) for path in paths if _dropin_text(path) is not None}
        if observed["NeedDaemonReload"] == "no" and loaded == disk:
            continue
        adding_guard = len(paths) == 2 and disk - loaded == {str(paths[0])} and not loaded - disk
        if (
            not loaded <= {str(path) for path in paths}
            or observed["NeedDaemonReload"] not in {"yes", "no"}
            or not (pending or adding_guard)
        ):
            raise DistroError(f"local {unit} override or unloaded change; left unchanged")
        reload_needed = True
    if reload_needed:
        if pending:
            _confirm_quiesced(runner)
        runner.run(["systemctl", "daemon-reload"])


def _install_guards(runner: Runner) -> bool:
    changed = False
    for path in _guard_paths():
        if not _has_guard(path):
            write_dropin(path, _guard_text(), mode=0o644)
            changed = True
        _sync_dropin(path)
    if changed:
        runner.run(["systemctl", "daemon-reload"])
    _services(runner, idle=True, guarded=True)
    return changed


def _verify_maintenance(runner: Runner, calendar: str, active: tuple[str, str]) -> None:
    if _calendar(_dropin_text(TIMER_DROPIN)) != calendar or _schedule(runner, calendar) != active:
        raise DistroError(f"{TIMER} does not have the requested maintenance schedule and state")
    if _download_timer_text() is None:
        raise DistroError(f"{DOWNLOAD_TIMER} must not replay missed downloads")
    if any(previous != desired for previous, desired in _services(runner, guarded=True)):
        raise DistroError(f"{TIMER} is not bound to the trusted windowed APT worker")


def verify_maintenance_timer(runner: Runner, calendar: str) -> None:
    """Verify the enabled weekly timer and the installed, window-aware worker."""
    _verify_helper(runner, windowed=True)
    _verify_maintenance(runner, calendar, ("enabled", "active"))
    _schedule(runner, None, DOWNLOAD_TIMER)


def complete_maintenance_timer(runner: Runner, calendar: str) -> None:
    """Commit an activation only after the caller has published its trusted policy."""
    pending = _pending()
    _verify_maintenance(runner, calendar, ("enabled", "active"))
    download = _schedule(runner, None, DOWNLOAD_TIMER)
    if pending is not None:
        if pending != (calendar, download):
            raise DistroError("APT timer transaction does not match the configured window")
        for path in (*_guard_paths(), DOWNLOAD_DROPIN, DROPIN, DOWNLOAD_TIMER_DROPIN, TIMER_DROPIN):
            _sync_dropin(path)
        wants = _pending_path().parent / "timers.target.wants"
        if wants.exists() or wants.is_symlink():
            _trusted_path(wants)
            _sync_path(wants, directory=True)
            _sync_path(wants.parent, directory=True)
        remove_file(_pending_path())
        try:
            _sync_path(_pending_path().parent, directory=True)
        except OSError as exc:
            try:
                _set_pending(*pending)
            except (OSError, DistroError) as recovery:
                raise DistroError(
                    f"APT configuration verified, but commit durability is unknown: "
                    f"{exc}; could not restore pending marker: {recovery}"
                ) from exc
            raise DistroError(
                f"APT commit not durable; pending restored, retry {calendar}"
            ) from exc


def configure_maintenance_timer(
    runner: Runner, calendar: str, *, policy_present: bool = False
) -> bool:
    """Bind a verified worker before activating its weekly UTC calendar."""
    if not re.fullmatch(_WEEKLY, calendar):
        raise DistroError("expected a weekly UTC systemd calendar")
    _verify_helper(runner, windowed=True)
    pending = _pending()
    if pending is not None and pending[0] != calendar:
        raise DistroError(f"retry the pending APT timer transaction for {pending[0]}")
    _reconcile_interrupted(runner, pending=pending is not None)
    timer_text = _dropin_text(TIMER_DROPIN)
    original = _schedule(runner, _calendar(timer_text))
    download = _schedule(runner, None, DOWNLOAD_TIMER)
    download_text = _download_timer_text()
    desired_download = pending[1] if pending is not None else download
    services = _services(runner)
    desired_timer = _TIMER_CONF.format(calendar=calendar)
    changes = [
        (path, previous, desired)
        for path, (previous, desired) in zip(
            (DOWNLOAD_DROPIN, DROPIN, DOWNLOAD_TIMER_DROPIN, TIMER_DROPIN),
            (*services, (download_text, _DOWNLOAD_TIMER_CONF), (timer_text, desired_timer)),
            strict=True,
        )
        if previous != desired
    ]
    stage_timers = (
        bool(changes) or original != ("enabled", "active") or download != desired_download
    )
    have_guards = all(_has_guard(path) for path in _guard_paths())
    if not stage_timers and have_guards and (policy_present or pending is not None):
        return False

    _services(runner, idle=True)
    with ExitStack() as locks:
        guard_paths = _guard_paths() if not have_guards else ()
        for path in (_pending_path(), *guard_paths, *(p for p, _, _ in changes)):
            _trusted_path(path.parent.parent)
            ensure_dir(path.parent)
            _trusted_path(path.parent)
            locks.enter_context(locked_target(path))
        if (
            _dropin_text(TIMER_DROPIN) != timer_text
            or _download_timer_text() != download_text
            or _schedule(runner, _calendar(timer_text)) != original
            or _schedule(runner, None, DOWNLOAD_TIMER) != download
            or _services(runner, idle=True) != services
            or _pending() != pending
        ):
            raise DistroError("APT timer or service state changed before activation")
        changed_guards = _install_guards(runner)
        if pending is None:
            _set_pending(calendar, desired_download)
        else:
            _sync_path(_pending_path())
            _sync_path(_pending_path().parent, directory=True)
        if stage_timers:
            _activate_maintenance(runner, calendar, changes, desired_download)
    return changed_guards or stage_timers


def _quiesce_timers(runner: Runner) -> None:
    # Stop both scheduling sources before disable's implicit daemon reload.
    try:
        runner.run(["systemctl", "stop", *_TIMERS])
    finally:
        runner.run(["systemctl", "disable", *_TIMERS])
    _confirm_quiesced(runner)


def _confirm_quiesced(runner: Runner) -> None:
    for unit in _TIMERS:
        state = runner.capture(
            ["systemctl", "show", "--all", "--property=UnitFileState,ActiveState,Job", unit]
        )
        entries = [line.partition("=") for line in state.splitlines()]
        values = {key: value for key, _, value in entries}
        if "Job" not in values:
            values["Job"] = ""
        if (
            any(not sep for _, sep, _ in entries)
            or len(entries) != len({key for key, _, _ in entries})
            or values
            not in (
                {"UnitFileState": "disabled", "ActiveState": "inactive", "Job": job}
                for job in ("", "0")
            )
        ):
            raise DistroError(f"{unit} could not be confirmed disabled and inactive")


def _activate_maintenance(
    runner: Runner,
    calendar: str,
    changes: list[tuple[Path, str | None, str]],
    download: tuple[str, str],
) -> None:
    written: list[tuple[Path, str | None, str]] = []
    try:
        _quiesce_timers(runner)
        _services(runner, idle=True, guarded=True)
        for path, previous, desired in changes:
            write_dropin(path, desired, mode=0o644)
            written.append((path, previous, desired))
            _sync_dropin(path)
        if changes:
            runner.run(["systemctl", "daemon-reload"])
        _verify_maintenance(runner, calendar, ("disabled", "inactive"))
        if _schedule(runner, None, DOWNLOAD_TIMER) != ("disabled", "inactive"):
            raise DistroError("unexpected index-only download timer state before activation")
        runner.run(["systemctl", "enable", TIMER])
        _verify_maintenance(runner, calendar, ("enabled", "inactive"))
        runner.run(["systemctl", "start", TIMER])
        _verify_maintenance(runner, calendar, ("enabled", "active"))
        if download[0] == "enabled":
            runner.run(["systemctl", "enable", DOWNLOAD_TIMER])
        _verify_maintenance(runner, calendar, ("enabled", "active"))
        if _schedule(runner, None, DOWNLOAD_TIMER) != (download[0], "inactive"):
            raise DistroError("unexpected index-only download timer state before resuming")
        if download[1] == "active":
            runner.run(["systemctl", "start", DOWNLOAD_TIMER])
        if _schedule(runner, None, DOWNLOAD_TIMER) != download:
            raise DistroError("could not resume the index-only download timer")
    except (CommandError, DistroError, OSError, ValueError) as exc:
        try:
            # Restoring a Persistent=yes timer can replay a missed stock upgrade.
            # Stop only timers and keep them disabled until an authorized retry.
            _quiesce_timers(runner)
            for path, previous, desired in reversed(written):
                if _dropin_text(path) != desired:
                    raise DistroError(f"concurrent systemd drop-in conflict: {path}")
                if previous is None:
                    remove_file(path)
                    _sync_path(path.parent, directory=True)
                else:
                    write_dropin(path, previous, mode=0o644)
                    _sync_dropin(path)
            if written:
                runner.run(["systemctl", "daemon-reload"])
            _confirm_quiesced(runner)
        except (CommandError, DistroError, OSError, ValueError) as recovery:
            raise DistroError(
                f"maintenance activation failed: {exc}; recovery incomplete: {recovery}; "
                f"manually disable and stop {DOWNLOAD_TIMER} and {TIMER} (not their services), "
                f"review the drop-ins and reload systemd, then retry {calendar} "
                f"(marker: {_pending_path()})"
            ) from exc
        raise DistroError(
            f"maintenance activation failed: {exc}; both APT timers left disabled to avoid "
            f"catch-up; verify APT is idle and retry {calendar} (marker: {_pending_path()})"
        ) from exc
