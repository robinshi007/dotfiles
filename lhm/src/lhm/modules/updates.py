"""Refresh and verify the APT security pocket before applying updates."""

import json
import os
import re
import shlex
import stat
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from tempfile import NamedTemporaryFile

from lhm.core.apt_security import AptSecurity, Release, _os_release
from lhm.core.apt_source_migration import apply_primary_migration, plan_primary_migration, redact
from lhm.core.apt_timer import (
    complete_maintenance_timer,
    configure_maintenance_timer,
    configure_timer,
    maintenance_timer_guarded,
    maintenance_timer_pending,
    preflight_timer,
    verify_maintenance_timer,
    verify_timer,
)
from lhm.core.apt_view import WindowClosed, _assert_run, assert_dpkg_clean, isolated_view
from lhm.core.confirm import confirm_once
from lhm.core.distro import AptBackend, DistroError
from lhm.core.files import locked_target, render_template, write_dropin
from lhm.core.maintenance import (
    MaintenancePolicy,
    ensure_policy_durable,
    parse_policy,
    read_policy,
    write_policy,
)
from lhm.core.mutations import mutations_allowed
from lhm.core.report import Status, StepResult
from lhm.core.restart_policy import collect_restart_report
from lhm.core.runner import CommandError, Runner

PACKAGE = "unattended-upgrades"
TOOLS = ("ca-certificates", "curl", "gnupg", "git", "tmux", "vim")
HTTPS_PACKAGE = "apt-transport-https"
NEEDRESTART = "needrestart"
TEMPLATE = "unattended-upgrades.conf.tmpl"
SOURCE_TEMPLATE = "apt-security.sources.tmpl"
APT_CONF = Path("/etc/apt/apt.conf.d/51-lhm")
CONTROL_PATH = Path("/run/lhm-apt-control")
OUTCOME_PATH = Path("/run/lhm-apt-outcome.json")
_ROOT_UID = 0
NO_MANUAL_UPGRADE = (
    "a maintenance policy is configured; ordinary apply cannot run the host full "
    "upgrade or bypass the trusted windowed security worker"
)
PENDING_MAINTENANCE = "maintenance setup is incomplete; retry the same maintenance configuration"
ERRORS = (CommandError, DistroError, OSError, ValueError)


def _read_conf() -> str | None:
    try:
        return APT_CONF.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None


def desired_conf(patterns: tuple[str, ...]) -> str:
    return render_template(TEMPLATE) + "".join(
        f'Unattended-Upgrade::Origins-Pattern:: "{pattern}";\n' for pattern in patterns
    )


def _installed(runner: Runner, package: str) -> bool:
    result = runner.run(
        ["dpkg-query", "-W", "-f=${db:Status-Status}", package], timeout=60.0, check=False
    )
    if result.returncode not in {0, 1}:
        raise CommandError(result)
    return result.ok and result.stdout.strip() == "installed"


def _inventory(apt: AptSecurity) -> dict[str, bool]:
    return {
        package: _installed(apt.runner, package)
        for package in (PACKAGE, *TOOLS, apt.release.keyring_package, HTTPS_PACKAGE)
    }


def _now() -> datetime:
    return datetime.now(UTC)


def _read_outcome() -> dict[str, object] | None:
    try:
        fd = os.open(OUTCOME_PATH, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        return {"status": "unknown"}
    try:
        with os.fdopen(fd, encoding="utf-8") as handle:
            info = os.fstat(handle.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != _ROOT_UID
                or info.st_mode & 0o022
                or info.st_nlink != 1
                or info.st_size > 65536
            ):
                return {"status": "unknown"}
            outcome = json.loads(handle.read(65537))
    except (OSError, ValueError):
        return {"status": "unknown"}
    if not isinstance(outcome, dict) or not isinstance(outcome.get("status"), str):
        return {"status": "unknown"}
    return outcome


def _record_outcome(status: str, **fields: object) -> None:
    outcome = {"status": status, "finished_at": _now().isoformat(), **fields}
    text = json.dumps(outcome, separators=(",", ":"))
    with NamedTemporaryFile(
        dir=OUTCOME_PATH.parent,
        prefix=".lhm-apt-outcome-",
        mode="w",
        encoding="utf-8",
        delete_on_close=False,
    ) as handle:
        handle.write(text + "\n")
        handle.flush()
        os.fchmod(handle.fileno(), 0o644)
        os.replace(handle.name, OUTCOME_PATH)


def inspect(runner: Runner, *, probe_package: bool = True) -> dict[str, object]:
    """Read-only state used by ``query updates`` and ``check``."""
    state: dict[str, object] = {
        "package": PACKAGE,
        "installed": None,
        "packages": {},
        "apt_conf": str(APT_CONF),
        "apt_conf_current": None,
        "apt_legacy_conf_current": False,
        "apt_policy_security_only": None,
        "apt_legacy_policy_security_only": None,
        "apt_downloads_isolated": None,
        "last_outcome": _read_outcome(),
    }
    probe = probe_package and not runner.dry_run and mutations_allowed()
    policy = None
    policy_error = None
    try:
        policy = read_policy()
        _require_committed_timer(policy)
        if policy is None:
            state["maintenance_policy"] = {"status": "absent"}
        else:
            now = _now()
            start, end = policy.next_window(clock=lambda: now)
            state["maintenance_policy"] = {
                "status": "configured",
                "window": policy.window,
                "timezone": "UTC",
                "next_window_start": start.isoformat(),
                "next_window_end": end.isoformat(),
                "in_window": start <= now < end,
                "restart_mode": "report-only",
                "restart_services": list(policy.restart_services),
            }
    except (DistroError, OSError, ValueError) as exc:
        policy_error = str(exc)
        state["maintenance_policy"] = {"status": "unknown", "error": policy_error}
        state["apt_policy_error"] = f"maintenance policy cannot be verified: {policy_error}"
    if not probe:
        return state
    if policy is not None and policy_error is None:
        state["restart_report"] = asdict(collect_restart_report(runner))
    try:
        apt = AptSecurity(runner)
        packages = _inventory(apt)
    except (CommandError, OSError, ValueError) as exc:
        raise DistroError(str(exc)) from exc
    state.update(
        installed=packages[PACKAGE],
        packages=packages,
        apt_transport_https_required=apt.legacy_https,
    )
    try:
        apt.require_keyring()
        uris = apt.sources()
        state["security_sources"] = sorted(uris)
        if uris:
            try:
                sites = apt.verify(uris)
                state["security_index_verified"] = True
                patterns = tuple(apt.release.pattern(site) for site in sites)
            except (CommandError, DistroError, OSError, ValueError) as exc:
                state["security_source_error"] = str(exc)
                state["security_index_verified"] = False
                patterns = ()
            legacy = _read_conf()
            if legacy is not None:
                try:
                    _verify_policy(runner.capture(["apt-config", "dump"]), patterns)
                    state["apt_legacy_policy_security_only"] = True
                    state["apt_legacy_conf_current"] = legacy == desired_conf(patterns)
                except (CommandError, DistroError, OSError, ValueError) as exc:
                    state["apt_legacy_policy_security_only"] = False
                    state["apt_legacy_policy_error"] = str(exc)
            try:
                if policy_error is not None:
                    return state
                _verify_automatic(apt, uris, policy)
                state["apt_downloads_isolated"] = True
                if state["apt_legacy_policy_security_only"] is False:
                    raise DistroError(str(state["apt_legacy_policy_error"]))
                state["apt_policy_security_only"] = True
                state["apt_conf_current"] = True
            except PermissionError:
                state["apt_policy_error"] = "private apt-daily runtime unverified; retry as root"
            except (CommandError, DistroError, OSError, ValueError) as exc:
                state["apt_conf_current"] = False
                state["apt_policy_security_only"] = False
                if state["apt_downloads_isolated"] is None:
                    state["apt_downloads_isolated"] = False
                state["apt_policy_error"] = str(exc)
    except (CommandError, DistroError, OSError, ValueError) as exc:
        state["security_source_error"] = str(exc)
    return state


def _write_source(path: Path, release: Release, components: tuple[str, ...]) -> None:
    if path.exists() or path.is_symlink():
        raise DistroError(f"managed APT security source already exists but is ineffective: {path}")
    write_dropin(
        path,
        render_template(
            SOURCE_TEMPLATE,
            uri=release.uri,
            suite=release.suite,
            arch=release.arch,
            keyring=str(release.keyring),
            components=" ".join(components),
        ),
    )


def _verify_policy(dump: str, patterns: tuple[str, ...]) -> None:
    effective = []
    for line in dump.splitlines():
        if not line.lower().startswith(
            ("unattended-upgrade::allowed-origins", "unattended-upgrade::origins-pattern")
        ):
            continue
        match = re.fullmatch(
            r'Unattended-Upgrade::(Allowed-Origins|Origins-Pattern)(::)? "([^"]*)";',
            line,
            re.IGNORECASE,
        )
        if match is None:
            raise DistroError("cannot verify effective unattended-upgrades origin policy")
        name, child, value = match.groups()
        if name.lower() == "origins-pattern" and child:
            effective.append(value)
        elif value:
            raise DistroError("effective unattended-upgrades origin policy is not security-only")
    if not patterns or sorted(effective) != sorted(patterns):
        raise DistroError("effective unattended-upgrades origin policy is not security-only")


def _reject_admin_exclusions(runner: Runner) -> None:
    for line in runner.capture(["apt-config", "dump"]).splitlines():
        if not re.match(r"unattended-upgrade::package-(blacklist|whitelist)", line, re.I):
            continue
        if re.fullmatch(r'Unattended-Upgrade::Package-(?:Blacklist|Whitelist) "";', line, re.I):
            continue
        if re.fullmatch(
            r'Unattended-Upgrade::Package-Whitelist-Strict "(?:false|no|0|)";', line, re.I
        ):
            continue
        raise DistroError("local unattended package exclusions are unsupported by isolated APT")
    output = runner.capture(
        [
            "apt-config",
            "shell",
            "PREF",
            "Dir::Etc::preferences/f",
            "PREFS",
            "Dir::Etc::preferencesparts/d",
        ]
    )
    words = shlex.split(output)
    paths = dict(word.split("=", 1) for word in words if "=" in word)
    if (
        len(words) != 2
        or set(paths) != {"PREF", "PREFS"}
        or not all(Path(p).is_absolute() for p in paths.values())
    ):
        raise DistroError("cannot verify the host's APT pinning policy")
    candidates = [Path(paths["PREF"])]
    try:
        candidates.extend(
            path
            for path in Path(paths["PREFS"]).iterdir()
            if path.suffix in {"", ".pref"} and re.fullmatch(r"[a-zA-Z0-9_.-]+", path.name)
        )
    except FileNotFoundError:
        pass
    for path in candidates:
        if not path.is_file():
            continue
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (FileNotFoundError, IsADirectoryError):
            continue
        if any(line.strip() and not line.lstrip().startswith("#") for line in lines):
            raise DistroError(f"local APT pinning is unsupported by isolated APT: {path}")


def _verify_automatic(
    apt: AptSecurity,
    uris: set[str],
    policy: MaintenancePolicy | None,
) -> None:
    if policy is None:
        verify_timer(apt.runner)
    else:
        verify_maintenance_timer(apt.runner, policy.calendar)
    _reject_admin_exclusions(apt.runner)
    with isolated_view(apt, uris, probe=True) as view:
        _verify_policy(view.verify_config(), view.patterns)


def _security_upgrade(
    apt: AptSecurity,
    uris: set[str],
    *,
    window: tuple[datetime, datetime] | None = None,
) -> None:
    with isolated_view(apt, uris, window=window) as view:
        view.refresh()
        _verify_policy(view.verify_config(), view.patterns)
        _reject_admin_exclusions(apt.runner)
        view.security_upgrade()


def _automatic_sources(apt: AptSecurity) -> set[str]:
    _reject_admin_exclusions(apt.runner)
    uris = apt.sources()
    apt.require_keyring()
    if not uris:
        raise DistroError("no persistently scoped security source for apt-daily")
    return uris


def _require_committed_timer(policy: MaintenancePolicy | None) -> None:
    if maintenance_timer_pending():
        raise DistroError(PENDING_MAINTENANCE)
    if policy is None and maintenance_timer_guarded():
        raise DistroError("maintenance timer is configured but its trusted policy is missing")


def _run_windowed(runner: Runner, policy: MaintenancePolicy) -> None:
    now = _now()
    window = policy.next_window(clock=lambda: now)
    start, end = window
    if not start <= now < end:
        _record_outcome("window-closed")
        return

    def open_now() -> bool:
        return start <= _now() < end

    try:
        verify_maintenance_timer(runner, policy.calendar)
        apt = AptSecurity(runner)
        uris = _automatic_sources(apt)
        if not open_now():
            _record_outcome("window-closed")
            return
        _security_upgrade(apt, uris, window=window)
        if not _installed(runner, NEEDRESTART) and open_now():
            try:
                with isolated_view(
                    apt, uris, include_base=True, missing_only=True, window=window
                ) as view:
                    view.refresh()
                    _reject_admin_exclusions(runner)
                    view.install([NEEDRESTART], recommends=False)
            except (WindowClosed, *ERRORS):
                # Never block or fail completed security upgrades if optional
                # needrestart bootstrap misses the window or fails;
                # collect_restart_report degrades to scan_status="unavailable".
                pass
        report = collect_restart_report(runner)
    except WindowClosed:
        _record_outcome("window-closed")
        return
    except ERRORS:
        _record_outcome("failed")
        raise
    _record_outcome(
        "completed",
        report=asdict(report),
        restart_mode="report-only",
        restart_services=policy.restart_services,
    )


def automatic_main(*, windowed: bool = False) -> int:
    """Entry point for the independently installed root-owned apt-daily worker."""
    try:
        _assert_run()
        with locked_target(CONTROL_PATH):
            policy = read_policy()
            _require_committed_timer(policy)
            if windowed:
                if policy is None:
                    raise DistroError("trusted maintenance policy is missing")
                _run_windowed(Runner(), policy)
            else:
                if policy is not None:
                    raise DistroError("maintenance policy requires the trusted --windowed worker")
                apt = AptSecurity(Runner())
                _security_upgrade(apt, _automatic_sources(apt))
    except ERRORS as exc:
        print(f"lhm apt-daily: {exc}", flush=True)
        return 1
    return 0


class UpdatesModule:
    name = "updates"
    description = "upgrade APT, bootstrap missing tools, and scope automatic security upgrades"
    implemented = True

    def apply(
        self,
        runner: Runner,
        *,
        security_only: bool = False,
        maintenance_window: str | None = None,
        timezone: str | None = None,
        restart_services: tuple[str, ...] = (),
    ) -> list[StepResult]:
        try:
            requested = None
            if maintenance_window is not None:
                if timezone is None or security_only:
                    raise DistroError("maintenance setup requires a timezone and no upgrade option")
                if restart_services:
                    raise DistroError("automatic service restart is unsupported; use report-only")
                requested = parse_policy(maintenance_window, timezone)
            elif timezone is not None or restart_services:
                raise DistroError("timezone and restart services require a maintenance window")
            terminal = self._check_policy(runner, read_policy(), requested, security_only)
            if terminal is not None:
                return terminal
            actions = (
                [f"configure maintenance policy: {requested.window} UTC (no upgrades)"]
                if requested is not None
                else self._legacy_actions(security_only)
            )
            if runner.dry_run or not mutations_allowed():
                if self._host_is_debian():
                    actions[0] += (
                        "; if needed, preview Debian /etc/apt/sources.list migration and "
                        "require interactive approval before creating a private numbered backup "
                        "and migrating"
                    )
                print("Plan (updates):")
                for action in actions:
                    print(f"  - {action}")
                return [StepResult(action, Status.PLANNED) for action in actions]
            plan = ["Plan (updates):", *(f"  - {action}" for action in actions)]
            if not confirm_once(plan):
                return [StepResult("updates", Status.ABORTED, "aborted; no changes made")]

            _assert_run()
            with locked_target(CONTROL_PATH):
                current = read_policy()
                terminal = self._check_policy(runner, current, requested, security_only)
                if terminal is not None:
                    return terminal
                if requested is not None:
                    return self._configure_window(
                        runner, requested, policy_present=current is not None
                    )
                return self._apply_legacy(runner, security_only)
        except ERRORS as exc:
            return [StepResult("updates", Status.FAIL, str(exc))]

    @staticmethod
    def _host_is_debian() -> bool:
        try:
            return _os_release().get("ID") == "debian"
        except (OSError, UnicodeError):
            return False

    @staticmethod
    def _check_policy(
        runner: Runner,
        current: MaintenancePolicy | None,
        requested: MaintenancePolicy | None,
        security_only: bool,
    ) -> list[StepResult] | None:
        if requested is None:
            _require_committed_timer(current)
        if current is None:
            return None
        if requested is not None:
            if current == requested:
                return None
            raise DistroError("existing maintenance policy conflict; left unchanged")
        if security_only:
            if runner.dry_run or not mutations_allowed():
                return [StepResult("use the trusted maintenance worker", Status.PLANNED)]
            verify_maintenance_timer(runner, current.calendar)
            if not current.in_window(clock=_now):
                return [StepResult("updates", Status.SKIPPED, "maintenance window is closed")]
        raise DistroError(NO_MANUAL_UPGRADE)

    @staticmethod
    def _legacy_actions(security_only: bool) -> list[str]:
        actions = ["ensure apt security source (create dedicated source only if missing)"]
        if not security_only:
            actions.extend(["apt update", "verify authenticated security index", "apt upgrade"])
        actions.append("install missing tools from an isolated distro base and security view")
        if security_only:
            actions.extend(["verify security-only policy", "isolated apt-get security upgrade"])
        actions.append("verify and configure apt-daily with a trusted isolated helper")
        return actions

    @staticmethod
    def _ensure_sources(apt: AptSecurity, results: list[StepResult]) -> set[str] | None:
        try:
            migration = plan_primary_migration(apt)
        except CommandError as exc:
            raise DistroError(redact(str(exc))) from exc
        if migration is None:
            uris = apt.sources()
            apt.require_keyring()
        else:
            apt.require_keyring()
            if not confirm_once(migration.consent(), allow_bypass=False):
                results.append(StepResult("updates", Status.ABORTED, "no APT sources changed"))
                return None
            apt.require_keyring()
            backup, uris = apply_primary_migration(apt, migration)
            results.append(
                StepResult(
                    f"migrate {migration.source.path}",
                    Status.CHANGED,
                    f"original saved at {backup}",
                )
            )
        if not uris:
            path = apt.managed_source()
            _write_source(path, apt.release, apt.components)
            results.append(StepResult(f"write {path}", Status.CHANGED))
            uris = apt.sources()
            if uris != {apt.release.uri}:
                raise DistroError("managed APT security source is not effective")
        return uris

    def _configure_window(
        self,
        runner: Runner,
        requested: MaintenancePolicy,
        *,
        policy_present: bool,
    ) -> list[StepResult]:
        results: list[StepResult] = []
        try:
            preflight_timer(runner)
            _reject_admin_exclusions(runner)
            apt = AptSecurity(runner)
            uris = self._ensure_sources(apt, results)
            if uris is None:
                return results
            self._verify_configuration(apt, uris)
            # The timer leaves a durable pending gate through activation. Do not
            # clear it until the trusted policy has been durably published.
            changed = configure_maintenance_timer(
                runner, requested.calendar, policy_present=policy_present
            )
            written = False
            if not policy_present:
                if not maintenance_timer_pending():
                    raise DistroError(
                        "trusted pending timer marker required before policy publication"
                    )
                written = write_policy(requested) == "written"
            ensure_policy_durable(requested)
            complete_maintenance_timer(runner, requested.calendar)
        except ERRORS as exc:
            results.append(StepResult("updates", Status.FAIL, str(exc)))
        else:
            results.append(
                StepResult(
                    "maintenance policy",
                    Status.CHANGED if changed or written else Status.OK,
                    f"{requested.window} UTC; no packages changed",
                )
            )
        return results

    def _apply_legacy(self, runner: Runner, security_only: bool) -> list[StepResult]:
        backend = AptBackend(runner)
        results: list[StepResult] = []
        try:
            preflight_timer(runner)
            _reject_admin_exclusions(runner)
            apt = AptSecurity(runner)
            assert_dpkg_clean(apt)
            uris = self._ensure_sources(apt, results)
            if uris is None:
                return results
            if not security_only:
                apt.refresh()
                results.append(StepResult("apt update", Status.CHANGED, "package lists refreshed"))
                sites = apt.verify(uris)
                results.append(StepResult("verify security index", Status.OK, ", ".join(sites)))
                backend.upgrade()
                results.append(StepResult("apt upgrade", Status.CHANGED))
            inventory = _inventory(apt)
            missing = [
                pkg
                for pkg, installed in inventory.items()
                if not installed and (pkg != HTTPS_PACKAGE or apt.legacy_https)
            ]
            if missing:
                with isolated_view(
                    apt, uris, include_base=True, missing_only=security_only
                ) as view:
                    view.refresh()
                    view.install(missing)
                results.append(
                    StepResult("install missing packages", Status.CHANGED, ", ".join(missing))
                )
            if security_only:
                _security_upgrade(apt, uris)
                results.append(StepResult("security upgrade", Status.CHANGED, "isolated APT view"))
            self._configure_automatic(apt, uris, results)
        except ERRORS as exc:
            results.append(StepResult("updates", Status.FAIL, str(exc)))
        return results

    @staticmethod
    def _verify_configuration(apt: AptSecurity, uris: set[str]) -> None:
        with isolated_view(apt, uris, probe=True) as view:
            _verify_policy(view.verify_config(), view.patterns)
            if _read_conf() is not None:
                # Keep legacy/local host policy intact and report a conflict.
                _verify_policy(apt.runner.capture(["apt-config", "dump"]), view.patterns)

    def _configure_automatic(
        self,
        apt: AptSecurity,
        uris: set[str],
        results: list[StepResult],
    ) -> None:
        try:
            _reject_admin_exclusions(apt.runner)
            self._verify_configuration(apt, uris)
            changed = configure_timer(apt.runner)
        except ERRORS as exc:
            results.append(StepResult("verify", Status.FAIL, str(exc)))
        else:
            results.append(
                StepResult(
                    "verify",
                    Status.CHANGED if changed else Status.OK,
                    "apt-daily ExecStart and effective isolated security policy verified",
                )
            )
