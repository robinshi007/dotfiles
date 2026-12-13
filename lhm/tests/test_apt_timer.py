import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from lhm.core import apt_timer
from lhm.core.distro import DistroError
from lhm.core.runner import Runner


@pytest.fixture(autouse=True)
def trusted_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(apt_timer, "_TRUST_ROOT", tmp_path)
    monkeypatch.setattr(apt_timer, "_ROOT_UID", os.geteuid())


@pytest.mark.parametrize(
    "override",
    [
        "none",
        "before",
        "after",
        "inactive",
        "wrong-trigger",
        "fingerprint",
    ],
)
def test_apt_daily_preserves_unknown_execstart_and_rolls_back(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    override: str,
) -> None:
    helper = tmp_path / "helper"
    primary = tmp_path / "apt-daily-upgrade.service.d/51-lhm.conf"
    download = tmp_path / "apt-daily.service.d/51-lhm.conf"
    monkeypatch.setattr(apt_timer, "HELPER", helper)
    monkeypatch.setattr(apt_timer, "DROPIN", primary)
    monkeypatch.setattr(apt_timer, "DOWNLOAD_DROPIN", download)
    monkeypatch.setattr(
        apt_timer, "verify_runtime_tree", lambda path, fd: "lhm-apt-security-v3 fixture"
    )
    monkeypatch.setattr(
        apt_timer, "runtime_identity", lambda root=None: "lhm-apt-security-v3 fixture"
    )
    runtime = tmp_path / ".lhm-apt-security.ABCDEF12"
    runtime.mkdir(mode=0o755)
    helper.write_text(apt_timer.LAUNCHER.format(runtime=runtime), encoding="ascii")
    helper.chmod(0o755)
    reloads = []

    def exec_fn(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        out = ""
        if cmd in ([str(helper), "--probe"], [str(helper), "--probe", "--windowed"]):
            out = "different\n" if override == "fingerprint" else "lhm-apt-security-v3 fixture\n"
        elif cmd[1:3] == ["show", "--property=Triggers"]:
            out = "other.service\n" if override == "wrong-trigger" else f"{apt_timer.UNIT}\n"
        elif cmd[1] == "show":
            unit = cmd[-1]
            path = primary if unit == apt_timer.UNIT else download
            if unit == apt_timer.UNIT and (
                override == "before" or (override == "after" and path.exists())
            ):
                executable, argv = "/local/custom", "/local/custom"
            elif path.exists():
                argv = path.read_text(encoding="utf-8").splitlines()[-1].removeprefix("ExecStart=")
                executable = argv.split()[0]
            else:
                executable = apt_timer.STOCK
                mode = "install" if unit == apt_timer.UNIT else "update"
                argv = f"{executable} {mode}"
            out = f"{{ path={executable} ; argv[]={argv} ; ignore_errors=no ; start_time=[n/a] }}"
        elif cmd[1] == "daemon-reload":
            reloads.append(cmd)
        elif cmd[1] == "is-enabled":
            assert cmd == ["systemctl", "is-enabled", "apt-daily-upgrade.timer"]
            out = "enabled\n"
        else:
            assert cmd == ["systemctl", "is-active", "apt-daily-upgrade.timer"]
            if override == "inactive":
                return subprocess.CompletedProcess(cmd, 3, "inactive\n", "")
            out = "active\n"
        return subprocess.CompletedProcess(cmd, 0, out, "")

    runner = Runner(exec_fn=exec_fn)
    if override == "none":
        assert apt_timer.configure_timer(runner) is True
        assert primary.read_text().endswith(f"ExecStart={helper}\n")
        assert download.read_text().endswith("ExecStart=/usr/bin/apt-get -q update\n")
        assert apt_timer.configure_timer(runner) is False
        assert len(reloads) == 1
    else:
        with pytest.raises(
            DistroError, match="local|trusted isolated|not active|not trigger|fingerprint"
        ):
            apt_timer.configure_timer(runner)
        assert not primary.exists() and not download.exists()
        assert len(reloads) == (2 if override == "after" else 0)


def test_no_op_root_helper_conflict_stops_before_executing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    helper = tmp_path / "lhm-apt-security"
    helper.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
    monkeypatch.setattr(apt_timer, "HELPER", helper)
    helper.chmod(0o755)

    def unexpected(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        pytest.fail(f"unverified helper or systemd command was executed: {cmd}")

    with pytest.raises(DistroError, match="dedicated installer's launcher"):
        apt_timer.configure_timer(Runner(exec_fn=unexpected))


def test_timer_refuses_symlinked_or_writable_helper(tmp_path: Path) -> None:
    checkout = tmp_path / "helper"
    checkout.write_text("not a trusted executable\n")
    checkout.chmod(0o777)
    link = tmp_path / "link"
    link.symlink_to(checkout)
    for path in (checkout, link):
        with pytest.raises(DistroError, match="untrusted"):
            apt_timer._trusted_path(path, executable=True)


@pytest.mark.parametrize("mode", [0o644, 0o055, 0o775])
def test_helper_requires_owner_execute_and_no_other_writers(tmp_path: Path, mode: int) -> None:
    helper = tmp_path / "helper"
    helper.touch(mode=0o755)
    helper.chmod(mode)
    with pytest.raises(DistroError, match="untrusted"):
        apt_timer._trusted_path(helper, executable=True)


@pytest.mark.parametrize("unsafe", ["symlink-parent", "hardlink", "writable", "fifo"])
def test_read_and_sync_refuse_untrusted_dropin(tmp_path: Path, unsafe: str) -> None:
    directory = tmp_path / "units"
    directory.mkdir(mode=0o755)
    path = directory / "dropin"
    if unsafe == "fifo":
        os.mkfifo(path)
    else:
        path.touch(mode=0o644)
        if unsafe == "symlink-parent":
            directory.rename(tmp_path / "real")
            directory.symlink_to(tmp_path / "real")
        elif unsafe == "hardlink":
            (directory / "link").hardlink_to(path)
        else:
            directory.chmod(0o775)
    for operation in (apt_timer._dropin_text, apt_timer._sync_path):
        with pytest.raises(DistroError, match="untrusted"):
            operation(path)


CALENDAR = "Mon *-*-* 03:00:00 UTC"
LATER = "Fri *-*-* 23:45:00 UTC"


@dataclass
class FakeSystemd:
    helper: Path
    paths: dict[str, Path]
    loaded: dict[str, str] = field(default_factory=dict)
    loaded_guards: set[str] = field(default_factory=set)
    blocked: list[str] = field(default_factory=list)
    executed: list[str] = field(default_factory=list)
    calls: list[list[str]] = field(default_factory=list)
    overrides: dict[str, str] = field(default_factory=dict)
    after_reload: dict[str, str] = field(default_factory=dict)
    after_start: dict[str, str] = field(default_factory=dict)
    trigger_overrides: dict[str, str] = field(default_factory=dict)
    condition_overrides: dict[str, str] = field(default_factory=dict)
    timestamps: dict[str, str] = field(default_factory=dict)
    inactive_timestamp: str = "0"
    enabled: str = "enabled"
    active: str = "active"
    download_enabled: str = "enabled"
    download_active: str = "active"
    service_state: str = "inactive"
    service_job: str = ""
    download_service_state: str = "inactive"
    download_service_job: str = ""
    start_error: bool = False
    enable_error: bool = False
    old_probe: bool = False
    fire_at_stop: bool = False

    def __call__(self, cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        self.calls.append(cmd)
        rc, out = 0, ""
        if cmd[0] == str(self.helper):
            assert cmd[1:] in (["--probe"], ["--probe", "--windowed"])
            out = "old\n" if self.old_probe else "lhm-apt-security-v3 fixture\n"
        elif cmd[0] == "busctl":
            out = self.bus(cmd)
        else:
            assert cmd[0] == "systemctl"
            match cmd[1]:
                case "show":
                    out = self.show(cmd)
                case "daemon-reload":
                    self.reload()
                case "start":
                    if cmd[2:] == [apt_timer.TIMER]:
                        assert self.enabled == "enabled"
                        self.active = "active"
                        assert "Persistent=false\n" in self.loaded[apt_timer.TIMER]
                        self.fire(apt_timer.UNIT)
                        if self.start_error:
                            self.start_error = False
                            rc = 1  # May have started despite command failure.
                    else:
                        assert cmd[2:] == [apt_timer.DOWNLOAD_TIMER]
                        assert self.loaded[apt_timer.DOWNLOAD_UNIT].endswith(
                            "ExecStart=/usr/bin/apt-get -q update\n"
                        )
                        assert (
                            self.loaded[apt_timer.DOWNLOAD_TIMER] == "[Timer]\nPersistent=false\n"
                        )
                        self.download_active = "active"
                        self.fire(apt_timer.DOWNLOAD_UNIT)
                case "enable":
                    if cmd[2:] == [apt_timer.TIMER]:
                        assert self.active == "inactive"
                        assert f"{self.helper} --windowed" in self.loaded[apt_timer.UNIT]
                        assert "OnCalendar=" in self.loaded[apt_timer.TIMER]
                        self.enabled = "enabled"
                        if self.enable_error:
                            rc = 1
                    else:
                        assert cmd[2:] == [apt_timer.DOWNLOAD_TIMER]
                        assert self.download_active == "inactive"
                        self.download_enabled = "enabled"
                case "stop":
                    assert cmd[2:] == [apt_timer.DOWNLOAD_TIMER, apt_timer.TIMER]
                    assert apt_timer.maintenance_timer_pending()
                    assert self.loaded_guards == {apt_timer.UNIT, apt_timer.DOWNLOAD_UNIT}
                    self.active = self.download_active = "inactive"
                    if self.fire_at_stop:
                        self.service_state = "activating"
                case "disable":
                    assert cmd[2:] == [apt_timer.DOWNLOAD_TIMER, apt_timer.TIMER]
                    assert apt_timer.maintenance_timer_pending()
                    self.enabled = self.download_enabled = "disabled"
                case _:
                    pytest.fail(f"unexpected command: {cmd}")
        return subprocess.CompletedProcess(cmd, rc, out, "")

    def reload(self) -> None:
        self.loaded = {unit: path.read_text() for unit, path in self.paths.items() if path.exists()}
        self.loaded_guards = {
            unit for unit in (apt_timer.DOWNLOAD_UNIT, apt_timer.UNIT) if self.guard(unit).exists()
        }

    def guard(self, unit: str) -> Path:
        return self.paths[unit].with_name("50-lhm-maintenance-guard.conf")

    def fire(self, unit: str) -> None:
        if unit in self.loaded_guards and apt_timer.maintenance_timer_pending():
            self.blocked.append(unit)
        else:
            self.executed.append(unit)

    def show(self, cmd: list[str]) -> str:
        unit = cmd[-1]
        if cmd[2] == "--property=ExecStart":
            loaded = self.loaded.get(unit)
            if loaded is None:
                mode = "install" if unit == apt_timer.UNIT else "update"
                argv = f"{apt_timer.STOCK} {mode}"
            else:
                argv = loaded.splitlines()[-1].removeprefix("ExecStart=")
            if apt_timer.TIMER in self.loaded:
                argv = self.after_reload.get(f"exec:{unit}", argv)
            return f"{{ path={argv.split()[0]} ; argv[]={argv} ; ignore_errors=no ; }}"
        assert cmd[2] == "--all"
        path = self.paths[unit]
        guard = self.guard(unit)
        paths = ([str(guard)] if unit in self.loaded_guards else []) + (
            [str(path)] if unit in self.loaded else []
        )
        stale = (unit in self.loaded_guards) != guard.exists() or (
            self.loaded.get(unit) != (path.read_text() if path.exists() else None)
        )
        properties = {
            "FragmentPath": f"/usr/lib/systemd/system/{unit}",
            "LoadState": "loaded",
            "NeedDaemonReload": "yes" if stale else "no",
            "DropInPaths": " ".join(paths),
            "ActiveState": self.service_state
            if unit == apt_timer.UNIT
            else self.download_service_state,
            "Job": self.service_job if unit == apt_timer.UNIT else self.download_service_job,
        }
        if unit in (apt_timer.TIMER, apt_timer.DOWNLOAD_TIMER):
            managed = self.loaded.get(unit, "")
            upgrade = unit == apt_timer.TIMER
            active = self.active if upgrade else self.download_active
            properties.update(
                UnitFileState=self.enabled if upgrade else self.download_enabled,
                ActiveState=active,
                Job="",
                SubState="waiting" if active == "active" else "dead",
                Triggers=apt_timer.UNIT if upgrade else apt_timer.DOWNLOAD_UNIT,
                Persistent="no" if managed else "yes",
                RandomizedDelayUSec="0" if managed and upgrade else ("1h" if upgrade else "12h"),
                AccuracyUSec="1s" if managed and upgrade else "1min",
            )
            if upgrade:
                properties.update(self.overrides)
            if managed:
                properties.update(self.after_reload)
                if self.active == "active":
                    properties.update(self.after_start)
        names = cmd[3].removeprefix("--property=").split(",")
        return "".join(f"{name}={properties[name]}\n" for name in names)

    def bus(self, cmd: list[str]) -> str:
        assert cmd[:4] == ["busctl", "--system", "get-property", "org.freedesktop.systemd1"]
        prefix = "/org/freedesktop/systemd1/unit/"
        if cmd[5:] == ["org.freedesktop.systemd1.Unit", "Conditions"]:
            unit = {
                prefix + "apt_2ddaily_2eservice": apt_timer.DOWNLOAD_UNIT,
                prefix + "apt_2ddaily_2dupgrade_2eservice": apt_timer.UNIT,
            }[cmd[4]]
            if unit not in self.loaded_guards:
                return 'a(sbbsi) 1 "ConditionACPower" false false "true" 0\n'
            guard = (self.guard(unit).read_text().splitlines()[-1]).split("=!", 1)[1]
            return self.condition_overrides.get(
                unit,
                f'a(sbbsi) 2 "ConditionPathExists" false true "{guard}" 0 '
                '"ConditionACPower" false false "true" 0\n',
            )
        upgrade = cmd[4] == prefix + "apt_2ddaily_2dupgrade_2etimer"
        assert upgrade or cmd[4] == prefix + "apt_2ddaily_2etimer"
        assert cmd[5] == "org.freedesktop.systemd1.Timer"
        managed = self.loaded.get(apt_timer.TIMER, "") if upgrade else ""
        calendar = "*-*-* 06:00:00" if upgrade else "*-*-* 06,18:00:00"
        if managed:
            calendar = managed.splitlines()[2].removeprefix("OnCalendar=")
        active = self.active if upgrade else self.download_active
        timestamp = (
            self.timestamps.get(calendar, "1796007600000000")
            if active == "active"
            else self.inactive_timestamp
        )
        values = {
            "TimersCalendar": f'a(sst) 1 "OnCalendar" "{calendar}" {timestamp}',
            "TimersMonotonic": "a(stt) 0",
            "OnClockChange": "b false",
            "OnTimezoneChange": "b false",
        }
        if upgrade:
            values.update(self.trigger_overrides)
        return "".join(f"{values[name]}\n" for name in cmd[6:] if values[name])

    @property
    def mutations(self) -> list[str]:
        return [cmd[1] for cmd in self.calls if cmd[0] == "systemctl" and cmd[1] != "show"]


@pytest.fixture
def systemd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeSystemd:
    helper = tmp_path / "worker"
    runtime = tmp_path / ".lhm-apt-security.ABCDEF12"
    runtime.mkdir(mode=0o755)
    helper.write_text(apt_timer.LAUNCHER.format(runtime=runtime), encoding="ascii")
    helper.chmod(0o755)
    monkeypatch.setattr(apt_timer, "HELPER", helper)
    monkeypatch.setattr(
        apt_timer, "verify_runtime_tree", lambda path, fd: "lhm-apt-security-v3 fixture"
    )
    monkeypatch.setattr(
        apt_timer, "runtime_identity", lambda root=None: "lhm-apt-security-v3 fixture"
    )
    units = tmp_path / "units"
    units.mkdir(mode=0o755)
    paths = {}
    for constant, unit in (
        ("TIMER_DROPIN", apt_timer.TIMER),
        ("DOWNLOAD_TIMER_DROPIN", apt_timer.DOWNLOAD_TIMER),
        ("DROPIN", apt_timer.UNIT),
        ("DOWNLOAD_DROPIN", apt_timer.DOWNLOAD_UNIT),
    ):
        path = units / f"{unit}.d" / "51-lhm.conf"
        monkeypatch.setattr(apt_timer, constant, path)
        paths[unit] = path
    return FakeSystemd(helper, paths)


@pytest.mark.parametrize("initially_active", [True, False])
def test_configure_weekly_timer_binds_windowed_worker_before_activation(
    systemd: FakeSystemd, initially_active: bool
) -> None:
    if not initially_active:
        systemd.enabled, systemd.active = "disabled", "inactive"
        systemd.download_enabled, systemd.download_active = "disabled", "inactive"
    runner = Runner(exec_fn=systemd)
    assert apt_timer.configure_maintenance_timer(runner, CALENDAR)
    assert systemd.loaded[apt_timer.TIMER] == (
        f"[Timer]\nOnCalendar=\nOnCalendar={CALENDAR}\n"
        "Persistent=false\nRandomizedDelaySec=0\nAccuracySec=1s\n"
    )
    assert systemd.loaded[apt_timer.UNIT].endswith(f"ExecStart={systemd.helper} --windowed\n")
    assert systemd.loaded[apt_timer.DOWNLOAD_UNIT].endswith(
        "ExecStart=/usr/bin/apt-get -q update\n"
    )
    assert not systemd.executed
    apt_timer.verify_maintenance_timer(runner, CALENDAR)
    assert not apt_timer.configure_maintenance_timer(runner, CALENDAR)
    assert apt_timer.maintenance_timer_pending()
    apt_timer.complete_maintenance_timer(runner, CALENDAR)
    assert not apt_timer.maintenance_timer_pending()
    assert systemd.mutations == [
        "daemon-reload",
        "stop",
        "disable",
        "daemon-reload",
        "enable",
        "start",
    ] + (["enable", "start"] if initially_active else [])


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("DropInPaths", "/etc/systemd/system/timer.d/local.conf"),
        ("FragmentPath", "/etc/systemd/system/apt-daily-upgrade.timer"),
        ("NeedDaemonReload", "yes"),
        ("UnitFileState", "enabled-runtime"),
        ("Job", "14"),
        ("Persistent", "no"),
        ("RandomizedDelayUSec", "30min"),
        ("AccuracyUSec", "1s"),
    ],
)
def test_maintenance_rejects_local_timer_override_before_mutation(
    systemd: FakeSystemd, key: str, value: str
) -> None:
    systemd.overrides[key] = value
    with pytest.raises(DistroError, match="override|unknown"):
        apt_timer.configure_maintenance_timer(Runner(exec_fn=systemd), CALENDAR)
    assert not systemd.mutations
    assert not any(path.parent.exists() for path in systemd.paths.values())


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("TimersCalendar", 'a(sst) 1 "OnCalendar" "*-*-* 07:00:00" 0'),
        ("TimersMonotonic", 'a(stt) 1 "OnBootUSec" 300000000 0'),
        ("TimersMonotonic", ""),
        ("OnClockChange", "b true"),
        ("OnTimezoneChange", "b true"),
        ("OnTimezoneChange", ""),
    ],
)
def test_maintenance_rejects_unknown_or_extra_typed_triggers(
    systemd: FakeSystemd, key: str, value: str
) -> None:
    systemd.trigger_overrides[key] = value
    with pytest.raises(DistroError, match="triggers"):
        apt_timer.configure_maintenance_timer(Runner(exec_fn=systemd), CALENDAR)
    assert not systemd.mutations


@pytest.mark.parametrize("timestamp", ["0", "1796007600000000", "18446744073709551615"])
def test_maintenance_accepts_typed_calendar_timestamp_while_inactive(
    systemd: FakeSystemd, timestamp: str
) -> None:
    systemd.inactive_timestamp = timestamp
    runner = Runner(exec_fn=systemd)
    assert apt_timer.configure_maintenance_timer(runner, CALENDAR)
    apt_timer.complete_maintenance_timer(runner, CALENDAR)


def test_maintenance_rolls_back_waiting_timer_missing_next_elapse(systemd: FakeSystemd) -> None:
    systemd.timestamps[CALENDAR] = "18446744073709551615"
    with pytest.raises(DistroError, match="unknown.*state.*left disabled"):
        apt_timer.configure_maintenance_timer(Runner(exec_fn=systemd), CALENDAR)
    assert apt_timer.maintenance_timer_pending()
    assert systemd.enabled == systemd.download_enabled == "disabled"


@pytest.mark.parametrize(
    ("base", "next_elapse"),
    [
        ("2026-11-29 23:59:00 UTC", "Mon 2026-11-30 03:00:00 UTC"),
        ("2026-11-30 03:00:01 UTC", "Mon 2026-12-07 03:00:00 UTC"),
    ],
)
def test_systemd_weekly_calendar_offline(base: str, next_elapse: str) -> None:
    analyze = shutil.which("systemd-analyze")
    if analyze is None:
        pytest.skip("systemd-analyze unavailable")
    result = subprocess.run(
        [analyze, "calendar", f"--base-time={base}", CALENDAR],
        env={**os.environ, "TZ": "UTC", "LC_ALL": "C"},
        check=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert f"Next elapse: {next_elapse}" in result.stdout


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("service_state", "activating"),
        ("download_service_state", "active"),
        ("service_job", "15"),
        ("download_service_job", "15"),
    ],
)
def test_maintenance_refuses_busy_or_queued_services(
    systemd: FakeSystemd, field: str, value: str
) -> None:
    setattr(systemd, field, value)
    with pytest.raises(DistroError, match="is not idle"):
        apt_timer.configure_maintenance_timer(Runner(exec_fn=systemd), CALENDAR)
    assert not systemd.mutations


def test_maintenance_rechecks_upgrade_idle_after_stopping_timer(systemd: FakeSystemd) -> None:
    systemd.fire_at_stop = True
    with pytest.raises(DistroError, match="is not idle"):
        apt_timer.configure_maintenance_timer(Runner(exec_fn=systemd), CALENDAR)
    assert systemd.mutations == ["daemon-reload", "stop", "disable", "stop", "disable"]
    assert apt_timer.maintenance_timer_pending()
    assert not any(path.exists() for path in systemd.paths.values())


def test_maintenance_rejects_stale_helper_before_systemd_calls(systemd: FakeSystemd) -> None:
    systemd.old_probe = True
    with pytest.raises(DistroError, match="fingerprint"):
        apt_timer.configure_maintenance_timer(Runner(exec_fn=systemd), CALENDAR)
    assert systemd.calls == [[str(systemd.helper), "--probe", "--windowed"]]


@pytest.mark.parametrize("windowed", [False, True])
@pytest.mark.parametrize(
    "invalid",
    ["lhm-apt-security-v2 fixture\n", "unknown\n", "lhm-apt-security-v3 fixture\n\n"],
)
def test_both_probes_must_match_exactly(systemd: FakeSystemd, windowed: bool, invalid: str) -> None:
    calls: list[list[str]] = []

    def probe(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        out = "lhm-apt-security-v3 fixture\n" if len(calls) == 1 else invalid
        return subprocess.CompletedProcess(cmd, 0, out, "")

    with pytest.raises(DistroError, match="--upgrade --from"):
        apt_timer._verify_helper(Runner(exec_fn=probe), windowed=windowed)
    plain = [str(systemd.helper), "--probe"]
    assert sorted(calls) == [plain, [*plain, "--windowed"]]


@pytest.mark.parametrize("failure", ["triggers", "exec", "start", "enable", "after-start"])
def test_maintenance_activation_failure_restores_prior_state(
    systemd: FakeSystemd, failure: str
) -> None:
    if failure == "start":
        systemd.start_error = True
    elif failure == "triggers":
        systemd.after_reload["Triggers"] = "different.service"
    elif failure == "exec":
        systemd.after_reload[f"exec:{apt_timer.UNIT}"] = apt_timer.STOCK + " install"
    elif failure == "after-start":
        systemd.after_start["AccuracyUSec"] = "1min"
    else:
        systemd.enabled, systemd.active = "disabled", "inactive"
        systemd.enable_error = True
    with pytest.raises(DistroError, match="left disabled.*catch-up"):
        apt_timer.configure_maintenance_timer(Runner(exec_fn=systemd), CALENDAR)
    assert (systemd.enabled, systemd.active) == ("disabled", "inactive")
    assert (systemd.download_enabled, systemd.download_active) == ("disabled", "inactive")
    assert not systemd.loaded
    assert not any(path.exists() for path in systemd.paths.values())
    assert apt_timer.maintenance_timer_pending()
    assert ["systemctl", "start", apt_timer.DOWNLOAD_TIMER] not in systemd.calls
    assert systemd.mutations.count("daemon-reload") == 3


def test_maintenance_update_restores_previous_managed_calendar(systemd: FakeSystemd) -> None:
    runner = Runner(exec_fn=systemd)
    assert apt_timer.configure_maintenance_timer(runner, CALENDAR)
    apt_timer.complete_maintenance_timer(runner, CALENDAR)
    saved = systemd.loaded.copy()
    systemd.start_error = True
    with pytest.raises(DistroError, match="left disabled"):
        apt_timer.configure_maintenance_timer(runner, LATER)
    assert systemd.loaded == saved
    with pytest.raises(DistroError, match="retry"):
        apt_timer.configure_maintenance_timer(runner, CALENDAR)
    assert apt_timer.configure_maintenance_timer(runner, LATER)
    apt_timer.complete_maintenance_timer(runner, LATER)
    assert not apt_timer.maintenance_timer_pending()
    assert (systemd.download_enabled, systemd.download_active) == ("enabled", "active")


def test_maintenance_can_replace_legacy_lhm_upgrade_binding(systemd: FakeSystemd) -> None:
    for unit, command in (
        (apt_timer.UNIT, str(systemd.helper)),
        (apt_timer.DOWNLOAD_UNIT, "/usr/bin/apt-get -q update"),
    ):
        text = f"[Service]\nExecStart=\nExecStart={command}\n"
        path = systemd.paths[unit]
        path.parent.mkdir(mode=0o755)
        path.write_text(text)
        path.chmod(0o644)
        systemd.loaded[unit] = text
    runner = Runner(exec_fn=systemd)
    assert apt_timer.configure_maintenance_timer(runner, CALENDAR)
    assert systemd.loaded[apt_timer.UNIT].endswith(f"ExecStart={systemd.helper} --windowed\n")
    apt_timer.verify_maintenance_timer(runner, CALENDAR)


def test_maintenance_rejects_calendar_directive_injection(systemd: FakeSystemd) -> None:
    with pytest.raises(DistroError, match="weekly UTC"):
        apt_timer.configure_maintenance_timer(Runner(exec_fn=systemd), CALENDAR + "\nOnBootSec=0")
    assert not systemd.calls


class Interrupted(BaseException):
    """An abrupt process exit, not an exception handled by activation recovery."""


def test_maintenance_recovers_between_guard_publication_and_reload(
    systemd: FakeSystemd, monkeypatch: pytest.MonkeyPatch
) -> None:
    sync = apt_timer._sync_dropin

    def interrupted(path: Path) -> None:
        sync(path)
        if path == systemd.guard(apt_timer.DOWNLOAD_UNIT):
            raise Interrupted

    runner = Runner(exec_fn=systemd)
    with monkeypatch.context() as context:
        context.setattr(apt_timer, "_sync_dropin", interrupted)
        with pytest.raises(Interrupted):
            apt_timer.configure_maintenance_timer(runner, CALENDAR)
    assert systemd.guard(apt_timer.DOWNLOAD_UNIT).exists()
    assert not systemd.loaded_guards
    assert not apt_timer.maintenance_timer_pending()
    assert not systemd.mutations
    assert apt_timer.configure_maintenance_timer(runner, CALENDAR)
    assert not systemd.executed


def test_maintenance_reboot_after_marker_blocks_both_stock_persistent_timers(
    systemd: FakeSystemd, monkeypatch: pytest.MonkeyPatch
) -> None:
    publish = apt_timer._set_pending

    def interrupted(calendar: str, download: tuple[str, str]) -> None:
        publish(calendar, download)
        raise Interrupted

    runner = Runner(exec_fn=systemd)
    with monkeypatch.context() as context:
        context.setattr(apt_timer, "_set_pending", interrupted)
        with pytest.raises(Interrupted):
            apt_timer.configure_maintenance_timer(runner, CALENDAR)
    assert systemd.mutations == ["daemon-reload"]
    assert apt_timer.maintenance_timer_pending()
    # Boot from the durable files before either enabled distro timer was changed.
    systemd.loaded_guards.clear()
    systemd.reload()
    assert not systemd.loaded
    for service in (apt_timer.UNIT, apt_timer.DOWNLOAD_UNIT):
        systemd.fire(service)  # Simulate both timers catching up on missed events.
    assert systemd.blocked == [apt_timer.UNIT, apt_timer.DOWNLOAD_UNIT]
    assert not systemd.executed
    assert apt_timer.configure_maintenance_timer(runner, CALENDAR)
    assert not systemd.executed


def test_systemd_pending_condition_is_negated_offline(systemd: FakeSystemd) -> None:
    analyze = shutil.which("systemd-analyze")
    if analyze is None:
        pytest.skip("systemd-analyze unavailable")
    condition = apt_timer._guard_text().splitlines()[-1]
    cmd = [analyze, "condition", condition]
    assert subprocess.run(cmd, capture_output=True, timeout=5).returncode == 0
    apt_timer._pending_path().touch()
    assert subprocess.run(cmd, capture_output=True, timeout=5).returncode == 1


def test_maintenance_recovers_after_partial_dropins_before_reload(
    systemd: FakeSystemd, monkeypatch: pytest.MonkeyPatch
) -> None:
    sync = apt_timer._sync_dropin

    def interrupted(path: Path) -> None:
        sync(path)
        if path == systemd.paths[apt_timer.DOWNLOAD_TIMER]:
            raise Interrupted

    runner = Runner(exec_fn=systemd)
    with monkeypatch.context() as context:
        context.setattr(apt_timer, "_sync_dropin", interrupted)
        with pytest.raises(Interrupted):
            apt_timer.configure_maintenance_timer(runner, CALENDAR)
    assert apt_timer.maintenance_timer_pending()
    assert systemd.enabled == systemd.download_enabled == "disabled"
    assert systemd.paths[apt_timer.DOWNLOAD_TIMER].exists()
    assert not systemd.loaded
    assert apt_timer.configure_maintenance_timer(runner, CALENDAR)
    assert not systemd.executed
    apt_timer.complete_maintenance_timer(runner, CALENDAR)
    assert not apt_timer.maintenance_timer_pending()


def test_maintenance_rejects_ineffective_guard_before_pending_or_disabling(
    systemd: FakeSystemd,
) -> None:
    systemd.condition_overrides[apt_timer.UNIT] = "a(sbbsi) 0\n"
    with pytest.raises(DistroError, match="pending-transaction condition"):
        apt_timer.configure_maintenance_timer(Runner(exec_fn=systemd), CALENDAR)
    assert not apt_timer.maintenance_timer_pending()
    assert systemd.mutations == ["daemon-reload"]


def test_maintenance_stages_pending_for_matching_timers_if_policy_missing(
    systemd: FakeSystemd,
) -> None:
    runner = Runner(exec_fn=systemd)
    assert apt_timer.configure_maintenance_timer(runner, CALENDAR)
    apt_timer.complete_maintenance_timer(runner, CALENDAR)
    before = systemd.mutations
    assert not apt_timer.configure_maintenance_timer(runner, CALENDAR, policy_present=True)
    assert not apt_timer.maintenance_timer_pending()
    assert not apt_timer.configure_maintenance_timer(runner, CALENDAR, policy_present=False)
    assert apt_timer.maintenance_timer_pending()
    assert systemd.mutations == before
    systemd.fire(apt_timer.UNIT)
    systemd.fire(apt_timer.DOWNLOAD_UNIT)
    assert not systemd.executed


def test_maintenance_fsyncs_dropin_files_and_dirs_before_clearing_pending(
    systemd: FakeSystemd, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = Runner(exec_fn=systemd)
    assert apt_timer.configure_maintenance_timer(runner, CALENDAR)
    sync = apt_timer._sync_path
    synced: set[tuple[Path, bool]] = set()
    broken = systemd.paths[apt_timer.TIMER].parent

    def record(path: Path, *, directory: bool = False) -> None:
        synced.add((path, directory))
        if path == broken and directory:
            assert apt_timer.maintenance_timer_pending()
            raise OSError("injected drop-in directory fsync failure")
        sync(path, directory=directory)

    monkeypatch.setattr(apt_timer, "_sync_path", record)
    with pytest.raises(OSError, match="drop-in directory fsync failure"):
        apt_timer.complete_maintenance_timer(runner, CALENDAR)
    assert apt_timer.maintenance_timer_pending()
    paths = [
        *systemd.paths.values(),
        systemd.guard(apt_timer.DOWNLOAD_UNIT),
        systemd.guard(apt_timer.UNIT),
    ]
    assert all((path, False) in synced for path in paths)
    assert all((path.parent, True) in synced for path in paths)
    monkeypatch.setattr(apt_timer, "_sync_path", sync)
    apt_timer.complete_maintenance_timer(runner, CALENDAR)
    assert not apt_timer.maintenance_timer_pending()


def test_maintenance_retains_pending_if_commit_unlink_cannot_be_synced(
    systemd: FakeSystemd, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = Runner(exec_fn=systemd)
    assert apt_timer.configure_maintenance_timer(runner, CALENDAR)
    sync = apt_timer._sync_path
    marker = apt_timer._pending_path()

    def fail_after_unlink(path: Path, *, directory: bool = False) -> None:
        if path == marker.parent and not marker.exists():
            raise OSError("injected commit directory fsync failure")
        sync(path, directory=directory)

    monkeypatch.setattr(apt_timer, "_sync_path", fail_after_unlink)
    with pytest.raises(DistroError, match="commit not durable; pending restored"):
        apt_timer.complete_maintenance_timer(runner, CALENDAR)
    assert apt_timer.maintenance_timer_pending()
    systemd.fire(apt_timer.UNIT)
    assert not systemd.executed


def test_maintenance_reports_dropin_fsync_failure_and_quiesces_timers(
    systemd: FakeSystemd, monkeypatch: pytest.MonkeyPatch
) -> None:
    sync = apt_timer._sync_dropin

    def fail(path: Path) -> None:
        if path == systemd.paths[apt_timer.UNIT]:
            raise OSError("injected file fsync failure")
        sync(path)

    monkeypatch.setattr(apt_timer, "_sync_dropin", fail)
    with pytest.raises(DistroError, match="injected file fsync failure.*left disabled"):
        apt_timer.configure_maintenance_timer(Runner(exec_fn=systemd), CALENDAR)
    assert systemd.enabled == systemd.download_enabled == "disabled"
    assert not systemd.paths[apt_timer.UNIT].exists()
    assert apt_timer.maintenance_timer_pending()
    assert not systemd.executed
