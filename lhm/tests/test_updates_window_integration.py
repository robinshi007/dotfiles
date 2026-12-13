"""Exercise the registered updates command and scheduled worker without host actions."""

import errno
import json
import os
import shlex
import shutil
import subprocess
import tempfile
from contextlib import redirect_stdout
from datetime import UTC, datetime
from io import StringIO
from pathlib import Path
from types import SimpleNamespace

import pytest

from lhm import cli
from lhm.core import apt_runtime, apt_security, apt_timer, apt_view, files, maintenance
from lhm.core.confirm import BYPASS_ENV
from lhm.core.runner import Runner
from lhm.modules import updates

CONFIGURE = ["apply", "updates", "--maintenance-window", "Sun 03:00-04:00", "--timezone", "UTC"]
CALENDAR = "Sun *-*-* 03:00:00 UTC"
END = datetime(2026, 11, 29, 4, tzinfo=UTC)
TIMERS = (apt_timer.DOWNLOAD_TIMER, apt_timer.TIMER)
TIMER_OBJECTS = {
    "/org/freedesktop/systemd1/unit/apt_2ddaily_2etimer": apt_timer.DOWNLOAD_TIMER,
    "/org/freedesktop/systemd1/unit/apt_2ddaily_2dupgrade_2etimer": apt_timer.TIMER,
}
SERVICE_OBJECTS = {
    "/org/freedesktop/systemd1/unit/apt_2ddaily_2eservice": apt_timer.DOWNLOAD_UNIT,
    "/org/freedesktop/systemd1/unit/apt_2ddaily_2dupgrade_2eservice": apt_timer.UNIT,
}
SERVICES = (apt_timer.DOWNLOAD_UNIT, apt_timer.UNIT)


class Host:
    """Model loaded systemd and read-only APT state; reject any package changes."""

    def __init__(self, root: Path, helper: Path, paths: dict[str, Path]) -> None:
        self.root = root
        self.helper = helper
        self.paths = paths
        self.loaded: dict[str, dict[str, str]] = {}
        self.loaded_guards: dict[str, str] = {}
        self.calls: list[list[str]] = []
        self.active = set(TIMERS)
        self.enabled = set(TIMERS)
        self.fail_start = False

    @property
    def pending(self) -> Path:
        return self.root / "units/.lhm-apt-maintenance.pending"

    @property
    def policy(self) -> Path:
        return self.root / "etc/lhm/updates-window.json"

    @property
    def timer_mutations(self) -> list[list[str]]:
        return [cmd for cmd in self.calls if cmd[0] == "systemctl" and cmd[1] != "show"]

    def guard(self, unit: str) -> Path:
        return self.paths[unit].with_name("50-lhm-maintenance-guard.conf")

    def __call__(self, cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        self.calls.append(cmd)
        rc, out = 0, ""
        match cmd:
            case ["apt-get", "--version"]:
                out = "apt 2.6.1 (amd64)\n"
            case ["dpkg", "--print-architecture"]:
                out = "amd64\n"
            case ["apt-config", "dump"]:
                pass
            case ["apt-config", "shell", "PREF", _, "PREFS", _]:
                out = f"PREF='{self.root / 'preferences'}'\nPREFS='{self.root / 'preferences.d'}'\n"
            case [
                "env",
                "LC_ALL=C",
                "DEBIAN_FRONTEND=noninteractive",
                "apt-get",
                "-o",
                "Dir::Cache::pkgcache=",
                "-o",
                "Dir::Cache::srcpkgcache=",
                "indextargets",
                "--no-release-info",
                "Created-By: Packages",
                "Target-Of: deb",
            ]:
                out = self.configured_sources()
            case ["/usr/bin/env", "-i", *env, "/usr/bin/apt-config", "dump"]:
                config = next(arg.split("=", 1)[1] for arg in env if arg.startswith("APT_CONFIG="))
                assert Path(config).is_relative_to(self.root)
                out = Path(config).read_text(encoding="utf-8")
            case [helper, "--probe", *args] if helper == str(self.helper):
                with redirect_stdout(buffer := StringIO()):
                    rc = apt_runtime.worker_main(["--probe", *args])
                out = buffer.getvalue()
            case ["systemctl", "show", "--property=ExecStart", "--value", unit]:
                argv = self.exec_start(unit)
                out = f"{{ path={argv.split()[0]} ; argv[]={argv} ; ignore_errors=no ; }}"
            case ["systemctl", "show", "--all", properties, unit]:
                out = self.show(unit, properties.removeprefix("--property=").split(","))
            case [
                "busctl",
                "--system",
                "get-property",
                "org.freedesktop.systemd1",
                path,
                "org.freedesktop.systemd1.Unit",
                "Conditions",
            ]:
                marker = self.loaded_guards[SERVICE_OBJECTS[path]]
                out = f'a(sbbsi) 1 "ConditionPathExists" false true "{marker}" 0\n'
            case [
                "busctl",
                "--system",
                "get-property",
                "org.freedesktop.systemd1",
                path,
                "org.freedesktop.systemd1.Timer",
                *properties,
            ]:
                unit = TIMER_OBJECTS[path]
                calendar = self.calendar(unit)
                next_elapse = int(unit in self.active)
                values = {
                    "TimersCalendar": f'a(sst) 1 "OnCalendar" "{calendar}" {next_elapse}',
                    "TimersMonotonic": "a(stt) 0",
                    "OnClockChange": "b false",
                    "OnTimezoneChange": "b false",
                }
                out = "".join(f"{values[name]}\n" for name in properties)
            case ["systemctl", "daemon-reload"]:
                self.loaded = {
                    unit: dict(
                        line.split("=", 1) for line in path.read_text().splitlines() if "=" in line
                    )
                    for unit, path in self.paths.items()
                    if path.exists()
                }
                self.loaded_guards = {
                    unit: self.guard(unit).read_text().split("ConditionPathExists=!", 1)[1].strip()
                    for unit in SERVICES
                    if self.guard(unit).exists()
                }
            case ["systemctl", "stop", *units] if tuple(units) == TIMERS:
                assert self.pending.is_file()
                assert self.loaded_guards == dict.fromkeys(SERVICES, str(self.pending))
                self.active.difference_update(units)
            case ["systemctl", "disable", *units] if tuple(units) == TIMERS:
                assert self.pending.is_file()
                assert not self.active.intersection(units)
                self.enabled.difference_update(units)
            case ["systemctl", "enable", unit] if unit in TIMERS:
                self.enabled.add(unit)
            case ["systemctl", "start", unit] if unit in TIMERS:
                assert self.pending.is_file()
                if unit == apt_timer.TIMER:
                    assert self.loaded[unit]["Persistent"] == "false"
                    assert self.exec_start(apt_timer.UNIT) == f"{self.helper} --windowed"
                    rc = int(self.fail_start)
                    self.fail_start = False
                else:
                    assert self.loaded[unit]["Persistent"] == "false"
                    assert self.exec_start(apt_timer.DOWNLOAD_UNIT) == "/usr/bin/apt-get -q update"
                self.active.add(unit)
            case _:
                pytest.fail(f"unexpected host or package command: {cmd}")
        return subprocess.CompletedProcess(cmd, rc, out, "")

    def configured_sources(self) -> str:
        repos = [
            ("http://deb.debian.org/debian/", "bookworm"),
            ("http://security.debian.org/debian-security/", "bookworm-security"),
        ]
        return "\n".join(
            f"Repo-URI: {uri}\nRelease: {suite}\nArchitecture: amd64\nComponent: main\n"
            f"Sourcesentry: {self.root / 'debian.sources'}:{line}\n"
            for line, (uri, suite) in enumerate(repos, 1)
        )

    def exec_start(self, unit: str) -> str:
        stock = "install" if unit == apt_timer.UNIT else "update"
        return self.loaded.get(unit, {}).get("ExecStart", f"{apt_timer.STOCK} {stock}")

    def calendar(self, unit: str) -> str:
        stock = "*-*-* 06:00:00" if unit == apt_timer.TIMER else "*-*-* 06,18:00:00"
        return self.loaded.get(unit, {}).get("OnCalendar", stock)

    def show(self, unit: str, names: list[str]) -> str:
        dropin = self.loaded.get(unit, {})
        paths = ([str(self.guard(unit))] if unit in self.loaded_guards else []) + (
            [str(self.paths[unit])] if dropin else []
        )
        properties = {
            "FragmentPath": f"/usr/lib/systemd/system/{unit}",
            "LoadState": "loaded",
            "NeedDaemonReload": "no",
            "DropInPaths": " ".join(paths),
            "ActiveState": "active" if unit in self.active else "inactive",
            "Job": "",
        }
        if unit in TIMERS:
            upgrade = unit == apt_timer.TIMER
            properties.update(
                UnitFileState="enabled" if unit in self.enabled else "disabled",
                SubState="waiting" if unit in self.active else "dead",
                Triggers=apt_timer.UNIT if upgrade else apt_timer.DOWNLOAD_UNIT,
                Persistent={"false": "no"}.get(dropin.get("Persistent", ""), "yes"),
                RandomizedDelayUSec=dropin.get("RandomizedDelaySec", "1h" if upgrade else "12h"),
                AccuracyUSec=dropin.get("AccuracySec", "1min"),
            )
        return "".join(f"{name}={properties[name]}\n" for name in names)

    def fire_timer(self) -> int:
        assert apt_timer.TIMER in self.active
        trigger = self.show(apt_timer.TIMER, ["Triggers"]).strip().split("=", 1)[1]
        launcher, *args = shlex.split(self.exec_start(trigger))
        assert launcher == str(self.helper)
        return apt_runtime.worker_main(args)


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Host:
    uid = os.geteuid()
    real_stat = Path.stat
    checked_path = files._checked_path

    def sandbox_target(path: str | Path) -> Path:
        target = checked_path(path)
        assert target.is_relative_to(tmp_path), f"managed path outside fixture: {target}"
        return target

    def sandbox_stat(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        # Project a root-owned mount for the sandbox while retaining real metadata
        # (file type, mode, owner identity and link count) inside it.
        info = real_stat(
            tmp_path if path in tmp_path.parents else path, follow_symlinks=follow_symlinks
        )
        if (path == tmp_path or path.is_relative_to(tmp_path) or path in tmp_path.parents) and (
            info.st_uid == uid
        ):
            fields = list(info)
            fields[4] = 0
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(files, "_checked_path", sandbox_target)
    monkeypatch.setattr(Path, "stat", sandbox_stat)
    monkeypatch.setattr(Path, "lstat", lambda path: sandbox_stat(path, follow_symlinks=False))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(apt_timer, "_TRUST_ROOT", tmp_path)
    monkeypatch.setattr(apt_timer, "_ROOT_UID", uid)
    monkeypatch.setattr(apt_runtime, "_ROOT_UID", uid)
    monkeypatch.setattr(maintenance, "_ROOT_UID", uid)
    monkeypatch.setattr(
        maintenance, "_open_root", lambda: os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    )
    (tmp_path / "etc").mkdir(mode=0o755)
    run = tmp_path / "run"
    run.mkdir(mode=0o755)
    monkeypatch.setattr(apt_view, "RUN", run)
    monkeypatch.setattr(apt_view, "os", SimpleNamespace(geteuid=lambda: 0))
    monkeypatch.setattr(updates, "CONTROL_PATH", run / "lhm-apt-control")
    monkeypatch.setattr(updates, "OUTCOME_PATH", run / "lhm-apt-outcome.json")
    monkeypatch.setattr(updates, "APT_CONF", tmp_path / "apt.conf")
    monkeypatch.setattr(updates, "_now", lambda: END)
    os_release = tmp_path / "os-release"
    os_release.write_text("ID=debian\nVERSION_CODENAME=bookworm\n", encoding="utf-8")
    monkeypatch.setattr(apt_security, "OS_RELEASE", os_release)
    monkeypatch.setattr(apt_security, "KEYRINGS", tmp_path)
    keyring = tmp_path / "debian-archive-keyring.gpg"
    keyring.touch(mode=0o644)
    (tmp_path / "debian.sources").write_text(
        "Types: deb\nURIs: http://deb.debian.org/debian/\nSuites: bookworm\n"
        f"Components: main\nSigned-By: {keyring}\n\n"
        "Types: deb\nURIs: http://security.debian.org/debian-security/\nSuites: bookworm-security\n"
        f"Components: main\nSigned-By: {keyring}\n",
        encoding="utf-8",
    )

    helper = tmp_path / "libexec/lhm-apt-security"
    runtime = helper.parent / ".lhm-apt-security.ABCDEF12"
    interpreter = runtime / "python/bin/python3.13"
    interpreter.parent.mkdir(parents=True, mode=0o755)
    interpreter.touch(mode=0o700)
    (runtime / "entry.py").write_text(apt_runtime.ENTRYPOINT, encoding="ascii")
    helper.write_text(apt_runtime.LAUNCHER.format(runtime=runtime), encoding="ascii")
    helper.chmod(0o755)
    project = Path(__file__).resolve().parents[1]
    for name in apt_runtime.WORKER_FILES:
        (runtime / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(project / name, runtime / name)
    for path in (helper.parent, runtime, *runtime.rglob("*")):
        path.chmod(path.stat().st_mode & 0o755)
    units = tmp_path / "units"
    units.mkdir(mode=0o755)
    paths = {}
    for name, unit in (
        ("TIMER_DROPIN", apt_timer.TIMER),
        ("DOWNLOAD_TIMER_DROPIN", apt_timer.DOWNLOAD_TIMER),
        ("DROPIN", apt_timer.UNIT),
        ("DOWNLOAD_DROPIN", apt_timer.DOWNLOAD_UNIT),
    ):
        paths[unit] = units / f"{unit}.d/51-lhm.conf"
        monkeypatch.setattr(apt_timer, name, paths[unit])
    monkeypatch.setattr(apt_timer, "HELPER", helper)
    fake = Host(tmp_path, helper, paths)

    def runner(*, dry_run: bool = False, verbose: bool = False) -> Runner:
        return Runner(dry_run=dry_run, verbose=verbose, exec_fn=fake)

    def unexpected_process(*args: object, **kwargs: object) -> None:
        pytest.fail(f"attempted to start a real process: {args}")

    monkeypatch.setattr(subprocess, "Popen", unexpected_process)
    monkeypatch.setattr(cli, "Runner", runner)
    monkeypatch.setattr(updates, "Runner", runner)
    monkeypatch.setattr(cli, "is_root", lambda: True)
    monkeypatch.setenv(BYPASS_ENV, "1")
    return fake


def test_migration_runs_no_updates_then_timer_and_manual_skip_at_window_end(
    host: Host, capsys: pytest.CaptureFixture[str]
) -> None:
    code = cli.main(CONFIGURE)
    output = capsys.readouterr().out
    assert code == cli.EXIT_OK, output
    policy = json.loads(host.policy.read_text())
    assert policy == {
        "timezone": "UTC",
        "weekday": "Sun",
        "start": "03:00",
        "end": "04:00",
        "restart_services": [],
    }
    assert host.loaded[apt_timer.TIMER]["OnCalendar"] == CALENDAR
    assert host.loaded[apt_timer.TIMER]["Persistent"] == "false"
    assert host.exec_start(apt_timer.UNIT) == f"{host.helper} --windowed"
    assert host.exec_start(apt_timer.DOWNLOAD_UNIT) == "/usr/bin/apt-get -q update"
    assert not host.pending.exists()
    assert host.active == host.enabled == set(TIMERS)
    # The exec fake permits only read-only package commands, even during migration.
    assert not (host.root / "run/lhm-apt-outcome.json").exists()

    prior_calls = host.calls.copy()
    assert host.fire_timer() == 0
    outcome = json.loads((host.root / "run/lhm-apt-outcome.json").read_text())
    assert outcome["status"] == "window-closed"
    assert host.calls == prior_calls

    code = cli.main(["apply", "updates", "--security-only"])
    output = capsys.readouterr().out
    assert code == cli.EXIT_OK, output
    assert "SKIPPED" in output
    assert all(
        cmd[0] == "busctl"
        or cmd[:2] == ["systemctl", "show"]
        or cmd in ([str(host.helper), "--probe"], [str(host.helper), "--probe", "--windowed"])
        for cmd in host.calls[len(prior_calls) :]
    )


def test_configure_rejects_stale_worker_without_touching_timer(
    host: Host, capsys: pytest.CaptureFixture[str]
) -> None:
    stale = host.helper.parent / ".lhm-apt-security.ABCDEF12/src/lhm/__init__.py"
    stale.write_text("# A different release.\n", encoding="utf-8")

    assert cli.main(CONFIGURE) == cli.EXIT_FAIL
    assert "fingerprint" in capsys.readouterr().out
    assert not host.timer_mutations
    assert host.active == host.enabled == set(TIMERS)
    assert not host.loaded
    assert not any(path.exists() for path in host.paths.values())
    assert not any(host.guard(unit).exists() for unit in SERVICES)
    assert not host.policy.exists()
    assert not host.pending.exists()


def test_failed_activation_and_stale_retry_keep_durable_gate(
    host: Host, capsys: pytest.CaptureFixture[str]
) -> None:
    host.fail_start = True

    assert cli.main(CONFIGURE) == cli.EXIT_FAIL
    assert "both APT timers left disabled" in capsys.readouterr().out
    assert not host.active and not host.enabled and not host.loaded
    assert not any(path.exists() for path in host.paths.values())
    assert not host.policy.exists()
    marker = host.pending.read_text()
    assert marker == f"v1\n{CALENDAR}\nenabled active\n"
    assert host.loaded_guards == dict.fromkeys(SERVICES, str(host.pending))

    stale = host.helper.parent / ".lhm-apt-security.ABCDEF12/src/lhm/__init__.py"
    stale.write_text("# A different release.\n", encoding="utf-8")
    prior_mutations = host.timer_mutations
    assert cli.main(CONFIGURE) == cli.EXIT_FAIL
    assert "fingerprint" in capsys.readouterr().out
    assert host.timer_mutations == prior_mutations
    assert host.pending.read_text() == marker
    assert host.loaded_guards == dict.fromkeys(SERVICES, str(host.pending))
    assert not host.policy.exists()
    assert not host.active and not host.enabled and not host.loaded
    assert not any(path.exists() for path in host.paths.values())

    prior_calls = host.calls.copy()
    assert cli.main(["apply", "updates", "--security-only"]) == cli.EXIT_FAIL
    assert "maintenance setup is incomplete" in capsys.readouterr().out
    assert apt_runtime.worker_main(["--windowed"]) == 1
    assert "maintenance setup is incomplete" in capsys.readouterr().out
    assert host.calls == prior_calls


def test_matching_timer_with_missing_policy_cannot_bypass_on_write_failure(
    host: Host,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert cli.main(CONFIGURE) == cli.EXIT_OK
    capsys.readouterr()
    host.policy.unlink()
    assert not host.pending.exists()
    prior_calls = host.calls.copy()
    assert cli.main(["apply", "updates"]) == cli.EXIT_FAIL
    assert apt_runtime.worker_main([]) == 1
    assert "maintenance" in capsys.readouterr().out
    state = updates.inspect(Runner(dry_run=True), probe_package=False)
    assert state["maintenance_policy"] == {
        "status": "unknown",
        "error": "maintenance timer is configured but its trusted policy is missing",
    }
    assert host.calls == prior_calls

    def no_space(*args: object) -> None:
        assert host.pending.is_file()
        raise OSError(errno.ENOSPC, "No space left on device")

    prior_mutations = host.timer_mutations
    with monkeypatch.context() as patch:
        patch.setattr(maintenance, "_publish", no_space)
        assert cli.main(CONFIGURE) == cli.EXIT_FAIL
    assert "No space left on device" in capsys.readouterr().out
    assert host.timer_mutations == prior_mutations
    assert not host.policy.exists()
    assert host.pending.read_text() == f"v1\n{CALENDAR}\nenabled active\n"
    prior_calls = host.calls.copy()
    assert cli.main(["apply", "updates"]) == cli.EXIT_FAIL
    assert host.fire_timer() == 1
    assert host.calls == prior_calls
    assert "maintenance setup is incomplete" in capsys.readouterr().out

    assert cli.main(CONFIGURE) == cli.EXIT_OK
    assert host.policy.is_file() and not host.pending.exists()
    assert host.timer_mutations == prior_mutations


def test_known_windowed_dropins_block_legacy_without_policy_or_guard_files(
    host: Host,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert cli.main(CONFIGURE) == cli.EXIT_OK
    capsys.readouterr()
    host.policy.unlink()
    for unit in SERVICES:
        host.guard(unit).unlink()
    assert not host.pending.exists()
    prior_calls = host.calls.copy()
    assert cli.main(["apply", "updates"]) == cli.EXIT_FAIL
    assert "trusted policy is missing" in capsys.readouterr().out
    assert host.calls == prior_calls


def test_retry_requires_policy_file_and_parent_durability_before_commit(
    host: Host,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fsync = os.fsync
    fail_parent = True
    synced: list[str] = []

    def sync(fd: int) -> None:
        target = os.fstat(fd)
        if host.policy.is_file():
            if os.path.samestat(target, host.policy.stat()):
                assert host.pending.is_file()
                synced.append("file")
            elif os.path.samestat(target, host.policy.parent.stat()):
                assert host.pending.is_file()
                synced.append("parent")
                if fail_parent:
                    raise OSError(errno.EIO, "policy directory sync failure")
        fsync(fd)

    monkeypatch.setattr(maintenance.os, "fsync", sync)
    assert cli.main(CONFIGURE) == cli.EXIT_FAIL
    assert "policy directory sync failure" in capsys.readouterr().out
    assert synced == ["parent"]
    assert host.policy.is_file() and host.pending.is_file()

    synced.clear()
    prior_mutations = host.timer_mutations
    assert cli.main(CONFIGURE) == cli.EXIT_FAIL
    assert "cannot verify maintenance policy durability" in capsys.readouterr().out
    assert synced == ["file", "parent"] and host.pending.is_file()
    assert host.timer_mutations == prior_mutations
    assert cli.main(["apply", "updates"]) == cli.EXIT_FAIL

    synced.clear()
    fail_parent = False
    assert cli.main(CONFIGURE) == cli.EXIT_OK
    assert synced == ["file", "parent"]
    assert host.policy.is_file() and not host.pending.exists()
    assert host.timer_mutations == prior_mutations
