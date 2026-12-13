import hashlib
import os
import pwd
import shutil
import stat
import subprocess
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, TypedDict

import pytest

from lhm import cli_query
from lhm.core import apt_security, apt_view
from lhm.core.distro import DistroError
from lhm.core.maintenance import MaintenancePolicy, PolicyError, parse_policy
from lhm.core.report import Status
from lhm.core.restart_policy import RestartReport
from lhm.core.runner import Runner
from lhm.modules import updates

DEBIAN_URI = "http://security.debian.org/debian-security/"
INDEX_CMD = (
    "env LC_ALL=C DEBIAN_FRONTEND=noninteractive apt-get"
    " -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= indextargets"
)
FILTERS = "Created-By: Packages Target-Of: deb"
TARGET_CMD = f"{INDEX_CMD} {FILTERS}"
CONFIGURED_CMD = f"{INDEX_CMD} --no-release-info {FILTERS}"
UPDATE_CMD = "env LC_ALL=C DEBIAN_FRONTEND=noninteractive apt-get update"
POLICY = "o=Debian,l=Debian-Security,n=bookworm-security,site=security.debian.org"
DEBIAN_RELEASE = "Origin: Debian\nLabel: Debian-Security\nCodename: bookworm-security\n"
INDEX_DATA = b"Package: contested\nVersion: 1.0\n\n"
FIXTURES = Path(__file__).parent / "fixtures" / "apt"
WINDOW = "Sun 03:00-04:00"
OPEN = datetime(2026, 11, 29, 3, 0, tzinfo=UTC)
CLOSED = OPEN + timedelta(hours=1)


class WindowOptions(TypedDict):
    maintenance_window: str
    timezone: str


def signed_release(
    meta: str = DEBIAN_RELEASE,
    *,
    arch: str = "amd64",
    age: timedelta = timedelta(),
    components: str = "main",
    digest: str | None = None,
    size: int = len(INDEX_DATA),
) -> str:
    date = format_datetime(datetime.now(UTC) - age)
    digest = digest or hashlib.sha256(INDEX_DATA).hexdigest()
    return (
        f"{meta}Date: {date}\nComponents: {components}\n"
        f"SHA256:\n {digest} {size} main/binary-{arch}/Packages\n"
    )


class AptFixture:
    def __init__(self, root: Path, fake_exec: Any, monkeypatch: pytest.MonkeyPatch) -> None:
        self.root = root
        self.exec = fake_exec
        self.downloads: list[bytes] = []
        self.private_config_override: str | None = None
        self.private_error = ""
        self.bootstrap_actions: str | None = None
        self.views: dict[Path, str] = {}
        self.policy_file: MaintenancePolicy | None = None
        self.timer_pending = False
        self.conf = root / "apt.conf.d" / "51-lhm"
        self.conf.parent.mkdir()
        self.parts = root / "sources.list.d"
        self.parts.mkdir()
        self.keyring = root / "debian-archive-keyring.gpg"
        self.keyring.touch()
        self.base = self.parts / "base.sources"
        self.base.write_text(
            f"Types: deb\nURIs: http://deb.debian.org/debian/\nSuites: bookworm\n"
            f"Components: main\nSigned-By: {self.keyring}\n",
            encoding="utf-8",
        )
        self.source = self.parts / "debian.sources"
        self.source.write_text(
            f"Types: deb\nURIs: {DEBIAN_URI}\nSuites: bookworm-security\n"
            f"Components: main\nSigned-By: {self.keyring}\n",
            encoding="utf-8",
        )
        self.os_release = root / "os-release"
        self.os_release.write_text('ID=debian\nVERSION_CODENAME="bookworm"\n', encoding="utf-8")
        monkeypatch.setattr(apt_security, "KEYRINGS", root)
        monkeypatch.setattr(apt_security, "OS_RELEASE", self.os_release)
        monkeypatch.setattr(apt_view, "RUN", root)
        monkeypatch.setattr(apt_view, "_assert_run", lambda: None)
        monkeypatch.setattr(updates, "_assert_run", lambda: None)

        def require_keyring(apt: apt_security.AptSecurity) -> None:
            if not apt.release.keyring.is_file():
                raise DistroError("missing test archive trust anchor")

        monkeypatch.setattr(apt_security.AptSecurity, "require_keyring", require_keyring)
        monkeypatch.setattr(updates, "APT_CONF", self.conf)
        monkeypatch.setattr(updates, "CONTROL_PATH", root / "apt-control")
        monkeypatch.setattr(updates, "OUTCOME_PATH", root / "apt-outcome.json")
        monkeypatch.setattr(updates, "_ROOT_UID", os.getuid())
        monkeypatch.setattr(updates, "read_policy", lambda: self.policy_file)
        monkeypatch.setattr(updates, "maintenance_timer_guarded", lambda: False)
        monkeypatch.setattr(updates, "maintenance_timer_pending", lambda: self.timer_pending)
        monkeypatch.setattr(updates, "_now", lambda: OPEN)

        def write_policy(policy: MaintenancePolicy) -> str:
            if self.policy_file == policy:
                return "skipped"
            assert self.policy_file is None
            self.policy_file = policy
            return "written"

        monkeypatch.setattr(updates, "write_policy", write_policy)
        monkeypatch.setattr(updates, "confirm_once", lambda plan: True)
        monkeypatch.setattr(updates, "configure_timer", lambda runner: False)
        monkeypatch.setattr(updates, "preflight_timer", lambda runner: None)
        monkeypatch.setattr(updates, "verify_timer", lambda runner: None)
        monkeypatch.setattr(updates, "verify_maintenance_timer", lambda runner, calendar: None)

        def configure(runner: Runner, calendar: str, *, policy_present: bool) -> bool:
            if not policy_present:
                self.timer_pending = True
            return False

        monkeypatch.setattr(updates, "configure_maintenance_timer", configure)

        def commit(runner: Runner, calendar: str) -> None:
            assert self.policy_file is not None and self.policy_file.calendar == calendar
            self.timer_pending = False

        monkeypatch.setattr(updates, "complete_maintenance_timer", commit)

        def durable(policy: MaintenancePolicy) -> None:
            assert self.policy_file == policy

        monkeypatch.setattr(updates, "ensure_policy_durable", durable)
        fake_exec.responses.extend(
            [
                ("apt-get --version", 0, "apt 2.6.1 (amd64)\n", ""),
                ("dpkg --print-architecture", 0, "amd64\n", ""),
                (
                    "apt-config shell PREF ",
                    0,
                    f"PREF='{root / 'preferences'}'\nPREFS='{root / 'preferences.d'}'\n",
                    "",
                ),
                ("apt-config shell", 0, f"PARTS='{self.parts}/'\n", ""),
                (CONFIGURED_CMD, 0, self.base_target() + "\n" + self.target(), ""),
                (TARGET_CMD, 0, self.index(), ""),
                ("gpgv --keyring", 0, signed_release(), ""),
                ("apt-config dump", 0, self.policy(), ""),
                ("dpkg-query", 0, "installed", ""),
                ("systemctl is-active unattended-upgrades", 0, "active\n", ""),
                ("systemctl is-enabled unattended-upgrades", 0, "enabled\n", ""),
            ]
        )

    def respond(self, cmd: str, out: str = "", rc: int = 0, err: str = "") -> None:
        if cmd == CONFIGURED_CMD:
            out = self.base_target() + "\n" + out
        self.exec.responses.insert(0, (cmd, rc, out, err))

    def base_target(self) -> str:
        return self.target("http://deb.debian.org/debian/", "bookworm", entry=f"{self.base}:1")

    def target(
        self,
        uri: str = DEBIAN_URI,
        suite: str = "bookworm-security",
        arch: str = "amd64",
        entry: str | None = None,
        component: str = "main",
    ) -> str:
        return (
            f"Repo-URI: {uri}\nRelease: {suite}\nArchitecture: {arch}\n"
            f"Sourcesentry: {entry or f'{self.source}:1'}\nComponent: {component}\n"
        )

    def index(
        self,
        target: str | None = None,
        release: str = DEBIAN_RELEASE,
        arch: str = "amd64",
        *,
        repo: str = "repo",
        data: bytes = INDEX_DATA,
    ) -> str:
        prefix = self.root / f"{repo}_dists_security_"
        filename = Path(f"{prefix}main_binary-{arch}_Packages")
        filename.write_bytes(data)
        Path(f"{prefix}InRelease").touch()
        return (
            f"{target or self.target()}{release}Trusted: yes\nFilename: {filename}\n"
            f"MetaKey: main/binary-{arch}/Packages\n"
        )

    def policy(self, pattern: str = POLICY) -> str:
        return f'Unattended-Upgrade::Origins-Pattern:: "{pattern}";\n'

    def _offline_indexes(self, root: Path) -> str:
        view_sources = root / "lhm.sources"
        records = apt_security._deb822(view_sources.read_text(encoding="utf-8"))
        targets = []
        for number, source in enumerate(records, 1):
            suite, arch = source["suites"], source["architectures"]
            security = suite.endswith("-security")
            if self.keyring.name.startswith("debian") and suite.startswith("bookworm"):
                label = "Debian-Security" if security else "Debian"
                meta = f"Origin: Debian\nLabel: {label}\nCodename: {suite}\n"
            else:
                meta = f"Origin: Ubuntu\nLabel: Ubuntu\nCodename: noble\nSuite: {suite}\n"
            artifact = FIXTURES / "security.payload"
            checksums = []
            prefix = root / "lists" / f"{number}_dists_{suite}_"
            for component in source["components"].split():
                key = f"{component}/binary-{arch}/Packages"
                filename = Path(f"{prefix}{key.replace('/', '_')}")
                data = (
                    INDEX_DATA.rstrip()
                    + f"\nFilename: {artifact.name}\n".encode()
                    + f"SHA256: {hashlib.sha256(artifact.read_bytes()).hexdigest()}\n".encode()
                )
                filename.write_bytes(data)
                checksums.append(f" {hashlib.sha256(data).hexdigest()} {len(data)} {key}\n")
                target = self.target(
                    source["uris"], suite, arch, f"{view_sources}:{number}", component
                )
                targets.append(
                    f"{target}{meta}Trusted: yes\nFilename: {filename}\nMetaKey: {key}\n"
                )
            date = format_datetime(datetime.now(UTC) - timedelta(days=0 if security else 180))
            Path(f"{prefix}InRelease").write_text(
                f"{meta}Date: {date}\nComponents: {source['components']}\n"
                "SHA256:\n" + "".join(checksums),
                encoding="utf-8",
            )
        return "\n".join(targets)

    def _execute(self, cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        config = next(
            (arg.removeprefix("APT_CONFIG=") for arg in cmd if arg.startswith("APT_CONFIG=")), None
        )
        if config is not None:
            self.exec.calls.append(cmd)
            root = Path(config).parent
            self.views[root] = (root / "lhm.sources").read_text(encoding="utf-8")
            if "/usr/bin/apt-config" in cmd:
                out = Path(config).read_text(encoding="utf-8")
                assert "Unattended-Upgrade::" not in out
                if self.private_config_override is not None:
                    out = self.private_config_override
                return subprocess.CompletedProcess(cmd, 0, out, "")
            if "update" in cmd and self.private_error:
                return subprocess.CompletedProcess(cmd, 1, "", self.private_error)
            if "indextargets" in cmd:
                return subprocess.CompletedProcess(cmd, 0, self._offline_indexes(root), "")
            if "install" in cmd and self.bootstrap_actions is not None:
                script = (root / "missing-only.py").read_text(encoding="utf-8")
                return subprocess.run(
                    [
                        "/usr/bin/python3",
                        "-I",
                        "-c",
                        script.replace(apt_view.DPKG_AUDIT, "import sys\n"),
                    ],
                    input=self.bootstrap_actions,
                    text=True,
                    capture_output=True,
                    timeout=timeout,
                )
            if "upgrade" in cmd:
                for index in (root / "lists").glob("*_Packages"):
                    fields = apt_security._deb822(index.read_text(encoding="utf-8"))[0]
                    artifact = (FIXTURES / fields["filename"]).read_bytes()
                    assert hashlib.sha256(artifact).hexdigest() == fields["sha256"]
                    self.downloads.append(artifact)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[0] == "/usr/bin/gpgv":
            if "lhm-apt-" in cmd[-1]:
                self.exec.calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, Path(cmd[-1]).read_text(), "")
            return self.exec(["gpgv", *cmd[1:]], timeout)
        return self.exec(cmd, timeout)

    def runner(self) -> Runner:
        return Runner(exec_fn=self._execute)

    def apply(self, *, security_only: bool = False) -> dict[str, Status]:
        return {
            r.name: r.status
            for r in updates.UpdatesModule().apply(self.runner(), security_only=security_only)
        }

    def commands(self) -> list[str]:
        return [" ".join(cmd) for cmd in self.exec.calls]


@pytest.fixture
def apt(tmp_path: Path, fake_exec: Any, monkeypatch: pytest.MonkeyPatch) -> AptFixture:
    return AptFixture(tmp_path, fake_exec, monkeypatch)


def test_dry_run_plans_without_commands(apt: AptFixture) -> None:
    runner = Runner(dry_run=True, exec_fn=apt.exec)
    results = updates.UpdatesModule().apply(runner, security_only=True)
    assert apt.exec.calls == []
    assert all(r.status is Status.PLANNED for r in results)
    assert any("isolated apt-get security upgrade" in r.name for r in results)
    assert not apt.conf.exists()


def test_configure_only_commits_policy_and_timer_then_refuses_bypasses(
    apt: AptFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calendars = []

    def bind(runner: Runner, calendar: str, *, policy_present: bool) -> bool:
        calendars.append((policy_present, calendar))
        if not policy_present:
            apt.timer_pending = True
        return False

    monkeypatch.setattr(updates, "Runner", apt.runner)
    monkeypatch.setattr(updates, "configure_maintenance_timer", bind)
    module = updates.UpdatesModule()
    options: WindowOptions = {"maintenance_window": WINDOW, "timezone": "UTC"}
    planned = module.apply(Runner(dry_run=True), **options)
    assert [step.status for step in planned] == [Status.PLANNED]
    assert apt.exec.calls == [] and apt.policy_file is None
    assert [step.status for step in module.apply(apt.runner(), **options)] == [Status.CHANGED]
    assert calendars == [(False, "Sun *-*-* 03:00:00 UTC")]
    assert apt.policy_file is not None and not apt.timer_pending
    assert [step.status for step in module.apply(apt.runner(), **options)] == [Status.OK]
    assert calendars[-1] == (True, "Sun *-*-* 03:00:00 UTC")
    call_count = len(apt.exec.calls)
    assert apt.apply() == apt.apply(security_only=True) == {"updates": Status.FAIL}
    conflict = module.apply(apt.runner(), maintenance_window="Mon 03:00-04:00", timezone="UTC")
    assert conflict[0].status == Status.FAIL and "conflict" in conflict[0].detail
    assert updates.automatic_main() == 1
    assert len(apt.exec.calls) == call_count
    assert not any({"update", "upgrade", "install"}.intersection(cmd) for cmd in apt.exec.calls)


def test_configure_rejects_unsupported_automatic_restart_before_mutation(apt: AptFixture) -> None:
    result = updates.UpdatesModule().apply(
        apt.runner(), maintenance_window=WINDOW, timezone="UTC", restart_services=("foo.service",)
    )
    assert result[0].status is Status.FAIL
    assert "report-only" in result[0].detail
    assert not apt.exec.calls and apt.policy_file is None


def test_setup_refuses_to_publish_without_pending_gate(
    apt: AptFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(updates, "configure_maintenance_timer", lambda *a, **kw: False)
    result = updates.UpdatesModule().apply(apt.runner(), maintenance_window=WINDOW, timezone="UTC")
    assert result[0].status is Status.FAIL
    assert "pending timer marker" in result[0].detail
    assert apt.policy_file is None


def test_windowed_entry_refuses_missing_or_unknown_policy_and_busy_control(
    apt: AptFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(updates, "Runner", apt.runner)
    assert updates.automatic_main(windowed=True) == 1
    with updates.locked_target(updates.CONTROL_PATH):
        assert updates.automatic_main(windowed=True) == 1
        assert apt.apply() == {"updates": Status.FAIL}

    def unreadable() -> MaintenancePolicy:
        raise PolicyError("untrusted maintenance policy")

    monkeypatch.setattr(updates, "read_policy", unreadable)
    assert updates.automatic_main(windowed=True) == 1
    assert updates.automatic_main() == 1
    assert apt.apply() == {"updates": Status.FAIL}
    state = updates.inspect(apt.runner(), probe_package=False)
    assert state["maintenance_policy"] == {
        "status": "unknown",
        "error": "untrusted maintenance policy",
    }
    assert not apt.exec.calls


@pytest.mark.parametrize("crash_on", ["write_policy", "complete_maintenance_timer"])
def test_pending_timer_survives_crash_and_blocks_all_entrypoints(
    apt: AptFixture,
    monkeypatch: pytest.MonkeyPatch,
    crash_on: str,
) -> None:
    options: WindowOptions = {"maintenance_window": WINDOW, "timezone": "UTC"}
    module = updates.UpdatesModule()

    def crash(*args: object) -> str:
        assert apt.timer_pending
        raise KeyboardInterrupt

    def bind(runner: Runner, calendar: str, *, policy_present: bool) -> bool:
        apt.timer_pending = True
        return True

    monkeypatch.setattr(updates, "configure_maintenance_timer", bind)
    monkeypatch.setattr(updates, "Runner", apt.runner)
    with monkeypatch.context() as patch:
        patch.setattr(updates, crash_on, crash)
        with pytest.raises(KeyboardInterrupt):
            module.apply(apt.runner(), **options)

    assert (apt.policy_file is not None) == (crash_on == "complete_maintenance_timer")
    assert apt.apply() == apt.apply(security_only=True) == {"updates": Status.FAIL}
    assert updates.automatic_main() == updates.automatic_main(windowed=True) == 1
    state = updates.inspect(apt.runner())
    assert state["apt_conf_current"] is None
    assert state["maintenance_policy"] == {
        "status": "unknown",
        "error": updates.PENDING_MAINTENANCE,
    }
    assert not any({"update", "upgrade", "install"}.intersection(cmd) for cmd in apt.exec.calls)

    assert module.apply(apt.runner(), **options)[0].status is Status.CHANGED
    assert not apt.timer_pending
    monkeypatch.setattr(updates, "_now", lambda: CLOSED)
    assert apt.apply(security_only=True) == {"updates": Status.SKIPPED}
    assert not any({"update", "upgrade", "install"}.intersection(cmd) for cmd in apt.exec.calls)


@pytest.mark.parametrize("startup_clock", [OPEN - timedelta(seconds=1), CLOSED])
def test_windowed_entry_outside_window_is_read_only_except_outcome(
    apt: AptFixture,
    monkeypatch: pytest.MonkeyPatch,
    startup_clock: datetime,
) -> None:
    monkeypatch.setattr(updates, "Runner", apt.runner)
    monkeypatch.setattr(updates, "_now", lambda: startup_clock)
    apt.policy_file = parse_policy(WINDOW, "UTC")
    assert updates.automatic_main(windowed=True) == 0
    assert not apt.exec.calls
    assert updates.inspect(apt.runner(), probe_package=False)["last_outcome"] == {
        "status": "window-closed",
        "finished_at": startup_clock.isoformat(),
    }


def _simulate_admission(
    cmd: list[str],
    hook_name: str,
    now: datetime,
    *,
    locked: bool = True,
    version: int = 2,
) -> subprocess.CompletedProcess[str]:
    config = next(arg.removeprefix("APT_CONFIG=") for arg in cmd if arg.startswith("APT_CONFIG="))
    path = Path(config)
    hook = path.parent / hook_name
    effective = path.read_text(encoding="utf-8")
    sources = (path.parent / "lhm.sources").read_text(encoding="utf-8")
    assert "Suites: bookworm-security\n" in sources
    assert ("Suites: bookworm\n" in sources) == (hook_name == "missing-only.py")
    hook_command = f"/usr/bin/python3 -I {hook}"
    assert f'DPkg::Pre-Install-Pkgs:: "{hook_command}";' in effective
    assert 'DPkg::Tools::Options::/usr/bin/python3::Version "2";' in effective
    assert stat.S_IMODE(hook.stat().st_mode) == 0o600
    assert f'DPkg::Lock::Timeout "{apt_view.DPKG_LOCK_TIMEOUT}";' in effective
    assert "NEEDRESTART_SUSPEND=1" in cmd
    script = hook.read_text(encoding="utf-8").replace(apt_view.DPKG_AUDIT, "import sys\n")
    script = script.replace("from time import time", f"def time(): return {now.timestamp()!r}")
    hook.write_text(script, encoding="utf-8")
    payload = "VERSION 2\n\nneedrestart - < 1.0 /tmp/needrestart.deb\n"
    return subprocess.run(
        ["/bin/sh", "-c", hook_command],
        env={"DPKG_FRONTEND_LOCKED": "true"} if locked else {},
        input=payload if version == 2 else "/tmp/needrestart.deb\n",
        capture_output=True,
        text=True,
        timeout=5,
    )


@pytest.mark.parametrize(
    ("locked", "version", "gate_clock", "status"),
    [
        (False, 2, CLOSED, "failed"),
        (True, 2, CLOSED, "window-closed"),
        (True, 1, OPEN, "failed"),
    ],
)
def test_windowed_apt_checks_admission_after_lock_wait(
    apt: AptFixture,
    monkeypatch: pytest.MonkeyPatch,
    locked: bool,
    version: int,
    gate_clock: datetime,
    status: str,
) -> None:
    apt.policy_file = parse_policy(WINDOW, "UTC")
    mutating_calls = []

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        if "upgrade" in cmd:
            mutating_calls.append(cmd)
            assert timeout is None
            return _simulate_admission(
                cmd, "window-admission.py", gate_clock, locked=locked, version=version
            )
        return apt._execute(cmd, timeout)

    monkeypatch.setattr(updates, "Runner", lambda: Runner(exec_fn=execute))
    monkeypatch.setattr(updates, "collect_restart_report", lambda _: pytest.fail("no scan"))
    assert updates.automatic_main(windowed=True) == (0 if status == "window-closed" else 1)
    assert len(mutating_calls) == 1
    state = updates.inspect(apt.runner(), probe_package=False)
    assert state["last_outcome"] == {
        "status": status,
        "finished_at": OPEN.isoformat(),
    }


def test_admitted_upgrade_finishes_past_deadline_without_timeout_and_reports_only(
    apt: AptFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    apt.policy_file = parse_policy(WINDOW, "UTC", ("foo.service",))
    apt.respond("dpkg-query -W -f=${db:Status-Status} needrestart", "installed")
    now = OPEN
    steps = []

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        nonlocal now
        if "upgrade" in cmd:
            assert timeout is None
            result = _simulate_admission(cmd, "window-admission.py", now)
            assert result.returncode == 0
            steps.append("upgrade admitted")
            now = CLOSED
            # APT does not run the admission hook again for dpkg configure/triggers.
            steps.append("dpkg configure and triggers completed")
            return result
        return apt._execute(cmd, timeout)

    def report(runner: Runner) -> RestartReport:
        assert now == CLOSED
        steps.append("report only")
        return RestartReport("ok", ("foo.service",), "current", "not-required")

    monkeypatch.setattr(updates, "Runner", lambda: Runner(exec_fn=execute))
    monkeypatch.setattr(updates, "_now", lambda: now)
    monkeypatch.setattr(updates, "collect_restart_report", report)
    assert updates.automatic_main(windowed=True) == 0
    assert steps == [
        "upgrade admitted",
        "dpkg configure and triggers completed",
        "report only",
    ]
    state = updates.inspect(apt.runner(), probe_package=False)
    assert state["last_outcome"] == {
        "status": "completed",
        "finished_at": CLOSED.isoformat(),
        "report": {
            "scan_status": "ok",
            "stale_services": ["foo.service"],
            "kernel_hint": "current",
            "reboot_required": "not-required",
        },
        "restart_mode": "report-only",
        "restart_services": ["foo.service"],
    }


def test_windowed_security_upgrade_runs_before_optional_needrestart_bootstrap(
    apt: AptFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    apt.policy_file = parse_policy(WINDOW, "UTC", ("foo.service",))
    apt.respond("dpkg-query -W -f=${db:Status-Status} needrestart", rc=1)
    now = OPEN
    steps: list[str] = []

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        nonlocal now
        if "upgrade" in cmd:
            result = _simulate_admission(cmd, "window-admission.py", now)
            assert result.returncode == 0
            steps.append("upgrade admitted")
            now = CLOSED
            return result
        if "install" in cmd:
            steps.append("needrestart install attempted")
        return apt._execute(cmd, timeout)

    monkeypatch.setattr(updates, "Runner", lambda: Runner(exec_fn=execute))
    monkeypatch.setattr(updates, "_now", lambda: now)
    monkeypatch.setattr(
        updates,
        "collect_restart_report",
        lambda _runner: RestartReport("unavailable", (), "unknown", "unknown"),
    )
    assert updates.automatic_main(windowed=True) == 0
    assert steps == ["upgrade admitted"]
    state = updates.inspect(apt.runner(), probe_package=False)
    outcome = state["last_outcome"]
    assert isinstance(outcome, dict)
    assert outcome["status"] == "completed"


def test_windowed_view_refuses_unexpected_post_invoke_hook(apt: AptFixture) -> None:
    security = apt_security.AptSecurity(apt.runner())
    with apt_view.isolated_view(security, security.sources(), window=(OPEN, CLOSED)) as view:
        apt.private_config_override = (
            view.config_dump() + 'DPkg::Post-Invoke:: "/unsafe-needrestart";\n'
        )
        with pytest.raises(DistroError, match="unexpected effective APT hooks"):
            view.verify_config()


def test_normal_upgrade_remains_full_and_missing_tools_are_bootstrapped(apt: AptFixture) -> None:
    apt.conf.write_text(apt.policy(), encoding="utf-8")
    for pkg in ("curl", "tmux", updates.PACKAGE, updates.HTTPS_PACKAGE):
        apt.respond(f"dpkg-query -W -f=${{db:Status-Status}} {pkg}", rc=1)
    results = apt.apply()
    assert results["apt update"] is Status.CHANGED
    assert results["verify security index"] is Status.OK
    assert results["apt upgrade"] is Status.CHANGED
    assert results["install missing packages"] is Status.CHANGED
    assert results["verify"] is Status.OK
    assert apt.conf.read_text(encoding="utf-8") == apt.policy()
    assert not (apt.parts / apt_security.MANAGED_SOURCE).exists()
    executed = "\n".join(apt.commands())
    assert executed.index("apt-get update") < executed.index("gpgv --keyring")
    assert executed.index("gpgv --keyring") < executed.index("apt-get upgrade")
    assert executed.index("apt-get upgrade") < executed.index("/usr/bin/apt-get install")
    install = next(cmd for cmd in apt.exec.calls if "install" in cmd)
    assert "--no-remove" in install
    assert install[-3:] == ["unattended-upgrades", "curl", "tmux"]
    boot_config = next(arg for arg in install if arg.startswith("APT_CONFIG="))
    boot_root = Path(boot_config.removeprefix("APT_CONFIG=")).parent
    assert "Suites: bookworm\n" in apt.views[boot_root]
    assert "Suites: bookworm-security\n" in apt.views[boot_root]
    assert not boot_root.exists()


def test_security_only_bootstraps_in_separate_view_but_leaves_local_policy(apt: AptFixture) -> None:
    old = 'Unattended-Upgrade::Origins-Pattern:: "o=Local";\n'
    apt.conf.write_text(old, encoding="utf-8")
    apt.respond("dpkg-query -W -f=${db:Status-Status} unattended-upgrades", rc=1)
    apt.respond("apt-config dump", old)
    results = apt.apply(security_only=True)
    assert results["security upgrade"] is Status.CHANGED
    assert results["verify"] is Status.OK
    configs = [
        next(arg for arg in cmd if arg.startswith("APT_CONFIG="))
        for cmd in apt.exec.calls
        if "install" in cmd or "upgrade" in cmd
    ]
    assert len(set(configs)) == 2
    assert not any(
        cmd[:2] == ["env", "DEBIAN_FRONTEND=noninteractive"] and "upgrade" in cmd
        for cmd in apt.exec.calls
    )
    assert apt.conf.read_text(encoding="utf-8") == old
    assert not list(apt.conf.parent.glob("51-lhm.bak*"))


@pytest.mark.parametrize(
    "effective",
    [
        "",
        'Unattended-Upgrade::Allowed-Origins:: "Debian:bookworm";\n',
        'Unattended-Upgrade::Origins-Pattern:: "o=Debian";\n',
        'Unattended-Upgrade::Origins-Pattern::override "o=Debian";\n',
    ],
)
def test_normal_apply_and_query_ignore_legacy_origins(apt: AptFixture, effective: str) -> None:
    desired = apt.policy()
    apt.conf.write_text(desired, encoding="utf-8")
    local = apt.conf.with_name("99-local")
    local.write_text(effective, encoding="utf-8")
    apt.respond("apt-config dump", apt.policy() + effective if effective else "")
    result = apt.apply()
    assert result["apt upgrade"] is Status.CHANGED
    assert result["verify"] is Status.OK
    view = updates.inspect(apt.runner())
    assert view["apt_conf_current"] is True
    assert view["apt_policy_security_only"] is True
    assert view["apt_downloads_isolated"] is True
    assert view["apt_legacy_conf_current"] is None
    assert view["apt_legacy_policy_security_only"] is None
    assert "apt_policy_error" not in view
    assert apt.conf.read_text(encoding="utf-8") == desired
    assert local.read_text(encoding="utf-8") == effective
    assert not any("noninteractive unattended-upgrade" in cmd for cmd in apt.commands())
    assert not any("apt-get install" in cmd for cmd in apt.commands())


def test_second_run_does_not_rewrite_current_config_or_install(apt: AptFixture) -> None:
    apt.conf.write_text(apt.policy(), encoding="utf-8")
    results = apt.apply()
    assert results["verify"] is Status.OK
    assert not list(apt.conf.parent.glob("51-lhm.bak*"))
    assert not any("apt-get install" in cmd for cmd in apt.commands())


def test_refusal_makes_no_changes(apt: AptFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(updates, "confirm_once", lambda plan: False)
    monkeypatch.setattr(
        updates, "_assert_run", lambda: pytest.fail("validated mutation before consent")
    )
    assert apt.apply() == {"updates": Status.ABORTED}
    assert not (apt.root / ".apt-control.lhm.lock").exists()
    assert not apt.conf.exists()
    assert apt.commands() == []


@pytest.mark.parametrize("changed", ["policy", "pending", "guard"])
def test_legacy_apply_rechecks_gate_after_confirmation(
    apt: AptFixture,
    monkeypatch: pytest.MonkeyPatch,
    changed: str,
) -> None:
    def confirm(plan: list[str]) -> bool:
        assert not (apt.root / ".apt-control.lhm.lock").exists()
        if changed == "policy":
            apt.policy_file = parse_policy(WINDOW, "UTC")
        elif changed == "pending":
            apt.timer_pending = True
        else:
            monkeypatch.setattr(updates, "maintenance_timer_guarded", lambda: True)
        return True

    monkeypatch.setattr(updates, "confirm_once", confirm)
    assert apt.apply() == {"updates": Status.FAIL}
    assert not apt.exec.calls


def test_query_reports_private_runtime_as_unknown(
    apt: AptFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def denied(runner: Runner) -> None:
        raise PermissionError("cannot traverse private runtime")

    monkeypatch.setattr(updates, "verify_timer", denied)
    state = updates.inspect(apt.runner())
    assert state["apt_conf_current"] is None
    assert state["apt_policy_security_only"] is None
    assert state["apt_downloads_isolated"] is None
    assert "unverified" in str(state["apt_policy_error"])
    _, rows, payload, colors = cli_query._query_updates(apt.runner())
    assert ["effective security policy verified", "unknown"] in rows
    assert all("51-lhm" not in cell for row in rows for cell in row)
    assert len(colors) == len(rows)
    assert isinstance(payload, dict)
    assert payload["apt_conf"] == str(apt.conf)


@pytest.mark.parametrize(
    "policy",
    [
        'Unattended-Upgrade::Package-Blacklist:: "^example$";',
        'Unattended-Upgrade::Package-Whitelist:: "allowed";',
        'Unattended-Upgrade::Package-Whitelist-Strict "true";',
        "pins",
    ],
)
def test_admin_exclusions_stop_apply_and_timer_before_any_changes(
    apt: AptFixture,
    monkeypatch: pytest.MonkeyPatch,
    policy: str,
) -> None:
    if policy == "pins":
        pins = apt.root / "preferences.d"
        pins.mkdir()
        (pins / "admin.pref").write_text(
            "Package: example\nPin: release *\nPin-Priority: -1\n", encoding="utf-8"
        )
    else:
        apt.respond("apt-config dump", apt.policy() + policy + "\n")
    monkeypatch.setattr(updates, "Runner", apt.runner)
    assert apt.apply() == {"updates": Status.FAIL}
    assert apt.apply(security_only=True) == {"updates": Status.FAIL}
    assert updates.automatic_main() == 1
    assert not any(
        "update" in cmd or "install" in cmd or "upgrade" in cmd for cmd in apt.exec.calls
    )
    assert not apt.conf.exists()


def test_verify_fails_when_timer_setup_fails(
    apt: AptFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def disabled(runner: Runner) -> bool:
        raise DistroError("apt-daily-upgrade.timer is disabled")

    monkeypatch.setattr(updates, "configure_timer", disabled)
    assert apt.apply()["verify"] is Status.FAIL


def test_inventory_is_read_only_and_legacy_https_still_reported_when_missing(
    apt: AptFixture,
) -> None:
    apt.respond("apt-get --version", "apt 1.4.11 (amd64)\n")
    apt.respond("dpkg-query -W -f=${db:Status-Status} apt-transport-https", rc=1)
    apt.respond("dpkg-query -W -f=${db:Status-Status} debian-archive-keyring", rc=1)
    inventory = updates.inspect(apt.runner())
    assert inventory["installed"] is True
    assert inventory["apt_transport_https_required"] is True
    assert inventory["packages"] == {
        package: package not in {"apt-transport-https", "debian-archive-keyring"}
        for package in (updates.PACKAGE, *updates.TOOLS, updates.HTTPS_PACKAGE, apt.keyring.stem)
    }
    assert not any("apt-get install" in c or "apt-get update" in c for c in apt.commands())
    assert apt.apply()["install missing packages"] is Status.CHANGED
    assert any(cmd.endswith("debian-archive-keyring apt-transport-https") for cmd in apt.commands())


def test_contested_version_downloads_only_authenticated_security_payload(
    apt: AptFixture,
) -> None:
    # Both repositories offer contested=1.0; origin filtering alone does not
    # constrain which repository APT will use for the candidate's download.
    alternate = apt.target("https://other.example/other/", "stable")
    third_party = apt.index(
        alternate,
        "Origin: Third Party\n",
        repo="other",
        data=INDEX_DATA.rstrip() + b"\nFilename: third-party.payload\n",
    )
    apt.respond(TARGET_CMD, apt.index() + "\n" + third_party)
    assert updates.inspect(apt.runner())["apt_policy_security_only"] is True
    apt.exec.calls.clear()
    result = apt.apply(security_only=True)
    assert result["security upgrade"] is Status.CHANGED
    assert apt.downloads == [(FIXTURES / "security.payload").read_bytes()]
    assert apt.downloads[0] != (FIXTURES / "third-party.payload").read_bytes()
    assert all("other.example" not in sources for sources in apt.views.values())
    assert not any(
        cmd[:2] == ["env", "DEBIAN_FRONTEND=noninteractive"] and "upgrade" in cmd
        for cmd in apt.exec.calls
    )


def test_real_apt_parses_only_private_sources_without_fetching(
    apt: AptFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if shutil.which("apt-get") is None:
        pytest.skip("APT binaries are unavailable")
    monkeypatch.setenv("APT_CONFIG", str(apt.root / "not-the-private-config"))
    discovery = apt_security.AptSecurity(apt.runner())
    discovery.sources()
    discovery.runner = Runner()
    with apt_view.isolated_view(
        discovery, {DEBIAN_URI}, include_base=True, probe=True, missing_only=True
    ) as view:
        dump = view.verify_config()
        assert f'Dir::State::status "{apt_view.DPKG_STATUS}";' in dump
        assert not list((view.root / "archives").iterdir())
        assert not list((view.root / "sources.list.d").iterdir())
        assert not discovery._targets(command=view.apt_get)
        configured = discovery._targets(configured=True, command=view.apt_get)
        assert {(row["repo-uri"], row["release"]) for row in configured} == {
            (DEBIAN_URI, "bookworm-security"),
            ("http://deb.debian.org/debian/", "bookworm"),
        }
        assert {Path(row["sourcesentry"].rsplit(":", 1)[0]) for row in configured} == {
            view.root / "lhm.sources",
        }


def test_apt_download_paths_are_searchable_under_private_umask(apt: AptFixture) -> None:
    discovery = apt_security.AptSecurity(apt.runner())
    discovery.sources()
    with TemporaryDirectory(prefix="lhm-apt-access-") as tmp:
        outer = Path(tmp)
        outer.chmod(0o711)
        # Fake execution still uses the real filesystem permissions.
        original = apt_view.RUN
        old_umask = os.umask(0o077)
        try:
            apt_view.RUN = outer
            with apt_view.isolated_view(discovery, {DEBIAN_URI}) as view:
                assert stat.S_IMODE(view.root.stat().st_mode) == 0o711
                for name in ("lists", "archives"):
                    assert stat.S_IMODE((view.root / name).stat().st_mode) == 0o755
                assert stat.S_IMODE((view.root / "apt.conf.d").stat().st_mode) == 0o700
                if os.geteuid() != 0 or shutil.which("setpriv") is None:
                    return  # UID-switching probe is available in a root test container.
                sandbox = pwd.getpwnam("_apt")
                subprocess.run(
                    [
                        "/usr/bin/setpriv",
                        "--reuid",
                        str(sandbox.pw_uid),
                        "--regid",
                        str(sandbox.pw_gid),
                        "--clear-groups",
                        "/usr/bin/python3",
                        "-I",
                        "-c",
                        "import os, sys; assert all(os.access(p, os.X_OK) for p in sys.argv[1:3]); "
                        "assert not os.access(sys.argv[3], os.X_OK)",
                        str(view.root / "lists"),
                        str(view.root / "archives"),
                        str(view.root / "apt.conf.d"),
                    ],
                    check=True,
                    timeout=10,
                )
        finally:
            os.umask(old_umask)
            apt_view.RUN = original


def test_real_apt_prints_only_the_security_uri_and_hash_for_a_contested_version(
    apt: AptFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if shutil.which("apt-get") is None:
        pytest.skip("APT binaries are unavailable")
    discovery = apt_security.AptSecurity(apt.runner())
    discovery.sources()
    discovery.runner = Runner()
    pkg = "lhm-offline-contested"
    third_party = "https://third-party.invalid/debian/"
    with (
        apt_view.isolated_view(discovery, {third_party}, probe=True) as outside,
        apt_view.isolated_view(discovery, {DEBIAN_URI}, probe=True) as scoped,
    ):
        for view, payload in ((outside, "third-party.payload"), (scoped, "security.payload")):
            index = next(
                row
                for row in discovery._targets(configured=True, command=view.apt_get)
                if row["architecture"] == "amd64"
            )
            data = (FIXTURES / payload).read_bytes()
            Path(index["filename"]).write_text(
                f"Package: {pkg}\nVersion: 1.0\nArchitecture: amd64\n"
                f"Filename: pool/{payload}\nSize: {len(data)}\n"
                f"SHA256: {hashlib.sha256(data).hexdigest()}\nDescription: Offline fixture\n",
                encoding="utf-8",
            )
        monkeypatch.setenv("APT_CONFIG", str(outside.root / "view.conf"))
        args = ["--print-uris", "download", f"{pkg}=1.0"]
        outside_result = discovery.runner.capture([*outside.apt_get, *args])
        assert f"{third_party}pool/third-party.payload" in outside_result
        scoped_result = discovery.runner.capture([*scoped.apt_get, *args])
        assert f"{DEBIAN_URI}pool/security.payload" in scoped_result
        assert hashlib.sha256((FIXTURES / "security.payload").read_bytes()).hexdigest() in (
            scoped_result
        )
        assert "third-party" not in scoped_result


@pytest.mark.parametrize("failure", ["refresh", "isolation"])
def test_private_view_failure_never_falls_back(apt: AptFixture, failure: str) -> None:
    if failure == "refresh":
        apt.private_error = "signed security refresh failed"
    else:
        apt.private_config_override = ""
    result = apt.apply(security_only=True)
    assert result["updates"] is Status.FAIL
    assert not any("apt-get upgrade" in cmd for cmd in apt.commands())
    assert not apt.downloads


@pytest.mark.parametrize("installed_dependency", [False, True])
def test_security_bootstrap_checks_live_locked_dpkg_plan(
    apt: AptFixture,
    installed_dependency: bool,
) -> None:
    apt.respond("dpkg-query -W -f=${db:Status-Status} unattended-upgrades", rc=1)
    old = "1.0" if installed_dependency else "-"
    apt.bootstrap_actions = (
        "VERSION 2\nDir::State::status=/var/lib/dpkg/status\n\n"
        f"dependency {old} < 2.0 /archives/dependency_2.0_amd64.deb\n"
        "unattended-upgrades - < 3.0 /archives/unattended-upgrades_3.0_all.deb\n"
        "unattended-upgrades - < 3.0 **CONFIGURE**\n"
    )
    results = apt.apply(security_only=True)
    if installed_dependency:
        assert results["updates"] is Status.FAIL
        assert not apt.downloads
    else:
        assert results["install missing packages"] is Status.CHANGED
        assert results["security upgrade"] is Status.CHANGED


@pytest.mark.parametrize("installed_dependency", [False, True])
def test_real_offline_apt_bootstrap_hook_blocks_existing_dependency_upgrade(
    apt: AptFixture,
    installed_dependency: bool,
) -> None:
    tools = tuple(shutil.which(tool) for tool in ("apt-get", "dpkg-deb", "dpkg-scanpackages"))
    if not all(tools):
        pytest.skip("offline APT fixture utilities are unavailable")
    discovery = apt_security.AptSecurity(apt.runner())
    discovery.sources()
    discovery.runner = Runner()
    with apt_view.isolated_view(
        discovery, {DEBIAN_URI}, include_base=True, missing_only=True, probe=True
    ) as view:
        root = view.root
        status = root / "status"
        repo = root / "fixture-repo"
        repo.mkdir()
        logs = root / "logs"
        logs.mkdir()
        dep, package = "lhm-fixture-dependency", "lhm-fixture-tool"

        def control(name: str, version: str) -> str:
            return (
                f"Package: {name}\nVersion: {version}\nArchitecture: amd64\n"
                "Maintainer: LHM <fixture@example.invalid>\nDescription: offline fixture\n"
            )

        status.write_text(
            control(dep, "1.0") + "Status: install ok installed\n" if installed_dependency else "",
            encoding="utf-8",
        )
        for name, requirement in ((dep, ""), (package, f"Depends: {dep} (>= 2.0)\n")):
            build = root / name
            (build / "DEBIAN").mkdir(parents=True)
            (build / "DEBIAN/control").write_text(control(name, "2.0") + requirement)
            discovery.runner.run(
                ["/usr/bin/dpkg-deb", "--build", str(build), str(repo / f"{name}.deb")]
            )
        scan = subprocess.run(
            ["/usr/bin/dpkg-scanpackages", "."],
            cwd=repo,
            text=True,
            capture_output=True,
            check=True,
            timeout=20,
        )
        (repo / "Packages").write_text(scan.stdout, encoding="utf-8")
        (root / "lhm.sources").write_text(
            f"Types: deb\nURIs: file:{repo}/\nSuites: ./\nTrusted: yes\n", encoding="utf-8"
        )
        fake_dpkg = root / "dpkg"
        dpkg_log = logs / "dpkg.log"
        dpkg_log.touch()
        fake_dpkg.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" >> {dpkg_log}\n', encoding="utf-8")
        fake_dpkg.chmod(0o700)
        # Never attempt host dpkg maintenance, locks, logging, writes, or network.
        (root / "clean-dpkg.py").write_text("", encoding="utf-8")
        hook = root / "missing-only.py"
        hook.write_text(hook.read_text().replace(apt_view.DPKG_AUDIT, "import sys\n"))
        with (root / "view.conf").open("a", encoding="utf-8") as config:
            config.write(
                f'\nDir::State "{root}";\nDir::State::status "{status}";'
                f'\nDir::State::extended_states "{root}/extended";'
                f'\nDir::Bin::dpkg "{fake_dpkg}";\nDir::Log "{logs}";\n'
                'Acquire::Languages "none";\n'
            )
        discovery.runner.run([*view.apt_get, "update"])
        result = discovery.runner.run(
            [*view.apt_get, "install", "--no-upgrade", "--no-remove", "-y", package],
            check=False,
        )
        if installed_dependency:
            assert not result.ok
            assert f"security-only bootstrap refuses to change existing package: {dep}" in (
                result.stderr
            )
            assert "--unpack" not in dpkg_log.read_text()
        else:
            assert result.ok, result.stderr
            assert "--unpack" in dpkg_log.read_text()


def test_helper_and_interrupted_dpkg_checks_precede_any_apt_mutation(
    apt: AptFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def untrusted(runner: Runner) -> None:
        raise DistroError("bad helper provenance")

    with monkeypatch.context() as patch:
        patch.setattr(updates, "preflight_timer", untrusted)
        assert apt.apply() == {"updates": Status.FAIL}
        assert not apt.commands()
    apt.respond("/usr/bin/python3 -I -c", rc=1, err="incomplete dpkg")
    assert apt.apply() == {"updates": Status.FAIL}
    assert not any("apt-get update" in cmd or "apt-get upgrade" in cmd for cmd in apt.commands())


@pytest.mark.parametrize("signed_empty", [False, True])
def test_missing_index_is_allowed_only_for_cryptographically_proven_empty(
    apt: AptFixture,
    signed_empty: bool,
) -> None:
    filename = apt.root / "repo_dists_security_main_binary-amd64_Packages"
    filename.unlink()
    apt.respond(
        CONFIGURED_CMD,
        apt.target() + f"Filename: {filename}\nMetaKey: main/binary-amd64/Packages\n",
    )
    apt.respond(TARGET_CMD, "")
    if signed_empty:
        apt.respond("gpgv", signed_release(digest=hashlib.sha256(b"").hexdigest(), size=0))
        assert apt.apply()["verify security index"] is Status.OK
    else:
        assert apt.apply() == {"apt update": Status.CHANGED, "updates": Status.FAIL}


def trixie_discovery(apt: AptFixture) -> apt_security.AptSecurity:
    for path in (apt.os_release, apt.base, apt.source):
        contents = path.read_text(encoding="utf-8")
        path.write_text(contents.replace("bookworm", "trixie"), encoding="utf-8")
    base = apt.base_target().replace("bookworm", "trixie")
    apt.exec.responses.insert(
        0, (CONFIGURED_CMD, 0, base + "\n" + apt.target(suite="trixie-security"), "")
    )
    return apt_security.AptSecurity(apt.runner())


def trixie_signed_release(
    release_fields: str, key: str, components: str = "main", *, base: bool = False
) -> str:
    release = DEBIAN_RELEASE.replace("bookworm", "trixie")
    if base:
        release = "Origin: Debian\nLabel: Debian\nCodename: trixie\n"
    all_data = b"Package: common\nVersion: 1.0\nArchitecture: all\n\n"
    all_digest = hashlib.sha256(all_data).hexdigest()
    return signed_release(release + release_fields, components=components) + (
        f" {all_digest} {len(all_data)} {key}\n"
    )


def trixie_all_optout(value: str, arch: str = "amd64") -> str:
    return f"Architectures: all {arch}\nNo-Support-for-Architecture-all: {value}\n"


@pytest.mark.parametrize(
    ("release_fields", "case", "error"),
    [
        ("Architectures: amd64 arm64\n", "", ""),
        ("Architectures: amd64 all\n", "", "missing without a signed empty hash"),
        ("", "", "missing without a signed empty hash"),
        ("Architectures:\n", "", "missing without a signed empty hash"),
        ("Architectures: amd64 arm/64\n", "", "missing without a signed empty hash"),
        ("Architectures: amd64 linux-any\n", "", "missing without a signed empty hash"),
        ("Architectures: amd64 amd64\n", "", "missing without a signed empty hash"),
        ("Architectures: amd64\narchitectures: arm64\n", "", "malformed APT deb822 metadata"),
        ("Architectures: arm64\n", "", "missing without a signed empty hash"),
        ("Architectures: amd64\n", "other-key", "missing without a signed empty hash"),
        ("Architectures: amd64\n", "loaded-all-mismatch", "does not match the signed Release"),
        ("Architectures: amd64\n", "native-missing", "missing without a signed empty hash"),
        ("Architectures: amd64\n", "native-mismatch", "does not match the signed Release"),
        ("Architectures: amd64\n", "native-not-reported", "missing verified APT package index"),
        ("Architectures: amd64\n", "coverage", "do not cover enabled distro components"),
        (trixie_all_optout("Sources  Packages"), "", ""),
        (trixie_all_optout(""), "", "missing without a signed empty hash"),
        (trixie_all_optout("PackagesExtra packages"), "", "missing without a signed empty hash"),
        (trixie_all_optout("Sources, Packages"), "", "missing without a signed empty hash"),
        (trixie_all_optout("Sources\tPackages"), "", "missing without a signed empty hash"),
        (trixie_all_optout("Sources\n\tPackages"), "", "missing without a signed empty hash"),
        (trixie_all_optout("Packages Packages"), "", "missing without a signed empty hash"),
        (
            trixie_all_optout("Packages\nno-support-for-architecture-all: Sources"),
            "",
            "malformed APT deb822 metadata",
        ),
        (trixie_all_optout("Packages", "arm64"), "", "missing without a signed empty hash"),
        (trixie_all_optout("Packages"), "loaded-all-mismatch", "does not match the signed Release"),
        (trixie_all_optout("Packages"), "other-key", "missing without a signed empty hash"),
    ],
    ids=[
        "omitted-all",
        "declared-all",
        "absent",
        "empty",
        "invalid",
        "wildcard",
        "duplicate-token",
        "duplicate-field",
        "not-native",
        "other-key",
        "loaded-all-mismatch",
        "native-missing",
        "native-mismatch",
        "native-not-reported",
        "coverage",
        "optout-list",
        "optout-empty",
        "optout-not-exact",
        "optout-comma",
        "optout-tab",
        "optout-folded",
        "optout-duplicate-token",
        "optout-duplicate-field",
        "optout-not-native",
        "optout-loaded-all-mismatch",
        "optout-other-key",
    ],
)
def test_trixie_binary_all_exemption_preserves_index_checks(
    apt: AptFixture,
    release_fields: str,
    case: str,
    error: str,
) -> None:
    discovery = trixie_discovery(apt)
    base = apt.base_target().replace("bookworm", "trixie")
    native = apt.target(suite="trixie-security")
    component = "contrib" if case == "coverage" else "main"
    key = f"{component}/binary-all/Packages"
    if case == "other-key":
        key += ".diff/Index"
    prefix = apt.root / "repo_dists_security_"
    filename = Path(f"{prefix}{key.replace('/', '_')}")
    binary_all = apt.target(suite="trixie-security", arch="all", component=component)
    binary_all += f"Filename: {filename}\nMetaKey: {key}\n"
    native_path = Path(f"{prefix}main_binary-amd64_Packages")
    configured_native = native + f"Filename: {native_path}\nMetaKey: main/binary-amd64/Packages\n"
    if case == "coverage":
        base += "\n" + base.replace("Component: main", "Component: contrib")
        for path in (apt.base, apt.source):
            contents = path.read_text(encoding="utf-8")
            path.write_text(contents.replace("Components: main", "Components: main contrib"))
    apt.exec.responses.insert(
        0, (CONFIGURED_CMD, 0, "\n".join((base, configured_native, binary_all)), "")
    )
    uris = discovery.sources()
    release = DEBIAN_RELEASE.replace("bookworm", "trixie")
    loaded = apt.index(native, release, data=b"wrong" if case == "native-mismatch" else INDEX_DATA)
    if case == "loaded-all-mismatch":
        loaded += "\n" + apt.index(
            apt.target(suite="trixie-security", arch="all"), release, "all", data=b"wrong"
        )
    elif case in {"native-missing", "native-not-reported"}:
        native_path.unlink()
        loaded = ""
        if case == "native-not-reported":
            apt.exec.responses.insert(0, (CONFIGURED_CMD, 0, "\n".join((base, binary_all)), ""))
    apt.respond(TARGET_CMD, loaded)
    components = "main contrib" if case == "coverage" else "main"
    apt.respond("gpgv", trixie_signed_release(release_fields, key, components))
    if error:
        with pytest.raises(DistroError, match=error):
            discovery.verify(uris)
    else:
        assert discovery.verify(uris) == ("security.debian.org",)


@pytest.mark.parametrize("include_base", [False, True], ids=["security", "bootstrap"])
def test_real_offline_trixie_apt_verifies_native_indexes_without_binary_all(
    apt: AptFixture,
    monkeypatch: pytest.MonkeyPatch,
    include_base: bool,
) -> None:
    if not all(shutil.which(tool) for tool in ("apt-get", "gpg", "gpgv", "gpgconf")):
        pytest.skip("APT and GnuPG binaries are unavailable")
    discovery = trixie_discovery(apt)
    uris = discovery.sources()
    discovery.runner = Runner()
    status = apt.root / "status"
    status.touch()
    monkeypatch.setattr(apt_view, "DPKG_STATUS", str(status))
    with apt_view.isolated_view(discovery, uris, include_base=include_base, probe=True) as view:
        configured = {
            (row["release"], row["architecture"]): row
            for row in discovery._targets(configured=True, command=view.apt_get)
        }
        suites = {"trixie-security", "trixie"} if include_base else {"trixie-security"}
        if not all((suite, "all") in configured for suite in suites):
            pytest.skip("APT does not report a configured binary-all target")
        with TemporaryDirectory(prefix="lhm-gpg-") as home:
            gpg = ["gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback"]
            try:
                key_args = ["--quick-generate-key", "LHM offline test", "ed25519", "sign", "0"]
                subprocess.run(
                    [*gpg, "--passphrase", "", *key_args],
                    check=True,
                    capture_output=True,
                    timeout=15,
                )
                with apt.keyring.open("wb") as keyring:
                    subprocess.run([*gpg, "--export"], stdout=keyring, check=True, timeout=15)
                for suite in sorted(suites):
                    native = Path(configured[suite, "amd64"]["filename"])
                    native.write_bytes(INDEX_DATA)
                    inline = native.with_name(
                        native.name.removesuffix("main_binary-amd64_Packages") + "InRelease"
                    )
                    all_target = configured[suite, "all"]
                    assert all_target["metakey"] == "main/binary-all/Packages"
                    release = apt.root / f"{suite}.Release"
                    base = suite == "trixie"
                    fields = (
                        trixie_all_optout("Packages") if base else "Architectures: amd64 arm64\n"
                    )
                    release.write_text(
                        trixie_signed_release(fields, all_target["metakey"], base=base),
                        encoding="utf-8",
                    )
                    subprocess.run(
                        [*gpg, "--output", str(inline), "--clearsign", str(release)],
                        check=True,
                        capture_output=True,
                        timeout=15,
                    )
            finally:
                subprocess.run(
                    ["gpgconf", "--homedir", home, "--kill", "gpg-agent"],
                    check=True,
                    timeout=15,
                )
        loaded = discovery._targets(command=view.apt_get)
        assert {(row["release"], row["architecture"]) for row in loaded} == {
            (suite, "amd64") for suite in suites
        }
        assert discovery.verify(
            uris, command=view.apt_get, lists=view.root / "lists", include_base=include_base
        ) == ("security.debian.org",)


@pytest.mark.parametrize(
    "failure",
    ["stale", "missing", "untrusted", "wrong-signer", "wrong-meta", "expired", "hash", "size"],
)
def test_invalid_refresh_or_index_stops_before_upgrades(apt: AptFixture, failure: str) -> None:
    if failure == "stale":
        apt.respond(UPDATE_CMD, err="W: Some index files failed to download")
    elif failure == "missing":
        apt.respond(TARGET_CMD, "")
    elif failure == "untrusted":
        apt.respond(TARGET_CMD, apt.index().replace("Trusted: yes", "Trusted: no"))
    elif failure == "wrong-signer":
        apt.respond("gpgv", rc=2, err="No public key")
    elif failure == "expired":
        apt.respond("gpgv", signed_release(age=timedelta(days=8)))
    elif failure == "hash":
        (apt.root / "repo_dists_security_main_binary-amd64_Packages").write_bytes(
            INDEX_DATA.replace(b"1.0", b"2.0")
        )
    elif failure == "size":
        apt.respond("gpgv", signed_release(size=len(INDEX_DATA) + 1))
    else:
        apt.respond("gpgv", signed_release(DEBIAN_RELEASE.replace("Debian-Security", "Other")))
    assert apt.apply()["updates"] is Status.FAIL
    assert not any("apt-get upgrade" in cmd or "apt-get install" in cmd for cmd in apt.commands())
    assert not apt.conf.exists()


@pytest.mark.parametrize(
    "option",
    ["Trusted: yes", "Check-Valid-Until: no", "Signed-By: /etc/apt/keyrings/third-party.gpg"],
)
def test_conflicting_source_stops_before_refresh(apt: AptFixture, option: str) -> None:
    contents = apt.source.read_text(encoding="utf-8")
    if option.startswith("Signed-By:"):
        contents = contents.removesuffix(f"Signed-By: {apt.keyring}\n")
    apt.source.write_text(contents + option + "\n", encoding="utf-8")
    assert apt.apply()["updates"] is Status.FAIL
    assert not any("apt-get update" in cmd for cmd in apt.commands())


@pytest.mark.parametrize("suite", ["stable-security", "bullseye-security"])
def test_mismatched_official_security_suite_stops(apt: AptFixture, suite: str) -> None:
    apt.respond(CONFIGURED_CMD, apt.target(suite=suite))
    assert apt.apply()["updates"] is Status.FAIL
    assert not any("apt-get update" in cmd for cmd in apt.commands())


def test_second_source_cannot_shadow_the_security_site_policy(apt: AptFixture) -> None:
    alternate = apt.target("https://security.debian.org:8443/other/", "stable")
    apt.respond(TARGET_CMD, apt.index() + "\n" + apt.index(alternate))
    assert apt.apply()["updates"] is Status.FAIL
    assert not any("apt-get upgrade" in cmd for cmd in apt.commands())


@pytest.mark.parametrize(("scheme", "port"), [("https", 443), ("http", 80)])
def test_default_port_accepts_exact_scoped_uri_without_broadening_site(
    apt: AptFixture, scheme: str, port: int
) -> None:
    uri = f"{scheme}://security.debian.org:{port}/debian-security/"
    apt.respond(CONFIGURED_CMD, apt.target(uri))
    apt.respond(TARGET_CMD, apt.index(apt.target(uri.replace(f":{port}/", "/"))))
    assert apt.apply()["verify"] is Status.OK


@pytest.mark.parametrize(
    "authority",
    [
        "security.debian.org:80",
        "security.debian.org:0443",
        "security.debian.org:8443",
        "user@security.debian.org:443",
        "security.debian.org.evil.invalid:443",
    ],
)
def test_noncanonical_or_unscoped_security_authority_is_not_trusted(
    apt: AptFixture, authority: str
) -> None:
    if authority.endswith(".invalid:443"):
        apt.source.write_text(
            apt.source.read_text(encoding="utf-8").removesuffix(f"Signed-By: {apt.keyring}\n"),
            encoding="utf-8",
        )
    apt.respond(CONFIGURED_CMD, apt.target(f"https://{authority}/debian-security/"))
    assert apt.apply()["updates"] is Status.FAIL
    assert not any("apt-get update" in cmd for cmd in apt.commands())


def test_official_uri_also_requires_persistent_signed_by(apt: AptFixture) -> None:
    apt.source.write_text(
        apt.source.read_text(encoding="utf-8").removesuffix(f"Signed-By: {apt.keyring}\n"),
        encoding="utf-8",
    )
    assert apt.apply()["updates"] is Status.FAIL
    assert not any("apt-get update" in cmd for cmd in apt.commands())


@pytest.mark.parametrize("scoped", [False, True])
def test_mirror_requires_distro_keyring_scope(apt: AptFixture, scoped: bool) -> None:
    mirror = "https://mirror.example/debian-security/"
    apt.source = apt.root / "sources.list"
    options = f"[arch=amd64 signed-by={apt.keyring}] " if scoped else ""
    apt.source.write_text(
        f"# mirror\n deb {options}{mirror} bookworm-security main\n", encoding="utf-8"
    )
    apt.respond(CONFIGURED_CMD, apt.target(mirror, entry=f"{apt.source}:2"))
    apt.respond(TARGET_CMD, apt.index(apt.target(mirror, entry=f"{apt.source}:2")))
    results = apt.apply()
    if scoped:
        assert results["verify security index"] is Status.OK
        assert not apt.conf.exists()
    else:
        assert results["updates"] is Status.FAIL
        assert not any("apt-get update" in cmd for cmd in apt.commands())


@pytest.mark.parametrize("expired", [False, True])
def test_ubuntu_ports_managed_source_matches_base_and_checks_date_without_valid_until(
    apt: AptFixture,
    monkeypatch: pytest.MonkeyPatch,
    expired: bool,
) -> None:
    apt.os_release.write_text("ID=ubuntu\nVERSION_CODENAME=noble\n", encoding="utf-8")
    keyring = apt.root / "ubuntu-archive-keyring.gpg"
    keyring.touch()
    apt.respond("dpkg --print-architecture", "arm64\n")
    apt.respond("dpkg-query -W -f=${db:Status-Status} ubuntu-keyring", rc=1)
    managed = apt.parts / apt_security.MANAGED_SOURCE
    uri = "http://ports.ubuntu.com/ubuntu-ports/"
    apt.base.write_text(
        f"Types: deb\nURIs: {uri}\nSuites: noble\nComponents: main universe\n"
        f"Signed-By: {keyring}\n",
        encoding="utf-8",
    )
    base = "\n".join(
        apt.target(uri, "noble", "arm64", f"{apt.base}:1", component)
        for component in ("main", "universe")
    )
    target = apt.target(uri, "noble-security", "arm64", f"{managed}:1")
    release = "Origin: Ubuntu\nLabel: Ubuntu\nCodename: noble\nSuite: noble-security\n"
    apt.respond(TARGET_CMD, apt.index(target, release, "arm64"))
    # Universe is enabled in base but not advertised by this signed Release.
    apt.respond(
        "gpgv", signed_release(release, arch="arm64", age=timedelta(days=8 if expired else 0))
    )
    capture = Runner.capture
    existing = apt.source.read_bytes()

    def fake_capture(self: Runner, cmd: list[str], timeout: float = 30.0) -> str:
        if "--no-release-info" in cmd:
            return base + "\n" + (target if managed.exists() else apt.target(arch="amd64"))
        return capture(self, cmd, timeout)

    monkeypatch.setattr(Runner, "capture", fake_capture)
    results = apt.apply()
    assert results[f"write {managed}"] is Status.CHANGED
    text = managed.read_text(encoding="utf-8")
    assert f"URIs: {uri}\nSuites: noble-security\n" in text
    assert f"Architectures: arm64\nSigned-By: {keyring}\n" in text
    assert "Components: main universe\n" in text
    assert apt.source.read_bytes() == existing
    assert not apt.conf.exists()
    if expired:
        assert results["updates"] is Status.FAIL
        assert not any("apt-get upgrade" in cmd for cmd in apt.commands())
    else:
        assert results["verify security index"] is Status.OK
        assert results["install missing packages"] is Status.CHANGED
        assert any(
            "URIs: http://ports.ubuntu.com/ubuntu-ports/\nSuites: noble\n" in src
            for src in apt.views.values()
        )


def test_security_index_must_cover_enabled_and_supported_components(apt: AptFixture) -> None:
    base_extra = apt.target(
        "http://deb.debian.org/debian/", "bookworm", entry=f"{apt.base}:1", component="contrib"
    )
    apt.respond(CONFIGURED_CMD, apt.target() + "\n" + base_extra)
    apt.respond("gpgv", signed_release(components="updates/main updates/contrib"))
    assert apt.apply()["updates"] is Status.FAIL
    assert not any("apt-get upgrade" in cmd for cmd in apt.commands())


def test_missing_trust_anchor_does_not_bootstrap_from_unverified_sources(apt: AptFixture) -> None:
    apt.keyring.unlink()
    assert apt.apply()["updates"] is Status.FAIL
    assert not any("apt-get update" in cmd or "apt-get install" in cmd for cmd in apt.commands())


def test_detached_release_is_verified_with_distro_keyring(apt: AptFixture) -> None:
    (apt.root / "repo_dists_security_InRelease").unlink()
    detached = apt.root / "repo_dists_security_Release"
    detached.write_text(signed_release(), encoding="utf-8")
    signature = detached.with_suffix(".gpg")
    signature.touch()
    assert apt.apply()["verify security index"] is Status.OK
    assert f"gpgv --keyring {apt.keyring} {signature} {detached}" in apt.commands()
