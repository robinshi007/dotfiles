"""Exercise the Debian UFW bootstrap without accessing host package or firewall state."""

import hashlib
import os
import subprocess
import tarfile
from collections.abc import Callable, Mapping
from dataclasses import replace
from io import BytesIO, StringIO
from ipaddress import IPv4Address
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import TextIO, cast

import pytest

from lhm import cli
from lhm.core import apt_security, apt_view, network, recovery_console
from lhm.core.apt_security import AptSecurity
from lhm.core.confirm import BYPASS_ENV
from lhm.core.report import Status
from lhm.core.runner import Runner
from lhm.core.userkeys import Account
from lhm.modules import (
    caddy,
    firewall,
    firewall_install,
    firewall_ssh,
    firewall_ufw,
    ssh,
    ssh_session,
    ssh_watchdog,
)
from lhm.modules import firewall_install_guard as guard
from lhm.modules.ssh_session import SshSessionError

MISSING = "dpkg-query: no packages found matching ufw\n"
NOT_INSTALLED = "unknown ok not-installed\t\n"
ARTIFACT = b"isolated stand-in for the reviewed archive"


@pytest.mark.parametrize(("output", "status"), [("", 0), ("pending", 1)])
def test_isolated_dpkg_audit(output: str, status: int) -> None:
    script = apt_view.DPKG_AUDIT
    assert "from lhm" not in script and '"/usr/bin/dpkg"' in script
    fake = "import os; print(os.environ['AUDIT'])"
    script = script.replace('"/usr/bin/dpkg"', f"sys.executable, '-I', '-c', {fake!r}")
    result = Runner().stream(
        [apt_view.PYTHON, "-I", "-S", "-c", script], env={"AUDIT": output}, check=False
    )
    assert result.returncode == status and not result.stdout
    assert (b"incomplete dpkg state" in result.stderr) == bool(status)


def test_guard_query_preserves_environment_and_stdin() -> None:
    fake = "import os, sys; print(os.environ['LOCK'], sys.stdin.read(), end='')"
    result = guard._query(apt_view.PYTHON, "-I", "-c", fake, env={"LOCK": "yes"}, data="GET\n")
    assert (result.returncode, result.stdout, result.stderr) == (0, "yes GET\n", "")


def test_guard_reads_binary_tar(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from lhm.core.runner_process import StreamRequest, StreamResult

    payload = BytesIO()
    with tarfile.open(fileobj=payload, mode="w") as archive:
        member = tarfile.TarInfo("binary")
        member.size = 2
        archive.addfile(member, BytesIO(b"\xff\x00"))

    def fake(request: StreamRequest, *, embedded: bool) -> StreamResult:
        assert embedded and request.timeout == 10 and request.env == {"LOCK": "yes"}
        assert request.cmd == ["/usr/bin/dpkg-deb", "--fsys-tarfile", str(tmp_path)]
        return StreamResult(0, payload.getvalue())

    monkeypatch.setattr(guard, "run_bounded", fake)
    with guard._archive_tar(tmp_path, "--fsys-tarfile", {"LOCK": "yes"}) as archive:
        member_file = archive.extractfile("binary")
        assert member_file is not None and member_file.read() == b"\xff\x00"


@pytest.mark.parametrize(
    ("code", "out", "err", "state"),
    [
        (1, "", MISSING, "absent"),
        (0, NOT_INSTALLED, "", "absent"),
        (0, "unknown ok not-installed\t0.36.2-9\n", "", "unsafe"),
        (0, "purge ok not-installed\t\n", "", "unsafe"),
        (0, NOT_INSTALLED, "warning\n", "unsafe"),
        (0, "install ok installed\t0.36.2-9\n", "", "installed"),
        (0, "hold ok installed\t0.36.2-9\n", "", "installed"),
        (0, "deinstall ok config-files\t0.36.2-9\n", "", "unsafe"),
        (0, "install reinstreq half-installed\t0.36.2-9\n", "", "unsafe"),
        (0, "install ok installed\t0.36.2-9\n", "warning\n", "unsafe"),
        (2, "", "dpkg database is unreadable\n", "unsafe"),
        (1, "", "dpkg-query: error reading status\n" + MISSING, "unsafe"),
        (127, "", "command not found", "unsafe"),
        (None, "", "", "unsafe"),
    ],
)
def test_package_state(code: int | None, out: str, err: str, state: str) -> None:
    assert guard.package_state(code, out, err)[0] == state


def test_fresh_layout_accepts_only_standard_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert firewall.UFW_LOCK_TARGET == Path("/run/lhm-firewall")
    target = tmp_path / firewall.UFW_LOCK_TARGET.relative_to("/")
    target.parent.mkdir(mode=0o700)
    with firewall.locked_target(target):
        assert (tmp_path / "run/.lhm-firewall.lhm.lock").is_file()
        assert not (tmp_path / "etc/ufw").exists()

    def trusted(path: Path, *, directory: bool = False) -> None:
        assert path.is_relative_to(tmp_path)
        assert (path.is_dir() if directory else path.is_file()) and not path.is_symlink()

    monkeypatch.setattr(guard, "_trusted", trusted)
    status = tmp_path / "var/lib/dpkg/status"
    status.parent.mkdir(parents=True)
    status.touch()
    assert not guard.fresh_layout(tmp_path)
    profile = tmp_path / guard.PROFILE.relative_to("/")
    profile.parent.mkdir(parents=True)
    profile.touch()
    assert guard.fresh_layout(tmp_path)
    (profile.parent.parent / "ufw.conf").symlink_to("/does-not-exist")
    with pytest.raises(guard.AdmissionError, match="residual UFW configuration"):
        guard.fresh_layout(tmp_path)


class Host:
    """A real plan and isolated APT config with fake command and package boundaries."""

    def __init__(self) -> None:
        self.installed = False
        self.package_out = ""
        self.package_err = MISSING
        self.package_code = 1
        self.console = True
        self.post_enabled = False
        self.post_active = False
        self.unit_active = "inactive\n"
        self.version = guard.VERSION
        self.candidate = guard.VERSION
        self.preseed = "absent"
        self.archive = ARTIFACT
        self.locked = True
        self.locked_state_changed = False
        self.profile_exists = False
        self.profile_owner = "openssh-server"
        self.extra_action = ""
        self.answers = [True, True]
        self.events: list[str] = []
        self.rules: list[str] = []

    def confirmation(self, plan: list[str], *, allow_bypass: bool) -> bool:
        assert not allow_bypass
        stage = "install" if plan == firewall_install.PLAN else "rules"
        self.events.append(f"confirm {stage}")
        if stage == "rules":
            assert self.installed and not self.rules
            assert "  - current SSH port(s): 22/tcp" in plan
            assert "  - allow 22/tcp" in plan
            assert "  - default deny incoming" in plan
            assert "  - default allow outgoing" in plan
            assert "  - enable ufw --force" in plan
        return self.answers.pop(0)

    def _hook(self, cmd: list[str], root: Path) -> None:
        archive = root / "archives" / f"ufw_{guard.VERSION}_all.deb"
        archive.write_bytes(self.archive)
        env = dict(arg.split("=", 1) for arg in cmd if "=" in arg and not arg.startswith("--"))
        if self.locked:
            env["DPKG_FRONTEND_LOCKED"] = "true"
        plan = (
            f"VERSION 2\n\nufw - < {guard.VERSION} {archive}\n"
            f"ufw - < {guard.VERSION} **CONFIGURE**\n{self.extra_action}"
        )
        hook = root / "missing-only.py"
        scope: dict[str, object] = {"__name__": "ufw_test_hook"}
        source = hook.read_text(encoding="utf-8")
        assert "from lhm" not in source
        exec(compile(source, str(hook), "exec"), scope)
        scope.update(
            _trusted=lambda path, **kwargs: None,
            fresh_layout=lambda: self.profile_exists,
            _query=self.hook_query,
            _require_safe_triggers=lambda archive, environ: None,
            SHA256=hashlib.sha256(ARTIFACT).hexdigest(),
        )
        # Isolate system dpkg config while exercising the actual locked HOME/XDG check.
        options = cast(Callable[..., None], scope["_dpkg_options"])
        scope["_dpkg_options"] = lambda env, root: options(env, root, host=root)
        admit = cast(Callable[[TextIO, Mapping[str, str], Path], None], scope["_admit"])
        admit(StringIO(plan), env, root)

    def hook_query(
        self, *cmd: str, env: Mapping[str, str], data: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        assert self.events[-1] == "apt install"
        if cmd == guard.QUERY:
            if self.locked_state_changed:
                return subprocess.CompletedProcess(cmd, 0, "deinstall ok config-files\t1\n", "")
            return subprocess.CompletedProcess(
                cmd, self.package_code, self.package_out, self.package_err
            )
        if cmd == guard.PROFILE_OWNER:
            return subprocess.CompletedProcess(
                cmd, 0, f"{self.profile_owner}: {guard.PROFILE}\n", ""
            )
        if cmd == ("/usr/bin/dpkg", "--audit"):
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[0] == "/usr/bin/debconf-communicate":
            assert data == "GET ufw/enable\n"
            if "DEBCONF_DB_OVERRIDE" in env:
                assert self.seed.read_text(encoding="ascii") == guard.PRESEED
                return subprocess.CompletedProcess(cmd, 0, "0 false\n", "")
            if self.preseed == "absent":
                return subprocess.CompletedProcess(cmd, 10, "10 ufw/enable doesn't exist\n", "")
            if self.preseed == "uncertain":
                return subprocess.CompletedProcess(cmd, 1, "", "database locked")
            return subprocess.CompletedProcess(cmd, 0, f"0 {self.preseed}\n", "")
        if cmd[0] in {"/usr/bin/dpkg-divert", "/usr/bin/dpkg-statoverride"}:
            return subprocess.CompletedProcess(cmd, int("statoverride" in cmd[0]), "", "")
        pytest.fail(f"unexpected admission probe: {cmd}")

    def run(self, cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        rc, out, err = 0, "", ""
        if tuple(cmd[-4:]) == guard.QUERY:
            rc, out, err = (
                (0, f"install ok installed\t{self.version}\n", "")
                if self.installed
                else (self.package_code, self.package_out, self.package_err)
            )
        elif tuple(cmd[-4:]) == guard.PROFILE_OWNER:
            out = f"{self.profile_owner}: {guard.PROFILE}\n"
        elif cmd == ["apt-get", "--version"]:
            out = "apt 3.0.3 (amd64)\n"
        elif cmd == ["dpkg", "--print-architecture"]:
            out = "amd64\n"
        elif apt_view.PYTHON in cmd:
            assert cmd[-1] == apt_view.DPKG_AUDIT
            config = next(arg.removeprefix("APT_CONFIG=") for arg in cmd if "APT_CONFIG=" in arg)
            home = guard.private_home(Path(config).parent)
            assert all(f"{key}={home}" in cmd for key in guard.HOME_KEYS)
        elif cmd[0] == "/usr/bin/env":
            config = next(arg.removeprefix("APT_CONFIG=") for arg in cmd if "APT_CONFIG=" in arg)
            root = Path(config).parent
            sources = (root / "lhm.sources").read_text(encoding="utf-8")
            assert "Suites: trixie\n" in sources and "Suites: trixie-security\n" in sources
            assert sources.count("Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg") == 2
            if "/usr/bin/apt-config" in cmd:
                out = (root / "view.conf").read_text(encoding="utf-8")
            elif "/usr/bin/apt-cache" in cmd:
                out = f"ufw:\n  Installed: (none)\n  Candidate: {self.candidate}\n"
            elif "update" in cmd:
                self.events.append("apt update")
            elif "install" in cmd:
                self.events.append("apt install")
                assert "--no-install-recommends" in cmd and "--no-upgrade" in cmd
                assert cmd[-1] == f"ufw={guard.VERSION}"
                self.seed = root / "ufw-debconf.dat"
                try:
                    self._hook(cmd, root)
                except RuntimeError as exc:
                    rc, err = 100, str(exc)
                else:
                    self.installed = True
            else:
                pytest.fail(f"unexpected APT invocation: {cmd}")
        elif cmd[:2] == ["systemctl", "show"]:
            out = self.unit_active
        elif cmd == ["cat", "/etc/default/ufw"]:
            out = "IPV6=yes\nMANAGE_BUILTINS=no\n"
        elif cmd == ["cat", "/etc/ufw/ufw.conf"]:
            out = f"ENABLED={'yes' if self.post_enabled else 'no'}\n"
        elif cmd == ["/usr/sbin/nft", "-j", "list", "chains"]:
            out = '{"nftables":[]}'
        elif cmd == ["ufw", "status", "verbose"]:
            out = (
                "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"
                "To   Action   From\n--   ------   ----\n"
                + "".join(
                    f"{rule}{suffix}  ALLOW IN  Anywhere{suffix}\n"
                    for rule in self.rules
                    for suffix in ("", " (v6)")
                )
                if self.post_active
                else "Status: inactive\n"
            )
        elif cmd[0] == "ufw":
            assert self.events[-1] == "confirm rules"
            if cmd[1] == "allow":
                self.rules.append(cmd[2])
            if cmd[1:] == ["--force", "enable"]:
                self.post_enabled = self.post_active = True
        else:
            pytest.fail(f"unexpected host command: {cmd}")
        return subprocess.CompletedProcess(cmd, rc, out, err)


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, trusted_ufw_config: Path) -> Host:
    host = Host()
    monkeypatch.delenv(BYPASS_ENV, raising=False)
    for var in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(firewall, "UFW_LOCK_TARGET", tmp_path / "lhm-firewall")
    monkeypatch.setattr(ssh, "SSHD_DROPIN", tmp_path / "ssh.conf")
    monkeypatch.setattr(ssh_watchdog, "current", lambda: None)
    monkeypatch.setattr(firewall, "confirm_once", host.confirmation)
    terminal = SimpleNamespace(fileno=lambda: 0, isatty=lambda: True)
    monkeypatch.setattr(
        firewall_ssh, "sys", SimpleNamespace(stdin=terminal, stdout=terminal, stderr=object())
    )
    monkeypatch.setattr(recovery_console, "sys", SimpleNamespace(stdin=terminal))
    monkeypatch.setattr(os, "tcgetpgrp", lambda fd: os.getpgrp())
    monkeypatch.setattr(os, "ttyname", lambda fd: "/dev/tty1" if host.console else "/dev/pts/7")
    monkeypatch.setattr(guard, "require_database", lambda: None)
    monkeypatch.setattr(guard, "fresh_layout", lambda: host.profile_exists)
    real_resolve = Path.resolve

    def resolve(path: Path, strict: bool = False) -> Path:
        if path == Path("/usr/sbin/ufw"):
            assert host.installed
            return path
        return real_resolve(path, strict=strict)

    monkeypatch.setattr(Path, "resolve", resolve)
    monkeypatch.setattr(
        firewall_install.shutil, "which", lambda name: "/usr/sbin/ufw" if host.installed else None
    )
    monkeypatch.setattr(apt_view, "RUN", tmp_path)
    monkeypatch.setattr(apt_view, "_assert_run", lambda: None)
    monkeypatch.setattr(AptSecurity, "require_keyring", lambda self: None)
    monkeypatch.setattr(AptSecurity, "verify", lambda self, *args, **opts: ("authenticated",))
    os_release = tmp_path / "os-release"
    os_release.write_text("ID=debian\nVERSION_CODENAME=trixie\n", encoding="ascii")
    monkeypatch.setattr(apt_security, "OS_RELEASE", os_release)
    monkeypatch.setattr(network, "read_ipv6_capability", lambda: "enabled")

    def current_ports(runner: Runner) -> list[int]:
        assert host.installed
        return [22]

    monkeypatch.setattr(firewall.checks, "current_ssh_ports", current_ports)
    monkeypatch.setattr(caddy, "firewall_ingress_identity", lambda runner: None)
    monkeypatch.setattr(firewall, "_first_enable_problem", lambda runner, settings: None)
    monkeypatch.setattr(firewall, "_ordering_problem", lambda *args, **opts: None)
    monkeypatch.setattr(firewall_ufw, "saved_coverage", lambda *args, **opts: set(host.rules))
    monkeypatch.setattr(firewall_ufw, "runtime_coverage", lambda *args, **opts: set(host.rules))
    return host


@pytest.mark.parametrize("ssh_var", ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"])
def test_recovery_console_rechecks_session(
    host: Host, monkeypatch: pytest.MonkeyPatch, ssh_var: str
) -> None:
    assert recovery_console.is_local_recovery_console()
    monkeypatch.setenv(ssh_var, "present")
    assert not recovery_console.is_local_recovery_console()
    monkeypatch.delenv(ssh_var)
    host.console = False
    assert not recovery_console.is_local_recovery_console()
    host.console = True
    monkeypatch.setattr(os, "tcgetpgrp", lambda fd: os.getpgrp() + 1)
    assert not recovery_console.is_local_recovery_console()


def test_ufw_install_blocked_by_policy(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    from lhm.modules import docker_persistent

    monkeypatch.setattr(docker_persistent, "read_state", lambda: object())
    results = firewall.apply_firewall(Runner(exec_fn=host.run), allow=["80/tcp"])
    assert results[-1].status is Status.FAIL
    assert host.events == ["confirm install"]
    assert not host.rules


@pytest.mark.parametrize("output", ['{"nftables":[{"chain":{"name":"LHM-orphan"}}]}', "", None])
def test_bootstrap_requires_nft_evidence_before_apt(host: Host, output: str | None) -> None:
    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        if cmd[0] == "/usr/sbin/nft":
            with pytest.raises(BlockingIOError), firewall.locked_target(firewall.UFW_LOCK_TARGET):
                pytest.fail("unlocked nft probe")
            return subprocess.CompletedProcess(cmd, int(output is None), output or "", "")
        return host.run(cmd, timeout)

    results = firewall.apply_firewall(Runner(exec_fn=execute))
    assert results[-1].status is Status.FAIL
    assert host.events == ["confirm install"]


@pytest.mark.parametrize("orphan", [True, False])
def test_bootstrap_ignores_legacy_alternative(host: Host, orphan: bool) -> None:
    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        if cmd[0] == "/usr/sbin/nft":
            return subprocess.CompletedProcess(cmd, 127, "", "command not found")
        if cmd == ["/usr/sbin/iptables-nft", "-w", "2", "-S"]:
            rules = "-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-P FORWARD ACCEPT\n"
            if orphan:
                rules += "-N LHM-orphan\n"
            return subprocess.CompletedProcess(cmd, 0, rules, "")
        return host.run(cmd, timeout)

    result = firewall._install_missing(Runner(exec_fn=execute), terminal=None, evidence=None)
    assert result.status is (Status.FAIL if orphan else Status.CHANGED)
    assert host.installed != orphan


@pytest.mark.parametrize("modules", ["kernel\n", "kernel\nnf_tables\n", ""])
def test_bare_bootstrap_requires_absent_nf_tables(host: Host, modules: str) -> None:
    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        if cmd[0] in {"/usr/sbin/nft", "/usr/sbin/iptables-nft"}:
            return subprocess.CompletedProcess(cmd, 127, "", "command not found")
        if cmd[0] == "/usr/bin/stat":
            return subprocess.CompletedProcess(cmd, 0, "sysfs\n", "")
        if cmd[0] == "/usr/bin/ls":
            return subprocess.CompletedProcess(cmd, 0, modules, "")
        return host.run(cmd, timeout)

    result = firewall._install_missing(Runner(exec_fn=execute), terminal=None, evidence=None)
    assert result.status is (Status.CHANGED if modules == "kernel\n" else Status.FAIL)
    assert host.installed == (modules == "kernel\n")


def test_missing_install_then_fresh_firewall_plan(host: Host) -> None:
    results = firewall.apply_firewall(Runner(exec_fn=host.run), allow=["80/tcp"])
    assert host.events == ["confirm install", "apt update", "apt install", "confirm rules"]
    assert host.rules == ["22345/tcp", "22/tcp", "80/tcp"]
    assert host.post_active and results[0].status is Status.CHANGED
    assert results[-1].status is Status.OK


@pytest.mark.parametrize("profile", [False, True])
def test_bootstrap_holds_both_locks_through_validation(host: Host, profile: bool) -> None:
    host.profile_exists = profile
    checked: list[str] = []

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        if "install" in cmd or cmd[:2] == ["systemctl", "show"]:
            for target in (ssh.SSHD_DROPIN, firewall.UFW_LOCK_TARGET):
                with pytest.raises(BlockingIOError), firewall.locked_target(target):
                    pytest.fail("bootstrap lock missing")
            checked.append("install" if "install" in cmd else "validate")
        return host.run(cmd, timeout)

    result = firewall._install_missing(Runner(exec_fn=execute), terminal=None, evidence=None)
    assert result.status is Status.CHANGED
    assert checked == ["install", "validate"]


@pytest.mark.parametrize("layout", ["absent", "profile", "installed"])
def test_firewall_contention_prevents_writes(host: Host, layout: str) -> None:
    host.installed = layout == "installed"
    host.profile_exists = layout == "profile"
    with firewall.locked_target(firewall.UFW_LOCK_TARGET):
        results = firewall.apply_firewall(Runner(exec_fn=host.run), standalone=host.installed)
    assert results[-1].status is Status.FAIL
    assert "locked" in results[-1].detail
    assert host.events == ["confirm rules" if host.installed else "confirm install"]
    assert not host.rules and not host.post_active


@pytest.fixture
def ssh_host(host: Host, monkeypatch: pytest.MonkeyPatch) -> firewall_ssh.Evidence:
    host.console = False
    evidence = firewall_ssh.Evidence(
        "boot",
        Account("admin", 1000, 1000, Path("/home/admin")),
        ((30, 2), (20, 1)),
        (1, 1),
        (1, 2),
        (1, "1", (IPv4Address("192.0.2.10"), 22), (IPv4Address("198.51.100.10"), 45678)),
        frozenset({firewall_ssh._Listener("0.0.0.0", 22, 2, "2", 10)}),
    )
    monkeypatch.setattr(firewall_ssh, "capture", lambda runner: evidence)
    return evidence


@pytest.mark.parametrize("approve", [True, False])
def test_standalone_cli_auto_installs_over_ssh_then_prompts_once(
    host: Host,
    ssh_host: firewall_ssh.Evidence,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    approve: bool,
) -> None:
    host.answers = [approve]

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        if "update" in cmd:
            notice = capsys.readouterr().err
            assert "automatically" in notice and "enable the systemd unit for boot" in notice
            assert "not guaranteed" in notice
        return host.run(cmd, timeout)

    monkeypatch.setattr(cli, "is_root", lambda: True)
    monkeypatch.setattr(cli, "Runner", lambda **kwargs: Runner(exec_fn=execute, **kwargs))
    assert cli.main(["apply", "firewall"]) == (cli.EXIT_OK if approve else cli.EXIT_ABORT)
    assert host.events == ["apt update", "apt install", "confirm rules"]
    assert host.installed and host.post_active is approve
    if not approve:
        assert not host.rules
        assert "remains installed and inactive" in capsys.readouterr().out


@pytest.mark.parametrize("installed", [True, False])
@pytest.mark.parametrize("approve", [True, False])
def test_standalone_local_or_already_installed_has_one_non_bypass_prompt(
    host: Host, installed: bool, approve: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    host.installed = installed
    host.answers = [approve]
    if installed:
        monkeypatch.setenv(BYPASS_ENV, "1")
    results = firewall.apply_firewall(Runner(exec_fn=host.run), standalone=True)
    before_prompt = [] if installed else ["apt update", "apt install"]
    assert host.events == [*before_prompt, "confirm rules"]
    assert host.installed and host.post_active is approve
    assert host.rules == (["22345/tcp", "22/tcp"] if approve else [])
    assert results[-1].status is (Status.OK if approve else Status.ABORTED)


@pytest.mark.parametrize("installed", [True, False])
@pytest.mark.parametrize("terminal_problem", ["redirected", "different", "background"])
def test_standalone_requires_same_foreground_terminal_before_writes(
    host: Host,
    installed: bool,
    terminal_problem: str,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    host.installed = installed
    host.answers = [True]
    with (tmp_path / "output").open("w") as output:
        monkeypatch.setattr(
            firewall_ssh,
            "sys",
            SimpleNamespace(
                stdin=SimpleNamespace(fileno=lambda: 0, isatty=lambda: True),
                stdout=SimpleNamespace(
                    fileno=lambda: 0 if terminal_problem == "background" else output.fileno(),
                    isatty=lambda: terminal_problem != "redirected",
                ),
            ),
        )
        if terminal_problem == "background":
            monkeypatch.setattr(os, "tcgetpgrp", lambda fd: os.getpgrp() + 1)
        results = firewall.apply_firewall(Runner(exec_fn=host.run), standalone=True)
    assert results[-1].status is Status.FAIL
    assert "terminal" in results[-1].detail
    assert not host.events and not host.rules and not host.post_active
    assert host.installed is installed


def test_installed_ssh_retry_requires_fresh_evidence_after_decline(
    host: Host, ssh_host: firewall_ssh.Evidence, monkeypatch: pytest.MonkeyPatch
) -> None:
    host.answers = [False, True]
    runner = Runner(exec_fn=host.run)
    assert firewall.apply_firewall(runner, standalone=True)[-1].status is Status.ABORTED
    assert host.installed

    def disconnected(runner: Runner) -> firewall_ssh.Evidence:
        raise SshSessionError("SSH disconnected")

    monkeypatch.setattr(firewall_ssh, "capture", disconnected)
    assert firewall.apply_firewall(runner, standalone=True)[-1].status is Status.FAIL
    assert host.events == ["apt update", "apt install", "confirm rules"]
    assert not host.rules and not host.post_active
    monkeypatch.setattr(firewall_ssh, "capture", lambda runner: ssh_host)
    assert firewall.apply_firewall(runner, standalone=True)[-1].status is Status.OK
    assert host.events == ["apt update", "apt install", "confirm rules", "confirm rules"]
    assert host.rules == ["22345/tcp", "22/tcp"] and host.post_active


@pytest.mark.parametrize("retry", [False, True])
def test_installed_firewall_refuses_env_cleared_reattached_tmux(
    host: Host, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, retry: bool
) -> None:
    runner = Runner(exec_fn=host.run)
    if retry:
        host.answers = [False, True]
        assert firewall.apply_firewall(runner, standalone=True)[-1].status is Status.ABORTED
    else:
        host.installed = True
        host.answers = [True]
    initial_events = host.events.copy()
    host.console = False
    for var in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"):
        monkeypatch.delenv(var, raising=False)
    proc = tmp_path / "proc"
    boot = proc / "sys/kernel/random/boot_id"
    boot.parent.mkdir(parents=True)
    boot.write_text("d5bd8c51-70bc-4a0f-8101-d5d3646e07a0\n", encoding="ascii")
    for pid, parent, command in (
        (80, 70, "python3"),
        (70, 50, "sudo"),
        (50, 20, "bash"),
        (20, 1, "tmux"),
    ):
        path = proc / str(pid)
        path.mkdir()
        # PID order and start-time order coincide in this fixture.
        (path / "stat").write_text(f"{pid} ({command}) S {parent} {'0 ' * 17}{pid}\n")
        (path / "cmdline").write_bytes(f"{command}\0".encode())
        (path / "exe").symlink_to(f"/usr/bin/{command}")
    monkeypatch.setattr(ssh_session, "_PROC", proc)
    monkeypatch.setattr(os, "getpid", lambda: 80)
    monkeypatch.setattr(os, "ttyname", lambda fd: "/dev/pts/7")
    monkeypatch.setattr(firewall_ssh, "getuid", lambda: 0)
    monkeypatch.setattr(firewall_ssh, "geteuid", lambda: 0)
    account = Account("admin", 1000, 1000, Path("/home/admin"))
    monkeypatch.setattr(ssh, "sudo_invoker", lambda *args, **kwargs: account)
    results = firewall.apply_firewall(runner, standalone=True)
    assert results[-1].status is Status.FAIL and "no supported SSH transport" in results[-1].detail
    assert host.events == initial_events and not host.rules and not host.post_active


@pytest.mark.parametrize("drift_on", [0, 3, 4])
def test_installed_ssh_uses_verified_ports_and_rechecks_before_writes_and_enable(
    host: Host,
    ssh_host: firewall_ssh.Evidence,
    monkeypatch: pytest.MonkeyPatch,
    drift_on: int,
) -> None:
    host.installed = True
    host.answers = [True]
    calls = 0

    def capture(runner: Runner) -> firewall_ssh.Evidence:
        nonlocal calls
        calls += 1
        if calls == drift_on:
            listener = next(iter(ssh_host.listeners))
            return replace(ssh_host, listeners=frozenset({replace(listener, cookie="changed")}))
        return ssh_host

    monkeypatch.setattr(firewall_ssh, "capture", capture)
    monkeypatch.setattr(
        firewall.checks, "current_ssh_ports", lambda runner: pytest.fail("unverified port probe")
    )
    results = firewall.apply_firewall(Runner(exec_fn=host.run), standalone=True)
    assert calls == (drift_on or 4)
    assert host.events == ["confirm rules"] and host.post_active is (drift_on == 0)
    assert results[-1].status is (Status.FAIL if drift_on else Status.OK)
    assert host.rules == ([] if drift_on == 3 else ["22345/tcp", "22/tcp"])


def test_losing_local_terminal_after_affirmative_answer_blocks_writes(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    host.installed = True

    def approve(plan: list[str], *, allow_bypass: bool) -> bool:
        approved = host.confirmation(plan, allow_bypass=allow_bypass)
        monkeypatch.setattr(os, "tcgetpgrp", lambda fd: os.getpgrp() + 1)
        return approved

    monkeypatch.setattr(firewall, "confirm_once", approve)
    results = firewall.apply_firewall(Runner(exec_fn=host.run), standalone=True)
    assert results[-1].status is Status.FAIL
    assert "foreground terminal" in results[-1].detail
    assert host.events == ["confirm rules"] and not host.rules and not host.post_active


@pytest.mark.parametrize("at_enable", [False, True])
def test_local_console_evidence_is_rechecked_before_rules_and_enable(
    host: Host, monkeypatch: pytest.MonkeyPatch, at_enable: bool
) -> None:
    host.installed = True

    def approve(plan: list[str], *, allow_bypass: bool) -> bool:
        result = host.confirmation(plan, allow_bypass=allow_bypass)
        host.console = at_enable
        return result

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        if cmd == ["ufw", "default", "allow", "outgoing"]:
            host.console = False
        return host.run(cmd, timeout)

    monkeypatch.setattr(firewall, "confirm_once", approve)
    results = firewall.apply_firewall(Runner(exec_fn=execute), standalone=True)
    assert results[-1].status is Status.FAIL
    assert "local recovery console no longer verified" in results[-1].detail
    assert not host.post_active
    assert host.rules == (["22345/tcp", "22/tcp"] if at_enable else [])


@pytest.mark.parametrize("fail_on", [1, 2, 3, 4, 5, 6])
def test_standalone_session_loss_or_drift_blocks_next_stage(
    host: Host,
    ssh_host: firewall_ssh.Evidence,
    monkeypatch: pytest.MonkeyPatch,
    fail_on: int,
) -> None:
    calls = 0
    host.answers = [True]

    def capture(runner: Runner) -> firewall_ssh.Evidence:
        nonlocal calls
        calls += 1
        if calls != fail_on:
            return ssh_host
        if fail_on == 5:
            return replace(ssh_host, netns=(1, 3))
        raise SshSessionError("SSH disconnected")

    monkeypatch.setattr(firewall_ssh, "capture", capture)
    results = firewall.apply_firewall(Runner(exec_fn=host.run), standalone=True)
    assert results[-1].status is Status.FAIL
    assert host.installed is (fail_on >= 3)
    assert ("confirm rules" in host.events) is (fail_on >= 5)
    assert not host.post_active
    if fail_on == 6:
        assert host.rules == ["22345/tcp", "22/tcp"]
        assert any("enable was not attempted" in result.detail for result in results)
    else:
        assert not host.rules


def test_shared_apply_cannot_auto_install_over_ssh(
    host: Host, ssh_host: firewall_ssh.Evidence
) -> None:
    results = firewall.apply_firewall(Runner(exec_fn=host.run))
    assert results[0].status is Status.FAIL and "verified Linux console" in results[0].detail
    assert not host.installed and not host.events


@pytest.mark.parametrize("owner", ["openssh-server", "unknown-package"])
def test_dpkg_not_installed_record_with_openssh_profile(host: Host, owner: str) -> None:
    host.package_code, host.package_out, host.package_err = 0, NOT_INSTALLED, ""
    host.profile_exists, host.profile_owner = True, owner
    results = firewall.apply_firewall(Runner(exec_fn=host.run))
    if owner == "openssh-server":
        assert host.installed and results[-1].status is Status.OK
    else:
        assert "profile package owner" in results[-1].detail
        assert not host.installed and "apt install" not in host.events


@pytest.mark.parametrize("answers", [[False], [True, False]])
def test_declining_either_confirmation_never_writes_rules(host: Host, answers: list[bool]) -> None:
    host.answers = answers.copy()
    results = firewall.apply_firewall(Runner(exec_fn=host.run))
    assert results[-1].status is Status.ABORTED
    assert not host.rules and not host.post_active
    assert host.installed == answers[0]


@pytest.mark.parametrize(
    ("property_name", "value", "detail"),
    [
        ("locked", False, "frontend lock"),
        ("locked_state_changed", True, "no longer explicitly absent"),
        ("extra_action", "other - < 1 **CONFIGURE**\n", "satisfy dependencies first"),
        ("archive", b"tampered", "not the reviewed Debian 13 artifact"),
        ("candidate", "0.36.2-10", "candidate is not the reviewed version"),
        ("preseed", "true", "preseeded or could not be verified"),
        ("preseed", "uncertain", "preseeded or could not be verified"),
        ("version", "0.36.2-10", "not verified installed"),
        ("post_enabled", True, "ENABLED=no and inactive state unverified"),
        ("post_active", True, "ENABLED=no and inactive state unverified"),
        ("unit_active", "active\n", "ENABLED=no and inactive state unverified"),
    ],
)
def test_failed_admission_or_postverification_blocks_rules(
    host: Host, property_name: str, value: bool | bytes | str, detail: str
) -> None:
    setattr(host, property_name, value)
    results = firewall.apply_firewall(Runner(exec_fn=host.run))
    assert results[-1].status is Status.FAIL and detail in results[-1].detail
    assert not host.rules and "confirm rules" not in host.events


def test_false_host_preseed_allows_install(host: Host) -> None:
    host.answers = [True, False]
    host.preseed = "false"
    assert firewall.apply_firewall(Runner(exec_fn=host.run))[0].status is Status.CHANGED


@pytest.mark.parametrize("case", ["unsafe", "console", "bypass", "unsupported"])
def test_refuses_unsafe_package_or_invocation(
    host: Host, case: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    if case == "unsafe":
        host.package_code, host.package_out, host.package_err = (
            0,
            "deinstall ok config-files\t0.36.2-9\n",
            "",
        )
    elif case == "console":
        host.console = False
    elif case == "bypass":
        monkeypatch.setenv(BYPASS_ENV, "1")
    else:
        release = SimpleNamespace(distro="ubuntu", codename="noble")
        monkeypatch.setattr(
            firewall_install, "AptSecurity", lambda runner: SimpleNamespace(release=release)
        )
    results = firewall.apply_firewall(Runner(exec_fn=host.run))
    assert results[-1].status is Status.FAIL
    if case == "unsupported":
        assert "only on Debian 13" in results[-1].detail
    assert "apt update" not in host.events and not host.rules


def test_dry_run_prints_honest_conditional_package_plan(
    host: Host, capsys: pytest.CaptureFixture[str]
) -> None:
    results = firewall.apply_firewall(Runner(dry_run=True, exec_fn=host.run))
    assert results[0].status is Status.PLANNED and not host.events
    out = capsys.readouterr().out
    assert "Debian may enable the systemd unit for boot" in out
    assert out.index("Plan (UFW package only") < out.index("Plan (firewall)")


@pytest.mark.parametrize("flag", ["-y", "--yes", "--allow-ssh-install"])
def test_yes_flag_is_not_an_install_bypass(flag: str) -> None:
    with pytest.raises(SystemExit, match=str(cli.EXIT_USAGE)):
        cli.main(["apply", "firewall", flag])


@pytest.mark.parametrize("case", ["etc", "home", "xdg", "wrong-home", "dpkg-root"])
def test_dpkg_configuration_admission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    monkeypatch.setattr(guard, "_trusted", lambda path, **kwargs: None)
    home = guard.private_home(tmp_path)
    home.mkdir()
    config = tmp_path / "etc/dpkg/dpkg.cfg"
    config.parent.mkdir(parents=True)
    config.write_text("no-debsig\nlog /var/log/dpkg.log\n", encoding="ascii")
    environ: dict[str, str] = {key: str(home) for key in guard.HOME_KEYS}
    guard._dpkg_options(environ, tmp_path, host=tmp_path)
    if case == "etc":
        config.write_text("pre-invoke=/usr/sbin/ufw enable\n", encoding="ascii")
    elif case == "home":
        (home / ".dpkg.cfg").touch()
    elif case == "xdg":
        (home / "dpkg").mkdir()
    elif case == "wrong-home":
        environ["HOME"] = "/root"
    else:
        environ["DPKG_ROOT"] = "/somewhere"
    with pytest.raises(guard.AdmissionError, match="dpkg (option|HOME)"):
        guard._dpkg_options(environ, tmp_path, host=tmp_path)


def test_archive_payload_and_explicit_declarations(monkeypatch: pytest.MonkeyPatch) -> None:
    def tar(path: Path, option: str, environ: Mapping[str, str]) -> tarfile.TarFile:
        stream = BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as archive:
            if option == "--fsys-tarfile":
                entry = tarfile.TarInfo("./usr/share/man/man8/ufw.8.gz")
                archive.addfile(entry)
            else:
                text = b"interest-noawait /etc/ufw/applications.d\nactivate-noawait ldconfig\n"
                entry = tarfile.TarInfo("./triggers")
                entry.size = len(text)
                archive.addfile(entry, BytesIO(text))
        stream.seek(0)
        return tarfile.open(fileobj=stream, mode="r:")

    monkeypatch.setattr(guard, "_archive_tar", tar)
    files, explicit = guard._archive_triggers(Path("unused.deb"), {})
    assert PurePosixPath("/usr/share/man") in files and explicit == {"ldconfig"}


@pytest.mark.parametrize(
    ("failure", "message"),
    [
        ("file", "unreviewed dpkg trigger: /usr/share/man/man8 -> local-hook"),
        ("direct", "unreviewed dpkg trigger: /usr/sbin/ufw -> local-hook"),
        ("named", "unreviewed explicit dpkg trigger: ldconfig -> libc-bin"),
        ("queued", "pending or incomplete dpkg trigger state"),
        ("pending", "pending or incomplete dpkg trigger state"),
        ("postinst", "unreviewed man-db trigger handler or configuration"),
        ("config", "unreviewed man-db trigger handler or configuration"),
        ("mandb", "unverified Debian man-db trigger executable"),
        ("setpriv", "cannot verify the standard setpriv path"),
        ("version", "not the reviewed Debian 13 version"),
        ("malformed", "malformed dpkg file trigger registry"),
        ("", ""),
    ],
)
def test_locked_trigger_policy_with_debian_registry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str, message: str
) -> None:
    def write(path: str, text: str) -> Path:
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="ascii")
        return target

    registry = (Path(__file__).parent / "fixtures/debian13-dpkg-triggers.File").read_text(
        encoding="ascii"
    )
    registry += {
        "file": "/usr/share/man/man8 local-hook\n",
        "direct": "/usr/sbin/ufw local-hook\n",
        "malformed": "/usr/share/man local hook\n",
    }.get(failure, "")
    write("var/lib/dpkg/triggers/File", registry)
    write("var/lib/dpkg/triggers/ldconfig", "libc-bin\n")
    write("var/lib/dpkg/triggers/Unincorp", "ldconfig -\n" if failure == "queued" else "")
    write("var/lib/dpkg/status", "Triggers-Pending: ldconfig\n" if failure == "pending" else "")
    monkeypatch.setattr(guard, "_trusted", lambda path, **kwargs: None)
    paths = (PurePosixPath("/usr/share/man/man8/ufw.8.gz"), PurePosixPath("/usr/sbin/ufw"))
    files = set(paths).union(*(path.parents for path in paths))
    monkeypatch.setattr(
        guard,
        "_archive_triggers",
        lambda *args: (files, {"ldconfig"} if failure == "named" else set()),
    )
    review: dict[str, str] = {}
    for filename in guard.MAN_DB_FILES:
        text = "reviewed handler or configuration\n"
        write(filename, "local customization\n" if failure and filename.endswith(failure) else text)
        review[filename] = hashlib.sha256(text.encode("ascii")).hexdigest()
    monkeypatch.setattr(guard, "MAN_DB_FILES", review)
    monkeypatch.setattr(
        guard.shutil,
        "which",
        lambda name, *, path: (
            "/usr/local/bin/setpriv" if failure == "setpriv" else "/usr/bin/setpriv"
        ),
    )

    def query(*cmd: str, env: Mapping[str, str]) -> subprocess.CompletedProcess[str]:
        assert cmd[-1] == "man-db"
        version = "2.14.0-1" if failure == "version" else guard.MAN_DB_VERSION
        return subprocess.CompletedProcess(cmd, 0, f"install ok installed\t{version}\n", "")

    monkeypatch.setattr(guard, "_query", query)
    for name, package in (("mandb", "man-db"), ("setpriv", "util-linux")):
        filename = f"usr/bin/{name}"
        write(filename, "changed\n" if failure == name else "").chmod(0o755)
        write(
            f"var/lib/dpkg/info/{package}.md5sums",
            f"d41d8cd98f00b204e9800998ecf8427e  {filename}\n",
        )
    if failure:
        with pytest.raises(guard.AdmissionError, match=message):
            guard._require_safe_triggers(Path("unused.deb"), {}, host=tmp_path)
    else:
        guard._require_safe_triggers(Path("unused.deb"), {}, host=tmp_path)
