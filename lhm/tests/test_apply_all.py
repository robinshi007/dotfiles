import base64
import os
import subprocess
import tempfile
from pathlib import Path, PosixPath
from types import SimpleNamespace
from typing import Any

import pytest

from lhm import cli
from lhm.core import apt_timer, apt_view, caddy_files, network
from lhm.core.apt_security import Release
from lhm.core.report import Status, StepResult
from lhm.core.runner import Runner
from lhm.modules import (
    APPLY_ALL_ORDER,
    MODULES,
    firewall_install_guard,
    ssh,
    ssh_accounts,
    ssh_runtime,
    ssh_watchdog,
    updates,
)
from lhm.modules import backup as backup_module

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"


def test_apply_all_order_matches_design() -> None:
    assert APPLY_ALL_ORDER == (
        "updates",
        "ssh",
        "firewall",
        "fail2ban",
        "sysctl",
        "sandbox",
        "logging",
        "audit",
        "alert",
        "backup",
    )
    assert "services" not in APPLY_ALL_ORDER
    assert "caddy" not in APPLY_ALL_ORDER
    assert all(module.implemented for module in MODULES)


@pytest.mark.parametrize("pending", [False, True])
@pytest.mark.usefixtures("trusted_ufw_config")
def test_apply_all_runs_modules_in_order(
    fake_exec: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    pending: bool,
) -> None:
    """Recorded commands must show updates before ssh before firewall."""
    from lhm.modules import (
        alert,
        audit,
        fail2ban,
        firewall,
        firewall_ufw,
        logging,
        sandbox,
        ssh,
        sysctl,
        updates,
    )

    # Redirect every file target into tmp_path: the test must never touch /etc.
    root = tmp_path / "etc"
    root.mkdir(mode=0o700)
    run = tmp_path / "run"
    run.mkdir(mode=0o700)

    class RuntimePath(PosixPath):
        def lstat(self) -> os.stat_result:
            path = Path(self)
            # Model a root-owned namespace without hiding modes inside the fixture.
            info = (tmp_path if path in tmp_path.parents else path).lstat()
            fields = list(info)
            fields[4] = 0
            return os.stat_result(fields)

    monkeypatch.setattr(apt_view, "RUN", RuntimePath(run))
    monkeypatch.setattr(apt_view, "os", SimpleNamespace(geteuid=lambda: 0))
    monkeypatch.setattr(tempfile, "tempdir", str(run))
    monkeypatch.setattr(updates, "CONTROL_PATH", run / "lhm-apt-control")
    monkeypatch.setattr(updates, "read_policy", lambda: None)
    monkeypatch.setattr(apt_timer, "_TRUST_ROOT", root)
    monkeypatch.setattr(apt_timer, "_ROOT_UID", os.geteuid())
    for name in ("TIMER_DROPIN", "DOWNLOAD_TIMER_DROPIN", "DROPIN", "DOWNLOAD_DROPIN"):
        path = getattr(apt_timer, name)
        monkeypatch.setattr(apt_timer, name, root / "systemd" / path.parent.name / path.name)
    release = Release("debian", "bookworm", "amd64")
    security_site = "security.debian.org"
    apt_conf = root / "apt.conf.d" / "51-lhm"
    monkeypatch.setattr(updates, "APT_CONF", apt_conf)
    installed_packages = {updates.PACKAGE, *updates.TOOLS, release.keyring_package}

    def apt_security(runner: Runner) -> SimpleNamespace:
        # The updates tests cover authenticating APT; this test focuses on module order.
        return SimpleNamespace(
            runner=runner,
            release=release,
            components=("main",),
            legacy_https=False,
            sources=lambda: {release.uri},
            require_keyring=lambda: None,
            refresh=lambda: runner.run(["apt-get", "update"]),
            verify=lambda _uris: (security_site,),
        )

    monkeypatch.setattr(updates, "AptSecurity", apt_security)
    monkeypatch.setattr(updates, "plan_primary_migration", lambda _apt: None)
    # The updates tests cover the trusted helper and host timer; do not touch them here.
    monkeypatch.setattr(updates, "configure_timer", lambda _runner: False)
    monkeypatch.setattr(updates, "preflight_timer", lambda _runner: None)
    (root / "caddy").mkdir(mode=0o700)
    (root / "fail2ban").mkdir(mode=0o700)
    monkeypatch.setattr(caddy_files, "CADDYFILE", root / "caddy" / "Caddyfile")
    monkeypatch.setattr(fail2ban, "JAIL_DROPIN", root / "fail2ban" / "jail.d" / "99-lhm.local")
    monkeypatch.setattr(fail2ban, "CADDY_FILTER", root / "fail2ban" / "filter.d" / "caddy-lhm.conf")
    monkeypatch.setattr(sysctl, "SYSCTL_DROPIN", root / "sysctl.d" / "99-lhm.conf")
    monkeypatch.setattr(sandbox, "UNIT_DIR", root / "systemd")
    monkeypatch.setattr(logging, "JOURNALD_DROPIN", root / "journald.conf.d" / "99-lhm.conf")
    monkeypatch.setattr(logging, "LOGROTATE_CONF", root / "logrotate.d" / "lhm-audit")
    journal_dir = tmp_path / "journal"
    journal_dir.mkdir()
    monkeypatch.setattr(logging, "JOURNAL_DIR", journal_dir)
    monkeypatch.setattr(audit, "RULES_DROPIN", root / "audit" / "rules.d" / "99-lhm.rules")
    monkeypatch.setattr(alert, "SCRIPT", root / "lhm-alert.sh")
    monkeypatch.setattr(alert, "TIMER_UNIT", root / "systemd" / "lhm-alert.timer")
    monkeypatch.setattr(alert, "SERVICE_UNIT", root / "systemd" / "lhm-alert.service")
    monkeypatch.setattr(backup_module, "SCRIPT", root / "lhm-backup.sh")
    monkeypatch.setattr(backup_module, "SERVICE_UNIT", root / "systemd" / "lhm-backup.service")
    monkeypatch.setattr(backup_module, "TIMER_UNIT", root / "systemd" / "lhm-backup.timer")
    # Model the account and helper result without touching a home directory.
    home = tmp_path / "home"
    account_home = home / "testadmin"
    installed_key = KEY + " robin@test\n"
    monkeypatch.setattr(ssh, "HOME_ROOT", home)
    (root / "ssh").mkdir(mode=0o700)
    monkeypatch.setattr(ssh, "SSHD_DROPIN", root / "ssh" / "99-lhm.conf")
    monkeypatch.setattr(ssh_runtime, "SSHD_DROPIN", ssh.SSHD_DROPIN)
    marker = ssh_watchdog.Pending("f" * 32, 1, "awaiting-confirm", {}) if pending else None
    monkeypatch.setattr(ssh_watchdog, "current", lambda: marker)
    monkeypatch.setattr(network, "read_ipv6_capability", lambda: "enabled")
    monkeypatch.setattr(firewall, "UFW_LOCK_TARGET", tmp_path / "lhm-firewall")
    seen: list[str] = []
    configured: set[str] = set()
    monkeypatch.setattr(
        firewall_ufw,
        "saved_coverage",
        lambda runner, family, rules, fresh: set() if fresh else set(rules),
    )
    monkeypatch.setattr(
        firewall_ufw,
        "runtime_coverage",
        lambda runner, family, rules, active: set(rules) if active else set(),
    )

    def exec_fn(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        seen.append(" ".join(cmd))
        if cmd == ["/usr/bin/getent", "passwd", "testadmin"]:
            passwd = f"testadmin:x:1201:1202::{account_home}:/bin/bash\n"
            return subprocess.CompletedProcess(cmd, 0, passwd, "")
        if cmd[0] == "/usr/bin/setpriv":
            op = cmd[cmd.index("lhm-userkeys") + 1]
            assert cmd[1:5] == ["--reuid", "1201", "--regid", "1202"]
            if op == "ensure":
                frame = "CHANGED 0"
            else:
                assert op == "probe"
                frame = "STATE 1 0600 " + base64.b64encode(installed_key.encode()).decode()
            return subprocess.CompletedProcess(cmd, 0, f"LHM_USERKEYS_V1 {frame}\n", "")
        if cmd == ["cat", "/etc/default/ufw"]:
            return subprocess.CompletedProcess(cmd, 0, "IPV6=yes\nMANAGE_BUILTINS=no\n", "")
        if cmd == ["cat", "/etc/ufw/ufw.conf"]:
            enabled = "yes" if "ufw" in configured else "no"
            return subprocess.CompletedProcess(cmd, 0, f"ENABLED={enabled}\n", "")
        if cmd[:3] == ["ufw", "status", "verbose"]:
            if "ufw" not in configured:
                return subprocess.CompletedProcess(cmd, 0, "Status: inactive\n", "")
            out = (
                "Status: active\n"
                "Default: deny (incoming), allow (outgoing), disabled (routed)\n"
                "To                         Action      From\n"
                "--                         ------      ----\n"
                "22345/tcp                  ALLOW       Anywhere\n"
                "22345/tcp (v6)             ALLOW       Anywhere (v6)\n"
            )
            return subprocess.CompletedProcess(cmd, 0, out, "")
        if cmd[:3] == ["ufw", "--force", "enable"]:
            configured.add("ufw")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:1] == ["fail2ban-client"]:
            if cmd[1:2] == ["-d"]:
                dump = (
                    "['set', 'sshd', 'bantime.increment', True]\n"
                    "['multi-set', 'sshd', 'action', 'nftables-multiport', "
                    "[['actionstart', 'nft add rule inet f2b-table f2b-chain "
                    "meta l4proto \\\\{ tcp \\\\} th dport \\\\{ 22345 \\\\} "
                    "ip saddr @addr-set-sshd reject']]]\n"
                )
                return subprocess.CompletedProcess(cmd, 0, dump, "")
            if cmd == ["fail2ban-client", "get", "sshd", "actions"]:
                return subprocess.CompletedProcess(
                    cmd, 0, "The jail sshd has the following actions:\nnftables-multiport\n", ""
                )
            if cmd == [
                "fail2ban-client",
                "get",
                "sshd",
                "action",
                "nftables-multiport",
                "actionstart",
            ]:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    "nft add rule inet f2b-table f2b-chain meta l4proto \\{ tcp \\} "
                    "th dport \\{ 22345 \\} ip saddr @addr-set-sshd reject\n",
                    "",
                )
            if cmd[1:2] == ["get"]:
                return subprocess.CompletedProcess(cmd, 0, "28800\n", "")
            out = "Status for the jail: sshd\n|- Currently banned: 0\n"
            return subprocess.CompletedProcess(cmd, 0, out, "")
        if cmd == ["nft", "--numeric", "list", "chain", "inet", "f2b-table", "f2b-chain"]:
            return subprocess.CompletedProcess(
                cmd, 1, "", "Error: No such file or directory\n"
            )
        if cmd[:2] == ["systemctl", "is-enabled"]:
            return subprocess.CompletedProcess(cmd, 0, "enabled\n", "")
        if cmd == ["augenrules", "--load"]:
            configured.add("audit")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd == ["auditctl", "-s"]:
            state = "enabled 2\n" if "audit" in configured else "enabled 1\n"
            return subprocess.CompletedProcess(cmd, 0, state, "")
        if cmd == ["auditctl", "-l"]:
            if "audit" in configured:
                rules_out = (
                    "-w /var/log/faillog -p wa -k logins\n"
                    "-w /var/log/lastlog -p wa -k logins\n"
                    "-w /run/utmp -p wa -k session\n"
                    "-w /var/log/btmp -p wa -k logins\n"
                    "-w /etc/group -p wa -k identity\n"
                    "-w /etc/passwd -p wa -k identity\n"
                    "-w /etc/gshadow -p wa -k identity\n"
                    "-w /etc/shadow -p wa -k identity\n"
                    "-w /etc/sudoers -p wa -k scope\n"
                    "-w /etc/sudoers.d -p wa -k scope\n"
                    "-w /etc/cron.d -p wa -k cron\n"
                    "-w /etc/cron.daily -p wa -k cron\n"
                    "-w /etc/cron.hourly -p wa -k cron\n"
                    "-w /etc/cron.weekly -p wa -k cron\n"
                    "-w /etc/cron.monthly -p wa -k cron\n"
                    "-w /etc/ssh/sshd_config -p wa -k sshd\n"
                    "-w /etc/ssh/sshd_config.d -p wa -k sshd\n"
                    "-w /etc/systemd/system -p wa -k systemd\n"
                    "-w /etc/systemd/system.conf.d -p wa -k systemd\n"
                    "-w /etc/audit -p wa -k auditconfig\n"
                    "-w /etc/nftables.conf -p wa -k firewall\n"
                    "-w /etc/ufw -p wa -k firewall\n"
                    "-a exit,always -F arch=b64 -S init_module,finit_module,delete_module "
                    "-F auid>=1000 -F auid!=-1 -F key=modules\n"
                    "-a exit,always -F arch=b64 -S execve -F euid=0 -F auid>=1000 "
                    "-F auid!=-1 -F key=root-cmd\n"
                    "-a exit,always -F arch=b32 -S execve -F euid=0 -F auid>=1000 "
                    "-F auid!=-1 -F key=root-cmd\n"
                )
                return subprocess.CompletedProcess(cmd, 0, rules_out, "")
            return subprocess.CompletedProcess(cmd, 0, "No rules\n", "")
        if cmd[:1] == [str(root / "lhm-backup.sh")]:
            import hashlib
            import io
            import tarfile

            target = tmp_path / "backups"
            target.mkdir(parents=True, exist_ok=True)
            archive = target / "lhm-backup-20261122T020000Z.tar.gz"
            with tarfile.open(archive, "w:gz") as tf:
                payload = b"ok\n"
                info = tarfile.TarInfo("etc/hostname")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            archive.with_name(archive.name + ".sha256").write_text(
                f"{digest}  {archive.name}\n", encoding="utf-8"
            )
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:4] == ["systemctl", "show", "-p", "LoadState"]:
            return subprocess.CompletedProcess(cmd, 0, "loaded\n", "")
        if cmd[:4] == ["systemctl", "show", "-p", "NeedDaemonReload"]:
            return subprocess.CompletedProcess(cmd, 0, "no\n", "")
        if cmd in (
            ["systemctl", "is-active", "ssh.socket"],
            ["systemctl", "is-active", "sshd.socket"],
        ):
            return subprocess.CompletedProcess(cmd, 3, "inactive\n", "")
        if cmd == ["ss", "-tlnp"]:
            # A hardened host: sshd already listens on 22345 (anti-lockout probe).
            out = (
                "State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n"
                "LISTEN 0      128          0.0.0.0:22345      0.0.0.0:*     "
                'users:(("sshd",pid=1,fd=3))\n'
            )
            return subprocess.CompletedProcess(cmd, 0, out, "")
        if cmd == ["apt-config", "dump"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[-2:] == ["/usr/bin/apt-config", "dump"]:
            config = next(
                arg.removeprefix("APT_CONFIG=") for arg in cmd if arg.startswith("APT_CONFIG=")
            )
            return subprocess.CompletedProcess(cmd, 0, Path(config).read_text(encoding="utf-8"), "")
        if cmd[:3] == ["apt-config", "shell", "PREF"]:
            return subprocess.CompletedProcess(
                cmd, 0, f"PREF='{root / 'preferences'}'\nPREFS='{root / 'preferences.d'}'\n", ""
            )
        if cmd[:3] == ["dpkg-query", "-W", "-f=${db:Status-Status}"]:
            if cmd[-1] in installed_packages:
                return subprocess.CompletedProcess(cmd, 0, "installed\n", "")
        if tuple(cmd[-4:]) == firewall_install_guard.QUERY:
            return subprocess.CompletedProcess(cmd, 0, "install ok installed\t0.36.2-9\n", "")
        if cmd[:2] == ["dpkg-query", "-W"]:
            return subprocess.CompletedProcess(cmd, 1, "", "not installed")
        if cmd == ["/usr/sbin/nft", "-j", "list", "chains"]:
            return subprocess.CompletedProcess(cmd, 0, '{"nftables":[]}', "")
        if cmd[:2] == ["sysctl", "-n"]:
            wanted = {"kernel.kptr_restrict": "2", "kernel.dmesg_restrict": "1"}
            return subprocess.CompletedProcess(cmd, 0, wanted.get(cmd[2], "1") + "\n", "")
        return subprocess.CompletedProcess(cmd, 0, "active\n", "")

    key = tmp_path / "id.pub"
    key.write_text(installed_key, encoding="utf-8")
    monkeypatch.setattr(cli, "Runner", lambda **kw: Runner(exec_fn=exec_fn, **kw))
    monkeypatch.setattr(cli, "is_root", lambda: True)
    monkeypatch.setattr(ssh_accounts, "geteuid", lambda: 1200)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")

    rc = cli.main(
        [
            "apply",
            "all",
            "--ssh-user",
            "testadmin",
            "--key",
            str(key),
            "--webhook",
            "https://hooks.example/x",
            "--target",
            str(tmp_path / "backups"),
        ]
    )
    if pending:
        assert rc == 1
        assert "f" * 32 in capsys.readouterr().out
        assert not any("lhm-userkeys" in command or command.startswith("ufw ") for command in seen)
        return
    assert rc == 0
    out = capsys.readouterr().out
    order = [f"== {name} ==" for name in APPLY_ALL_ORDER]
    positions = [out.index(header) for header in order]
    assert positions == sorted(positions)
    assert "== services ==" not in out
    assert "== caddy ==" not in out
    joined = "\n".join(seen)
    assert "apt-get update" in joined
    assert "getent passwd testadmin" in joined
    # Order: updates -> ssh -> firewall (ufw allow 22345/tcp first).
    assert joined.index("apt-get update") < joined.index("getent passwd testadmin")
    assert joined.index("getent passwd testadmin") < joined.index("ufw allow 22345/tcp")
    # Never runs the interactive cleanup-services listing (the caddy probe in
    # fail2ban uses list-unit-files for one specific unit only).
    assert "list-unit-files --state=enabled" not in joined


def test_apply_all_requires_webhook_and_target(
    fake_exec: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "Runner", lambda **kw: Runner(exec_fn=fake_exec, **kw))
    assert cli.main(["apply", "all", "--dry-run"]) == 2
    assert "needs --webhook" in capsys.readouterr().err


def test_apply_all_requires_ssh_user_with_key(
    tmp_path: Path,
    fake_exec: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(cli, "Runner", lambda **kw: Runner(exec_fn=fake_exec, **kw))
    rc = cli.main(
        [
            "apply",
            "all",
            "--dry-run",
            "--webhook",
            "https://x/y",
            "--target",
            str(tmp_path / "b"),
        ]
    )
    assert rc == 0
    assert "ssh skipped" in capsys.readouterr().err


def test_apply_all_stops_on_first_fail(
    tmp_path: Path,
    fake_exec: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    calls: list[str] = []

    def fake_apply(self: Any, runner: Runner, **options: object) -> list[StepResult]:
        calls.append(self.name)
        if self.name == "firewall":
            return [StepResult("firewall", Status.FAIL, "boom")]
        return [StepResult(self.name, Status.OK)]

    monkeypatch.setattr(cli, "is_root", lambda: True)
    monkeypatch.setattr(cli, "Runner", lambda **kw: Runner(exec_fn=fake_exec, **kw))
    for module in MODULES:
        monkeypatch.setattr(type(module), "apply", fake_apply, raising=False)
    rc = cli.main(
        [
            "apply",
            "all",
            "--webhook",
            "https://x/y",
            "--target",
            str(tmp_path / "b"),
        ]
    )
    assert rc == 1
    assert calls == ["updates", "firewall"]
    assert "stopped at 'firewall'" in capsys.readouterr().err


def test_query_sysctl_and_audit(
    fake_exec: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from lhm.modules import sysctl

    monkeypatch.setattr(sysctl, "SYSCTL_DROPIN", Path("/nonexistent/99-lhm.conf"))
    fake_exec.responses.append(("auditctl -s", 0, "enabled 2\nfailure 1\n", ""))
    monkeypatch.setattr(cli, "Runner", lambda **kw: Runner(exec_fn=fake_exec, **kw))
    assert cli.main(["query", "sysctl", "--json"]) == 0
    out = capsys.readouterr().out
    assert '"dropin_current": false' in out
    assert cli.main(["query", "audit", "--json"]) == 0
    out = capsys.readouterr().out
    assert '"immutable": true' in out
    assert '"enabled 2' in out


def test_check_lists_all_eleven_areas_without_unknown(
    fake_exec: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    fake_exec.responses.append(("ufw status verbose", 0, "Status: inactive\n", ""))
    fake_exec.responses.append(("systemctl show -p LoadState", 0, "not-found\n", ""))
    monkeypatch.setattr(cli, "Runner", lambda **kw: Runner(exec_fn=fake_exec, **kw))
    monkeypatch.setattr(ssh, "HOME_ROOT", tmp_path / "absent-home")
    monkeypatch.setattr(
        updates,
        "inspect",
        lambda _runner: {"installed": True, "apt_conf_current": True},
    )
    assert cli.main(["check"]) == 0
    out = capsys.readouterr().out
    for module in MODULES:
        assert module.name in out
    assert "UNKNOWN" not in out


def test_apply_alert_requires_webhook_flag() -> None:
    with pytest.raises(SystemExit):
        cli.main(["apply", "alert"])
    with pytest.raises(SystemExit):
        cli.main(["apply", "backup"])


def test_apply_all_abort_stops_and_exits_3(
    tmp_path: Path,
    fake_exec: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    calls: list[str] = []

    def fake_apply(self: Any, runner: Runner, **options: object) -> list[StepResult]:
        calls.append(self.name)
        if self.name == "firewall":
            return [StepResult("firewall", Status.ABORTED, "aborted; no changes made")]
        return [StepResult(self.name, Status.OK)]

    monkeypatch.setattr(cli, "is_root", lambda: True)
    monkeypatch.setattr(cli, "Runner", lambda **kw: Runner(exec_fn=fake_exec, **kw))
    for module in MODULES:
        monkeypatch.setattr(type(module), "apply", fake_apply, raising=False)
    rc = cli.main(["apply", "all", "--webhook", "https://x/y", "--target", str(tmp_path / "b")])
    assert rc == cli.EXIT_ABORT
    assert calls == ["updates", "firewall"]
    assert "aborted at 'firewall'" in capsys.readouterr().err


@pytest.mark.parametrize(
    "bad_args",
    [
        ["--webhook", "http://hooks.example/tok9x7z", "--target", "{target}"],
        ["--webhook", "https://hooks.example/tok9x7z", "--target", "relative/path"],
        ["--webhook", "https://hooks.example/tok9x7z", "--target", "{target}", "--keep", "0"],
        [
            "--webhook",
            "https://hooks.example/tok9x7z",
            "--target",
            "{target}",
            "--allow",
            "badrule",
        ],
        ["--webhook", "https://hooks.example/tok9x7z", "--target", "{target}", "--bantime", "0s"],
    ],
)
def test_apply_all_validates_all_args_before_running_any_module(
    bad_args: list[str],
    tmp_path: Path,
    fake_exec: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    calls: list[str] = []

    def fake_apply(self: Any, runner: Runner, **options: object) -> list[StepResult]:
        calls.append(self.name)
        return [StepResult(self.name, Status.OK)]

    monkeypatch.setattr(cli, "is_root", lambda: True)
    monkeypatch.setattr(cli, "Runner", lambda **kw: Runner(exec_fn=fake_exec, **kw))
    for module in MODULES:
        monkeypatch.setattr(type(module), "apply", fake_apply, raising=False)
    resolved = [str(tmp_path / "b") if arg == "{target}" else arg for arg in bad_args]
    rc = cli.main(["apply", "all", *resolved])
    assert rc == cli.EXIT_USAGE
    assert calls == []
    assert "tok9x7z" not in capsys.readouterr().err


@pytest.mark.parametrize(
    ("kind", "expected_err"),
    [
        ("unmarked-0700", ".lhm-backup-dir"),
        ("wrong-mode", "0700"),
        ("missing-parent", "does not exist"),
    ],
)
def test_apply_all_preflights_backup_target_before_any_module(
    kind: str,
    expected_err: str,
    tmp_path: Path,
    fake_exec: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    calls: list[str] = []

    def fake_apply(self: Any, runner: Runner, **options: object) -> list[StepResult]:
        calls.append(self.name)
        return [StepResult(self.name, Status.OK)]

    monkeypatch.setattr(cli, "is_root", lambda: True)
    monkeypatch.setattr(cli, "Runner", lambda **kw: Runner(exec_fn=fake_exec, **kw))
    for module in MODULES:
        monkeypatch.setattr(type(module), "apply", fake_apply, raising=False)

    if kind == "unmarked-0700":
        target = tmp_path / "legacy-backups"
        target.mkdir(mode=0o700)
        target.chmod(0o700)
    elif kind == "wrong-mode":
        target = tmp_path / "open-backups"
        target.mkdir(mode=0o755)
        target.chmod(0o755)
    else:
        target = tmp_path / "no-such-parent" / "backups"

    rc = cli.main(
        [
            "apply",
            "all",
            "--dry-run",
            "--webhook",
            "https://hooks.example/ok",
            "--target",
            str(target),
        ]
    )
    assert rc == cli.EXIT_USAGE
    assert calls == []
    err = capsys.readouterr().err
    assert "lhm:" in err
    assert expected_err in err


def test_apply_all_accepts_webhook_file_without_echoing_secret(
    tmp_path: Path,
    fake_exec: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret_dir = tmp_path / "sec"
    secret_dir.mkdir(mode=0o700)
    secret_file = secret_dir / "webhook"
    secret_file.write_text("https://hooks.example/topsecret-token\n", encoding="utf-8")
    secret_file.chmod(0o600)
    seen_webhooks: list[str] = []

    def fake_apply(self: Any, runner: Runner, **options: object) -> list[StepResult]:
        if self.name == "alert":
            seen_webhooks.append(str(options.get("webhook", "")))
        return [StepResult(self.name, Status.OK)]

    monkeypatch.setattr(cli, "is_root", lambda: True)
    monkeypatch.setattr(cli, "Runner", lambda **kw: Runner(exec_fn=fake_exec, **kw))
    for module in MODULES:
        monkeypatch.setattr(type(module), "apply", fake_apply, raising=False)
    rc = cli.main(
        ["apply", "all", "--webhook-file", str(secret_file), "--target", str(tmp_path / "b")]
    )
    assert rc == cli.EXIT_OK
    assert seen_webhooks == ["https://hooks.example/topsecret-token"]
    captured = capsys.readouterr()
    assert "topsecret-token" not in captured.out
    assert "topsecret-token" not in captured.err
