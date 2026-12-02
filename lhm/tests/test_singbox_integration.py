"""Run registered sing-box CLI commands against an isolated fake host."""

import hashlib
import json
import logging
import os
import stat
import subprocess
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from functools import partial
from pathlib import Path
from typing import BinaryIO
from uuid import UUID

import pytest
from test_app_enroll_unit import _elf
from test_singbox_artifact import _archive, _entry

from lhm import cli
from lhm.core import (
    app_identity,
    app_unit,
    singbox_artifact,
    singbox_display,
    singbox_profile,
    singbox_service,
)
from lhm.core.confirm import BYPASS_ENV
from lhm.core.runner import Runner
from lhm.modules import caddy, singbox, singbox_caddy

UNIT = "sing-box.service"
UNIT_PATH = f"/etc/systemd/system/{UNIT}"
CLIENT = "/usr/local/bin/sing-box"
SERVICE = "/usr/local/libexec/lhm/sing-box/sing-box"
CONFIG = "/etc/sing-box/config.json"
STATE = "/var/lib/lhm/sing-box"
SOURCE = "/etc/sing-box-input.json"
LOG = "/var/log/sing-box/proxy.log"
ACCOUNT = "singbox"
LISTENER = {"type": "mixed", "listen": "127.0.0.1", "listen_port": 8080}
DOMAINS = ("vless.example.org", "trojan.example.org")
DOMAIN_ARGS = ("--type", "service", "--vless-domain", DOMAINS[0], "--trojan-domain", DOMAINS[1])
BOOTSTRAP_VERSION = "1.2.3"


class Host:
    def __init__(self, root: Path, capsys: pytest.CaptureFixture[str]) -> None:
        self.root = root
        self.capsys = capsys
        self.commands: list[list[str]] = []
        self.events: list[str] = []
        self.version = BOOTSTRAP_VERSION
        self.releases: dict[str, tuple[singbox_artifact.SingBoxRelease, bytes]] = {}
        self.online = True
        self.discoveries: list[singbox_artifact.SingBoxRelease] = []
        self.downloads: list[singbox_artifact.SingBoxRelease] = []
        self.supported_release = True
        self.loaded = self.active = self.enabled = False
        self.failed = False
        self.invocation = 0
        self.check_code = 0
        self.checked_candidate: bytes | None = None
        self.running_binary: bytes | None = None
        self.prior_running_binary: bytes | None = None
        self.restart_drift: str | None = None
        self.restarts: list[tuple[int, bytes]] = []
        self.edit_config_before_enable = False
        self.emit_startup_marker = True
        self.listener_ready = True
        self.startup_errors: set[bytes] = set()
        self.profile = False
        self.users = [app_identity._User("root", 0, 0, "root", "/root", "/bin/bash", True)]
        self.groups = [app_identity._Group("root", 0, (), True)]

    def path(self, path: str) -> Path:
        return self.root / path.removeprefix("/")

    def run(self, action: str, *args: str, status: str = "CHANGED") -> str:
        code = cli.main([action, "sing-box", *args, "--json"])
        output = self.capsys.readouterr()
        expected = {"FAIL": cli.EXIT_FAIL, "ABORTED": cli.EXIT_ABORT}.get(status, cli.EXIT_OK)
        assert code == expected, output
        (step,) = json.loads(output.out)
        assert step["name"] == f"sing-box {action}"
        assert step["status"] == status, step
        return step["detail"]

    def snapshot(self) -> dict[Path, tuple[int, bytes | None]]:
        return {
            path.relative_to(self.root): (
                stat.S_IMODE(path.lstat().st_mode),
                path.read_bytes() if not path.is_symlink() and path.is_file() else None,
            )
            for path in self.root.rglob("*")
        }

    def nss_user(self, key: str | int) -> app_identity._User | None:
        return next((row for row in self.users if key in (row.name, row.uid)), None)

    def nss_group(self, key: str | int) -> app_identity._Group | None:
        return next((row for row in self.groups if key in (row.name, row.gid)), None)

    def append(self, file: str, record: str) -> None:
        with self.path(f"/etc/{file}").open("a", encoding="ascii") as stream:
            stream.write(record + "\n")

    def binary(self, version: str | None = None) -> bytes:
        return _elf() + (self.version if version is None else version).encode("ascii")

    def release(self, version: str) -> tuple[singbox_artifact.SingBoxRelease, bytes]:
        if version not in self.releases:
            arch = "arm64" if os.uname().machine == "aarch64" else "amd64"
            identity = len(self.releases) + 1
            release = singbox_artifact.SingBoxRelease(
                version, arch, 0, "", identity, 100 + identity
            )
            data = _archive(_entry(release.member_name, self.binary(version)))
            self.releases[version] = (
                replace(
                    release, archive_size=len(data), archive_sha256=hashlib.sha256(data).hexdigest()
                ),
                data,
            )
        return self.releases[version]

    def bootstrap(self) -> singbox_artifact.SingBoxRelease:
        return replace(self.release(BOOTSTRAP_VERSION)[0], release_id=None, asset_id=None)

    def discover(self) -> singbox_artifact.SingBoxRelease:
        assert self.online, "unexpected release discovery while offline"
        release, _ = self.release(self.version)
        self.discoveries.append(release)
        return release

    def download(self, release: singbox_artifact.SingBoxRelease, archive: BinaryIO) -> None:
        assert self.online, "unexpected archive download while offline"
        expected, payload = self.release(release.version)
        if release.asset_id is None:
            assert release == self.bootstrap()
        else:
            assert release is expected
        self.downloads.append(release)
        self.events.append("download")
        archive.write(payload)
        archive.seek(0)

    def attest(self, release: singbox_artifact.SingBoxRelease, archive: Path) -> None:
        assert self.online, "unexpected release verification while offline"
        assert release is self.discoveries[-1] is self.downloads[-1]
        assert archive.read_bytes() == self.release(release.version)[1]
        if not self.supported_release:
            raise singbox_artifact.SingBoxArtifactError("unsupported GitHub release attestation")

    def native_check(self, args: list[str]) -> int:
        executable, command, flag, config = args[-4:]
        binary = self.path(executable)
        assert [command, flag, config] == ["check", "--config", CONFIG]
        assert binary.is_relative_to(self.path(SERVICE).parent)
        assert binary.read_bytes() in {self.binary(version) for version in self.releases}
        assert "--wait" in args and "--collect" in args
        if not self.profile:
            assert self.path(CONFIG).read_bytes() == self.path(SOURCE).read_bytes()
        user = self.nss_user(ACCOUNT)
        assert user is not None
        assert args[args.index("--") + 1 :] == [executable, command, flag, config]
        assert {
            "--property=User=singbox",
            "--property=Group=singbox",
            "--property=SupplementaryGroups=",
            "--property=CapabilityBoundingSet=",
            "--property=AmbientCapabilities=",
            "--property=NoNewPrivileges=yes",
        } <= set(args)
        if binary != self.path(SERVICE):
            assert binary.parent.stat().st_mode & 0o777 == 0o755
            if not self.loaded:
                assert not self.path(SERVICE).exists()
            else:
                assert self.path(SERVICE).read_bytes() == self.running_binary
            if self.check_code == 0:
                self.checked_candidate = binary.read_bytes()
        self.events.append("check")
        return self.check_code

    def record_start(self) -> None:
        user = self.nss_user(ACCOUNT)
        assert user is not None
        fields = {
            "Pid": "100",
            "Tgid": "100",
            "Uid": " ".join([str(user.uid)] * 4),
            "Gid": " ".join([str(user.gid)] * 4),
            "Groups": str(user.gid),
            "Umask": "0027",
            "NoNewPrivs": "1",
            **dict.fromkeys(("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"), "0" * 16),
        }
        self.path("/proc/100/status").write_text(
            "".join(f"{key}:\t{value}\n" for key, value in fields.items())
        )
        self.path("/proc/100/stat").write_text(f"100 (sing-box) S {'0 ' * 18}{self.invocation}\n")
        fds = self.path("/proc/100/fd")
        fds.mkdir(exist_ok=True)
        for fd in fds.iterdir():
            fd.unlink()
        ports = [10001, 10002] if self.profile else [8080]
        if self.listener_ready:
            for offset, _ in enumerate(ports):
                (fds / str(3 + offset)).symlink_to(f"socket:[{42 + offset}]")
        table = self.path("/proc/100/net/tcp")
        table.parent.mkdir(exist_ok=True)
        table.write_text(
            "  sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid inode\n"
            + "".join(
                f"  {offset}: 0100007F:{port:04X} 00000000:0000 0A 0:0 00:0 0 0 0 {42 + offset}\n"
                for offset, port in enumerate(ports)
            )
        )
        if self.emit_startup_marker and not self.profile:
            with self.path(LOG).open("a") as stream:
                stream.write("INFO[0000] sing-box started (0.01s)\n")

    def execute(self, argv: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        assert timeout is not None and timeout > 0
        self.commands.append(argv)
        if argv[0] == "/usr/bin/busctl":
            assert argv[-1] == "UnitPath"
            data = json.dumps({"type": "as", "data": ["/etc/systemd/system"]})
            return subprocess.CompletedProcess(argv, 0, data, "")

        assert argv[:4] == ["/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"]
        tool, *args = argv[4:]

        if tool == "/usr/bin/systemd-run":
            return subprocess.CompletedProcess(argv, self.native_check(args), "", "")
        if tool == "/usr/bin/journalctl":
            invocation = f"{self.invocation:032x}"
            assert args[-2:] == [f"_SYSTEMD_UNIT={UNIT}", f"_SYSTEMD_INVOCATION_ID={invocation}"]
            startup_error = (
                self.running_binary is not None and self.running_binary in self.startup_errors
            )
            if startup_error:
                self.events.append("startup-error")
            output = ""
            if startup_error or (self.profile and self.emit_startup_marker):
                output = (
                    json.dumps(
                        {
                            "MESSAGE": (
                                "ERROR[0000] fixture startup error"
                                if startup_error
                                else "INFO[0000] sing-box started (0.01s)"
                            ),
                            "PRIORITY": "6",
                            "_SYSTEMD_UNIT": UNIT,
                            "_SYSTEMD_INVOCATION_ID": invocation,
                        }
                    )
                    + "\n"
                )
            return subprocess.CompletedProcess(argv, 0, output, "")

        def option(name: str) -> str:
            return args[args.index(name) + 1]

        if tool in {"/usr/sbin/groupadd", "/usr/sbin/useradd"}:
            assert args[-2:] == ["--", ACCOUNT]
            gid = int(option("--gid"))
            if tool.endswith("/groupadd"):
                self.groups.append(app_identity._Group(ACCOUNT, gid, (), True))
                self.append("group", f"{ACCOUNT}:x:{gid}:")
                self.append("gshadow", f"{ACCOUNT}:{option('--password')}::")
                self.events.append("groupadd")
            else:
                uid, comment = int(option("--uid")), option("--comment")
                home, shell = option("--home-dir"), option("--shell")
                self.users.append(app_identity._User(ACCOUNT, uid, gid, comment, home, shell, True))
                self.append("passwd", f"{ACCOUNT}:x:{uid}:{gid}:{comment}:{home}:{shell}")
                self.append("shadow", f"{ACCOUNT}:{option('--password')}:1:0:99999:7:::")
                self.events.append("useradd")
            return subprocess.CompletedProcess(argv, 0, "", "")

        assert tool == "/usr/bin/systemctl", argv
        assert args[:3] == ["--system", "--no-ask-password", "--no-pager"]
        command, *args = args[3:]
        job_mode = command == "--job-mode=fail"
        if job_mode:
            command, *args = args
        assert job_mode == (command in {"enable", "start", "stop", "try-restart"})
        if command == "show":
            assert args[0] == "--all" and args[2:] == ["--", UNIT]
            props = {
                "Id": UNIT,
                "Names": UNIT,
                "FragmentPath": UNIT_PATH if self.loaded else "",
                "LoadState": "loaded" if self.loaded else "not-found",
                "DropInPaths": "",
                "Transient": "no",
                "NeedDaemonReload": "no",
                "ActiveState": "failed" if self.failed else "active" if self.active else "inactive",
                "SubState": "failed" if self.failed else "running" if self.active else "dead",
                "UnitFileState": ("enabled" if self.enabled else "disabled") if self.loaded else "",
                "MainPID": "100" if self.active else "0",
                "ControlPID": "0",
                "InvocationID": f"{self.invocation:032x}" if self.active or self.failed else "",
                "Job": "0",
            }
            keys = args[1].removeprefix("--property=").split(",")
            stdout = "".join(f"{key}={props[key]}\n" for key in keys)
            return subprocess.CompletedProcess(argv, int(not self.loaded), stdout, "")

        self.events.append(command)
        if command == "daemon-reload":
            self.loaded = self.path(UNIT_PATH).is_file()
            if self.edit_config_before_enable:
                assert self.loaded and self.checked_candidate is not None
                self.path(CONFIG).write_text(
                    json.dumps(
                        {
                            "log": {"output": LOG},
                            "outbounds": [{"type": "direct", "tag": "after-validation"}],
                        }
                    )
                )
        else:
            assert self.loaded and self.path(UNIT_PATH).is_file()
            assert self.path(SERVICE).is_file()
            assert args == (["--now", "--", UNIT] if command == "enable" else ["--", UNIT])
            if command == "enable":
                self.enabled = self.active = True
                self.invocation += 1
                self.running_binary = self.path(SERVICE).read_bytes()
                assert self.running_binary == self.checked_candidate
                self.checked_candidate = None
                self.record_start()
            elif command == "start":
                assert self.failed and not self.active
                self.active, self.failed = True, False
                self.running_binary = self.path(SERVICE).read_bytes()
                assert self.running_binary == self.prior_running_binary
                self.invocation += 1
                self.record_start()
            elif command == "try-restart":
                assert self.active and timeout <= 30
                binary = self.path(SERVICE).read_bytes()
                # Forward switches and explicit rollback check a staged binary.
                # Automatic recovery can restart only the last verified deployment.
                expected = self.checked_candidate or self.prior_running_binary
                assert binary == expected
                self.checked_candidate = None
                self.prior_running_binary, self.running_binary = self.running_binary, binary
                self.invocation += 1
                if self.restart_drift == "competing":
                    # The submitted job was rejected; only the other job ran.
                    self.events.append("competing-invocation")
                    self.active, self.failed = False, True
                    return subprocess.CompletedProcess(argv, 1, "", "Conflicting job")
                self.restarts.append((self.invocation, binary))
                if self.restart_drift == "stop":
                    self.active = False
                elif self.restart_drift == "disable":
                    self.enabled = False
                else:
                    self.record_start()
            elif command == "stop":
                self.active = False
            elif command == "disable":
                assert not self.active
                self.enabled = False
            else:
                pytest.fail(f"unexpected systemctl command: {argv}")
        return subprocess.CompletedProcess(argv, 0, "", "")


@pytest.fixture
def host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> Iterator[Host]:
    host = Host(tmp_path, capsys)
    monkeypatch.setenv(BYPASS_ENV, "1")
    uid, gid = os.geteuid(), os.getegid()
    for module in (singbox, singbox_service, app_identity, app_unit):
        monkeypatch.setattr(module, "_ROOT_UID", uid)
    monkeypatch.setattr(singbox, "_FS_ROOT", tmp_path)
    for name, path in {
        "CLIENT_BINARY": CLIENT,
        "SERVICE_BINARY": SERVICE,
        "UNIT_FILE": UNIT_PATH,
        "STATE_DIR": STATE,
    }.items():
        monkeypatch.setattr(singbox, name, host.path(path))
    for module in (singbox, singbox_service):
        monkeypatch.setattr(module, "_ROOT_GID", gid)
    # A temporary fake host may live on tmpfs; emulate a persistent filesystem.
    filesystem_type = singbox_service._filesystem_type

    def fake_host_filesystem(fd: int) -> int:
        kind = filesystem_type(fd)
        return 0xEF53 if kind == 0x01021994 else kind

    monkeypatch.setattr(singbox_service, "_filesystem_type", fake_host_filesystem)
    for module in (cli, singbox):
        monkeypatch.setattr(module, "is_root", lambda: True)
    monkeypatch.setattr(cli, "Runner", partial(Runner, exec_fn=host.execute))
    monkeypatch.setattr(app_identity, "_effective_user", host.nss_user)
    monkeypatch.setattr(app_identity, "_effective_group", host.nss_group)
    monkeypatch.setattr(app_identity, "_effective_gids", lambda _name, primary: (primary,))

    # Only emulate ownership for inodes chowned under the fake root.
    owners: dict[tuple[int, int], tuple[int, int]] = {}
    owner_pins: list[int] = []
    real_stat, real_fstat = os.stat, os.fstat

    def fchown(fd: int, owner: int, group: int) -> None:
        ref = f"/proc/self/fd/{fd}"
        assert Path(os.readlink(ref)).is_relative_to(tmp_path)
        info = real_fstat(fd)
        key = info.st_dev, info.st_ino
        if key not in owners:
            if (owner, group) == (info.st_uid, info.st_gid):
                return
            # Keep the inode alive while its synthetic ownership is recorded.
            # ext4 can reuse an unlinked stage's inode for the rollback stage.
            owner_pins.append(os.open(ref, os.O_PATH | os.O_CLOEXEC))
        owners[key] = owner, group

    def owned(info: os.stat_result) -> os.stat_result:
        owner = owners.get((info.st_dev, info.st_ino))
        if owner is None:
            return info
        _, (_, extra) = info.__reduce__()
        assert isinstance(extra, dict)
        return os.stat_result((*info[:4], *owner, *info[6:]), extra)

    monkeypatch.setattr(os, "fchown", fchown)
    monkeypatch.setattr(os, "stat", lambda *args, **kwargs: owned(real_stat(*args, **kwargs)))
    monkeypatch.setattr(os, "fstat", lambda fd: owned(real_fstat(fd)))
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_k: pytest.fail("unexpected subprocess"))
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_k: pytest.fail("unexpected process"))
    monkeypatch.setattr(singbox_artifact, "_staging_parent", lambda: host.path("/var/lib"))
    monkeypatch.setattr(singbox_artifact, "stable_release", host.bootstrap)
    monkeypatch.setattr(singbox_artifact, "discover_latest_stable", host.discover)
    monkeypatch.setattr(singbox_artifact, "_download", host.download)
    monkeypatch.setattr(singbox_artifact, "verify_release_asset", host.attest)
    acquire_singbox = singbox_artifact.acquire_singbox

    @contextmanager
    def acquire(
        release: singbox_artifact.SingBoxRelease | None = None,
    ) -> Iterator[singbox_artifact.SingBoxArtifact]:
        if release is not None:
            assert host.discoveries and release is host.discoveries[-1]
        with acquire_singbox(release) as staged:
            yield staged

    monkeypatch.setattr(singbox_artifact, "acquire_singbox", acquire)
    clock = 0.0

    def tick(seconds: float) -> None:
        nonlocal clock
        clock += seconds

    monkeypatch.setattr(singbox_service, "monotonic", lambda: clock)
    monkeypatch.setattr(singbox_service, "sleep", tick)

    for path in ("/etc/systemd/system", "/var/lib", "/var/log", "/usr/bin", "/proc/100"):
        directory = host.path(path)
        directory.mkdir(parents=True)
        for part in (directory, *directory.parents):
            if part.is_relative_to(tmp_path):
                part.chmod(0o755)
    for file, content in {
        "nsswitch.conf": "passwd: files\ngroup: files\nshadow: files\ngshadow: files\n",
        "passwd": "root:x:0:0:root:/root:/bin/bash\n",
        "group": "root:x:0:\n",
        "shadow": "root:!:1:0:99999:7:::\n",
        "gshadow": "root:!::\n",
    }.items():
        path = host.path(f"/etc/{file}")
        path.write_text(content)
        path.chmod(0o600)
    host.path(SOURCE).write_text(json.dumps({"log": {"output": LOG}, "inbounds": [LISTENER]}))
    host.path(SOURCE).chmod(0o600)
    host.path("/proc/100/root").symlink_to(tmp_path, target_is_directory=True)
    host.path("/proc/100/exe").symlink_to(host.path(SERVICE))
    mask = os.umask(0o077)
    try:
        yield host
    finally:
        os.umask(mask)
        for fd in owner_pins:
            os.close(fd)


@pytest.mark.parametrize("action", ["install", "update", "uninstall"])
@pytest.mark.parametrize("mode", [None, "client", "service"])
def test_dry_run_has_no_effects(host: Host, action: str, mode: str | None) -> None:
    before = host.snapshot()
    args = ["--type", mode] if mode else []
    if action == "install" and mode == "service":
        args.extend(("--config", "/etc/missing"))
    host.run(action, *args, "--dry-run", status="PLANNED")
    assert host.snapshot() == before
    assert host.commands == host.events == []


def test_client_default_install_and_inferred_update_and_uninstall(host: Host) -> None:
    before = host.snapshot()
    host.run("install")
    assert host.path(CLIENT).read_bytes() == host.binary()
    assert stat.S_IMODE(host.path(CLIENT).stat().st_mode) == 0o755
    assert not host.path(SERVICE).exists()
    assert not host.path(UNIT_PATH).exists()
    assert not host.path(f"{STATE}/service.json").exists()

    host.version = "1.2.4"
    host.run("update")
    assert host.path(CLIENT).read_bytes() == host.binary()
    host.run("uninstall")
    assert not host.path(CLIENT).exists()
    assert not host.path(f"{STATE}/client.json").exists()
    assert host.commands == []
    assert host.events == ["download", "download"]
    assert host.nss_user(ACCOUNT) is None and host.nss_group(ACCOUNT) is None
    assert {path: value for path, value in host.snapshot().items() if path.parts[0] == "etc"} == {
        path: value for path, value in before.items() if path.parts[0] == "etc"
    }


@pytest.mark.parametrize("both", [False, True], ids=["none", "both"])
def test_implicit_mode_refuses_without_exactly_one_owner(host: Host, both: bool) -> None:
    if both:
        host.run("install")
        host.run("install", "--type", "service", "--config", SOURCE)
    before = host.snapshot(), list(host.commands), list(host.events)
    for action in ("update", "uninstall"):
        assert "--type" in host.run(action, status="FAIL")
    assert (host.snapshot(), host.commands, host.events) == before


def test_service_validates_before_activation_and_stops_disables_before_removal(host: Host) -> None:
    host.run("install", "--type", "service", "--config", SOURCE)
    assert host.events == ["download", "groupadd", "useradd", "check", "daemon-reload", "enable"]
    assert host.enabled and host.active
    assert not host.path(CLIENT).exists()
    assert stat.S_IMODE(host.path(UNIT_PATH).stat().st_mode) == 0o644
    assert stat.S_IMODE(host.path(CONFIG).stat().st_mode) == 0o640

    host.version = "1.2.4"
    host.events.clear()
    host.run("update")
    assert host.events == ["download", "check", "try-restart"]
    assert host.path(SERVICE).read_bytes() == host.binary()

    host.events.clear()
    host.run("uninstall")
    assert host.events == ["stop", "disable", "daemon-reload"]
    assert not (host.loaded or host.active or host.enabled)
    assert not host.path(UNIT_PATH).exists()
    assert not host.path(SERVICE).exists()
    assert not host.path(f"{STATE}/service.json").exists()
    assert host.path(CONFIG).read_bytes() == host.path(SOURCE).read_bytes()
    assert host.path(LOG).is_file()
    assert host.nss_user(ACCOUNT) is not None and host.nss_group(ACCOUNT) is not None


def test_service_rejected_config_never_activates(host: Host) -> None:
    host.check_code = 1
    detail = host.run("install", "--type", "service", "--config", SOURCE, status="FAIL")
    assert "configuration check failed" in detail
    assert host.events == ["download", "groupadd", "useradd", "check"]
    assert not host.path(UNIT_PATH).exists()
    assert not host.path(SERVICE).exists()
    assert not (host.active or host.enabled)


def test_config_edit_after_native_validation_precludes_install_commit(host: Host) -> None:
    host.edit_config_before_enable = True
    detail = host.run("install", "--type", "service", "--config", SOURCE, status="FAIL")
    assert "inputs changed after candidate validation" in detail
    assert host.events == ["download", "groupadd", "useradd", "check", "daemon-reload"]
    assert not (host.active or host.enabled)
    assert not host.path(f"{STATE}/service.json").exists()
    assert host.path(f"{STATE}/service.pending").exists()


@pytest.mark.parametrize("mode", [0o600, 0o640])
def test_explicit_canonical_config_transitions_to_installed_permissions(
    host: Host, mode: int
) -> None:
    canonical = host.path(CONFIG)
    canonical.parent.mkdir(mode=0o700)
    config = host.path(SOURCE).read_bytes()
    canonical.write_bytes(config)
    canonical.chmod(mode)
    if mode == 0o640:
        assert "without group or other access" in host.run(
            "install", "--type", "service", "--config", CONFIG, status="FAIL"
        )
        assert not host.events and not host.path(SERVICE).exists()
        return

    host.run("install", "--type", "service", "--config", CONFIG)
    user = host.nss_user(ACCOUNT)
    assert user is not None and host.active and host.enabled
    assert canonical.read_bytes() == config
    permissions = canonical.stat()
    assert (permissions.st_uid, permissions.st_gid, stat.S_IMODE(permissions.st_mode)) == (
        os.geteuid(),
        user.gid,
        0o640,
    )
    assert not host.path(f"{STATE}/service.pending").exists()
    host.events.clear()
    host.run("install", "--type", "service", "--config", CONFIG, status="SKIPPED")
    assert host.events == ["check"]


def test_rejected_update_does_not_publish_unvalidated_candidate(host: Host) -> None:
    host.run("install", "--type", "service", "--config", SOURCE)
    original = host.path(SERVICE).read_bytes()
    host.version = "1.2.4"
    host.check_code = 1
    host.events.clear()
    assert "configuration check failed" in host.run("update", status="FAIL")
    assert host.events == ["download", "check"]
    assert host.path(SERVICE).read_bytes() == original
    assert not host.path(f"{STATE}/service.pending").exists()


def test_checkpoint_failure_leaves_original_binary_and_submits_no_restart(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    host.run("install", "--type", "service", "--config", SOURCE)
    original = host.path(SERVICE).read_bytes()
    receipt = host.path(f"{STATE}/service.json").read_bytes()
    invocation = host.invocation
    host.version = "1.2.4"
    host.events.clear()

    def fail_checkpoint(_runner: Runner, *, root: Path) -> singbox_service.StartupCheckpoint:
        assert root == host.root
        assert host.path(SERVICE).read_bytes() == original
        raise singbox_service.ServiceError("injected checkpoint failure")

    monkeypatch.setattr(singbox_service, "readiness_checkpoint", fail_checkpoint)
    assert "injected checkpoint failure" in host.run("update", status="FAIL")
    assert host.events == ["download", "check"]
    assert host.active and host.enabled and host.invocation == invocation
    assert host.path(SERVICE).read_bytes() == original
    assert host.path(f"{STATE}/service.json").read_bytes() == receipt
    assert not host.path(f"{STATE}/service.pending").exists()
    assert not host.path(f"{STATE}/service.previous").exists()


@pytest.mark.parametrize("drift", ["stop", "disable"])
def test_external_drift_during_update_never_changes_runtime_again(host: Host, drift: str) -> None:
    host.run("install", "--type", "service", "--config", SOURCE)
    original = host.path(SERVICE).read_bytes()
    invocation = host.invocation
    host.version = "1.2.4"
    host.restart_drift = drift
    host.events.clear()
    detail = host.run("update", status="FAIL")
    assert "unresolved" in detail
    assert "could not verify sing-box runtime state active/enabled" in detail
    assert host.events == ["download", "check", "try-restart"]
    assert host.restarts == [(invocation + 1, host.binary())]
    assert host.path(SERVICE).read_bytes() == host.binary()
    assert host.active == (drift != "stop")
    assert host.enabled == (drift != "disable")
    assert host.path(f"{STATE}/service.previous").read_bytes() == original


def test_failed_restart_does_not_claim_competing_invocation_journal(host: Host) -> None:
    host.run("install", "--type", "service", "--config", SOURCE)
    original = host.path(SERVICE).read_bytes()
    receipt = host.path(f"{STATE}/service.json")
    original_receipt = receipt.read_bytes()
    invocation = host.invocation
    host.version = "1.2.4"
    candidate = host.binary()
    host.startup_errors.add(candidate)
    host.restart_drift = "competing"
    host.events.clear()

    detail = host.run("update", status="FAIL")
    commands = [event for event in host.events if event != "startup-error"]
    assert commands == ["download", "check", "try-restart", "competing-invocation"]
    assert "unresolved" in detail and "runtime restored" not in detail
    assert not host.restarts and host.invocation == invocation + 1
    assert host.failed and not host.active and host.enabled
    assert host.path(SERVICE).read_bytes() == host.running_binary == candidate
    assert receipt.read_bytes() == original_receipt
    assert host.path(f"{STATE}/service.pending").is_file()
    assert host.path(f"{STATE}/service.previous").read_bytes() == original
    assert not host.path(f"{STATE}/service.candidate").exists()
    assert not host.path(f"{STATE}/service.versions").exists()


def test_uninstall_refuses_vendor_fragment_before_stopping(host: Host) -> None:
    host.run("install", "--type", "service", "--config", SOURCE)
    foreign = host.path(f"/usr/lib/systemd/system/{UNIT}")
    foreign.parent.mkdir(parents=True)
    for directory in (foreign.parent, *foreign.parent.parents):
        if directory.is_relative_to(host.root):
            directory.chmod(0o755)
    foreign.write_text("[Service]\nExecStart=/usr/bin/true\n")
    host.events.clear()
    host.run("uninstall", status="FAIL")
    assert host.events == [] and host.active and host.enabled
    assert host.path(UNIT_PATH).exists()


@pytest.mark.parametrize("outcome", ["timeout", "candidate-error", "both-errors"])
def test_old_startup_marker_cannot_commit_unproved_or_errored_service_update(
    host: Host, outcome: str
) -> None:
    host.run("install", "--type", "service", "--config", SOURCE)
    original = host.path(SERVICE).read_bytes()
    receipt = host.path(f"{STATE}/service.json")
    original_receipt = receipt.read_bytes()
    previous = host.path(f"{STATE}/service.previous")
    pending = host.path(f"{STATE}/service.pending")
    rejected = host.path(f"{STATE}/service.candidate")
    log = host.path(LOG).read_bytes()
    assert b"sing-box started" in log
    assert host.active and host.enabled and host.running_binary == original
    invocation = host.invocation
    host.version = "1.2.4"
    candidate = host.binary()
    host.events.clear()
    host.emit_startup_marker = False
    host.listener_ready = outcome != "timeout"
    if outcome != "timeout":
        host.startup_errors.add(candidate)
    if outcome == "both-errors":
        host.startup_errors.add(original)

    detail = host.run("update", status="FAIL")
    assert receipt.read_bytes() == original_receipt
    assert host.path(LOG).read_bytes() == log and host.active and host.enabled
    assert not host.path(f"{STATE}/service.versions").exists()
    forward = ["download", "check", "try-restart"]
    if outcome == "timeout":
        assert "unresolved" in detail and "readiness deadline expired" in detail
        assert host.events == forward
        assert host.restarts == [(invocation + 1, candidate)]
        assert host.path(SERVICE).read_bytes() == host.running_binary == candidate
        assert pending.exists() and previous.read_bytes() == original
        assert not rejected.exists()
        return

    recovery = [*forward, "startup-error", "try-restart"]
    assert host.restarts == [(invocation + 1, candidate), (invocation + 2, original)]
    assert host.path(SERVICE).read_bytes() == host.running_binary == original
    if outcome == "both-errors":
        assert "unresolved" in detail and "sing-box emitted an error" in detail
        assert "runtime restored" not in detail
        assert host.events == [*recovery, "startup-error"]
        assert pending.exists() and previous.read_bytes() == original
        assert rejected.read_bytes() == candidate
    else:
        assert "previous binary and runtime restored: sing-box emitted an error" in detail
        assert "unresolved" not in detail
        assert host.events == recovery
        assert not pending.exists() and not previous.exists() and not rejected.exists()


@pytest.mark.parametrize("action", ["install", "update"])
def test_noop_rechecks_canonical_configuration_in_the_sandbox(host: Host, action: str) -> None:
    host.run("install", "--type", "service", "--config", SOURCE)
    host.events.clear()
    host.check_code = 1
    assert "configuration check failed" in host.run(action, "--type", "service", status="FAIL")
    assert host.events == ["check"]


class ProfileCaddy:
    def __init__(self, host: Host) -> None:
        self.host = host
        self.locked = False
        self.collisions = {"unrelated.example.org"}
        self.routes: dict[str, str] = {}
        self.base = ("base.example.org", "127.0.0.1:8080")
        self.uncertain = False
        self.drift_after_apply = False
        self.enable = "enabled"

    @contextmanager
    def lock(self) -> Iterator[None]:
        assert self.host.path(f"{STATE}/.lifecycle.lhm.lock").is_file()
        assert not self.locked
        self.locked = True
        try:
            yield
        finally:
            self.locked = False

    def inspect(
        self,
        runner: Runner,
        domains: tuple[str, str],
        *,
        present: bool,
        paths: tuple[str, str] | None = None,
    ) -> singbox_caddy.CaddySnapshot:
        assert not runner.dry_run
        if self.collisions.intersection(domains):
            raise singbox_caddy.CaddyError("Caddy domain collision")
        expected = dict(zip(domains, paths, strict=True)) if present and paths is not None else {}
        if expected != self.routes:
            raise singbox_caddy.CaddyError("Caddy profile routes differ from ownership receipt")
        config = caddy._ManagedConfig(self.base, domains if present else None, paths)
        return singbox_caddy.CaddySnapshot(
            domains,
            present,
            paths,
            config.render(),
            config,
            True,
            False,
            caddy._Service(True, self.enable, "loaded", "fake-invocation", 7),
            "fake-active" if self.routes else None,
        )

    def apply(
        self,
        runner: Runner,
        domains: tuple[str, str],
        *,
        present: bool,
        prior: singbox_caddy.CaddySnapshot,
        paths: tuple[str, str] | None = None,
    ) -> singbox_caddy.CaddyProof:
        assert not runner.dry_run
        assert self.locked and self.host.active
        prior_routes = dict(zip(prior.domains, prior.paths, strict=True)) if prior.paths else {}
        assert prior_routes == self.routes
        pending = json.loads(self.host.path(f"{STATE}/service.pending").read_bytes())
        assert pending["old_caddy_route"] == (not present)
        assert pending["new_caddy_route"] == present
        if present:
            assert paths is not None
            assert paths == singbox_profile.extract_paths(self.host.path(CONFIG).read_bytes())
            self.routes = dict(zip(domains, paths, strict=True))
        else:
            assert tuple(self.routes) == domains and paths is None
            self.routes.clear()
        self.host.events.append("routes-installed" if present else "routes-removed")
        if self.drift_after_apply:
            self.base = ("base.example.org", "127.0.0.1:8081")
        if self.uncertain:
            raise singbox_caddy.CaddyError("unconfirmed Caddy state")
        return singbox_caddy.CaddyProof(https_ready=present)

    def verify(self, runner: Runner, domains: tuple[str, str], *, paths: tuple[str, str]) -> bool:
        self.inspect(runner, domains, present=True, paths=paths)
        return True


@pytest.fixture
def profile_caddy(host: Host, monkeypatch: pytest.MonkeyPatch) -> ProfileCaddy:
    host.profile = True
    caddy = ProfileCaddy(host)
    monkeypatch.setattr(singbox_caddy, "singbox_lock", caddy.lock)
    monkeypatch.setattr(singbox_caddy, "inspect_singbox_route", caddy.inspect)
    monkeypatch.setattr(singbox_caddy, "apply_singbox_route", caddy.apply)
    monkeypatch.setattr(singbox_caddy, "verify_singbox_https", caddy.verify)
    return caddy


def test_profile_dry_run_and_declined_install_never_generate_credentials(
    host: Host,
    profile_caddy: ProfileCaddy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def generate() -> bytes:
        pytest.fail("generated credentials before consent")

    def decline(plan: list[str]) -> bool:
        (summary,) = plan
        assert all(item in summary for item in (*DOMAINS, "ACME", "TCP 80/443", "DNS"))
        assert "No DNS or firewall changes" in summary
        return False

    before = host.snapshot()
    monkeypatch.setattr(singbox_profile, "generate_config", generate)
    monkeypatch.setattr(singbox, "confirm_once", decline)
    detail = host.run("install", *DOMAIN_ARGS, "--dry-run", status="PLANNED")
    assert all(item in detail for item in (*DOMAINS, "ACME", "10001", "10002"))
    assert not host.commands and host.snapshot() == before
    host.run("install", *DOMAIN_ARGS, status="ABORTED")
    assert host.snapshot() == before and not host.events and not profile_caddy.routes


@pytest.mark.parametrize("index", [0, 1])
def test_either_hostname_collision_fails_before_generation_and_writes(
    host: Host,
    profile_caddy: ProfileCaddy,
    index: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    profile_caddy.collisions.add(DOMAINS[index])
    before = host.snapshot()
    monkeypatch.setattr(singbox_profile, "generate_config", lambda: pytest.fail("generated config"))
    assert "collision" in host.run("install", *DOMAIN_ARGS, status="FAIL")
    assert host.snapshot() == before and not host.events


def test_existing_foreign_canonical_config_prevents_profile_install(
    host: Host,
    profile_caddy: ProfileCaddy,
) -> None:
    host.path(CONFIG).parent.mkdir(mode=0o700)
    host.path(CONFIG).write_bytes(host.path(SOURCE).read_bytes())
    before = host.snapshot()
    assert "unmanaged" in host.run("install", *DOMAIN_ARGS, status="FAIL")
    assert host.snapshot() == before and not host.events and not profile_caddy.routes


def test_volatile_canonical_destination_refuses_profile_before_generation(
    host: Host, profile_caddy: ProfileCaddy, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = host.snapshot()
    monkeypatch.setattr(singbox_service, "_filesystem_type", lambda _fd: 0x01021994)  # tmpfs
    monkeypatch.setattr(singbox_profile, "generate_config", lambda: pytest.fail("generated config"))
    assert "persistent" in host.run("install", *DOMAIN_ARGS, status="FAIL")
    assert host.snapshot() == before and not host.events and not profile_caddy.routes


def test_profile_keeps_both_hostname_path_bindings_and_credentials_through_lifecycle(
    host: Host,
    profile_caddy: ProfileCaddy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    generate = singbox_profile.generate_config
    generations = 0

    def generate_once() -> bytes:
        nonlocal generations
        assert profile_caddy.locked
        generations += 1
        assert generations == 1
        return generate()

    monkeypatch.setattr(singbox_profile, "generate_config", generate_once)
    detail = host.run("install", *DOMAIN_ARGS)
    config = host.path(CONFIG).read_bytes()
    vless, trojan = json.loads(config)["inbounds"]
    paths = vless["transport"]["path"], trojan["transport"]["path"]
    assert vless["type"] == "vless" and trojan["type"] == "trojan"
    assert [(item["listen"], item["listen_port"]) for item in (vless, trojan)] == [
        ("127.0.0.1", 10001),
        ("127.0.0.1", 10002),
    ]
    assert all(path.startswith("/") and UUID(path[1:]).version == 4 for path in paths)
    assert len({*paths, f"/{vless['users'][0]['uuid']}"}) == 3
    assert profile_caddy.routes == dict(zip(DOMAINS, paths, strict=True))
    assert host.events[-2:] == ["enable", "routes-installed"]
    receipt = host.path(f"{STATE}/profile.json")
    private = receipt.read_bytes()
    assert stat.S_IMODE(receipt.stat().st_mode) == 0o600
    assert all(item.encode() in private for item in (*paths, *DOMAINS))
    for secret in (trojan["users"][0]["password"], vless["users"][0]["uuid"]):
        assert secret not in detail and secret.encode() not in private
    assert not host.path(f"{STATE}/service.profile-stage").exists()
    assert not host.path(f"{STATE}/service.pending").exists()

    host.events.clear()
    host.run("install", *DOMAIN_ARGS, status="SKIPPED")
    assert host.events == ["check"]
    host.version = "1.2.4"
    host.run("update")
    assert host.path(CONFIG).read_bytes() == config and receipt.read_bytes() == private
    assert profile_caddy.routes == dict(zip(DOMAINS, paths, strict=True))

    host.events.clear()
    host.run("uninstall")
    assert host.events == ["routes-removed", "stop", "disable", "daemon-reload"]
    assert profile_caddy.routes == {} and profile_caddy.collisions == {"unrelated.example.org"}
    assert not host.path(SERVICE).exists() and host.path(CONFIG).read_bytes() == config
    host.run("install", *DOMAIN_ARGS)
    assert profile_caddy.routes == dict(zip(DOMAINS, paths, strict=True))
    assert host.path(CONFIG).read_bytes() == config and receipt.read_bytes() == private


def test_profile_drift_refuses_uninstall_before_stopping_backend(
    host: Host,
    profile_caddy: ProfileCaddy,
) -> None:
    host.run("install", *DOMAIN_ARGS)
    profile_caddy.routes[DOMAINS[1]] = profile_caddy.routes[DOMAINS[0]]
    host.events.clear()
    assert "differ from" in host.run("uninstall", status="FAIL")
    assert host.active and not host.events and not host.path(f"{STATE}/service.pending").exists()


def test_valid_generated_profile_uninstalls_with_matching_bound_receipts(
    host: Host,
    profile_caddy: ProfileCaddy,
) -> None:
    host.run("install", *DOMAIN_ARGS)
    profile = host.path(f"{STATE}/profile.json").read_bytes()
    receipt = json.loads(host.path(f"{STATE}/service.json").read_bytes())
    assert receipt["profile_sha256"] == hashlib.sha256(profile).hexdigest()
    base = profile_caddy.base
    host.events.clear()

    host.run("uninstall")
    assert host.events == ["routes-removed", "stop", "disable", "daemon-reload"]
    assert not host.active and not profile_caddy.routes and profile_caddy.base == base
    assert host.path(f"{STATE}/profile.json").read_bytes() == profile


@pytest.mark.parametrize("damage", ["missing-profile", "mismatched-profile", "legacy-backend"])
def test_uninstall_refuses_an_unbound_profile_without_touching_sites_or_backend(
    host: Host,
    profile_caddy: ProfileCaddy,
    damage: str,
) -> None:
    host.run("install", *DOMAIN_ARGS)
    profile = host.path(f"{STATE}/profile.json")
    if damage == "missing-profile":
        profile.unlink()
    elif damage == "mismatched-profile":
        profile.write_bytes(profile.read_bytes().replace(DOMAINS[0].encode(), b"other.example.org"))
    else:
        backend = host.path(f"{STATE}/service.json")
        receipt = json.loads(backend.read_bytes())
        del receipt["profile_sha256"]
        backend.write_text(json.dumps(receipt))

    before = host.snapshot(), list(host.events), dict(profile_caddy.routes)
    assert "profile ownership" in host.run("uninstall", status="FAIL")
    assert (host.snapshot(), host.events, profile_caddy.routes) == before
    assert host.active


@pytest.mark.parametrize("action", ["install", "uninstall"])
def test_apply_refuses_to_commit_changes_to_unrelated_caddy_sites(
    host: Host,
    profile_caddy: ProfileCaddy,
    action: str,
) -> None:
    if action == "uninstall":
        host.run("install", *DOMAIN_ARGS)
    profile_caddy.drift_after_apply = True
    args = DOMAIN_ARGS if action == "install" else ()
    detail = host.run(action, *args, status="FAIL")
    assert "changed outside the owned route pair" in detail and "unresolved" in detail
    assert host.active and host.path(f"{STATE}/service.pending").exists()
    assert "stop" not in host.events


def test_uninstall_rechecks_unrelated_sites_immediately_before_commit(
    host: Host,
    profile_caddy: ProfileCaddy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host.run("install", *DOMAIN_ARGS)
    remove = singbox._remove

    def drift_at_commit(path: Path) -> None:
        remove(path)
        if path == host.path(f"{STATE}/service.json"):
            profile_caddy.base = ("base.example.org", "127.0.0.1:8081")

    monkeypatch.setattr(singbox, "_remove", drift_at_commit)
    detail = host.run("uninstall", status="FAIL")
    assert "changed outside the owned route pair" in detail and "unresolved" in detail
    assert not host.active and host.path(f"{STATE}/service.pending").exists()


def test_failing_profile_provision_keeps_durable_stage_provenance(
    host: Host,
    profile_caddy: ProfileCaddy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stage = host.path(f"{STATE}/service.profile-stage/config.json")
    pending = host.path(f"{STATE}/service.pending")
    remove = singbox._remove

    def fail_provision(*_args: object, **_kwargs: object) -> singbox_service.ServicePlan:
        assert not host.path(UNIT_PATH).exists()
        journal = json.loads(pending.read_bytes())
        assert journal["credential_stage"] == stage.parent.name
        assert (
            journal["new_unit_sha256"] == hashlib.sha256(singbox_service._render(None)).hexdigest()
        )
        assert hashlib.sha256(stage.read_bytes()).hexdigest() == journal["profile"]["config_sha256"]
        assert stat.S_IMODE(stage.stat().st_mode) == 0o600
        assert stat.S_IMODE(stage.parent.stat().st_mode) == 0o700
        raise singbox_service.ServiceError("interrupted provisioning")

    def fail_cleanup(path: Path) -> None:
        if path == stage:
            raise OSError("interrupted profile cleanup")
        remove(path)

    monkeypatch.setattr(singbox_service, "provision", fail_provision)
    monkeypatch.setattr(singbox, "_remove", fail_cleanup)
    assert "unresolved" in host.run("install", *DOMAIN_ARGS, status="FAIL")
    before = host.snapshot(), list(host.events)
    assert "unresolved" in host.run("install", *DOMAIN_ARGS, status="FAIL")
    assert (host.snapshot(), host.events) == before
    assert pending.is_file() and stage.is_file() and not host.active and not profile_caddy.routes
    pending.unlink()
    assert "unresolved service profile staging" in host.run("install", *DOMAIN_ARGS, status="FAIL")
    assert stage.is_file()


def test_profile_rejects_unit_not_matching_recorded_plan_before_activation(
    host: Host,
    profile_caddy: ProfileCaddy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provision = singbox_service.provision

    def different_unit(
        runner: Runner,
        plan: singbox_service.ServicePlan,
        *,
        confirmed: bool,
        binary: Path,
        root: Path,
    ) -> singbox_service.ServicePlan:
        validated = provision(runner, plan, confirmed=confirmed, binary=binary, root=root)
        with host.path(UNIT_PATH).open("ab") as unit:
            unit.write(b"\n# unexpected unit bytes\n")
        return validated

    monkeypatch.setattr(singbox_service, "provision", different_unit)
    detail = host.run("install", *DOMAIN_ARGS, status="FAIL")
    assert "planned service unit" in detail and "unresolved" in detail
    pending = json.loads(host.path(f"{STATE}/service.pending").read_bytes())
    actual = hashlib.sha256(host.path(UNIT_PATH).read_bytes()).hexdigest()
    assert pending["new_unit_sha256"] != actual
    assert "daemon-reload" not in host.events and "enable" not in host.events
    assert not host.path(SERVICE).exists() and not profile_caddy.routes


@pytest.mark.parametrize("enable", ["disabled", "enabled-runtime"])
def test_repeat_install_refuses_caddy_without_persistent_enablement(
    host: Host,
    profile_caddy: ProfileCaddy,
    enable: str,
) -> None:
    host.run("install", *DOMAIN_ARGS)
    profile_caddy.enable = enable
    before = host.snapshot(), list(host.events)
    assert "restore Caddy enablement" in host.run("install", *DOMAIN_ARGS, status="FAIL")
    assert (host.snapshot(), host.events) == before


def test_fresh_install_fails_if_caddy_enablement_is_not_verified(
    host: Host,
    profile_caddy: ProfileCaddy,
) -> None:
    profile_caddy.enable = "disabled"
    detail = host.run("install", *DOMAIN_ARGS, status="FAIL")
    assert "Caddy enablement at boot" in detail and "unresolved" in detail
    assert host.path(f"{STATE}/service.pending").exists()
    assert not host.path(f"{STATE}/profile.json").exists()


@pytest.mark.parametrize("action", ["install", "uninstall"])
def test_uncertain_caddy_transaction_leaves_pending_and_refuses_new_changes(
    host: Host,
    profile_caddy: ProfileCaddy,
    action: str,
) -> None:
    if action == "uninstall":
        host.run("install", *DOMAIN_ARGS)
    profile_caddy.uncertain = True
    args = DOMAIN_ARGS if action == "install" else ()
    assert "unresolved" in host.run(action, *args, status="FAIL")
    assert host.active and host.path(f"{STATE}/service.pending").exists()
    before = host.snapshot(), list(host.events)
    assert "unresolved" in host.run("install", *DOMAIN_ARGS, status="FAIL")
    assert (host.snapshot(), host.events) == before


def test_initial_text_install_offers_display_only_after_both_routes_commit(
    host: Host,
    profile_caddy: ProfileCaddy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _interactive_install(monkeypatch)
    calls = 0

    def offer(
        *,
        domains: tuple[str, str],
        paths: tuple[str, str],
        config_digest: str,
        root: Path,
        still_committed: Callable[[], bool],
    ) -> bool:
        nonlocal calls
        calls += 1
        assert domains == DOMAINS and root == host.root
        assert profile_caddy.routes == dict(zip(domains, paths, strict=True))
        assert config_digest == hashlib.sha256(host.path(CONFIG).read_bytes()).hexdigest()
        assert still_committed()
        pending = host.path(f"{STATE}/service.pending")
        pending.touch()
        assert not still_committed()
        pending.unlink()
        receipt = host.path(f"{STATE}/profile.json")
        original = receipt.read_bytes()
        receipt.write_bytes(original.replace(DOMAINS[0].encode(), b"changed.example.org"))
        assert not still_committed()
        receipt.write_bytes(original)
        assert still_committed()
        return False

    monkeypatch.setattr(singbox_display, "offer_profile", offer)
    args = ["install", "sing-box", *DOMAIN_ARGS]
    assert cli.main(args) == cli.EXIT_OK
    assert cli.main(args) == cli.EXIT_OK  # Already installed.
    assert cli.main(["uninstall", "sing-box"]) == cli.EXIT_OK
    assert cli.main(args) == cli.EXIT_OK  # Reinstall uses retained config.
    assert calls == 1


def _interactive_install(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(BYPASS_ENV)
    monkeypatch.setattr(singbox, "confirm_once", lambda _plan: True)
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        monkeypatch.setattr(stream, "isatty", lambda: True)


@pytest.mark.parametrize(
    "condition", ["json", "uncertain", "redirected", "verbose", "bypass", "runner-log", "pending"]
)
def test_install_does_not_offer_display_in_unsafe_contexts(
    host: Host,
    profile_caddy: ProfileCaddy,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    condition: str,
) -> None:
    _interactive_install(monkeypatch)

    def no_display(**_kwargs: object) -> bool:
        pytest.fail("unexpected credential display")

    monkeypatch.setattr(singbox_display, "offer_profile", no_display)
    args = ["install", "sing-box", *DOMAIN_ARGS]
    if condition == "json":
        host.run("install", *DOMAIN_ARGS)
        return
    if condition == "uncertain":
        profile_caddy.uncertain = True
        assert cli.main(args) == cli.EXIT_FAIL
        return
    if condition == "redirected":
        monkeypatch.setattr(sys.stderr, "isatty", lambda: False)
    if condition == "verbose":
        args.append("--verbose")
    if condition == "bypass":
        monkeypatch.setenv(BYPASS_ENV, "1")
    if condition == "runner-log":
        caplog.set_level(logging.INFO, logger="lhm.runner")
    if condition == "pending":
        remove = singbox._remove

        def leave_pending(path: Path) -> None:
            remove(path)
            if path == host.path(f"{STATE}/service.pending"):
                path.touch()

        monkeypatch.setattr(singbox, "_remove", leave_pending)
    assert cli.main(args) == cli.EXIT_OK
    assert host.active and host.enabled
