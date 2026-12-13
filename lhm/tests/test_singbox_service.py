"""Service provisioning on a disposable filesystem with simulated host commands."""

import errno
import json
import os
import shutil
import stat
import struct
import subprocess
import traceback
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from uuid import UUID

import pytest

from lhm.core import app_identity, singbox_profile, unit_paths
from lhm.core import singbox_authorization as auth
from lhm.core import singbox_service as service
from lhm.core import singbox_service_config as managed
from lhm.core import singbox_service_host as paths
from lhm.core import singbox_startup as startup
from lhm.core.mutations import mutation_mode
from lhm.core.runner import Runner
from lhm.core.singbox_reality import RealityKeypair, RealitySettings

_INVOCATION = "1" * 32
_START_LOG = "INFO[0000] sing-box started (0.01s)"


class Host:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.uid = os.geteuid() or 998
        self.gid = os.getegid() or 998
        self.calls: list[str] = []
        self.checks: list[tuple[list[str], dict[str, str], float]] = []
        self.live: dict[str, str] = {}
        self.journal = [_START_LOG]
        self.journal_visible_at = 0
        self.journal_invocation = _INVOCATION
        self.sample_count = 0
        self.change_sample = False
        self.listener_appears_at: int | None = None
        self.clock = 0.0
        self.check_exit = 0
        self.timeout = False
        self.during_check: Callable[[], None] | None = None
        for name in ("etc/systemd/system", "var/log", "usr/bin", "usr/local/libexec/lhm/sing-box"):
            (root / name).mkdir(parents=True)
        root.chmod(0o755)
        for directory in root.rglob("*"):
            directory.chmod(0o755)
        self.db("nsswitch.conf", "passwd: files\ngroup: files\nshadow: files\ngshadow: files\n")
        self.db("passwd", "root:x:0:0:root:/root:/bin/bash\n")
        self.db("group", "root:x:0:\n")
        self.db("shadow", "root:!:1:0:99999:7:::\n")
        self.db("gshadow", "root:!::\n")
        shutil.copyfile("/usr/bin/true", self.path(service.BINARY))
        self.path(service.BINARY).chmod(0o755)
        self.runner = Runner(exec_fn=self.command)

    def path(self, path: str | Path) -> Path:
        return self.root / Path(path).relative_to("/")

    def db(self, name: str, content: str, *, append: bool = False) -> None:
        path = self.path(f"/etc/{name}")
        with path.open("a" if append else "w") as f:
            f.write(content)
        path.chmod(0o600)

    def user(self, key: str | int) -> app_identity._User | None:
        entries = app_identity._users(self.path("/etc/passwd").read_text().splitlines())
        return next((row for row in entries if key in (row.name, row.uid)), None)

    def group(self, key: str | int) -> app_identity._Group | None:
        entries = app_identity._groups(self.path("/etc/group").read_text().splitlines())
        return next((row for row in entries if key in (row.name, row.gid)), None)

    def config(self, content: bytes = b'{"outbounds":[]}', *, canonical: bool = False) -> Path:
        logical = service.CONFIG if canonical else Path("/etc/operator.json")
        path = self.path(logical)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.parent.chmod(0o755)
        path.write_bytes(content)
        path.chmod(0o600)
        return logical

    def command(self, argv: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        assert timeout is not None
        if argv[0] == "/usr/bin/busctl":
            assert argv[-1] == "UnitPath"
            data = json.dumps({"type": "as", "data": ["/etc/systemd/system"]})
            return subprocess.CompletedProcess(argv, 0, data, "")
        command = argv[4]
        if command == "/usr/bin/journalctl":
            assert argv[-2:] == [
                f"_SYSTEMD_UNIT={service.UNIT}",
                f"_SYSTEMD_INVOCATION_ID={_INVOCATION}",
            ]
            if self.sample_count < self.journal_visible_at:
                return subprocess.CompletedProcess(argv, 0, "", "")
            rows = "".join(
                json.dumps(
                    {
                        "MESSAGE": text,
                        "PRIORITY": "6",
                        "_SYSTEMD_UNIT": service.UNIT,
                        "_SYSTEMD_INVOCATION_ID": self.journal_invocation,
                    }
                )
                + "\n"
                for text in self.journal
            )
            return subprocess.CompletedProcess(argv, 0, rows, "")
        if command == "/usr/bin/systemctl":
            assert "show" in argv and "--all" in argv and argv[-1] == service.UNIT
            present = self.path(service.UNIT_PATH).exists()
            props = {
                "Id": service.UNIT,
                "Names": service.UNIT,
                "LoadState": "loaded" if present else "not-found",
                "FragmentPath": str(service.UNIT_PATH) if present else "",
                "DropInPaths": "",
                "Transient": "no",
                "NeedDaemonReload": "no",
                "ActiveState": "inactive",
                "UnitFileState": "disabled" if present else "",
                "MainPID": "0",
                "SubState": "dead",
                "InvocationID": "",
                "ControlPID": "0",
                "Job": "0",
            }
            props.update(self.live)
            keys = next(arg.split("=", 1)[1] for arg in argv if arg.startswith("--property="))
            if keys.startswith("ActiveState,SubState,"):
                self.sample_count += 1
                if self.sample_count == self.listener_appears_at:
                    self.socket_table(20)
                if self.sample_count == 2 and self.change_sample:
                    props["InvocationID"] = "2" * 32
            output = "".join(f"{key}={props[key]}\n" for key in keys.split(","))
            return subprocess.CompletedProcess(argv, int(not present), output, "")
        if command == "/usr/bin/systemd-run":
            return self.native(argv, timeout)
        assert argv[-1] == service.USER
        self.calls.append(command)
        receipt = self.path("/etc/lhm/app-identities/sing-box.service")
        _, stage, uid, gid, token = receipt.read_text().split()
        assert (stage, uid, gid) == ("reserved", str(self.uid), str(self.gid))
        if command == "/usr/sbin/groupadd":
            assert argv[5:] == [
                "--system",
                "--gid",
                gid,
                "--password",
                f"!lhm-{token}",
                "--",
                service.USER,
            ]
            self.db("group", f"singbox:x:{gid}:\n", append=True)
            self.db("gshadow", f"singbox:!lhm-{token}::\n", append=True)
        elif command == "/usr/sbin/useradd":
            assert argv[5:] == [
                "--system",
                "--uid",
                uid,
                "--gid",
                gid,
                "--no-user-group",
                "--no-create-home",
                "--home-dir",
                "/nonexistent",
                "--shell",
                "/usr/sbin/nologin",
                "--password",
                "!",
                "--comment",
                f"lhm-{token}",
                "--",
                service.USER,
            ]
            self.db(
                "passwd",
                f"singbox:x:{uid}:{gid}:lhm-{token}:/nonexistent:/usr/sbin/nologin\n",
                append=True,
            )
            self.db("shadow", "singbox:!:1:0:99999:7:::\n", append=True)
        else:
            pytest.fail("unexpected host command")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def native(self, argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        end = argv.index("--")
        executable = argv[-4]
        assert self.path(executable).stat().st_mode & 0o777 == 0o755
        assert argv[end + 1 : -1] == [executable, "check", "--config"]
        config_path = Path(argv[-1])
        assert config_path in {service.CONFIG, paths.CONFIG_STAGE / service.CONFIG.name}
        props = dict(
            arg.removeprefix("--property=").split("=", 1)
            for arg in argv[5:end]
            if arg.startswith("--property=")
        )
        self.checks.append((argv, props, timeout))
        if props.keys() & {"JobTimeoutSec", "JobTimeoutUSec"}:
            return subprocess.CompletedProcess(argv, 1, "", "Cannot set property JobTimeoutUSec")
        config = json.loads(self.path(config_path).read_bytes())
        if self.during_check is not None:
            self.during_check()
        asset = config.get("fixture_asset", "")
        denied = (
            (asset.startswith(("/home/", "/root/", "/run/user/")) and props["ProtectHome"] == "yes")
            or (asset.startswith(("/tmp/", "/var/tmp/")) and props["PrivateTmp"] == "yes")
            or (asset.startswith("/dev/") and props["PrivateDevices"] == "yes")
        )
        status = 124 if self.timeout else (self.check_exit or int(denied))
        return subprocess.CompletedProcess(argv, status, "fixture-secret", "fixture-secret")

    def preflight(self, config: Path | None = None) -> service.ServicePlan:
        return service.preflight(self.runner, config=config, root=self.root)

    def provision(
        self, plan: service.ServicePlan, *, confirmed: bool = True, binary: Path = service.BINARY
    ) -> None:
        service.provision(self.runner, plan, root=self.root, confirmed=confirmed, binary=binary)

    def running(
        self, *, uid: int | None = None, socket_inode: int = 20, groups: str | None = None
    ) -> None:
        self.live.update(
            ActiveState="active", SubState="running", MainPID="123", InvocationID=_INVOCATION
        )
        proc = self.path("/proc/123")
        (proc / "fd").mkdir(parents=True)
        (proc / "net").mkdir()
        (proc / "root").symlink_to(self.root, target_is_directory=True)
        (proc / "exe").symlink_to(self.path(service.BINARY))
        (proc / "stat").write_text("123 (sing-box) S " + ("0 " * 18) + "1234\n")
        uid = self.uid if uid is None else uid
        rows = {
            "Pid": "123",
            "Tgid": "123",
            "Uid": " ".join([str(uid)] * 4),
            "Gid": " ".join([str(self.gid)] * 4),
            "Groups": str(self.gid) if groups is None else groups,
            "Umask": "0027",
            "NoNewPrivs": "1",
            **dict.fromkeys(("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"), "0" * 16),
        }
        (proc / "status").write_text("".join(f"{key}:\t{value}\n" for key, value in rows.items()))
        (proc / "fd/8").symlink_to("socket:[20]")
        self.socket_table(socket_inode)

    def socket_table(self, inode: int) -> None:
        self.path("/proc/123/net/tcp").write_text(
            "  sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid inode\n"
            f"  0: 0100007F:1F90 00000000:0000 0A 0:0 00:0 0 0 0 {inode}\n"
        )

    def tick(self, seconds: float) -> None:
        self.clock += seconds


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Host:
    host = Host(tmp_path)
    monkeypatch.setattr(app_identity, "_ROOT_UID", os.geteuid())
    for module in (unit_paths, paths):
        monkeypatch.setattr(module, "ROOT_UID", os.geteuid())
    monkeypatch.setattr(paths, "ROOT_GID", os.getegid())
    monkeypatch.setattr(app_identity, "_SYSTEM_IDS", tuple(sorted({host.uid, host.gid})))
    monkeypatch.setattr(app_identity, "_effective_user", host.user)
    monkeypatch.setattr(app_identity, "_effective_group", host.group)
    monkeypatch.setattr(app_identity, "_effective_gids", lambda _name, primary: (primary,))
    # Pytest's scratch directory may be tmpfs. Exercise actual O_TMPFILE/link
    # there, but simulate a persistent host unless a test targets the policy.
    filesystem_type = paths.filesystem_type

    def fake_host_filesystem(fd: int) -> int:
        kind = filesystem_type(fd)
        return 0xEF53 if kind == 0x01021994 else kind

    monkeypatch.setattr(paths, "filesystem_type", fake_host_filesystem)
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_k: pytest.fail("unexpected process"))
    monkeypatch.setattr(startup, "monotonic", lambda: host.clock)
    monkeypatch.setattr(startup, "sleep", host.tick)
    return host


@pytest.mark.parametrize("level", ["/", "/etc", "/etc/lhm"])
@pytest.mark.parametrize("unsafe", ["special", "writable", "private", "acl"])
def test_service_traversal_checks_every_level(
    host: Host, monkeypatch: pytest.MonkeyPatch, level: str, unsafe: str
) -> None:
    target = host.path("/etc/lhm")
    target.mkdir(mode=0o755)
    parent = host.path(level)
    if unsafe == "acl":
        getxattr = os.getxattr

        def acl(fd: int, name: str) -> bytes:
            if name == "system.posix_acl_default" and os.path.samestat(os.fstat(fd), parent.stat()):
                return b"acl"
            return getxattr(fd, name)

        monkeypatch.setattr(os, "getxattr", acl)
    else:
        parent.chmod({"special": 0o2755, "writable": 0o775, "private": 0o750}[unsafe])
    with pytest.raises(service.ServiceError, match="untrusted directory|POSIX ACL"):
        with paths.directory(host.root, Path("/etc/lhm"), public=True):
            pytest.fail("untrusted directory accepted")


@pytest.mark.parametrize("canonical", [False, True])
def test_provision_and_verify_without_replacing_operator_config(
    host: Host, canonical: bool
) -> None:
    config = host.config(b'{"outbounds":[],"fixture":"fixture-secret"}', canonical=canonical)
    original = host.path(config).stat()
    plan = host.preflight(None if canonical else config)
    assert plan.create_account and plan.create_unit and plan.create_config is not canonical
    assert "fixture-secret" not in repr(plan)
    assert not host.calls and not host.checks
    assert not host.path("/etc/lhm").exists()

    host.provision(plan)
    settings = host.path(service.CONFIG)
    assert settings.read_bytes() == host.path(config).read_bytes()
    assert settings.stat().st_gid == settings.parent.stat().st_gid == host.gid
    assert stat.S_IMODE(settings.stat().st_mode) == 0o640
    assert stat.S_IMODE(settings.parent.stat().st_mode) == 0o750
    assert os.path.samestat(original, host.path(config).stat())
    assert not host.path("/etc/lhm/app-identities/singbox.service").exists()
    assert host.calls == ["/usr/sbin/groupadd", "/usr/sbin/useradd"]

    rendered = host.path(service.UNIT_PATH).read_text()
    for directive in (
        "User=singbox",
        "Group=singbox",
        f"ExecStart={service.BINARY} run --config {service.CONFIG}",
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "ProtectHome=yes",
        "ProtectSystem=strict",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "UMask=0027",
        "StandardOutput=journal",
        "StandardError=journal",
    ):
        assert directive in rendered.splitlines()
    assert "ReadWritePaths=" not in rendered and "fixture-secret" not in rendered
    assert not host.path(service.LOG_DIR).exists()
    argv, options, timeout = host.checks[0]
    assert {"--wait", "--collect", "--quiet", "--service-type=exec"} <= set(argv)
    assert timeout == 22
    assert options["TimeoutStartSec"] == "5s" and options["RuntimeMaxSec"] == "10s"
    assert not options.keys() & {"JobTimeoutSec", "JobTimeoutUSec"}
    assert options["TimeoutStopSec"] == "2s" and options["KillMode"] == "control-group"
    assert (options["User"], options["Group"]) == (service.USER, service.USER)
    for key in ("CapabilityBoundingSet", "AmbientCapabilities", "SupplementaryGroups"):
        assert options[key] == ""
    assert (
        options["StandardOutput"] == options["StandardError"] == options["StandardInput"] == "null"
    )
    for key in (
        "PrivateTmp",
        "PrivateDevices",
        "ProtectHome",
        "ProtectSystem",
        "UMask",
        "NoNewPrivileges",
        "WorkingDirectory",
    ):
        assert f"{key}={options[key]}" in rendered.splitlines()
    assert all("fixture-secret" not in item.stdout + item.stderr for item in host.runner.history)
    service.verify(host.runner, root=host.root)
    assert len(host.checks) == 2
    current = host.preflight()
    assert not current.create_account and not current.create_unit and not current.create_config


def test_file_logging_has_exact_write_path_modes_and_refuses_hardlink(host: Host) -> None:
    log = service.LOG_DIR / "daemon.log"
    path = host.config(json.dumps({"log": {"output": str(log)}}).encode())
    host.provision(host.preflight(path))
    assert f"ReadWritePaths={log}\n" in host.path(service.UNIT_PATH).read_text()
    assert host.checks[0][1]["ReadWritePaths"] == str(log)
    local = host.path(log)
    assert (local.stat().st_uid, local.stat().st_gid) == (host.uid, host.gid)
    assert stat.S_IMODE(local.stat().st_mode) == 0o640
    assert stat.S_IMODE(local.parent.stat().st_mode) == 0o750
    os.link(local, local.with_suffix(".alias"))
    with pytest.raises(service.ServiceError, match="links"):
        service.verify(host.runner, root=host.root)


@pytest.mark.parametrize(
    "config",
    [
        b"[]",
        b'{"log":[]}',
        b'{"log":{"output":"/var/log/sing-box/sub/file"}}',
        b'{"log":{"output":"/var/log/sing-box/../other"}}',
        b'{"log":{"output":"/var/log/sing-box/a\\nCapabilityBoundingSet=CAP_SYS_ADMIN"}}',
        b'{"log":{"output":"/dev/stderr"}}',
        b'{"log":{"output":"file.log"}}',
        b'{"Log":{"output":"/tmp/file"}}',
        b'{"log":{"Output":"/tmp/file"}}',
        b'{"log":{"output":"","output":"/tmp/file"}}',
        b'{"outbounds":[{"includes":["fixture-secret"]}]}',
        b'{"fixture-secret":',
    ],
)
def test_reject_unsafe_config_without_secret_diagnostics(host: Host, config: bytes) -> None:
    source = host.config(config)
    with pytest.raises(service.ServiceError) as error:
        host.preflight(source)
    assert "fixture-secret" not in str(error.value)
    assert not host.calls and not host.checks


@pytest.mark.parametrize("link", ["symlink", "hardlink"])
def test_reject_config_links(host: Host, link: str) -> None:
    source = host.config()
    canonical = host.path(service.CONFIG)
    canonical.parent.mkdir(mode=0o755)
    if link == "symlink":
        canonical.symlink_to(host.path(source))
    else:
        os.link(host.path(source), canonical)
    with pytest.raises(service.ServiceError, match="link"):
        host.preflight()


@pytest.mark.parametrize(
    "foreign",
    ["account", "unit", "mask", "alias", "vendor", "direct", "prefix", "type", "live"],
)
def test_refuses_foreign_state(host: Host, foreign: str) -> None:
    source = host.config()
    unit = host.path(service.UNIT_PATH)
    if foreign == "account":
        host.db("passwd", f"singbox:x:{host.uid}:{host.gid}::/:/usr/sbin/nologin\n", append=True)
    elif foreign == "unit":
        unit.write_bytes(paths.render_unit(None))
        unit.chmod(0o644)
    elif foreign == "mask":
        unit.symlink_to("/dev/null")
    elif foreign == "alias":
        unit.with_name("other.service").symlink_to(unit.name)
    elif foreign == "vendor":
        vendor = host.path("/usr/lib/systemd/system/sing-box.service")
        vendor.parent.mkdir(parents=True)
        for parent in (vendor.parent, *vendor.parent.parents):
            if parent == host.root:
                break
            parent.chmod(0o755)
        vendor.touch()
    elif foreign in {"direct", "prefix", "type"}:
        dropin = {"direct": "sing-box.service.d", "prefix": "sing-.service.d", "type": "service.d"}[
            foreign
        ]
        folder = unit.parent / dropin
        folder.mkdir(mode=0o755)
        (folder / "override.conf").touch()
    else:
        host.live["Names"] = "sing-box.service another.service"
    with pytest.raises(service.ServiceError):
        host.preflight(source)
    assert not host.calls and not host.checks


@pytest.mark.parametrize("timeout", [False, True])
def test_native_failure_is_bounded_private_and_precedes_unit_publication(
    host: Host, timeout: bool
) -> None:
    source = host.config()
    host.check_exit = 1
    host.timeout = timeout
    with pytest.raises(service.ServiceError, match="configuration") as error:
        host.provision(host.preflight(source))
    assert "fixture-secret" not in str(error.value)
    assert len(host.checks) == 1
    assert host.checks[0][0][-5:] == [
        "--",
        str(service.BINARY),
        "check",
        "--config",
        str(service.CONFIG),
    ]
    assert not host.path(service.UNIT_PATH).exists()


def test_refuses_foreign_effective_groups_before_pid1_launch(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = host.config()
    plan = host.preflight(source)
    # Prove drift can be caught even after the initial full identity checks:
    # the helper's unit-lookup command is the last boundary before submission.
    lookup = paths._lookups

    def add_foreign_group_for_helper(runner: Runner, root: Path) -> tuple[PurePosixPath, ...]:
        paths = lookup(runner, root)
        if host.path(service.CONFIG).exists():
            monkeypatch.setattr(app_identity, "_effective_gids", lambda _name, gid: (gid, 0))
        return paths

    monkeypatch.setattr(paths, "_lookups", add_foreign_group_for_helper)
    with pytest.raises(service.ServiceError, match="supplementary groups changed"):
        host.provision(plan)
    assert not host.checks
    assert not host.path(service.UNIT_PATH).exists()


def test_config_conflict_race_and_mutation_guard(host: Host) -> None:
    source = host.config()
    plan = host.preflight(source)
    with pytest.raises(service.ServiceError, match="confirmed"):
        host.provision(plan, confirmed=False)
    with mutation_mode(dry_run=True), pytest.raises(service.ServiceError, match="non-dry-run"):
        host.provision(plan)

    host.config(b'{"outbounds":[{"type":"direct"}]}')
    with pytest.raises(service.ServiceError, match="changed"):
        host.provision(plan)
    host.config(canonical=True)
    with pytest.raises(service.ServiceError, match="overwrite"):
        host.preflight(source)
    assert not host.calls and not host.checks


@pytest.fixture
def config_target(host: Host) -> tuple[Path, app_identity.Proof]:
    target = host.path(service.CONFIG)
    target.parent.mkdir(mode=0o750)
    return target, app_identity.Proof(os.geteuid(), os.getegid(), "fixture", "account")


def test_config_interruption_before_link_leaves_no_named_file(
    host: Host,
    config_target: tuple[Path, app_identity.Proof],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    target, proof = config_target
    data = b'{"fixture":"fixture-secret"}'
    fsync = os.fsync
    synced: list[int] = []

    def record_fsync(fd: int) -> None:
        fsync(fd)
        synced.append(os.fstat(fd).st_ino)

    def interrupt(src: str, dst: str, **options: object) -> None:
        info = os.fstat(int(src))
        assert synced == [info.st_ino]
        assert info.st_nlink == 0 and info.st_size == len(data)
        assert stat.S_IMODE(info.st_mode) == 0o640
        assert (info.st_uid, info.st_gid) == (os.geteuid(), proof.gid)
        assert not list(target.parent.iterdir())
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "fsync", record_fsync)
    monkeypatch.setattr(os, "link", interrupt)
    with pytest.raises(KeyboardInterrupt):
        managed.canonical(host.root, proof, data, apply=True)
    assert not list(target.parent.iterdir())
    assert not host.calls and not host.checks
    assert "fixture-secret" not in "".join(capsys.readouterr()) + caplog.text


@pytest.mark.parametrize("symlink", [False, True])
def test_config_link_race_refuses_existing_entry(
    host: Host,
    config_target: tuple[Path, app_identity.Proof],
    monkeypatch: pytest.MonkeyPatch,
    symlink: bool,
) -> None:
    target, proof = config_target
    link = os.link

    def race(
        src: str, dst: str, *, src_dir_fd: int, dst_dir_fd: int, follow_symlinks: bool
    ) -> None:
        if symlink:
            target.symlink_to("missing")
        else:
            target.write_bytes(b"operator config")
        link(
            src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd, follow_symlinks=follow_symlinks
        )

    monkeypatch.setattr(os, "link", race)
    with pytest.raises(FileExistsError) as error:
        managed.canonical(host.root, proof, b'{"fixture":"fixture-secret"}', apply=True)
    assert error.value.errno == errno.EEXIST
    assert list(target.parent.iterdir()) == [target]
    if symlink:
        assert target.readlink() == Path("missing")
    else:
        assert target.read_bytes() == b"operator config"
    assert not host.calls and not host.checks


@pytest.mark.parametrize("known_filesystem", [True, False])
def test_config_refuses_unsupported_filesystem_without_opening_a_writer(
    host: Host,
    config_target: tuple[Path, app_identity.Proof],
    monkeypatch: pytest.MonkeyPatch,
    known_filesystem: bool,
) -> None:
    target, proof = config_target
    open_file = os.open

    def open_unsupported(
        path: str | Path, flags: int, mode: int = 0o777, *, dir_fd: int | None = None
    ) -> int:
        if flags & os.O_TMPFILE == os.O_TMPFILE:
            assert known_filesystem
            raise OSError(errno.EOPNOTSUPP, "fixture unsupported")
        assert not flags & (os.O_WRONLY | os.O_RDWR)
        return open_file(path, flags, mode, dir_fd=dir_fd)

    if not known_filesystem:
        monkeypatch.setattr(paths, "filesystem_type", lambda _fd: 0x65735546)  # FUSE
    monkeypatch.setattr(os, "open", open_unsupported)
    message = "anonymous" if known_filesystem else "persistent"
    with pytest.raises(service.ServiceError, match=message):
        managed.canonical(host.root, proof, b'{"fixture":"fixture-secret"}', apply=True)
    assert not list(target.parent.iterdir())
    assert not host.calls and not host.checks


@pytest.mark.parametrize("mount", ["etc", "directory", "file"])
def test_preflight_refuses_tmpfs_canonical_config(
    host: Host, monkeypatch: pytest.MonkeyPatch, mount: str
) -> None:
    target = host.path(service.CONFIG)
    source = host.config(canonical=mount != "etc")
    volatile = {"etc": target.parent.parent, "directory": target.parent, "file": target}[mount]
    filesystem_type = paths.filesystem_type

    def mock_filesystem_type(fd: int) -> int:
        if os.path.samestat(os.fstat(fd), volatile.stat()):
            return 0x01021994  # tmpfs; the file case models a file bind mount.
        return filesystem_type(fd)

    monkeypatch.setattr(paths, "filesystem_type", mock_filesystem_type)
    with pytest.raises(service.ServiceError, match="persistent"):
        host.preflight(source)
    assert target.exists() == (mount != "etc")
    assert not host.path("/etc/lhm").exists()
    assert not host.calls and not host.checks


def test_preflight_allows_tmpfs_config_source(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    source = host.config()
    info = host.path(source).stat()
    filesystem_type = paths.filesystem_type

    def mock_filesystem_type(fd: int) -> int:
        return 0x01021994 if os.path.samestat(os.fstat(fd), info) else filesystem_type(fd)

    monkeypatch.setattr(paths, "filesystem_type", mock_filesystem_type)
    assert host.preflight(source).create_config


@pytest.mark.parametrize("mode", [0o604, 0o640, 0o644])
def test_explicit_config_requires_root_only_access(host: Host, mode: int) -> None:
    source = host.config()
    host.path(source).chmod(mode)
    with pytest.raises(service.ServiceError, match="without group or other access"):
        host.preflight(source)


@pytest.mark.parametrize("explicit", [False, True])
def test_unmanaged_readable_canonical_config_is_not_adopted(host: Host, explicit: bool) -> None:
    canonical = host.config(canonical=True)
    host.path(canonical).chmod(0o640)
    with pytest.raises(service.ServiceError, match="without group or other access"):
        host.preflight(canonical if explicit else None)
    assert not host.calls and not host.checks


def test_explicit_repeat_accepts_only_the_managed_target_not_a_readable_source(host: Host) -> None:
    source = host.config()
    host.provision(host.preflight(source))
    plan = host.preflight(service.CONFIG)
    assert not plan.create_unit and not plan.create_config
    host.path(source).chmod(0o640)
    with pytest.raises(service.ServiceError, match="without group or other access"):
        host.preflight(source)
    host.path(service.UNIT_PATH).unlink()
    with pytest.raises(service.ServiceError, match="without group or other access"):
        host.preflight(service.CONFIG)
    assert host.preflight().create_unit  # Deliberately retained on uninstall.


@pytest.mark.parametrize("location", ["source", "config-directory", "log-directory", "binary"])
def test_refuses_protected_extended_or_default_acl(host: Host, location: str) -> None:
    log = service.LOG_DIR / "daemon.log"
    source = host.config(json.dumps({"log": {"output": str(log)}}).encode())
    if location == "source":
        path = host.path(source)
        kind = "access"
    elif location == "binary":
        path = host.path(service.BINARY).parent
        kind = "default"
    else:
        path = host.path(service.CONFIG if location == "config-directory" else log).parent
        path.mkdir(mode=0o755)
        kind = "default"
    # The named user must be mapped even in a single-UID user namespace.
    undefined = 0xFFFFFFFF
    entries = [
        (1, 7, undefined),
        (2, 4, os.geteuid()),
        (4, 0, undefined),
        (16, 4, undefined),
        (32, 0, undefined),
    ]
    acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)
    attribute = f"system.posix_acl_{kind}"
    os.setxattr(path, attribute, acl)
    assert os.getxattr(path, attribute) == acl
    with pytest.raises(service.ServiceError, match="POSIX ACL"):
        plan = host.preflight(source)
        host.provision(plan)
    assert not host.calls and not host.checks


@pytest.mark.parametrize(
    "asset", ["/root/key", "/home/admin/key", "/tmp/key", "/var/tmp/key", "/dev/net/tun"]
)
def test_sandbox_restricted_assets_cannot_pass_native_check(host: Host, asset: str) -> None:
    path = host.path(asset)
    path.parent.mkdir(parents=True)
    path.write_text("fixture-secret")
    source = host.config(json.dumps({"fixture_asset": asset}).encode())
    with pytest.raises(service.ServiceError, match="sandboxed.*configuration"):
        host.provision(host.preflight(source))
    assert len(host.checks) == 1
    assert not host.path(service.UNIT_PATH).exists()


def test_transient_check_refuses_foreign_unit_override(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    nonce = UUID(int=1)
    monkeypatch.setattr(paths, "uuid4", lambda: nonce)
    foreign = host.path(service.UNIT_PATH).with_name(f"lhmsingboxcheck{nonce.hex}.service")
    foreign.touch()
    with pytest.raises(service.ServiceError, match="safely provision"):
        host.provision(host.preflight(host.config()))
    assert not host.checks
    assert foreign.is_file()


def test_rename_and_create_rotation_requires_restart_to_remount_log(host: Host) -> None:
    log = service.LOG_DIR / "daemon.log"
    source = host.config(json.dumps({"log": {"output": str(log)}}).encode())
    host.provision(host.preflight(source))
    namespace = host.root / "fake-namespace"
    old = namespace / log.relative_to("/")
    old.parent.mkdir(parents=True)
    current = host.path(log)
    current.rename(old)
    current.touch(mode=0o640)
    task_root = host.path("/proc/123/root")
    task_root.parent.mkdir(parents=True)
    task_root.symlink_to(namespace, target_is_directory=True)
    host.live.update(ActiveState="active", MainPID="123")
    with pytest.raises(service.ServiceError, match="restart the service after rotation"):
        service.verify(host.runner, root=host.root)
    assert len(host.checks) == 1
    # Simulate a fresh namespace after the operator restarts the unit.
    task_root.unlink()
    task_root.symlink_to(host.root, target_is_directory=True)
    service.verify(host.runner, root=host.root)
    assert len(host.checks) == 2


def test_never_widens_config_directory_with_unrelated_files(host: Host) -> None:
    config = host.path(host.config(canonical=True))
    config.parent.chmod(0o700)
    unrelated = config.parent / "admin-private"
    unrelated.write_text("fixture-secret")
    unrelated.chmod(0o644)
    with pytest.raises(service.ServiceError, match="unexpected entries"):
        host.preflight()
    assert config.parent.stat().st_mode & 0o777 == 0o700
    assert unrelated.read_text() == "fixture-secret"
    assert not host.calls and not host.checks


def test_install_and_update_check_explicit_candidate_before_switch(host: Host) -> None:
    candidate = Path("/opt/lhm-staging/sing-box")
    executable = host.path(candidate)
    executable.parent.mkdir(parents=True)
    for directory in (executable.parent, executable.parent.parent):
        directory.chmod(0o755)
    fixed = host.path(service.BINARY)
    shutil.copyfile(fixed, executable)
    executable.chmod(0o755)
    fixed.unlink()
    plan = host.preflight(host.config())
    executable.parent.chmod(0o700)
    with pytest.raises(service.ServiceError, match="untrusted directory"):
        host.provision(plan, binary=candidate)
    assert not host.calls and not host.checks
    executable.parent.chmod(0o755)
    host.provision(plan, binary=candidate)
    assert host.checks[-1][0][-4] == str(candidate)
    assert not fixed.exists()

    fixed.write_bytes(b"pretend the original remains installed")
    service.verify(host.runner, binary=candidate, root=host.root)
    assert host.checks[-1][0][-4] == str(candidate)
    assert fixed.read_bytes() == b"pretend the original remains installed"


@pytest.mark.parametrize(
    "outcome", ["good", "uid", "exe", "socket", "invocation", "error", "absent"]
)
def test_startup_requires_stable_process_owned_socket_and_error_free_completion(
    host: Host, outcome: str
) -> None:
    source = host.config(b'{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":8080}]}')
    host.provision(host.preflight(source))
    host.running(
        uid=0 if outcome == "uid" else None, socket_inode=21 if outcome == "socket" else 20
    )
    if outcome == "exe":
        exe = host.path("/proc/123/exe")
        exe.unlink()
        exe.symlink_to(host.path(service.CONFIG))
    elif outcome == "invocation":
        host.change_sample = True
    elif outcome == "error":
        host.journal.append("ERROR[0000] fixture-secret")
    elif outcome == "absent":
        host.journal.clear()
    if outcome == "good":
        assert (
            service.verify_ready(host.runner, invocation_id=_INVOCATION, root=host.root)
            == _INVOCATION
        )
        assert host.sample_count == 4
    else:
        with pytest.raises(service.ServiceError) as error:
            service.verify_ready(host.runner, invocation_id=_INVOCATION, root=host.root)
        assert "fixture-secret" not in str(error.value)


@pytest.mark.parametrize("scoped_error", [False, True])
def test_stale_file_started_does_not_prove_readiness_or_mask_new_error(
    host: Host, scoped_error: bool
) -> None:
    log = str(service.LOG_DIR / "daemon.log")
    # A supported listener would be sufficient in file mode except for a known error.
    inbounds = (
        [{"type": "mixed", "listen": "127.0.0.1", "listen_port": 8080}] if scoped_error else []
    )
    source = host.config(json.dumps({"log": {"output": log}, "inbounds": inbounds}).encode())
    host.provision(host.preflight(source))
    host.path(log).write_text(_START_LOG + "\n")
    checkpoint = service.readiness_checkpoint(host.runner, root=host.root)
    with host.path(log).open("a") as stream:
        stream.write(_START_LOG + "\n")  # An unattributable marker after the checkpoint.
    host.running()
    host.journal = ["ERROR[0000] fixture-secret"] if scoped_error else []
    expected = "error during startup" if scoped_error else "no invocation-scoped completion"
    with pytest.raises(service.ServiceError, match=expected) as error:
        service.verify_ready(host.runner, checkpoint=checkpoint, root=host.root)
    assert "fixture-secret" not in str(error.value)


def test_file_logging_uses_owned_listener_and_never_reads_unscoped_file_errors(host: Host) -> None:
    log = str(service.LOG_DIR / "daemon.log")
    inbounds = [{"type": "mixed", "listen": "127.0.0.1", "listen_port": 8080}]
    source = host.config(json.dumps({"log": {"output": log}, "inbounds": inbounds}).encode())
    host.provision(host.preflight(source))
    checkpoint = service.readiness_checkpoint(host.runner, root=host.root)
    with host.path(log).open("a") as stream:
        stream.write("ERROR[0021] previous invocation shutdown\n")
    host.running()
    host.journal.clear()
    assert service.verify_ready(host.runner, checkpoint=checkpoint, root=host.root) == _INVOCATION


@pytest.mark.parametrize("listener_at,marker_at", [(3, 6), (6, 3)])
def test_readiness_waits_for_both_delayed_listener_and_scoped_marker(
    host: Host, listener_at: int, marker_at: int
) -> None:
    source = host.config(b'{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":8080}]}')
    host.provision(host.preflight(source))
    host.running(socket_inode=21)
    host.listener_appears_at = listener_at
    host.journal_visible_at = marker_at
    assert (
        service.verify_ready(host.runner, invocation_id=_INVOCATION, root=host.root) == _INVOCATION
    )
    assert host.sample_count == 7
    assert startup._READY_GRACE < host.clock < startup._READY_TIMEOUT


def test_journal_completion_requires_matching_trusted_invocation_metadata(host: Host) -> None:
    host.provision(host.preflight(host.config()))
    host.running()
    host.journal_invocation = "2" * 32
    with pytest.raises(service.ServiceError, match="journal attribution"):
        service.verify_ready(host.runner, invocation_id=_INVOCATION, root=host.root)


@pytest.mark.parametrize(
    ("fault", "message"),
    [
        ("syntax", "malformed sing-box startup journal JSON"),
        ("nonfinite", "malformed sing-box startup journal JSON"),
        ("array", "journal attribution"),
        ("message", "journal attribution"),
        ("priority", "journal priority"),
    ],
)
def test_startup_journal_rejects_invalid_rows_after_valid_marker(fault: str, message: str) -> None:
    marker = {
        "MESSAGE": _START_LOG,
        "PRIORITY": "6",
        "_SYSTEMD_UNIT": service.UNIT,
        "_SYSTEMD_INVOCATION_ID": _INVOCATION,
    }
    secret = "fixture-secret"
    invalid = {
        "syntax": '{"MESSAGE":"' + secret,
        "nonfinite": json.dumps({**marker, secret: float("nan")}),
        "array": json.dumps([secret]),
        "message": json.dumps({**marker, "MESSAGE": [secret]}),
        "priority": json.dumps({**marker, "PRIORITY": secret}),
    }[fault]

    def journal(argv: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        assert "/usr/bin/journalctl" in argv and timeout is not None
        return subprocess.CompletedProcess(argv, 0, f"{json.dumps(marker)}\n{invalid}\n", secret)

    runner = Runner(exec_fn=journal)
    with pytest.raises(service.ServiceError, match=message) as error:
        startup._startup_journal(runner, _INVOCATION, startup.monotonic() + 5)
    assert secret not in "".join(traceback.format_exception(error.value))
    assert not runner.history


@pytest.mark.parametrize("appears", [True, False])
def test_listener_retry_keeps_same_process_and_stops_at_monotonic_deadline(
    host: Host, appears: bool
) -> None:
    source = host.config(b'{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":8080}]}')
    host.provision(host.preflight(source))
    host.running(socket_inode=21, groups="")
    host.listener_appears_at = 4 if appears else None
    if appears:
        assert service.verify_ready(host.runner, invocation_id=_INVOCATION, root=host.root) == (
            _INVOCATION
        )
        assert host.sample_count == 5 and host.clock > startup._READY_GRACE
    else:
        with pytest.raises(service.ServiceError, match="readiness deadline expired"):
            service.verify_ready(host.runner, invocation_id=_INVOCATION, root=host.root)
        assert host.clock == startup._READY_TIMEOUT


def test_listener_retry_stops_immediately_if_invocation_changes(host: Host) -> None:
    source = host.config(b'{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":8080}]}')
    host.provision(host.preflight(source))
    host.running(socket_inode=21)
    host.change_sample = True
    with pytest.raises(service.ServiceError, match="invocation or process changed"):
        service.verify_ready(host.runner, invocation_id=_INVOCATION, root=host.root)
    assert host.sample_count == 2 and host.clock == startup._READY_INTERVAL


@pytest.mark.parametrize("missing", [False, True])
def test_readiness_rejects_foreign_or_missing_supplementary_group_evidence(
    host: Host, missing: bool
) -> None:
    host.provision(host.preflight(host.config()))
    host.running(groups=f"{host.gid} 0")
    if missing:
        status = host.path("/proc/123/status")
        status.write_text(
            "\n".join(
                line for line in status.read_text().splitlines() if not line.startswith("Groups:")
            )
            + "\n"
        )
    with pytest.raises(service.ServiceError, match="supplementary groups"):
        service.verify_ready(host.runner, invocation_id=_INVOCATION, root=host.root)
    assert host.sample_count == 1


@pytest.mark.parametrize(
    "data",
    [
        b'{"inbounds":[{"type":"tuic","listen":"127.0.0.1","listen_port":8080}]}',
        b'{"inbounds":[{"type":"mixed","listen":"localhost","listen_port":8080}]}',
        b'{"experimental":{"clash_api":{"external_controller":"0.0.0.0:9090"}}}',
    ],
)
def test_refuses_unsupported_listener_proof_before_provisioning(host: Host, data: bytes) -> None:
    with pytest.raises(service.ServiceError, match="listener proof"):
        host.preflight(host.config(data))
    assert not host.calls and not host.checks


def _reality(ws: bytes, ip: str = "1.1.1.1") -> bytes:
    return singbox_profile.add_reality(
        ws,
        RealitySettings("proxy.example.dev:8443", "cert.example.dev", "target.example.dev:443"),
        ip,
        RealityKeypair("B" * 42 + "A", "C" * 42 + "A"),
    )


@pytest.fixture
def managed_ws(host: Host) -> service.ConfigSnapshot:
    host.provision(host.preflight(host.config(singbox_profile.generate_config())))
    return service.config_snapshot(host.runner, root=host.root)


def test_replace_config_checks_alternate_path_and_can_restore(
    host: Host, managed_ws: service.ConfigSnapshot
) -> None:
    canonical = host.path(service.CONFIG)
    new = _reality(managed_ws.data)

    def still_old() -> None:
        candidate = host.path(paths.CONFIG_STAGE / service.CONFIG.name)
        assert candidate.read_bytes() == new and canonical.read_bytes() == managed_ws.data
        assert stat.S_IMODE(candidate.stat().st_mode) == 0o640
        assert (candidate.stat().st_uid, candidate.stat().st_gid) == (os.geteuid(), host.gid)

    host.during_check = still_old
    replaced = service.replace_config(
        host.runner, managed_ws, new, confirmed=True, allow_reality=True, root=host.root
    )
    assert host.checks[-1][0][-4:] == [
        str(service.BINARY),
        "check",
        "--config",
        str(paths.CONFIG_STAGE / service.CONFIG.name),
    ]
    assert host.checks[-1][1] == host.checks[0][1]
    assert only_canonical(host).read_bytes() == replaced.data == new
    assert replaced._file[:2] != managed_ws._file[:2]
    assert service.config_snapshot(host.runner, allow_reality=True, root=host.root) == replaced
    host.during_check = None
    restored = service.replace_config(
        host.runner, replaced, managed_ws.data, confirmed=True, allow_reality=True, root=host.root
    )
    assert only_canonical(host).read_bytes() == restored.data == managed_ws.data


def only_canonical(host: Host) -> Path:
    canonical = host.path(service.CONFIG)
    assert list(canonical.parent.iterdir()) == [canonical]
    return canonical


@pytest.mark.parametrize("drift", ["none", "same-inode", "swapped-inode"])
def test_replace_config_checks_intended_bytes_and_inode_before_first_snapshot(
    host: Host, managed_ws: service.ConfigSnapshot, monkeypatch: pytest.MonkeyPatch, drift: str
) -> None:
    intended = _reality(managed_ws.data)
    canonical = host.path(service.CONFIG)
    stage = host.path(paths.CONFIG_STAGE / service.CONFIG.name)
    original = canonical.stat()
    publish = managed._publish_config

    def publish_then_drift(parent: int, data: bytes, gid: int) -> tuple[int, int]:
        linked = publish(parent, data, gid)
        if drift == "same-inode":
            stage.write_bytes(managed_ws.data)
        elif drift == "swapped-inode":
            substitute = stage.with_suffix(".substitute")
            substitute.write_bytes(intended)
            substitute.chmod(0o640)
            os.chown(substitute, os.geteuid(), host.gid)
            os.replace(substitute, stage)
        return linked

    monkeypatch.setattr(managed, "_publish_config", publish_then_drift)

    def replace() -> service.ConfigSnapshot:
        return service.replace_config(
            host.runner, managed_ws, intended, confirmed=True, allow_reality=True, root=host.root
        )

    if drift == "none":
        assert replace().data == only_canonical(host).read_bytes() == intended
        assert len(host.checks) == 2
    else:
        with pytest.raises(service.ServiceError):
            replace()
        assert len(host.checks) == 1
        assert os.path.samestat(original, canonical.stat())
        assert canonical.read_bytes() == managed_ws.data


@pytest.mark.parametrize("fault", ["native", "canonical-inode", "staged-bytes", "unconfirmed"])
def test_replace_config_refuses_unresolved_evidence_without_publishing(
    host: Host, managed_ws: service.ConfigSnapshot, fault: str
) -> None:
    new = _reality(managed_ws.data)
    canonical = host.path(service.CONFIG)

    def drift() -> None:
        if fault == "canonical-inode":
            replacement = canonical.with_suffix(".operator")
            replacement.write_bytes(managed_ws.data)
            replacement.chmod(0o640)
            os.chown(replacement, os.geteuid(), host.gid)
            os.replace(replacement, canonical)
        elif fault == "staged-bytes":
            candidate = host.path(paths.CONFIG_STAGE / service.CONFIG.name)
            candidate.write_bytes(b"{}")

    host.check_exit = int(fault == "native")
    host.during_check = drift
    with pytest.raises(service.ServiceError):
        service.replace_config(
            host.runner,
            managed_ws,
            new,
            confirmed=fault != "unconfirmed",
            allow_reality=True,
            root=host.root,
        )
    assert only_canonical(host).read_bytes() == managed_ws.data


def test_replace_config_refuses_occupied_staging_path(
    host: Host, managed_ws: service.ConfigSnapshot
) -> None:
    stage = host.path(paths.CONFIG_STAGE)
    stage.symlink_to(host.path(service.CONFIG))
    with pytest.raises(service.ServiceError, match="staging path is occupied"):
        service.replace_config(
            host.runner,
            managed_ws,
            _reality(managed_ws.data),
            confirmed=True,
            allow_reality=True,
            root=host.root,
        )
    assert stage.is_symlink()
    assert host.path(service.CONFIG).read_bytes() == managed_ws.data
    assert len(host.checks) == 1
    with pytest.raises(service.ServiceError, match="staging path is occupied"):
        host.preflight()


@pytest.mark.parametrize("port_state", ["free", "tcp", "tcp6", "malformed", "missing"])
def test_reality_port_precheck_refuses_occupancy_and_unresolved_kernel_tables(
    host: Host, port_state: str
) -> None:
    net = host.path("/proc/net")
    net.mkdir(parents=True)
    header = "  sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid inode\n"
    (net / "tcp").write_text(header)
    if port_state != "missing":
        (net / "tcp6").write_text(header)
    if port_state in {"tcp", "tcp6"}:
        with (net / port_state).open("a") as file:
            width = 32 if port_state == "tcp6" else 8
            file.write(f"  0: {'0' * width}:20FB 00000000:0000 0A 0:0 00:0 0 0 0 21\n")
    elif port_state == "malformed":
        (net / "tcp").write_text("\n")
    if port_state == "free":
        service.check_reality_port(root=host.root)
    else:
        with pytest.raises(service.ServiceError, match="8443|socket table"):
            service.check_reality_port(root=host.root)


@pytest.mark.parametrize("native_socket", ["exact", "tcp6", "loopback", "udp", "foreign", "no-ws"])
def test_reality_readiness_requires_exact_owned_ipv4_tcp_and_both_ws(
    host: Host, managed_ws: service.ConfigSnapshot, native_socket: str
) -> None:
    service.replace_config(
        host.runner,
        managed_ws,
        _reality(managed_ws.data),
        confirmed=True,
        allow_reality=True,
        root=host.root,
    )
    host.running()
    net = host.path("/proc/123/net")
    header = (net / "tcp").read_text().splitlines()[0] + "\n"

    def row(endpoint: str, inode: int, state: str = "0A") -> str:
        return f"  0: {endpoint} 00000000:0000 {state} 0:0 00:0 0 0 0 {inode}\n"

    tcp = header + row("0100007F:2711", 20)
    if native_socket != "no-ws":
        tcp += row("0100007F:2712", 21)
    (net / "tcp").write_text(tcp)
    host.path("/proc/123/fd/9").symlink_to("socket:[21]")
    host.path("/proc/123/fd/10").symlink_to("socket:[22]")
    table = {"tcp6": "tcp6", "udp": "udp"}.get(native_socket, "tcp")
    endpoint = {"tcp6": "0" * 32, "loopback": "0100007F"}.get(native_socket, "00000000")
    with (net / table).open("a") as file:
        if table != "tcp":
            file.write(header)
        inode = 23 if native_socket == "foreign" else 22
        file.write(row(f"{endpoint}:20FB", inode, "07" if table == "udp" else "0A"))

    if native_socket == "exact":
        assert service.verify_ready(host.runner, allow_reality=True, root=host.root) == _INVOCATION
    else:
        with pytest.raises(service.ServiceError, match="no process-owned listener"):
            service.verify_ready(host.runner, allow_reality=True, root=host.root)


@pytest.mark.parametrize("fault", ["ipv6-listen", "vision", "pin", "ws-missing"])
def test_reality_shape_is_verified_without_native_or_network_calls(fault: str) -> None:
    config = json.loads(_reality(singbox_profile.generate_config()))
    native = config["inbounds"][-1]
    if fault == "ipv6-listen":
        native["listen"] = "::"
    elif fault == "vision":
        native["users"][0].pop("flow")
    elif fault == "pin":
        native["tls"]["reality"]["handshake"]["server"] = "handshake.example.dev"
    else:
        config["inbounds"].pop(0)
    with pytest.raises(service.ServiceError, match="listener proof"):
        auth.configuration(json.dumps(config).encode(), allow_reality=True)


@pytest.mark.parametrize("canonical", [False, True])
def test_reality_shape_cannot_authorize_custom_provisioning(host: Host, canonical: bool) -> None:
    source = host.config(_reality(singbox_profile.generate_config()), canonical=canonical)
    with pytest.raises(service.ServiceError, match="explicitly authorized"):
        host.preflight(None if canonical else source)
    assert not host.calls and not host.checks


def test_fresh_managed_candidate_and_installed_proof_each_require_reality_context(
    host: Host,
) -> None:
    data = _reality(singbox_profile.generate_config())
    source = host.config(data)
    authorized = service.preflight(host.runner, config=source, allow_reality=True, root=host.root)
    host.provision(authorized)
    assert host.path(service.CONFIG).read_bytes() == data
    with pytest.raises(service.ServiceError, match="explicitly authorized"):
        host.preflight()
    with pytest.raises(service.ServiceError, match="explicitly authorized"):
        service.verify(host.runner, root=host.root)
    with pytest.raises(service.ServiceError, match="explicitly authorized"):
        service.config_snapshot(host.runner, root=host.root)
    service.verify(host.runner, allow_reality=True, root=host.root)


def test_custom_http_tag_does_not_select_the_managed_reality_parser(host: Host) -> None:
    data = (
        b'{"inbounds":[{"type":"http","tag":"vless-reality",'
        b'"listen":"127.0.0.1","listen_port":8080}]}'
    )
    host.provision(host.preflight(host.config(data)))
    assert host.path(service.CONFIG).read_bytes() == data
    service.verify(host.runner, root=host.root)


def test_custom_http_with_reality_tls_is_not_authorized(host: Host) -> None:
    inbound = {
        "type": "http",
        "listen": "0.0.0.0",
        "listen_port": 8443,
        "tls": {"enabled": True, "reality": {"enabled": True}},
    }
    with pytest.raises(service.ServiceError, match="explicitly authorized"):
        host.preflight(host.config(json.dumps({"inbounds": [inbound]}).encode()))
