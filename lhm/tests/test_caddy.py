"""Caddy transactions exercise only temporary paths and fake system commands."""

import errno
import hashlib
import json
import os
import re
import socket
import struct
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from lhm.core import caddy_config, colors, network
from lhm.core import caddy_files as files
from lhm.core import caddy_probe as probe
from lhm.core import caddy_publication as publication
from lhm.core import caddy_recovery as recovery
from lhm.core import caddy_runtime as runtime
from lhm.core.backup import newest_backup
from lhm.core.files import locked_target
from lhm.core.mutations import mutation_mode
from lhm.core.report import Status
from lhm.core.runner import Runner
from lhm.core.runner_process import StreamError, StreamResult
from lhm.modules import caddy, fail2ban, singbox_caddy

SITE = "app.example.com"
DOMAINS = ("vless.example.com", "trojan.example.com")
PATHS = ("/1b57ee97-c80d-461a-8b82-0ac0dc939b24", "/e0e37895-9dea-4b00-b2de-47d12f9c4325")
UNASSIGNED = "/94cb9553-4897-48c8-ac74-cfff56238ecd"
UPSTREAM = "127.0.0.1:8080"
DEFAULT = ":80 {\n\tfile_server\n}\n"
_REAL_RUNTIME_JSON = runtime._runtime_json
INVOCATION = "1234567890abcdef" * 2


class Host:
    def __init__(self) -> None:
        self.commands: list[list[str]] = []
        self.validated: list[str] = []
        self.version = b"2.11.2\n"
        self.account: tuple[int, int] = (1001, 1002)
        self.invocation = INVOCATION
        self.reloads: list[str] = []
        self.installed = self.active = self.masked = False
        self.enable_state = "disabled"
        self.mask_effective = True
        self.install_ok = self.validate_ok = self.start_ok = True
        self.service_stays_active = True
        self.first_reload_ok = True
        self.install_default: str | None = DEFAULT
        self.runtime_override: str | None = None
        self.route_ok = self.backend_ok = True
        self.https_ready = False
        self.ws_ok = True
        self.sni_gate = True
        self.interrupt_on: str | None = None
        self.exec_override: str | None = None
        self.unit_override = ""
        self.override_on_enable: str | None = None
        self.replace_boot_link: str | None = None
        self.boot_verification: str | None = None
        self.stop_ok = True
        self.listeners = (
            'LISTEN 0 4096 *:80 *:* users:(("caddy",pid=99,fd=4)) ino:11 v6only:0\n'
            'LISTEN 0 4096 *:443 *:* users:(("caddy",pid=99,fd=5)) ino:12 v6only:0\n'
        )

    @property
    def enabled(self) -> bool:
        return self.current_boot_state == "enabled"

    @enabled.setter
    def enabled(self, value: bool) -> None:
        self.enable_state = "enabled" if value else "disabled"

    @property
    def boot_link(self) -> Path:
        return files.INSTALL_HOLD.parent.parent / "multi-user.target.wants" / files.UNIT

    @property
    def current_boot_state(self) -> str:
        return "enabled" if self.boot_link.is_symlink() else self.enable_state

    def runtime(self, pid: int) -> str:
        assert self.active and pid == 99
        return self.runtime_override or json.dumps(
            {"apps": {"fixture": files.CADDYFILE.read_text()}}
        )

    def https_site(self, domain: str) -> str:
        return files.CADDYFILE.read_text().partition(f"\n{domain} {{\n")[2].partition("\n}\n")[0]

    def matches_ws(self, domain: str, url: str) -> bool:
        request = urlsplit(url)
        if request.scheme == "http":
            start = f"\nhttp://{domain} {{\n"
            site = files.CADDYFILE.read_text().partition(start)[2].partition("\n}\n")[0]
        else:
            site = self.https_site(domain)
        path = re.search(r'@ws expression `\(\{http.request.uri} == "([^"]+)"', site)
        return path is not None and request.path == path[1]

    def run_bounded(
        self, cmd: list[str], timeout: float | None
    ) -> subprocess.CompletedProcess[str]:
        assert timeout is not None
        return self(cmd, timeout)

    def __call__(self, cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        self.commands.append(cmd)
        code, out = 0, ""
        activity: str | None = None
        match cmd:
            case ["apt-get", "--version"]:
                pass
            case ["systemctl", "daemon-reload"]:
                if self.boot_link.is_symlink() and self.override_on_enable is not None:
                    self.unit_override = self.override_on_enable
                    self.override_on_enable = None
                    if self.replace_boot_link is not None:
                        target = self.boot_link.readlink()
                        self.boot_link.rename(self.boot_link.with_suffix(".original"))
                        self.boot_link.symlink_to(
                            target if self.replace_boot_link == "same-target" else "/tmp/foreign"
                        )
            case ["systemctl", "show", "--property=UnitPath", "--value"]:
                out = str(files.INSTALL_HOLD.parent.parent)
            case ["systemctl", "show", "--all", option, "caddy.service"] if option == (
                f"--property={runtime._EXEC_FIELDS}"
            ):
                assert not self.masked
                binary, config = files.CADDY_BINARY, files.CADDYFILE
                start = self.exec_override or f"{binary} run --environ --config {config}"
                out = (
                    f"ExecStart={{ path={binary} ; argv[]={start} ; ignore_errors=no ; pid=0 }}\n"
                    f"ExecReload={{ path={binary} ; argv[]={binary} reload --config {config}"
                    " --force ; ignore_errors=no ; pid=0 }\n"
                    "ExecCondition=\nExecStartPre=\nExecStartPost=\nUser=caddy\n"
                    "RootDirectory=\nRootImage=\n"
                    f"FragmentPath={files.VENDOR_UNIT_DIRS[0] / files.UNIT}\n"
                    "NeedDaemonReload=no\n"
                    f"{self.unit_override}"
                )
            case ["dpkg-query", "-W", "-f=${Status}", "caddy"]:
                code, out = (0, "install ok installed") if self.installed else (1, "")
            case ["dpkg-query", "-W", "-f=${Status}", "curl"]:
                out = "install ok installed"
            case ["dpkg-query", "-W", "-f=${Conffiles}", "caddy"]:
                checksum = hashlib.md5(DEFAULT.encode(), usedforsecurity=False).hexdigest()
                out = f" {files.CADDYFILE} {checksum}\n"
            case ["systemctl", "show", option, "caddy.service"]:
                assert option == f"--property={runtime._SERVICE_FIELDS}"
                load = "masked" if self.masked else "loaded" if self.installed else "not-found"
                enable = (
                    "masked" if self.masked else self.current_boot_state if self.installed else ""
                )
                out = (
                    f"LoadState={load}\nUnitFileState={enable}\n"
                    f"ActiveState={'active' if self.active else 'inactive'}\n"
                    f"InvocationID={self.invocation if self.active else ''}\n"
                    f"MainPID={99 if self.active else 0}\n"
                )
            case ["systemctl", "mask", "caddy.service"]:
                self.masked = self.mask_effective
                if self.masked:
                    mask = files.INSTALL_HOLD.parent.parent / files.UNIT
                    if not mask.is_symlink():
                        mask.symlink_to("/dev/null")
            case ["systemctl", "unmask", "caddy.service"]:
                assert files.CADDYFILE.read_text() == self.validated[-1]
                self.masked = False
                (files.INSTALL_HOLD.parent.parent / files.UNIT).unlink()
            case [
                "env",
                "DEBIAN_FRONTEND=noninteractive",
                "apt-get",
                "install",
                "-y",
                "-q",
                "caddy",
            ]:
                activity = "install"
                assert (
                    f"ConditionPathExists=!{files.INSTALL_HOLD}" in files.INSTALL_HOLD.read_text()
                )
                assert self.masked
                assert self.commands[-3] == ["systemctl", "daemon-reload"]
                self.installed = self.install_ok
                self.enabled = self.install_ok
                files.CADDYFILE.parent.mkdir(mode=0o755, exist_ok=True)
                if self.install_default is not None and not files.CADDYFILE.exists():
                    files.CADDYFILE.write_text(self.install_default)
                    files.CADDYFILE.chmod(0o644)
                code = 0 if self.install_ok else 1
            case ["install", "-d", "-m", "0750", "-o", "caddy", "-g", "caddy", directory]:
                Path(directory).mkdir()
            case [
                "runuser",
                "-u",
                "caddy",
                "--",
                binary,
                "validate",
                "--config",
                staged,
                "--adapter",
                "caddyfile",
            ]:
                assert binary == str(files.CADDY_BINARY)
                candidate = Path(staged)
                assert candidate != files.CADDYFILE
                assert candidate.parent == files.CADDYFILE.parent
                secret = caddy_config.SINGBOX_MARKER in candidate.read_text()
                assert candidate.stat().st_mode & 0o7777 == (0o640 if secret else 0o644)
                if secret:
                    assert candidate.stat().st_gid == os.getegid()
                if not self.validated:
                    assert not list(candidate.parent.glob("Caddyfile.bak*"))
                self.validated.append(candidate.read_text())
                code = 0 if self.validate_ok else 1
            case [binary, "adapt", "--config", text, "--adapter", "caddyfile"]:
                assert binary == str(files.CADDY_BINARY)
                out = json.dumps({"apps": {"fixture": Path(text).read_text()}}, sort_keys=True)
            case ["curl", *options, url] if urlsplit(url).hostname in DOMAINS:
                domain = urlsplit(url).hostname
                assert domain is not None
                assert options[0] == "--disable" and "--noproxy" in options
                assert f"{domain}:443:127.0.0.1" in options
                assert "--insecure" not in options and "-k" not in options
                assert "--cacert" in options and "--capath" in options
                host = next(
                    (arg.removeprefix("Host: ") for arg in options if arg.startswith("Host: ")),
                    domain,
                )
                if not self.https_ready:
                    code, out = 60, "000"
                elif (
                    host != domain
                    and self.sni_gate
                    and "respond @wrong_sni 421" in (self.https_site(host))
                ):
                    out = "421"
                elif not self.matches_ws(host, url):
                    out = "404"
                else:
                    assert "Upgrade: websocket" in options
                    code, out = (28, "101") if self.ws_ok else (0, "502")
            case ["curl", *options, url] if url.startswith("http://127.0.0.1/"):
                assert options[: len(probe._CURL) - 1] == list(probe._CURL[1:])
                assert "--path-as-is" in options and "--ipv4" in options
                domain = options[options.index("--header") + 1].removeprefix("Host: ")
                if domain in DOMAINS:
                    suffix = url.removeprefix("http://127.0.0.1")
                    out = (
                        f"308\nhttps://{domain}{suffix}"
                        if self.matches_ws(domain, url)
                        else "404\n"
                    )
                else:
                    assert url == f"http://127.0.0.1{probe._ROUTE_PROBE}"
                    out = f"308\nhttps://{SITE}{probe._ROUTE_PROBE}" if self.route_ok else "200\n"
            case ["curl", *options, url] if url.startswith(("http://127.", "http://[::1]:")):
                assert "--head" in options
                code, out = (0, "401") if self.backend_ok else (7, "000")
            case ["systemctl", "start", "caddy.service"]:
                activity = "start"
                assert not files.INSTALL_HOLD.exists()
                assert files.CADDYFILE.read_text() == self.validated[-1]
                code = 0 if self.start_ok else 1
                self.active = self.service_stays_active
            case ["systemctl", "reload", "caddy.service"]:
                activity = "reload"
                self.reloads.append(files.CADDYFILE.read_text())
                code = 0 if self.first_reload_ok or len(self.reloads) > 1 else 1
            case ["systemctl", "enable", "--no-reload", "caddy.service"]:
                assert self.active
                self.boot_link.parent.mkdir(mode=0o755, exist_ok=True)
                self.boot_link.symlink_to(files.VENDOR_UNIT_DIRS[0] / files.UNIT)
                activity = "enable"
            case ["systemctl", "enable", "--runtime", "caddy.service"]:
                self.enable_state = "enabled-runtime"
            case ["systemctl", "disable", *_, "caddy.service"]:
                self.enabled = False
            case ["systemctl", "is-enabled", "caddy.service"]:
                out = self.boot_verification or self.current_boot_state
                code = 0 if out.startswith("enabled") else 1
            case ["systemctl", "stop", "caddy.service"]:
                code = 0 if self.stop_ok else 1
                if self.stop_ok:
                    self.active = False
            case ["ss", "-H", "-lntpe", "-O", "( sport = :80 or sport = :443 )"]:
                out = self.listeners
            case _:
                pytest.fail(f"unexpected command: {cmd}")
        if activity is not None and activity == self.interrupt_on:
            self.interrupt_on = None
            raise KeyboardInterrupt
        return subprocess.CompletedProcess(cmd, code, out, "")


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Host:
    monkeypatch.setattr(files, "CADDYFILE", tmp_path / "caddy" / "Caddyfile")
    monkeypatch.setattr(
        files, "INSTALL_HOLD", tmp_path / "units" / "caddy.service.d" / "zz-lhm-install-hold.conf"
    )
    monkeypatch.setattr(files, "ACCESS_LOG", tmp_path / "log" / "access.log")
    (tmp_path / "state").mkdir(mode=0o700)
    monkeypatch.setattr(files, "ADMIN_SOCKET", tmp_path / "state" / "admin.sock")
    monkeypatch.setattr(runtime, "_admin_owner", lambda: (os.getuid(), os.getgid()))
    monkeypatch.setattr(runtime, "_check_admin_ancestors", lambda: None)
    monkeypatch.setattr(files, "ROOT_UID", os.geteuid())
    monkeypatch.setattr(files, "caddy_gid", os.getegid)
    monkeypatch.setattr(caddy, "confirm_once", lambda _: True)
    binary_dir = tmp_path / "bin"
    binary_dir.mkdir(mode=0o755)
    binary = binary_dir / "caddy"
    binary.touch(mode=0o755)
    monkeypatch.setattr(files, "CADDY_BINARY", binary)
    fragment = binary_dir / files.UNIT
    fragment.write_text("[Service]\nUser=caddy\n[Install]\nWantedBy=multi-user.target\n")
    fragment.chmod(0o644)
    monkeypatch.setattr(files, "VENDOR_UNIT_DIRS", (binary_dir,))
    monkeypatch.setattr(network, "local_ipv6_capability", lambda: "enabled")
    unit_dir = files.INSTALL_HOLD.parent.parent
    unit_dir.mkdir(mode=0o755)
    net = tmp_path / "network-namespace"
    net.touch()
    proc = tmp_path / "proc"
    for owner in ("1", "99", "self"):
        entry = proc / owner / "ns" / "net"
        entry.parent.mkdir(parents=True)
        entry.hardlink_to(net)
    monkeypatch.setattr(files, "PROC", proc)
    host = Host()
    verify = runtime.verify_admin_version

    def probe_as_service(runner: Runner) -> None:
        # Keep the probe account separate from live-path ownership fault injection.
        with monkeypatch.context() as patch:
            patch.setattr(runtime, "_admin_owner", lambda: host.account)
            verify(runner)

    monkeypatch.setattr(runtime, "verify_admin_version", probe_as_service)

    def stream(self: Runner, cmd: list[str], **options: object) -> StreamResult:
        assert cmd == [str(binary), "version"]
        assert options["cwd"] == Path("/")
        assert (options["uid"], options["gid"], options["groups"]) == (*host.account, ())
        assert 0 not in host.account
        assert options["timeout"] == 2 and options["max_output"] == 1024
        host.commands.append(cmd)
        if host.version == b"timeout":
            raise StreamError("stream timeout")
        if options["env"] == {}:
            return StreamResult(0, host.version, b"unable to determine directory for user config")
        assert options["env"] == {"HOME": "/nonexistent"}
        return StreamResult(0, host.version)

    monkeypatch.setattr(Runner, "stream", stream)
    monkeypatch.setattr(runtime, "_runtime_json", host.runtime)
    monkeypatch.setattr(fail2ban, "stop_managed_caddy_access", lambda _, *, revoke: False)
    return host


def _seed(*, upstream: str = UPSTREAM) -> str:
    text = caddy.desired_conf(site=SITE, upstream=upstream)
    files.CADDYFILE.parent.mkdir(mode=0o755)
    files.CADDYFILE.write_text(text)
    files.CADDYFILE.chmod(0o644)
    return text


def _apply_routes(host: Host, *, present: bool) -> singbox_caddy.CaddyProof:
    runner = Runner(exec_fn=host.run_bounded)
    with singbox_caddy.singbox_lock():
        prior = singbox_caddy.inspect_singbox_route(
            runner, DOMAINS, present=not present, paths=PATHS
        )
        return singbox_caddy.apply_singbox_route(
            runner, DOMAINS, present=present, prior=prior, paths=PATHS
        )


def test_singbox_installs_under_hold_and_proves_both_exact_routes(host: Host) -> None:
    host.https_ready = True
    assert _apply_routes(host, present=True).https_ready
    loaded = files.CADDYFILE.read_text()
    assert files.CADDYFILE.stat().st_mode & 0o7777 == 0o640
    assert host.installed and host.active and host.enabled
    assert not host.masked and not files.INSTALL_HOLD.exists()
    assert loaded != DEFAULT and len(host.validated) == 1
    for domain, path, other, port in (
        (DOMAINS[0], PATHS[0], PATHS[1], 10001),
        (DOMAINS[1], PATHS[1], PATHS[0], 10002),
    ):
        https_site = host.https_site(domain)
        assert "tls {\n\t\tprotocols tls1.2 tls1.3\n\t}" in https_site
        assert f'{{http.request.uri}} == "{path}"' in https_site
        assert f'{{http.request.uri}}.startsWith("{path}?")' in https_site
        assert f'{{http.request.tls.server_name}} != "{domain}"' in https_site
        assert "respond @wrong_sni 421" in https_site
        assert f"reverse_proxy @ws 127.0.0.1:{port}\n\t\trespond 404" in https_site
        other_domain = DOMAINS[1] if domain == DOMAINS[0] else DOMAINS[0]
        assert any(
            command[-1] == f"https://{domain}{other}"
            and f"Host: {other_domain}" in command
            and f"{domain}:443:127.0.0.1" in command
            and "Upgrade: websocket" in command
            for command in host.commands
        )
        for wrong in (other, "/vless-ws", "/trojan-ws", UNASSIGNED, f"{path}/suffix", path.upper()):
            assert not host.matches_ws(domain, f"https://{domain}{wrong}")
    _apply_routes(host, present=False)
    assert files.CADDYFILE.stat().st_mode & 0o7777 == 0o644
    assert files.CADDYFILE.read_text() == caddy.render_config(
        caddy_config.ManagedConfig(None, None)
    )
    assert host.active and all(domain not in files.CADDYFILE.read_text() for domain in DOMAINS)


def test_invalid_route_marker_still_requires_secret_staging(host: Host) -> None:
    _seed()
    text = f"invalid\n{caddy_config.SINGBOX_MARKER}malformed\n"
    assert caddy.parse_config(text) is None
    with files.staged(text) as path:
        assert path.stat().st_mode & 0o7777 == 0o640


def test_secret_staging_strips_inherited_acl(host: Host) -> None:
    _seed()
    none = 0xFFFFFFFF
    entries = [(1, 6, none), (2, 4, os.geteuid() + 1), (4, 4, none), (16, 4, none), (32, 4, none)]
    acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)
    try:
        os.setxattr(files.CADDYFILE.parent, "system.posix_acl_default", acl)
    except OSError as exc:
        if exc.errno == errno.EOPNOTSUPP:
            pytest.skip("isolated filesystem does not support POSIX ACLs")
        raise
    with files.staged(
        caddy.render_config(caddy_config.ManagedConfig(None, DOMAINS, PATHS))
    ) as path:
        assert "system.posix_acl_access" not in os.listxattr(path)
        assert path.stat().st_mode & 0o7777 == 0o640


def test_secret_permission_repair_requires_confirmation(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed()
    host.installed = host.active = host.enabled = True
    _apply_routes(host, present=True)
    path = files.CADDYFILE
    path.chmod(0o644)
    runner = Runner(exec_fn=host.run_bounded)
    monkeypatch.setattr(caddy, "confirm_once", lambda _: False)
    assert caddy.apply_caddy(runner)[0].status == Status.ABORTED
    assert path.stat().st_mode & 0o7777 == 0o644
    monkeypatch.setattr(caddy, "confirm_once", lambda _: True)
    assert caddy.apply_caddy(runner)[0].status == Status.CHANGED
    assert path.stat().st_mode & 0o7777 == 0o640
    assert caddy.apply_caddy(runner)[0].status == Status.SKIPPED
    path.chmod(0o644)
    with singbox_caddy.singbox_lock():
        prior = singbox_caddy.inspect_singbox_route(runner, DOMAINS, present=True, paths=PATHS)
        assert not prior.permissions_ok and path.stat().st_mode & 0o7777 == 0o644
        singbox_caddy.apply_singbox_route(runner, DOMAINS, present=True, prior=prior, paths=PATHS)
    assert path.stat().st_mode & 0o7777 == 0o640


def test_same_route_migrates_old_template_under_lock(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    _apply_routes(host, present=True)
    path = files.CADDYFILE
    desired = path.read_text()
    path.write_text(desired.replace("|0600", ""))
    parent = files.ADMIN_SOCKET.parent
    monkeypatch.chdir(parent)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(files.ADMIN_SOCKET.name)
    parent.chmod(0o755)
    files.ADMIN_SOCKET.chmod(0o200)
    monkeypatch.setattr(runtime, "_runtime_json", _REAL_RUNTIME_JSON)
    monkeypatch.setattr(runtime, "_admin_response", host.runtime)

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        result = host.run_bounded(cmd, timeout)
        if cmd == ["systemctl", "reload", files.UNIT]:
            files.ADMIN_SOCKET.chmod(0o600)
        return result

    runner = Runner(exec_fn=execute)
    with singbox_caddy.singbox_lock():
        prior = singbox_caddy.inspect_singbox_route(runner, DOMAINS, present=True, paths=PATHS)
        assert not prior.current and parent.stat().st_mode & 0o777 == 0o755
        singbox_caddy.apply_singbox_route(runner, DOMAINS, present=True, prior=prior, paths=PATHS)
    assert path.read_text() == desired and host.reloads == [desired]


def test_rollback_rechecks_unchanged_secret_permissions(host: Host) -> None:
    _apply_routes(host, present=True)
    runner = Runner(exec_fn=host.run_bounded)
    path = files.CADDYFILE
    with singbox_caddy.singbox_lock(), locked_target(path):
        prior = singbox_caddy.inspect_singbox_route(runner, DOMAINS, present=True, paths=PATHS)
        path.chmod(0o644)
        recovery.restore(
            runner,
            recovery.Recovery(
                backup=None,
                previous=prior.text,
                desired=path.read_text(),
                before=prior.service,
                previous_fingerprint=prior.fingerprint,
                was_held=False,
                boot_enable=None,
            ),
        )
    assert path.stat().st_mode & 0o7777 == 0o640


@pytest.mark.parametrize("link", ["hardlink", "symlink"])
def test_secret_repair_refuses_linked_file(host: Host, link: str) -> None:
    _apply_routes(host, present=True)
    path = files.CADDYFILE
    target = path.rename(path.with_name("other"))
    target.chmod(0o644)
    if link == "hardlink":
        path.hardlink_to(target)
    else:
        path.symlink_to(target)
    with pytest.raises((caddy.CaddyError, OSError)):
        _apply_routes(host, present=False)
    assert target.stat().st_mode & 0o7777 == 0o644


def test_secret_standalone_reload_failure_keeps_backup_private(
    host: Host, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _apply_routes(host, present=True)
    path = files.CADDYFILE
    previous = path.read_text()
    path.chmod(0o644)
    host.first_reload_ok = False
    monkeypatch.setattr(colors, "_verbose", True)
    assert _apply(host) == [Status.FAIL]
    assert path.read_text() == previous
    assert path.stat().st_mode & 0o7777 == 0o640
    backup = newest_backup(path)
    assert backup is not None and backup.read_text() == previous
    assert backup.stat().st_mode & 0o7777 == 0o640
    assert PATHS[0] not in capsys.readouterr().out


def test_singbox_retains_base_on_reapply_and_receipt_owned_removal(host: Host) -> None:
    base = _seed()
    host.installed = host.active = host.enabled = True
    assert not _apply_routes(host, present=True).https_ready
    overlay = files.CADDYFILE.read_text().removeprefix(base)
    new_upstream = "127.0.0.1:9090"
    runner = Runner(exec_fn=host.run_bounded)
    steps = caddy.apply_caddy(runner, site=SITE, upstream=new_upstream)
    assert all(step.status != Status.FAIL for step in steps)
    new_base = caddy.desired_conf(site=SITE, upstream=new_upstream)
    assert files.CADDYFILE.read_text() == new_base + overlay
    collision = caddy.apply_caddy(runner, site=DOMAINS[1], upstream=new_upstream)
    assert collision[0].status == Status.FAIL
    alias = caddy.apply_caddy(runner, site=SITE, upstream="localhost:10001")
    assert alias[0].status == Status.FAIL and "reserved sing-box" in alias[0].detail
    _apply_routes(host, present=False)
    assert files.CADDYFILE.read_text() == new_base


@pytest.mark.parametrize("which", (0, 1))
def test_singbox_refuses_either_base_site_collision_before_commands(host: Host, which: int) -> None:
    text = caddy.desired_conf(site=DOMAINS[which].upper(), upstream=UPSTREAM)
    files.CADDYFILE.parent.mkdir(mode=0o755)
    files.CADDYFILE.write_text(text)
    files.CADDYFILE.chmod(0o644)
    with pytest.raises(caddy.CaddyError, match="collides"):
        singbox_caddy.inspect_singbox_route(
            Runner(exec_fn=host.run_bounded), DOMAINS, present=False
        )
    assert not host.commands and files.CADDYFILE.read_text() == text


@pytest.mark.parametrize(
    "alias", ("HTTP://LOCALHOST:10001", "127.12.3.4:10002", "http://[0:0:0:0:0:0:0:1]:10001")
)
def test_singbox_reserved_ports_refuse_base_proxy_aliases(host: Host, alias: str) -> None:
    runner = Runner(exec_fn=host.run_bounded)
    result = caddy.apply_caddy(runner, site=SITE, upstream=alias)
    assert all(step.status != Status.FAIL for step in result)
    base = caddy.desired_conf(site=SITE, upstream=alias)
    host.commands.clear()
    with pytest.raises(caddy.CaddyError, match="reserved sing-box"):
        singbox_caddy.inspect_singbox_route(runner, DOMAINS, present=False)
    assert not host.commands and files.CADDYFILE.read_text() == base


@pytest.mark.parametrize(
    ("domains", "paths"),
    [
        (DOMAINS[::-1], PATHS),
        (DOMAINS, PATHS[::-1]),
        (DOMAINS, (PATHS[0], UNASSIGNED)),
        (DOMAINS, (PATHS[0], PATHS[0])),
        ((DOMAINS[0], DOMAINS[0].upper()), PATHS),
    ],
)
def test_singbox_refuses_receipt_drift(
    host: Host, domains: tuple[str, str], paths: tuple[str, str]
) -> None:
    _apply_routes(host, present=True)
    text = files.CADDYFILE.read_text()
    host.commands.clear()
    with pytest.raises(caddy.CaddyError):
        singbox_caddy.inspect_singbox_route(
            Runner(exec_fn=host.run_bounded), domains, present=True, paths=paths
        )
    assert not host.commands and files.CADDYFILE.read_text() == text


def test_singbox_refuses_foreign_edits_after_preflight(host: Host) -> None:
    _apply_routes(host, present=True)
    runner = Runner(exec_fn=host.run_bounded)
    with singbox_caddy.singbox_lock():
        prior = singbox_caddy.inspect_singbox_route(runner, DOMAINS, present=True, paths=PATHS)
        text = files.CADDYFILE.read_text() + "\nforeign.example.com { respond 200 }\n"
        files.CADDYFILE.write_text(text)
        with pytest.raises(caddy.CaddyError, match="missing or has changed"):
            singbox_caddy.apply_singbox_route(runner, DOMAINS, present=False, prior=prior)
    assert files.CADDYFILE.read_text() == text
    assert not host.reloads


def test_route_ownership_rechecked_under_file_lock_before_commands(host: Host) -> None:
    _apply_routes(host, present=True)
    runner = Runner(exec_fn=host.run_bounded)
    with singbox_caddy.singbox_lock():
        receipt = singbox_caddy.inspect_singbox_route(runner, DOMAINS, present=True, paths=PATHS)
        prior = caddy.inspect_route_state(runner, check_config=receipt.check)
        changed = files.CADDYFILE.read_text().replace(PATHS[0], UNASSIGNED)
        files.CADDYFILE.write_text(changed)
        host.commands.clear()

        def check(config: caddy_config.ManagedConfig | None) -> None:
            with pytest.raises(BlockingIOError), locked_target(files.CADDYFILE):
                pytest.fail("ownership checked without the Caddyfile lock")
            receipt.check(config)

        with pytest.raises(caddy.CaddyError, match="differs from the sing-box ownership receipt"):
            caddy.apply_routes(runner, prior, caddy.RemoveRoutes(), check_config=check)
    assert not host.commands and files.CADDYFILE.read_text() == changed


def _failed_first_publish(host: Host, *, routes: bool) -> str:
    if routes:
        with pytest.raises(caddy.CaddyError) as error:
            _apply_routes(host, present=True)
        return str(error.value)
    steps = caddy.apply_caddy(Runner(exec_fn=host.run_bounded), site=SITE, upstream=UPSTREAM)
    assert len(steps) == 1 and steps[0].status is Status.FAIL
    return steps[0].detail


@pytest.mark.parametrize("routes", [False, True])
def test_first_create_never_overwrites_racing_file(
    host: Host, monkeypatch: pytest.MonkeyPatch, routes: bool
) -> None:
    host.install_default = None
    link = os.link

    def race(source: Path, target: Path) -> None:
        if target == files.CADDYFILE:
            target.write_text("external configuration")
        link(source, target)

    monkeypatch.setattr(os, "link", race)
    detail = _failed_first_publish(host, routes=routes)
    assert "appeared after preflight; refusing publish" in detail
    assert "rollback" not in detail and "restored" not in detail
    assert files.CADDYFILE.read_text() == "external configuration"
    assert newest_backup(files.CADDYFILE) is None
    assert host.masked and files.INSTALL_HOLD.exists() and not host.active
    assert ["systemctl", "unmask", files.UNIT] not in host.commands
    assert ["systemctl", "start", files.UNIT] not in host.commands
    assert not host.reloads


@pytest.mark.parametrize("routes", [False, True])
def test_interrupted_first_create_restores_absence_under_hold(host: Host, routes: bool) -> None:
    host.install_default = None
    host.interrupt_on = "start"
    detail = _failed_first_publish(host, routes=routes)
    restored = "prior Caddy configuration restored" if routes else "prior configuration restored"
    assert re.search(f"interrupted.*{restored}", detail)
    assert ["systemctl", "start", files.UNIT] in host.commands
    assert not files.CADDYFILE.exists() and newest_backup(files.CADDYFILE) is None
    assert host.masked and files.INSTALL_HOLD.exists() and not host.active


@pytest.mark.parametrize("routes", [False, True])
def test_hold_removed_during_validation_blocks_publish(
    host: Host, monkeypatch: pytest.MonkeyPatch, routes: bool
) -> None:
    run = host.run_bounded

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        result = run(cmd, timeout)
        if "validate" in cmd:
            files.INSTALL_HOLD.unlink()
        return result

    monkeypatch.setattr(host, "run_bounded", execute)
    assert "changed during validation" in _failed_first_publish(host, routes=routes)
    assert files.CADDYFILE.read_text() == DEFAULT
    assert newest_backup(files.CADDYFILE) is None
    assert host.masked and not host.active and not host.reloads


@pytest.mark.parametrize("drift", ["invocation", "runtime"])
def test_base_rechecks_active_site_after_validation(
    host: Host, monkeypatch: pytest.MonkeyPatch, drift: str
) -> None:
    old = _seed(upstream="127.0.0.1:9090")
    host.installed = host.active = host.enabled = True
    validate = runtime.validate_staged

    def changed(runner: Runner, staged: Path) -> str:
        result = validate(runner, staged)
        if drift == "invocation":
            host.invocation = "f" * 32
        else:
            host.runtime_override = '{"apps":{}}'
        return result

    monkeypatch.setattr(runtime, "validate_staged", changed)
    assert _apply(host) == [Status.FAIL]
    assert files.CADDYFILE.read_text() == old and not host.reloads
    assert newest_backup(files.CADDYFILE) is None


@pytest.mark.parametrize("drift", ("backup", "current"))
def test_singbox_refuses_late_publish_drift(
    host: Host, monkeypatch: pytest.MonkeyPatch, drift: str
) -> None:
    base = _seed()
    host.installed = host.active = host.enabled = True
    foreign = base + "\nexternal.example.com { respond 200 }\n"
    off_scope = files.CADDYFILE.with_name("external.conf")
    off_scope.write_text("leave untouched")
    original_backup = publication.backup_file

    def back_up(path: Path) -> Path:
        backup = original_backup(path)
        (backup if drift == "backup" else path).write_text(foreign)
        return backup

    monkeypatch.setattr(publication, "backup_file", back_up)
    with pytest.raises(caddy.CaddyError, match="refusing publish"):
        _apply_routes(host, present=True)
    assert files.CADDYFILE.read_text() == (foreign if drift == "current" else base)
    assert off_scope.read_text() == "leave untouched"
    assert not host.reloads


def test_singbox_mixed_sni_and_host_probe_fails_closed(host: Host) -> None:
    base = _seed()
    host.installed = host.active = host.enabled = host.https_ready = True
    host.sni_gate = False
    with pytest.raises(caddy.CaddyError, match="accepted mismatched Host and SNI"):
        _apply_routes(host, present=True)
    assert files.CADDYFILE.read_text() == base


def test_singbox_enables_service_and_can_detect_boot_drift(host: Host) -> None:
    _seed()
    host.installed = host.active = True
    _apply_routes(host, present=True)
    assert host.enabled and ["systemctl", "enable", "--no-reload", files.UNIT] in host.commands
    host.boot_link.unlink()
    runner = Runner(exec_fn=host.run_bounded)
    with singbox_caddy.singbox_lock():
        prior = singbox_caddy.inspect_singbox_route(runner, DOMAINS, present=True, paths=PATHS)
        with pytest.raises(caddy.CaddyError, match="enabled boot state"):
            singbox_caddy.apply_singbox_route(
                runner, DOMAINS, present=True, prior=prior, paths=PATHS
            )


@pytest.mark.parametrize("active", (True, False))
@pytest.mark.parametrize("enable", ("disabled", "enabled-runtime"))
def test_singbox_removal_preserves_shared_caddy_state(
    host: Host, active: bool, enable: str
) -> None:
    base = _seed()
    host.installed = host.active = host.enabled = True
    _apply_routes(host, present=True)
    host.active = active
    host.enable_state = enable
    runner = Runner(exec_fn=host.run_bounded)
    prior = singbox_caddy.inspect_singbox_route(runner, DOMAINS, present=True, paths=PATHS)
    host.commands.clear()

    _apply_routes(host, present=False)
    current = singbox_caddy.inspect_singbox_route(runner, DOMAINS, present=False)
    singbox_caddy.verify_singbox_transition(prior, current)

    assert host.active == active and host.current_boot_state == enable
    assert files.CADDYFILE.read_text() == base
    mutations = [cmd[1] for cmd in host.commands if cmd[0] == "systemctl" and cmd[1] != "show"]
    assert mutations == (["reload"] if active else [])


def test_singbox_transition_refuses_changed_base_before_commit(host: Host) -> None:
    _seed()
    host.installed = host.active = host.enabled = True
    runner = Runner(exec_fn=host.run_bounded)
    prior = singbox_caddy.inspect_singbox_route(runner, DOMAINS, present=False)
    _apply_routes(host, present=True)
    current = singbox_caddy.inspect_singbox_route(runner, DOMAINS, present=True, paths=PATHS)
    singbox_caddy.verify_singbox_transition(prior, current)

    steps = caddy.apply_caddy(runner, site=SITE, upstream="127.0.0.1:9090")
    assert all(step.status != Status.FAIL for step in steps)
    changed = singbox_caddy.inspect_singbox_route(runner, DOMAINS, present=True, paths=PATHS)
    with pytest.raises(caddy.CaddyError, match="outside the owned route pair"):
        singbox_caddy.verify_singbox_transition(prior, changed)


def test_singbox_interrupted_removal_restores_private_routes_after_jail_stop(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = _seed()
    host.installed = host.active = host.enabled = True
    _apply_routes(host, present=True)
    managed = files.CADDYFILE.read_text()
    files.CADDYFILE.chmod(0o644)
    previous_backup = newest_backup(files.CADDYFILE)
    host.reloads.clear()
    host.interrupt_on = "reload"

    def stop(runner: Runner, *, revoke: bool) -> bool:
        assert revoke and not host.reloads
        assert files.CADDYFILE.read_text() == managed
        assert newest_backup(files.CADDYFILE) == previous_backup
        return True

    monkeypatch.setattr(fail2ban, "stop_managed_caddy_access", stop)
    with pytest.raises(caddy.CaddyError, match="interrupted.*re-attestation.*restored"):
        _apply_routes(host, present=False)
    assert host.reloads == [base, managed]
    assert host.active and host.enabled
    backup = newest_backup(files.CADDYFILE)
    assert backup is not None
    for path in (backup, files.CADDYFILE):
        assert path.read_text() == managed
        assert path.stat().st_mode & 0o7777 == 0o640


def test_singbox_removal_rollback_does_not_restart_shared_caddy(host: Host) -> None:
    _seed()
    host.installed = host.active = host.enabled = True
    _apply_routes(host, present=True)
    managed = files.CADDYFILE.read_text()
    files.CADDYFILE.chmod(0o644)
    host.enabled = False
    host.commands.clear()

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        result = host.run_bounded(cmd, timeout)
        if cmd == ["systemctl", "reload", files.UNIT]:
            host.active = False
        return result

    runner = Runner(exec_fn=execute)
    with singbox_caddy.singbox_lock():
        prior = singbox_caddy.inspect_singbox_route(runner, DOMAINS, present=True, paths=PATHS)
        with pytest.raises(caddy.CaddyError, match="leaving its service state alone"):
            singbox_caddy.apply_singbox_route(runner, DOMAINS, present=False, prior=prior)
    assert not host.active and not host.enabled
    assert files.CADDYFILE.read_text() == managed
    backup = newest_backup(files.CADDYFILE)
    assert backup is not None and backup.stat().st_mode & 0o7777 == 0o640
    assert files.CADDYFILE.stat().st_mode & 0o7777 == 0o640
    mutations = [cmd[1] for cmd in host.commands if cmd[0] == "systemctl" and cmd[1] != "show"]
    assert mutations == ["reload"]


def test_singbox_rolls_back_full_pair_on_trusted_websocket_failure(host: Host) -> None:
    base = _seed()
    host.installed = host.active = host.enabled = host.https_ready = True
    host.ws_ok = False
    with pytest.raises(caddy.CaddyError, match="prior Caddy configuration restored"):
        _apply_routes(host, present=True)
    assert host.active and host.enabled and files.CADDYFILE.read_text() == base
    assert len(host.reloads) == 2
    assert all(domain in host.reloads[0] for domain in DOMAINS)
    assert host.reloads[-1] == base


def test_singbox_failed_fresh_start_never_leaves_packaged_default_active(host: Host) -> None:
    host.start_ok = False
    with pytest.raises(caddy.CaddyError, match="prior Caddy configuration restored"):
        _apply_routes(host, present=True)
    assert files.CADDYFILE.read_text() == DEFAULT
    assert host.masked and files.INSTALL_HOLD.exists() and not host.active


def _apply(host: Host) -> list[Status]:
    return [
        step.status
        for step in caddy.apply_caddy(Runner(exec_fn=host), site=SITE, upstream=UPSTREAM)
    ]


@pytest.mark.parametrize(
    ("upstream", "normalized"),
    [
        ("127.0.1.1:80", "127.0.1.1:80"),
        ("http://LOCALHOST:8100", "127.0.0.1:8100"),
        ("[0:0:0:0:0:0:0:1]:65535", "[::1]:65535"),
    ],
)
def test_complete_config_only_proxies_to_loopback(
    host: Host, upstream: str, normalized: str
) -> None:
    config = caddy.desired_conf(site="App.Example.COM", upstream=upstream)
    assert f"reverse_proxy {normalized} {{" in config
    assert f"redir @site https://{SITE}{{uri}} 308" in config
    assert f"output file {files.ACCESS_LOG}" in config
    assert "format json" in config
    assert "roll_size 100MiB" in config and "roll_keep 10" in config
    assert "header -Server" in config and "header_down -Server" in config
    assert "request_header -Forwarded" in config and "request_header -X-Forwarded-*" in config
    assert "respond @connect 405" in config
    assert not {"trusted_proxies", "forward_proxy"} & set(config.split())
    assert f"admin unix/{files.ADMIN_SOCKET}|0600\n" in config


@pytest.mark.parametrize("base", [None, (SITE, UPSTREAM)])
def test_admin_socket_exact_migration(base: tuple[str, str] | None) -> None:
    config = caddy_config.ManagedConfig(base, DOMAINS, PATHS)
    current = caddy.render_config(config)
    assert current.count(f"admin unix/{files.ADMIN_SOCKET}|0600\n") == 1
    old = current.replace("|0600", "")
    assert caddy.parse_config(old) == config
    assert caddy.parse_config(old + "\n") is None
    assert caddy.parse_config(current.replace("|0600", "|0660")) is None


@pytest.mark.parametrize(
    "case",
    ["success", "unchanged", "rollback", "bad-rollback", "drift", "unsafe", "abort", "new", "mode"],
)
def test_admin_live_migration(host: Host, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    host.installed = host.active = host.enabled = True
    desired = _seed()
    previous = desired if case == "new" else desired.replace("|0600", "")
    files.CADDYFILE.write_text(previous)
    parent = files.ADMIN_SOCKET.parent
    monkeypatch.chdir(parent)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(files.ADMIN_SOCKET.name)
    parent.chmod(0o777 if case == "unsafe" else 0o755)
    files.ADMIN_SOCKET.chmod(0o600 if case == "mode" else 0o200)
    monkeypatch.setattr(runtime, "_runtime_json", _REAL_RUNTIME_JSON)
    monkeypatch.setattr(runtime, "_admin_response", host.runtime)
    if case == "abort":
        monkeypatch.setattr(caddy, "confirm_once", lambda _: False)
    if case == "drift":
        host.runtime_override = '{"apps":{}}'
    host.route_ok = case not in {"rollback", "bad-rollback"}

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        result = host.run_bounded(cmd, timeout)
        if cmd == ["systemctl", "reload", files.UNIT]:
            assert parent.stat().st_mode & 0o777 == 0o700
            if case != "unchanged":
                mode = 0o600 if len(host.reloads) == 1 or case == "bad-rollback" else 0o200
                files.ADMIN_SOCKET.chmod(mode)
        return result

    results = caddy.apply_caddy(Runner(exec_fn=execute), site=SITE, upstream=UPSTREAM)
    if case == "success":
        assert all(step.status != Status.FAIL for step in results)
        assert host.reloads == [desired]
    elif case in {"unchanged", "rollback", "bad-rollback"}:
        assert results[0].status == Status.FAIL
        assert host.reloads == [desired, previous]
        assert ("rollback failed" in results[0].detail) == (case == "bad-rollback")
        assert parent.stat().st_mode & 0o777 == 0o700
        if case == "unchanged":
            assert "stop" in results[0].detail
    else:
        assert results[0].status == (Status.ABORTED if case == "abort" else Status.FAIL)
        assert not host.reloads
        assert parent.stat().st_mode & 0o777 == (0o777 if case == "unsafe" else 0o755)
    assert files.CADDYFILE.read_text() == (desired if case == "success" else previous)


def test_admin_prepare_never_widens_directory(host: Host) -> None:
    parent = files.ADMIN_SOCKET.parent
    parent.chmod(0o500)
    try:
        assert Status.FAIL in _apply(host)
        assert parent.stat().st_mode & 0o777 == 0o500
    finally:
        parent.chmod(0o700)


def test_stopped_legacy_socket_requires_manual_inspection(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    host.installed = True
    previous = _seed().replace("|0600", "")
    files.CADDYFILE.write_text(previous)
    path = files.ADMIN_SOCKET
    monkeypatch.chdir(path.parent)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(path.name)
    path.chmod(0o200)
    before = path.lstat()
    result = caddy.apply_caddy(Runner(exec_fn=host.run_bounded), site=SITE, upstream=UPSTREAM)[0]
    assert result.status == Status.FAIL and not host.active
    assert path.lstat().st_ino == before.st_ino and path.lstat().st_mode == before.st_mode
    assert files.CADDYFILE.read_text() == previous
    assert str(path) in result.detail and "no listener" in result.detail
    assert "manually remove" in result.detail and "lhm apply caddy" in result.detail


def test_admin_migrates_stopped_legacy_config(host: Host) -> None:
    host.installed = True
    desired = _seed()
    files.CADDYFILE.write_text(desired.replace("|0600", ""))
    assert Status.FAIL not in _apply(host)
    assert files.CADDYFILE.read_text() == desired


def test_admin_parent_tightened_nonrecursively(host: Host) -> None:
    parent = files.ADMIN_SOCKET.parent
    parent.chmod(0o755)
    child = parent / "other"
    child.touch()
    child.chmod(0o644)
    assert Status.FAIL not in _apply(host)
    assert parent.stat().st_mode & 0o7777 == 0o700
    assert child.stat().st_mode & 0o7777 == 0o644


def test_admin_untrusted_ancestor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(files, "ADMIN_SOCKET", tmp_path / "state" / "admin.sock")
    tmp_path.chmod(0o777)
    with pytest.raises(caddy.CaddyError, match="unsafe directory"):
        runtime._check_admin_ancestors()


@pytest.mark.parametrize("bad", ["symlink", "owner", "file"])
def test_admin_path_blocks_activation(
    host: Host, monkeypatch: pytest.MonkeyPatch, bad: str
) -> None:
    parent = files.ADMIN_SOCKET.parent
    if bad == "symlink":
        parent.rename(parent.with_name("real"))
        parent.symlink_to(parent.with_name("real"))
    elif bad == "owner":
        monkeypatch.setattr(runtime, "_admin_owner", lambda: (os.getuid(), os.getgid() + 1))
    else:
        files.ADMIN_SOCKET.touch()
    assert Status.FAIL in _apply(host)
    assert not host.active


def test_admin_runtime_checks_socket(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    path = Path("admin.sock")
    monkeypatch.setattr(files, "ADMIN_SOCKET", path)
    monkeypatch.setattr(runtime, "_admin_owner", lambda: (os.getuid(), os.getgid()))
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen()
        path.chmod(0o660)
        with pytest.raises(caddy.CaddyError, match="socket"):
            runtime._runtime_json(os.getpid())
        path.chmod(0o200)
        with pytest.raises(caddy.CaddyError, match="socket"):
            runtime._runtime_json(os.getpid())
        path.chmod(0o600)
        with pytest.raises(caddy.CaddyError, match="running Caddy process"):
            runtime._runtime_json(os.getpid() + 1)
        path.unlink()
        path.symlink_to(tmp_path / "other")
        with pytest.raises(caddy.CaddyError, match="socket"):
            runtime._runtime_json(os.getpid())


@pytest.mark.parametrize(
    ("site", "upstream"),
    [
        (None, UPSTREAM),
        (SITE, None),
        ("*.example.com", UPSTREAM),
        ("https://example.com", UPSTREAM),
        ("example.com\n:80", UPSTREAM),
        ("example.com:443", UPSTREAM),
        ("127.0.0.1", UPSTREAM),
        ("localhost", UPSTREAM),
        (SITE, "192.168.1.1:80"),
        (SITE, "evil.example.com:80"),
        (SITE, "0.0.0.0:80"),
        (SITE, "[::]:80"),
        (SITE, "localhost:0"),
        (SITE, "localhost:65536"),
        (SITE, "127.0.0.1:80/foo"),
        (SITE, "127.0.0.1:80\nfile_server"),
        (SITE, "127.0.0.1:80@evil.example.com:80"),
        (SITE, "unix//tmp/caddy.sock"),
    ],
)
def test_first_apply_rejects_missing_or_unsafe_inputs(
    host: Host, site: str | None, upstream: str | None
) -> None:
    result = caddy.apply_caddy(Runner(exec_fn=host), site=site, upstream=upstream)
    assert result[0].status is Status.FAIL
    assert host.commands == []
    assert not files.CADDYFILE.parent.exists() and not files.INSTALL_HOLD.exists()


@pytest.mark.parametrize("dry_run_flag", [True, False])
def test_dry_run_never_touches_host(host: Host, dry_run_flag: bool) -> None:
    with mutation_mode(dry_run=not dry_run_flag):
        result = caddy.apply_caddy(
            Runner(dry_run=dry_run_flag, exec_fn=host), site=SITE, upstream=UPSTREAM
        )
    assert result[0].status is Status.PLANNED
    assert not host.commands and not files.CADDYFILE.parent.exists()
    assert not files.INSTALL_HOLD.exists()


@pytest.mark.parametrize("edit", [DEFAULT, "# lhm-managed Caddyfile\n:80\n"])
def test_unmanaged_config_is_never_overwritten(host: Host, edit: str) -> None:
    files.CADDYFILE.parent.mkdir()
    files.CADDYFILE.write_text(edit)
    assert _apply(host) == [Status.FAIL]
    assert files.CADDYFILE.read_text() == edit
    assert not files.INSTALL_HOLD.exists() and host.commands == []
    assert caddy.managed_access_log() is None


def test_managed_read_uses_selected_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(files, "ROOT_UID", os.geteuid())
    path = tmp_path / "config/Caddyfile"
    path.parent.mkdir(mode=0o755)
    assert files.read(path) is None
    path.write_text("example")
    path.chmod(0o1644)
    assert files.read(path) == "example"
    path.parent.chmod(0o775)
    with pytest.raises(caddy.CaddyError, match="unsafe directory"):
        files.read(path)


def test_existing_symlink_is_not_followed(host: Host, tmp_path: Path) -> None:
    target = tmp_path / "external"
    target.write_text(DEFAULT)
    files.CADDYFILE.parent.mkdir()
    files.CADDYFILE.symlink_to(target)
    assert _apply(host) == [Status.FAIL]
    assert not host.commands and target.read_text() == DEFAULT
    assert caddy.managed_access_log() is None


def test_first_install_guards_vendor_config_then_applies_and_is_idempotent(host: Host) -> None:
    assert _apply(host)[-1] is Status.OK
    desired = caddy.desired_conf(site=SITE, upstream=UPSTREAM)
    assert host.validated == [desired]
    assert files.CADDYFILE.read_text() == desired
    assert files.CADDYFILE.with_suffix(".bak").read_text() == DEFAULT
    assert not files.INSTALL_HOLD.exists()
    assert host.active and host.enabled
    assert not list(files.CADDYFILE.parent.glob(".lhm-caddy-*.tmp"))
    assert caddy.apply_caddy(Runner(exec_fn=host))[0].status is Status.SKIPPED
    assert host.validated == [desired]


@pytest.mark.parametrize("routes", [False, True])
@pytest.mark.parametrize("retry", [False, True])
def test_held_install_rejects_unsafe_binary_before_use(
    host: Host, routes: bool, retry: bool
) -> None:
    if retry:
        host.interrupt_on = "install"
        assert _apply(host) == [Status.FAIL]
        assert host.installed and host.masked and files.INSTALL_HOLD.exists()
        host.commands.clear()
    files.CADDY_BINARY.chmod(0o775)
    assert "unsafe Caddy service executable" in _failed_first_publish(host, routes=routes)
    assert host.installed and host.masked and files.INSTALL_HOLD.exists() and not host.active
    assert files.CADDYFILE.read_text() == DEFAULT
    assert not host.validated
    assert not any("adapt" in cmd or "validate" in cmd for cmd in host.commands)
    assert ["systemctl", "unmask", files.UNIT] not in host.commands
    assert ["systemctl", "start", files.UNIT] not in host.commands


@pytest.mark.parametrize("routes", [False, True])
@pytest.mark.parametrize(
    "version",
    [
        b"2.6.2",
        b"2.6.99",
        b"3.0.0",
        b"(devel)",
        b"2.7.0",
        b"2.7.1",
        b"2.7.2",
        b"2.7.3-rc.1",
        b"2.07.0",
        b"2.11.2\nextra",
        b"v2.11.2 h1:bad",
        b"2.11.2 trailer",
        b"timeout",
        b"\xff",
    ],
)
def test_unsupported_admin_socket_keeps_hold(host: Host, routes: bool, version: bytes) -> None:
    host.version = version
    assert "|0600" in _failed_first_publish(host, routes=routes)
    assert host.masked and files.INSTALL_HOLD.exists() and not host.active
    assert files.CADDYFILE.read_text() == DEFAULT and not host.validated
    assert ["systemctl", "unmask", files.UNIT] not in host.commands


@pytest.mark.parametrize("routes", [False, True])
def test_unsupported_admin_socket_preserves_active_site(host: Host, routes: bool) -> None:
    old = _seed(upstream="127.0.0.1:9090")
    host.installed = host.active = host.enabled = True
    host.version = b"2.6.2"
    assert "|0600" in _failed_first_publish(host, routes=routes)
    assert files.CADDYFILE.read_text() == old
    assert host.active and not host.reloads and not host.validated


@pytest.mark.parametrize("version", [b"2.7.3", b"2.11.2\n", b"v2.11.2 h1:" + b"A" * 43 + b"=\n"])
def test_supported_admin_versions(host: Host, version: bytes) -> None:
    host.version = version
    assert Status.FAIL not in _apply(host)
    assert [str(files.CADDY_BINARY), "version"] in host.commands


@pytest.mark.parametrize("account", [(0, 1001), (1001, 0)])
def test_version_refuses_privileged_account(host: Host, account: tuple[int, int]) -> None:
    host.account = account
    assert _apply(host) == [Status.FAIL]
    assert [str(files.CADDY_BINARY), "version"] not in host.commands


@pytest.mark.parametrize("mode", [0o4755, 0o2755])
def test_version_refuses_privileged_binary(host: Host, mode: int) -> None:
    files.CADDY_BINARY.chmod(mode)
    assert _apply(host) == [Status.FAIL]
    assert [str(files.CADDY_BINARY), "version"] not in host.commands


def test_locked_transaction_cannot_install(host: Host) -> None:
    with locked_target(files.CADDYFILE.parent):
        assert _apply(host) == [Status.FAIL]
    assert not host.installed and not files.INSTALL_HOLD.exists()


def test_failed_package_install_leaves_persistent_hold(host: Host) -> None:
    host.install_ok = False
    assert _apply(host) == [Status.FAIL]
    assert files.CADDYFILE.read_text() == DEFAULT
    assert files.INSTALL_HOLD.is_file() and host.masked and not host.active and not host.validated


def test_install_refuses_non_vendor_default(host: Host) -> None:
    host.install_default = "# operator installed this concurrently\n"
    assert _apply(host) == [Status.FAIL]
    assert files.CADDYFILE.read_text() == host.install_default
    assert files.INSTALL_HOLD.is_file() and not host.active and not host.validated


def test_invalid_stage_does_not_publish_or_start(host: Host) -> None:
    host.validate_ok = False
    assert _apply(host) == [Status.FAIL]
    assert files.CADDYFILE.read_text() == DEFAULT
    assert files.INSTALL_HOLD.is_file() and not host.active
    assert not list(files.CADDYFILE.parent.glob(".lhm-caddy-*.tmp"))
    host.validate_ok = True
    assert _apply(host)[-1] is Status.OK
    assert host.active and not files.INSTALL_HOLD.exists()


@pytest.mark.parametrize(("start_ok", "stays_active"), [(False, True), (True, False)])
def test_activation_failure_rolls_back_to_vendor_config_behind_hold(
    host: Host, start_ok: bool, stays_active: bool
) -> None:
    host.start_ok, host.service_stays_active = start_ok, stays_active
    assert _apply(host) == [Status.FAIL]
    assert files.CADDYFILE.read_text() == DEFAULT
    assert files.INSTALL_HOLD.exists() and not host.active and not host.enabled
    assert host.masked
    assert (["systemctl", "stop", "caddy.service"] in host.commands) == stays_active
    assert ["systemctl", "disable", "caddy.service"] in host.commands


def test_failed_reload_restores_exact_backup_and_reloads_previous_config(host: Host) -> None:
    old = _seed(upstream="127.0.0.1:9090")
    host.installed = host.active = host.enabled = True
    host.first_reload_ok = False
    assert _apply(host) == [Status.FAIL]
    assert files.CADDYFILE.read_text() == old
    assert files.CADDYFILE.with_suffix(".bak").read_text() == old
    assert host.reloads == [caddy.desired_conf(site=SITE, upstream=UPSTREAM), old]
    assert host.active and host.enabled


def test_inspect_reports_on_disk_settings_with_read_only_probes(host: Host) -> None:
    _seed()
    host.installed = host.active = host.enabled = True
    data = caddy.inspect(Runner(exec_fn=host))
    assert data["managed"] and data["active"] and data["enabled"] and data["installed"]
    assert data["site"] == SITE and data["upstream"] == UPSTREAM
    assert data["access_log"] == str(files.ACCESS_LOG) and data["roll_keep"] == 10
    assert caddy.managed_access_log() == files.ACCESS_LOG
    assert not files.ACCESS_LOG.parent.exists()
    assert [command[:2] for command in host.commands] == [
        ["apt-get", "--version"],
        ["dpkg-query", "-W"],
        ["systemctl", "show"],
    ]


def test_mismatching_live_config_is_not_skipped_or_overwritten(host: Host) -> None:
    old = _seed()
    host.installed = host.active = host.enabled = True
    host.runtime_override = '{"apps":{"unexpected":{}}}'
    assert _apply(host) == [Status.FAIL]
    assert not host.validated and not host.reloads
    assert files.CADDYFILE.read_text() == old
    assert caddy.firewall_ingress_identity(Runner(exec_fn=host)) is None


def test_active_config_evidence_uses_current_invocation_and_exact_content(host: Host) -> None:
    _seed()
    host.installed = host.active = host.enabled = True
    runner = Runner(exec_fn=host)
    info = caddy.running_config_fingerprint(runner)
    assert info is not None
    assert info.invocation_id == INVOCATION and info.site == SITE
    assert info.access_log == files.ACCESS_LOG
    assert info.wire_fingerprint == hashlib.sha256(host.runtime(99).encode()).hexdigest()
    assert not any(command[0] == "curl" for command in host.commands)
    identity = caddy.firewall_ingress_identity(runner)
    assert identity
    assert identity == caddy.firewall_ingress_identity(runner)
    host.enabled = False
    assert caddy.firewall_ingress_identity(runner) is None


def test_group_writable_managed_config_is_untrusted(host: Host) -> None:
    _seed()
    files.CADDYFILE.chmod(0o664)
    assert caddy.managed_access_log() is None
    assert _apply(host) == [Status.FAIL]
    assert not host.commands


def test_invalid_install_mask_prevents_apt(host: Host) -> None:
    host.mask_effective = False
    assert _apply(host) == [Status.FAIL]
    assert not host.installed and not host.active
    assert not any(command[0] == "env" for command in host.commands)


def test_unavailable_backend_is_reported_without_rollback(host: Host) -> None:
    host.backend_ok = False
    steps = caddy.apply_caddy(Runner(exec_fn=host), site=SITE, upstream=UPSTREAM)
    assert steps[-2].status is Status.OK
    assert steps[-1].status is Status.FAIL and "backend unavailable" in steps[-1].detail
    assert host.active and host.enabled and not host.masked


def test_incorrect_redirect_rolls_back_even_if_service_is_active(host: Host) -> None:
    host.route_ok = False
    assert _apply(host) == [Status.FAIL]
    assert not host.active and not host.enabled and host.masked
    assert files.CADDYFILE.read_text() == DEFAULT


def test_publication_sync_precedes_unmask(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    sync = files.sync_dir

    def interrupt(directory: Path) -> None:
        if directory == files.CADDYFILE.parent and host.masked:
            assert files.CADDYFILE.read_text() == host.validated[-1]
            monkeypatch.setattr(files, "sync_dir", sync)
            raise KeyboardInterrupt
        sync(directory)

    monkeypatch.setattr(files, "sync_dir", interrupt)
    assert _apply(host) == [Status.FAIL]
    assert ["systemctl", "unmask", "caddy.service"] not in host.commands
    assert files.CADDYFILE.read_text() == DEFAULT
    assert host.masked and not host.active


@pytest.mark.parametrize("phase", ["install", "start"])
def test_interrupted_first_install_remains_held(host: Host, phase: str) -> None:
    host.interrupt_on = phase
    assert _apply(host) == [Status.FAIL]
    assert host.masked and not host.active
    assert files.CADDYFILE.read_text() == DEFAULT


@pytest.mark.parametrize("initial", ["disabled", "enabled-runtime"])
def test_interruption_after_enable_restores_active_and_boot_state(host: Host, initial: str) -> None:
    old = _seed(upstream="127.0.0.1:9090")
    host.installed = host.active = True
    host.enable_state = initial
    host.interrupt_on = "enable"
    assert _apply(host) == [Status.FAIL]
    assert host.active and host.enable_state == initial
    assert files.CADDYFILE.read_text() == old


@pytest.mark.parametrize("routes", [False, True])
@pytest.mark.parametrize("drift", ["hold", "service", "config"])
def test_jail_stop_drift_blocks_publication(
    host: Host, monkeypatch: pytest.MonkeyPatch, routes: bool, drift: str
) -> None:
    previous = DEFAULT
    if drift != "hold":
        previous = _seed(upstream="127.0.0.1:9090")
        host.installed = host.active = host.enabled = True

    def stop(runner: Runner, *, revoke: bool) -> bool:
        assert revoke
        if drift == "hold":
            files.INSTALL_HOLD.unlink()
        elif drift == "service":
            host.invocation = "f" * 32
        else:
            files.CADDYFILE.write_text("external change")
        return True

    monkeypatch.setattr(fail2ban, "stop_managed_caddy_access", stop)
    detail = _failed_first_publish(host, routes=routes)
    assert "changed during validation" in detail and "re-attestation" in detail
    assert files.CADDYFILE.read_text() == ("external change" if drift == "config" else previous)
    assert not host.reloads and newest_backup(files.CADDYFILE) is None
    assert ["systemctl", "unmask", files.UNIT] not in host.commands


@pytest.mark.parametrize("stop_ok", [True, False])
def test_file_jail_stop_gates_config_publish_and_reload(
    host: Host, monkeypatch: pytest.MonkeyPatch, stop_ok: bool
) -> None:
    old = _seed(upstream="127.0.0.1:9090")
    host.installed = host.active = host.enabled = True

    def stop(runner: Runner, *, revoke: bool) -> bool:
        assert revoke
        assert files.CADDYFILE.read_text() == old
        assert not files.CADDYFILE.with_suffix(".bak").exists()
        assert not host.reloads
        with pytest.raises(BlockingIOError), locked_target(files.CADDYFILE.parent):
            pytest.fail("Caddy and fail2ban were not serialized")
        if not stop_ok:
            raise fail2ban.JailError("stop failed")
        return True

    monkeypatch.setattr(fail2ban, "stop_managed_caddy_access", stop)
    steps = caddy.apply_caddy(Runner(exec_fn=host), site=SITE, upstream=UPSTREAM)
    if stop_ok:
        assert steps[0].name == "stop managed Caddy file jail"
        assert steps[0].status is Status.CHANGED
        assert host.reloads
    else:
        assert len(steps) == 1 and steps[0].status is Status.FAIL
        assert "could not stop" in steps[0].detail
        assert not host.reloads and files.CADDYFILE.read_text() == old


@pytest.mark.parametrize("start", ["run", "run --environ"])
def test_baseline_start_ignores_caller_environment(
    host: Host, monkeypatch: pytest.MonkeyPatch, start: str
) -> None:
    monkeypatch.setenv("LHM_CROWDSEC_API_KEY", "isolated-placeholder")
    host.exec_override = f"{files.CADDY_BINARY} {start} --config {files.CADDYFILE}"
    assert _apply(host)[-1] is Status.OK
    assert host.active


@pytest.mark.parametrize("failure", ["override", "nonzero", "oserror"])
def test_unit_environment_is_private_on_failure(host: Host, failure: str) -> None:
    secret = "isolated-placeholder"
    host.unit_override = f"Environment=LHM_CROWDSEC_API_KEY={secret}\n"

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        response = host.run_bounded(cmd, timeout)
        if cmd[:3] == ["systemctl", "show", "--all"]:
            if failure == "oserror":
                raise OSError(secret)
            if failure == "nonzero":
                return subprocess.CompletedProcess(cmd, 1, response.stdout, secret)
        return response

    runner = Runner(exec_fn=execute)
    result = caddy.apply_caddy(runner, site=SITE, upstream=UPSTREAM)
    assert result[0].status is Status.FAIL
    assert all(secret not in step.detail for step in result)
    assert secret not in repr(runner.history)
    assert ["systemctl", "start", files.UNIT] not in host.commands


@pytest.mark.parametrize(
    "args",
    [
        "run --config /etc/caddy/operator.conf",
        "run --config {config} --environ",
        "run --environ --environ --config {config}",
        "run --resume --config {config}",
    ],
)
def test_unexpected_effective_start_can_never_run(host: Host, args: str) -> None:
    host.exec_override = f"{files.CADDY_BINARY} {args.format(config=files.CADDYFILE)}"
    result = caddy.apply_caddy(Runner(exec_fn=host), site=SITE, upstream=UPSTREAM)
    assert result[0].status is Status.FAIL and "unexpected effective ExecStart" in result[0].detail
    assert ["systemctl", "start", files.UNIT] not in host.commands
    assert host.masked and files.INSTALL_HOLD.exists() and files.CADDYFILE.read_text() == DEFAULT


def test_unrecognised_dropin_prevents_package_install(host: Host) -> None:
    files.INSTALL_HOLD.parent.mkdir(mode=0o755)
    (files.INSTALL_HOLD.parent / "zzz-override.conf").write_text("[Unit]\nConditionPathExists=\n")
    assert _apply(host) == [Status.FAIL]
    assert not host.installed and not files.INSTALL_HOLD.exists()


def test_stop_failure_still_retains_verified_persistent_barrier(host: Host) -> None:
    host.start_ok = host.stop_ok = False
    result = caddy.apply_caddy(Runner(exec_fn=host), site=SITE, upstream=UPSTREAM)
    assert result[0].status is Status.FAIL
    assert (
        "stop failed:" in result[0].detail
        and "persistent start barrier verified" in result[0].detail
    )
    assert host.active and host.masked and files.INSTALL_HOLD.exists()


def test_unit_directory_is_synced_between_unmask_and_hold_removal(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    sync = files.sync_dir
    order = []

    def observe(directory: Path) -> None:
        if directory == files.INSTALL_HOLD.parent.parent:
            order.append((host.masked, files.INSTALL_HOLD.exists()))
        sync(directory)

    monkeypatch.setattr(files, "sync_dir", observe)
    assert _apply(host)[-1] is Status.OK
    assert order[-1] == (False, True)
    assert not files.INSTALL_HOLD.exists()


@pytest.mark.parametrize(
    "problem", ["namespace", "foreign", "no-owner", "one-port", "partial-family"]
)
def test_firewall_ingress_rejects_unproven_listener_ownership(host: Host, problem: str) -> None:
    _seed()
    host.installed = host.active = host.enabled = True
    if problem == "namespace":
        entry = files.PROC / "99/ns/net"
        entry.unlink()
        entry.touch()
    elif problem == "foreign":
        host.listeners += 'LISTEN 0 4096 127.0.0.2:443 *:* users:(("other",pid=100,fd=4)) ino:13\n'
    elif problem == "no-owner":
        host.listeners = host.listeners.replace('users:(("caddy",pid=99,fd=4)) ', "")
    elif problem == "one-port":
        host.listeners = host.listeners.splitlines()[0]
    else:
        host.listeners = host.listeners.replace("*:443", "[::]:443").replace(
            "ino:12 v6only:0", "ino:12 v6only:1"
        )
    assert caddy.firewall_ingress_identity(Runner(exec_fn=host)) is None


@pytest.mark.parametrize(
    ("ipv6", "allowed"), [("disabled", True), ("unknown", False), ("enabled", False)]
)
def test_ingress_capability_matches_required_listener_families(
    host: Host, monkeypatch: pytest.MonkeyPatch, ipv6: network.Capability, allowed: bool
) -> None:
    _seed()
    host.installed = host.active = host.enabled = True
    monkeypatch.setattr(network, "local_ipv6_capability", lambda: ipv6)
    host.listeners = (
        host.listeners.replace("*:80", "0.0.0.0:80")
        .replace("*:443", "0.0.0.0:443")
        .replace(" v6only:0", "")
    )
    runner = Runner(exec_fn=host)
    assert bool(caddy.firewall_ingress_identity(runner)) is allowed
    if allowed:
        host.listeners = host.listeners.splitlines()[0]
        assert caddy.firewall_ingress_identity(runner) is None
    if ipv6 == "unknown":
        assert not host.commands


@pytest.mark.parametrize(
    "override",
    [
        "BindPaths=/tmp/alternate:/etc/caddy\n",
        "BindReadOnlyPaths=/tmp/alternate:/usr/bin\n",
        "RootDirectory=/alternate\n",
        "RootImage=/alternate.img\n",
        "TemporaryFileSystem=/etc\n",
        "ExtensionImages=/alternate.img\n",
        "Environment=LHM_CROWDSEC_API_KEY=isolated-placeholder\n",
        "EnvironmentFiles=/tmp/isolated-placeholder\n",
        "PassEnvironment=LHM_CROWDSEC_API_KEY\n",
        "DropInPaths=/etc/systemd/system/caddy.service.d/custom.conf\n",
        "FragmentPath=/etc/systemd/system/caddy.service\n",
    ],
)
def test_unchanged_active_caddy_is_never_enabled_under_unit_override(
    host: Host, override: str
) -> None:
    old = _seed()
    host.installed = host.active = True
    host.unit_override = override
    assert _apply(host) == [Status.FAIL]
    assert not host.enabled and files.CADDYFILE.read_text() == old
    assert not any(command[1:2] in [["enable"], ["reload"]] for command in host.commands)


def test_boot_restore_failure_does_not_skip_config_or_live_rollback(host: Host) -> None:
    old = _seed(upstream="127.0.0.1:9090")
    host.installed = host.active = True
    host.interrupt_on = "enable"
    host.boot_verification = "static"
    result = caddy.apply_caddy(Runner(exec_fn=host), site=SITE, upstream=UPSTREAM)
    assert result[0].status is Status.FAIL and "boot-state restore failed:" in result[0].detail
    assert host.active and files.CADDYFILE.read_text() == old and host.reloads[-1] == old


def test_unsafe_unit_during_rollback_blocks_unit_ops_but_restores_disk(host: Host) -> None:
    old = _seed(upstream="127.0.0.1:9090")
    host.installed = host.active = host.enabled = True

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        result = host(cmd, timeout)
        if cmd == ["systemctl", "reload", files.UNIT]:
            host.unit_override = "BindReadOnlyPaths=/tmp/test:/etc/caddy\n"
            raise KeyboardInterrupt
        return result

    result = caddy.apply_caddy(Runner(exec_fn=execute), site=SITE, upstream=UPSTREAM)
    assert result[0].status is Status.FAIL and "active-state restore failed:" in result[0].detail
    assert len(host.reloads) == 1 and files.CADDYFILE.read_text() == old


@pytest.mark.parametrize("pending", ["NeedDaemonReload", "disk-only-drop-in"])
def test_pending_unit_changes_prevent_activation_and_ingress(host: Host, pending: str) -> None:
    old = _seed()
    host.installed = host.active = True
    if pending == "NeedDaemonReload":
        host.unit_override = "NeedDaemonReload=yes\n"
    else:
        files.INSTALL_HOLD.parent.mkdir(mode=0o755)
        (files.INSTALL_HOLD.parent / "90-pending.conf").write_text("[Service]\nExecStart=\n")
    assert _apply(host) == [Status.FAIL]
    assert not host.enabled and not host.reloads and files.CADDYFILE.read_text() == old
    host.enabled = True
    assert caddy.firewall_ingress_identity(Runner(exec_fn=host)) is None


def test_change_during_enable_fails_post_enable_verification(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = _seed(upstream="127.0.0.1:9090")
    host.installed = host.active = True
    host.override_on_enable = "BindPaths=/tmp/alternate:/etc/caddy\n"
    sync = os.fsync
    synced = []

    def observe(fd: int) -> None:
        if os.path.samestat(os.fstat(fd), host.boot_link.parent.stat()):
            synced.append(not host.boot_link.is_symlink())
        sync(fd)

    def observe_when_created(fd: int) -> None:
        if host.boot_link.parent.exists():
            observe(fd)
        else:
            sync(fd)

    monkeypatch.setattr(os, "fsync", observe_when_created)
    result = caddy.apply_caddy(Runner(exec_fn=host), site=SITE, upstream=UPSTREAM)
    assert result[0].status is Status.FAIL and "unexpected Caddy systemd" in result[0].detail
    enable_at = host.commands.index(["systemctl", "enable", "--no-reload", files.UNIT])
    assert host.commands[enable_at + 1] == ["systemctl", "daemon-reload"]
    assert ["systemctl", "is-enabled", files.UNIT] in host.commands
    assert ["systemctl", "disable", files.UNIT] not in host.commands
    assert not host.enabled and not host.boot_link.is_symlink() and synced == [True]
    assert len(host.reloads) == 1 and files.CADDYFILE.read_text() == old


@pytest.mark.parametrize("replacement", ["same-target", "other-target"])
def test_restart_link_replaced_after_enable_is_left_for_manual_cleanup(
    host: Host, replacement: str
) -> None:
    _seed()
    host.installed = host.active = True
    host.override_on_enable = "NeedDaemonReload=yes\n"
    host.replace_boot_link = replacement
    result = caddy.apply_caddy(Runner(exec_fn=host), site=SITE, upstream=UPSTREAM)
    assert (
        result[0].status is Status.FAIL and "manual boot-state cleanup required" in result[0].detail
    )
    assert host.boot_link.is_symlink()
    expected = (
        files.VENDOR_UNIT_DIRS[0] / files.UNIT
        if replacement == "same-target"
        else Path("/tmp/foreign")
    )
    assert host.boot_link.readlink() == expected
    assert ["systemctl", "disable", files.UNIT] not in host.commands
