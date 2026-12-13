"""Exercise REALITY lifecycle transactions without host or network operations."""

import hashlib
import json
import os
import stat
import subprocess
from functools import partial
from pathlib import Path

import pytest
from test_singbox_integration import (
    CONFIG,
    DOMAIN_ARGS,
    DOMAINS,
    SERVICE,
    SOURCE,
    STATE,
    UNIT_PATH,
    Host,
    ProfileCaddy,
)
from test_singbox_integration import host as host
from test_singbox_integration import profile_caddy as profile_caddy

from lhm import cli
from lhm.core import singbox_profile, singbox_reality, singbox_reality_target, singbox_service
from lhm.core.runner import Runner
from lhm.core.singbox_service_host import CONFIG_STAGE
from lhm.modules import singbox_store as store

PARAMS = (
    "--reality-endpoint",
    "proxy.example.org:8443",
    "--reality-server-name",
    "sni.example.net",
    "--reality-handshake-target",
    "target.example.net:443",
)
ADD = ("--add-reality", *PARAMS)
FRESH = (*DOMAIN_ARGS, "--with-reality", *PARAMS)
PROFILE = f"{STATE}/profile.json"
RECEIPT = f"{STATE}/service.json"
VERSIONS = f"{STATE}/service.versions"
PENDING = f"{STATE}/service.pending"
BACKUP = f"{STATE}/service.config.previous"
ADDRESS = "8.8.8.8"
KEYPAIR = singbox_reality.RealityKeypair("B" * 42 + "A", "C" * 42 + "A")


class RealityHost:
    def __init__(self, host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
        self.host = host
        self.target_calls = 0
        self.keys: list[Path] = []
        self.candidates: list[bool] = []
        self.port_checks = 0
        self.foreign_port_at: int | None = None
        self.candidate_status = 0
        self.bad_invocation: int | None = None
        self.missing_listener = False
        monkeypatch.setattr(singbox_reality_target, "preflight", self.preflight)
        monkeypatch.setattr(singbox_reality, "generate_keypair", self.keypair)
        monkeypatch.setattr(cli, "Runner", partial(Runner, exec_fn=self.execute))
        monkeypatch.setattr(host, "native_check", self.native_check)
        proc_net = host.path("/proc/net")
        proc_net.mkdir()
        header = b"sl local_address rem_address st tx_queue rx_queue tr when retrnsmt uid inode\n"
        for table in ("tcp", "tcp6"):
            (proc_net / table).write_bytes(header)
        probe = singbox_service.check_reality_port

        def port(*, root: Path) -> None:
            assert root == host.root
            self.port_checks += 1
            if self.foreign_port_at != self.port_checks:
                probe(root=root)
                return
            ipv6 = proc_net / "tcp6"
            ipv6.write_bytes(header + b"0: " + b"0" * 32 + b":20FB :: 0A 0:0 00:0 0 0 0 45\n")
            try:
                probe(root=root)
            finally:
                ipv6.write_bytes(header)

        monkeypatch.setattr(singbox_service, "check_reality_port", port)
        start = host.record_start

        def record() -> None:
            start()
            if self.missing_listener or not any(
                inbound.get("tag") == singbox_profile.REALITY_TAG
                for inbound in json.loads(host.path(CONFIG).read_bytes())["inbounds"]
            ):
                return
            (host.path("/proc/100/fd") / "5").symlink_to("socket:[44]")
            with host.path("/proc/100/net/tcp").open("a") as stream:
                stream.write("  2: 00000000:20FB 00000000:0000 0A 0:0 00:0 0 0 0 44\n")

        monkeypatch.setattr(host, "record_start", record)

    def preflight(
        self,
        _runner: Runner,
        target: str,
        *,
        endpoint: str,
        server_name: str,
        domains: tuple[str, str],
    ) -> str:
        assert (target, endpoint, server_name, domains) == (
            "target.example.net:443",
            "proxy.example.org",
            "sni.example.net",
            DOMAINS,
        )
        self.target_calls += 1
        self.host.events.append("tls-proof")
        return ADDRESS

    def keypair(
        self, fd: int, expected_digest: str, *, runner: Runner
    ) -> singbox_reality.RealityKeypair:
        assert runner.exec_fn == self.execute
        binary = self.host.binary()
        assert os.pread(fd, len(binary) + 1, 0) == binary
        assert hashlib.sha256(binary).hexdigest() == expected_digest
        self.keys.append(Path(os.readlink(f"/proc/self/fd/{fd}")))
        return KEYPAIR

    def native_check(self, args: list[str]) -> int:
        host = self.host
        path = host.path(args[-1])
        if args[-1] == CONFIG:
            return Host.native_check(host, args)
        assert path == host.path(str(CONFIG_STAGE / "config.json"))
        assert args[-4:-1] == [SERVICE, "check", "--config"]
        assert host.path(PENDING).is_file()
        backup = host.path(BACKUP)
        assert backup.is_file() and stat.S_IMODE(backup.stat().st_mode) == 0o600
        applying = singbox_profile.extract_reality(path.read_bytes()) is not None
        assert applying != bool(singbox_profile.extract_reality(host.path(CONFIG).read_bytes()))
        self.candidates.append(applying)
        host.events.append("config-check")
        if applying and self.candidate_status:
            return self.candidate_status
        host.checked_candidate = host.path(SERVICE).read_bytes()
        return 0

    def execute(
        self,
        argv: list[str],
        timeout: float | None,
    ) -> subprocess.CompletedProcess[str]:
        host = self.host
        if argv[4:5] == ["/usr/bin/journalctl"] and host.invocation == self.bad_invocation:
            binary = host.running_binary
            assert binary is not None
            host.startup_errors.add(binary)
            try:
                return host.execute(argv, timeout)
            finally:
                host.startup_errors.remove(binary)
        return host.execute(argv, timeout)


@pytest.fixture
def reality_host(
    host: Host,
    profile_caddy: ProfileCaddy,
    monkeypatch: pytest.MonkeyPatch,
) -> RealityHost:
    return RealityHost(host, monkeypatch)


def _committed(host: Host) -> dict[str, object]:
    config = host.path(CONFIG).read_bytes()
    fields = singbox_profile.extract_reality(config)
    assert fields is not None and fields.handshake_ip == ADDRESS
    assert fields.server_name == "sni.example.net"
    profile = host.path(PROFILE).read_bytes()
    metadata = json.loads(host.path(RECEIPT).read_bytes())
    assert metadata["profile_sha256"] == hashlib.sha256(profile).hexdigest()
    public = json.loads(profile)
    assert public["config_sha256"] == hashlib.sha256(config).hexdigest()
    assert public["reality"] == {
        "endpoint": "proxy.example.org:8443",
        "server_name": "sni.example.net",
        "handshake_target": "target.example.net:443",
        "handshake_address": ADDRESS,
        "public_key": KEYPAIR.public_key,
    }
    assert not any(
        secret.encode() in profile for secret in (KEYPAIR.private_key, fields.uuid, fields.short_id)
    )
    assert not host.path(PENDING).exists() and not host.path(BACKUP).exists()
    return metadata


@pytest.mark.parametrize(("action", "args"), [("install", FRESH), ("configure", ADD)])
def test_preview_is_offline(
    host: Host,
    reality_host: RealityHost,
    action: str,
    args: tuple[str, ...],
) -> None:
    before = host.snapshot()
    detail = host.run(action, *args, "--dry-run", status="PLANNED")
    assert all(word in detail for word in ("0.0.0.0:8443", "target.example.net:443", "SNI"))
    assert host.snapshot() == before and not host.events and not host.commands
    assert not reality_host.keys and reality_host.target_calls == reality_host.port_checks == 0


def test_fresh_and_offline_version_rollback(
    host: Host,
    reality_host: RealityHost,
    profile_caddy: ProfileCaddy,
) -> None:
    host.run("install", *FRESH)
    metadata = _committed(host)
    retained = {path: host.path(path).read_bytes() for path in (CONFIG, PROFILE)}
    routes = profile_caddy.routes.copy()
    assert len(routes) == 2 and host.active and host.enabled
    assert reality_host.target_calls == len(reality_host.keys) == 1
    assert reality_host.keys[0] != host.path(SERVICE)
    host.run("install", *FRESH, status="FAIL")
    host.version = "1.2.4"
    host.run("update")
    host.online = False
    host.run("update", "--rollback")
    assert _committed(host)["version"] == metadata["version"]
    assert all(host.path(path).read_bytes() == value for path, value in retained.items())
    assert profile_caddy.routes == routes
    host.run("uninstall")
    assert not profile_caddy.routes
    assert all(host.path(path).read_bytes() == value for path, value in retained.items())
    assert "managed dual-domain" in host.run("configure", *ADD, status="FAIL")
    host.online = True
    host.run("install", *DOMAIN_ARGS)
    assert _committed(host)["version"] == metadata["version"]
    assert all(host.path(path).read_bytes() == value for path, value in retained.items())
    assert profile_caddy.routes == routes
    assert reality_host.target_calls == len(reality_host.keys) == 1


@pytest.mark.parametrize("active", [False, True])
@pytest.mark.parametrize("legacy", [False, True])
def test_reenable_rejects_stale_caddy_before_pending(
    host: Host,
    reality_host: RealityHost,
    profile_caddy: ProfileCaddy,
    active: bool,
    legacy: bool,
) -> None:
    host.run("install", *FRESH)
    host.active, host.enabled = active, False
    host.checked_candidate = host.path(SERVICE).read_bytes()
    profile_caddy.permissions_ok = legacy
    profile_caddy.legacy = legacy
    host.events.clear()
    detail = host.run("install", *DOMAIN_ARGS, status="FAIL")
    assert not host.path(PENDING).exists() and "enable" not in host.events
    assert "Caddyfile" in detail and "retry" in detail
    profile_caddy.permissions_ok = True
    profile_caddy.legacy = False
    host.run("install", *DOMAIN_ARGS)
    assert host.active and host.enabled and not host.path(PENDING).exists()


@pytest.mark.parametrize("drift", [None, "caddy", "config", "profile", "receipt"])
def test_reenable_rechecks_bindings_at_the_final_start_gate(
    host: Host,
    reality_host: RealityHost,
    profile_caddy: ProfileCaddy,
    monkeypatch: pytest.MonkeyPatch,
    drift: str | None,
) -> None:
    host.run("install", *FRESH)
    host.active = host.enabled = False
    host.checked_candidate = host.path(SERVICE).read_bytes()
    invocation = host.invocation
    original = singbox_service.readiness_checkpoint

    def checkpoint(
        runner: Runner, *, allow_reality: bool = False, root: Path = Path("/")
    ) -> singbox_service.StartupCheckpoint | None:
        result = original(runner, allow_reality=allow_reality, root=root)
        if drift == "caddy":
            profile_caddy.base = ("base.example.org", "127.0.0.1:8081")
        elif drift == "config":
            with host.path(CONFIG).open("ab") as stream:
                stream.write(b"\n")
        elif drift in {"profile", "receipt"}:
            path, field = (
                (PROFILE, "config_sha256") if drift == "profile" else (RECEIPT, "profile_sha256")
            )
            metadata = json.loads(host.path(path).read_bytes())
            metadata[field] = "0" * 64
            host.path(path).write_text(json.dumps(metadata))
        return result

    monkeypatch.setattr(singbox_service, "readiness_checkpoint", checkpoint)
    host.events.clear()
    host.run("install", *DOMAIN_ARGS, status="FAIL" if drift else "CHANGED")
    assert ("enable" in host.events) is (drift is None)
    assert (host.active, host.enabled, host.invocation) == (
        (True, True, invocation + 1) if drift is None else (False, False, invocation)
    )


@pytest.mark.parametrize(
    ("active", "enabled"),
    [(True, True), (True, False), (False, True), (False, False)],
)
def test_retrofit_and_idempotence(
    host: Host,
    reality_host: RealityHost,
    profile_caddy: ProfileCaddy,
    active: bool,
    enabled: bool,
) -> None:
    host.run("install", *DOMAIN_ARGS)
    host.version = "1.2.4"
    host.run("update")
    host.active, host.enabled, host.online = active, enabled, False
    old = json.loads(host.path(RECEIPT).read_bytes())
    unchanged = {path: host.path(path).read_bytes() for path in (VERSIONS, SERVICE, UNIT_PATH)}
    web_sockets = json.loads(host.path(CONFIG).read_bytes())["inbounds"]
    routes = profile_caddy.routes.copy()
    host.events.clear()
    host.run("configure", *ADD)
    metadata = _committed(host)
    assert {k: v for k, v in metadata.items() if k != "profile_sha256"} == {
        k: v for k, v in old.items() if k != "profile_sha256"
    }
    assert all(host.path(path).read_bytes() == value for path, value in unchanged.items())
    assert json.loads(host.path(CONFIG).read_bytes())["inbounds"][:2] == web_sockets
    assert profile_caddy.routes == routes and (host.active, host.enabled) == (active, enabled)
    assert host.events == [
        "check",
        "tls-proof",
        "config-check",
        *(["try-restart"] if active else []),
    ]
    assert reality_host.candidates == [True] and reality_host.keys == [host.path(SERVICE)]
    snapshot = host.snapshot()
    host.run("configure", *ADD, status="SKIPPED")
    profile_caddy.permissions_ok = False
    assert "install" in host.run("configure", *ADD, status="FAIL")
    assert not profile_caddy.permissions_ok
    profile_caddy.permissions_ok = True
    assert "refusing to replace" in host.run(
        "configure", *ADD[:-1], "other.example.net:443", status="FAIL"
    )
    assert host.snapshot() == snapshot and reality_host.target_calls == len(reality_host.keys) == 1


@pytest.mark.parametrize("phase", ["foreign-port", "native-check", "known-startup", "late-port"])
def test_retrofit_rejection_preserves_previous_config(
    host: Host,
    reality_host: RealityHost,
    profile_caddy: ProfileCaddy,
    phase: str,
) -> None:
    host.run("install", *DOMAIN_ARGS)
    old = {path: host.path(path).read_bytes() for path in (CONFIG, PROFILE, RECEIPT, SERVICE)}
    routes = profile_caddy.routes.copy()
    invocation = host.invocation
    if phase == "foreign-port":
        reality_host.foreign_port_at = 1
    elif phase == "native-check":
        reality_host.candidate_status = 1
    elif phase == "known-startup":
        reality_host.bad_invocation = invocation + 1
    else:
        reality_host.foreign_port_at = 3
    host.events.clear()
    detail = host.run("configure", *ADD, status="FAIL")
    assert "unresolved" not in detail
    assert host.active and host.enabled and profile_caddy.routes == routes
    assert all(host.path(path).read_bytes() == value for path, value in old.items())
    assert not host.path(PENDING).exists() and not host.path(BACKUP).exists()
    if phase in {"known-startup", "late-port"}:
        assert reality_host.candidates == [True, False]
        assert not host.path(str(CONFIG_STAGE)).exists()
    if phase == "late-port":
        assert "previous config restored" in detail
    assert host.events.count("try-restart") == (2 if phase == "known-startup" else 0)
    if phase == "foreign-port":
        assert not reality_host.keys and reality_host.target_calls == 0


def test_late_port_recovery_refuses_canonical_config_drift(
    host: Host,
    reality_host: RealityHost,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host.run("install", *DOMAIN_ARGS)
    old = host.path(CONFIG).read_bytes()
    reality_host.foreign_port_at = 3
    port_check = singbox_service.check_reality_port
    edits: list[bytes] = []

    def edit_on_occupied_port(*, root: Path) -> None:
        try:
            port_check(root=root)
        except singbox_service.ServiceError:
            edit = host.path(CONFIG).read_bytes() + b"\n"
            host.path(CONFIG).write_bytes(edit)
            edits.append(edit)
            raise

    monkeypatch.setattr(singbox_service, "check_reality_port", edit_on_occupied_port)
    detail = host.run("configure", *ADD, status="FAIL")
    assert "config does not match the sing-box profile digest" in detail and "unresolved" in detail
    assert edits == [host.path(CONFIG).read_bytes()]
    assert host.path(PENDING).is_file() and host.path(BACKUP).read_bytes() == old
    assert reality_host.candidates == [True] and not host.restarts


@pytest.mark.parametrize("published", [False, True], ids=["pre-link", "post-link"])
def test_crash_while_writing_backup_never_exposes_untracked_config(
    host: Host,
    reality_host: RealityHost,
    monkeypatch: pytest.MonkeyPatch,
    published: bool,
) -> None:
    host.run("install", *DOMAIN_ARGS)
    old = host.path(CONFIG).read_bytes()
    fsync = os.fsync
    observed_names: list[list[str]] = []

    class Crash(BaseException):
        pass

    def cut_after_write(fd: int) -> None:
        info = os.fstat(fd)
        ref = Path(f"/proc/self/fd/{fd}")
        named = Path(os.readlink(ref))
        before_link = (
            stat.S_ISREG(info.st_mode)
            and named.parent == host.path(STATE)
            and ref.read_bytes() == old
        )
        after_link = (
            stat.S_ISDIR(info.st_mode) and named == host.path(STATE) and host.path(BACKUP).exists()
        )
        cut = after_link if published else before_link
        if cut:
            pending = json.loads(host.path(PENDING).read_bytes())
            assert pending["config"]["backup"] == Path(BACKUP).name
            observed_names.append(
                [
                    path.name
                    for path in host.path(STATE).iterdir()
                    if path.is_file() and path.read_bytes() == old
                ]
            )
            raise Crash
        fsync(fd)

    monkeypatch.setattr(os, "fsync", cut_after_write)
    with pytest.raises(Crash):
        host.run("configure", *ADD)
    assert len(observed_names) == 1 and set(observed_names[0]) <= {Path(BACKUP).name}
    assert host.path(CONFIG).read_bytes() == old and host.path(PENDING).is_file()
    if published:
        assert host.path(BACKUP).read_bytes() == old
        assert stat.S_IMODE(host.path(BACKUP).stat().st_mode) == 0o600
    assert not reality_host.candidates and not host.restarts
    assert "unresolved" in host.run("configure", *ADD, status="FAIL")


def test_backup_does_not_clobber_a_late_occupant(
    host: Host,
    reality_host: RealityHost,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host.run("install", *DOMAIN_ARGS)
    old = host.path(CONFIG).read_bytes()
    fsync = os.fsync
    sentinel = b"not this transaction's backup"

    def occupy_backup(fd: int) -> None:
        fsync(fd)
        if (
            Path(os.readlink(f"/proc/self/fd/{fd}")) == host.path(STATE)
            and host.path(PENDING).is_file()
            and not host.path(BACKUP).exists()
        ):
            host.path(BACKUP).write_bytes(sentinel)

    monkeypatch.setattr(os, "fsync", occupy_backup)
    assert "unresolved" in host.run("configure", *ADD, status="FAIL")
    assert host.path(BACKUP).read_bytes() == sentinel and host.path(CONFIG).read_bytes() == old
    assert not reality_host.candidates and not host.restarts


@pytest.mark.parametrize("phase", ["crash", "ambiguous-job", "missing-listener", "partial-commit"])
def test_unresolved_transaction_blocks_retry(
    host: Host,
    reality_host: RealityHost,
    monkeypatch: pytest.MonkeyPatch,
    phase: str,
) -> None:
    host.run("install", *DOMAIN_ARGS)
    old = host.path(CONFIG).read_bytes()

    class Crash(BaseException):
        pass

    if phase == "crash":
        publish = singbox_service.replace_config

        def crash(
            runner: Runner,
            expected: singbox_service.ConfigSnapshot,
            data: bytes,
            *,
            confirmed: bool,
            allow_reality: bool,
            root: Path,
        ) -> None:
            publish(
                runner, expected, data, confirmed=confirmed, allow_reality=allow_reality, root=root
            )
            raise Crash

        monkeypatch.setattr(singbox_service, "replace_config", crash)
        with pytest.raises(Crash):
            host.run("configure", *ADD)
    else:
        if phase == "ambiguous-job":
            host.restart_drift = "competing"
        elif phase == "missing-listener":
            reality_host.missing_listener = True
        else:
            write = store.atomic

            def write_error(path: Path, content: bytes, mode: int, *, replace: bool = True) -> None:
                if path == host.path(RECEIPT):
                    raise OSError("fixture could not commit service receipt")
                write(path, content, mode, replace=replace)

            monkeypatch.setattr(store, "atomic", write_error)
        assert "unresolved" in host.run("configure", *ADD, status="FAIL")
    assert host.path(PENDING).is_file() and host.path(BACKUP).read_bytes() == old
    assert KEYPAIR.private_key.encode() not in host.path(PENDING).read_bytes()
    assert singbox_profile.extract_reality(host.path(CONFIG).read_bytes()) is not None
    before = host.snapshot(), list(host.events)
    assert "unresolved" in host.run("configure", *ADD, status="FAIL")
    assert (host.snapshot(), host.events) == before
    assert host.events.count("try-restart") == (0 if phase == "crash" else 1)


def test_unmanaged_config_cannot_be_adopted(
    host: Host,
    reality_host: RealityHost,
) -> None:
    host.profile = False
    host.run("install", "--type", "service", "--config", SOURCE)
    before = host.snapshot()
    assert "managed dual-domain" in host.run("configure", *ADD, status="FAIL")
    assert host.snapshot() == before and not reality_host.keys
    assert reality_host.target_calls == reality_host.port_checks == 0


def test_explicit_config_does_not_authorize_reality(host: Host, reality_host: RealityHost) -> None:
    settings = singbox_reality.RealitySettings(PARAMS[1], PARAMS[3], PARAMS[5])
    host.path(SOURCE).write_bytes(
        singbox_profile.add_reality(singbox_profile.generate_config(), settings, ADDRESS, KEYPAIR)
    )
    before = host.snapshot()
    assert "REALITY" in host.run("install", "--type", "service", "--config", SOURCE, status="FAIL")
    assert host.snapshot() == before and not host.events
    assert reality_host.target_calls == reality_host.port_checks == 0


def test_caddy_drift_prevents_candidate_authorization(
    host: Host,
    reality_host: RealityHost,
    profile_caddy: ProfileCaddy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host.run("install", *DOMAIN_ARGS)
    old = host.snapshot()
    invocation = host.invocation

    def drift(
        runner: Runner, target: str, *, endpoint: str, server_name: str, domains: tuple[str, str]
    ) -> str:
        profile_caddy.base = ("base.example.org", "127.0.0.1:8081")
        return reality_host.preflight(
            runner,
            target,
            endpoint=endpoint,
            server_name=server_name,
            domains=domains,
        )

    monkeypatch.setattr(singbox_reality_target, "preflight", drift)
    assert "Caddy changed" in host.run("configure", *ADD, status="FAIL")
    assert host.snapshot() == old and host.invocation == invocation
    assert not reality_host.candidates and not reality_host.keys
