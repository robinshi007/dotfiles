"""Caddy service, installation hold and runtime verification."""

import hashlib
import json
import os
import pwd
import re
import socket
import stat
import struct
from dataclasses import dataclass, replace
from pathlib import Path
from time import monotonic
from typing import Literal

from lhm.core import caddy_files as files
from lhm.core import network
from lhm.core.caddy_config import CaddyError as CaddyError
from lhm.core.caddy_files import PACKAGE, UNIT
from lhm.core.caddy_probe import verify_route
from lhm.core.files import (
    ensure_dir,
    remove_file,
    render_template,
    write_dropin,
)
from lhm.core.runner import CommandError, Runner
from lhm.core.runner_process import StreamError

_SERVICE_FIELDS = "ActiveState,UnitFileState,LoadState,InvocationID,MainPID"
_NO_UNIT_OVERRIDES = (
    "ExecCondition",
    "ExecStartPre",
    "ExecStartPost",
    "ExecStop",
    "ExecStopPost",
    "RootDirectory",
    "RootImage",
    "RootImageOptions",
    "BindPaths",
    "BindReadOnlyPaths",
    "TemporaryFileSystem",
    "MountImages",
    "ExtensionImages",
    "ExtensionDirectories",
    "InaccessiblePaths",
    "ReadOnlyPaths",
    "ReadWritePaths",
    "ExecPaths",
    "NoExecPaths",
    "ConfigurationDirectory",
    "StateDirectory",
    "RuntimeDirectory",
    "CacheDirectory",
    "LogsDirectory",
    "Environment",
    "EnvironmentFiles",
    "PassEnvironment",
    "PAMName",
)
_EXEC_FIELDS = ",".join(
    (
        "ExecStart",
        "ExecReload",
        "User",
        "FragmentPath",
        "DropInPaths",
        "NeedDaemonReload",
        *_NO_UNIT_OVERRIDES,
    )
)


@dataclass(frozen=True)
class RunningConfig:
    invocation_id: str
    fingerprint: str
    site: str
    access_log: Path
    wire_fingerprint: str


@dataclass(frozen=True)
class Service:
    active: bool
    enable: str
    load: str
    invocation_id: str
    pid: int


def _hold_content() -> str:
    return render_template("caddy-install-hold.conf.tmpl", hold=str(files.INSTALL_HOLD))


def installation_held() -> bool:
    content = files.read(files.INSTALL_HOLD)
    if content is not None and content != _hold_content():
        raise CaddyError(f"refusing to change unmanaged installation hold: {files.INSTALL_HOLD}")
    return content is not None


def check_unit_dropins(runner: Runner) -> None:
    paths = runner.capture(["systemctl", "show", "--property=UnitPath", "--value"]).split()
    if str(files.INSTALL_HOLD.parent.parent) not in paths or not all(
        Path(p).is_absolute() for p in paths
    ):
        raise CaddyError("cannot verify systemd unit drop-in search paths")
    for root in map(Path, paths):
        for directory in (root / "service.d", root / f"{UNIT}.d"):
            try:
                overrides = [
                    p
                    for p in directory.iterdir()
                    if p.suffix == ".conf" and p != files.INSTALL_HOLD
                ]
            except FileNotFoundError:
                continue
            if overrides:
                raise CaddyError(f"unexpected on-disk Caddy systemd drop-in: {overrides[0]}")


def _mask_on_disk() -> bool:
    with files.trusted_dir(files.INSTALL_HOLD.parent.parent) as parent:
        try:
            return os.readlink(UNIT, dir_fd=parent) == "/dev/null"
        except FileNotFoundError:
            return False


def verify_binary() -> None:
    with files.trusted_dir(files.CADDY_BINARY.parent) as parent:
        binary = os.stat(files.CADDY_BINARY.name, dir_fd=parent, follow_symlinks=False)
        if (
            not stat.S_ISREG(binary.st_mode)
            or binary.st_uid != files.ROOT_UID
            or binary.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022)
            or not binary.st_mode & stat.S_IXUSR
        ):
            raise CaddyError(f"unsafe Caddy service executable: {files.CADDY_BINARY}")


def verify_exec(runner: Runner) -> Path:
    check_unit_dropins(runner)
    verify_binary()
    # Even rejected unit settings can contain credentials.
    private = replace(runner, history=[], planned=[], verbose=False)
    try:
        output = private.capture(["systemctl", "show", "--all", f"--property={_EXEC_FIELDS}", UNIT])
    except (CommandError, OSError, UnicodeError):
        raise CaddyError("could not inspect effective Caddy unit settings") from None
    fields = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    if fields.get("NeedDaemonReload") != "no":
        raise CaddyError("Caddy effective unit has pending or unverified systemd changes")
    fragment = Path(fields.get("FragmentPath", ""))
    if (
        fragment not in {directory / UNIT for directory in files.VENDOR_UNIT_DIRS}
        or files.read(fragment) is None
    ):
        raise CaddyError("Caddy service is not using a trusted distro unit fragment")
    dropins = fields.get("DropInPaths", "").split()
    if dropins and (dropins != [str(files.INSTALL_HOLD)] or not installation_held()):
        raise CaddyError("unexpected Caddy systemd drop-ins")
    if fields.get("User") != "caddy" or any(fields.get(key) for key in _NO_UNIT_OVERRIDES):
        raise CaddyError("unexpected Caddy systemd account, mount, environment or lifecycle hook")
    for key, commands in (
        (
            "ExecStart",
            (f"run --config {files.CADDYFILE}", f"run --environ --config {files.CADDYFILE}"),
        ),
        ("ExecReload", (f"reload --config {files.CADDYFILE} --force",)),
    ):
        prefixes = tuple(
            f"{{ path={files.CADDY_BINARY} ; argv[]={files.CADDY_BINARY} {arguments} ; "
            "ignore_errors=no ;"
            for arguments in commands
        )
        text = fields.get(key, "")
        if not text.startswith(prefixes) or text.count("{") != 1 or text.count("}") != 1:
            raise CaddyError(f"unexpected effective {key} for {UNIT}")
    return fragment


def set_hold(runner: Runner, *, held: bool, require_inactive: bool = True) -> None:
    was_held = installation_held()
    if held:
        ensure_dir(files.INSTALL_HOLD.parent, mode=0o755)
        with files.trusted_dir(files.INSTALL_HOLD.parent) as fd:
            write_dropin(files.INSTALL_HOLD, _hold_content(), mode=0o644)
            os.fsync(fd)
        # Check the filesystem, not only the manager's cached unit state.
        files.sync_dir(files.INSTALL_HOLD.parent.parent)
        runner.run(["systemctl", "mask", UNIT])
        runner.run(["systemctl", "daemon-reload"])
        verify_held(runner, require_inactive=require_inactive)
        files.sync_dir(files.INSTALL_HOLD.parent.parent)
    elif was_held:
        # Never release the hard mask before the validated config is durable.
        files.sync_dir(files.CADDYFILE.parent)
        check_unit_dropins(runner)
        runner.run(["systemctl", "unmask", UNIT])
        if _mask_on_disk():
            raise CaddyError(f"persistent mask remains in place for {UNIT}")
        files.sync_dir(files.INSTALL_HOLD.parent.parent)
        runner.run(["systemctl", "daemon-reload"])
        # The condition remains in effect while inspecting the unmasked unit.
        verify_exec(runner)
        with files.trusted_dir(files.INSTALL_HOLD.parent) as fd:
            remove_file(files.INSTALL_HOLD)
            os.fsync(fd)
        runner.run(["systemctl", "daemon-reload"])


def packaged_default(runner: Runner, text: str) -> bool:
    # dpkg records a checksum of the vendor conffile, not of the host's edits.
    conffiles = runner.capture(["dpkg-query", "-W", "-f=${Conffiles}", PACKAGE])
    digest = hashlib.md5(text.encode("utf-8"), usedforsecurity=False).hexdigest()
    return any(line.split() == [str(files.CADDYFILE), digest] for line in conffiles.splitlines())


def service(runner: Runner) -> Service:
    result = runner.run(["systemctl", "show", f"--property={_SERVICE_FIELDS}", UNIT], check=False)
    fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    load = fields.get("LoadState", "")
    active = fields.get("ActiveState", "")
    if (not result.ok and load != "not-found") or active not in {"active", "inactive", "failed"}:
        raise CaddyError(f"cannot determine stable status of {UNIT}")
    raw_pid = fields.get("MainPID", "")
    return Service(
        active == "active",
        fields.get("UnitFileState", ""),
        load,
        fields.get("InvocationID", ""),
        int(raw_pid) if raw_pid.isascii() and raw_pid.isdigit() else 0,
    )


def verify_held(runner: Runner, *, require_inactive: bool = True) -> None:
    held = service(runner)
    if (
        not _mask_on_disk()
        or (require_inactive and held.active)
        or held.load != "masked"
        or held.enable != "masked"
    ):
        raise CaddyError(f"installation hold is not effective for {UNIT}")


def config_fingerprint(text: str) -> str:
    try:
        value = json.loads(text)
    except ValueError as exc:
        raise CaddyError("Caddy did not return valid configuration JSON") from exc
    if not isinstance(value, dict) or "apps" not in value:
        raise CaddyError("Caddy did not return a complete configuration")
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def _expected(runner: Runner, config: Path) -> str:
    return config_fingerprint(
        runner.capture(
            [str(files.CADDY_BINARY), "adapt", "--config", str(config), "--adapter", "caddyfile"]
        )
    )


def _admin_owner() -> tuple[int, int]:
    try:
        return pwd.getpwnam("caddy").pw_uid, files.caddy_gid()
    except KeyError as exc:
        raise CaddyError("missing caddy account") from exc


def verify_admin_version(runner: Runner) -> None:
    """Screen the trusted binary; only the live socket proves the requested mode."""
    uid, gid = _admin_owner()
    if uid <= 0 or gid <= 0:
        raise CaddyError("Caddy version check requires a non-root caddy UID and GID")
    failure = (
        "unsupported or unknown Caddy version; install a trusted stable Caddy 2.x "
        "release >= 2.7.3 supporting Unix socket |0600 and retry"
    )
    try:
        result = runner.stream(
            [str(files.CADDY_BINARY), "version"],
            cwd=Path("/"),
            # Without HOME, even `version` emits a config-directory warning.
            env={"HOME": "/nonexistent"},
            uid=uid,
            gid=gid,
            groups=(),
            timeout=2,
            max_output=1024,
        )
    except StreamError as exc:
        raise CaddyError(failure) from exc
    # Debian prints bare semver; upstream includes the Go module checksum.
    version = re.fullmatch(
        rb"(v)?2\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
        rb"(?(1) h1:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=)\n?",
        result.stdout,
    )
    if not result.ok or result.stderr or not version or (int(version[2]), int(version[3])) < (7, 3):
        raise CaddyError(failure)


def _check_admin_ancestors() -> None:
    for path in reversed(files.ADMIN_SOCKET.parent.parents):
        with files.trusted_dir(path):
            pass


def check_admin_path(
    *, prepare: bool, legacy: Literal["preflight", "restore"] | None = None, inactive: bool = False
) -> None:
    _check_admin_ancestors()
    owner = _admin_owner()
    parent = files.ADMIN_SOCKET.parent
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        directory = os.fstat(fd)
        if (directory.st_uid, directory.st_gid) != owner:
            raise CaddyError(f"wrong Caddy admin directory owner: {parent}")
        mode = stat.S_IMODE(directory.st_mode)
        if legacy == "preflight":
            if mode not in (0o700, 0o755):
                raise CaddyError(f"unsafe legacy Caddy admin directory: {parent}")
        elif mode != 0o700 and (not prepare or mode & 0o700 != 0o700):
            raise CaddyError(f"Caddy admin directory must be 0700: {parent}")
        try:
            node = os.stat(files.ADMIN_SOCKET.name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            if not prepare or legacy:
                raise
        else:
            if (
                inactive
                and stat.S_ISSOCK(node.st_mode)
                and (node.st_uid, node.st_gid) == owner
                and stat.S_IMODE(node.st_mode) == 0o200
            ):
                raise CaddyError(
                    f"legacy 0200 socket remains at {files.ADMIN_SOCKET}; confirm caddy.service "
                    "is stopped and no listener uses this path, then manually remove only "
                    "the verified stale socket and rerun lhm apply caddy"
                )
            if (
                not stat.S_ISSOCK(node.st_mode)
                or (node.st_uid, node.st_gid) != owner
                or stat.S_IMODE(node.st_mode) != (0o200 if legacy else 0o600)
            ):
                raise CaddyError(f"unsafe Caddy admin socket: {files.ADMIN_SOCKET}")
        if prepare and mode != 0o700:
            os.fchmod(fd, 0o700)
            if stat.S_IMODE(os.fstat(fd).st_mode) != 0o700:
                raise CaddyError(f"Caddy admin directory must be 0700: {parent}")
    finally:
        os.close(fd)


def caller_runtime_fingerprint(pid: int) -> str:
    """Verify a disposable Caddy instance running as the caller, not the system account."""
    node = files.ADMIN_SOCKET.lstat()
    if (
        not stat.S_ISSOCK(node.st_mode)
        or stat.S_IMODE(node.st_mode) != 0o600
        or (node.st_uid, node.st_gid) != (os.geteuid(), os.getegid())
    ):
        raise CaddyError("unsafe lab admin socket")
    return config_fingerprint(_admin_response(pid))


def _runtime_json(pid: int) -> str:
    check_admin_path(prepare=False)
    return _admin_response(pid)


def _admin_response(pid: int) -> str:
    """Fetch one bounded HTTP response from the actual systemd MainPID."""
    limit = 1 << 20
    deadline = monotonic() + 3.0
    data = bytearray()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(3.0)
        conn.connect(str(files.ADMIN_SOCKET))
        raw_peer = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        peer, _, _ = struct.unpack("3i", raw_peer)
        if peer != pid:
            raise CaddyError("the admin socket is not owned by the running Caddy process")
        conn.settimeout(max(0.0, deadline - monotonic()))
        conn.sendall(b"GET /config/ HTTP/1.0\r\nHost:\r\nConnection: close\r\n\r\n")
        while len(data) < limit:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise CaddyError("timed out reading the Caddy admin socket")
            conn.settimeout(remaining)
            part = conn.recv(min(65536, limit - len(data)))
            if not part:
                header, sep, body = data.partition(b"\r\n\r\n")
                if not sep or not header.startswith(b"HTTP/1.0 200 "):
                    raise CaddyError("Caddy admin socket did not return HTTP 200")
                return body.decode("utf-8")
            data.extend(part)
    raise CaddyError("Caddy admin response exceeded the size limit")


def verify_runtime(
    runner: Runner,
    expected: str,
    *,
    require_enabled: bool = False,
    legacy: Literal["preflight", "restore"] | None = None,
) -> tuple[str, str]:
    before = service(runner)
    if require_enabled and before.enable != "enabled":
        raise CaddyError(f"could not verify enabled boot state of {UNIT}")
    if (
        not before.active
        or before.load != "loaded"
        or before.pid <= 1
        or not re.fullmatch(r"[a-f0-9]{32}", before.invocation_id)
    ):
        raise CaddyError(f"{UNIT} is not running with a known invocation")
    if before.invocation_id == "0" * 32:
        raise CaddyError(f"{UNIT} has no invocation ID")
    try:
        if legacy:
            check_admin_path(prepare=False, legacy=legacy)
            runtime = _admin_response(before.pid)
        else:
            runtime = _runtime_json(before.pid)
    except OSError as exc:
        raise CaddyError(
            "could not read the running Caddy config from its local admin socket"
        ) from exc
    if config_fingerprint(runtime) != expected:
        raise CaddyError("running Caddy config differs from the validated config")
    after = service(runner)
    if require_enabled and after.enable != "enabled":
        raise CaddyError(f"could not verify enabled boot state of {UNIT}")
    if (
        not after.active
        or after.load != "loaded"
        or after.invocation_id != before.invocation_id
        or after.pid != before.pid
    ):
        raise CaddyError(f"{UNIT} changed invocation during verification")
    return after.invocation_id, hashlib.sha256(runtime.rstrip("\n").encode("utf-8")).hexdigest()


def checked_runtime(runner: Runner, before: Service, *, previous: str | None = None) -> str | None:
    if not before.active:
        return None
    verify_exec(runner)
    migrating = files.legacy_admin(previous)
    if migrating and files.read(files.CADDYFILE) != previous:
        raise CaddyError("Caddyfile changed before admin socket migration")
    expected = _expected(runner, files.CADDYFILE)
    invocation, _ = verify_runtime(runner, expected, legacy="preflight" if migrating else None)
    if migrating and files.read(files.CADDYFILE) != previous:
        raise CaddyError("Caddyfile changed during admin socket migration")
    if invocation != before.invocation_id:
        raise CaddyError("running Caddy invocation changed; refusing to overwrite it")
    return expected


def running_config_fingerprint(runner: Runner) -> RunningConfig | None:
    """Attest to the current managed config, not the operator's ingress topology."""
    try:
        text = files.read(files.CADDYFILE)
        settings = files.managed_settings(text)
        if settings is None or installation_held():
            return None
        fingerprint = _expected(runner, files.CADDYFILE)
        invocation, wire_fingerprint = verify_runtime(runner, fingerprint)
        if files.read(files.CADDYFILE) == text and not installation_held():
            return RunningConfig(
                invocation, fingerprint, settings[0], files.ACCESS_LOG, wire_fingerprint
            )
    except (CommandError, OSError, ValueError):
        pass
    return None


def _listener_identity(
    runner: Runner, pid: int, ipv6: network.Capability
) -> tuple[tuple[int, str, str], ...]:
    if ipv6 == "unknown":
        raise CaddyError("IPv6 capability is unknown")
    pid_ns = (files.PROC / str(pid) / "ns/net").stat()
    self_ns = (files.PROC / "self/ns/net").stat()
    host_ns = (files.PROC / "1/ns/net").stat()
    if not os.path.samestat(pid_ns, self_ns) or not os.path.samestat(pid_ns, host_ns):
        raise CaddyError("Caddy does not share the host network namespace")
    output = runner.capture(
        ["ss", "-H", "-lntpe", "-O", "( sport = :80 or sport = :443 )"], timeout=4
    )
    seen: set[tuple[int, str, str]] = set()
    for line in output.splitlines():
        columns = line.split()
        if len(columns) < 6 or columns[0] != "LISTEN":
            raise CaddyError("cannot parse a Caddy ingress listener")
        host, _, port = columns[3].rpartition(":")
        v6_only = bool(re.search(r"\bv6only:1\b", line))
        if ipv6 == "disabled" and host.startswith("[") and v6_only:
            continue  # Not an IPv4 listener or a family UFW would open.
        owners = {int(owner) for owner in re.findall(r"\bpid=(\d+),fd=\d+", line)}
        inode = re.search(r"\bino:([1-9]\d*)\b", line)
        if port not in {"80", "443"} or owners != {pid} or inode is None:
            raise CaddyError("a Caddy ingress port has an unverified listener")
        if host in {"*", "[::]"} and re.search(r"\bv6only:0\b", line):
            family = "dual"
        elif host == "[::]" and v6_only:
            family = "v6"
        elif host == "0.0.0.0":
            family = "v4"
        else:
            raise CaddyError("Caddy ingress lacks a verified wildcard listener")
        seen.add((int(port), family, inode[1]))
    for port in (80, 443):
        families = {family for bound, family, _ in seen if port == bound}
        covered = (
            families in ({"dual"}, {"v4", "v6"})
            if ipv6 == "enabled"
            else bool(families & {"dual", "v4"})
        )
        if not covered:
            raise CaddyError("Caddy lacks verified listeners for every required ingress family")
    return tuple(sorted(seen))


def firewall_ingress_identity(runner: Runner) -> str | None:
    """Identity of a verified public site and service invocation, without public probes."""
    settings = files.read_managed()
    if settings is None:
        return None
    try:
        ipv6 = network.local_ipv6_capability()
        if ipv6 == "unknown":
            return None
        verify_exec(runner)
        before = service(runner)
        if not before.active or before.load != "loaded" or before.enable != "enabled":
            return None
        sockets = _listener_identity(runner, before.pid, ipv6)
        verify_route(runner, settings[0])
        active = running_config_fingerprint(runner)
        if (
            active is None
            or active.site != settings[0]
            or active.invocation_id != before.invocation_id
        ):
            return None
        after = service(runner)
        if (
            after.active
            and after.load == "loaded"
            and after.enable == "enabled"
            and after == before
            and network.local_ipv6_capability() == ipv6
            and _listener_identity(runner, after.pid, ipv6) == sockets
        ):
            material = f"{active.invocation_id}:{active.site}:{active.fingerprint}:{ipv6}:{sockets}"
            return hashlib.sha256(material.encode("ascii")).hexdigest()
    except (CommandError, OSError, ValueError):
        pass
    return None


def validate_staged(runner: Runner, staged: Path) -> str:
    # Validation provisions configured files. Use the service account
    # both to test permissions and to avoid root-owned state.
    runner.run(
        [
            "runuser",
            "-u",
            "caddy",
            "--",
            str(files.CADDY_BINARY),
            "validate",
            "--config",
            str(staged),
            "--adapter",
            "caddyfile",
        ],
        timeout=15,
    )
    return _expected(runner, staged)
