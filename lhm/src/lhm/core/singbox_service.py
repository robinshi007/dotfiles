"""Provision the fixed sing-box host service without starting or enabling it."""

import ctypes
import errno
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from time import monotonic, sleep
from uuid import uuid4

from lhm.core import app_identity, app_unit, singbox_profile, singbox_reality_target
from lhm.core.mutations import mutations_allowed
from lhm.core.runner import Runner
from lhm.core.singbox_reality import REALITY_PORT

USER = "singbox"
UNIT = "sing-box.service"
BINARY = Path("/usr/local/libexec/lhm/sing-box/sing-box")
UNIT_PATH = Path("/etc/systemd/system") / UNIT
CONFIG = Path("/etc/sing-box/config.json")
_CONFIG_STAGE = CONFIG.with_name(".lhm-reality-stage")
LOG_DIR = Path("/var/log/sing-box")
_ROOT_UID = 0
_ROOT_GID = 0
_MAX_CONFIG = 1024 * 1024
_MAX_STARTUP_LOG = 65_536
_PROC_SUPER_MAGIC = 0x9FA0
# The canonical file must survive reboot. Do not infer persistence from
# O_TMPFILE support (e.g. tmpfs), or accept unknown/stacked filesystems.
# This checks the mount type, not the underlying block device's durability.
_PERSISTENT_CONFIG_FILESYSTEMS = {
    0xEF53,  # ext2/3/4 (the O_TMPFILE open also checks kernel/filesystem support)
    0x58465342,  # XFS
    0x9123683E,  # Btrfs
}
_READY_INTERVAL = 0.5
_READY_GRACE = 1.0
_READY_TIMEOUT = 8.0
_LOCAL_LOG = re.compile(r"/var/log/sing-box/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_LOOKUP = (
    app_unit._UNIT_DIR,
    *app_unit._ENROLL_LOOKUP,
    *app_unit._VENDOR_DIRS,
)


class ServiceError(ValueError):
    """The fixed deployment could not be safely provisioned or verified."""


@dataclass(frozen=True)
class ServicePlan:
    create_account: bool
    create_config: bool
    create_unit: bool
    config_source: Path | None = field(repr=False)
    _config_digest: str = field(repr=False)
    _identity: app_identity._Proof | None = field(repr=False)
    _log: str | None = field(repr=False)
    _allow_reality: bool = field(default=False, repr=False)


@dataclass(frozen=True)
class ConfigSnapshot:
    """Managed config bytes and file identity for a compare-before-publish replacement."""

    data: bytes = field(repr=False)
    _directory: tuple[int, int] = field(repr=False)
    _file: tuple[int, int, int] = field(repr=False)
    _identity: app_identity._Proof = field(repr=False)


@dataclass(frozen=True)
class StartupCheckpoint:
    """Opaque file-log identity and minimum size, not startup log evidence."""

    _inode: tuple[int, int]
    _offset: int


@dataclass(frozen=True)
class _Listener:
    table: str
    endpoint: bytes


@dataclass(frozen=True)
class _Ready:
    invocation: str
    pid: str
    start_ticks: int


def _no_acl(fd: int, *, directory: bool = False) -> None:
    attributes = ("access", "default") if directory else ("access",)
    for attribute in attributes:
        try:
            os.getxattr(fd, f"system.posix_acl_{attribute}")
        except OSError as exc:
            if exc.errno != errno.ENODATA:
                raise ServiceError("cannot verify protected path ACLs") from None
        else:
            raise ServiceError("protected paths must not have extended or default POSIX ACLs")


@contextmanager
def _dir(
    root: Path, path: Path, *, create: bool = False, public: bool = False
) -> Iterator[int | None]:
    fd = os.open(root, app_identity._DIR)
    try:
        for part in (*path.parts[1:], ""):
            info = os.fstat(fd)
            if (
                info.st_uid != _ROOT_UID
                or info.st_mode & 0o7022
                or (public and not info.st_mode & stat.S_IXOTH)
            ):
                raise ServiceError("service path has an untrusted directory")
            _no_acl(fd, directory=True)
            if not part:
                yield fd
                return
            try:
                child = os.open(part, app_identity._DIR, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    yield None
                    return
                os.mkdir(part, 0o755, dir_fd=fd)
                os.fsync(fd)
                child = os.open(part, app_identity._DIR, dir_fd=fd)
            os.close(fd)
            fd = child
    finally:
        os.close(fd)


@contextmanager
def _file(
    parent: int | None, name: str, *, owner: int | None = None
) -> Iterator[tuple[int, os.stat_result] | None]:
    if parent is None:
        yield None
        return
    try:
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        yield None
        return
    if not stat.S_ISREG(named.st_mode):
        raise ServiceError("service file must be a regular file, not a link")
    fd = os.open(name, app_identity._FILE, dir_fd=parent)
    try:
        opened = os.fstat(fd)
        if (
            not os.path.samestat(named, opened)
            or opened.st_uid != (_ROOT_UID if owner is None else owner)
            or opened.st_mode & 0o7022
            or opened.st_nlink != 1
        ):
            raise ServiceError("service file has unsafe ownership, permissions or links")
        _no_acl(fd)
        yield fd, opened
    finally:
        os.close(fd)


def _same_file(a: os.stat_result, b: os.stat_result) -> bool:
    return os.path.samestat(a, b) and a.st_ctime_ns == b.st_ctime_ns


def _read(parent: int, name: str, fd: int, info: os.stat_result, limit: int) -> bytes:
    with os.fdopen(fd, "rb", closefd=False) as stream:
        data = stream.read(limit + 1)
    if (
        len(data) > limit
        or not _same_file(info, os.fstat(fd))
        or not _same_file(info, os.stat(name, dir_fd=parent, follow_symlinks=False))
    ):
        raise ServiceError("service input is oversized or changed during inspection")
    return data


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        # Do not let alternate key spelling bypass checks in Go's decoder.
        folded = key.casefold()
        if (
            key in obj
            or folded in {"include", "includes"}
            or (
                folded
                in {
                    "log",
                    "inbounds",
                    "endpoints",
                    "services",
                    "experimental",
                    "clash_api",
                    "v2ray_api",
                    "type",
                    "network",
                    "listen",
                    "listen_port",
                    "tls",
                    "reality",
                }
                and key != folded
            )
        ):
            raise ServiceError("configuration has duplicate, noncanonical or include keys")
        obj[key] = value
    return obj


def _invalid_number(_: str) -> None:
    raise ServiceError("configuration contains an invalid JSON number")


def _configuration(
    data: bytes, *, allow_reality: bool = False
) -> tuple[str | None, frozenset[_Listener]]:
    try:
        config: object = json.loads(
            data.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_invalid_number
        )
    except ServiceError:
        raise
    except (ValueError, RecursionError):
        raise ServiceError("configuration is not valid UTF-8 JSON") from None
    if not isinstance(config, dict):
        raise ServiceError("configuration must be a JSON object")
    log = config.get("log", {})
    if (
        not isinstance(log, dict)
        or not log.keys() <= {"disabled", "level", "output", "timestamp"}
        or not isinstance(log.get("disabled", False), bool)
        or not isinstance(log.get("timestamp", False), bool)
        or not isinstance(log.get("level", ""), str)
    ):
        raise ServiceError("configuration has unsupported logging settings")
    output = log.get("output", "")
    if not isinstance(output, str) or (output and not _LOCAL_LOG.fullmatch(output)):
        raise ServiceError("file logging requires a direct file under /var/log/sing-box")
    if log.get("disabled") or log.get("level", "") not in {"", "trace", "debug", "info"}:
        raise ServiceError("startup verification requires INFO and higher severity logging")
    return output or None, _listeners(config, allow_reality=allow_reality)


def _listeners(config: dict[str, object], *, allow_reality: bool) -> frozenset[_Listener]:
    experimental = config.get("experimental", {})
    inbounds = config.get("inbounds", [])
    if (
        config.get("endpoints", []) != []
        or config.get("services", []) != []
        or not isinstance(experimental, dict)
        or experimental.keys() & {"clash_api", "v2ray_api"}
        or not isinstance(inbounds, list)
    ):
        raise ServiceError("configuration contains unsupported listener proof requirements")
    reality = any(
        isinstance(inbound, dict)
        and isinstance(tls := inbound.get("tls"), dict)
        and "reality" in tls
        for inbound in inbounds
    )
    if reality and allow_reality is not True:
        raise ServiceError("REALITY requires explicitly authorized managed provisioning")
    try:
        if reality:
            _, _, native = singbox_profile._parse_inbounds(inbounds)
            if native is None or not singbox_reality_target.is_public(
                ipaddress.IPv4Address(native.handshake_ip)
            ):
                raise ValueError
            proxy_paths = {"vless", "trojan"}
        else:
            proxy_paths = singbox_profile._proxy_paths(inbounds).keys()
    except ValueError:
        raise ServiceError("listener proof requires canonical WebSocket/REALITY inbounds") from None
    listeners: set[_Listener] = set()
    for inbound in inbounds:
        if not isinstance(inbound, dict):
            raise ServiceError("inbounds must contain JSON objects")
        kind = inbound.get("type")
        network = inbound.get("network", "")
        port = inbound.get("listen_port")
        address = inbound.get("listen")
        if (
            not isinstance(kind, str)
            or (kind not in {"http", "socks", "mixed", "direct"} and kind not in proxy_paths)
            or not isinstance(network, str)
            or network not in {"", "tcp", "udp"}
            or (kind != "direct" and network not in {"", "tcp"})
            or type(port) is not int
            or not 1024 <= port <= 65535
            or not isinstance(address, str)
            or "%" in address
        ):
            raise ServiceError(
                "listener proof requires a supported inbound with literal IP and port"
            )
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            raise ServiceError("listener proof requires a literal IP address") from None
        # Linux exposes native-endian words in the proc socket tables.
        raw = ip.packed
        words = b"".join(raw[index : index + 4][::-1] for index in range(0, len(raw), 4))
        endpoint = f"{words.hex().upper()}:{port:04X}".encode("ascii")
        protocols = (network,) if network else ("tcp", "udp") if kind == "direct" else ("tcp",)
        for protocol in protocols:
            listeners.add(_Listener(protocol + ("6" if ip.version == 6 else ""), endpoint))
    return frozenset(listeners)


def _require_persistent_config(fd: int) -> None:
    if _filesystem_type(fd) not in _PERSISTENT_CONFIG_FILESYSTEMS:
        raise ServiceError("canonical configuration requires a supported persistent filesystem")


@contextmanager
def _config_dir(root: Path) -> Iterator[int | None]:
    with _dir(root, CONFIG.parent) as parent:
        if parent is None:
            # A new sing-box directory will be created on the trusted /etc filesystem.
            with _dir(root, CONFIG.parent.parent) as etc:
                if etc is None:
                    raise ServiceError("canonical configuration requires a trusted /etc")
                _require_persistent_config(etc)
        else:
            _require_persistent_config(parent)
        yield parent


def check_config_destination(*, root: Path) -> None:
    """Check the canonical destination before generating or staging credentials."""
    with _config_dir(root) as parent:
        _require_no_config_stage(parent)


def _require_no_config_stage(parent: int | None) -> None:
    if parent is not None:
        try:
            os.stat(_CONFIG_STAGE.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return
        raise ServiceError("sing-box configuration staging path is occupied")


def _read_config(root: Path, source: Path, *, root_only: bool = False) -> bytes | None:
    if not source.is_absolute() or source.anchor != "/" or ".." in source.parts or not source.name:
        raise ServiceError("configuration source must be a normalized absolute file path")
    directory = _config_dir(root) if source == CONFIG else _dir(root, source.parent)
    with directory as parent, _file(parent, source.name) as opened:
        if source == CONFIG:
            _require_no_config_stage(parent)
        if opened is None or parent is None:
            return None
        if source == CONFIG:
            _require_persistent_config(opened[0])  # A file can itself be bind-mounted.
        if root_only and (opened[1].st_gid != _ROOT_GID or opened[1].st_mode & 0o077):
            raise ServiceError(
                "config source requires a root:root file without group or other access"
            )
        return _read(parent, source.name, *opened, _MAX_CONFIG)


def _sandbox(log: str | None) -> dict[str, str]:
    properties = {
        "UMask": "0027",
        "NoNewPrivileges": "yes",
        "PrivateTmp": "yes",
        "PrivateDevices": "yes",
        "ProtectHome": "yes",
        "ProtectSystem": "strict",
        "WorkingDirectory": "/",
    }
    if log:
        properties["ReadWritePaths"] = log
    return properties


def _render(log: str | None) -> bytes:
    return (
        "[Unit]\n"
        "Description=sing-box (managed by lhm)\n"
        "JobTimeoutSec=30s\n"
        "\n"
        "[Service]\n"
        "Type=exec\n"
        f"User={USER}\n"
        f"Group={USER}\n"
        f"ExecStart={BINARY} run --config {CONFIG}\n"
        "TimeoutStartSec=15s\n"
        "TimeoutStopSec=5s\n"
        "CapabilityBoundingSet=\n"
        "AmbientCapabilities=\n"
        "StandardOutput=journal\n"
        "StandardError=journal\n"
        + "".join(f"{key}={value}\n" for key, value in _sandbox(log).items())
        + "\n[Install]\nWantedBy=multi-user.target\n"
    ).encode()


@contextmanager
def _identity_host(
    root: Path, *, apply: bool = False, exclusive: bool = False
) -> Iterator[tuple[int, int | None]]:
    with (
        _dir(root, Path("/etc")) as etc,
        _dir(root, Path("/etc/lhm/app-identities"), create=apply) as receipts,
    ):
        if etc is None:
            raise ServiceError("service identity requires a trusted /etc")
        if receipts is not None:
            lock = fcntl.LOCK_EX if apply or exclusive else fcntl.LOCK_SH
            fcntl.flock(receipts, lock | fcntl.LOCK_NB)
        yield etc, receipts


def _identity(etc: int, receipts: int | None) -> app_identity._Proof | None:
    # Use the real unit key in the shared UID/GID allocator. The generic app
    # identity API instead assumes User= is the unit stem and manages app state.
    proof = app_identity._receipts(receipts).get(UNIT)
    if proof is not None and proof.stage == "ready":
        raise ServiceError("service identity receipt belongs to a generic application")
    app_identity._check_identity(etc, USER, proof, app_identity._inventory(etc))
    return proof


def _provision_identity(
    runner: Runner, etc: int, receipts: int, proof: app_identity._Proof | None
) -> app_identity._Proof:
    if proof is None:
        proof = app_identity._inventory(etc).reserve(app_identity._receipts(receipts))
        app_identity._write_receipt(receipts, UNIT, proof)
        app_identity._provision(
            runner,
            "/usr/sbin/groupadd",
            "--system",
            "--gid",
            str(proof.gid),
            "--password",
            app_identity._group_lock(proof),
            "--",
            USER,
        )
        app_identity._check_identity(etc, USER, proof, app_identity._inventory(etc), creating=True)
        app_identity._provision(
            runner,
            "/usr/sbin/useradd",
            "--system",
            "--uid",
            str(proof.uid),
            "--gid",
            str(proof.gid),
            "--no-user-group",
            "--no-create-home",
            "--home-dir",
            "/nonexistent",
            "--shell",
            "/usr/sbin/nologin",
            "--password",
            "!",
            "--comment",
            f"lhm-{proof.token}",
            "--",
            USER,
        )
        app_identity._check_identity(etc, USER, proof, app_identity._inventory(etc))
    if proof.stage == "reserved":
        app_identity._write_receipt(receipts, UNIT, replace(proof, stage="account"))
    observed = _identity(etc, receipts)
    if observed is None or (observed.uid, observed.gid, observed.token) != (
        proof.uid,
        proof.gid,
        proof.token,
    ):
        raise ServiceError("service identity changed during provisioning")
    return observed


def _lookups(runner: Runner, root: Path) -> tuple[PurePosixPath, ...]:
    paths = _LOOKUP
    if not runner.dry_run and mutations_allowed():
        manager = app_unit._properties(runner, app_unit._MANAGER, "Manager", ("UnitPath",))[
            "UnitPath"
        ]
        if (
            not isinstance(manager, list)
            or str(UNIT_PATH.parent) not in manager
            or not all(isinstance(path, str) for path in manager)
        ):
            raise ServiceError("could not verify systemd unit lookup paths")
        paths = (*paths, *(app_unit._logical_path(path) for path in manager))
    unique = tuple(dict.fromkeys(paths))
    for path in unique:
        actual = app_unit._lookup_dir(root, path)
        if actual is not None:
            with _dir(root, Path("/") / actual.relative_to(root)) as fd:
                if fd is None:
                    raise ServiceError("systemd unit lookup path changed")
    return unique


def _log_mount(root: Path, log: str, pid: str) -> None:
    if not re.fullmatch(r"[1-9][0-9]{0,9}", pid) or int(pid) <= 1:
        raise ServiceError("could not verify the running service log mount")
    name = Path(log).name
    flags = app_identity._DIR
    try:
        with (
            _dir(root, LOG_DIR) as host,
            app_unit._fd(root / "proc", flags) as proc,
            app_unit._fd(pid, flags, parent=proc) as task,
            # The procfs magic link is the only intentional symlink traversal.
            app_unit._fd("root", flags & ~os.O_NOFOLLOW, parent=task) as namespace,
            app_unit._fd("var", flags, parent=namespace) as var,
            app_unit._fd("log", flags, parent=var) as logs,
            app_unit._fd(LOG_DIR.name, flags, parent=logs) as service_logs,
        ):
            if host is None:
                raise ServiceError("running service log directory is missing")
            local = os.stat(name, dir_fd=host, follow_symlinks=False)
            mounted = os.stat(name, dir_fd=service_logs, follow_symlinks=False)
            if not os.path.samestat(local, mounted) or not stat.S_ISREG(mounted.st_mode):
                raise ServiceError("sing-box log inode changed; restart the service after rotation")
    except OSError:
        raise ServiceError("could not verify the running service log mount") from None


def _unit(
    runner: Runner,
    root: Path,
    log: str | None,
    *,
    owned_identity: bool,
    check_log_mount: bool = True,
) -> bool:
    with _dir(root, UNIT_PATH.parent) as parent, _file(parent, UNIT) as opened:
        present = opened is not None
        if parent is not None and opened is not None:
            if not owned_identity or (opened[1].st_gid, stat.S_IMODE(opened[1].st_mode)) != (
                _ROOT_GID,
                0o644,
            ):
                raise ServiceError("refusing a foreign or changed sing-box unit")
            if _read(parent, UNIT, *opened, 4096) != _render(log):
                raise ServiceError("refusing a foreign or changed sing-box unit")

    app_unit._check_disk_overrides(
        root,
        _lookups(runner, root),
        "sing-box",
        root / UNIT_PATH.relative_to("/") if present else None,
    )
    # Never show foreign properties or stderr to the caller.
    if runner.dry_run or not mutations_allowed():
        return present
    expected_state = {
        "Id": UNIT,
        "Names": UNIT,
        "LoadState": "loaded" if present else "not-found",
        "FragmentPath": str(UNIT_PATH) if present else "",
        "DropInPaths": "",
        "Transient": "no",
        "NeedDaemonReload": "no",
    }
    result_ok, rc, observed = _show(
        runner, (*expected_state, "ActiveState", "UnitFileState", "MainPID")
    )
    active = observed.pop("ActiveState")
    enabled = observed.pop("UnitFileState")
    pid = observed.pop("MainPID")
    if observed != expected_state or (
        not present and (rc not in (0, 1) or active != "inactive" or enabled or pid != "0")
    ):
        raise ServiceError("systemd has an unexpected sing-box unit, alias or drop-in")
    if present and (
        not result_ok
        or active not in ("active", "inactive", "failed")
        or enabled not in ("enabled", "disabled")
    ):
        raise ServiceError("systemd sing-box unit is in an unsupported runtime state")
    if check_log_mount and present and active == "active" and log is not None:
        _log_mount(root, log, pid)
    return present


def _show(
    runner: Runner, keys: tuple[str, ...], *, timeout: float = 5
) -> tuple[bool, int | None, dict[str, str]]:
    result = replace(runner, history=[], planned=[]).run(
        (
            *app_identity._ENV,
            "/usr/bin/systemctl",
            "--system",
            "--no-ask-password",
            "--no-pager",
            "show",
            "--all",
            f"--property={','.join(keys)}",
            "--",
            UNIT,
        ),
        timeout=timeout,
        check=False,
    )
    observed: dict[str, str] = {}
    for line in result.stdout.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in keys or key in observed:
            raise ServiceError("ambiguous sing-box systemd properties")
        observed[key] = value
    if observed.keys() != set(keys):
        raise ServiceError("could not verify sing-box systemd properties")
    return result.ok, result.returncode, observed


def _log_file(
    root: Path, target: str | None, proof: app_identity._Proof | None, *, apply: bool = False
) -> bool:
    if target is None:
        return True
    if apply and proof is not None:
        _ensure_dir(root, LOG_DIR, proof.gid, adopt=False)
    name = Path(target).name
    with _dir(root, LOG_DIR) as parent:
        if parent is None:
            return False
        info = os.fstat(parent)
        if proof is None or (info.st_gid, stat.S_IMODE(info.st_mode)) != (proof.gid, 0o750):
            raise ServiceError("refusing an unmanaged or unsafe sing-box log directory")
        with _file(parent, name, owner=proof.uid) as opened:
            if opened is not None:
                info = opened[1]
                if (info.st_gid, stat.S_IMODE(info.st_mode)) != (proof.gid, 0o640):
                    raise ServiceError("sing-box log file ownership or mode differs")
                return True
        if apply:
            _publish(parent, name, b"", proof.uid, proof.gid, 0o640)
        return apply


def _inspect(
    runner: Runner,
    root: Path,
    source: Path | None,
    proof: app_identity._Proof | None,
    *,
    allow_reality: bool = False,
) -> tuple[ServicePlan, bytes]:
    owned_identity = proof is not None and proof.stage == "account"
    installed = _read_config(root, CONFIG, root_only=not owned_identity)
    data = (
        installed
        if source is None or source == CONFIG
        else _read_config(root, source, root_only=True)
    )
    if data is None:
        raise ServiceError("supply --config or install a root-trusted canonical configuration")
    if installed is not None and data != installed:
        raise ServiceError("refusing to overwrite the existing canonical configuration")
    log, _ = _configuration(data, allow_reality=allow_reality)
    log_ready = _log_file(root, log, proof)
    present = _unit(runner, root, log, owned_identity=owned_identity)
    if present and proof is not None:
        _canonical(root, proof, data)
        if not log_ready:
            raise ServiceError("configured service log file is missing")
    else:
        retained = _check_adoption(root, proof)
        # Without a proven unit an explicit canonical argument is a source,
        # not a managed target. An omitted argument may reuse retained config.
        if installed is not None and (source == CONFIG or not retained):
            if _read_config(root, CONFIG, root_only=True) != installed:
                raise ServiceError("canonical configuration changed during inspection")
    return ServicePlan(
        proof is None,
        installed is None,
        not present,
        source,
        hashlib.sha256(data).hexdigest(),
        proof,
        log,
        allow_reality,
    ), data


def _check_adoption(root: Path, proof: app_identity._Proof | None) -> bool:
    with _dir(root, CONFIG.parent) as parent, _file(parent, CONFIG.name) as opened:
        if parent is None:
            return False
        info = os.fstat(parent)
        if info.st_gid != _ROOT_GID and (
            proof is None or (info.st_gid, stat.S_IMODE(info.st_mode)) != (proof.gid, 0o750)
        ):
            raise ServiceError("refusing an unmanaged canonical configuration directory")
        if proof is None or (info.st_gid, stat.S_IMODE(info.st_mode)) != (proof.gid, 0o750):
            _only_config_entry(parent)
        if opened is not None and opened[1].st_gid not in (
            _ROOT_GID,
            proof.gid if proof is not None else _ROOT_GID,
        ):
            raise ServiceError("refusing an unmanaged canonical configuration group")
        return (
            proof is not None
            and proof.stage == "account"
            and (info.st_gid, stat.S_IMODE(info.st_mode)) == (proof.gid, 0o750)
            and opened is not None
            and (opened[1].st_gid, stat.S_IMODE(opened[1].st_mode)) == (proof.gid, 0o640)
        )


def _only_config_entry(fd: int) -> None:
    with os.scandir(fd) as entries:
        if any(entry.name != CONFIG.name for entry in entries):
            raise ServiceError(
                "refusing to change a configuration directory with unexpected entries"
            )


def _source(config: str | Path | None) -> Path | None:
    if config is None:
        return None
    # Treat relative --config arguments as relative to the caller, not the unit.
    return Path(config).absolute()


def preflight(
    runner: Runner,
    *,
    config: str | Path | None = None,
    allow_reality: bool = False,
    root: Path = Path("/"),
) -> ServicePlan:
    """Read-only plan. A new deployment's binary need not have been installed yet."""
    try:
        with _identity_host(root) as (etc, receipts):
            plan, _ = _inspect(
                runner, root, _source(config), _identity(etc, receipts), allow_reality=allow_reality
            )
            return plan
    except (app_identity.IdentityError, app_unit.AppUnitError, OSError, UnicodeError):
        raise ServiceError("could not verify service account, files or unit") from None


def _ensure_dir(root: Path, path: Path, gid: int, *, adopt: bool) -> None:
    with _dir(root, path.parent) as parent:
        if parent is None:
            raise ServiceError("required service directory parent is missing")
        try:
            os.mkdir(path.name, 0o700, dir_fd=parent)
            created = True
        except FileExistsError:
            created = False
        fd = os.open(path.name, app_identity._DIR, dir_fd=parent)
        try:
            info = os.fstat(fd)
            if info.st_uid != _ROOT_UID or info.st_mode & 0o7022:
                raise ServiceError("service directory is not root-trusted")
            _no_acl(fd, directory=True)
            if (info.st_gid, stat.S_IMODE(info.st_mode)) == (gid, 0o750):
                return
            if not created and (not adopt or info.st_gid != _ROOT_GID):
                raise ServiceError("refusing to change ownership of an unmanaged service directory")
            if not created and adopt:
                _only_config_entry(fd)
            os.fchmod(fd, 0o750)
            os.fchown(fd, _ROOT_UID, gid)
            os.fsync(fd)
            os.fsync(parent)
        finally:
            os.close(fd)


def _publish(parent: int, name: str, data: bytes, uid: int, gid: int, mode: int) -> None:
    temp = f".lhm-sing-box-{uuid4().hex}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open(temp, flags, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            _no_acl(stream.fileno())
            stream.write(data)
            stream.flush()
            os.fchown(stream.fileno(), uid, gid)
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        app_identity._rename_noreplace(parent, temp, parent, name)
        os.fsync(parent)
    finally:
        try:
            os.unlink(temp, dir_fd=parent)
        except FileNotFoundError:
            pass


def _filesystem_type(fd: int) -> int:
    fstatfs = ctypes.CDLL(None, use_errno=True).fstatfs
    fstatfs.argtypes = (ctypes.c_int, ctypes.c_void_p)
    fstatfs.restype = ctypes.c_int
    # Linux statfs starts with f_type; provide aligned storage for the full struct.
    result = (ctypes.c_long * 32)()
    if fstatfs(fd, ctypes.byref(result)) != 0:
        raise ServiceError("cannot verify configuration publication filesystem")
    return result[0] & 0xFFFFFFFF


def _publish_config(parent: int, data: bytes, gid: int) -> tuple[int, int]:
    if not hasattr(os, "O_TMPFILE"):
        raise ServiceError("safe anonymous configuration publication is unavailable")
    proc = os.open("/proc/self/fd", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        if _filesystem_type(proc) != _PROC_SUPER_MAGIC:
            raise ServiceError("cannot verify procfs for configuration publication")
        try:
            fd = os.open(".", os.O_TMPFILE | os.O_WRONLY | os.O_CLOEXEC, 0o600, dir_fd=parent)
        except OSError as exc:
            if exc.errno in (
                errno.EOPNOTSUPP,
                errno.EINVAL,
                errno.EISDIR,
                errno.ENOENT,
                errno.ENOSYS,
            ):
                raise ServiceError(
                    "filesystem does not support anonymous configuration files"
                ) from None
            raise
        try:
            ref = str(fd)
            info = os.fstat(fd)
            if info.st_nlink != 0 or not os.path.samestat(info, os.stat(ref, dir_fd=proc)):
                raise ServiceError("cannot verify anonymous configuration descriptor")
            _no_acl(fd)
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(data)
                stream.flush()
                os.fchown(fd, _ROOT_UID, gid)
                os.fchmod(fd, 0o640)
                os.fsync(fd)
            # With dir fds, os.link uses linkat; follow only the verified procfd source.
            os.link(ref, CONFIG.name, src_dir_fd=proc, dst_dir_fd=parent, follow_symlinks=True)
            os.fsync(parent)
            return info.st_dev, info.st_ino
        finally:
            os.close(fd)
    finally:
        os.close(proc)


def _canonical(root: Path, proof: app_identity._Proof, data: bytes, *, apply: bool = False) -> None:
    with _config_dir(root) as parent, _file(parent, CONFIG.name) as opened:
        if parent is None:
            raise ServiceError("canonical config directory is missing")
        info = os.fstat(parent)
        if (info.st_gid, stat.S_IMODE(info.st_mode)) != (proof.gid, 0o750):
            raise ServiceError("canonical config directory must be root:singbox 0750")
        if opened is None:
            if not apply:
                raise ServiceError("canonical configuration is missing")
            _publish_config(parent, data, proof.gid)
            return
        fd, info = opened
        _require_persistent_config(fd)
        if _read(parent, CONFIG.name, fd, info, _MAX_CONFIG) != data:
            raise ServiceError("canonical configuration changed during provisioning")
        if (info.st_gid, stat.S_IMODE(info.st_mode)) != (proof.gid, 0o640):
            if not apply or info.st_gid not in (_ROOT_GID, proof.gid):
                raise ServiceError("canonical configuration must be root:singbox 0640")
            # An administrator's existing configuration is never replaced.
            os.fchmod(fd, 0o640)
            os.fchown(fd, _ROOT_UID, proof.gid)
            os.fsync(fd)


def _config_at(parent: int | None, proof: app_identity._Proof) -> ConfigSnapshot:
    with _file(parent, CONFIG.name) as opened:
        if parent is None or opened is None:
            raise ServiceError("managed configuration is missing")
        directory = os.fstat(parent)
        if (directory.st_gid, stat.S_IMODE(directory.st_mode)) != (proof.gid, 0o750):
            raise ServiceError("managed config directory must be root:singbox 0750")
        fd, info = opened
        _require_persistent_config(fd)
        if (info.st_gid, stat.S_IMODE(info.st_mode)) != (proof.gid, 0o640):
            raise ServiceError("managed configuration must be root:singbox 0640")
        return ConfigSnapshot(
            _read(parent, CONFIG.name, fd, info, _MAX_CONFIG),
            (directory.st_dev, directory.st_ino),
            (info.st_dev, info.st_ino, info.st_ctime_ns),
            proof,
        )


def _installed_config(
    runner: Runner,
    root: Path,
    proof: app_identity._Proof | None,
    *,
    allow_reality: bool,
) -> ConfigSnapshot:
    if proof is None or proof.stage != "account":
        raise ServiceError("missing managed sing-box service identity")
    with _config_dir(root) as parent:
        _require_no_config_stage(parent)
        snapshot = _config_at(parent, proof)
    log, _ = _configuration(snapshot.data, allow_reality=allow_reality)
    if not _unit(runner, root, log, owned_identity=True) or not _log_file(root, log, proof):
        raise ServiceError("sing-box service provisioning is incomplete")
    with _config_dir(root) as parent:
        _require_no_config_stage(parent)
        if _config_at(parent, proof) != snapshot:
            raise ServiceError("canonical configuration changed during inspection")
    return snapshot


def config_snapshot(
    runner: Runner, *, allow_reality: bool = False, root: Path = Path("/")
) -> ConfigSnapshot:
    """Read a managed config and its CAS precondition; do not start validation or write."""
    try:
        with _identity_host(root) as (etc, receipts):
            return _installed_config(
                runner, root, _identity(etc, receipts), allow_reality=allow_reality
            )
    except (app_identity.IdentityError, app_unit.AppUnitError, OSError, UnicodeError):
        raise ServiceError("could not verify managed sing-box configuration") from None


@contextmanager
def _config_stage(
    parent: int, proof: app_identity._Proof, data: bytes
) -> Iterator[tuple[int, tuple[int, int]]]:
    # Only this fixed, tracked name can contain staged credentials. Never adopt
    # an existing stage (for example, after an interrupted root transaction).
    try:
        os.mkdir(_CONFIG_STAGE.name, 0o700, dir_fd=parent)
    except FileExistsError:
        raise ServiceError("sing-box configuration staging path is occupied") from None
    with app_unit._fd(_CONFIG_STAGE.name, app_identity._DIR, parent=parent) as stage:
        info = os.fstat(stage)
        if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (
            _ROOT_UID,
            _ROOT_GID,
            0o700,
        ) or info.st_dev != os.fstat(parent).st_dev:
            raise ServiceError("cannot verify protected sing-box configuration stage")
        _no_acl(stage, directory=True)
        _require_persistent_config(stage)
        linked: tuple[int, int] | None = None
        try:
            os.fchown(stage, _ROOT_UID, proof.gid)
            os.fchmod(stage, 0o750)
            os.fsync(stage)
            os.fsync(parent)
            linked = _publish_config(stage, data, proof.gid)
            yield stage, linked
        finally:
            if not os.path.samestat(
                info, os.stat(_CONFIG_STAGE.name, dir_fd=parent, follow_symlinks=False)
            ):
                raise ServiceError("sing-box configuration staging directory changed")
            with _file(stage, CONFIG.name) as opened:
                if opened is not None:
                    if linked != (opened[1].st_dev, opened[1].st_ino):
                        raise ServiceError("sing-box staged configuration changed")
                    os.unlink(CONFIG.name, dir_fd=stage)
                    os.fsync(stage)
            os.rmdir(_CONFIG_STAGE.name, dir_fd=parent)
            os.fsync(parent)


def replace_config(
    runner: Runner,
    expected: ConfigSnapshot,
    data: bytes,
    *,
    confirmed: bool,
    allow_reality: bool = False,
    binary: Path = BINARY,
    root: Path = Path("/"),
) -> ConfigSnapshot:
    """Check a fixed staging path in the service sandbox, then atomically publish it."""
    if (
        confirmed is not True
        or runner.dry_run
        or not mutations_allowed()
        or os.geteuid() != _ROOT_UID
    ):
        raise ServiceError("configuration replacement requires a confirmed root, non-dry-run apply")
    if len(data) > _MAX_CONFIG:
        raise ServiceError("replacement configuration is oversized")
    log, _ = _configuration(data, allow_reality=allow_reality)
    if log != _configuration(expected.data, allow_reality=allow_reality)[0]:
        raise ServiceError("refusing to change the service logging sandbox")
    published = False
    try:
        with _identity_host(root, exclusive=True) as (etc, receipts):
            proof = _identity(etc, receipts)
            if (
                proof is None
                or _installed_config(runner, root, proof, allow_reality=allow_reality) != expected
            ):
                raise ServiceError("canonical configuration changed after preflight")
            _check_executable(root, binary)
            with _config_dir(root) as parent:
                if parent is None or _config_at(parent, proof) != expected:
                    raise ServiceError("canonical configuration changed after preflight")
                with _config_stage(parent, proof, data) as (stage, linked):
                    candidate = _config_at(stage, proof)
                    if candidate.data != data or candidate._file[:2] != linked:
                        raise ServiceError(
                            "staged configuration differs from the intended candidate"
                        )
                    _check_config(
                        runner, root, proof, log, binary=binary, config=_CONFIG_STAGE / CONFIG.name
                    )
                    # Linux cannot rename conditionally on an inode. Hold the
                    # cooperating-writer lock, then compare just before rename.
                    with (
                        _config_dir(root) as current,
                        _dir(root, _CONFIG_STAGE) as staged,
                    ):
                        if _config_at(staged, proof) != candidate:
                            raise ServiceError("sing-box staged configuration changed during check")
                        if _config_at(current, proof) != expected:
                            raise ServiceError("canonical configuration changed during check")
                        os.replace(CONFIG.name, CONFIG.name, src_dir_fd=stage, dst_dir_fd=parent)
                        published = True
                        os.fsync(parent)
                        os.fsync(stage)
                        result = _config_at(parent, proof)
                        if result.data != data or result._file[:2] != linked:
                            raise ServiceError("published configuration could not be verified")
                return result
    except (ValueError, OSError) as error:
        if published:
            raise ServiceError(
                "configuration was replaced but publication could not be verified"
            ) from None
        if isinstance(error, ServiceError):
            raise
        raise ServiceError("could not safely replace sing-box configuration") from None


def _check_executable(root: Path, binary: Path) -> os.stat_result:
    app_unit._logical_path(str(binary))
    if (
        binary.anchor != "/"
        or ".." in binary.parts
        or not binary.name
        or any(
            binary.is_relative_to(base)
            for base in (
                "/home",
                "/root",
                "/run/user",
                "/tmp",
                "/var/tmp",
                "/dev",
            )
        )
    ):
        raise ServiceError("executable path is not accessible in the service sandbox")
    with _dir(root, binary.parent, public=True) as parent, _file(parent, binary.name) as opened:
        if (
            parent is None
            or opened is None
            or (opened[1].st_gid, stat.S_IMODE(opened[1].st_mode))
            != (
                _ROOT_GID,
                0o755,
            )
        ):
            raise ServiceError("service executable must be root:root 0755")
        fd, info = opened
        try:
            os.getxattr(fd, "security.capability")
        except OSError as exc:
            if exc.errno != errno.ENODATA:
                raise ServiceError("cannot verify the candidate executable capabilities") from None
        else:
            raise ServiceError("candidate executable has file capabilities")
        app_unit._enrollment_elf(fd, os.pread(fd, 64, 0), info.st_size)
        if not _same_file(info, os.stat(binary.name, dir_fd=parent, follow_symlinks=False)):
            raise ServiceError("service executable changed during inspection")
        return info


def _check_config(
    runner: Runner,
    root: Path,
    proof: app_identity._Proof,
    log: str | None,
    *,
    binary: Path = BINARY,
    config: Path = CONFIG,
) -> None:
    candidate = _check_executable(root, binary)
    # StartTransientUnit uses job mode "fail"; an occupied name is never
    # replaced or stopped. PID 1 bounds service execution even if our client dies.
    # systemd 255 accepts the service timeouts below, not transient JobTimeoutSec.
    name = f"lhmsingboxcheck{uuid4().hex}"
    app_unit._check_disk_overrides(root, _lookups(runner, root), name, None)
    properties = {
        **_sandbox(log),
        "User": USER,
        "Group": USER,
        "SupplementaryGroups": "",
        "CapabilityBoundingSet": "",
        "AmbientCapabilities": "",
        "StandardInput": "null",
        "StandardOutput": "null",
        "StandardError": "null",
        "Restart": "no",
        "KillMode": "control-group",
        "TimeoutStartSec": "5s",
        "RuntimeMaxSec": "10s",
        "TimeoutStopSec": "2s",
    }
    # Empty SupplementaryGroups only means no explicit additions; PID 1 still
    # runs initgroups for User=. The callers verified files-only NSS and the
    # locked private identity; recheck the effective mappings before submission.
    user, group = app_identity._effective_user(USER), app_identity._effective_group(USER)
    if (
        user is None
        or group is None
        or (user.uid, user.gid, group.gid) != (proof.uid, proof.gid, proof.gid)
    ):
        raise ServiceError("effective sing-box identity changed before sandbox validation")
    if app_identity._effective_gids(USER, proof.gid) != (proof.gid,):
        raise ServiceError(
            "effective sing-box supplementary groups changed before sandbox validation"
        )
    try:
        result = replace(runner, history=[], planned=[]).run(
            (
                *app_identity._ENV,
                "/usr/bin/systemd-run",
                "--quiet",
                "--no-ask-password",
                "--wait",
                "--collect",
                "--service-type=exec",
                f"--unit={name}.service",
                *(f"--property={key}={value}" for key, value in properties.items()),
                "--",
                str(binary),
                "check",
                "--config",
                str(config),
            ),
            timeout=22,
            check=False,
        )
    except OSError:
        raise ServiceError("could not launch the sandboxed sing-box configuration check") from None
    if result.returncode == 124:
        raise ServiceError("sandboxed sing-box configuration check timed out")
    if not result.ok:
        raise ServiceError("sandboxed sing-box configuration check failed")
    if not _same_file(candidate, _check_executable(root, binary)):
        raise ServiceError("candidate executable changed during sandbox validation")


def provision(
    runner: Runner,
    plan: ServicePlan,
    *,
    confirmed: bool,
    binary: Path = BINARY,
    root: Path = Path("/"),
) -> ServicePlan:
    """Provision the service and return the installed inputs validated by the sandbox."""
    if (
        confirmed is not True
        or runner.dry_run
        or not mutations_allowed()
        or os.geteuid() != _ROOT_UID
    ):
        raise ServiceError("service provisioning requires a confirmed root, non-dry-run apply")
    if (
        preflight(runner, config=plan.config_source, allow_reality=plan._allow_reality, root=root)
        != plan
    ):
        raise ServiceError("service inputs changed after preflight")
    try:
        # Do not provision anything against a missing or untrusted executable.
        _check_executable(root, binary)
        with _identity_host(root, apply=True) as (etc, receipts):
            if receipts is None:
                raise ServiceError("missing service identity receipt directory")
            proof = _identity(etc, receipts)
            current, data = _inspect(
                runner, root, plan.config_source, proof, allow_reality=plan._allow_reality
            )
            if current != plan:
                raise ServiceError("service inputs changed after preflight")
            proof = _provision_identity(runner, etc, receipts, proof)
            _ensure_dir(root, CONFIG.parent, proof.gid, adopt=True)
            _canonical(root, proof, data, apply=True)
            _log_file(root, plan._log, proof, apply=True)
            _check_config(runner, root, proof, plan._log, binary=binary)
            _canonical(root, proof, data)
            if plan.create_unit:
                with _dir(root, UNIT_PATH.parent) as parent:
                    if parent is None:
                        raise ServiceError("local systemd unit directory is missing")
                    _publish(parent, UNIT, _render(plan._log), _ROOT_UID, _ROOT_GID, 0o644)
            return replace(
                plan,
                create_account=False,
                create_config=False,
                create_unit=False,
                config_source=None,
                _identity=proof,
            )
    except (app_identity.IdentityError, app_unit.AppUnitError, OSError, UnicodeError):
        raise ServiceError("could not safely provision sing-box service") from None


def verify(
    runner: Runner,
    *,
    binary: Path = BINARY,
    allow_reality: bool = False,
    root: Path = Path("/"),
) -> None:
    """Verify installed inputs using a bounded transient service, not the managed unit."""
    if runner.dry_run or not mutations_allowed():
        raise ServiceError("native configuration verification is unavailable in dry-run")
    try:
        with _identity_host(root) as (etc, receipts):
            proof = _identity(etc, receipts)
            plan, data = _inspect(runner, root, None, proof, allow_reality=allow_reality)
            if proof is None or proof.stage != "account" or plan.create_unit:
                raise ServiceError("sing-box service provisioning is incomplete")
            _check_config(runner, root, proof, plan._log, binary=binary)
            _canonical(root, proof, data)
    except (app_identity.IdentityError, app_unit.AppUnitError, OSError, UnicodeError):
        raise ServiceError("could not verify installed sing-box service") from None


def verify_candidate(
    runner: Runner, binary: Path, *, allow_reality: bool = False, root: Path = Path("/")
) -> None:
    """Verify an update candidate in place without switching the installed binary."""
    verify(runner, binary=binary, allow_reality=allow_reality, root=root)


def verify_uninstall(runner: Runner, *, root: Path = Path("/")) -> None:
    """Verify ownership and absence of overrides without needing a usable config."""
    try:
        with (
            _identity_host(root) as (etc, receipts),
            _dir(root, UNIT_PATH.parent) as parent,
            _file(parent, UNIT) as opened,
        ):
            proof = _identity(etc, receipts)
            if proof is None or parent is None or opened is None:
                raise ServiceError("sing-box ownership evidence is incomplete")
            unit = _read(parent, UNIT, *opened, 4096)
            targets = re.findall(rb"^ReadWritePaths=(.*)$", unit, re.MULTILINE)
            if len(targets) > 1 or (
                targets and not _LOCAL_LOG.fullmatch(targets[0].decode("ascii"))
            ):
                raise ServiceError("unrecognized sing-box unit log write path")
            target = targets[0].decode("ascii") if targets else None
            if not _unit(runner, root, target, owned_identity=True, check_log_mount=False):
                raise ServiceError("sing-box unit disappeared during verification")
    except (app_identity.IdentityError, app_unit.AppUnitError, OSError, UnicodeError):
        raise ServiceError("could not verify sing-box service for uninstall") from None


def readiness_checkpoint(
    runner: Runner, *, allow_reality: bool = False, root: Path = Path("/")
) -> StartupCheckpoint | None:
    """Capture the file-log inode and size before start/restart to detect rotation."""
    if runner.dry_run or not mutations_allowed():
        raise ServiceError("startup verification is unavailable in dry-run")
    try:
        with _identity_host(root) as (etc, receipts):
            proof = _identity(etc, receipts)
            data = _read_config(root, CONFIG)
            if proof is None or data is None:
                raise ServiceError("sing-box startup inputs are missing")
            _canonical(root, proof, data)
            log, _ = _configuration(data, allow_reality=allow_reality)
            if log is None:
                return None
            if not _log_file(root, log, proof):
                raise ServiceError("configured service log file is missing")
            with _dir(root, LOG_DIR) as logs, _file(logs, Path(log).name, owner=proof.uid) as file:
                if file is None:
                    raise ServiceError("configured service log file disappeared")
                _, info = file
                return StartupCheckpoint((info.st_dev, info.st_ino), info.st_size)
    except (app_identity.IdentityError, OSError, UnicodeError):
        raise ServiceError("could not capture sing-box startup log evidence") from None


def _socket_rows(proc: int, table: str) -> Iterator[tuple[bytes, bytes, bytes]]:
    rows = app_unit._proc_file(proc, f"net/{table}", limit=1024 * 1024).splitlines()
    header = rows[0].split()
    if (
        len(header) < 4
        or header[:2] != [b"sl", b"local_address"]
        or header[2] not in {b"rem_address", b"remote_address"}
        or header[3] != b"st"
    ):
        raise ServiceError("unverifiable kernel socket table header")
    width = 32 if table.endswith("6") else 8
    endpoint_pattern = re.compile(rb"[0-9A-F]{%d}:[0-9A-F]{4}" % width)
    for row in rows[1:]:
        fields = row.split()
        if (
            len(fields) < 10
            or endpoint_pattern.fullmatch(fields[1]) is None
            or re.fullmatch(rb"[0-9A-F]{2}", fields[3]) is None
            or re.fullmatch(rb"[0-9]{1,20}", fields[9]) is None
        ):
            raise ServiceError("unverifiable kernel socket table row")
        yield fields[1], fields[3], fields[9]


def check_reality_port(*, root: Path = Path("/")) -> None:
    """Fail on a TCP/8443 socket in the host namespace, without binding anything."""
    port = f":{REALITY_PORT:04X}".encode("ascii")
    try:
        with app_unit._fd(root / "proc", app_identity._DIR) as proc:
            if root == Path("/") and _filesystem_type(proc) != _PROC_SUPER_MAGIC:
                raise ServiceError("cannot verify host procfs for the REALITY port")
            for table in ("tcp", "tcp6"):
                if any(endpoint.endswith(port) for endpoint, _, _ in _socket_rows(proc, table)):
                    raise ServiceError("TCP port 8443 already has a socket")
    except (app_unit.AppUnitError, OSError):
        raise ServiceError("cannot verify TCP port 8443 availability") from None


def _listener_evidence(proc: int, required: frozenset[_Listener]) -> bool:
    if not required:
        return True
    with app_unit._fd("fd", app_identity._DIR, parent=proc) as fd:
        entries = os.listdir(fd)
        if len(entries) > 4096:
            raise ServiceError("sing-box listener descriptor evidence is oversized")
        sockets = set()
        for entry in entries:
            try:
                target = os.readlink(entry, dir_fd=fd)
            except FileNotFoundError:
                continue
            match = re.fullmatch(r"socket:\[([0-9]{1,20})\]", target)
            if match:
                sockets.add(match[1].encode("ascii"))
    ready = True
    for table in {listener.table for listener in required}:
        state = b"0A" if table.startswith("tcp") else b"07"
        observed = {
            endpoint
            for endpoint, socket_state, inode in _socket_rows(proc, table)
            if socket_state == state and inode in sockets
        }
        ready &= all(item.endpoint in observed for item in required if item.table == table)
    return ready


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise ServiceError("sing-box startup readiness deadline expired")
    return min(5.0, remaining)


def _check_groups(proc: int, gid: int) -> None:
    rows = [
        line.removeprefix(b"Groups:").split()
        for line in app_unit._proc_file(proc, "status").splitlines()
        if line.startswith(b"Groups:")
    ]
    # systemd/initgroups may repeat the primary GID in the kernel list.
    if len(rows) != 1 or rows[0] not in ([], [str(gid).encode("ascii")]):
        raise ServiceError("running sing-box has foreign or unverifiable supplementary groups")


def _sample(
    runner: Runner,
    root: Path,
    proof: app_identity._Proof,
    listeners: frozenset[_Listener],
    deadline: float,
) -> tuple[_Ready, bool]:
    fields = ("ActiveState", "SubState", "InvocationID", "MainPID", "ControlPID", "Job")
    ok, _, values = _show(runner, fields, timeout=_remaining(deadline))
    invocation, pid = values["InvocationID"], values["MainPID"]
    if (
        not ok
        or values["ActiveState"] != "active"
        or values["SubState"] != "running"
        or values["ControlPID"] != "0"
        or values["Job"] not in {"", "0"}
        or not re.fullmatch(r"[0-9a-f]{32}", invocation)
        or int(invocation, 16) == 0
        or not re.fullmatch(r"[1-9][0-9]{0,9}", pid)
        or int(pid) <= 1
    ):
        raise ServiceError("sing-box did not stay active during startup")
    flags = app_identity._DIR
    with (
        app_unit._fd(root / "proc", flags) as proc,
        app_unit._fd(pid, flags, parent=proc) as task,
        _dir(root, BINARY.parent, public=True) as binaries,
        _file(binaries, BINARY.name) as executable,
    ):
        start = app_unit._proc_start(task, int(pid))
        if executable is None or not os.path.samestat(executable[1], os.stat("exe", dir_fd=task)):
            raise ServiceError("running sing-box executable differs from the installed binary")
        app_unit._check_status(task, int(pid), (proof.uid, proof.gid))
        _check_groups(task, proof.gid)
        listening = _listener_evidence(task, listeners)
        if start != app_unit._proc_start(task, int(pid)):
            raise ServiceError("sing-box process changed during startup verification")
    _remaining(deadline)
    return _Ready(invocation, pid, start), listening


_LOG_LINE = re.compile(
    r"^(?:[+-][0-9]{4} [0-9-]{10} [0-9:]{8} )?"
    r"(TRACE|DEBUG|INFO|WARN|ERROR|FATAL|PANIC)(?:\[[0-9]+\])? (.*)$"
)
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _startup_journal(runner: Runner, invocation: str, deadline: float) -> bool:
    result = replace(runner, history=[], planned=[]).run(
        (
            *app_identity._ENV,
            "/usr/bin/journalctl",
            "--quiet",
            "--no-pager",
            "--output=json",
            "--output-fields=MESSAGE,PRIORITY,_SYSTEMD_UNIT,_SYSTEMD_INVOCATION_ID",
            "--lines=201",
            f"_SYSTEMD_UNIT={UNIT}",
            f"_SYSTEMD_INVOCATION_ID={invocation}",
        ),
        timeout=_remaining(deadline),
        check=False,
    )
    lines = result.stdout.splitlines()
    if not result.ok or len(lines) >= 201 or len(result.stdout) > _MAX_STARTUP_LOG:
        raise ServiceError("could not verify bounded sing-box startup journal")

    def reject_constant(_: str) -> None:
        raise ValueError

    started = False
    for line in lines:
        try:
            record = json.loads(line, parse_constant=reject_constant)
        except (ValueError, RecursionError):
            raise ServiceError("malformed sing-box startup journal JSON") from None
        if (
            not isinstance(record, dict)
            or record.get("_SYSTEMD_UNIT") != UNIT
            or record.get("_SYSTEMD_INVOCATION_ID") != invocation
            or not isinstance(record.get("MESSAGE"), str)
        ):
            raise ServiceError("unverifiable sing-box startup journal attribution")
        priority = record.get("PRIORITY")
        if not isinstance(priority, str) or priority not in "01234567" or len(priority) != 1:
            raise ServiceError("unverifiable sing-box startup journal priority")
        if priority in {"0", "1", "2", "3"}:
            raise ServiceError("sing-box emitted an error during startup")
        for message in record["MESSAGE"].splitlines():
            match = _LOG_LINE.fullmatch(_ANSI.sub("", message))
            if match is not None:
                level, text = match.groups()
                if level in {"ERROR", "FATAL", "PANIC"}:
                    raise ServiceError("sing-box emitted an error during startup")
                started |= level == "INFO" and text.startswith("sing-box started (")
    return started


def _check_log_checkpoint(
    root: Path, proof: app_identity._Proof, log: str | None, checkpoint: StartupCheckpoint | None
) -> None:
    if log is not None:
        if checkpoint is None:
            raise ServiceError("file-logged startup requires a pre-start checkpoint")
        name = Path(log).name
        with _dir(root, LOG_DIR) as logs, _file(logs, name, owner=proof.uid) as opened:
            if opened is None:
                raise ServiceError("configured service log file is missing during startup")
            _, info = opened
            if (info.st_dev, info.st_ino) != checkpoint._inode or info.st_size < checkpoint._offset:
                raise ServiceError("sing-box log rotated or truncated during startup")


def verify_ready(
    runner: Runner,
    *,
    invocation_id: str | None = None,
    previous_invocation: str | None = None,
    checkpoint: StartupCheckpoint | None = None,
    allow_reality: bool = False,
    root: Path = Path("/"),
) -> str:
    """Verify one stable invocation using kernel listeners and scoped journal evidence."""
    if runner.dry_run or not mutations_allowed():
        raise ServiceError("startup verification is unavailable in dry-run")
    try:
        with _identity_host(root) as (etc, receipts):
            proof = _identity(etc, receipts)
            plan, data = _inspect(runner, root, None, proof, allow_reality=allow_reality)
            if proof is None or plan.create_unit:
                raise ServiceError("sing-box startup inputs are unavailable")
            log, listeners = _configuration(data, allow_reality=allow_reality)
            _check_log_checkpoint(root, proof, log, checkpoint)
            deadline = monotonic() + _READY_TIMEOUT
            # Shared file text is not attributable to this invocation.
            # Configured bound listeners can substitute for a scoped INFO marker in file mode.
            marker_required = log is None or not listeners
            first, _ = _sample(runner, root, proof, frozenset(), deadline)
            if (invocation_id is not None and first.invocation != invocation_id) or (
                first.invocation == previous_invocation
            ):
                raise ServiceError("sing-box invocation differs from the expected startup")
            stable_after = monotonic() + _READY_GRACE
            listening, started = not listeners, False
            while True:
                wait = min(_READY_INTERVAL, max(0.0, deadline - monotonic()))
                if wait:
                    sleep(wait)
                if monotonic() >= deadline:
                    if not listening:
                        missing = "process-owned listener"
                    elif marker_required and not started:
                        missing = "invocation-scoped completion log"
                    else:
                        missing = "stable startup"
                    raise ServiceError(f"sing-box startup readiness deadline expired: no {missing}")
                observed, listening = _sample(runner, root, proof, listeners, deadline)
                if observed != first:
                    raise ServiceError("sing-box invocation or process changed during startup")
                started = _startup_journal(runner, first.invocation, deadline)
                if listening and (started or not marker_required) and monotonic() >= stable_after:
                    break
            observed, listening = _sample(runner, root, proof, listeners, deadline)
            if observed != first:
                raise ServiceError("sing-box invocation or process changed during startup")
            if not listening:
                raise ServiceError(
                    "configured sing-box listener disappeared during startup verification"
                )
            started = _startup_journal(runner, first.invocation, deadline)
            if marker_required and not started:
                raise ServiceError("invocation-scoped sing-box completion log disappeared")
            _check_log_checkpoint(root, proof, log, checkpoint)
            _remaining(deadline)
            return first.invocation
    except ServiceError:
        raise
    except (OSError, ValueError):
        raise ServiceError("could not verify sing-box startup process, logs or listeners") from None
