"""Trusted paths, systemd unit and native sandbox checks for the fixed sing-box service."""

import ctypes
import errno
import ipaddress
import json
import os
import re
import stat
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from uuid import uuid4

from lhm.core import (
    app_identity,
    app_manager,
    app_process,
    app_unit,
    fs_trust,
    singbox_profile,
    singbox_reality_target,
    unit_paths,
)
from lhm.core.mutations import mutations_allowed
from lhm.core.runner import Runner

USER = "singbox"
UNIT = "sing-box.service"
BINARY = Path("/usr/local/libexec/lhm/sing-box/sing-box")
UNIT_PATH = Path("/etc/systemd/system") / UNIT
CONFIG = Path("/etc/sing-box/config.json")
CONFIG_STAGE = CONFIG.with_name(".lhm-reality-stage")
LOG_DIR = Path("/var/log/sing-box")
ROOT_UID = 0
ROOT_GID = 0
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
MAX_CONFIG = 1024 * 1024
PROC_SUPER_MAGIC = 0x9FA0
# The canonical file must survive reboot. Do not infer persistence from
# O_TMPFILE support (e.g. tmpfs), or accept unknown/stacked filesystems.
# This checks the mount type, not the underlying block device's durability.
_PERSISTENT_CONFIG_FILESYSTEMS = {
    0xEF53,  # ext2/3/4 (the O_TMPFILE open also checks kernel/filesystem support)
    0x58465342,  # XFS
    0x9123683E,  # Btrfs
}
LOCAL_LOG = re.compile(r"/var/log/sing-box/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_LOOKUP = (
    unit_paths.UNIT_DIR,
    *unit_paths.ENROLL_LOOKUP,
    *unit_paths.VENDOR_DIRS,
)


class ServiceError(ValueError):
    """The fixed deployment could not be safely provisioned or verified."""


@dataclass(frozen=True)
class Listener:
    table: str
    endpoint: bytes


def no_acl(fd: int, *, directory: bool = False) -> None:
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
def directory(
    root: Path, path: Path, *, create: bool = False, public: bool = False
) -> Iterator[int | None]:
    def check(_: int, info: os.stat_result) -> None:
        if (
            info.st_uid != ROOT_UID
            or info.st_mode & 0o7022
            or (public and not info.st_mode & stat.S_IXOTH)
        ):
            raise ServiceError("service path has an untrusted directory")

    with ExitStack() as stack:
        base = os.open(root, DIR_FLAGS)
        stack.callback(os.close, base)
        try:
            fd, _ = stack.enter_context(
                fs_trust.open_dir(
                    base,
                    path.parts[1:],
                    check=check,
                    check_fd=lambda _, fd, st: no_acl(fd, directory=True),
                    mkdir=(lambda _: 0o755) if create else None,
                )
            )
        except FileNotFoundError:
            if create:
                raise
            yield None
            return
        yield fd


@contextmanager
def regular_file(
    parent: int | None, name: str, *, owner: int | None = None
) -> Iterator[tuple[int, os.stat_result] | None]:
    if parent is None:
        yield None
        return

    def check(opened: os.stat_result) -> None:
        if (
            opened.st_uid != (ROOT_UID if owner is None else owner)
            or opened.st_mode & 0o7022
            or opened.st_nlink != 1
        ):
            raise ServiceError("service file has unsafe ownership, permissions or links")

    with ExitStack() as stack:
        try:
            fd, opened = stack.enter_context(fs_trust.open_regular(parent, name, check=check))
        except FileNotFoundError:
            yield None
            return
        except fs_trust.UnsafeEntryError:
            raise ServiceError("service file must be a stable regular file, not a link") from None
        no_acl(fd)
        yield fd, opened


def _same_file(a: os.stat_result, b: os.stat_result) -> bool:
    return os.path.samestat(a, b) and a.st_ctime_ns == b.st_ctime_ns


def read_file(parent: int, name: str, fd: int, info: os.stat_result, limit: int) -> bytes:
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


def parse_configuration(
    data: bytes, *, allow_reality: bool = False, journal_only: bool = False
) -> tuple[str | None, frozenset[Listener]]:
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
    if journal_only and "output" in log:
        raise ServiceError("systemd NSS sing-box provisioning requires journal-only logging")
    output = log.get("output", "")
    if not isinstance(output, str) or (output and not LOCAL_LOG.fullmatch(output)):
        raise ServiceError("file logging requires a direct file under /var/log/sing-box")
    if log.get("disabled") or log.get("level", "") not in {"", "trace", "debug", "info"}:
        raise ServiceError("startup verification requires INFO and higher severity logging")
    return output or None, _listeners(config, allow_reality=allow_reality)


def _listeners(config: dict[str, object], *, allow_reality: bool) -> frozenset[Listener]:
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
        proxy_paths, native = singbox_profile.parse_proxy_inbounds(inbounds, managed=reality)
        if reality and (
            native is None
            or not singbox_reality_target.is_public(ipaddress.IPv4Address(native.handshake_ip))
        ):
            raise ValueError
    except ValueError:
        raise ServiceError("listener proof requires canonical WebSocket/REALITY inbounds") from None
    listeners: set[Listener] = set()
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
            listeners.add(Listener(protocol + ("6" if ip.version == 6 else ""), endpoint))
    return frozenset(listeners)


def require_persistent_config(fd: int) -> None:
    if filesystem_type(fd) not in _PERSISTENT_CONFIG_FILESYSTEMS:
        raise ServiceError("canonical configuration requires a supported persistent filesystem")


@contextmanager
def config_dir(root: Path) -> Iterator[int | None]:
    with directory(root, CONFIG.parent) as parent:
        if parent is None:
            # A new sing-box directory will be created on the trusted /etc filesystem.
            with directory(root, CONFIG.parent.parent) as etc:
                if etc is None:
                    raise ServiceError("canonical configuration requires a trusted /etc")
                require_persistent_config(etc)
        else:
            require_persistent_config(parent)
        yield parent


def require_no_config_stage(parent: int | None) -> None:
    if parent is not None:
        try:
            os.stat(CONFIG_STAGE.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return
        raise ServiceError("sing-box configuration staging path is occupied")


def read_config(root: Path, source: Path, *, root_only: bool = False) -> bytes | None:
    if not source.is_absolute() or source.anchor != "/" or ".." in source.parts or not source.name:
        raise ServiceError("configuration source must be a normalized absolute file path")
    source_dir = config_dir(root) if source == CONFIG else directory(root, source.parent)
    with source_dir as parent, regular_file(parent, source.name) as opened:
        if source == CONFIG:
            require_no_config_stage(parent)
        if opened is None or parent is None:
            return None
        if source == CONFIG:
            require_persistent_config(opened[0])  # A file can itself be bind-mounted.
        if root_only and (opened[1].st_gid != ROOT_GID or opened[1].st_mode & 0o077):
            raise ServiceError(
                "config source requires a root:root file without group or other access"
            )
        return read_file(parent, source.name, *opened, MAX_CONFIG)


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


def render_unit(log: str | None) -> bytes:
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


def _lookups(runner: Runner, root: Path) -> tuple[PurePosixPath, ...]:
    paths = _LOOKUP
    if not runner.dry_run and mutations_allowed():
        manager = app_manager.properties(runner, app_manager.MANAGER, "Manager", ("UnitPath",))[
            "UnitPath"
        ]
        if (
            not isinstance(manager, list)
            or str(UNIT_PATH.parent) not in manager
            or not all(isinstance(path, str) for path in manager)
        ):
            raise ServiceError("could not verify systemd unit lookup paths")
        paths = (*paths, *(unit_paths.logical_path(path) for path in manager))
    unique = tuple(dict.fromkeys(paths))
    for path in unique:
        actual = unit_paths.lookup_dir(root, path)
        if actual is not None:
            with directory(root, Path("/") / actual.relative_to(root)) as fd:
                if fd is None:
                    raise ServiceError("systemd unit lookup path changed")
    return unique


def _log_mount(root: Path, log: str, pid: str) -> None:
    if not re.fullmatch(r"[1-9][0-9]{0,9}", pid) or int(pid) <= 1:
        raise ServiceError("could not verify the running service log mount")
    name = Path(log).name
    flags = DIR_FLAGS
    try:
        with (
            directory(root, LOG_DIR) as host,
            app_process.fd(root / "proc", flags) as proc,
            app_process.fd(pid, flags, parent=proc) as task,
            # The procfs magic link is the only intentional symlink traversal.
            app_process.fd("root", flags & ~os.O_NOFOLLOW, parent=task) as namespace,
            app_process.fd("var", flags, parent=namespace) as var,
            app_process.fd("log", flags, parent=var) as logs,
            app_process.fd(LOG_DIR.name, flags, parent=logs) as service_logs,
        ):
            if host is None:
                raise ServiceError("running service log directory is missing")
            local = os.stat(name, dir_fd=host, follow_symlinks=False)
            mounted = os.stat(name, dir_fd=service_logs, follow_symlinks=False)
            if not os.path.samestat(local, mounted) or not stat.S_ISREG(mounted.st_mode):
                raise ServiceError("sing-box log inode changed; restart the service after rotation")
    except OSError:
        raise ServiceError("could not verify the running service log mount") from None


def unit_present(
    runner: Runner,
    root: Path,
    log: str | None,
    *,
    owned_identity: bool,
    check_log_mount: bool = True,
) -> bool:
    with directory(root, UNIT_PATH.parent) as parent, regular_file(parent, UNIT) as opened:
        present = opened is not None
        if parent is not None and opened is not None:
            if not owned_identity or (opened[1].st_gid, stat.S_IMODE(opened[1].st_mode)) != (
                ROOT_GID,
                0o644,
            ):
                raise ServiceError("refusing a foreign or changed sing-box unit")
            if read_file(parent, UNIT, *opened, 4096) != render_unit(log):
                raise ServiceError("refusing a foreign or changed sing-box unit")

    unit_paths.check_disk_overrides(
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
    result_ok, rc, observed = show(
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


def show(
    runner: Runner, keys: tuple[str, ...], *, timeout: float = 5
) -> tuple[bool, int | None, dict[str, str]]:
    result = replace(runner, history=[], planned=[]).run(
        (
            *app_identity.ENV,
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


def log_file(
    root: Path, target: str | None, proof: app_identity.Proof | None, *, apply: bool = False
) -> bool:
    if target is None:
        return True
    if apply and proof is not None:
        ensure_dir(root, LOG_DIR, proof.gid, adopt=False)
    name = Path(target).name
    with directory(root, LOG_DIR) as parent:
        if parent is None:
            return False
        info = os.fstat(parent)
        if proof is None or (info.st_gid, stat.S_IMODE(info.st_mode)) != (proof.gid, 0o750):
            raise ServiceError("refusing an unmanaged or unsafe sing-box log directory")
        with regular_file(parent, name, owner=proof.uid) as opened:
            if opened is not None:
                info = opened[1]
                if (info.st_gid, stat.S_IMODE(info.st_mode)) != (proof.gid, 0o640):
                    raise ServiceError("sing-box log file ownership or mode differs")
                return True
        if apply:
            publish(parent, name, b"", proof.uid, proof.gid, 0o640)
        return apply


def only_config_entry(fd: int) -> None:
    with os.scandir(fd) as entries:
        if any(entry.name != CONFIG.name for entry in entries):
            raise ServiceError(
                "refusing to change a configuration directory with unexpected entries"
            )


def config_source(config: str | Path | None) -> Path | None:
    if config is None:
        return None
    # Treat relative --config arguments as relative to the caller, not the unit.
    return Path(config).absolute()


def ensure_dir(root: Path, path: Path, gid: int, *, adopt: bool) -> None:
    with directory(root, path.parent) as parent:
        if parent is None:
            raise ServiceError("required service directory parent is missing")
        try:
            os.mkdir(path.name, 0o700, dir_fd=parent)
            created = True
        except FileExistsError:
            created = False
        fd = os.open(path.name, DIR_FLAGS, dir_fd=parent)
        try:
            info = os.fstat(fd)
            if info.st_uid != ROOT_UID or info.st_mode & 0o7022:
                raise ServiceError("service directory is not root-trusted")
            no_acl(fd, directory=True)
            if (info.st_gid, stat.S_IMODE(info.st_mode)) == (gid, 0o750):
                return
            if not created and (not adopt or info.st_gid != ROOT_GID):
                raise ServiceError("refusing to change ownership of an unmanaged service directory")
            if not created and adopt:
                only_config_entry(fd)
            os.fchmod(fd, 0o750)
            os.fchown(fd, ROOT_UID, gid)
            os.fsync(fd)
            os.fsync(parent)
        finally:
            os.close(fd)


def publish(parent: int, name: str, data: bytes, uid: int, gid: int, mode: int) -> None:
    temp = f".lhm-sing-box-{uuid4().hex}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open(temp, flags, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            no_acl(stream.fileno())
            stream.write(data)
            stream.flush()
            os.fchown(stream.fileno(), uid, gid)
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        app_identity.rename_noreplace(parent, temp, parent, name)
        os.fsync(parent)
    finally:
        try:
            os.unlink(temp, dir_fd=parent)
        except FileNotFoundError:
            pass


def filesystem_type(fd: int) -> int:
    fstatfs = ctypes.CDLL(None, use_errno=True).fstatfs
    fstatfs.argtypes = (ctypes.c_int, ctypes.c_void_p)
    fstatfs.restype = ctypes.c_int
    # Linux statfs starts with f_type; provide aligned storage for the full struct.
    result = (ctypes.c_long * 32)()
    if fstatfs(fd, ctypes.byref(result)) != 0:
        raise ServiceError("cannot verify configuration publication filesystem")
    return result[0] & 0xFFFFFFFF


def check_executable(root: Path, binary: Path) -> os.stat_result:
    unit_paths.logical_path(str(binary))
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
    with (
        directory(root, binary.parent, public=True) as parent,
        regular_file(parent, binary.name) as opened,
    ):
        if (
            parent is None
            or opened is None
            or (opened[1].st_gid, stat.S_IMODE(opened[1].st_mode))
            != (
                ROOT_GID,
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
        app_unit.enrollment_elf(fd, os.pread(fd, 64, 0), info.st_size)
        if not _same_file(info, os.stat(binary.name, dir_fd=parent, follow_symlinks=False)):
            raise ServiceError("service executable changed during inspection")
        return info


def check_config(
    runner: Runner,
    root: Path,
    proof: app_identity.Proof,
    log: str | None,
    *,
    binary: Path = BINARY,
    config: Path = CONFIG,
) -> None:
    candidate = check_executable(root, binary)
    # StartTransientUnit uses job mode "fail"; an occupied name is never
    # replaced or stopped. PID 1 bounds service execution even if our client dies.
    # systemd 255 accepts the service timeouts below, not transient JobTimeoutSec.
    name = f"lhmsingboxcheck{uuid4().hex}"
    unit_paths.check_disk_overrides(root, _lookups(runner, root), name, None)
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
    user, group = app_identity.effective_user(USER), app_identity.effective_group(USER)
    if (
        user is None
        or group is None
        or (user.uid, user.gid, group.gid) != (proof.uid, proof.gid, proof.gid)
    ):
        raise ServiceError("effective sing-box identity changed before sandbox validation")
    if app_identity.effective_gids(USER, proof.gid) != (proof.gid,):
        raise ServiceError(
            "effective sing-box supplementary groups changed before sandbox validation"
        )
    try:
        result = replace(runner, history=[], planned=[]).run(
            (
                *app_identity.ENV,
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
    if not _same_file(candidate, check_executable(root, binary)):
        raise ServiceError("candidate executable changed during sandbox validation")
