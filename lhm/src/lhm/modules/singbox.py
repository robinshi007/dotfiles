"""Explicit, ownership-checked sing-box lifecycle transactions."""

import errno
import hashlib
import json
import logging
import os
import re
import stat
import tempfile
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass, replace
from ipaddress import IPv4Address
from pathlib import Path
from typing import TypedDict

from lhm.core import singbox_artifact as artifact
from lhm.core import singbox_display, singbox_profile
from lhm.core import singbox_reality as reality_config
from lhm.core import singbox_reality_target as reality_target
from lhm.core import singbox_service as service
from lhm.core import singbox_versions as versions
from lhm.core.confirm import bypass_requested, confirm_once, is_root
from lhm.core.distro import DistroError
from lhm.core.files import fsync_dir, locked_target
from lhm.core.mutations import mutations_allowed
from lhm.core.report import Status, StepResult
from lhm.core.runner import CommandError, Runner
from lhm.modules import singbox_caddy
from lhm.modules.caddy import CaddyError

CLIENT_BINARY = Path("/usr/local/bin/sing-box")
SERVICE_BINARY = service.BINARY
UNIT_FILE = service.UNIT_PATH
STATE_DIR = Path("/var/lib/lhm/sing-box")
_FS_ROOT = Path("/")
_ROOT_UID = 0
_ROOT_GID = 0
_OWNER = "lhm/sing-box/v1"
_MODES = ("client", "service")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_SYSTEMCTL = (
    "/usr/bin/env",
    "-i",
    "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL=C",
    "/usr/bin/systemctl",
    "--system",
    "--no-ask-password",
    "--no-pager",
)
_UNIT_FIELDS = (
    "Id",
    "Names",
    "FragmentPath",
    "LoadState",
    "DropInPaths",
    "Transient",
    "NeedDaemonReload",
    "ActiveState",
    "SubState",
    "UnitFileState",
    "MainPID",
    "ControlPID",
    "InvocationID",
    "Job",
)


class SingboxError(ValueError):
    """A lifecycle precondition or transaction failed."""


def validate_domains(domains: tuple[str, str]) -> tuple[str, str]:
    try:
        return singbox_caddy.validate_domains(domains)
    except CaddyError as exc:
        raise SingboxError(str(exc)) from exc


@dataclass(frozen=True)
class _Receipt:
    version: str
    archive: str
    binary: str
    unit: str | None
    profile: str | None = None
    versions_digest: str | None = None

    def encode(self, mode: str) -> bytes:
        return _encode(
            {
                "owner": _OWNER,
                "mode": mode,
                "version": self.version,
                "archive_sha256": self.archive,
                "binary_sha256": self.binary,
                "unit_sha256": self.unit,
                **({"profile_sha256": self.profile} if mode == "service" else {}),
                **({"versions_sha256": self.versions_digest} if self.versions_digest else {}),
            }
        )


@dataclass(frozen=True)
class _RealityReceipt:
    settings: reality_config.RealitySettings
    handshake_address: str
    public_key: str

    def data(self) -> dict[str, str]:
        return {
            "endpoint": self.settings.endpoint,
            "server_name": self.settings.server_name,
            "handshake_target": self.settings.handshake_target,
            "handshake_address": self.handshake_address,
            "public_key": self.public_key,
        }

    @classmethod
    def parse(cls, data: object) -> "_RealityReceipt":
        if not isinstance(data, dict) or data.keys() != {
            "endpoint",
            "server_name",
            "handshake_target",
            "handshake_address",
            "public_key",
        }:
            raise SingboxError("invalid REALITY profile receipt")
        endpoint, name, target, address, key = (
            data[field]
            for field in (
                "endpoint",
                "server_name",
                "handshake_target",
                "handshake_address",
                "public_key",
            )
        )
        if (
            not isinstance(endpoint, str)
            or not isinstance(name, str)
            or not isinstance(target, str)
            or not isinstance(address, str)
            or not reality_config.is_reality_key(key)
        ):
            raise SingboxError("invalid REALITY profile receipt")
        try:
            receipt = cls(
                reality_config.RealitySettings(endpoint, name, target),
                reality_config.pinned_handshake_ip(IPv4Address(address)),
                key,
            )
        except ValueError:
            raise SingboxError("invalid REALITY profile receipt") from None
        if receipt.data() != data:
            raise SingboxError("invalid REALITY profile receipt")
        return receipt


@dataclass(frozen=True)
class _ProfileReceipt:
    domains: tuple[str, str]
    paths: tuple[str, str]
    config_digest: str
    reality: _RealityReceipt | None = None

    def data(self) -> dict[str, object]:
        return {
            "owner": _OWNER,
            "vless_domain": self.domains[0],
            "vless_path": self.paths[0],
            "trojan_domain": self.domains[1],
            "trojan_path": self.paths[1],
            "config_sha256": self.config_digest,
            **({"reality": self.reality.data()} if self.reality is not None else {}),
        }

    def digest(self) -> str:
        return hashlib.sha256(_encode(self.data())).hexdigest()


@dataclass(frozen=True)
class _DomainState:
    domains: tuple[str, str]
    receipt: _ProfileReceipt | None
    caddy: singbox_caddy.CaddySnapshot
    present: bool
    paths: tuple[str, str] | None


def _encode(value: dict[str, object]) -> bytes:
    return (json.dumps(value, sort_keys=True) + "\n").encode()


def _binary(mode: str) -> Path:
    return CLIENT_BINARY if mode == "client" else SERVICE_BINARY


def _receipt_path(mode: str) -> Path:
    return STATE_DIR / f"{mode}.json"


def _pending(mode: str) -> Path:
    return STATE_DIR / f"{mode}.pending"


def _profile_path() -> Path:
    return STATE_DIR / "profile.json"


def _profile_stage() -> Path:
    return STATE_DIR / "service.profile-stage"


def _config_backup() -> Path:
    return STATE_DIR / "service.config.previous"


def _canonical_config() -> Path:
    return _FS_ROOT / service.CONFIG.relative_to("/")


_sync_dir = fsync_dir


def _directory(path: Path, *, create: bool = False, public: bool = False) -> None:
    current = _FS_ROOT
    for part in path.relative_to(_FS_ROOT).parts:
        if part == "..":
            raise SingboxError(f"unsafe directory: {path}")
        current /= part
        try:
            info = current.lstat()
        except FileNotFoundError:
            if not create:
                raise
            mode = 0o700 if current == STATE_DIR else 0o755
            current.mkdir(mode=mode)
            current.chmod(mode)
            _sync_dir(current.parent)
            info = current.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != _ROOT_UID
            or info.st_mode & 0o7022
            or (public and not info.st_mode & 0o001)
            or (current == STATE_DIR and stat.S_IMODE(info.st_mode) != 0o700)
        ):
            raise SingboxError(f"unsafe directory: {current}")


def _same_file(left: os.stat_result, right: os.stat_result) -> bool:
    return os.path.samestat(left, right) and (
        left.st_ctime_ns,
        left.st_mtime_ns,
        left.st_size,
        left.st_mode,
        left.st_uid,
        left.st_gid,
        left.st_nlink,
    ) == (
        right.st_ctime_ns,
        right.st_mtime_ns,
        right.st_size,
        right.st_mode,
        right.st_uid,
        right.st_gid,
        right.st_nlink,
    )


def _no_capability(fd: int, path: Path) -> None:
    try:
        os.getxattr(fd, "security.capability")
    except OSError as exc:
        if exc.errno != errno.ENODATA:
            raise SingboxError(f"could not verify file capabilities: {path}") from exc
    else:
        raise SingboxError(f"unexpected file capabilities: {path}")


@contextmanager
def _open(path: Path, mode: int) -> Iterator[int | None]:
    try:
        _directory(path.parent)
        named = path.lstat()
    except FileNotFoundError:
        yield None
        return
    if not stat.S_ISREG(named.st_mode):
        raise SingboxError(f"unsafe or unmanaged file: {path}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if (
            not _same_file(named, info)
            or not stat.S_ISREG(info.st_mode)
            or info.st_uid != _ROOT_UID
            or info.st_gid != _ROOT_GID
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != mode
        ):
            raise SingboxError(f"unsafe or unmanaged file: {path}")
        executable = mode in (0o755, 0o500)
        if executable:
            _no_capability(fd, path)
        yield fd
        if executable:
            _no_capability(fd, path)
        if not _same_file(info, os.fstat(fd)) or not _same_file(info, path.lstat()):
            raise SingboxError(f"file changed during inspection: {path}")
    finally:
        os.close(fd)


def _digest(path: Path, mode: int) -> str | None:
    with _open(path, mode) as fd:
        if fd is None:
            return None
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()


def _present(path: Path) -> bool:
    try:
        _directory(path.parent)
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _receipt(mode: str) -> _Receipt | None:
    with _open(_receipt_path(mode), 0o600) as fd:
        if fd is None:
            return None
        try:
            raw = os.read(fd, 4097)
            if len(raw) > 4096:
                raise ValueError("oversized receipt")
            data = json.loads(raw)
        except ValueError:
            raise SingboxError(f"invalid {mode} ownership receipt") from None
    fields = {"owner", "mode", "version", "archive_sha256", "binary_sha256", "unit_sha256"}
    if mode == "service":
        if isinstance(data, dict) and data.keys() == fields:
            raise SingboxError("legacy service receipt cannot prove profile ownership; inspect it")
        fields.add("profile_sha256")
    if isinstance(data, dict) and "versions_sha256" in data:
        digest = data["versions_sha256"]
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise SingboxError(f"invalid {mode} version history binding")
        fields.add("versions_sha256")
    if (
        not isinstance(data, dict)
        or data.keys() != fields
        or data["owner"] != _OWNER
        or data["mode"] != mode
        or not isinstance(data["version"], str)
        or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", data["version"])
        or not isinstance(data["archive_sha256"], str)
        or not _SHA256.fullmatch(data["archive_sha256"])
        or not isinstance(data["binary_sha256"], str)
        or not _SHA256.fullmatch(data["binary_sha256"])
        or (
            data["unit_sha256"] is not None
            if mode == "client"
            else not isinstance(data["unit_sha256"], str)
            or not _SHA256.fullmatch(data["unit_sha256"])
        )
        or (
            data.get("profile_sha256") is not None
            and (
                not isinstance(data["profile_sha256"], str)
                or not _SHA256.fullmatch(data["profile_sha256"])
            )
        )
    ):
        raise SingboxError(f"invalid {mode} ownership receipt")
    return _Receipt(
        data["version"],
        data["archive_sha256"],
        data["binary_sha256"],
        data["unit_sha256"],
        data.get("profile_sha256"),
        data.get("versions_sha256"),
    )


def _profile_receipt() -> _ProfileReceipt | None:
    with _open(_profile_path(), 0o600) as fd:
        if fd is None:
            return None
        try:
            raw = os.read(fd, 4097)
            data = json.loads(raw) if len(raw) <= 4096 else None
        except ValueError:
            raise SingboxError("invalid sing-box profile ownership receipt") from None
    fields = {
        "owner",
        "vless_domain",
        "vless_path",
        "trojan_domain",
        "trojan_path",
        "config_sha256",
    }
    if (
        not isinstance(data, dict)
        or data.keys() not in (fields, fields | {"reality"})
        or data["owner"] != _OWNER
        or not isinstance(data["vless_domain"], str)
        or not isinstance(data["trojan_domain"], str)
        or not isinstance(data["vless_path"], str)
        or not isinstance(data["trojan_path"], str)
        or not isinstance(data["config_sha256"], str)
        or not _SHA256.fullmatch(data["config_sha256"])
    ):
        raise SingboxError("invalid sing-box profile ownership receipt")
    domains = data["vless_domain"], data["trojan_domain"]
    if validate_domains(domains) != domains:
        raise SingboxError("invalid sing-box profile ownership receipt")
    paths = data["vless_path"], data["trojan_path"]
    reality = _RealityReceipt.parse(data["reality"]) if "reality" in data else None
    return _ProfileReceipt(domains, paths, data["config_sha256"], reality)


def _assert_owned(mode: str, receipt: _Receipt) -> None:
    if _digest(_binary(mode), 0o755) != receipt.binary:
        raise SingboxError(f"{mode} binary does not match its ownership receipt")
    if mode == "service" and _digest(UNIT_FILE, 0o644) != receipt.unit:
        raise SingboxError("service unit does not match its ownership receipt")


def _atomic(path: Path, content: bytes, mode: int, *, replace: bool = True) -> None:
    _directory(path.parent, create=True)
    fd, name = tempfile.mkstemp(prefix=".lhm-sing-box-", dir=path.parent)
    staging = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fchown(stream.fileno(), _ROOT_UID, _ROOT_GID)
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        if replace:
            os.replace(staging, path)
        else:
            os.link(staging, path)
            staging.unlink()
        _sync_dir(path.parent)
    finally:
        staging.unlink(missing_ok=True)


def _publish_config_backup(content: bytes, digest: str) -> None:
    path = _config_backup()
    _directory(path.parent)
    if not hasattr(os, "O_TMPFILE"):
        raise SingboxError("anonymous sing-box config backup is unavailable")
    parent = os.open(path.parent, _DIR_FLAGS)
    try:
        proc = os.open("/proc/self/fd", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            if service._filesystem_type(proc) != service._PROC_SUPER_MAGIC:
                raise SingboxError("could not verify procfs for the sing-box config backup")
            fd = os.open(".", os.O_TMPFILE | os.O_WRONLY | os.O_CLOEXEC, 0o600, dir_fd=parent)
            try:
                service._no_acl(fd)
                with os.fdopen(fd, "wb", closefd=False) as stream:
                    stream.write(content)
                    stream.flush()
                    os.fchown(fd, _ROOT_UID, _ROOT_GID)
                    os.fchmod(fd, 0o600)
                    os.fsync(fd)
                ref = str(fd)
                info = os.fstat(fd)
                if (
                    info.st_nlink != 0
                    or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
                    != (_ROOT_UID, _ROOT_GID, 0o600)
                    or not os.path.samestat(info, os.stat(ref, dir_fd=proc))
                    or not os.path.samestat(os.fstat(parent), path.parent.lstat())
                ):
                    raise SingboxError("could not verify the anonymous sing-box config backup")
                # Link only the synced complete inode, at the name recorded in pending.
                os.link(ref, path.name, src_dir_fd=proc, dst_dir_fd=parent, follow_symlinks=True)
                os.fsync(parent)
            finally:
                os.close(fd)
        finally:
            os.close(proc)
    finally:
        os.close(parent)
    if _digest(path, 0o600) != digest:
        raise SingboxError("could not verify the protected sing-box config backup")


def _remove(path: Path) -> None:
    path.unlink()
    _sync_dir(path.parent)


@dataclass(frozen=True)
class _Runtime:
    active: str
    enabled: str
    invocation: str
    pid: str


def _systemctl(runner: Runner, *args: str) -> None:
    job_mode = ("--job-mode=fail",) if args[0] in {"enable", "stop", "try-restart"} else ()
    result = runner.run((*_SYSTEMCTL, *job_mode, *args), timeout=30, check=False)
    if not result.ok:
        raise SingboxError(f"systemctl {args[0]} failed (status {result.returncode})")


def _runtime(runner: Runner, *, owned: bool) -> _Runtime | None:
    result = runner.run(
        (*_SYSTEMCTL, "show", "--all", f"--property={','.join(_UNIT_FIELDS)}", "--", service.UNIT),
        timeout=5,
        check=False,
    )
    props: dict[str, str] = {}
    for line in result.stdout.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in _UNIT_FIELDS or key in props:
            raise SingboxError("ambiguous sing-box systemd runtime state")
        props[key] = value
    if (
        props.keys() != set(_UNIT_FIELDS)
        or props["Id"] != service.UNIT
        or props["Names"] != service.UNIT
        or props["DropInPaths"]
        or props["Transient"] != "no"
        or props["NeedDaemonReload"] != "no"
        or props["Job"] not in {"", "0"}
        or props["ControlPID"] != "0"
    ):
        raise SingboxError("could not verify an unambiguous sing-box systemd unit")
    if not owned:
        if (
            result.returncode not in (0, 1)
            or props["LoadState"] != "not-found"
            or props["FragmentPath"]
            or props["ActiveState"] != "inactive"
            or props["UnitFileState"]
            or props["MainPID"] != "0"
        ):
            raise SingboxError("refusing to adopt an unmanaged sing-box systemd unit")
        return None
    active, enabled, invocation = (
        props["ActiveState"],
        props["UnitFileState"],
        props["InvocationID"],
    )
    if (
        not result.ok
        or props["LoadState"] != "loaded"
        or props["FragmentPath"] != str(service.UNIT_PATH)
        or enabled not in {"enabled", "disabled"}
        or active not in {"active", "inactive", "failed"}
        or (
            props["SubState"] != "running"
            or not re.fullmatch(r"[1-9][0-9]*", props["MainPID"])
            or not re.fullmatch(r"[0-9a-f]{32}", invocation)
            or invocation == "0" * 32
            if active == "active"
            else props["MainPID"] != "0"
        )
    ):
        raise SingboxError("could not verify the owned sing-box systemd unit")
    return _Runtime(active, enabled, invocation, props["MainPID"])


def _verify_runtime(
    runner: Runner, *, active: str, enabled: str | None = None, changed_from: str | None = None
) -> _Runtime:
    observed = _runtime(runner, owned=True)
    if (
        observed is None
        or observed.active != active
        or (enabled is not None and observed.enabled != enabled)
        or (changed_from is not None and observed.invocation == changed_from)
    ):
        raise SingboxError(f"could not verify sing-box runtime state {active}/{enabled or 'any'}")
    return observed


def _same_runtime(runner: Runner, expected: _Runtime) -> None:
    if _runtime(runner, owned=True) != expected:
        raise SingboxError("service runtime changed outside the lifecycle transaction")


class _RealityContext(TypedDict, total=False):
    allow_reality: bool


def _reality_context(allowed: bool) -> _RealityContext:
    return {"allow_reality": True} if allowed else {}


def _ready(
    runner: Runner,
    expected: _Runtime,
    checkpoint: service.StartupCheckpoint | None,
    *,
    allow_reality: bool = False,
) -> None:
    service.verify_ready(
        runner,
        invocation_id=expected.invocation,
        checkpoint=checkpoint,
        root=_FS_ROOT,
        **_reality_context(allow_reality),
    )
    _same_runtime(runner, expected)


def _enable(
    runner: Runner,
    previous: _Runtime,
    *,
    validated: service.ServicePlan | None = None,
    receipt: _Receipt | None = None,
    allow_reality: bool = False,
    domain: _DomainState | None = None,
) -> None:
    needs_start = previous.active != "active"
    context = _reality_context(allow_reality)
    checkpoint = (
        service.readiness_checkpoint(runner, root=_FS_ROOT, **context) if needs_start else None
    )
    if (
        validated is not None
        and service.preflight(runner, config=None, root=_FS_ROOT, **context) != validated
    ):
        raise SingboxError("installed service inputs changed after candidate validation")
    if domain is not None:
        if receipt is None or domain.receipt is None or receipt.profile != domain.receipt.digest():
            raise SingboxError("missing owned profile binding before enablement")
        if needs_start:
            service.check_reality_port(root=_FS_ROOT)
        _check_domain(runner, domain, domain.receipt, present=True, require_enabled=True)
        _assert_owned("service", receipt)
    _same_runtime(runner, previous)
    if receipt is not None:
        if _receipt("service") != receipt:
            raise SingboxError("service receipt changed before enablement")
        _stored_versions("service", receipt)
    _systemctl(runner, "enable", "--now", "--", service.UNIT)
    active = _verify_runtime(runner, active="active", enabled="enabled")
    if needs_start:
        _ready(runner, active, checkpoint, allow_reality=allow_reality)
    elif (active.invocation, active.pid) != (previous.invocation, previous.pid):
        raise SingboxError("the running service changed during enablement")


def _try_restart(
    runner: Runner,
    previous: _Runtime,
    checkpoint: service.StartupCheckpoint | None,
    *,
    allow_reality: bool = False,
) -> _Runtime:
    _same_runtime(runner, previous)
    _systemctl(runner, "try-restart", "--", service.UNIT)
    observed = _verify_runtime(
        runner, active="active", enabled=previous.enabled, changed_from=previous.invocation
    )
    _ready(runner, observed, checkpoint, allow_reality=allow_reality)
    return observed


@dataclass(frozen=True)
class _Installed:
    receipt: _Receipt | None
    runtime: _Runtime | None = None
    plan: service.ServicePlan | None = None


def _preflight(
    runner: Runner,
    action: str,
    mode: str,
    config: Path | None,
    *,
    generate: bool = False,
    allow_reality: bool = False,
) -> _Installed:
    _guard(mode)
    if mode == "client":
        try:
            _directory(CLIENT_BINARY.parent, public=True)
        except FileNotFoundError:
            pass
    receipt = _receipt(mode)
    if receipt is not None:
        _assert_owned(mode, receipt)
        if action != "update":
            _stored_versions(mode, receipt)
    elif _present(_versions_path(mode)):
        raise SingboxError(f"orphaned {mode} sing-box version history; inspect before retrying")
    elif _present(_binary(mode)) or (mode == "service" and _present(UNIT_FILE)):
        raise SingboxError(f"refusing to adopt an unmanaged {mode} binary or unit")

    runtime, plan = None, None
    if mode == "service":
        service.require_identity_policy(root=_FS_ROOT)
        runtime = _runtime(runner, owned=receipt is not None)
        if generate:
            if receipt is not None or _present(_canonical_config()):
                raise SingboxError("refusing to adopt an unmanaged service or canonical config")
            service.preflight_generated_config(runner, root=_FS_ROOT)
        elif action == "uninstall" and receipt is not None:
            service.verify_uninstall(runner, root=_FS_ROOT)
        elif action == "install" or (action in {"update", "configure"} and receipt is not None):
            plan = service.preflight(
                runner, config=config, root=_FS_ROOT, **_reality_context(allow_reality)
            )
            if plan.create_unit != (receipt is None) or (
                receipt is not None and (plan.create_account or plan.create_config)
            ):
                raise SingboxError("service provisioning differs from its ownership receipt")
    if action == "update" and receipt is None:
        raise SingboxError(f"LHM sing-box {mode} is not installed; use install")
    if action == "configure" and receipt is None:
        raise SingboxError("configure requires an installed LHM-managed dual-domain service")
    return _Installed(receipt, runtime, plan)


def _extract_profile_paths(data: bytes) -> tuple[str, str]:
    try:
        return singbox_profile.extract_paths(data)
    except ValueError as exc:
        raise SingboxError("invalid managed sing-box WebSocket configuration") from exc


def _check_profile_config(
    runner: Runner, receipt: _ProfileReceipt, plan: service.ServicePlan | None = None
) -> tuple[str, str]:
    paths = _check_profile_paths(receipt)
    if plan is None:
        plan = service.preflight(
            runner, root=_FS_ROOT, **_reality_context(receipt.reality is not None)
        )
    if plan.create_config or plan._config_digest != receipt.config_digest:
        raise SingboxError("canonical config does not match the sing-box profile receipt")
    return paths


def _check_profile_paths(receipt: _ProfileReceipt) -> tuple[str, str]:
    data = _profile_content(receipt)
    paths = _extract_profile_paths(data)
    if paths != receipt.paths:
        raise SingboxError("canonical WebSocket paths do not match the sing-box profile receipt")
    try:
        reality = singbox_profile.extract_reality(
            data, public_key=receipt.reality.public_key if receipt.reality is not None else None
        )
    except ValueError:
        raise SingboxError("invalid managed sing-box REALITY configuration") from None
    if (reality is None) != (receipt.reality is None) or (
        reality is not None
        and receipt.reality is not None
        and (reality.server_name, reality.handshake_ip)
        != (receipt.reality.settings.server_name, receipt.reality.handshake_address)
    ):
        raise SingboxError("canonical REALITY settings do not match the sing-box profile receipt")
    return paths


def _profile_content(receipt: _ProfileReceipt) -> bytes:
    data = service._read_config(_FS_ROOT, service.CONFIG)
    if data is None or hashlib.sha256(data).hexdigest() != receipt.config_digest:
        raise SingboxError("config does not match the sing-box profile digest")
    return data


def _operation(
    runner: Runner, action: str, mode: str, config: Path | None, domains: tuple[str, str] | None
) -> tuple[_Installed, _DomainState | None]:
    _guard(mode)
    if mode == "service":
        service.require_identity_policy(root=_FS_ROOT)
    if mode == "service" and _present(_profile_stage()):
        raise SingboxError("unresolved service profile staging; inspect it before retrying")
    profile = _profile_receipt() if mode == "service" else None
    backend = _receipt(mode) if mode == "service" else None
    profile_digest = profile.digest() if profile is not None else None
    if backend is not None and backend.profile != profile_digest:
        raise SingboxError("service receipt does not match sing-box profile ownership")
    if action == "configure" and (profile is None or backend is None):
        raise SingboxError("configure requires an installed LHM-managed dual-domain service")
    if profile is None and domains is None:
        return _preflight(runner, action, mode, config), None
    if profile is not None:
        if config is not None or (domains is not None and domains != profile.domains):
            raise SingboxError("refusing to replace the managed sing-box domains or config")
        if action == "install" and domains is None and backend is None:
            vless, trojan = profile.domains
            raise SingboxError(
                "reinstall the retained profile with "
                f"--vless-domain {vless} --trojan-domain {trojan}"
            )
        domains = profile.domains
    assert domains is not None
    allow_reality = profile is not None and profile.reality is not None
    if allow_reality and backend is not None:
        _assert_owned(mode, backend)
        _stored_versions(mode, backend)
    paths = _check_profile_paths(profile) if profile is not None else None
    present = backend is not None
    snapshot = singbox_caddy.inspect_singbox_route(
        runner, domains, present=present, paths=paths if present else None
    )
    if present and action != "uninstall" and snapshot.fingerprint is None:
        raise SingboxError("managed Caddy route is not active; refusing to assume it is ready")
    if present and action == "install" and snapshot.service.enable != "enabled":
        raise SingboxError("Caddy is not enabled at boot; restore Caddy enablement and retry")
    installed = _preflight(
        runner, action, mode, config, generate=profile is None, allow_reality=allow_reality
    )
    if installed.receipt != backend:
        raise SingboxError("service receipt changed during profile inspection")
    if profile is not None:
        _check_profile_config(runner, profile, installed.plan)
    return installed, _DomainState(domains, profile, snapshot, present, paths)


def _satisfied(
    action: str, installed: _Installed, latest: artifact.SingBoxRelease | None = None
) -> str | None:
    if action == "uninstall" and installed.receipt is None:
        return "not installed"
    if action == "install" and installed.receipt is not None:
        if installed.runtime is None:
            return "client already installed"
        if installed.runtime.active == "active" and installed.runtime.enabled == "enabled":
            return "service already installed, enabled and active"
    if latest is not None and installed.receipt is not None:
        if (installed.receipt.version, installed.receipt.archive) == (
            latest.version,
            latest.archive_sha256,
        ):
            return f"already at the latest stable release {latest.version}"
    return None


def _backup(mode: str) -> Path:
    return STATE_DIR / f"{mode}.previous"


def _versions_path(mode: str) -> Path:
    return STATE_DIR / f"{mode}.versions"


def _version_backups(mode: str) -> tuple[Path, Path]:
    return STATE_DIR / f"{mode}.versions.previous", STATE_DIR / f"{mode}.candidate"


def _begin(
    action: str,
    mode: str,
    previous: _Installed,
    candidate: _Receipt | None = None,
    *,
    profile: _ProfileReceipt | None = None,
    stage_profile: bool = False,
    version_evidence: dict[str, object] | None = None,
    config_evidence: dict[str, object] | None = None,
) -> None:
    old = previous.receipt
    runtime = previous.runtime
    _atomic(
        _pending(mode),
        _encode(
            {
                "owner": _OWNER,
                "mode": mode,
                "action": action,
                "old_binary_sha256": old.binary if old else None,
                "new_binary_sha256": candidate.binary if candidate else None,
                "old_unit_sha256": old.unit if old else None,
                "new_unit_sha256": candidate.unit if candidate else None,
                "old_active_state": runtime.active if runtime else None,
                "old_unit_file_state": runtime.enabled if runtime else None,
                "old_invocation_id": runtime.invocation if runtime else None,
                **(
                    {
                        "profile": profile.data(),
                        "old_caddy_route": old is not None,
                        "new_caddy_route": action != "uninstall",
                    }
                    if profile is not None
                    else {}
                ),
                **({"credential_stage": _profile_stage().name} if stage_profile else {}),
                **({"versions": version_evidence} if version_evidence is not None else {}),
                **({"config": config_evidence} if config_evidence is not None else {}),
            }
        ),
        0o600,
        replace=False,
    )


_ERRORS = (
    SingboxError,
    artifact.SingBoxArtifactError,
    service.ServiceError,
    versions.VersionError,
    CaddyError,
    CommandError,
    DistroError,
    reality_target.TargetError,
    OSError,
)


def _unresolved(mode: str, exc: BaseException) -> SingboxError:
    return SingboxError(f"{exc}; unresolved {mode} lifecycle; inspect {_pending(mode)}")


def _raw(path: Path, mode: int, digest: str) -> bytes:
    with _open(path, mode) as fd:
        if fd is not None:
            with os.fdopen(fd, "rb", closefd=False) as stream:
                content = stream.read()
            if hashlib.sha256(content).hexdigest() == digest:
                return content
    raise SingboxError(f"file no longer matches expected digest: {path}")


def _acquire(release: artifact.SingBoxRelease | None = None) -> tuple[bytes, _Receipt]:
    with (
        artifact.acquire_singbox() if release is None else artifact.acquire_singbox(release)
    ) as staged:
        manifest = staged.manifest
        if release is not None and (manifest.version, manifest.archive_sha256) != (
            release.version,
            release.archive_sha256,
        ):
            raise SingboxError("staged sing-box artifact differs from the selected release")
        payload = _raw(staged.binary_path, 0o500, manifest.binary_sha256)
        return payload, _Receipt(
            manifest.version, manifest.archive_sha256, manifest.binary_sha256, None
        )


@contextmanager
def _staged_service_binary(payload: bytes, digest: str) -> Iterator[Path]:
    parent = SERVICE_BINARY.parent
    _directory(parent, create=True, public=True)
    with tempfile.TemporaryDirectory(prefix=".lhm-sing-box-check-", dir=parent) as tmp:
        directory = Path(tmp)
        directory.chmod(0o755)
        candidate = directory / "sing-box"
        _atomic(candidate, payload, 0o755, replace=False)
        if _digest(candidate, 0o755) != digest:
            raise SingboxError("staged service candidate failed verification")
        yield Path("/") / candidate.relative_to(_FS_ROOT)
        if _digest(candidate, 0o755) != digest:
            raise SingboxError("staged service candidate changed during validation")


@contextmanager
def _staged_profile_config(content: bytes) -> Iterator[Path]:
    stage = _profile_stage()
    stage.mkdir(mode=0o700)
    config = stage / "config.json"
    try:
        _sync_dir(stage.parent)
        _atomic(config, content, 0o600, replace=False)
        yield Path("/") / config.relative_to(_FS_ROOT)
    finally:
        if _present(config):
            _remove(config)
        stage.rmdir()
        _sync_dir(stage.parent)


def _reality_address(
    runner: Runner, settings: reality_config.RealitySettings, domains: tuple[str, str]
) -> str:
    return reality_target.preflight(
        runner,
        settings.handshake_target,
        endpoint=settings.endpoint.rpartition(":")[0],
        server_name=settings.server_name,
        domains=domains,
    )


def _add_reality_config(
    content: bytes,
    settings: reality_config.RealitySettings,
    address: str,
    binary: Path,
    binary_digest: str,
) -> tuple[bytes, _RealityReceipt]:
    try:
        with _open(binary, 0o755) as fd:
            if fd is None:
                raise SingboxError("verified sing-box executable is missing")
            service._no_acl(fd)
            keypair = reality_config.generate_keypair(fd, binary_digest)
        candidate = singbox_profile.add_reality(content, settings, address, keypair)
    except ValueError:
        raise SingboxError("could not generate the managed REALITY configuration") from None
    return candidate, _RealityReceipt(settings, address, keypair.public_key)


def _check_domain(
    runner: Runner,
    state: _DomainState,
    profile: _ProfileReceipt,
    *,
    present: bool,
    require_enabled: bool = False,
) -> None:
    if profile.paths != state.paths:
        raise SingboxError("managed WebSocket paths changed during the sing-box transaction")
    if _profile_receipt() != state.receipt:
        raise SingboxError("sing-box profile receipt changed outside the lifecycle transaction")
    caddy = singbox_caddy.inspect_singbox_route(
        runner, state.domains, present=present, paths=profile.paths if present else None
    )
    if present != state.present:
        singbox_caddy.verify_singbox_transition(state.caddy, caddy)
    elif caddy != state.caddy:
        raise SingboxError("Caddy changed outside the sing-box lifecycle transaction")
    if present and caddy.fingerprint is None:
        raise SingboxError("could not verify the active Caddy route")
    if require_enabled and caddy.service.enable != "enabled":
        raise SingboxError("could not verify Caddy enablement at boot")
    _check_profile_config(runner, profile)


def _https_detail(ready: bool) -> str:
    if ready:
        return "verified trusted HTTPS and both WebSocket upgrades through loopback"
    return "route active locally; trusted HTTPS and WebSocket verification pending ACME"


def _activate_domain(runner: Runner, state: _DomainState, profile: _ProfileReceipt) -> str:
    runtime = _verify_runtime(runner, active="active", enabled="enabled")
    _ready(runner, runtime, None, allow_reality=profile.reality is not None)
    paths = _check_profile_config(runner, profile)
    if paths != state.paths:
        raise SingboxError("managed WebSocket paths changed before Caddy activation")
    if state.present:
        ready = singbox_caddy.verify_singbox_https(runner, state.domains, paths=paths)
    else:
        proof = singbox_caddy.apply_singbox_route(
            runner, state.domains, present=True, prior=state.caddy, paths=paths
        )
        ready = proof.https_ready
    _check_domain(runner, state, profile, present=True, require_enabled=True)
    _same_runtime(runner, runtime)
    if state.receipt is None:
        _atomic(_profile_path(), _encode(profile.data()), 0o600, replace=False)
    return f"Caddy for {' and '.join(state.domains)}: {_https_detail(ready)}"


def _offer_fresh_profile(
    runner: Runner, expected: _ProfileReceipt, *, reality_only: bool = False
) -> None:
    def still_committed() -> bool:
        if (
            runner.verbose
            or bypass_requested()
            or logging.getLogger("lhm.runner").isEnabledFor(logging.INFO)
        ):
            return False
        try:
            if _present(_pending("service")) or _profile_receipt() != expected:
                return False
            receipt = _receipt("service")
            if receipt is None or receipt.profile != expected.digest():
                return False
            _assert_owned("service", receipt)
            _stored_versions("service", receipt)
        except _ERRORS:
            return False
        return True

    if still_committed():
        singbox_display.offer_profile(
            domains=expected.domains,
            paths=expected.paths,
            config_digest=expected.config_digest,
            root=_FS_ROOT,
            still_committed=still_committed,
            **(
                {
                    "reality": expected.reality.settings,
                    "public_key": expected.reality.public_key,
                    "reality_only": reality_only,
                }
                if expected.reality is not None
                else {}
            ),
        )


def _install(
    runner: Runner,
    mode: str,
    installed: _Installed,
    config: Path | None,
    domain: _DomainState | None,
) -> str:
    receipt = installed.receipt
    plan = installed.plan
    profile = None
    if domain is not None:
        if plan is None or domain.paths is None:
            raise SingboxError("missing provisioning plan for the sing-box profile")
        profile = domain.receipt or _ProfileReceipt(
            domain.domains, domain.paths, plan._config_digest
        )
        if profile.reality is not None and (
            installed.runtime is None or installed.runtime.active != "active"
        ):
            service.check_reality_port(root=_FS_ROOT)
    allow_reality = profile is not None and profile.reality is not None
    if receipt is not None:
        service.verify(runner, root=_FS_ROOT, **_reality_context(allow_reality))
        current = (
            _operation(runner, "install", mode, config, None)
            if allow_reality
            else (_preflight(runner, "install", mode, config), domain)
        )
        if current != (installed, domain):
            raise SingboxError("service state changed during config verification")
        _guard(mode)
        service.recheck_identity(runner, root=_FS_ROOT)
        _begin("install", mode, installed, receipt, profile=profile)
        if installed.runtime is None:
            raise SingboxError("missing prior service runtime")
        _enable(
            runner,
            installed.runtime,
            validated=plan if allow_reality else None,
            receipt=receipt,
            allow_reality=allow_reality,
            domain=domain if allow_reality else None,
        )
        _assert_owned(mode, receipt)
        result = "service enabled and started"
        if domain is not None and profile is not None:
            result += f"; {_activate_domain(runner, domain, profile)}"
            _assert_owned(mode, receipt)
        _remove(_pending(mode))
        return result

    payload, receipt = _acquire()
    if _preflight(runner, "install", mode, config, allow_reality=allow_reality) != installed:
        raise SingboxError("installation state changed during artifact staging")
    if profile is not None and plan is not None:
        receipt = _profile_candidate(receipt, profile, log=plan._log)
    _guard(mode)
    service.recheck_identity(runner, root=_FS_ROOT)
    _begin("install", mode, installed, receipt, profile=profile)
    result = _publish_install(runner, mode, plan, payload, receipt, domain, profile)
    _remove(_pending(mode))
    return result


def _profile_candidate(receipt: _Receipt, profile: _ProfileReceipt, *, log: str | None) -> _Receipt:
    return replace(
        receipt, unit=hashlib.sha256(service._render(log)).hexdigest(), profile=profile.digest()
    )


def _publish_install(
    runner: Runner,
    mode: str,
    plan: service.ServicePlan | None,
    payload: bytes,
    receipt: _Receipt,
    domain: _DomainState | None,
    profile: _ProfileReceipt | None,
) -> str:
    if plan is None:
        _atomic(_binary(mode), payload, 0o755, replace=False)
    else:
        with _staged_service_binary(payload, receipt.binary) as binary:
            validated = service.provision(
                runner, plan, confirmed=True, binary=binary, root=_FS_ROOT
            )
        unit = _digest(UNIT_FILE, 0o644)
        if unit is None or (receipt.unit is not None and unit != receipt.unit):
            raise SingboxError("provisioning did not create the planned service unit")
        receipt = replace(receipt, unit=unit)
        _atomic(_binary(mode), payload, 0o755, replace=False)
        _systemctl(runner, "daemon-reload")
        runtime = _verify_runtime(runner, active="inactive", enabled="disabled")
        _assert_owned(mode, receipt)
        _enable(runner, runtime, validated=validated, allow_reality=plan._allow_reality)
    _assert_owned(mode, receipt)
    _atomic(_receipt_path(mode), receipt.encode(mode), 0o600, replace=False)
    result = f"installed {mode} {receipt.version}"
    if domain is not None and profile is not None:
        result += f"; {_activate_domain(runner, domain, profile)}"
        _assert_owned(mode, receipt)
    return result


def _install_fresh_profile(
    runner: Runner,
    name: str,
    installed: _Installed,
    state: _DomainState,
    *,
    display_credentials: bool,
    reality: reality_config.RealitySettings | None = None,
) -> StepResult:
    mode = "service"
    address = None
    if reality is not None:
        service.check_reality_port(root=_FS_ROOT)
        address = _reality_address(runner, reality, state.domains)
    payload, candidate = _acquire()
    if _operation(runner, "install", mode, None, state.domains) != (installed, state):
        raise SingboxError("installation state changed during artifact staging")
    _guard(mode)
    service.recheck_identity(runner, root=_FS_ROOT)
    content = singbox_profile.generate_config()
    reality_receipt = None
    if reality is not None and address is not None:
        with _staged_service_binary(payload, candidate.binary) as binary:
            content, reality_receipt = _add_reality_config(
                content, reality, address, _FS_ROOT / binary.relative_to("/"), candidate.binary
            )
        if _operation(runner, "install", mode, None, state.domains) != (installed, state):
            raise SingboxError("installation state changed during REALITY key generation")
        service.check_reality_port(root=_FS_ROOT)
    profile = _ProfileReceipt(
        state.domains,
        _extract_profile_paths(content),
        hashlib.sha256(content).hexdigest(),
        reality_receipt,
    )
    candidate = _profile_candidate(candidate, profile, log=None)
    staged = replace(state, paths=profile.paths)
    _guard(mode)
    service.recheck_identity(runner, root=_FS_ROOT)
    try:
        _begin("install", mode, installed, candidate, profile=profile, stage_profile=True)
        with _staged_profile_config(content) as source:
            plan = service.preflight(
                runner,
                config=source,
                root=_FS_ROOT,
                **_reality_context(reality_receipt is not None),
            )
            if (
                not plan.create_config
                or not plan.create_unit
                or plan._config_digest != profile.config_digest
                or plan._log is not None
            ):
                raise SingboxError("service inputs changed before profile provisioning")
            detail = _publish_install(runner, mode, plan, payload, candidate, staged, profile)
        if _receipt(mode) != candidate:
            raise SingboxError("service receipt changed before profile commit")
        _assert_owned(mode, candidate)
        _check_domain(
            runner, replace(staged, receipt=profile), profile, present=True, require_enabled=True
        )
        _remove(_pending(mode))
    except _ERRORS as exc:
        if _present(_pending(mode)):
            raise _unresolved(mode, exc) from exc
        raise
    if display_credentials:
        _offer_fresh_profile(runner, profile)
    return StepResult(name, Status.CHANGED, detail)


def _release(receipt: _Receipt) -> versions.Release:
    return versions.Release(receipt.version, receipt.archive, receipt.binary)


def _stored_versions(mode: str, receipt: _Receipt) -> versions.History | None:
    with _open(_versions_path(mode), 0o600) as fd:
        if fd is None:
            if receipt.versions_digest is None:
                return None
            raise SingboxError("sing-box version history bound to the receipt is missing")
        if receipt.versions_digest is None:
            raise SingboxError("sing-box version history is not bound to the installed receipt")
        history = versions.read(fd, mode)
        os.lseek(fd, 0, os.SEEK_SET)
        with os.fdopen(fd, "rb", closefd=False) as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if (
        history is None
        or digest != receipt.versions_digest
        or history.current != _release(receipt)
        or (history.previous is not None and history.previous.unit != receipt.unit)
    ):
        raise SingboxError("sing-box version history does not match the installed receipt or unit")
    return history


@dataclass(frozen=True)
class _VersionPlan:
    stored: versions.History | None
    history: versions.History
    latest: artifact.SingBoxRelease | None
    target: str


def _version_plan(mode: str, old: _Receipt, *, rollback: bool) -> _VersionPlan:
    stored = _stored_versions(mode, old)
    history = stored if stored is not None else versions.History.initial(_release(old))
    if rollback:
        if history.previous is None:
            raise SingboxError("no verified previous sing-box release is available for rollback")
        return _VersionPlan(stored, history, None, history.previous.release.version)
    latest = artifact.discover_latest_stable()
    history.check_update(latest.version, latest.archive_sha256)
    return _VersionPlan(stored, history, latest, latest.version)


def _switch_inputs(
    runner: Runner,
    mode: str,
    receipt: _Receipt,
    installed: _Installed,
    domain: _DomainState | None,
    runtime: _Runtime | None,
) -> None:
    _assert_owned(mode, receipt)
    if runtime is not None:
        if domain is not None and domain.receipt is not None:
            _check_domain(runner, domain, domain.receipt, present=True)
        context = _reality_context(bool(domain and domain.receipt and domain.receipt.reality))
        if service.preflight(runner, config=None, root=_FS_ROOT, **context) != installed.plan:
            raise SingboxError("service inputs changed during the version switch")
        _same_runtime(runner, runtime)


class _CandidateFailed(SingboxError):
    def __init__(self, detail: str, runtime: _Runtime) -> None:
        super().__init__(detail)
        self.runtime = runtime


_DEFINITIVE_STARTUP_ERRORS = (
    "sing-box emitted an error during startup",
    "sing-box did not stay active during startup",
    "sing-box startup readiness deadline expired",
    "configured sing-box listener disappeared during startup verification",
    "invocation-scoped sing-box completion log disappeared",
)


def _startup_rejected(exc: service.ServiceError) -> bool:
    # Auto-rollback on definitive candidate startup failures while keeping
    # uncertain readiness probe failures fail-closed for operator inspection.
    message = str(exc)
    return any(message.startswith(prefix) for prefix in _DEFINITIVE_STARTUP_ERRORS)


def _restart_candidate(
    runner: Runner,
    previous: _Runtime,
    checkpoint: service.StartupCheckpoint | None,
    *,
    allow_reality: bool = False,
) -> _Runtime:
    _same_runtime(runner, previous)
    result = runner.run(
        (*_SYSTEMCTL, "--job-mode=fail", "try-restart", "--", service.UNIT),
        timeout=30,
        check=False,
    )
    if not result.ok:
        raise SingboxError(
            f"systemctl try-restart outcome is uncertain (status {result.returncode})"
        )
    observed = _verify_runtime(
        runner, active="active", enabled=previous.enabled, changed_from=previous.invocation
    )
    try:
        _ready(runner, observed, checkpoint, allow_reality=allow_reality)
    except service.ServiceError as exc:
        if _startup_rejected(exc):
            raise _CandidateFailed(str(exc), observed) from exc
        raise
    return observed


def _configure_reality(
    runner: Runner,
    installed: _Installed,
    state: _DomainState,
    settings: reality_config.RealitySettings,
) -> tuple[str, _ProfileReceipt]:
    mode = "service"
    old, profile, runtime = installed.receipt, state.receipt, installed.runtime
    initial_plan = installed.plan
    if old is None or profile is None or runtime is None or initial_plan is None:
        raise SingboxError("missing verified inputs for the REALITY change")
    history = _stored_versions(mode, old)
    old_snapshot = service.config_snapshot(runner, root=_FS_ROOT)
    old_config = old_snapshot.data
    if hashlib.sha256(old_config).hexdigest() != profile.config_digest:
        raise SingboxError("canonical config changed before the REALITY transaction")

    def check(
        config: _ProfileReceipt,
        observed: _Runtime,
        metadata: _Receipt = old,
        domain: _DomainState = state,
    ) -> None:
        _assert_owned(mode, metadata)
        if _receipt(mode) != metadata or _stored_versions(mode, metadata) != history:
            raise SingboxError("sing-box ownership or version history changed")
        _check_domain(runner, domain, config, present=True)
        authorized = config.reality is not None
        if service.preflight(runner, root=_FS_ROOT, **_reality_context(authorized)) != replace(
            initial_plan, _config_digest=config.config_digest, _allow_reality=authorized
        ):
            raise SingboxError("sing-box service inputs changed during the REALITY transaction")
        _same_runtime(runner, observed)

    service.verify(runner, root=_FS_ROOT)
    if runtime.active == "active":
        _ready(runner, runtime, None)
    check(profile, runtime)
    service.check_reality_port(root=_FS_ROOT)
    address = _reality_address(runner, settings, state.domains)
    check(profile, runtime)
    content, reality_receipt = _add_reality_config(
        old_config, settings, address, SERVICE_BINARY, old.binary
    )
    candidate_profile = replace(
        profile,
        config_digest=hashlib.sha256(content).hexdigest(),
        reality=reality_receipt,
    )
    candidate = replace(old, profile=candidate_profile.digest())
    check(profile, runtime)
    service.check_reality_port(root=_FS_ROOT)
    checkpoint = (
        service.readiness_checkpoint(runner, root=_FS_ROOT) if runtime.active == "active" else None
    )
    _begin(
        "configure",
        mode,
        installed,
        candidate,
        config_evidence={
            "backup": _config_backup().name,
            "old_config_sha256": profile.config_digest,
            "new_config_sha256": candidate_profile.config_digest,
            "old_profile_sha256": old.profile,
            "new_profile_sha256": candidate.profile,
            "versions_sha256": old.versions_digest,
            "caddy_fingerprint": state.caddy.fingerprint,
            "reality": reality_receipt.data(),
        },
    )
    _publish_config_backup(old_config, profile.config_digest)

    def finish() -> None:
        _raw(_config_backup(), 0o600, profile.config_digest)
        _remove(_config_backup())
        _remove(_pending(mode))

    def restore(
        observed: _Runtime, published: service.ConfigSnapshot, *, restarted: bool = True
    ) -> None:
        check(candidate_profile, observed)
        checkpoint = (
            service.readiness_checkpoint(runner, root=_FS_ROOT, allow_reality=True)
            if restarted and observed.active == "active"
            else None
        )
        saved = _raw(_config_backup(), 0o600, profile.config_digest)
        restored = service.replace_config(
            runner, published, saved, confirmed=True, allow_reality=True, root=_FS_ROOT
        )
        check(profile, observed)
        if observed.active == "active":
            if restarted:
                observed = _try_restart(runner, observed, checkpoint)
            else:
                _ready(runner, observed, None)
        check(profile, observed)
        if service.config_snapshot(runner, root=_FS_ROOT) != restored:
            raise SingboxError("could not verify the restored config after startup")
        finish()

    check(profile, runtime)
    try:
        published = service.replace_config(
            runner, old_snapshot, content, confirmed=True, allow_reality=True, root=_FS_ROOT
        )
    except service.ServiceError as exc:
        if exc.args != ("sandboxed sing-box configuration check failed",):
            raise
        check(profile, runtime)
        if service.config_snapshot(runner, root=_FS_ROOT) != old_snapshot:
            raise SingboxError(
                "canonical config changed during native candidate validation"
            ) from exc
        finish()
        raise SingboxError("REALITY candidate rejected; previous configuration unchanged") from exc
    check(candidate_profile, runtime)
    try:
        service.check_reality_port(root=_FS_ROOT)
    except service.ServiceError as exc:
        if exc.args != ("TCP port 8443 already has a socket",):
            raise
        restore(runtime, published, restarted=False)
        raise SingboxError("REALITY port became occupied; previous config restored") from exc
    try:
        if runtime.active == "active":
            runtime = _restart_candidate(runner, runtime, checkpoint, allow_reality=True)
    except _CandidateFailed as exc:
        restore(exc.runtime, published)
        raise SingboxError(
            "REALITY startup rejected; previous config and runtime restored"
        ) from exc
    check(candidate_profile, runtime)
    try:
        _atomic(_profile_path(), _encode(candidate_profile.data()), 0o600)
    except OSError as exc:
        if _profile_receipt() != profile or _receipt(mode) != old:
            raise
        restore(runtime, published)
        raise SingboxError("REALITY commit failed; previous config and runtime restored") from exc
    _atomic(_receipt_path(mode), candidate.encode(mode), 0o600)
    check(candidate_profile, runtime, candidate, replace(state, receipt=candidate_profile))
    if service.config_snapshot(runner, root=_FS_ROOT, allow_reality=True) != published:
        raise SingboxError("could not verify the committed REALITY configuration")
    finish()
    return (
        "added REALITY; preserved the WebSocket routes, installed version and service enablement",
        candidate_profile,
    )


def _restore_version(
    runner: Runner,
    mode: str,
    installed: _Installed,
    domain: _DomainState | None,
    old: _Receipt,
    candidate: _Receipt,
    history: versions.History | None,
    observed: _Runtime | None,
) -> None:
    if _receipt(mode) != old or _stored_versions(mode, old) != history:
        raise SingboxError("sing-box metadata changed; refusing automatic rollback")
    restore_active = installed.runtime is not None and installed.runtime.active == "active"
    if restore_active and (observed is None or observed.active != "active"):
        raise SingboxError("cannot automatically restore an unverified running invocation")
    _switch_inputs(runner, mode, candidate, installed, domain, observed)
    if candidate.binary != old.binary:
        allow_reality = bool(domain and domain.receipt and domain.receipt.reality)
        checkpoint = (
            service.readiness_checkpoint(runner, root=_FS_ROOT, **_reality_context(allow_reality))
            if restore_active
            else None
        )
        _, candidate_backup = _version_backups(mode)
        _atomic(
            candidate_backup, _raw(_binary(mode), 0o755, candidate.binary), 0o600, replace=False
        )
        _switch_inputs(runner, mode, candidate, installed, domain, observed)
        _atomic(_binary(mode), _raw(_backup(mode), 0o600, old.binary), 0o755)
        _assert_owned(mode, old)
        if observed is not None and restore_active:
            observed = _try_restart(runner, observed, checkpoint, allow_reality=allow_reality)
    _switch_inputs(runner, mode, old, installed, domain, observed)
    if _receipt(mode) != old or _stored_versions(mode, old) != history:
        raise SingboxError("could not verify restored sing-box metadata")
    _finish_version_switch(mode)


def _finish_version_switch(mode: str) -> None:
    for path in (_backup(mode), *_version_backups(mode)):
        if _present(path):
            _remove(path)
    _remove(_pending(mode))


def _update(
    runner: Runner,
    mode: str,
    installed: _Installed,
    domain: _DomainState | None,
    plan: _VersionPlan,
) -> str:
    old = installed.receipt
    if old is None:
        raise SingboxError("cannot update a mode without a receipt")
    rollback = plan.latest is None
    action = "rollback" if rollback else "update"
    if plan.latest is not None:
        payload, acquired = _acquire(plan.latest)
        target = _release(acquired)
    elif plan.history.previous is not None:
        payload, target = plan.history.previous.payload, plan.history.previous.release
    else:
        raise SingboxError("missing verified rollback target")
    binary = _binary(mode)
    previous = versions.Generation(_release(old), old.unit, _raw(binary, 0o755, old.binary))
    next_history = plan.history.switched(previous, target, rollback=rollback)
    new_history = versions.encode(next_history, mode)
    candidate = replace(
        old,
        version=target.version,
        archive=target.archive,
        binary=target.binary,
        versions_digest=hashlib.sha256(new_history).hexdigest(),
    )
    runtime = installed.runtime
    allow_reality = bool(domain and domain.receipt and domain.receipt.reality)
    context = _reality_context(allow_reality)
    if runtime is not None:
        if allow_reality:
            _switch_inputs(runner, mode, old, installed, domain, runtime)
        with _staged_service_binary(payload, candidate.binary) as staged:
            service.verify_candidate(runner, staged, root=_FS_ROOT, **context)
    if (
        _operation(runner, "update", mode, None, None) != (installed, domain)
        or _stored_versions(mode, old) != plan.stored
    ):
        raise SingboxError("installation state changed during candidate validation")
    switching = candidate.binary != old.binary
    checkpoint = (
        service.readiness_checkpoint(runner, root=_FS_ROOT, **context)
        if switching and runtime is not None and runtime.active == "active"
        else None
    )
    old_history = versions.encode(plan.stored, mode) if plan.stored is not None else None
    service.recheck_identity(runner, root=_FS_ROOT)
    _begin(
        action,
        mode,
        installed,
        candidate,
        profile=domain.receipt if domain is not None else None,
        version_evidence={
            "old_receipt": json.loads(old.encode(mode)),
            "new_receipt": json.loads(candidate.encode(mode)),
            "old_history_sha256": hashlib.sha256(old_history).hexdigest() if old_history else None,
            "new_history_sha256": candidate.versions_digest,
        },
    )
    if old_history is not None:
        history_backup, _ = _version_backups(mode)
        _atomic(history_backup, old_history, 0o600, replace=False)
    _atomic(_backup(mode), previous.payload, 0o600, replace=False)
    _switch_inputs(runner, mode, old, installed, domain, runtime)
    if _receipt(mode) != old or _stored_versions(mode, old) != plan.stored:
        raise SingboxError("sing-box metadata changed before switching the binary")
    if switching:
        _atomic(binary, payload, 0o755)
    _switch_inputs(runner, mode, candidate, installed, domain, runtime)
    try:
        if switching and runtime is not None and runtime.active == "active":
            runtime = _restart_candidate(runner, runtime, checkpoint, allow_reality=allow_reality)
    except _CandidateFailed as exc:
        _restore_version(runner, mode, installed, domain, old, candidate, plan.stored, exc.runtime)
        raise SingboxError(f"{action} failed; previous binary and runtime restored: {exc}") from exc
    _switch_inputs(runner, mode, candidate, installed, domain, runtime)
    if _receipt(mode) != old or _stored_versions(mode, old) != plan.stored:
        raise SingboxError("sing-box metadata changed during the version transaction")
    try:
        _atomic(_receipt_path(mode), candidate.encode(mode), 0o600)
    except OSError as exc:
        if _receipt(mode) != old or _stored_versions(mode, old) != plan.stored:
            raise
        _restore_version(runner, mode, installed, domain, old, candidate, plan.stored, runtime)
        raise SingboxError(f"{action} failed; previous binary and runtime restored: {exc}") from exc
    _atomic(_versions_path(mode), new_history, 0o600, replace=old_history is not None)
    _switch_inputs(runner, mode, candidate, installed, domain, runtime)
    if _receipt(mode) != candidate or _stored_versions(mode, candidate) != next_history:
        raise SingboxError("could not verify the committed sing-box receipt and version history")
    _finish_version_switch(mode)
    return f"{'rolled back' if rollback else 'updated'} {mode} to {candidate.version}"


def _uninstall(
    runner: Runner, mode: str, installed: _Installed, domain: _DomainState | None
) -> str:
    receipt = installed.receipt
    if receipt is None:
        raise SingboxError("cannot uninstall a mode without a receipt")
    history = _stored_versions(mode, receipt)

    def check_receipt() -> None:
        if _receipt(mode) != receipt:
            raise SingboxError("sing-box ownership receipt changed during uninstall")

    def check_metadata() -> None:
        check_receipt()
        if _stored_versions(mode, receipt) != history:
            raise SingboxError("sing-box version history changed during uninstall")

    profile = domain.receipt if domain is not None else None
    _begin("uninstall", mode, installed, profile=profile)
    if domain is not None and profile is not None:
        if installed.runtime is None:
            raise SingboxError("missing prior service runtime")
        _same_runtime(runner, installed.runtime)
        check_metadata()
        singbox_caddy.apply_singbox_route(
            runner, domain.domains, present=False, prior=domain.caddy, paths=None
        )
        _check_domain(runner, domain, profile, present=False)
    if installed.runtime is not None:
        _same_runtime(runner, installed.runtime)
        check_metadata()
        _systemctl(runner, "stop", "--", service.UNIT)
        _verify_runtime(runner, active="inactive", enabled=installed.runtime.enabled)
        check_receipt()
        _systemctl(runner, "disable", "--", service.UNIT)
        service.verify_uninstall(runner, root=_FS_ROOT)
        _verify_runtime(runner, active="inactive", enabled="disabled")
        _assert_owned(mode, receipt)
        check_metadata()
        _remove(UNIT_FILE)
        _systemctl(runner, "daemon-reload")
        _runtime(runner, owned=False)
    if _digest(_binary(mode), 0o755) != receipt.binary:
        raise SingboxError("refusing to remove a binary that no longer matches the receipt")
    check_metadata()
    _remove(_binary(mode))
    if history is not None:
        check_metadata()
        _remove(_versions_path(mode))
    check_receipt()
    _remove(_receipt_path(mode))
    if domain is not None and profile is not None:
        _check_domain(runner, domain, profile, present=False)
    _remove(_pending(mode))
    return (
        "uninstalled service; retained config, logs and account"
        if mode == "service"
        else ("uninstalled client")
    )


def _apply(
    runner: Runner,
    name: str,
    action: str,
    mode: str,
    installed: _Installed,
    config: Path | None,
    domain: _DomainState | None,
    version_plan: _VersionPlan | None,
) -> StepResult:
    try:
        if action == "install":
            detail = _install(runner, mode, installed, config, domain)
        elif action == "update":
            if version_plan is None:
                raise SingboxError("missing sing-box version plan")
            detail = _update(runner, mode, installed, domain, version_plan)
        else:
            detail = _uninstall(runner, mode, installed, domain)
    except _ERRORS as exc:
        if _present(_pending(mode)):
            raise _unresolved(mode, exc) from exc
        raise
    return StepResult(name, Status.CHANGED, detail)


def _guard(mode: str) -> None:
    pending = _pending(mode)
    paths = (pending, _backup(mode), *_version_backups(mode))
    if any(_present(path) for path in paths) or (mode == "service" and _present(_config_backup())):
        raise SingboxError(f"unresolved {mode} lifecycle; inspect {pending} before retrying")


def _select(mode: str | None) -> str:
    if mode is not None:
        return mode
    for candidate in _MODES:
        if _present(_pending(candidate)):
            raise SingboxError("unresolved sing-box lifecycle; select an explicit --type")
    installed = [candidate for candidate in _MODES if _receipt(candidate) is not None]
    if len(installed) != 1:
        raise SingboxError("select --type client or --type service; exactly one mode was not found")
    return installed[0]


def _plan(
    action: str,
    mode: str | None,
    config: Path | None,
    domains: tuple[str, str] | None,
    *,
    rollback: bool = False,
    version_plan: _VersionPlan | None = None,
    reality: reality_config.RealitySettings | None = None,
) -> str:
    verb = "roll back" if rollback else action
    if mode is None:
        details = f"{verb} the only installed LHM sing-box mode (otherwise require --type)"
    else:
        details = f"{verb} LHM sing-box {mode} at {_binary(mode)}"
    if action == "update":
        if version_plan is not None:
            details += f" from {version_plan.history.current.version} to {version_plan.target}"
        if rollback:
            details += "; use only the locally verified previous release"
        else:
            details += "; use the official latest stable release and verify its artifact"
    if mode == "service":
        match action:
            case "install":
                details += "; validate config, enable --now and verify sing-box.service"
                if config is not None:
                    details += f" using config from {str(config)!r}"
                if domains is not None:
                    vless, trojan = domains
                    details += (
                        "; activate Caddy HTTPS and automatic ACME for "
                        f"VLESS {vless} (127.0.0.1:10001) and Trojan {trojan} "
                        "(127.0.0.1:10002), each with one generated or retained WebSocket path. "
                        "Point both public DNS A (and AAAA if used) records at this host and make "
                        "TCP 80/443 reachable first. No DNS or firewall changes."
                    )
            case "update":
                details += "; validate config and restart only if already active"
                if domains is not None:
                    details += f"; preserve credentials and routes for {' and '.join(domains)}"
            case "configure":
                details += (
                    "; preserve installed version, WebSocket credentials and Caddy routes; "
                    "validate the candidate and restart only if already active"
                )
            case "uninstall":
                if domains is not None:
                    details += f"; first remove only the Caddy routes for {' and '.join(domains)}"
                details += "; stop, disable and remove the unit; retain config, log and account"
    if reality is not None:
        details += (
            f"; add a public IPv4 TCP listener on 0.0.0.0:8443 for {reality.endpoint} "
            f"and verify TLS 1.3 to {reality.handshake_target} with SNI {reality.server_name}. "
            "No DNS or firewall changes."
        )
    return details


def lifecycle(
    runner: Runner,
    *,
    action: str,
    mode: str | None = None,
    config: Path | None = None,
    domains: tuple[str, str] | None = None,
    display_credentials: bool = False,
    rollback: bool = False,
    reality: reality_config.RealitySettings | None = None,
) -> list[StepResult]:
    """Install, configure, update, or uninstall exactly one LHM-owned mode."""
    name = f"sing-box {action}"
    scope = ExitStack()
    try:
        if action not in ("install", "configure", "update", "uninstall"):
            raise SingboxError("expected install, configure, update, or uninstall")
        if rollback and action != "update":
            raise SingboxError("--rollback is only valid for update")
        if mode is not None and mode not in _MODES:
            raise SingboxError("expected --type client or --type service")
        if action == "install" and mode is None:
            mode = "client"
        if action == "configure":
            if mode not in (None, "service") or reality is None:
                raise SingboxError(
                    "configure requires --add-reality for the managed system service"
                )
            mode = "service"
        if reality is not None and not (
            action == "configure" or (action == "install" and mode == "service" and domains)
        ):
            raise SingboxError("--with-reality requires fresh service install with both domains")
        if config is not None and (action != "install" or mode != "service"):
            raise SingboxError("--config is only valid for service install")
        if domains is not None:
            if action != "install" or mode != "service" or config is not None:
                raise SingboxError("domain flags require service install without --config")
            domains = validate_domains(domains)
        if runner.dry_run or not mutations_allowed():
            detail = _plan(action, mode, config, domains, rollback=rollback, reality=reality)
            if mode != "client":
                detail += "; conditional: systemd NSS identity evidence is not verified in dry-run"
            return [StepResult(name, Status.PLANNED, detail)]
        if not is_root():
            raise SingboxError("root is required; use --dry-run to preview the plan")

        selected = _select(mode)
        identity = None
        if selected == "service":
            # Do not call _operation here: systemctl show of a named unit can implicitly load it.
            _guard(selected)
            backend = _receipt(selected)
            prior_profile = _profile_receipt()
            identity = service.prepare_identity(
                runner,
                root=_FS_ROOT,
                owned_digest=backend.unit if backend else None,
                config=config,
                require_config=action == "install" and domains is None,
                allow_reality=bool(prior_profile and prior_profile.reality),
                ownership_only=action == "uninstall"
                and backend is not None
                and prior_profile is None,
                bind_config=action == "install",
            )
            if identity is not None:
                if backend is not None:
                    _assert_owned(selected, backend)
                if not confirm_once(
                    [
                        _plan(
                            action,
                            selected,
                            config,
                            domains or (prior_profile.domains if prior_profile else None),
                            rollback=rollback,
                            reality=reality,
                        ),
                        "Conditional plan: acknowledge that no external identity or membership "
                        "source is in use, even if it is currently offline.",
                        f"Reserve {service.USER}, UID {identity.uid} and GID {identity.gid} "
                        "exclusively for this unit; ensure there are no concurrent identity, "
                        "provider or unit changes, or other uses of this name or these IDs.",
                        "The identity check can load unit definitions and update PID 1 dependency "
                        "metadata and caches. The check does not start, enable or reload units. "
                        "If the check succeeds, apply the plan above.",
                    ],
                    allow_bypass=False,
                ):
                    return [StepResult(name, Status.ABORTED, "confirmation declined")]
                _guard(selected)
                # Initial proof + guards through lifecycle commit, including up to
                # three provisioning proofs and one extra generated-profile proof.
                max_proofs = {"install": 8 if domains else 7, "update": 5}.get(action, 3)
                scope.enter_context(
                    service.authorize_identity(
                        runner, _FS_ROOT, identity, confirmed=True, max_proofs=max_proofs
                    )
                )
        prior, profile = _operation(runner, action, selected, config, domains)
        if (
            reality is not None
            and action == "install"
            and (profile is None or profile.receipt is not None or prior.receipt is not None)
        ):
            raise SingboxError(
                "--with-reality requires a fresh install; use configure --add-reality"
            )
        if action == "configure" and profile is not None and profile.receipt is not None:
            existing = profile.receipt.reality
            if existing is not None:
                if existing.settings != reality:
                    raise SingboxError("refusing to replace the managed REALITY settings")
                service.verify(runner, root=_FS_ROOT, allow_reality=True)
                if prior.runtime is None:
                    raise SingboxError("missing verified service runtime")
                if prior.runtime.active == "active":
                    _ready(runner, prior.runtime, None, allow_reality=True)
                else:
                    service.check_reality_port(root=_FS_ROOT)
                if _operation(runner, action, selected, config, domains) != (prior, profile):
                    raise SingboxError("installed state changed during REALITY verification")
                return [StepResult(name, Status.SKIPPED, "REALITY already configured")]
        version_plan = None
        if action == "update":
            if prior.receipt is None:
                raise SingboxError("missing installed sing-box ownership receipt")
            service.recheck_identity(runner, root=_FS_ROOT)
            version_plan = _version_plan(selected, prior.receipt, rollback=rollback)
        if detail := _satisfied(action, prior, version_plan.latest if version_plan else None):
            if prior.runtime is not None:
                allow_reality = bool(profile and profile.receipt and profile.receipt.reality)
                service.verify(runner, root=_FS_ROOT, **_reality_context(allow_reality))
                if profile is not None and prior.runtime.active == "active":
                    _ready(runner, prior.runtime, None, allow_reality=allow_reality)
                    if profile.paths is None:
                        raise SingboxError("missing managed WebSocket paths")
                    ready = singbox_caddy.verify_singbox_https(
                        runner, profile.domains, paths=profile.paths
                    )
                    detail += f"; {_https_detail(ready)}"
            if _operation(runner, action, selected, config, domains) != (prior, profile):
                raise SingboxError("installed state changed during verification")
            if version_plan is not None and (
                prior.receipt is None
                or _stored_versions(selected, prior.receipt) != version_plan.stored
            ):
                raise SingboxError("version history changed during verification")
            return [StepResult(name, Status.SKIPPED, detail)]
        if identity is None and not confirm_once(
            [
                _plan(
                    action,
                    selected,
                    config,
                    profile.domains if profile else None,
                    rollback=rollback,
                    version_plan=version_plan,
                    reality=reality,
                )
            ]
        ):
            return [StepResult(name, Status.ABORTED, "confirmation declined")]

        if action == "install" and selected == "service":
            if _operation(runner, action, selected, config, domains) != (prior, profile):
                raise SingboxError("installed state changed; rerun to review the new plan")

        service.recheck_identity(runner, root=_FS_ROOT)
        if identity is not None:
            # Keep a full window for each proof after we create the lifecycle lock.
            remaining = 1  # Under the lifecycle lock.
            if action in ("install", "update"):
                remaining += 1  # After staging, before the transaction.
            if action == "install" and prior.receipt is None:
                remaining += 3 if identity.proof is None else 1  # Account provisioning.
                if profile is not None and profile.receipt is None:
                    remaining += 1  # After generating profile credentials.
            service.require_identity_recheck_budget(remaining)
        _directory(STATE_DIR, create=True)
        # Use the same lock for inference and both modes; no mutation before consent.
        with (
            locked_target(STATE_DIR / "lifecycle"),
            singbox_caddy.singbox_lock() if profile is not None else nullcontext(),
        ):
            if _select(mode) != selected:
                raise SingboxError("installed modes changed; rerun to review the new plan")
            _guard(selected)
            service.recheck_identity(runner, root=_FS_ROOT)
            current, checked_profile = _operation(runner, action, selected, config, domains)
            if (current, checked_profile) != (prior, profile):
                raise SingboxError("installed state changed; rerun to review the new plan")
            if version_plan is not None and (
                current.receipt is None
                or _stored_versions(selected, current.receipt) != version_plan.stored
            ):
                raise SingboxError("version history changed; rerun to review the new plan")
            if action == "configure":
                if reality is None or checked_profile is None:
                    raise SingboxError("missing managed profile or REALITY settings")
                try:
                    detail, committed = _configure_reality(
                        runner, current, checked_profile, reality
                    )
                except _ERRORS as exc:
                    if _present(_pending(selected)):
                        raise _unresolved(selected, exc) from exc
                    raise
                if display_credentials:
                    _offer_fresh_profile(runner, committed, reality_only=True)
                return [StepResult(name, Status.CHANGED, detail)]
            if profile is None or profile.receipt is not None:
                return [
                    _apply(runner, name, action, selected, current, config, profile, version_plan)
                ]
            return [
                _install_fresh_profile(
                    runner,
                    name,
                    current,
                    profile,
                    display_credentials=display_credentials,
                    reality=reality,
                )
            ]
    except _ERRORS as exc:
        return [StepResult(name, Status.FAIL, str(exc))]
    finally:
        scope.close()
