"""Ownership receipts, verified files and durable sing-box transaction evidence."""

import errno
import hashlib
import json
import os
import re
import stat
import tempfile
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from ipaddress import IPv4Address
from pathlib import Path

from lhm.core import fs_trust
from lhm.core import singbox_reality as reality_config
from lhm.core import singbox_service as service
from lhm.core import singbox_versions as versions
from lhm.core.files import fsync_dir
from lhm.modules import singbox_caddy
from lhm.modules.caddy import CaddyError

CLIENT_BINARY = Path("/usr/local/bin/sing-box")
SERVICE_BINARY = service.BINARY
UNIT_FILE = service.UNIT_PATH
STATE_DIR = Path("/var/lib/lhm/sing-box")
FS_ROOT = Path("/")
ROOT_UID = 0
ROOT_GID = 0
_OWNER = "lhm/sing-box/v1"
_SHA256 = re.compile(r"[0-9a-f]{64}")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class SingboxError(ValueError):
    """A lifecycle precondition or transaction failed."""


def validate_domains(domains: tuple[str, str]) -> tuple[str, str]:
    try:
        return singbox_caddy.validate_domains(domains)
    except CaddyError as exc:
        raise SingboxError(str(exc)) from exc


@dataclass(frozen=True)
class Receipt:
    version: str
    archive: str
    binary: str
    unit: str | None
    profile: str | None = None
    versions_digest: str | None = None

    def encode(self, mode: str) -> bytes:
        return encode_json(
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
class RealityReceipt:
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
    def parse(cls, data: object) -> "RealityReceipt":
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
class ProfileReceipt:
    domains: tuple[str, str]
    paths: tuple[str, str]
    config_digest: str
    reality: RealityReceipt | None = None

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
        return hashlib.sha256(encode_json(self.data())).hexdigest()


def encode_json(value: dict[str, object]) -> bytes:
    return (json.dumps(value, sort_keys=True) + "\n").encode()


def binary(mode: str) -> Path:
    return CLIENT_BINARY if mode == "client" else SERVICE_BINARY


def receipt_path(mode: str) -> Path:
    return STATE_DIR / f"{mode}.json"


def pending(mode: str) -> Path:
    return STATE_DIR / f"{mode}.pending"


def profile_path() -> Path:
    return STATE_DIR / "profile.json"


def profile_stage() -> Path:
    return STATE_DIR / "service.profile-stage"


def config_backup() -> Path:
    return STATE_DIR / "service.config.previous"


def canonical_config() -> Path:
    return FS_ROOT / service.CONFIG.relative_to("/")


@contextmanager
def _directory(path: Path, *, create: bool = False, public: bool = False) -> Iterator[int]:
    parts = path.relative_to(FS_ROOT).parts
    if ".." in parts:
        raise SingboxError(f"unsafe directory: {path}")
    current = FS_ROOT

    def check(depth: int, info: os.stat_result) -> None:
        nonlocal current
        current = FS_ROOT.joinpath(*parts[:depth])
        if (
            info.st_uid != ROOT_UID
            or info.st_mode & 0o7022
            or (depth and public and not info.st_mode & 0o001)
            or (current == STATE_DIR and stat.S_IMODE(info.st_mode) != 0o700)
        ):
            raise SingboxError(f"unsafe directory: {current}")

    def create_child(depth: int, parent: int, _: os.stat_result) -> None:
        if depth == len(parts):
            return
        name = parts[depth]
        mode = 0o700 if current / name == STATE_DIR else 0o755
        try:
            os.mkdir(name, mode, dir_fd=parent)
        except FileExistsError:
            return  # open_dir checks the existing entry on the next step.
        # Restore the exact mode even under a restrictive caller umask.
        child = os.open(name, _DIR_FLAGS, dir_fd=parent)
        try:
            os.fchmod(child, mode)
        finally:
            os.close(child)
        os.fsync(parent)

    with ExitStack() as stack:
        root = os.open(FS_ROOT, _DIR_FLAGS)
        stack.callback(os.close, root)
        try:
            fd, _ = stack.enter_context(
                fs_trust.open_dir(
                    root, parts, check=check, check_fd=create_child if create else None
                )
            )
        except NotADirectoryError as exc:
            raise SingboxError(f"unsafe directory: {current / exc.filename}") from exc
        yield fd


def check_directory(path: Path, *, create: bool = False, public: bool = False) -> None:
    with _directory(path, create=create, public=public):
        pass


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
def open_verified(path: Path, mode: int) -> Iterator[int | None]:
    def check(info: os.stat_result) -> None:
        if (
            info.st_uid != ROOT_UID
            or info.st_gid != ROOT_GID
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != mode
        ):
            raise SingboxError(f"unsafe or unmanaged file: {path}")

    with ExitStack() as stack:
        try:
            parent = stack.enter_context(_directory(path.parent))
            named = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            yield None
            return
        if not stat.S_ISREG(named.st_mode):
            raise SingboxError(f"unsafe or unmanaged file: {path}")
        fd, info = stack.enter_context(fs_trust.open_regular(parent, path.name, check=check))
        if not _same_file(named, info):
            raise SingboxError(f"unsafe or unmanaged file: {path}")
        executable = mode in (0o755, 0o500)
        if executable:
            _no_capability(fd, path)
        yield fd
        if executable:
            _no_capability(fd, path)
        if not _same_file(info, os.fstat(fd)) or not _same_file(info, path.lstat()):
            raise SingboxError(f"file changed during inspection: {path}")


def digest(path: Path, mode: int) -> str | None:
    with open_verified(path, mode) as fd:
        if fd is None:
            return None
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()


def present(path: Path) -> bool:
    try:
        check_directory(path.parent)
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def read_receipt(mode: str) -> Receipt | None:
    with open_verified(receipt_path(mode), 0o600) as fd:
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
    return Receipt(
        data["version"],
        data["archive_sha256"],
        data["binary_sha256"],
        data["unit_sha256"],
        data.get("profile_sha256"),
        data.get("versions_sha256"),
    )


def read_profile() -> ProfileReceipt | None:
    with open_verified(profile_path(), 0o600) as fd:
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
    reality = RealityReceipt.parse(data["reality"]) if "reality" in data else None
    return ProfileReceipt(domains, paths, data["config_sha256"], reality)


def assert_owned(mode: str, receipt: Receipt) -> None:
    if digest(binary(mode), 0o755) != receipt.binary:
        raise SingboxError(f"{mode} binary does not match its ownership receipt")
    if mode == "service" and digest(UNIT_FILE, 0o644) != receipt.unit:
        raise SingboxError("service unit does not match its ownership receipt")


def atomic(path: Path, content: bytes, mode: int, *, replace: bool = True) -> None:
    check_directory(path.parent, create=True)
    fd, name = tempfile.mkstemp(prefix=".lhm-sing-box-", dir=path.parent)
    staging = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fchown(stream.fileno(), ROOT_UID, ROOT_GID)
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        if replace:
            os.replace(staging, path)
        else:
            os.link(staging, path)
            staging.unlink()
        fsync_dir(path.parent)
    finally:
        staging.unlink(missing_ok=True)


def publish_config_backup(content: bytes, expected_digest: str) -> None:
    path = config_backup()
    with _directory(path.parent) as parent:
        if not hasattr(os, "O_TMPFILE"):
            raise SingboxError("anonymous sing-box config backup is unavailable")
        proc = os.open("/proc/self/fd", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            if service.filesystem_type(proc) != service.PROC_SUPER_MAGIC:
                raise SingboxError("could not verify procfs for the sing-box config backup")
            fd = os.open(".", os.O_TMPFILE | os.O_WRONLY | os.O_CLOEXEC, 0o600, dir_fd=parent)
            try:
                service.no_acl(fd)
                with os.fdopen(fd, "wb", closefd=False) as stream:
                    stream.write(content)
                    stream.flush()
                    os.fchown(fd, ROOT_UID, ROOT_GID)
                    os.fchmod(fd, 0o600)
                    os.fsync(fd)
                ref = str(fd)
                info = os.fstat(fd)
                if (
                    info.st_nlink != 0
                    or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
                    != (ROOT_UID, ROOT_GID, 0o600)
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
    if digest(path, 0o600) != expected_digest:
        raise SingboxError("could not verify the protected sing-box config backup")


def remove(path: Path) -> None:
    path.unlink()
    fsync_dir(path.parent)


@dataclass(frozen=True)
class Runtime:
    active: str
    enabled: str
    invocation: str
    pid: str


@dataclass(frozen=True)
class Installed:
    receipt: Receipt | None
    runtime: Runtime | None = None
    plan: service.ServicePlan | None = None


def backup(mode: str) -> Path:
    return STATE_DIR / f"{mode}.previous"


def versions_path(mode: str) -> Path:
    return STATE_DIR / f"{mode}.versions"


def version_backups(mode: str) -> tuple[Path, Path]:
    return STATE_DIR / f"{mode}.versions.previous", STATE_DIR / f"{mode}.candidate"


def begin(
    action: str,
    mode: str,
    previous: Installed,
    candidate: Receipt | None = None,
    *,
    profile: ProfileReceipt | None = None,
    stage_profile: bool = False,
    version_evidence: dict[str, object] | None = None,
    config_evidence: dict[str, object] | None = None,
) -> None:
    old = previous.receipt
    runtime = previous.runtime
    atomic(
        pending(mode),
        encode_json(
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
                **({"credential_stage": profile_stage().name} if stage_profile else {}),
                **({"versions": version_evidence} if version_evidence is not None else {}),
                **({"config": config_evidence} if config_evidence is not None else {}),
            }
        ),
        0o600,
        replace=False,
    )


def unresolved(mode: str, exc: BaseException) -> SingboxError:
    return SingboxError(f"{exc}; unresolved {mode} lifecycle; inspect {pending(mode)}")


def read_verified(path: Path, mode: int, digest: str) -> bytes:
    with open_verified(path, mode) as fd:
        if fd is not None:
            with os.fdopen(fd, "rb", closefd=False) as stream:
                content = stream.read()
            if hashlib.sha256(content).hexdigest() == digest:
                return content
    raise SingboxError(f"file no longer matches expected digest: {path}")


def release_from_receipt(receipt: Receipt) -> versions.Release:
    return versions.Release(receipt.version, receipt.archive, receipt.binary)


def stored_versions(mode: str, receipt: Receipt) -> versions.History | None:
    with open_verified(versions_path(mode), 0o600) as fd:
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
        or history.current != release_from_receipt(receipt)
        or (history.previous is not None and history.previous.unit != receipt.unit)
    ):
        raise SingboxError("sing-box version history does not match the installed receipt or unit")
    return history


def guard(mode: str) -> None:
    journal = pending(mode)
    paths = (journal, backup(mode), *version_backups(mode))
    if any(present(path) for path in paths) or (mode == "service" and present(config_backup())):
        raise SingboxError(f"unresolved {mode} lifecycle; inspect {journal} before retrying")
