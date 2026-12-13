"""Managed sing-box configuration inspection, snapshots and compare-before-publish replacement."""

import errno
import hashlib
import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from lhm.core import (
    app_identity,
    app_process,
    unit_paths,
)
from lhm.core import singbox_authorization as auth
from lhm.core import singbox_service_host as host
from lhm.core.mutations import mutations_allowed
from lhm.core.runner import Runner
from lhm.core.singbox_service_host import BINARY, CONFIG, ServiceError


@dataclass(frozen=True)
class ServicePlan:
    create_account: bool
    create_config: bool
    create_unit: bool
    config_source: Path | None = field(repr=False)
    config_digest: str = field(repr=False)
    _identity: app_identity.Proof | None = field(repr=False)
    log: str | None = field(repr=False)
    allow_reality: bool = field(default=False, repr=False)


@dataclass(frozen=True)
class ConfigSnapshot:
    """Managed config bytes and file identity for a compare-before-publish replacement."""

    data: bytes = field(repr=False)
    _directory: tuple[int, int] = field(repr=False)
    _file: tuple[int, int, int] = field(repr=False)
    _identity: app_identity.Proof = field(repr=False)


def _publish_config(parent: int, data: bytes, gid: int) -> tuple[int, int]:
    if not hasattr(os, "O_TMPFILE"):
        raise ServiceError("safe anonymous configuration publication is unavailable")
    proc = os.open("/proc/self/fd", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        if host.filesystem_type(proc) != host.PROC_SUPER_MAGIC:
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
            host.no_acl(fd)
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(data)
                stream.flush()
                os.fchown(fd, host.ROOT_UID, gid)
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


def canonical(root: Path, proof: app_identity.Proof, data: bytes, *, apply: bool = False) -> None:
    with host.config_dir(root) as parent, host.regular_file(parent, CONFIG.name) as opened:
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
        host.require_persistent_config(fd)
        if host.read_file(parent, CONFIG.name, fd, info, host.MAX_CONFIG) != data:
            raise ServiceError("canonical configuration changed during provisioning")
        if (info.st_gid, stat.S_IMODE(info.st_mode)) != (proof.gid, 0o640):
            if not apply or info.st_gid not in (host.ROOT_GID, proof.gid):
                raise ServiceError("canonical configuration must be root:singbox 0640")
            # An administrator's existing configuration is never replaced.
            os.fchmod(fd, 0o640)
            os.fchown(fd, host.ROOT_UID, proof.gid)
            os.fsync(fd)


def _config_at(parent: int | None, proof: app_identity.Proof) -> ConfigSnapshot:
    with host.regular_file(parent, CONFIG.name) as opened:
        if parent is None or opened is None:
            raise ServiceError("managed configuration is missing")
        directory = os.fstat(parent)
        if (directory.st_gid, stat.S_IMODE(directory.st_mode)) != (proof.gid, 0o750):
            raise ServiceError("managed config directory must be root:singbox 0750")
        fd, info = opened
        host.require_persistent_config(fd)
        if (info.st_gid, stat.S_IMODE(info.st_mode)) != (proof.gid, 0o640):
            raise ServiceError("managed configuration must be root:singbox 0640")
        return ConfigSnapshot(
            host.read_file(parent, CONFIG.name, fd, info, host.MAX_CONFIG),
            (directory.st_dev, directory.st_ino),
            (info.st_dev, info.st_ino, info.st_ctime_ns),
            proof,
        )


def _installed_config(
    runner: Runner,
    root: Path,
    proof: app_identity.Proof | None,
    *,
    allow_reality: bool,
) -> ConfigSnapshot:
    if proof is None or proof.stage != "account":
        raise ServiceError("missing managed sing-box service identity")
    with host.config_dir(root) as parent:
        host.require_no_config_stage(parent)
        snapshot = _config_at(parent, proof)
    log, _ = auth.configuration(snapshot.data, allow_reality=allow_reality)
    if not host.unit_present(runner, root, log, owned_identity=True) or not host.log_file(
        root, log, proof
    ):
        raise ServiceError("sing-box service provisioning is incomplete")
    with host.config_dir(root) as parent:
        host.require_no_config_stage(parent)
        if _config_at(parent, proof) != snapshot:
            raise ServiceError("canonical configuration changed during inspection")
    return snapshot


def config_snapshot(
    runner: Runner, *, allow_reality: bool = False, root: Path = Path("/")
) -> ConfigSnapshot:
    """Read a managed config and its CAS precondition; do not start validation or write."""
    try:
        with auth.identity_host(root) as (etc, receipts):
            return _installed_config(
                runner, root, auth.identity(etc, receipts), allow_reality=allow_reality
            )
    except (app_identity.IdentityError, unit_paths.AppUnitError, OSError, UnicodeError):
        raise ServiceError("could not verify managed sing-box configuration") from None


@contextmanager
def _config_stage(
    parent: int, proof: app_identity.Proof, data: bytes
) -> Iterator[tuple[int, tuple[int, int]]]:
    # Only this fixed, tracked name can contain staged credentials. Never adopt
    # an existing stage (for example, after an interrupted root transaction).
    try:
        os.mkdir(host.CONFIG_STAGE.name, 0o700, dir_fd=parent)
    except FileExistsError:
        raise ServiceError("sing-box configuration staging path is occupied") from None
    with app_process.fd(host.CONFIG_STAGE.name, host.DIR_FLAGS, parent=parent) as stage:
        info = os.fstat(stage)
        if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (
            host.ROOT_UID,
            host.ROOT_GID,
            0o700,
        ) or info.st_dev != os.fstat(parent).st_dev:
            raise ServiceError("cannot verify protected sing-box configuration stage")
        host.no_acl(stage, directory=True)
        host.require_persistent_config(stage)
        linked: tuple[int, int] | None = None
        try:
            os.fchown(stage, host.ROOT_UID, proof.gid)
            os.fchmod(stage, 0o750)
            os.fsync(stage)
            os.fsync(parent)
            linked = _publish_config(stage, data, proof.gid)
            yield stage, linked
        finally:
            if not os.path.samestat(
                info, os.stat(host.CONFIG_STAGE.name, dir_fd=parent, follow_symlinks=False)
            ):
                raise ServiceError("sing-box configuration staging directory changed")
            with host.regular_file(stage, CONFIG.name) as opened:
                if opened is not None:
                    if linked != (opened[1].st_dev, opened[1].st_ino):
                        raise ServiceError("sing-box staged configuration changed")
                    os.unlink(CONFIG.name, dir_fd=stage)
                    os.fsync(stage)
            os.rmdir(host.CONFIG_STAGE.name, dir_fd=parent)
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
        or os.geteuid() != host.ROOT_UID
    ):
        raise ServiceError("configuration replacement requires a confirmed root, non-dry-run apply")
    if len(data) > host.MAX_CONFIG:
        raise ServiceError("replacement configuration is oversized")
    log, _ = auth.configuration(data, allow_reality=allow_reality)
    if log != auth.configuration(expected.data, allow_reality=allow_reality)[0]:
        raise ServiceError("refusing to change the service logging sandbox")
    published = False
    try:
        with auth.identity_host(root, exclusive=True) as (etc, receipts):
            proof = auth.identity(etc, receipts)
            if (
                proof is None
                or _installed_config(runner, root, proof, allow_reality=allow_reality) != expected
            ):
                raise ServiceError("canonical configuration changed after preflight")
            host.check_executable(root, binary)
            with host.config_dir(root) as parent:
                if parent is None or _config_at(parent, proof) != expected:
                    raise ServiceError("canonical configuration changed after preflight")
                with _config_stage(parent, proof, data) as (stage, linked):
                    candidate = _config_at(stage, proof)
                    if candidate.data != data or candidate._file[:2] != linked:
                        raise ServiceError(
                            "staged configuration differs from the intended candidate"
                        )
                    host.check_config(
                        runner,
                        root,
                        proof,
                        log,
                        binary=binary,
                        config=host.CONFIG_STAGE / CONFIG.name,
                    )
                    # Linux cannot rename conditionally on an inode. Hold the
                    # cooperating-writer lock, then compare just before rename.
                    with (
                        host.config_dir(root) as current,
                        host.directory(root, host.CONFIG_STAGE) as staged,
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


def inspect_service(
    runner: Runner,
    root: Path,
    source: Path | None,
    proof: app_identity.Proof | None,
    *,
    allow_reality: bool = False,
) -> tuple[ServicePlan, bytes]:
    owned_identity = proof is not None and proof.stage == "account"
    installed = host.read_config(root, CONFIG, root_only=not owned_identity)
    data = (
        installed
        if source is None or source == CONFIG
        else host.read_config(root, source, root_only=True)
    )
    if data is None:
        raise ServiceError("supply --config or install a root-trusted canonical configuration")
    digest = hashlib.sha256(data).hexdigest()
    auth.check_config_digest(digest)
    if installed is not None and data != installed:
        raise ServiceError("refusing to overwrite the existing canonical configuration")
    log, _ = auth.configuration(data, allow_reality=allow_reality)
    log_ready = host.log_file(root, log, proof)
    present, retained = unit_and_adoption(runner, root, proof, log)
    if present and proof is not None:
        canonical(root, proof, data)
        if not log_ready:
            raise ServiceError("configured service log file is missing")
    else:
        # Without a proven unit an explicit canonical argument is a source,
        # not a managed target. An omitted argument may reuse retained config.
        if installed is not None and (source == CONFIG or not retained):
            if host.read_config(root, CONFIG, root_only=True) != installed:
                raise ServiceError("canonical configuration changed during inspection")
    return ServicePlan(
        proof is None,
        installed is None,
        not present,
        source,
        digest,
        proof,
        log,
        allow_reality,
    ), data


def unit_and_adoption(
    runner: Runner,
    root: Path,
    proof: app_identity.Proof | None,
    log: str | None,
    *,
    require_absent: bool = False,
) -> tuple[bool, bool]:
    present = host.unit_present(
        runner,
        root,
        log,
        owned_identity=not require_absent and proof is not None and proof.stage == "account",
    )
    return present, not present and _check_adoption(root, proof)


def _check_adoption(root: Path, proof: app_identity.Proof | None) -> bool:
    with (
        host.directory(root, CONFIG.parent) as parent,
        host.regular_file(parent, CONFIG.name) as opened,
    ):
        if parent is None:
            return False
        info = os.fstat(parent)
        if info.st_gid != host.ROOT_GID and (
            proof is None or (info.st_gid, stat.S_IMODE(info.st_mode)) != (proof.gid, 0o750)
        ):
            raise ServiceError("refusing an unmanaged canonical configuration directory")
        if proof is None or (info.st_gid, stat.S_IMODE(info.st_mode)) != (proof.gid, 0o750):
            host.only_config_entry(parent)
        if opened is not None and opened[1].st_gid not in (
            host.ROOT_GID,
            proof.gid if proof is not None else host.ROOT_GID,
        ):
            raise ServiceError("refusing an unmanaged canonical configuration group")
        return (
            proof is not None
            and proof.stage == "account"
            and (info.st_gid, stat.S_IMODE(info.st_mode)) == (proof.gid, 0o750)
            and opened is not None
            and (opened[1].st_gid, stat.S_IMODE(opened[1].st_mode)) == (proof.gid, 0o640)
        )


def display_config(root: Path) -> bytes | None:
    with auth.identity_host(root) as (etc, receipts):
        proof = auth.identity(etc, receipts)
        if proof is None or proof.stage != "account":
            return None
        path = CONFIG
        with (
            host.directory(root, path.parent) as parent,
            host.regular_file(parent, path.name) as opened,
        ):
            if parent is None or opened is None:
                return None
            directory = os.fstat(parent)
            fd, info = opened
            if (directory.st_gid, stat.S_IMODE(directory.st_mode)) != (proof.gid, 0o750):
                return None
            if (info.st_gid, stat.S_IMODE(info.st_mode)) != (proof.gid, 0o640):
                return None
            return host.read_file(parent, path.name, fd, info, host.MAX_CONFIG)
