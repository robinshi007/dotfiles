"""Trusted Caddy paths, configuration and file operations."""

import grp
import os
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO

from lhm.core import caddy_config
from lhm.core.backup import access_acl, apply_access_acl
from lhm.core.caddy_config import SINGBOX_MARKER
from lhm.core.caddy_config import CaddyError as CaddyError
from lhm.core.fs_trust import open_dir, open_regular

PACKAGE = "caddy"
UNIT = "caddy.service"
CADDY_BINARY = Path("/usr/bin/caddy")
VENDOR_UNIT_DIRS = (Path("/usr/lib/systemd/system"), Path("/lib/systemd/system"))
CADDYFILE = Path("/etc/caddy/Caddyfile")
INSTALL_HOLD = Path("/etc/systemd/system/caddy.service.d/zz-lhm-install-hold.conf")
ADMIN_SOCKET = Path("/var/lib/caddy/lhm-admin.sock")
ACCESS_LOG = Path("/var/log/caddy/access.log")
ROOT_UID = 0
PROC = Path("/proc")


def desired_conf(*, site: str, upstream: str) -> str:
    return caddy_config.desired_conf(
        site=site, upstream=upstream, admin_socket=ADMIN_SOCKET, access_log=ACCESS_LOG
    )


def render_config(config: caddy_config.ManagedConfig) -> str:
    return config.render(admin_socket=ADMIN_SOCKET, access_log=ACCESS_LOG)


def parse_config(text: str | None) -> caddy_config.ManagedConfig | None:
    return caddy_config.parse(text, admin_socket=ADMIN_SOCKET, access_log=ACCESS_LOG)


def legacy_admin(text: str | None) -> bool:
    return caddy_config.legacy_admin(text, admin_socket=ADMIN_SOCKET, access_log=ACCESS_LOG)


def managed_settings(text: str | None) -> tuple[str, str] | None:
    return caddy_config.managed_settings(text, admin_socket=ADMIN_SOCKET, access_log=ACCESS_LOG)


@contextmanager
def trusted_dir(path: Path) -> Iterator[int]:
    # Callers select the trust boundary, including individual admin ancestors.
    parts = (path.name,) if path.name else ()

    def check(depth: int, metadata: os.stat_result) -> None:
        if depth == len(parts) and (metadata.st_uid != ROOT_UID or metadata.st_mode & 0o022):
            raise CaddyError(f"unsafe directory: {path}")

    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        with open_dir(parent, parts, check=check) as (fd, _):
            yield fd
    finally:
        os.close(parent)


@contextmanager
def _managed_file(path: Path) -> Iterator[BinaryIO]:
    def check(metadata: os.stat_result) -> None:
        if metadata.st_uid != ROOT_UID or metadata.st_mode & 0o022 or metadata.st_nlink != 1:
            raise CaddyError(f"unsafe managed file: {path}")

    with (
        trusted_dir(path.parent) as parent,
        open_regular(parent, path.name, check=check) as (fd, _),
        os.fdopen(fd, "rb", closefd=False) as handle,
    ):
        yield handle


def read(path: Path) -> str | None:
    try:
        with _managed_file(path) as handle:
            return handle.read().decode("utf-8")
    except FileNotFoundError:
        return None


def sync_dir(directory: Path) -> None:
    with trusted_dir(directory) as fd:
        os.fsync(fd)


def read_managed() -> tuple[str, str] | None:
    try:
        return managed_settings(read(CADDYFILE))
    except (OSError, ValueError):
        return None


def managed_access_log() -> Path | None:
    """Detect LHM's log configuration; this does not attest direct ingress."""
    return ACCESS_LOG if read_managed() is not None else None


def caddy_gid() -> int:
    try:
        return grp.getgrnam("caddy").gr_gid
    except KeyError as exc:
        raise CaddyError("missing caddy group") from exc


def _set_config_permissions(fd: int, content: str) -> None:
    if SINGBOX_MARKER in content:
        gid = caddy_gid()
        os.fchmod(fd, 0o600)
        apply_access_acl(fd, None)
        os.fchown(fd, ROOT_UID, gid)
        os.fchmod(fd, 0o640)
    else:
        os.fchmod(fd, 0o644)
    os.fsync(fd)


def config_permissions(path: Path, content: str, *, repair: bool = False) -> bool:
    """Return whether the verified file already had the desired permissions."""
    with _managed_file(path) as handle:
        if handle.read() != content.encode():
            raise CaddyError(f"{path} changed during permission check")
        fd = handle.fileno()
        info = os.fstat(fd)
        mode = stat.S_IMODE(info.st_mode)
        if SINGBOX_MARKER in content:
            correct = mode == 0o640 and info.st_gid == caddy_gid() and access_acl(fd) is None
        else:
            correct = mode == 0o644
        if not correct and repair:
            _set_config_permissions(fd, content)
        return correct


@contextmanager
def staged(content: str) -> Iterator[Path]:
    fd, name = tempfile.mkstemp(dir=CADDYFILE.parent, prefix=".lhm-caddy-", suffix=".tmp")
    path = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            _set_config_permissions(handle.fileno(), content)
        yield path
    finally:
        path.unlink(missing_ok=True)
