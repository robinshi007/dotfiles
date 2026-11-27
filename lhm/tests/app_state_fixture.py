"""Model synthetic state owners when a user namespace cannot represent them."""

import errno
import os
import stat
from collections.abc import Callable
from pathlib import Path

import pytest

StatPath = str | bytes | os.PathLike[str] | os.PathLike[bytes]


def _mapped(value: int, kind: str) -> bool:
    for line in Path(f"/proc/self/{kind}_map").read_text(encoding="ascii").splitlines():
        start, _, count = map(int, line.split())
        if start <= value < start + count:
            return True
    return False


def state_chown(monkeypatch: pytest.MonkeyPatch) -> Callable[[int, int, int], None]:
    """Keep real chown when possible; otherwise model only the designated inode."""
    real_chown, real_stat, real_lstat, real_fstat = os.fchown, os.stat, os.lstat, os.fstat
    inode: tuple[int, int] | None = None
    owner: tuple[int, int] | None = None

    def chown(fd: int, uid: int, gid: int) -> None:
        nonlocal inode, owner
        try:
            real_chown(fd, uid, gid)
        except OSError as exc:
            if exc.errno != errno.EINVAL or (_mapped(uid, "uid") and _mapped(gid, "gid")):
                raise
            info = real_fstat(fd)
            assert stat.S_ISDIR(info.st_mode)
            inode = (info.st_dev, info.st_ino)
            owner = (uid, gid)

    def with_owner(info: os.stat_result) -> os.stat_result:
        if owner is None or (info.st_dev, info.st_ino) != inode:
            return info
        fields = list(info)
        fields[stat.ST_UID], fields[stat.ST_GID] = owner
        return os.stat_result(
            fields,
            {
                "st_atime": info.st_atime,
                "st_mtime": info.st_mtime,
                "st_ctime": info.st_ctime,
                "st_atime_ns": info.st_atime_ns,
                "st_mtime_ns": info.st_mtime_ns,
                "st_ctime_ns": info.st_ctime_ns,
                "st_blksize": info.st_blksize,
                "st_blocks": info.st_blocks,
                "st_rdev": info.st_rdev,
            },
        )

    def stat_path(
        path: StatPath | int, *, dir_fd: int | None = None, follow_symlinks: bool = True
    ) -> os.stat_result:
        return with_owner(real_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks))

    def lstat_path(path: StatPath, *, dir_fd: int | None = None) -> os.stat_result:
        return with_owner(real_lstat(path, dir_fd=dir_fd))

    def fstat_fd(fd: int) -> os.stat_result:
        return with_owner(real_fstat(fd))

    monkeypatch.setattr(os, "stat", stat_path)
    monkeypatch.setattr(os, "lstat", lstat_path)
    monkeypatch.setattr(os, "fstat", fstat_fd)
    return chown
