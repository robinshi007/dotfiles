"""Descriptor-relative opens with caller-defined trust policies."""

import errno
import os
import stat
from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack, contextmanager

_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
type _Opened = tuple[int, os.stat_result]


class UnsafeEntryError(OSError):
    """A non-regular file or an entry that changed during open."""


def _validate(name: str) -> None:
    if name in ("", ".", "..") or "/" in name or "\0" in name:
        raise ValueError("invalid path component")


def _verify(name: str, expected: os.stat_result, opened: os.stat_result) -> None:
    if not os.path.samestat(expected, opened) or expected.st_ctime_ns != opened.st_ctime_ns:
        raise UnsafeEntryError(errno.ESTALE, "entry changed during open", name)


def _open(
    stack: ExitStack, parent: int, name: str, named: os.stat_result, *, path_only: bool = False
) -> _Opened:
    try:
        if stat.S_ISDIR(named.st_mode):
            flags = _FLAGS | os.O_DIRECTORY | (os.O_PATH if path_only else 0)
            fd = os.open(name, flags, dir_fd=parent)
        else:
            # Never issue a data open on a name that could now refer to a device.
            pin = os.open(name, _FLAGS | os.O_PATH, dir_fd=parent)
            stack.callback(os.close, pin)
            pinned = os.fstat(pin)
            if not stat.S_ISREG(pinned.st_mode):
                raise UnsafeEntryError(errno.ESTALE, "file type changed during open", name)
            _verify(name, named, pinned)
            fd = os.open(f"/proc/self/fd/{pin}", os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
        stack.callback(os.close, fd)
        opened = os.fstat(fd)
        after = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise UnsafeEntryError(errno.ESTALE, "entry changed during open", name) from exc
    _verify(name, named, opened)
    _verify(name, after, opened)
    return fd, opened


@contextmanager
def open_dir(
    root_fd: int,
    parts: Sequence[str],
    *,
    check: Callable[[int, os.stat_result], None],
    mkdir: Callable[[int], int | None] | None = None,
    check_fd: Callable[[int, int, os.stat_result], None] | None = None,
    path_only: bool = False,
) -> Iterator[_Opened]:
    """Check the borrowed root at depth zero and each directory in order.

    For missing components mkdir(depth) returns a mode or None to deny creation.
    check_fd borrows each directory descriptor after check succeeds.
    path_only opens descendants with O_PATH for search-only traversal; the
    borrowed root keeps its original access mode. Creation requires fsync.
    """
    if path_only and mkdir is not None:
        raise ValueError("path_only traversal does not support mkdir")
    parts = tuple(parts)
    for name in parts:
        _validate(name)
    with ExitStack() as stack:
        fd = os.dup(root_fd)
        stack.callback(os.close, fd)
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise NotADirectoryError(errno.ENOTDIR, "root is not a directory")
        check(0, st)
        if check_fd is not None:
            check_fd(0, fd, st)
        for depth, name in enumerate(parts, 1):
            try:
                named = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                if mkdir is None or (mode := mkdir(depth)) is None:
                    raise
                try:
                    os.mkdir(name, mode, dir_fd=fd)
                except FileExistsError:
                    pass  # Validate the concurrent creator's entry below.
                else:
                    os.fsync(fd)
                try:
                    named = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError as exc:
                    raise UnsafeEntryError(errno.ESTALE, "entry missing after mkdir", name) from exc
            if not stat.S_ISDIR(named.st_mode):
                raise NotADirectoryError(errno.ENOTDIR, "not a directory", name)
            with ExitStack() as child:
                fd, st = _open(child, fd, name, named, path_only=path_only)
                check(depth, st)
                if check_fd is not None:
                    check_fd(depth, fd, st)
                stack.close()
                stack.enter_context(child.pop_all())
        yield fd, st


@contextmanager
def open_regular(
    parent_fd: int, name: str, *, check: Callable[[os.stat_result], None]
) -> Iterator[_Opened]:
    """Borrow a trusted parent and yield a checked regular file."""
    _validate(name)
    named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    if not stat.S_ISREG(named.st_mode):
        raise UnsafeEntryError(errno.EINVAL, "not a regular file", name)
    with ExitStack() as stack:
        fd, st = _open(stack, parent_fd, name, named)
        if not stat.S_ISREG(st.st_mode):
            raise UnsafeEntryError(errno.EINVAL, "not a regular file", name)
        check(st)
        yield fd, st
