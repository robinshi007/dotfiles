import errno
import fcntl
import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from lhm.core.fs_trust import UnsafeEntryError, open_dir, open_regular


@pytest.fixture
def root(tmp_path: Path) -> Iterator[int]:
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        yield fd
    finally:
        os.close(fd)


def test_walk_and_read(tmp_path: Path, root: int) -> None:
    (tmp_path / "a/b").mkdir(parents=True)
    (tmp_path / "a/b/data").write_bytes(b"ok")
    seen: list[tuple[int, int]] = []
    files: list[os.stat_result] = []

    def check(depth: int, st: os.stat_result) -> None:
        seen.append((depth, st.st_ino))

    with open_dir(root, ("a", "b"), check=check) as (parent, directory):
        assert directory == os.fstat(parent)
        with open_regular(parent, "data", check=files.append) as (fd, opened):
            assert files == [opened] == [os.fstat(fd)]
            assert os.read(fd, 2) == b"ok"
        with pytest.raises(OSError):
            os.fstat(fd)
    assert seen == [(i, (tmp_path / p).stat().st_ino) for i, p in enumerate((".", "a", "a/b"))]
    with pytest.raises(OSError):
        os.fstat(parent)
    assert os.path.samestat(os.fstat(root), tmp_path.stat())


def allow(depth: int, st: os.stat_result) -> None:
    pass


@pytest.mark.parametrize("name", ["", ".", "..", "a/b", "/a", "a\0b"])
def test_invalid_component(root: int, name: str) -> None:
    with pytest.raises(ValueError), open_dir(root, [name], check=allow):
        pytest.fail("invalid directory")
    with pytest.raises(ValueError), open_regular(root, name, check=lambda st: None):
        pytest.fail("invalid file")


def test_initial_missing(root: int) -> None:
    context = open_regular(root, "missing", check=lambda st: None)
    with pytest.raises(FileNotFoundError) as exc, context:
        pytest.fail("opened missing file")
    assert exc.value.errno == errno.ENOENT


def test_types_and_links(tmp_path: Path, root: int) -> None:
    (tmp_path / "data").touch()
    (tmp_path / "dir").mkdir()
    (tmp_path / "dirlink").symlink_to("dir")
    (tmp_path / "link").symlink_to("data")
    os.mkfifo(tmp_path / "fifo")
    for name in ("fifo", "link", "dir"):
        with pytest.raises(OSError) as exc, open_regular(root, name, check=lambda st: None):
            pytest.fail("not regular")
        assert exc.value.errno == errno.EINVAL
    with pytest.raises(OSError), open_dir(root, ["dirlink"], check=allow):
        pytest.fail("symlink")
    with (tmp_path / "data").open() as f:
        with pytest.raises(NotADirectoryError), open_dir(f.fileno(), [], check=allow):
            pytest.fail("invalid root")


@pytest.mark.parametrize("directory", [True, False])
@pytest.mark.parametrize("replacement", ["same_type", "missing", "fifo", "link"])
def test_swap_before_open(
    tmp_path: Path, root: int, monkeypatch: pytest.MonkeyPatch, directory: bool, replacement: str
) -> None:
    for name in ("entry", "replacement"):
        path = tmp_path / name
        if directory:
            path.mkdir()
        else:
            path.touch()
    original = os.open

    def swap(name: str, flags: int, *, dir_fd: int) -> int:
        entry = tmp_path / "entry"
        entry.rename(tmp_path / "old")
        if replacement == "same_type":
            (tmp_path / "replacement").rename(entry)
        elif replacement == "fifo":
            os.mkfifo(entry)
        elif replacement == "link":
            entry.symlink_to("replacement")
        if not directory:
            assert flags & os.O_PATH and flags & os.O_NOFOLLOW
        return original(name, flags, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", swap)
    context = (
        open_dir(root, ["entry"], check=allow)
        if directory
        else open_regular(root, "entry", check=lambda st: None)
    )
    with pytest.raises(UnsafeEntryError) as exc, context:
        pytest.fail("opened replacement")
    assert exc.value.errno == errno.ESTALE


@pytest.mark.parametrize("replace", [True, False])
def test_swap_at_reopen(
    tmp_path: Path, root: int, monkeypatch: pytest.MonkeyPatch, replace: bool
) -> None:
    entry = tmp_path / "entry"
    entry.touch()
    pinned = entry.stat()
    original = os.open

    def swap(name: str, flags: int, *, dir_fd: int | None = None) -> int:
        if dir_fd is not None:
            return original(name, flags, dir_fd=dir_fd)
        assert name.startswith("/proc/self/fd/")
        entry.unlink()
        if replace:
            os.mkfifo(entry)
        fd = original(name, flags)
        assert os.path.samestat(os.fstat(fd), pinned)
        return fd

    monkeypatch.setattr(os, "open", swap)
    before = set(os.listdir("/proc/self/fd"))
    with pytest.raises(UnsafeEntryError) as exc, open_regular(root, "entry", check=lambda st: None):
        pytest.fail("accepted stale file")
    assert exc.value.errno == errno.ESTALE
    assert set(os.listdir("/proc/self/fd")) == before


def test_mkdir_depth(tmp_path: Path, root: int, monkeypatch: pytest.MonkeyPatch) -> None:
    synced: list[int] = []
    monkeypatch.setattr(os, "fsync", lambda fd: synced.append(os.fstat(fd).st_ino))

    def mode(depth: int) -> int | None:
        return 0o700 if depth == 1 else None

    with pytest.raises(FileNotFoundError), open_dir(root, ["a", "b"], check=allow, mkdir=mode):
        pytest.fail("creation forbidden")
    assert (tmp_path / "a").stat().st_mode & 0o777 == 0o700
    assert not (tmp_path / "a/b").exists()
    assert synced == [os.fstat(root).st_ino]


@pytest.mark.parametrize("eexist", [False, True])
def test_missing_after_mkdir(root: int, monkeypatch: pytest.MonkeyPatch, eexist: bool) -> None:
    original = os.mkdir

    def race(name: str, mode: int, *, dir_fd: int) -> None:
        original(name, mode, dir_fd=dir_fd)
        try:
            if eexist:
                original(name, mode, dir_fd=dir_fd)
        finally:
            os.rmdir(name, dir_fd=dir_fd)

    monkeypatch.setattr(os, "mkdir", race)
    before = set(os.listdir("/proc/self/fd"))
    context = open_dir(root, ["a"], check=allow, mkdir=lambda depth: 0o700)
    with pytest.raises(UnsafeEntryError) as exc, context:
        pytest.fail("opened vanished directory")
    assert exc.value.errno == errno.ESTALE
    assert set(os.listdir("/proc/self/fd")) == before
    os.fstat(root)


@pytest.mark.parametrize("link", [True, False])
def test_mkdir_race(tmp_path: Path, root: int, monkeypatch: pytest.MonkeyPatch, link: bool) -> None:
    original = os.mkdir

    def race(name: str, mode: int, *, dir_fd: int) -> None:
        if link:
            (tmp_path / name).symlink_to(".")
        else:
            original(name, 0o700, dir_fd=dir_fd)
        original(name, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "mkdir", race)
    context = open_dir(root, ["a"], check=allow, mkdir=lambda depth: 0o700)
    if link:
        with pytest.raises(NotADirectoryError), context:
            pytest.fail("followed concurrent symlink")
    else:
        with context as (_, st):
            assert os.path.samestat(st, (tmp_path / "a").stat())


@pytest.mark.parametrize("depth", [0, 1])
def test_policy_cleanup(tmp_path: Path, root: int, depth: int) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "a").chmod(0o777)
    error = PermissionError("policy")

    def check(level: int, st: os.stat_result) -> None:
        uid = os.getuid() + (depth == 0)
        if st.st_uid != uid or st.st_mode & 0o022:
            assert level == depth
            raise error

    before = set(os.listdir("/proc/self/fd"))
    with pytest.raises(PermissionError) as exc, open_dir(root, ["a"], check=check):
        pytest.fail("unsafe directory")
    assert exc.value is error
    assert set(os.listdir("/proc/self/fd")) == before


@pytest.mark.parametrize("deny", [0, 1, 4])
def test_fd_policy_cleanup(tmp_path: Path, root: int, deny: int) -> None:
    parts = ["a", "b", "c", "d"]
    tmp_path.joinpath(*parts).mkdir(parents=True)
    before = set(os.listdir("/proc/self/fd"))
    seen: list[int] = []

    def check_fd(depth: int, fd: int, st: os.stat_result) -> None:
        seen.append(depth)
        assert os.fstat(fd) == st == tmp_path.joinpath(*parts[:depth]).stat()
        assert len(os.listdir("/proc/self/fd")) <= len(before) + 2
        if depth == deny:
            raise PermissionError("acl")

    context = open_dir(root, parts, check=allow, check_fd=check_fd)
    with pytest.raises(PermissionError, match="acl"), context:
        pytest.fail("accepted denied directory")
    assert seen == list(range(deny + 1))
    assert set(os.listdir("/proc/self/fd")) == before
    assert os.fstat(root) == tmp_path.stat()


@pytest.mark.parametrize("deny", [False, True])
def test_path_only_fd_lifetime(tmp_path: Path, root: int, deny: bool) -> None:
    parts = ["a", "b", "c"]
    tmp_path.joinpath(*parts).mkdir(parents=True)
    before = set(os.listdir("/proc/self/fd"))

    def check_fd(depth: int, fd: int, st: os.stat_result) -> None:
        assert len(os.listdir("/proc/self/fd")) <= len(before) + 2
        if depth:
            assert fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_PATH
        if deny and depth == 2:
            raise PermissionError("denied")

    context = open_dir(root, parts, check=allow, check_fd=check_fd, path_only=True)
    if deny:
        with pytest.raises(PermissionError, match="denied"), context:
            pytest.fail("accepted denied directory")
    else:
        with context as (fd, st):
            assert os.fstat(fd) == st == tmp_path.joinpath(*parts).stat()
    assert set(os.listdir("/proc/self/fd")) == before
    assert os.fstat(root) == tmp_path.stat()


def test_path_only_rejects_mkdir(root: int) -> None:
    with (
        pytest.raises(ValueError, match="mkdir"),
        open_dir(root, [], check=allow, mkdir=lambda _: 0o700, path_only=True),
    ):
        pytest.fail("accepted mkdir in path-only mode")


def test_hard_link_policy(tmp_path: Path, root: int) -> None:
    (tmp_path / "a").touch()
    (tmp_path / "b").hardlink_to(tmp_path / "a")

    def check(st: os.stat_result) -> None:
        if st.st_nlink != 1:
            raise PermissionError("hard link")

    before = set(os.listdir("/proc/self/fd"))
    with pytest.raises(PermissionError, match="hard link"), open_regular(root, "b", check=check):
        pytest.fail("hard link")
    assert set(os.listdir("/proc/self/fd")) == before
