"""Build reviewed manifests as the caller; verify and publish without importing installed code."""

import fcntl
import hashlib
import json
import os
import re
import runpy
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from types import FrameType
from typing import NamedTuple

LOCK = Path("/run/.lhm-apt-control.lhm.lock")


class Release(NamedTuple):
    identity: str
    launcher: str
    files: dict[str, str]


def manifest(root: Path) -> Release:
    # Only run the caller's reviewed Git archive, never the installed module.
    worker = runpy.run_path(str(root / "src/lhm/core/apt_runtime.py"))
    identity = worker["runtime_identity"](root)
    if worker["PROTOCOL"] == "lhm-apt-security-v2":
        names = [
            str(path.relative_to(root))
            for directory in ("src", "templates")
            for path in (root / directory).rglob("*")
            if path.is_file()
        ]
    elif worker["PROTOCOL"] == "lhm-apt-security-v3":
        names = worker["WORKER_FILES"]
    else:
        raise ValueError("unsupported worker protocol")
    release = root / "release"
    for name in names:
        target = release / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(root / name, target)
    (release / "entry.py").write_text(worker["ENTRYPOINT"], encoding="ascii")
    files = {
        name: hashlib.sha256((release / name).read_bytes()).hexdigest()
        for name in (*names, "entry.py")
    }
    return Release(identity, worker["LAUNCHER"], files)


def trusted(path: Path, *, directory: bool = False) -> os.stat_result:
    info = path.lstat()
    if (
        info.st_uid != os.geteuid()
        or info.st_mode & 0o7022
        or (directory and not stat.S_ISDIR(info.st_mode))
        or (not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1))
    ):
        raise ValueError(f"untrusted path: {path}")
    return info


def verify_launcher(launcher: Path, release: Release) -> Path:
    if stat.S_IMODE(trusted(launcher).st_mode) != 0o755:
        raise ValueError("unsafe launcher mode")
    text = launcher.read_bytes()
    match = re.search(rb'^runtime="([^"\n]+)"$', text, re.MULTILINE)
    if not match or text != release.launcher.format(runtime=os.fsdecode(match[1])).encode():
        raise ValueError("foreign launcher")
    runtime = Path(os.fsdecode(match[1]))
    staged = launcher.name == "launcher"
    if (
        not re.fullmatch(r"\.lhm-apt-security\.[a-zA-Z0-9]{8}", runtime.name)
        or (runtime != launcher.parent if staged else runtime.parent != launcher.parent)
        or str(runtime) != os.fsdecode(match[1])
    ):
        raise ValueError("foreign runtime")
    return runtime


Image = dict[str, tuple[int, bytes]]


def verify(launcher: Path, release: Release, image: Image | None = None) -> tuple[Path, Image]:
    runtime = verify_launcher(launcher, release)
    if stat.S_IMODE(trusted(runtime, directory=True).st_mode) != 0o700:
        raise ValueError("foreign runtime")
    expected = {runtime / name: digest for name, digest in release.files.items()}
    directories = {parent for path in expected for parent in path.parents}
    observed: Image = {}
    pending = list(runtime.iterdir())
    while pending:
        path = pending.pop()
        directory = stat.S_ISDIR(path.lstat().st_mode)
        info = trusted(path, directory=directory)
        in_python = path.is_relative_to(runtime / "python")
        if in_python:
            digest = b""
            if not directory:
                checksum = hashlib.sha256()
                with path.open("rb") as stream:
                    while chunk := stream.read(1024 * 1024):
                        checksum.update(chunk)
                digest = checksum.digest()
            observed[str(path.relative_to(runtime))] = info.st_mode, digest
        if directory:
            if not in_python and path not in directories:
                raise ValueError(f"unexpected runtime directory: {path}")
            pending.extend(path.iterdir())
        elif not in_python and path != launcher:
            if expected.pop(path, None) != hashlib.sha256(path.read_bytes()).hexdigest():
                raise ValueError(f"worker protocol or build mismatch: {path}")
    if expected or not trusted(runtime / "python/bin/python3.13").st_mode & 0o100:
        raise ValueError("incomplete runtime")
    trusted(runtime / "python/lib/python3.13/encodings/__init__.py")
    if image is not None and observed != image:
        raise ValueError("CPython payload differs from the reviewed image")
    return runtime, observed


def probe(launcher: Path, release: Release) -> None:
    for args in ([], ["--windowed"]):
        result = subprocess.run([launcher, "--probe", *args], stdout=subprocess.PIPE, timeout=30)
        if result.returncode:
            raise ValueError("staged worker probe failed")
        if result.stdout != (release.identity + "\n").encode():
            raise ValueError("staged worker protocol or build mismatch")


def lock_control() -> None:
    trusted(LOCK.parent, directory=True)
    try:
        trusted(LOCK)
    except FileNotFoundError:
        pass
    # This one-shot process owns the persistent control lock until exit.
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    info = os.fstat(fd)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        raise ValueError("APT control lock is busy") from exc
    if stat.S_IMODE(info.st_mode) != 0o600 or not os.path.samestat(info, trusted(LOCK)):
        raise ValueError("unsafe APT control lock")


def sync(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sync_tree(directory: Path) -> None:
    for path in directory.iterdir():
        if stat.S_ISDIR(path.lstat().st_mode):
            sync_tree(path)
        else:
            trusted(path)
            sync(path)
    sync(directory)


def interrupt(signum: int, frame: FrameType | None) -> None:
    raise SystemExit(f"interrupted by signal {signum}")


def upgrade(stage: Path, dest: Path, new: Release, old: Release) -> None:
    candidate = stage / "launcher"
    original_stage = trusted(stage, directory=True)
    safe_to_remove = True
    backup = None
    for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, interrupt)
    try:
        parent = trusted(dest.parent, directory=True)
        staged = trusted(candidate)
        # Pin the freshly extracted, digest-checked image before either probe.
        _, image = verify(candidate, new)
        original = trusted(dest)
        previous, _ = verify(dest, old, image)

        def check(path: Path, release: Release, runtime: Path, inode: os.stat_result) -> None:
            if (
                not os.path.samestat(inode, trusted(path))
                or verify(path, release, image)[0] != runtime
            ):
                raise ValueError(f"launcher changed: {path}")

        lock_control()
        check(dest, old, previous, original)
        check(candidate, new, stage, staged)
        probe(candidate, new)
        sync_tree(stage)
        fd, name = tempfile.mkstemp(dir=dest.parent, prefix=".lhm-apt-backup.")
        backup = Path(name)
        with os.fdopen(fd, "wb") as stream:
            stream.write(old.launcher.format(runtime=previous).encode())
            stream.flush()
            os.fchmod(fd, 0o755)
            os.fsync(fd)
        saved = trusted(backup)
        sync(dest.parent)
        check(candidate, new, stage, staged)
        check(dest, old, previous, original)
        safe_to_remove = False
        try:
            os.replace(candidate, dest)
        except OSError:
            check(dest, old, previous, original)
            check(candidate, new, stage, staged)
            safe_to_remove = True
            raise
        try:
            sync(dest.parent)
            sync(stage)
            check(dest, new, stage, staged)
            probe(dest, new)
            check(dest, new, stage, staged)
        except Exception:
            check(backup, old, previous, saved)
            # The new runtime itself may be the reason for rollback.
            if (
                not os.path.samestat(parent, trusted(dest.parent, directory=True))
                or not os.path.samestat(staged, trusted(dest))
                or verify_launcher(dest, new) != stage
            ):
                raise ValueError("refusing to restore over a changed launcher")
            os.replace(backup, dest)
            sync(dest.parent)
            check(dest, old, previous, saved)
            safe_to_remove = True
            print("restored previous launcher", file=sys.stderr)
            raise
        print(f"Upgraded {dest} (runtime: {stage}; previous: {previous}; backup: {backup})")
    except BaseException as exc:
        if (
            isinstance(exc, Exception)
            and safe_to_remove
            and os.path.samestat(original_stage, trusted(stage, directory=True))
        ):
            shutil.rmtree(stage)
        else:
            print(
                f"Inspect {dest}; retaining both runtimes; new: {stage}, backup: {backup}",
                file=sys.stderr,
            )
        raise


if __name__ == "__main__":
    if sys.argv[1] == "manifest":
        print(json.dumps(manifest(Path(sys.argv[2]))))
    else:
        stage, dest = map(Path, sys.argv[2:4])
        new = Release(*json.loads(sys.argv[4]))
        if sys.argv[5]:
            upgrade(stage, dest, new, Release(*json.loads(sys.argv[5])))
        else:
            verify(stage / "launcher", new)
            probe(stage / "launcher", new)
            sync_tree(stage)
            sync(dest.parent)
