"""Compatibility and trust contract for the independently installed APT worker."""

import hashlib
import os
import stat
from contextlib import ExitStack
from pathlib import Path

PROTOCOL = "lhm-apt-security-v3"
# Installer API: runpy.run_path on the archived file, relative to the lhm root.
WORKER_FILES = (
    "src/lhm/__init__.py",
    "src/lhm/core/__init__.py",
    "src/lhm/core/apt_runtime.py",
    "src/lhm/core/apt_security.py",
    "src/lhm/core/apt_source_migration.py",
    "src/lhm/core/apt_timer.py",
    "src/lhm/core/apt_view.py",
    "src/lhm/core/backup.py",
    "src/lhm/core/colors.py",
    "src/lhm/core/confirm.py",
    "src/lhm/core/distro.py",
    "src/lhm/core/files.py",
    "src/lhm/core/fs_trust.py",
    "src/lhm/core/maintenance.py",
    "src/lhm/core/mutations.py",
    "src/lhm/core/report.py",
    "src/lhm/core/restart_policy.py",
    "src/lhm/core/runner.py",
    "src/lhm/core/runner_embed.py",
    "src/lhm/core/runner_process.py",
    "src/lhm/modules/__init__.py",
    "src/lhm/modules/updates.py",
    "templates/apt-security.sources.tmpl",
)
_ROOT_UID = 0
LAUNCHER = (
    "#!/bin/sh\nset -eu\numask 022\ncd /\n"
    'runtime="{runtime}"\n'
    "exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C HOME=/root \\\n"
    '    "$runtime/python/bin/python3.13" -I -S -B "$runtime/entry.py" "$@"\n'
)
ENTRYPOINT = """\
import sys
from pathlib import Path

root = Path(__file__).parent
prefix = str(root / "python")
if (
    sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 13)
    or (sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix) != (prefix,) * 4
    or not all(path.startswith(prefix + "/") for path in sys.path)
):
    raise SystemExit("lhm apt-daily: invalid private interpreter prefix")
sys.path.append(str(root / "src"))
from lhm.core.apt_runtime import worker_main

raise SystemExit(worker_main(sys.argv[1:]))
"""


def runtime_identity(root: Path | None = None) -> str:
    """Fingerprint the same release paths in a wheel, checkout or archived worker."""
    if root is None:
        from lhm.core.files import TEMPLATES_DIR

        sources = Path(__file__).resolve().parents[1]
        templates = TEMPLATES_DIR
    else:
        sources = root / "src/lhm"
        templates = root / "templates"
    hashes = {}
    for name in WORKER_FILES:
        if name.startswith("src/lhm/"):
            path = sources / name.removeprefix("src/lhm/")
        else:
            path = templates / name.removeprefix("templates/")
        hashes[name] = hashlib.sha256(path.read_bytes()).digest()
    return _identity(hashes)


def _identity(hashes: dict[str, bytes]) -> str:
    digest = hashlib.sha256()
    for name in WORKER_FILES:
        digest.update(name.encode("ascii") + b"\0")
        digest.update(hashes[name])
    return f"{PROTOCOL} {digest.hexdigest()}"


def verify_runtime_tree(runtime: Path, runtime_fd: int | None = None) -> str:
    """Return the identity from the same descriptors that passed trust checks.

    The caller must first verify the runtime path and all its ancestors.
    """
    from lhm.core.distro import DistroError
    from lhm.core.fs_trust import open_dir, open_regular

    interpreter = "python/bin/python3.13"
    required = {*WORKER_FILES, "entry.py", interpreter}
    directories = {parent for name in WORKER_FILES for parent in Path(name).parents}
    hashes: dict[str, bytes] = {}

    def check(info: os.stat_result) -> None:
        if (
            info.st_uid != _ROOT_UID
            or info.st_mode & 0o7022
            or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1)
        ):
            raise DistroError(f"untrusted APT worker runtime inode in {runtime}")

    def walk(fd: int, parent: Path) -> None:
        for name in os.listdir(fd):
            path = parent / name
            key = str(path)
            # The private CPython image varies by build; still check every inode.
            in_python = path.parts[0] == "python"
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                if not in_python and path not in directories:
                    raise DistroError(f"untrusted APT worker directory: {path}")
                with open_dir(fd, [name], check=lambda _, st: check(st)) as (child, _):
                    walk(child, path)
                continue
            if not in_python and key not in required:
                raise DistroError(f"untrusted APT worker file: {path}")
            with open_regular(fd, name, check=check) as (child, opened):
                if key == interpreter and not opened.st_mode & 0o100:
                    raise DistroError(f"untrusted APT worker interpreter: {path}")
                if not in_python:
                    with os.fdopen(child, "rb", closefd=False) as stream:
                        data = stream.read()
                    if key == "entry.py":
                        if data != ENTRYPOINT.encode("ascii"):
                            raise DistroError("APT worker entry point does not match this release")
                    else:
                        hashes[key] = hashlib.sha256(data).digest()
                required.discard(key)

    try:
        with ExitStack() as stack:
            if runtime_fd is None:
                flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
                runtime_fd = os.open(runtime, flags)
                stack.callback(os.close, runtime_fd)
            check(os.fstat(runtime_fd))
            walk(runtime_fd, Path())
    except OSError as exc:
        raise DistroError(f"untrusted APT worker runtime path: {exc}") from exc
    if required:
        raise DistroError(f"missing APT worker runtime path: {min(required)}")
    return _identity(hashes)


def worker_main(args: list[str]) -> int:
    """Probe imports/templates without APT, or enter the isolated scheduled path."""
    from lhm.core.files import render_template
    from lhm.modules.updates import automatic_main

    if args in (["--probe"], ["--probe", "--windowed"]):
        from inspect import signature

        render_template(
            "apt-security.sources.tmpl",
            uri="uri",
            suite="suite",
            arch="arch",
            keyring="keyring",
            components="components",
        )
        windowed = args[-1] == "--windowed"
        try:
            if windowed:
                signature(automatic_main).bind(windowed=True)
            else:
                signature(automatic_main).bind()
        except (TypeError, ValueError) as exc:
            mode = "windowed" if windowed else "automatic"
            raise SystemExit(f"lhm apt-daily: missing {mode} worker") from exc
        print(runtime_identity())
        return 0
    if args == ["--windowed"]:
        return automatic_main(windowed=True)
    if args:
        raise SystemExit("lhm apt-daily: unexpected arguments")
    return automatic_main()
