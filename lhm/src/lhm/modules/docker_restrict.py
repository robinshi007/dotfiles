"""Local console gate for a single temporary Docker published-port restriction."""

import fcntl
import os
import re
import stat
import sys
import termios
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from lhm.cli_parser import EXIT_ABORT, EXIT_FAIL, EXIT_OK
from lhm.core import recovery_console
from lhm.core.confirm import confirm_once
from lhm.core.mutations import mutations_allowed
from lhm.core.runner import Runner
from lhm.modules import docker_policy

_LAUNCHER = Path("/opt/lhm/bin/lhm")
_MAIN = "from lhm.cli import main; raise SystemExit(main())"
_PYTHON = Path("/usr/bin/python3.13")
_UPDATE_LOCK = Path("/run/lhm-cli-update.lock")


@contextmanager
def _active_install() -> Iterator[int]:
    # Share the persistent inode used by install-cli.sh's exclusive update lock.
    parent = _UPDATE_LOCK.parent.lstat()
    uid = os.geteuid()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != uid or parent.st_mode & 0o022:
        raise PermissionError
    flags = os.O_RDONLY | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(_UPDATE_LOCK, flags, 0o600)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_uid != uid
            or info.st_nlink != 1
        ):
            raise PermissionError
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        if not os.path.samestat(info, _UPDATE_LOCK.lstat()) or not _trusted_runtime():
            raise PermissionError
        yield fd
    finally:
        os.close(fd)


def _trusted_venv(venv: Path) -> bool:
    links = {
        venv / "bin/python3.13": str(_PYTHON),
        venv / "bin/python3": "python3.13",
        venv / "bin/python": "python3.13",
        venv / "lib64": "lib",
    }
    site = venv / "lib/python3.13/site-packages"
    required = {venv / "pyvenv.cfg", site / "lhm/cli.py", site / "lhm/modules/docker_restrict.py"}
    pending = [venv]
    while pending:
        entry = pending.pop()
        info = entry.lstat()
        if info.st_uid:
            return False
        if entry in links:
            if not stat.S_ISLNK(info.st_mode) or os.readlink(entry) != links.pop(entry):
                return False
        elif info.st_mode & 0o7022:
            return False
        elif stat.S_ISDIR(info.st_mode):
            pending.extend(entry.iterdir())
        elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            required.discard(entry)
        else:
            return False
        if entry.parent == site and (entry.suffix == ".pth" or entry.stem == "sitecustomize"):
            return False
    if required or not links.keys() <= {venv / "lib64"}:
        return False
    config = (
        rb"home = /usr/bin\ninclude-system-site-packages = false\nversion = 3\.13\.\d+\n"
        rb"executable = /usr/bin/python3\.13\n"
        rb"command = /usr/bin/python3\.13 -m venv --without-pip " + re.escape(bytes(venv)) + b"\n"
    )
    return re.fullmatch(config, (venv / "pyvenv.cfg").read_bytes()) is not None


def _installed_runtime() -> bool:
    # Match install-cli.sh's published launcher, not a retained venv or a source checkout.
    # The reviewed system interpreter and wheel must be trusted before Python starts.
    if not re.fullmatch(
        r"/opt/lhm/(?:releases/(?:[0-9a-f]{40}|[0-9a-f]{64})\.[a-zA-Z0-9]{8}/)?venv",
        sys.prefix,
    ):
        return False
    venv = Path(sys.prefix)
    python = str(venv / "bin/python3.13")
    site = venv / "lib/python3.13/site-packages"
    stdlib = Path("/usr/lib/python3.13")
    dynload = stdlib / "lib-dynload"
    if not (
        sys.flags.isolated
        and not sys.flags.no_site
        and sys.flags.dont_write_bytecode
        and sys.executable == python
        and getattr(sys, "_base_executable", None) == str(_PYTHON)
        and sys.exec_prefix == sys.prefix
        and sys.base_prefix == sys.base_exec_prefix == "/usr"
        and sys.argv[0] == "-c"
        and sys.orig_argv == [python, "-I", "-B", "-c", _MAIN, *sys.argv[1:]]
        and sys.path == ["/usr/lib/python313.zip", str(stdlib), str(dynload), str(site)]
        and __file__ == str(site / "lhm/modules/docker_restrict.py")
    ):
        return False
    for name, module in sys.modules.copy().items():
        if name != "lhm" and not name.startswith("lhm."):
            continue
        path = site.joinpath(*name.split("."))
        if hasattr(module, "__path__"):
            if list(module.__path__) != [str(path)]:
                return False
            path /= "__init__.py"
        else:
            path = path.with_suffix(".py")
        if getattr(module, "__file__", None) != str(path):
            return False
    for directory in (
        *reversed(venv.parents),
        _LAUNCHER.parent,
        Path("/usr"),
        _PYTHON.parent,
        stdlib.parent,
        stdlib,
        dynload,
    ):
        info = directory.lstat()
        if info.st_uid or info.st_mode & 0o7022 or not stat.S_ISDIR(info.st_mode):
            return False
        if directory.is_relative_to("/opt/lhm") and stat.S_IMODE(info.st_mode) != 0o755:
            return False
    try:
        Path(sys.path[0]).lstat()
    except FileNotFoundError:
        pass
    else:
        return False
    interpreter = _PYTHON.lstat()
    launcher = _LAUNCHER.lstat()
    for info in (interpreter, launcher):
        if info.st_uid or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return False
        if info.st_mode & 0o7022 or not info.st_mode & stat.S_IXUSR:
            return False
    expected = (
        "#!/bin/sh\nPATH=/usr/sbin:/usr/bin:/sbin:/bin\nexport PATH\n"
        f'exec "{python}" -I -B -c \'{_MAIN}\' "$@"\n'
    ).encode()
    return (
        stat.S_IMODE(launcher.st_mode) == 0o755
        and launcher.st_size == len(expected)
        and _trusted_venv(venv)
        and _LAUNCHER.read_bytes() == expected
    )


def _trusted_runtime() -> bool:
    try:
        return _installed_runtime()
    except OSError:
        return False


def _local_console() -> bool:
    return (
        not any(key.startswith(("SSH_", "DOCKER_")) for key in os.environ)
        and recovery_console.is_local_recovery_console()
        and all(
            stream.isatty() and os.ttyname(stream.fileno()) == os.ttyname(0)
            for stream in (sys.stdin, sys.stdout, sys.stderr)
        )
    )


def _host(runner: Runner) -> bool:
    if not Path("/").samefile("/proc/1/root"):
        return False
    if "container" in os.environ or not all(
        Path(f"/proc/1/ns/{ns}").samefile(f"/proc/self/ns/{ns}")
        for ns in ("mnt", "pid", "net", "user")
    ):
        return False
    result = runner.stream(["/usr/bin/systemd-detect-virt", "--container"], timeout=5, check=False)
    return result.returncode == 1 and result.stdout == b"none\n" and not result.stderr


def _rule(path: Path) -> docker_policy.Rule:
    # With effective UID 0 the pinned reader accepts only root-owned paths.
    rules = docker_policy.load_policy(path)
    if len(rules) != 1:
        raise docker_policy.PolicyError("expected one rule")
    rule = rules[0]
    if rule.proto != "tcp" or ":" in rule.published_ip or len(rule.source_cidrs) != 1:
        raise docker_policy.PolicyError("expected IPv4 TCP and one source")
    return rule


def authorize() -> bool:
    sys.stdout.flush()
    sys.stderr.flush()
    termios.tcdrain(sys.stdout.fileno())
    termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    return confirm_once((), allow_bypass=False)


def run(runner: Runner, path: Path) -> int:
    failure = "requires real and effective root on a local host recovery console (no container)"
    possible = False
    try:
        if (
            runner.dry_run
            or not mutations_allowed()
            or os.getuid() != 0
            or os.geteuid() != 0
            or not _local_console()
        ):
            raise RuntimeError
        if not _trusted_runtime():
            failure = "requires the trusted active /opt/lhm/bin/lhm installation"
            raise RuntimeError
        if not _host(runner):
            raise RuntimeError
        failure = "requires a trusted policy with one IPv4 TCP rule and one source CIDR"
        rule = _rule(path)
        failure = "live preflight failed; refusing temporary restriction"
        from .docker_live import observe
        from .docker_transaction import DockerNotApplied, run_temporary

        snapshot = observe(runner, rule)
        if not _local_console():
            return EXIT_ABORT
        print(
            "Temporary Docker restriction for 60 seconds (new connections only):",
            f"  ingress {rule.ingress_iface}, published IPv4 TCP "
            f"{rule.published_ip}:{rule.published_port}, only source {rule.source_cidrs[0]}",
            "No production-wide protection or direct routing guarantee.",
            "Interruption or rollback failure may require manual recovery at this console.",
            sep="\n",
        )
        if not authorize():
            return EXIT_ABORT
        failure = "active installation changed or update lock unavailable; refusing restriction"
        with _active_install():
            failure = "temporary restriction not applied"
            possible = True
            try:
                run_temporary(runner, rule, snapshot)
            except DockerNotApplied:
                possible = False
                raise
    except (Exception, KeyboardInterrupt):
        # Never expose policy input, daemon output or transaction diagnostics.
        if possible:
            failure = "rollback not verified; check host state and recover manually if needed"
        else:
            failure += "; no firewall changes"
        print(f"lhm: docker-restrict: {failure}", file=sys.stderr)
        return EXIT_FAIL
    print("Temporary Docker restriction: rollback verified.")
    return EXIT_OK
