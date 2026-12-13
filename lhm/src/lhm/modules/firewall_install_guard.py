"""Fresh UFW admission; also copied into the isolated APT pre-install hook."""

import hashlib
import io
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Literal, TextIO

from lhm.core.runner_process import StreamError, StreamRequest, run_bounded

VERSION = "0.36.2-9"
# Debian trixie main/binary-all/Packages. This pins the reviewed config, preinst,
# postinst, triggers, unit, and default ENABLED=no together, not just the version.
SHA256 = "7017dd1b5fd5a1755bc0095ef464281de72a07ab15f4bda3b9181ca371892026"
QUERY = ("/usr/bin/dpkg-query", "-W", "-f=${Status}\t${Version}\n", "ufw")
PROFILE = Path("/etc/ufw/applications.d/openssh-server")
PROFILE_OWNER = ("/usr/bin/dpkg-query", "-S", "--", str(PROFILE))
PRESEED = "Name: ufw/enable\nTemplate: ufw/enable\nValue: false\nOwners: ufw\nFlags: seen\n\n"
ROOT_UID = 0
State = Literal["absent", "installed", "unsafe"]
MAN_DB_VERSION = "2.13.1-1"
# Debian 13 man-db: the triggered branch only refreshes the manual index as man.
MAN_DB_FILES = {
    "var/lib/dpkg/info/man-db.postinst": (
        "abad869cb7243dd96f235bc96e4733dd0c2dbe1a93de7732cbffefca35bc9b1c"
    ),
    "var/lib/dpkg/info/man-db.triggers": (
        "0a0a9141e038168b0a6d0978584b1d74c1805d5004b5be2b07f1be1ddb886c44"
    ),
    "etc/manpath.config": "9957f289a0a194559a4f7c7eb2c15ee98d84ab99e4d08f3f08e18fa6d19a53dd",
}
HOME_KEYS = ("HOME", "XDG_CONFIG_HOME", "XDG_CONFIG_DIRS")
FILE_TARGET = re.compile(r"([a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?)(/noawait)?")
EXPLICIT_NAME = re.compile(r"[a-z0-9][a-z0-9+.-]*")


class AdmissionError(RuntimeError):
    """The package installation cannot be admitted safely."""


def package_state(code: int | None, stdout: str, stderr: str) -> tuple[State, str]:
    if code == 1 and not stdout and stderr == "dpkg-query: no packages found matching ufw\n":
        return "absent", ""
    if code == 0 and not stderr and stdout == "unknown ok not-installed\t\n":
        return "absent", ""
    match = re.fullmatch(r"(?:install|hold) ok installed\t([0-9][0-9A-Za-z.+:~\-]*)\n", stdout)
    if code == 0 and not stderr and match:
        return "installed", match[1]
    return "unsafe", ""


def _info(path: Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def _trusted(path: Path, *, directory: bool = False) -> None:
    for item in (path, *path.parents):
        info = item.lstat()
        expected = stat.S_ISDIR if directory or item != path else stat.S_ISREG
        if info.st_uid != ROOT_UID or info.st_mode & 0o022 or not expected(info.st_mode):
            raise AdmissionError(f"untrusted path: {item}")


def require_database(root: Path = Path("/")) -> None:
    _trusted(root / "var/lib/dpkg/status")


def fresh_layout(root: Path = Path("/")) -> bool:
    """Refuse remnants; return whether the standard OpenSSH profile needs an owner check."""
    require_database(root)
    residuals = (
        "etc/default/ufw",
        "etc/init.d/ufw",
        "etc/init/ufw.conf",
        "etc/logrotate.d/ufw",
        "etc/rsyslog.d/20-ufw.conf",
        "usr/share/ufw",
        "usr/lib/ufw",
        "usr/lib/python3/dist-packages/ufw",
        "usr/lib/python3/dist-packages/ufw-0.36.2.egg-info",
        "usr/sbin/ufw",
        "usr/bin/ufw",
        "usr/local/sbin/ufw",
        "usr/local/bin/ufw",
        "var/lib/ufw",
    )
    for item in residuals:
        if _info(root / item) is not None:
            raise AdmissionError(f"residual UFW path: /{item}")
    info = root / "var/lib/dpkg/info"
    if any(info.glob("ufw.*")) or any(info.glob("ufw:*.*")):
        raise AdmissionError("residual UFW entries in the dpkg info directory")
    for directory in ("etc", "run", "usr/lib", "usr/local/lib"):
        units = root / directory / "systemd/system"
        candidates = (units / "ufw.service", units / "ufw.service.d")
        for path in (*candidates, *units.glob("*.*/ufw.service")):
            if _info(path) is not None:
                raise AdmissionError(f"residual UFW systemd path: {path}")

    config = root / "etc/ufw"
    profiles = config / "applications.d"
    profile = root / PROFILE.relative_to("/")
    for parent, allowed in ((config, profiles), (profiles, profile)):
        if _info(parent) is not None:
            _trusted(parent, directory=True)
            if any(child != allowed for child in parent.iterdir()):
                raise AdmissionError(f"residual UFW configuration under {parent}")
    if _info(profile) is not None:
        _trusted(profile)
        return True
    return False


def openssh_profile_owner(code: int | None, stdout: str, stderr: str) -> bool:
    return code == 0 and not stderr and stdout == f"openssh-server: {PROFILE}\n"


def private_home(root: Path) -> Path:
    return root / "ufw-home"


def _dpkg_options(environ: Mapping[str, str], runtime: Path, *, host: Path = Path("/")) -> None:
    home = private_home(runtime)
    if any(environ.get(key) != str(home) for key in HOME_KEYS) or any(
        key in environ for key in ("DPKG_ROOT", "DPKG_ADMINDIR", "DPKG_FORCE")
    ):
        raise AdmissionError("dpkg HOME, XDG or root settings are not isolated")
    _trusted(home, directory=True)
    if any(home.iterdir()):
        raise AdmissionError("private dpkg HOME/XDG configuration directory is not empty")
    # APT's private config does not hide dpkg's own config or dpkg shell hooks.
    config = host / "etc/dpkg/dpkg.cfg"
    parts = config.with_suffix(".cfg.d")
    if _info(parts) is not None:
        _trusted(parts, directory=True)
    allowed = {
        "no-debsig",
        "log /var/log/dpkg.log",
        "status-logger=(test -x /usr/lib/needrestart/dpkg-status && "
        "/usr/lib/needrestart/dpkg-status || cat > /dev/null)",
    }
    for path in (config, *sorted(parts.glob("*"))):
        if _info(path) is None or not re.fullmatch(r"[A-Za-z0-9_-]+|dpkg\.cfg", path.name):
            continue
        _trusted(path)
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and line not in allowed:
                raise AdmissionError(f"unreviewed dpkg option in {path}")


def override(root: Path) -> str:
    return f"File{{filename:{root / 'ufw-debconf.dat'} accept_name:^ufw/enable$}}"


def _query(
    *args: str, env: Mapping[str, str], data: str | None = None
) -> subprocess.CompletedProcess[str]:
    timeout = 30 if args == ("/usr/bin/dpkg", "--audit") else 10
    stdin = data.encode() if data is not None else None
    request = StreamRequest(list(args), env=env, stdin=stdin, timeout=timeout)
    result = run_bounded(request, embedded=True)
    if result.returncode is None:
        raise AdmissionError("missing package query status")
    return subprocess.CompletedProcess(
        args, result.returncode, result.stdout.decode(), result.stderr.decode()
    )


def _require_no_preseed(environ: Mapping[str, str], root: Path) -> None:
    host_env = dict(environ)
    host_env.pop("DEBCONF_DB_OVERRIDE", None)
    command = ("/usr/bin/debconf-communicate", "ufw")
    question = "GET ufw/enable\n"
    host = _query(*command, env=host_env, data=question)
    expected = {(0, "0 false\n"), (10, "10 ufw/enable doesn't exist\n")}
    if host.stderr or (host.returncode, host.stdout) not in expected:
        raise AdmissionError("host debconf ufw/enable is preseeded or could not be verified")
    if environ.get("DEBCONF_DB_OVERRIDE") != override(root):
        raise AdmissionError("missing transaction-local debconf override")
    guarded = _query(*command, env=environ, data=question)
    if guarded.stderr or (guarded.returncode, guarded.stdout) != (0, "0 false\n"):
        raise AdmissionError("transaction-local debconf ufw/enable=false could not be verified")


def _digest(path: Path, algorithm: str = "sha256") -> str:
    _trusted(path)
    with path.open("rb") as artifact:
        return hashlib.file_digest(artifact, algorithm).hexdigest()


def _exact_archive(stream: TextIO, root: Path) -> Path:
    if stream.readline() != "VERSION 2\n":
        raise AdmissionError("cannot verify locked APT plan protocol")
    for line in stream:
        if line == "\n":
            break
    else:
        raise AdmissionError("incomplete locked APT plan header")
    rows = [line.rstrip("\n").split(" ", 4) for line in stream]
    prefix = ["ufw", "-", "<", VERSION]
    if len(rows) != 2 or any(row[:4] != prefix or len(row) != 5 for row in rows):
        raise AdmissionError("APT must install only the reviewed UFW; satisfy dependencies first")
    archive, configure = (row[4] for row in rows)
    path = Path(archive)
    if (
        not path.is_absolute()
        or path.parent != root / "archives"
        or path.name != f"ufw_{VERSION}_all.deb"
        or configure != "**CONFIGURE**"
    ):
        raise AdmissionError("unexpected locked UFW archive or configuration action")
    if _digest(path) != SHA256:
        raise AdmissionError("downloaded UFW is not the reviewed Debian 13 artifact")
    return path


def _archive_tar(path: Path, option: str, environ: Mapping[str, str]) -> tarfile.TarFile:
    cmd = ["/usr/bin/dpkg-deb", option, str(path)]
    request = StreamRequest(cmd, env=environ, timeout=10, max_stdout=8 << 20)
    result = run_bounded(request, embedded=True)
    if not result.ok or result.stderr:
        raise AdmissionError("cannot read the reviewed UFW archive's trigger inputs")
    return tarfile.open(fileobj=io.BytesIO(result.stdout), mode="r:")


def _archive_triggers(
    path: Path, environ: Mapping[str, str]
) -> tuple[set[PurePosixPath], set[str]]:
    files: set[PurePosixPath] = set()
    with _archive_tar(path, "--fsys-tarfile", environ) as payload:
        for member in payload:
            name = member.name.removeprefix("./")
            if name == "." and member.isdir():
                continue
            entry = PurePosixPath("/" + name)
            if (
                not name
                or not re.fullmatch(r"[!-~]+", name)
                or str(entry) != "/" + name
                or ".." in entry.parts
                or not (member.isdir() or member.isfile() or member.issym())
            ):
                raise AdmissionError("unexpected path or file type in the reviewed UFW payload")
            files.add(entry)
            files.update(entry.parents)
    with _archive_tar(path, "--ctrl-tarfile", environ) as control:
        triggers = control.extractfile("./triggers")
        if triggers is None:
            raise AdmissionError("cannot verify the reviewed UFW trigger declarations")
        with triggers:
            declarations = triggers.read()
    interests: list[str] = []
    explicit: set[str] = set()
    for line in declarations.decode("ascii").splitlines():
        action, sep, name = line.partition(" ")
        if action in {"activate", "activate-await", "activate-noawait"}:
            if not sep or not (EXPLICIT_NAME.fullmatch(name) or re.fullmatch(r"/[!-~]*", name)):
                raise AdmissionError("malformed explicit activation in UFW trigger declarations")
            explicit.add(name)
        else:
            interests.append(line)
    if interests != ["interest-noawait /etc/ufw/applications.d"]:
        raise AdmissionError("unreviewed interests in UFW trigger declarations")
    return files, explicit


def _registry_text(path: Path) -> str:
    _trusted(path)
    return path.read_text(encoding="ascii")


def _file_trigger_targets(registry: Path, files: set[PurePosixPath]) -> set[tuple[str, str]]:
    targets = set()
    for line in _registry_text(registry / "File").splitlines():
        fields = line.split()
        if len(fields) != 2:
            raise AdmissionError("malformed dpkg file trigger registry")
        name, target = fields
        path = PurePosixPath(name)
        if (
            not re.fullmatch(r"/[!-~]*", name)
            or str(path) != name
            or ".." in path.parts
            or FILE_TARGET.fullmatch(target) is None
        ):
            raise AdmissionError("malformed dpkg file trigger registry")
        if path in files:
            targets.add((name, target))
    return targets


def _require_man_db(host: Path, environ: Mapping[str, str]) -> None:
    result = _query(*QUERY[:-1], "man-db", env=environ)
    if package_state(result.returncode, result.stdout, result.stderr) != (
        "installed",
        MAN_DB_VERSION,
    ):
        raise AdmissionError("the man-db trigger package is not the reviewed Debian 13 version")
    for name, expected in MAN_DB_FILES.items():
        if _digest(host / name) != expected:
            raise AdmissionError(f"unreviewed man-db trigger handler or configuration: /{name}")
    # Verify package-shipped binaries against trusted dpkg metadata; require
    # setpriv so the postinst does not fall back to a local PAM configuration.
    if shutil.which("setpriv", path=environ.get("PATH", "")) != "/usr/bin/setpriv":
        raise AdmissionError("cannot verify the standard setpriv path for the man-db trigger")
    for name, package in (("mandb", "man-db"), ("setpriv", "util-linux")):
        filename = f"usr/bin/{name}"
        sums = _registry_text(host / f"var/lib/dpkg/info/{package}.md5sums")
        expected_sums = re.findall(rf"^([0-9a-f]{{32}})  {filename}$", sums, re.MULTILINE)
        path = host / filename
        if expected_sums != [_digest(path, "md5")] or not path.stat().st_mode & stat.S_IXUSR:
            raise AdmissionError(f"unverified Debian man-db trigger executable: /{filename}")


def _require_safe_triggers(
    archive: Path, environ: Mapping[str, str], *, host: Path = Path("/")
) -> None:
    database = host / "var/lib/dpkg"
    registry = database / "triggers"
    _trusted(registry, directory=True)
    status = database / "status"
    _trusted(status)
    if (
        _registry_text(registry / "Unincorp")
        or _info(registry / "Unincorp.new") is not None
        or _info(registry / "File.new") is not None
        or re.search(
            r"^(?:Triggers-(?:Pending|Awaited):|Status: .* triggers-(?:pending|awaited)$)",
            status.read_text(encoding="utf-8"),
            re.MULTILINE,
        )
    ):
        raise AdmissionError("pending or incomplete dpkg trigger state; repair it before retrying")
    files, explicit = _archive_triggers(archive, environ)
    # The pinned UFW payload and its scripts have no explicit activations.
    # A registration is not an activation; unrelated named registrations are
    # harmless unless pending in Unincorp/status or called by the payload.
    for name in sorted(explicit):
        if name.startswith("/"):
            matches = _file_trigger_targets(registry, {PurePosixPath(name)})
            handlers = ", ".join(sorted(target for _, target in matches))
        else:
            record = registry / name
            handlers = _registry_text(record).strip() if _info(record) is not None else ""
        raise AdmissionError(
            f"unreviewed explicit dpkg trigger: {name}" + (f" -> {handlers}" if handlers else "")
        )
    targets = _file_trigger_targets(registry, files)
    for name, target in sorted(targets):
        if (name, target) != ("/usr/share/man", "man-db/noawait"):
            raise AdmissionError(f"unreviewed dpkg trigger: {name} -> {target}")
    if targets:
        _require_man_db(host, environ)


def _admit(stream: TextIO, environ: Mapping[str, str], root: Path) -> None:
    if environ.get("DPKG_FRONTEND_LOCKED") != "true":
        raise AdmissionError("cannot verify APT holds the dpkg frontend lock")
    archive = _exact_archive(stream, root)
    _dpkg_options(environ, root)
    audit = _query("/usr/bin/dpkg", "--audit", env=environ)
    if audit.returncode or audit.stdout.strip() or audit.stderr.strip():
        raise AdmissionError("incomplete dpkg state; repair it explicitly before running lhm")
    state = _query(*QUERY, env=environ)
    if package_state(state.returncode, state.stdout, state.stderr)[0] != "absent":
        raise AdmissionError("UFW is no longer explicitly absent in dpkg")
    if fresh_layout():
        owner = _query(*PROFILE_OWNER, env=environ)
        if not openssh_profile_owner(owner.returncode, owner.stdout, owner.stderr):
            raise AdmissionError("cannot verify the OpenSSH UFW profile package owner")
    for tool in ("dpkg-divert", "dpkg-statoverride"):
        result = _query(f"/usr/bin/{tool}", "--list", env=environ)
        empty = tool == "dpkg-statoverride" and result.returncode == 1 and not result.stdout
        if (
            (result.returncode and not empty)
            or result.stderr
            or "/ufw" in result.stdout
            or "/20-ufw.conf" in result.stdout
        ):
            raise AdmissionError(f"unverified or residual UFW entries in {tool}")
    _require_safe_triggers(archive, environ)
    _require_no_preseed(environ, root)


if __name__ == "__main__":
    try:
        _admit(sys.stdin, os.environ, Path(__file__).parent)
    except (
        AdmissionError,
        OSError,
        ValueError,
        StreamError,
        tarfile.TarError,
    ) as exc:
        sys.exit(f"lhm: UFW installation refused: {exc}")
