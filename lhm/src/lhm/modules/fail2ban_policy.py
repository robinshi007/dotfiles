"""Managed jail files, Caddy attestations and Fail2ban policy rendering."""

import base64
import hashlib
import pwd
import re
import shlex
import socket
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from lhm.core import caddy_files, caddy_guard, caddy_runtime
from lhm.core.files import render_template, write_dropin
from lhm.core.runner import Runner
from lhm.core.runner_embed import embed_runner

TEMPLATE = "99-lhm.local.tmpl"
CADDY_TEMPLATE = "caddy-filter.conf.tmpl"

CADDY_ACCESS_LOG = Path("/var/log/caddy/access.log")
CADDY_UNIT = "caddy.service"
_ATTESTATION = "# lhm caddy-direct: "
ACCESS_JAIL = "caddy-lhm-access"
ACCESS_JAIL_RE = rf"{ACCESS_JAIL}(?:-[0-9a-f]{{24}})?"
ACCESS_ACTIONS = ("nftables-multiport", "nftables-caddy-quic")
JAIL_HEADER = "# ===== lhm fail2ban jail.d drop-in =====\n"
LEGACY_FILTER_HEADER = "# ===== lhm-managed fail2ban filter for Caddy =====\n"
ACCESS_FILTER_HEADER = "# ===== lhm-managed fail2ban file filter for Caddy =====\n"
CaddyMode = Literal["off", "journald", "file", "unmanaged"]
SSH_PORT = 22345
CADDY_PORTS = "80,443"
SSHD_BANTIME = "8h"
SSHD_FINDTIME = "30m"
SSHD_MAXRETRY = "3"
CADDY_MAXRETRY = "5"
TIME_RE = re.compile(r"\d+[smhdw]?")
RETRY_RE = re.compile(r"\d+")
AUTH_PATH_RE = re.compile(r"/(?:[A-Za-z0-9._~-]+/)*[A-Za-z0-9._~-]*")


class JailError(ValueError):
    """Raised when a jail duration or retry value is malformed."""


@dataclass(frozen=True)
class DirectAccess:
    digest: str
    protected_paths: tuple[str, ...]
    generation: str

    @property
    def jail(self) -> str:
        policy = " ".join(("normalized-v1", self.digest, self.generation, *self.protected_paths))
        fingerprint = hashlib.sha256(policy.encode("ascii")).hexdigest()[:24]
        return f"{ACCESS_JAIL}-{fingerprint}"


def _path_char(char: str) -> str:
    # Use a hex escape for '%' to avoid ConfigParser interpolation.
    encoded = {f"{ord(case):02x}" for case in (char.lower(), char.upper())}
    return rf"(?:{re.escape(char)}|\x25" + r"|\x25".join(sorted(encoded)) + ")"


def protected_path_pattern(paths: tuple[str, ...]) -> str:
    if not 1 <= len(paths) <= 32 or any(
        len(path) > 256 or not AUTH_PATH_RE.fullmatch(path) or {".", ".."} & set(path.split("/"))
        for path in paths
    ):
        raise JailError("expected 1–32 literal protected paths (no query, wildcard or dot segment)")
    slash, dot = _path_char("/"), _path_char(".")
    # Each repetition consumes exactly one slash, optionally preceded by a dot.
    # No overlapping runs of slashes, even on a long near miss.
    separator = rf"{slash}(?:{dot}?{slash}){{0,31}}"
    patterns = []
    for path in dict.fromkeys(paths):
        body = path.rstrip("/")
        literal = "".join(separator if char == "/" else _path_char(char) for char in body)
        suffix = rf"(?:{separator}{dot}?)"
        patterns.append(literal + suffix + ("?" if body else ""))
    return "|".join(patterns)


def time_value(name: str, value: str) -> str:
    if not TIME_RE.fullmatch(value):
        raise JailError(f"invalid {name} {value!r}: use e.g. 1h, 10m, 3600")
    if seconds(value) == 0:
        raise JailError(
            f"invalid {name} {value!r}: must be strictly positive "
            "(a zero duration disables the jail, e.g. use 1h, 10m, 3600)"
        )
    return value


def retry_value(name: str, value: str) -> str:
    if not RETRY_RE.fullmatch(value):
        raise JailError(
            f"invalid {name} {value!r}: use a positive integer without a unit suffix (e.g. 3)"
        )
    if int(value) == 0:
        raise JailError(
            f"invalid {name} {value!r}: must be strictly positive "
            "(0 would disable banning, e.g. use 3)"
        )
    return str(int(value))


def seconds(value: str) -> int | None:
    """Seconds for a fail2ban duration (``1h``, ``30m``, ``4w``, ``3600``)."""
    match = re.fullmatch(r"(\d+)([smhdw]?)", value)
    if match is None:
        return None
    scale = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    return int(match.group(1)) * scale[match.group(2)]


def port_spec(value: str | int) -> str:
    """Validate a single or comma-separated TCP port specification for sshd."""
    raw = str(value).strip()
    if not raw:
        raise JailError("invalid ssh_port: empty port specification")
    ports: list[int] = []
    for token in raw.split(","):
        if not re.fullmatch(r"[0-9]{1,5}", token):
            raise JailError(f"invalid ssh_port {value!r}: expected comma-separated TCP ports")
        port = int(token)
        if not 1 <= port <= 65535:
            raise JailError(f"invalid ssh_port {value!r}: port {port} out of range 1..65535")
        if port not in ports:
            ports.append(port)
    return ",".join(str(p) for p in ports)


def configured_sshd_ports(text: str | None) -> list[int] | None:
    """Parse numeric ``port = ...`` values under ``[sshd]`` in a jail drop-in."""
    if not text:
        return None
    in_sshd = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            in_sshd = stripped[1:-1].strip() == "sshd"
            continue
        if in_sshd and re.match(r"^port\s*=", stripped):
            _, _, rhs = stripped.partition("=")
            ports: set[int] = set()
            for token in rhs.strip().split(","):
                item = token.strip().lower()
                if item == "ssh":
                    ports.add(22)
                elif re.fullmatch(r"[0-9]{1,5}", item) and 1 <= int(item) <= 65535:
                    ports.add(int(item))
                else:
                    return None
            return sorted(ports) if ports else None
    return None


def desired_conf(
    *,
    bantime: str = SSHD_BANTIME,
    findtime: str = SSHD_FINDTIME,
    maxretry: str = SSHD_MAXRETRY,
    ssh_port: str | int = SSH_PORT,
    caddy: bool = False,
    caddy_maxretry: str = CADDY_MAXRETRY,
    hostname: str = "",
    caddy_mode: CaddyMode | None = None,
    direct: DirectAccess | None = None,
) -> str:
    mode = caddy_mode or ("journald" if caddy else "off")
    retry = retry_value("caddy_maxretry", caddy_maxretry)
    if mode == "file" and int(retry) < 2:
        raise JailError("invalid caddy_maxretry: file jail requires repeated failures (at least 2)")
    base = render_template(
        TEMPLATE,
        bantime=time_value("bantime", bantime),
        findtime=time_value("findtime", findtime),
        maxretry=retry_value("maxretry", maxretry),
        ssh_port=port_spec(ssh_port),
        hostname=hostname or socket.gethostname(),
    )
    if mode == "unmanaged":
        return base
    file_mode = mode == "file"
    if file_mode:
        if direct is None or not (
            re.fullmatch(r"[0-9a-f]{64}", direct.digest)
            and re.fullmatch(r"[0-9a-f]{32}", direct.generation)
        ):
            raise JailError("file jail requires a direct-client attestation")
        protected_path_pattern(direct.protected_paths)
    jail = render_template(
        "caddy-jail.local.tmpl",
        jail=direct.jail if file_mode and direct else "caddy",
        enabled="false" if mode == "off" else "true",
        backend="polling" if file_mode else "systemd",
        source=(
            f"logpath = {CADDY_ACCESS_LOG} tail"
            if file_mode
            else f"journalmatch = _SYSTEMD_UNIT={CADDY_UNIT}"
        ),
        filter=ACCESS_JAIL if file_mode else "caddy-lhm",
        maxretry=retry,
    )
    if file_mode and direct:
        policy = " ".join((direct.digest, direct.generation, *direct.protected_paths))
        jail += (
            f"{_ATTESTATION}{policy}\n"
            "usedns = no\n"
            "logencoding = utf-8\n"
            'ignorecache = key="caddy", max-count=1, max-time=5s\n'
            f"ignorecommand = {access_guard(direct)}\n"
            f'action = nftables-multiport[name={direct.jail}, port="80,443", '
            "protocol=tcp, actionstart_on_demand=false]\n"
            f"         nftables-multiport[actname=nftables-caddy-quic, name={direct.jail}-quic, "
            "port=443, protocol=udp, actionstart_on_demand=false]\n"
        )
    return f"{base}\n{jail}"


def desired_caddy_filter(*, protected_paths: tuple[str, ...] = ()) -> str:
    if not protected_paths:
        return render_template(CADDY_TEMPLATE)
    return render_template(
        "caddy-access-filter.conf.tmpl", protected_paths=protected_path_pattern(protected_paths)
    )


def read_state(path: Path) -> tuple[str | None, str | None]:
    """Read a drop-in, distinguishing missing from unreadable or non-UTF-8."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, f"{path} unreadable: {exc.strerror or exc}"
    if not stat.S_ISREG(info.st_mode):
        return None, f"{path} is not a regular file"
    try:
        return path.read_text(encoding="utf-8"), None
    except UnicodeDecodeError:
        return None, f"{path} invalid UTF-8"
    except OSError as exc:
        return None, f"{path} unreadable: {exc.strerror or exc}"


def read(path: Path) -> str | None:
    text, _ = read_state(path)
    return text


def managed_text(path: Path, header: str) -> str | None:
    """A managed destination must be absent or a regular file with our header."""
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise JailError(f"refusing to overwrite unmanaged {path}")
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except UnicodeDecodeError as exc:
        raise JailError(f"refusing to overwrite non-UTF-8 {path}") from exc
    if not text.startswith(header):
        raise JailError(f"refusing to overwrite unmanaged {path}")
    return text


def read_direct_access(text: str) -> DirectAccess | None:
    for line in text.splitlines():
        if line.startswith(_ATTESTATION):
            try:
                digest, generation, *paths = line.removeprefix(_ATTESTATION).split()
                protected_path_pattern(tuple(paths))
            except ValueError:
                return None
            if re.fullmatch(r"[0-9a-f]{64}", digest) and re.fullmatch(r"[0-9a-f]{32}", generation):
                return DirectAccess(digest, tuple(paths), generation)
    return None


def caddy_runtime_digest(runner: Runner) -> str | None:
    """Fingerprint only a live JSON config equal to the managed Caddyfile."""
    try:
        if not caddy_guard.trusted_log(CADDY_ACCESS_LOG, pwd.getpwnam("caddy").pw_uid):
            return None
    except (OSError, KeyError):
        return None
    active = caddy_runtime.running_config_fingerprint(runner)
    return active.wire_fingerprint if active and active.access_log == CADDY_ACCESS_LOG else None


def access_guard(direct: DirectAccess) -> str:
    """Fail2ban ignores new and restored tickets if the attestation is stale."""
    script = embed_runner(Path(caddy_guard.__file__).read_text(encoding="utf-8"))
    source = base64.b64encode(script.encode()).decode("ascii")
    command = shlex.join(
        (
            "/usr/bin/python3",
            "-I",
            "-c",
            f"import base64;exec(base64.b64decode('{source}'))",
            direct.digest,
            str(caddy_files.ADMIN_SOCKET),
            str(CADDY_ACCESS_LOG),
        )
    )
    # Only explicit success from the guard may permit a failure ticket.
    return shlex.join(("/bin/sh", "-c", f'{command}; [ "$?" -ne 42 ]')).replace("%", "%%")


@dataclass(frozen=True)
class JailFiles:
    dropin: Path
    legacy: Path

    def write_managed(
        self, path: Path, content: str, *, backups: dict[Path, Path | None] | None = None
    ) -> str:
        """Write a managed config, refusing the host's hand-maintained jail.local."""
        if Path(path) == self.legacy:
            raise JailError(
                "refusing to write /etc/fail2ban/jail.local: lhm only writes the "
                "jail.d/99-lhm.local drop-in and never touches the host's jail.local"
            )
        previous = managed_text(path, content.splitlines(keepends=True)[0])
        if backups is None:
            return write_dropin(path, content)
        if previous is None:
            backups[path] = None

        def remember(source: Path) -> None:
            backups[path] = source

        return write_dropin(path, content, on_backup=remember)

    def external_caddy_jail(self, jail: str | None = None) -> Path | None:
        fragments = self.dropin.parent
        sources = [
            fragments.parent / "jail.conf",
            *fragments.glob("*.conf"),
            self.legacy,
            *fragments.glob("*.local"),
        ]
        names = re.escape(jail) if jail else f"caddy|{ACCESS_JAIL_RE}"
        for path in sources:
            if path == self.dropin:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except FileNotFoundError:
                continue
            if re.search(rf"(?m)^[ \t]*\[(?:{names})\]", text):
                return path
        return None
