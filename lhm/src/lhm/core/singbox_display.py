"""Offer a freshly committed managed profile on its foreground controlling terminal."""

import fcntl
import hashlib
import json
import os
import re
import stat
import sys
import termios
from array import array
from collections.abc import Callable
from pathlib import Path
from select import select
from uuid import UUID

from lhm.core import singbox_profile
from lhm.core import singbox_service as service
from lhm.core.confirm import bypass_requested
from lhm.core.singbox_reality import RealitySettings, is_reality_key

# Linux: obtain the real terminal device number even through /dev/tty.
_TIOCGDEV = 0x80045432
_ANSWER_TIMEOUT = 30
_PROMPT = b"Show the new sing-box credentials on this terminal? Type 'y' to reveal: "
_DOMAIN = re.compile(r"[a-z0-9.-]{1,253}")
_PASSWORD = re.compile(r"[0-9a-f]{64}")


def _device(fd: int) -> int:
    device = array("I", [0])
    fcntl.ioctl(fd, _TIOCGDEV, device)
    return device[0]


def _interactive(tty: int) -> bool:
    info = os.fstat(tty)
    if not stat.S_ISCHR(info.st_mode) or info.st_rdev != os.makedev(5, 0):
        return False
    foreground = os.getpgrp()
    if os.tcgetpgrp(tty) != foreground or not termios.tcgetattr(tty)[3] & termios.ICANON:
        return False
    device = _device(tty)
    return all(
        stream is not None
        and stream.isatty()
        and os.tcgetpgrp(stream.fileno()) == foreground
        and _device(stream.fileno()) == device
        for stream in (sys.stdin, sys.stdout, sys.stderr)
    )


def _config(root: Path) -> bytes | None:
    with service._identity_host(root) as (etc, receipts):
        proof = service._identity(etc, receipts)
        if proof is None or proof.stage != "account":
            return None
        path = service.CONFIG
        with service._dir(root, path.parent) as parent, service._file(parent, path.name) as opened:
            if parent is None or opened is None:
                return None
            directory = os.fstat(parent)
            fd, info = opened
            if (directory.st_gid, stat.S_IMODE(directory.st_mode)) != (proof.gid, 0o750):
                return None
            if (info.st_gid, stat.S_IMODE(info.st_mode)) != (proof.gid, 0o640):
                return None
            return service._read(parent, path.name, fd, info, service._MAX_CONFIG)


def _credentials(data: bytes) -> tuple[str, str] | None:
    # extract_paths has already validated the inbounds. Filter out direct REALITY VLESS.
    inbounds = {
        inbound["type"]: inbound
        for inbound in json.loads(data)["inbounds"]
        if inbound.get("transport", {}).get("type") == "ws"
    }
    values = []
    for kind, key in (("vless", "uuid"), ("trojan", "password")):
        users = inbounds[kind].get("users")
        if not isinstance(users, list) or len(users) != 1:
            return None
        user = users[0]
        if not isinstance(user, dict) or user.keys() != {key}:
            return None
        value = user[key]
        if not isinstance(value, str):
            return None
        values.append(value)
    uuid, password = values
    if str(UUID(uuid, version=4)) != uuid or not _PASSWORD.fullmatch(password):
        return None
    return uuid, password


def _offer(
    render: Callable[[bytes], bytes | None],
    *,
    config_digest: str,
    root: Path,
    still_committed: Callable[[], bool] | None,
) -> bool:
    if bypass_requested():
        return False
    try:
        tty = os.open(
            "/dev/tty",
            os.O_RDWR | os.O_CLOEXEC | os.O_NOCTTY | os.O_NOFOLLOW | os.O_NONBLOCK,
        )
        try:
            if not _interactive(tty):
                return False
            termios.tcflush(tty, termios.TCIFLUSH)
            if os.write(tty, _PROMPT) != len(_PROMPT):
                return False
            if not select([tty], [], [], _ANSWER_TIMEOUT)[0]:
                return False
            if os.read(tty, 4096) != b"y\n":
                return False
            data = _config(root)
            if data is None or hashlib.sha256(data).hexdigest() != config_digest:
                return False
            text = render(data)
            if text is None:
                return False
            if still_committed is not None and not still_committed():
                return False
            if not _interactive(tty):
                return False
            return os.write(tty, text) == len(text)
        finally:
            os.close(tty)
    except (OSError, ValueError, termios.error, KeyboardInterrupt):
        # This optional display cannot turn a committed install into a failure.
        return False


def offer_profile(
    *,
    domains: tuple[str, str],
    paths: tuple[str, str],
    config_digest: str,
    root: Path = Path("/"),
    still_committed: Callable[[], bool] | None = None,
    reality: RealitySettings | None = None,
    public_key: str | None = None,
    reality_only: bool = False,
) -> bool:
    """Offer a one-time reveal; caller verifies freshness and holds the lifecycle lock."""
    if not all(_DOMAIN.fullmatch(domain) for domain in domains):
        return False
    if reality is None and (reality_only or public_key is not None):
        return False
    if reality is not None and not is_reality_key(public_key):
        return False

    def render(data: bytes) -> bytes | None:
        if singbox_profile.extract_paths(data) != paths:
            return None
        text = ""
        if not reality_only:
            credentials = _credentials(data)
            if credentials is None:
                return None
            vless, trojan = domains
            uuid, password = credentials
            vless_path, trojan_path = paths
            label = " WebSocket" if reality is not None else ""
            text = (
                f"\nVLESS{label} {vless}:443\n  UUID: {uuid}\n  WS path: {vless_path}\n"
                f"  TLS: enabled\n  SNI: {vless}\n  Host: {vless}\n  Encryption: none\n"
                f"Trojan{label} {trojan}:443\n  Password: {password}\n  WS path: {trojan_path}\n"
                f"  TLS: enabled\n  SNI: {trojan}\n  Host: {trojan}\n"
            )
        if reality is not None:
            fields = singbox_profile.extract_reality(data, public_key=public_key)
            if fields is None or fields.server_name != reality.server_name:
                return None
            text += (
                f"\nVLESS REALITY {reality.endpoint}\n  UUID: {fields.uuid}\n"
                f"  Flow: {fields.flow} (Vision)\n  Server name: {fields.server_name}\n"
                f"  Public key: {public_key}\n  Short ID: {fields.short_id}\n"
            )
        return text.encode("ascii")

    return _offer(render, config_digest=config_digest, root=root, still_committed=still_committed)
