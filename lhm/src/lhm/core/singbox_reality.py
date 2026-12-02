"""Validate REALITY settings and invoke the verified sing-box key generator."""

import fcntl
import hashlib
import os
import re
import stat
import subprocess
from dataclasses import dataclass, field
from ipaddress import IPv4Address
from select import select
from time import monotonic
from typing import TypeGuard

REALITY_PORT = 8443
HANDSHAKE_PORT = 443
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII | re.IGNORECASE)
_KEY = re.compile(r"[a-zA-Z0-9_-]{42}[AEIMQUYcgkosw048]")
_KEYPAIR_OUTPUT = re.compile(r"PrivateKey: ([^\n]+)\nPublicKey: ([^\n]+)\n")
_KEYPAIR_LIMIT = 256
_KEYPAIR_TIMEOUT = 5.0


def is_fqdn(value: object) -> TypeGuard[str]:
    if not isinstance(value, str) or len(value) > 253:
        return False
    labels = value.split(".")
    return (
        len(labels) >= 2
        and not labels[-1].isdigit()
        and all(_LABEL.fullmatch(label) is not None for label in labels)
    )


def _endpoint_host(value: str) -> bool:
    if is_fqdn(value):
        return True
    try:
        IPv4Address(value)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class RealitySettings:
    endpoint: str
    server_name: str
    handshake_target: str

    def __post_init__(self) -> None:
        endpoint = self.endpoint if isinstance(self.endpoint, str) else ""
        host, separator, port = endpoint.rpartition(":")
        if not separator or port != str(REALITY_PORT) or not _endpoint_host(host):
            raise ValueError("REALITY endpoint must be a DNS hostname or IPv4 address on port 8443")
        if not is_fqdn(self.server_name):
            raise ValueError("REALITY server name must be a fully qualified DNS hostname")
        target = self.handshake_target if isinstance(self.handshake_target, str) else ""
        host, separator, port = target.rpartition(":")
        if not separator or port != str(HANDSHAKE_PORT) or not is_fqdn(host):
            raise ValueError("REALITY handshake target must be a fully qualified DNS hostname:443")
        object.__setattr__(self, "endpoint", endpoint.lower())
        object.__setattr__(self, "server_name", self.server_name.lower())
        object.__setattr__(self, "handshake_target", target.lower())

    @property
    def handshake_host(self) -> str:
        return self.handshake_target.split(":", 1)[0]


def is_reality_key(value: object) -> TypeGuard[str]:
    """Check the canonical unpadded base64url form of a nonzero 32-byte native key."""
    return isinstance(value, str) and value != "A" * 43 and _KEY.fullmatch(value) is not None


@dataclass(frozen=True)
class RealityKeypair:
    private_key: str = field(repr=False)
    public_key: str

    def __post_init__(self) -> None:
        if (
            not is_reality_key(self.private_key)
            or not is_reality_key(self.public_key)
            or self.private_key == self.public_key
        ):
            raise ValueError("invalid REALITY keypair")


def _capture_keypair(binary_fd: int) -> bytes | None:
    with subprocess.Popen(
        [f"/proc/self/fd/{binary_fd}", "generate", "reality-keypair"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={},
        pass_fds=(binary_fd,),
    ) as proc:
        try:
            if proc.stdout is None:
                return None
            fd = proc.stdout.fileno()
            deadline = monotonic() + _KEYPAIR_TIMEOUT
            output = bytearray()
            while len(output) <= _KEYPAIR_LIMIT:
                remaining = deadline - monotonic()
                if remaining <= 0 or not select([fd], [], [], remaining)[0]:
                    return None
                chunk = os.read(fd, _KEYPAIR_LIMIT + 1 - len(output))
                if not chunk:
                    status = proc.wait(timeout=max(0.0, deadline - monotonic()))
                    return bytes(output) if status == 0 else None
                output.extend(chunk)
            return None
        finally:
            if proc.poll() is None:
                proc.kill()


def generate_keypair(binary_fd: int, expected_digest: str) -> RealityKeypair:
    """Hash and execute the same caller-held, protected read-only executable."""
    try:
        info = os.fstat(binary_fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o7022
            or info.st_nlink != 1
            or fcntl.fcntl(binary_fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY
        ):
            raise ValueError("unsafe executable descriptor")
        with os.fdopen(binary_fd, "rb", closefd=False) as stream:
            stream.seek(0)
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        output = _capture_keypair(binary_fd) if digest == expected_digest else None
    except (OSError, subprocess.SubprocessError, ValueError):
        output = None
    if output is not None:
        match = _KEYPAIR_OUTPUT.fullmatch(output.decode("ascii", errors="replace"))
        if match is not None:
            return RealityKeypair(*match.groups())
    raise ValueError("sing-box REALITY key generation failed")


def pinned_handshake_ip(value: str | IPv4Address) -> str:
    """Keep the verified handshake target a public IPv4 literal without resolving it."""
    if isinstance(value, (str, IPv4Address)):
        try:
            address = IPv4Address(value)
        except ValueError:
            pass
        else:
            if address.is_global and not (address.is_multicast or address.is_reserved):
                return str(address)
    raise ValueError("REALITY handshake address must be a public IPv4 literal")
