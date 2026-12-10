"""Pure OpenSSH public-key parsing and RFC 4251 / SEC 2 curve validation."""

import base64
import binascii
import re
import struct

KEY_TYPES = (
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
)
_MAX_KEY_LINE_BYTES = 16 * 1024
_KEY_WHITESPACE = " \t"

# SEC 2 NIST domain parameters: coordinate size, field prime, and coefficient b (a = -3).
_ECDSA_CURVES = {
    "nistp256": (
        32,
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    ),
    "nistp384": (
        48,
        (1 << 384) - (1 << 128) - (1 << 96) + (1 << 32) - 1,
        int(
            "B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC6"
            "56398D8A2ED19D2A85C8EDD3EC2AEF",
            16,
        ),
    ),
    "nistp521": (
        66,
        (1 << 521) - 1,
        int(
            "0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109"
            "E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00",
            16,
        ),
    ),
}


def _ecdsa_point_ok(curve: str, point: bytes) -> bool:
    size, p, b = _ECDSA_CURVES[curve]
    if len(point) != 2 * size + 1 or point[0] != 4:
        return False
    x = int.from_bytes(point[1 : 1 + size])
    y = int.from_bytes(point[1 + size :])
    # These curves have cofactor 1; any finite point on the curve is in the subgroup.
    return x < p and y < p and (y * y - x * x * x + 3 * x - b) % p == 0


def _key_blob_ok(key_type: str, blob: str) -> bool:
    """Parse the complete RFC 4251 length-prefixed OpenSSH public key."""
    if len(blob) > 8192:
        return False
    try:
        raw = base64.b64decode(blob, validate=True)
    except (binascii.Error, ValueError):
        return False
    offset = 0

    def field() -> bytes:
        nonlocal offset
        (size,) = struct.unpack_from(">I", raw, offset)
        offset += 4
        end = offset + size
        if end > len(raw):
            raise ValueError("truncated SSH string")
        value = raw[offset:end]
        offset = end
        return value

    def positive_mpint() -> int:
        value = field()
        if not value or value[0] & 0x80:
            raise ValueError("not a positive SSH integer")
        if value[0] == 0 and (len(value) == 1 or not value[1] & 0x80):
            raise ValueError("non-canonical SSH integer")
        return int.from_bytes(value)

    try:
        if field() != key_type.encode("ascii"):
            return False
        if key_type == "ssh-rsa":
            exponent, modulus = positive_mpint(), positive_mpint()
            if not (3 <= exponent < modulus and exponent % 2 and modulus % 2):
                return False
            if not 1024 <= modulus.bit_length() <= 16384:
                return False
        elif "ed25519" in key_type:
            key = field()
            if len(key) != 32 or not any(key):
                return False
        else:
            curve = key_type.removesuffix("@openssh.com").rsplit("-", 1)[-1]
            if field() != curve.encode("ascii"):
                return False
            if not _ecdsa_point_ok(curve, field()):
                return False
        if key_type.startswith("sk-"):
            application = field()
            if not application or b"\0" in application:
                return False
        return offset == len(raw)
    except (struct.error, ValueError):
        return False


def _strip_key_line(line: str) -> str:
    return line.removesuffix("\r").strip(_KEY_WHITESPACE)


def is_pubkey_line(line: str) -> bool:
    """Validate an OpenSSH ``type base64 [comment]`` record and its key blob."""
    stripped = _strip_key_line(line)
    if not stripped or stripped.startswith("#"):
        return False
    if any((ord(char) < 32 and char != "\t") or ord(char) == 127 for char in stripped):
        return False
    parts = re.split(r"[ \t]+", stripped, maxsplit=2)
    if len(parts) < 2 or parts[0] not in KEY_TYPES:
        return False
    return _key_blob_ok(parts[0], parts[1])


def parse_pubkey(text: str, *, error_cls: type[ValueError] = ValueError) -> str:
    for line in text.split("\n"):
        stripped = _strip_key_line(line)
        if not stripped or stripped.startswith("#"):
            continue
        if not is_pubkey_line(line):
            raise error_cls("refusing: --key does not look like an SSH public key")
        if len(stripped.encode("utf-8")) > _MAX_KEY_LINE_BYTES:
            raise error_cls("refusing: public key line exceeds the size limit")
        return stripped
    raise error_cls("refusing: --key contains no public key")
