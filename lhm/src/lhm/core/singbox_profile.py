"""Generate credentials and the fixed loopback sing-box service configuration."""

import json
import re
from secrets import token_hex
from uuid import UUID, uuid4

LOOPBACK = "127.0.0.1"
VLESS_PORT = 10001
TROJAN_PORT = 10002
_PORTS = {"vless": VLESS_PORT, "trojan": TROJAN_PORT}
_PATH = re.compile(r"/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")


def _fresh_uuid(*excluded: str) -> str:
    while (value := str(uuid4())) in excluded:
        continue
    return value


def generate_config() -> bytes:
    """Return a new config containing credentials; do not persist or display them here."""
    vless_id = _fresh_uuid()
    vless_path_id = _fresh_uuid(vless_id)
    trojan_path_id = _fresh_uuid(vless_id, vless_path_id)
    config = {
        "log": {"level": "info"},
        "inbounds": [
            {
                "type": "vless",
                "tag": "vless-ws",
                "listen": LOOPBACK,
                "listen_port": VLESS_PORT,
                "users": [{"uuid": vless_id}],
                "transport": {"type": "ws", "path": f"/{vless_path_id}"},
            },
            {
                "type": "trojan",
                "tag": "trojan-ws",
                "listen": LOOPBACK,
                "listen_port": TROJAN_PORT,
                "users": [{"password": token_hex(32)}],
                "transport": {"type": "ws", "path": f"/{trojan_path_id}"},
            },
        ],
        "outbounds": [{"type": "direct", "tag": "direct"}],
    }
    return (json.dumps(config, indent=2) + "\n").encode("utf-8")


def _canonical_uuid(value: str) -> str | None:
    try:
        return str(UUID(value))
    except ValueError:
        return None


def _credential_values(kind: str, users: object) -> set[str]:
    if not isinstance(users, list) or not users:
        raise ValueError("invalid WebSocket credentials")
    field = "uuid" if kind == "vless" else "password"
    allowed = {"name", "uuid", "flow"} if kind == "vless" else {"name", "password"}
    values: set[str] = set()
    for user in users:
        if (
            not isinstance(user, dict)
            or not user.keys() <= allowed
            or not all(isinstance(value, str) for value in user.values())
            or not isinstance(value := user.get(field), str)
            or not value.strip()
        ):
            raise ValueError("invalid WebSocket credentials")
        values.add(value)
        if kind == "vless":
            canonical = _canonical_uuid(value)
            if canonical is None:
                raise ValueError("invalid WebSocket credentials")
            values.add(canonical)
    return values


def _proxy_paths(inbounds: list[object]) -> dict[str, str]:
    paths: dict[str, str] = {}
    credentials: set[str] = set()
    for inbound in inbounds:
        if (
            not isinstance(inbound, dict)
            or not isinstance(kind := inbound.get("type"), str)
            or kind not in _PORTS
        ):
            continue
        port = inbound.get("listen_port")
        transport = inbound.get("transport")
        if (
            kind in paths
            or inbound.get("listen") != LOOPBACK
            or type(port) is not int
            or port != _PORTS[kind]
            or not inbound.keys() <= {"type", "tag", "listen", "listen_port", "users", "transport"}
            or not isinstance(inbound.get("tag", ""), str)
            or not isinstance(transport, dict)
            or transport.keys() != {"type", "path"}
            or transport["type"] != "ws"
            or not isinstance(path := transport["path"], str)
            or not _PATH.fullmatch(path)
        ):
            raise ValueError("invalid loopback WebSocket inbound")
        credentials.update(_credential_values(kind, inbound.get("users")))
        paths[kind] = path
    if len(set(paths.values())) != len(paths) or any(
        path in credentials or path[1:] in credentials for path in paths.values()
    ):
        raise ValueError("conflicting loopback WebSocket paths")
    return paths


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if (
            key in obj
            or key.lower() in {"include", "includes"}
            or (key.lower() == "inbounds" and key != "inbounds")
        ):
            raise ValueError("ambiguous WebSocket configuration")
        obj[key] = value
    return obj


def extract_paths(data: bytes) -> tuple[str, str]:
    """Return exact WS paths in VLESS, Trojan order without returning credentials."""
    try:
        config: object = json.loads(data.decode("utf-8"), object_pairs_hook=_pairs)
    except ValueError, RecursionError:
        config = None
    if not isinstance(config, dict):
        raise ValueError("invalid WebSocket configuration")
    if not isinstance(inbounds := config.get("inbounds"), list) or len(inbounds) != 2:
        raise ValueError("expected exactly two loopback WebSocket inbounds")
    paths = _proxy_paths(inbounds)
    if paths.keys() != _PORTS.keys():
        raise ValueError("expected exactly two loopback WebSocket inbounds")
    return paths["vless"], paths["trojan"]
