"""Generate and validate the fixed managed sing-box profiles."""

import json
import re
from dataclasses import dataclass, field
from ipaddress import IPv4Address
from secrets import token_hex
from uuid import UUID, uuid4

from lhm.core.singbox_reality import (
    HANDSHAKE_PORT,
    REALITY_PORT,
    RealityKeypair,
    RealitySettings,
    is_fqdn,
    is_reality_key,
    pinned_handshake_ip,
)

LOOPBACK = "127.0.0.1"
VLESS_PORT = 10001
TROJAN_PORT = 10002
REALITY_LISTEN = "0.0.0.0"
REALITY_TAG = "vless-reality"
REALITY_FLOW = "xtls-rprx-vision"
_PORTS = {"vless": VLESS_PORT, "trojan": TROJAN_PORT}
_PATH = re.compile(r"/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_SHORT_ID = re.compile(r"[0-9a-f]{8}")


@dataclass(frozen=True)
class RealityFields:
    """Client settings from the config, excluding the server's private key."""

    server_name: str
    handshake_ip: str
    uuid: str = field(repr=False)
    short_id: str = field(repr=False)
    flow: str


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


def _websocket_profile(inbounds: list[object]) -> tuple[dict[str, str], set[str]]:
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
    return paths, credentials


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


def _invalid_number(_: str) -> None:
    raise ValueError("invalid JSON number")


def _load_config(data: bytes) -> tuple[dict[str, object], list[object]]:
    try:
        config: object = json.loads(
            data.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_invalid_number
        )
    except (ValueError, RecursionError):
        config = None
    if not isinstance(config, dict):
        raise ValueError("invalid WebSocket configuration")
    if not isinstance(inbounds := config.get("inbounds"), list):
        raise ValueError("expected managed WebSocket or REALITY inbounds")
    return config, inbounds


def _parse_reality(
    inbound: dict[str, object], reserved: set[str], public_key: str | None
) -> RealityFields:
    users = inbound.get("users")
    tls = inbound.get("tls")
    if (
        inbound.keys() != {"type", "tag", "listen", "listen_port", "users", "tls"}
        or inbound["type"] != "vless"
        or inbound["listen"] != REALITY_LISTEN
        or type(inbound["listen_port"]) is not int
        or inbound["listen_port"] != REALITY_PORT
        or not isinstance(users, list)
        or len(users) != 1
        or not isinstance(user := users[0], dict)
        or user.keys() != {"uuid", "flow"}
        or not isinstance(uuid := user["uuid"], str)
        or not _PATH.fullmatch(f"/{uuid}")
        or user["flow"] != REALITY_FLOW
    ):
        raise ValueError("invalid managed REALITY inbound")
    if (
        not isinstance(tls, dict)
        or tls.keys() != {"enabled", "server_name", "reality"}
        or tls["enabled"] is not True
        or not is_fqdn(server_name := tls["server_name"])
        or not isinstance(reality := tls["reality"], dict)
        or reality.keys() != {"enabled", "handshake", "private_key", "short_id"}
        or reality["enabled"] is not True
        or not is_reality_key(private_key := reality["private_key"])
        or not isinstance(ids := reality["short_id"], list)
        or len(ids) != 1
        or not isinstance(short_id := ids[0], str)
        or short_id == "00000000"
        or not _SHORT_ID.fullmatch(short_id)
    ):
        raise ValueError("invalid managed REALITY TLS settings")
    handshake = reality["handshake"]
    if (
        not isinstance(handshake, dict)
        or handshake.keys() != {"server", "server_port"}
        or not isinstance(ip := handshake["server"], str)
        or type(handshake["server_port"]) is not int
        or handshake["server_port"] != HANDSHAKE_PORT
        or pinned_handshake_ip(ip) != ip
    ):
        raise ValueError("invalid managed REALITY handshake")
    if reserved.intersection((uuid, short_id, private_key)):
        raise ValueError("conflicting REALITY and WebSocket credentials")
    if public_key is not None and (
        not is_reality_key(public_key) or public_key == private_key or public_key in reserved
    ):
        raise ValueError("invalid managed REALITY public key")
    return RealityFields(server_name, ip, uuid, short_id, REALITY_FLOW)


def _parse_inbounds(
    inbounds: list[object], public_key: str | None = None
) -> tuple[dict[str, str], set[str], RealityFields | None]:
    ws: list[object] = []
    reality: dict[str, object] | None = None
    tags: set[str] = set()
    if len(inbounds) not in {2, 3}:
        raise ValueError("expected exactly two loopback WebSocket inbounds")
    for inbound in inbounds:
        tag = inbound.get("tag") if isinstance(inbound, dict) else None
        if isinstance(tag, str) and tag:
            if tag in tags:
                raise ValueError("conflicting WebSocket or REALITY inbound tags")
            tags.add(tag)
        if isinstance(inbound, dict) and tag == REALITY_TAG:
            reality = inbound
        else:
            ws.append(inbound)
    paths, credentials = _websocket_profile(ws)
    if len(ws) != 2 or paths.keys() != _PORTS.keys():
        raise ValueError("expected exactly two loopback WebSocket inbounds")
    credentials.update(
        canonical
        for value in tuple(credentials)
        if (canonical := _canonical_uuid(value)) is not None
    )
    for path in paths.values():
        credentials.update((path, path[1:]))
    return (
        paths,
        credentials,
        _parse_reality(reality, credentials, public_key) if reality is not None else None,
    )


def parse_proxy_inbounds(
    inbounds: list[object], *, managed: bool = True, public_key: str | None = None
) -> tuple[dict[str, str], RealityFields | None]:
    """Require the managed pair for profiles; plain services may use a WS subset."""
    if not managed:
        paths, _ = _websocket_profile(inbounds)
        return paths, None
    paths, _, reality = _parse_inbounds(inbounds, public_key)
    return paths, reality


def extract_paths(data: bytes) -> tuple[str, str]:
    """Return exact WS paths in VLESS, Trojan order without returning credentials."""
    paths, _ = parse_proxy_inbounds(_load_config(data)[1])
    return paths["vless"], paths["trojan"]


def extract_reality(data: bytes, *, public_key: str | None = None) -> RealityFields | None:
    """Validate the inbound profile; refuse a purported public key matching a secret."""
    return parse_proxy_inbounds(_load_config(data)[1], public_key=public_key)[1]


def add_reality(
    existing_config: bytes,
    settings: RealitySettings,
    verified_target_ip: str | IPv4Address,
    keypair: RealityKeypair,
) -> bytes:
    """Append exactly one REALITY inbound, preserving the two WebSocket inbounds."""
    config, inbounds = _load_config(existing_config)
    _, reserved, reality = _parse_inbounds(inbounds)
    if reality is not None:
        raise ValueError("managed REALITY inbound already exists")
    if reserved.intersection((keypair.private_key, keypair.public_key)):
        raise ValueError("conflicting REALITY and WebSocket credentials")
    server = pinned_handshake_ip(verified_target_ip)
    uuid = _fresh_uuid(*reserved)
    while (short_id := token_hex(4)) == "00000000" or short_id in reserved:
        continue
    inbounds.append(
        {
            "type": "vless",
            "tag": REALITY_TAG,
            "listen": REALITY_LISTEN,
            "listen_port": REALITY_PORT,
            "users": [{"uuid": uuid, "flow": REALITY_FLOW}],
            "tls": {
                "enabled": True,
                "server_name": settings.server_name,
                "reality": {
                    "enabled": True,
                    "handshake": {"server": server, "server_port": HANDSHAKE_PORT},
                    "private_key": keypair.private_key,
                    "short_id": [short_id],
                },
            },
        }
    )
    return (json.dumps(config, indent=2) + "\n").encode("utf-8")
