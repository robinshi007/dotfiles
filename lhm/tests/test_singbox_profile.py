"""Exercise generated service configuration without a network or system service."""

import json
from copy import deepcopy
from uuid import UUID

import pytest

from lhm.core import singbox_authorization, singbox_profile, singbox_service
from lhm.core.singbox_reality import RealityKeypair, RealitySettings

_SETTINGS = RealitySettings("proxy.example:8443", "cover.example", "fallback.example:443")
_KEYPAIR = RealityKeypair("B" * 42 + "A", "C" * 42 + "A")
_PINNED = "1.1.1.1"


def test_generated_config_has_the_expected_loopback_websocket_endpoints() -> None:
    data = singbox_profile.generate_config()
    assert isinstance(data, bytes)
    config = json.loads(data)
    assert config["log"] == {"level": "info"}
    assert config["outbounds"] == [{"type": "direct", "tag": "direct"}]
    inbounds = config["inbounds"]
    if len(inbounds) != 2:
        pytest.fail("expected two inbounds")
    assert [
        (inbound["type"], inbound["listen"], inbound["listen_port"], inbound["transport"]["type"])
        for inbound in inbounds
    ] == [
        ("vless", "127.0.0.1", 10001, "ws"),
        ("trojan", "127.0.0.1", 10002, "ws"),
    ]
    assert all("tls" not in inbound for inbound in inbounds)
    expected_paths = (inbounds[0]["transport"]["path"], inbounds[1]["transport"]["path"])
    assert singbox_profile.extract_paths(data) == expected_paths
    config["inbounds"].reverse()
    assert singbox_profile.extract_paths(json.dumps(config).encode()) == expected_paths
    log, listeners = singbox_authorization.configuration(data)
    assert log is None
    assert {(listener.table, listener.endpoint) for listener in listeners} == {
        ("tcp", b"0100007F:2711"),
        ("tcp", b"0100007F:2712"),
    }


def test_plain_service_accepts_a_ws_subset_but_managed_profiles_require_both() -> None:
    vless = json.loads(singbox_profile.generate_config())["inbounds"][0]
    data = json.dumps({"inbounds": [vless]}).encode()
    _, listeners = singbox_authorization.configuration(data)
    assert len(listeners) == 1
    with pytest.raises(ValueError, match="exactly two"):
        singbox_profile.extract_paths(data)


def test_generated_credentials_are_fresh_and_have_the_required_format() -> None:
    vless, trojan = json.loads(singbox_profile.generate_config())["inbounds"]
    other_vless, other_trojan = json.loads(singbox_profile.generate_config())["inbounds"]
    uuid = UUID(vless["users"][0]["uuid"])
    password = bytes.fromhex(trojan["users"][0]["password"])
    if uuid.version != 4 or uuid == UUID(other_vless["users"][0]["uuid"]):
        pytest.fail("expected a fresh UUIDv4")
    if len(password) != 32 or password == bytes.fromhex(other_trojan["users"][0]["password"]):
        pytest.fail("expected a fresh 32-byte Trojan password")


def test_generated_paths_are_canonical_fresh_and_distinct_from_the_vless_uuid() -> None:
    data = singbox_profile.generate_config()
    other = singbox_profile.generate_config()
    ids: set[str] = set()
    for blob in (data, other):
        ids.add(json.loads(blob)["inbounds"][0]["users"][0]["uuid"])
        for path in singbox_profile.extract_paths(blob):
            value = UUID(path[1:])
            assert value.version == 4
            assert path == f"/{value}"
            ids.add(str(value))
    assert len(ids) == 6


def test_generation_resamples_uuid_collisions(monkeypatch: pytest.MonkeyPatch) -> None:
    credential = UUID("12345678-1234-4234-8234-123456789abc")
    first = UUID("23456789-1234-4234-8234-123456789abc")
    second = UUID("3456789a-1234-4234-8234-123456789abc")
    uuids = iter((credential, credential, first, first, credential, second))
    monkeypatch.setattr(singbox_profile, "uuid4", lambda: next(uuids))
    assert singbox_profile.extract_paths(singbox_profile.generate_config()) == (
        f"/{first}",
        f"/{second}",
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"listen": "0.0.0.0"},
        {"listen_port": 10002},
        {"transport": {"type": "ws", "path": "/different"}},
        {"transport": {"type": "http", "path": "/vless-ws"}},
        {"network": "udp"},
        {"tag": []},
        {"tls": {"enabled": True}},
    ],
)
def test_listener_proof_rejects_proxy_inbounds_outside_the_fixed_shape(
    changes: dict[str, object],
) -> None:
    config = json.loads(singbox_profile.generate_config())
    config["inbounds"][0].update(changes)
    with pytest.raises(ValueError, match="WebSocket"):
        singbox_profile.extract_paths(json.dumps(config).encode())
    with pytest.raises(singbox_service.ServiceError, match="listener proof"):
        singbox_authorization.configuration(json.dumps(config).encode("utf-8"))


@pytest.mark.parametrize(
    "path",
    [
        "/vless-ws",
        "/trojan-ws",
        "/12345678-1234-1234-8234-123456789abc",
        "/12345678-1234-4234-7234-123456789abc",
        "/12345678-1234-4234-8234-123456789ABC",
        "/12345678-1234-4234-8234-123456789abc/extra",
        "/12345678-1234-4234-8234-123456789abc?query",
        "/%31%32345678-1234-4234-8234-123456789abc",
    ],
)
def test_noncanonical_paths_are_rejected(path: str) -> None:
    config = json.loads(singbox_profile.generate_config())
    config["inbounds"][1]["transport"]["path"] = path
    data = json.dumps(config).encode()
    with pytest.raises(ValueError, match="WebSocket"):
        singbox_profile.extract_paths(data)
    with pytest.raises(singbox_service.ServiceError, match="listener proof"):
        singbox_authorization.configuration(data)


@pytest.mark.parametrize("duplicate_credential", [False, True])
def test_paths_conflicting_with_each_other_or_a_credential_are_rejected(
    duplicate_credential: bool,
) -> None:
    config = json.loads(singbox_profile.generate_config())
    vless, trojan = config["inbounds"]
    trojan["transport"]["path"] = (
        f"/{vless['users'][0]['uuid']}" if duplicate_credential else vless["transport"]["path"]
    )
    data = json.dumps(config).encode()
    with pytest.raises(ValueError, match="WebSocket") as exc:
        singbox_profile.extract_paths(data)
    credentials = (vless["users"][0]["uuid"], trojan["users"][0]["password"])
    if any(credential in str(exc.value) for credential in credentials):
        pytest.fail("route extraction disclosed an authentication credential")
    with pytest.raises(singbox_service.ServiceError, match="listener proof"):
        singbox_authorization.configuration(data)


@pytest.mark.parametrize("path_index", [0, 1])
@pytest.mark.parametrize("credential_index, field", [(0, "uuid"), (1, "password")])
@pytest.mark.parametrize("slash", [False, True])
def test_paths_never_expose_either_credential(
    path_index: int, credential_index: int, field: str, slash: bool
) -> None:
    config = json.loads(singbox_profile.generate_config())
    inbounds = config["inbounds"]
    path = inbounds[path_index]["transport"]["path"]
    inbounds[credential_index]["users"][0][field] = path if slash else path[1:]
    data = json.dumps(config).encode()
    with pytest.raises(ValueError, match="WebSocket") as exc:
        singbox_profile.extract_paths(data)
    if path[1:] in str(exc.value) or exc.value.__context__ is not None:
        pytest.fail("route extraction disclosed an authentication credential")
    with pytest.raises(singbox_service.ServiceError, match="listener proof"):
        singbox_authorization.configuration(data)


@pytest.mark.parametrize("index, field", [(0, "uuid"), (1, "password")])
@pytest.mark.parametrize("bad_users", [None, [], [{}], [{"name": "bad"}], [None]])
def test_extractor_requires_well_formed_credential_entries(
    index: int, field: str, bad_users: object
) -> None:
    config = json.loads(singbox_profile.generate_config())
    config["inbounds"][index]["users"] = bad_users
    with pytest.raises(ValueError, match="invalid WebSocket credentials"):
        singbox_profile.extract_paths(json.dumps(config).encode())
    config["inbounds"][index]["users"] = [{field: " "}]
    with pytest.raises(ValueError, match="invalid WebSocket credentials"):
        singbox_profile.extract_paths(json.dumps(config).encode())


@pytest.mark.parametrize("key", ["inbounds", "InBounds"])
def test_extractor_rejects_ambiguous_inbounds(key: str) -> None:
    generated = singbox_profile.generate_config()
    data = f'{{"{key}":[],'.encode() + generated[1:]
    with pytest.raises(ValueError, match="WebSocket configuration"):
        singbox_profile.extract_paths(data)


def test_add_reality_preserves_ws_and_uses_only_the_pinned_address() -> None:
    before = singbox_profile.generate_config()
    assert singbox_profile.extract_reality(before) is None
    after = singbox_profile.add_reality(before, _SETTINGS, _PINNED, _KEYPAIR)
    config = json.loads(after)
    reality = config["inbounds"].pop()
    assert config == json.loads(before)
    assert singbox_profile.extract_paths(after) == singbox_profile.extract_paths(before)
    parsed = singbox_profile.extract_reality(after, public_key=_KEYPAIR.public_key)
    assert parsed is not None
    assert (parsed.server_name, parsed.handshake_ip, parsed.flow) == (
        _SETTINGS.server_name,
        _PINNED,
        "xtls-rprx-vision",
    )
    assert UUID(parsed.uuid).version == 4
    assert len(bytes.fromhex(parsed.short_id)) == 4
    assert reality == {
        "type": "vless",
        "tag": "vless-reality",
        "listen": "0.0.0.0",
        "listen_port": 8443,
        "users": [{"uuid": parsed.uuid, "flow": "xtls-rprx-vision"}],
        "tls": {
            "enabled": True,
            "server_name": _SETTINGS.server_name,
            "reality": {
                "enabled": True,
                "handshake": {"server": _PINNED, "server_port": 443},
                "private_key": _KEYPAIR.private_key,
                "short_id": [parsed.short_id],
            },
        },
    }
    if any(value.encode() in after for value in (_SETTINGS.endpoint, _SETTINGS.handshake_target)):
        pytest.fail("expected a pinned literal without receipt metadata in the config")
    if _KEYPAIR.public_key.encode() in after or _KEYPAIR.private_key in repr(parsed):
        pytest.fail("unexpected key material in config metadata or parsed client fields")
    with pytest.raises(ValueError, match="already exists"):
        singbox_profile.add_reality(after, _SETTINGS, _PINNED, _KEYPAIR)
    with pytest.raises(ValueError, match="public key"):
        singbox_profile.extract_reality(after, public_key=_KEYPAIR.private_key)


def test_reality_credential_generation_resamples_collisions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = json.loads(singbox_profile.generate_config())
    vless, trojan = config["inbounds"]
    trojan["users"][0]["password"] = "abcdabcd"
    fresh_uuid = UUID("01234567-1234-4234-8234-123456789abc")
    uuid_values = iter(
        (
            UUID(vless["users"][0]["uuid"]),
            UUID(vless["transport"]["path"][1:]),
            UUID(trojan["transport"]["path"][1:]),
            fresh_uuid,
        )
    )
    short_ids = iter(("00000000", "abcdabcd", "01020304"))
    monkeypatch.setattr(singbox_profile, "uuid4", lambda: next(uuid_values))
    monkeypatch.setattr(singbox_profile, "token_hex", lambda _: next(short_ids))
    after = singbox_profile.add_reality(json.dumps(config).encode(), _SETTINGS, _PINNED, _KEYPAIR)
    parsed = singbox_profile.extract_reality(after)
    assert parsed is not None
    assert (parsed.uuid, parsed.short_id) == (str(fresh_uuid), "01020304")


@pytest.mark.parametrize(
    "scenario",
    [
        "extra",
        "duplicate_tag",
        "unknown_tag",
        "different_listener",
        "port_collision",
        "websocket",
        "wrong_flow",
        "uuid_collision",
        "path_collision",
        "short_id_collision",
        "unsafe_short_id",
        "invalid_private_key",
        "private_key_collision",
        "disabled_tls",
        "bad_handshake_port",
        "unsafe_handshake_target",
    ],
)
def test_whole_profile_parser_rejects_extra_malformed_and_colliding_inbounds(scenario: str) -> None:
    data = singbox_profile.add_reality(
        singbox_profile.generate_config(), _SETTINGS, _PINNED, _KEYPAIR
    )
    config = json.loads(data)
    vless, trojan, inbound = config["inbounds"]
    user = inbound["users"][0]
    tls = inbound["tls"]
    reality = tls["reality"]
    match scenario:
        case "extra":
            config["inbounds"].append({"type": "socks"})
        case "duplicate_tag":
            config["inbounds"][1] = deepcopy(inbound)
        case "unknown_tag":
            inbound["tag"] = "proxy"
        case "different_listener":
            inbound["listen"] = "::"
        case "port_collision":
            inbound["listen_port"] = vless["listen_port"]
        case "websocket":
            inbound["transport"] = vless["transport"]
        case "wrong_flow":
            user["flow"] = ""
        case "uuid_collision":
            user["uuid"] = vless["users"][0]["uuid"]
        case "path_collision":
            user["uuid"] = trojan["transport"]["path"][1:]
        case "short_id_collision":
            trojan["users"][0]["password"] = reality["short_id"][0]
        case "unsafe_short_id":
            reality["short_id"] = ["00000000"]
        case "invalid_private_key":
            reality["private_key"] += "="
        case "private_key_collision":
            trojan["users"][0]["password"] = reality["private_key"]
        case "disabled_tls":
            tls["enabled"] = 1
        case "bad_handshake_port":
            reality["handshake"]["server_port"] = 8443
        case "unsafe_handshake_target":
            reality["handshake"]["server"] = "127.0.0.1"
    for parse in (singbox_profile.extract_paths, singbox_profile.extract_reality):
        with pytest.raises(ValueError) as exc:
            parse(json.dumps(config).encode())
        if _KEYPAIR.private_key in str(exc.value) or exc.value.__context__ is not None:
            pytest.fail("profile parser disclosed the REALITY private key")


def test_ws_only_profile_rejects_an_unrelated_third_inbound() -> None:
    config = json.loads(singbox_profile.generate_config())
    config["inbounds"].append({"type": "socks", "listen": "127.0.0.1", "listen_port": 1080})
    with pytest.raises(ValueError, match="WebSocket"):
        singbox_profile.extract_paths(json.dumps(config).encode())
