"""Exercise generated service configuration without a network or system service."""

import json
from uuid import UUID

import pytest

from lhm.core import singbox_profile, singbox_service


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
    log, listeners = singbox_service._configuration(data)
    assert log is None
    assert {(listener.table, listener.endpoint) for listener in listeners} == {
        ("tcp", b"0100007F:2711"),
        ("tcp", b"0100007F:2712"),
    }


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
        singbox_service._configuration(json.dumps(config).encode("utf-8"))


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
        singbox_service._configuration(data)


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
        singbox_service._configuration(data)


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
        singbox_service._configuration(data)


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
