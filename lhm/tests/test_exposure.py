"""Read-only exposure evidence with fake commands and Engine responses."""

import errno
import json
import socket
import stat
from pathlib import Path
from time import monotonic
from unittest.mock import Mock

import pytest
from conftest import FakeExec

from lhm.core.runner import Runner
from lhm.modules import exposure


def _response(fake: FakeExec, command: str, text: str, *, code: int = 0, stderr: str = "") -> None:
    fake.responses.append((" ".join([*exposure._COMMAND, command]), code, text, stderr))


def _daemon(
    monkeypatch: pytest.MonkeyPatch, fake: FakeExec, *, service: str, unit_socket: str
) -> None:
    path = Mock()
    path.lstat.return_value = Mock(st_mode=stat.S_IFSOCK, st_uid=0)
    monkeypatch.setattr(exposure, "_DOCKER_SOCKET", path)
    _response(
        fake,
        "systemctl show --property=LoadState,ActiveState,MainPID docker.service",
        f"LoadState=loaded\nActiveState={service}\nMainPID=123\n",
    )
    _response(
        fake,
        "systemctl show --property=LoadState,ActiveState docker.socket",
        f"LoadState=loaded\nActiveState={unit_socket}\n",
    )


@pytest.fixture(autouse=True)
def _no_real_services(monkeypatch: pytest.MonkeyPatch) -> None:
    path = Mock()
    path.lstat.side_effect = FileNotFoundError
    monkeypatch.setattr(exposure, "_DOCKER_SOCKET", path)
    monkeypatch.setattr(exposure.caddy, "inspect", Mock(return_value={"managed": False}))
    monkeypatch.setattr(exposure.socket, "socket", Mock(side_effect=AssertionError("real socket")))


def test_listener_scope_and_caddy_are_not_public_proof(
    monkeypatch: pytest.MonkeyPatch, runner: Runner, fake_exec: FakeExec
) -> None:
    inspect = Mock(
        return_value={
            "managed": True,
            "site": "example.test",
            "upstream": "127.0.0.1:8080",
            "active": True,
        }
    )
    monkeypatch.setattr(exposure.caddy, "inspect", inspect)
    _response(
        fake_exec,
        "ss -H -O -tulpn -4",
        'tcp LISTEN 0 256 0.0.0.0:443 0.0.0.0:* users:(("caddy",pid=21,fd=4))\n'
        "tcp LISTEN 0 256 127.0.0.1:8080 0.0.0.0:*\n"
        "udp UNCONN 0 0 192.0.2.7:123 0.0.0.0:*\n"
        "tcp LISTEN 0 256 127.0.0.1:65536 0.0.0.0:*\n"
        "tcp LISTEN 0 256 127.0.0.1:² 0.0.0.0:*\n"
        "tcp LISTEN 0 256 invalid:21 0.0.0.0:*\n",
    )
    _response(
        fake_exec,
        "ss -H -O -tulpn -6",
        "udp UNCONN 0 0 [fe80::1%eth0]:123 [::]:*\n"
        "tcp LISTEN 0 256 [::ffff:127.0.0.1]:8080 [::]:*\n"
        'udp UNCONN 0 0 *:443 *:* users:(("caddy",pid=21,fd=9))\n',
    )

    result = exposure.inventory(runner)

    assert result["listeners_status"] == "unknown"  # Malformed rows are not reported.
    assert [
        (row["proto"], row["port"], row["address"], row["family"], row["scope"])
        for row in result["listeners"]
    ] == [
        ("tcp", 443, "0.0.0.0", "ipv4", "wildcard"),
        ("tcp", 8080, "127.0.0.1", "ipv4", "loopback"),
        ("udp", 123, "192.0.2.7", "ipv4", "non_loopback"),
        ("udp", 123, "[fe80::1%eth0]", "ipv6", "link_local"),
        ("tcp", 8080, "[::ffff:127.0.0.1]", "ipv6", "loopback"),
        ("udp", 443, "*", "ipv6", "wildcard"),
    ]
    assert result["listeners"][1]["process_status"] == "unknown"
    assert result["listeners"][1]["process"] is None
    assert result["caddy"]["upstream"] == "127.0.0.1:8080"
    assert result["caddy"]["process_listeners"] == [result["listeners"][0], result["listeners"][5]]
    assert result["internet_reachability"] == "unknown"
    inspect.assert_called_once_with(runner, probe_package=False)
    assert all(timeout == 3 for timeout in fake_exec.timeouts)


@pytest.mark.parametrize(
    ("exit_codes", "error", "expected"),
    [
        ((0, 0), "", "observed"),
        ((0, 1), "", "unknown"),
        ((1, 1), "", "unknown"),
        ((1, 1), "Permission denied", "permission_denied"),
        ((127, 127), "", "missing"),
    ],
)
def test_empty_ss_output_distinguishes_success_from_failure(
    exit_codes: tuple[int, int], error: str, expected: str, runner: Runner, fake_exec: FakeExec
) -> None:
    for flag, code in zip(("-4", "-6"), exit_codes, strict=True):
        _response(fake_exec, f"ss -H -O -tulpn {flag}", "", code=code, stderr=error)

    inventory = exposure.inventory(runner)

    assert inventory["listeners"] == []
    assert inventory["listeners_status"] == expected
    assert [call[len(exposure._COMMAND) :] for call in fake_exec.calls if "ss" in call] == [
        ["ss", "-H", "-O", "-tulpn", "-4"],
        ["ss", "-H", "-O", "-tulpn", "-6"],
    ]


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("v1.48", "unknown"),
        ("v1.49-iptables", "iptables"),
        ("v1.49-iptables-with-firewalld", "iptables"),
        ("v1.52-nftables", "nftables"),
    ],
)
def test_engine_info_backend_from_upstream_shape(
    case: str, expected: str, monkeypatch: pytest.MonkeyPatch, runner: Runner, fake_exec: FakeExec
) -> None:
    fixture = Path(__file__).parent / "fixtures" / "docker-engine-info-api.json"
    responses = {
        "/info": json.loads(fixture.read_text(encoding="utf-8"))["cases"][case]["response"],
        "/containers/json": [],
    }
    _daemon(monkeypatch, fake_exec, service="active", unit_socket="inactive")
    monkeypatch.setattr(
        exposure, "_docker_json", Mock(side_effect=lambda path, _: ("observed", responses[path]))
    )

    assert exposure.inventory(runner)["docker"]["firewall_backend"] == expected


@pytest.mark.parametrize(
    "backend",
    [
        None,
        "nftables",
        "iptables",
        [],
        {},
        {"Driver": ["iptables"]},
        {"driver": "nftables"},
        {"Driver": "iptables-nft"},
        {"Driver": "iptables+unknown"},
        {"Driver": "nftables", "Info": "not a list"},
        {"Driver": "nftables", "Info": [["ReloadedAt", 0]]},
    ],
)
def test_rejects_malformed_or_unknown_engine_backend(backend: object) -> None:
    assert exposure._firewall_backend({"FirewallBackend": backend}) == "unknown"


def test_docker_host_bindings_expose_only_and_routed(
    monkeypatch: pytest.MonkeyPatch, runner: Runner, fake_exec: FakeExec
) -> None:
    _daemon(monkeypatch, fake_exec, service="active", unit_socket="inactive")
    published, hostnet = "a" * 64, "b" * 64
    responses = {
        "/info": {"HTTPProxy": "secret"},
        "/containers/json": [{"Id": published}, {"Id": hostnet}],
        f"/containers/{published}/json": {
            "Name": "/backend",
            "Config": {"Env": ["TOKEN=secret"]},
            "HostConfig": {"NetworkMode": "bridge"},
            "NetworkSettings": {
                "Ports": {
                    "80/tcp": [
                        {"HostIp": "127.0.0.1", "HostPort": "8080"},
                        {"HostIp": "::", "HostPort": ""},
                    ],
                    "53/udp": [{"HostIp": "::", "HostPort": "5300"}],
                    "90/tcp": None,
                }
            },
        },
        f"/containers/{hostnet}/json": {
            "Name": "/host-app",
            "HostConfig": {"NetworkMode": "host"},
            "NetworkSettings": {"Ports": {}},
        },
    }
    request = Mock(side_effect=lambda path, deadline: ("observed", responses[path]))
    monkeypatch.setattr(exposure, "_docker_json", request)
    monkeypatch.setattr(
        exposure.caddy,
        "inspect",
        Mock(return_value={"managed": True, "upstream": "127.0.0.1:8080"}),
    )
    result = exposure.inventory(runner)

    docker = result["docker"]
    assert docker["status"] == "observed"
    assert docker["firewall_backend"] == "unknown"
    assert docker["routing"] == "unknown"
    assert docker["containers"] == [
        {
            "name": "backend",
            "networking": "other",
            "ports": [
                {
                    "container_port": 80,
                    "proto": "tcp",
                    "kind": "published",
                    "host": {
                        "address": "127.0.0.1",
                        "family": "ipv4",
                        "scope": "loopback",
                        "proto": "tcp",
                        "port": 8080,
                    },
                },
                {"container_port": 80, "proto": "tcp", "kind": "routing_unknown", "host": None},
                {
                    "container_port": 53,
                    "proto": "udp",
                    "kind": "published",
                    "host": {
                        "address": "::",
                        "family": "ipv6",
                        "scope": "wildcard",
                        "proto": "udp",
                        "port": 5300,
                    },
                },
                {"container_port": 90, "proto": "tcp", "kind": "exposed_only", "host": None},
            ],
        },
        {"name": "host-app", "networking": "host", "ports": []},
    ]
    assert "secret" not in repr(result)
    assert "secret" not in repr(runner.history)
    assert result["caddy"]["upstream_publications"] == [
        {"container": "backend", **docker["containers"][0]["ports"][0]}
    ]
    assert len({call.args[1] for call in request.call_args_list}) == 1


@pytest.mark.parametrize(
    ("service", "unit_socket", "expected"),
    [
        ("inactive", "active", "absent"),
        ("activating", "active", "unknown"),
        ("active", "active", "unknown"),
    ],
)
def test_socket_activation_is_not_triggered(
    service: str,
    unit_socket: str,
    expected: str,
    monkeypatch: pytest.MonkeyPatch,
    runner: Runner,
    fake_exec: FakeExec,
) -> None:
    _daemon(monkeypatch, fake_exec, service=service, unit_socket=unit_socket)
    request = Mock(side_effect=AssertionError("must not connect"))
    monkeypatch.setattr(exposure, "_docker_json", request)

    assert exposure.inventory(runner)["docker"]["status"] == expected
    request.assert_not_called()


def test_firewall_objects_do_not_identify_daemon_backend(
    runner: Runner, fake_exec: FakeExec
) -> None:
    _response(fake_exec, "iptables -w 1 -t filter -S DOCKER-USER", "-N DOCKER-USER\n")
    _response(
        fake_exec,
        "ip6tables -w 1 -t filter -S DOCKER-USER",
        "",
        code=4,
        stderr="Could not fetch rule set generation id: Permission denied\n",
    )
    _response(fake_exec, "nft list tables", "table ip docker-bridges\ntable ip6 filter\n")

    result = exposure.inventory(runner)

    assert result["firewall"] == {
        "docker_user": {"ipv4": "observed", "ipv6": "permission_denied"},
        "nft_docker_bridges": {"ipv4": "observed", "ipv6": "absent"},
    }
    assert result["docker"]["status"] == "absent"
    assert result["docker"]["firewall_backend"] == "unknown"


def test_missing_firewall_tool_differs_from_observed_absence(
    runner: Runner, fake_exec: FakeExec
) -> None:
    _response(fake_exec, "iptables -w 1 -t filter -S DOCKER-USER", "", code=127)
    _response(
        fake_exec,
        "ip6tables -w 1 -t filter -S DOCKER-USER",
        "ip6tables: No chain/target/match by that name.\n",
        code=1,
    )
    _response(fake_exec, "nft list tables", "", code=127)

    assert exposure.inventory(runner)["firewall"] == {
        "docker_user": {"ipv4": "missing", "ipv6": "absent"},
        "nft_docker_bridges": {"ipv4": "missing", "ipv6": "missing"},
    }


def test_engine_connection_uses_fixed_unix_socket_and_bounds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(exposure, "_DOCKER_SOCKET", "/run/docker.sock")
    monkeypatch.setenv("DOCKER_HOST", "tcp://other.example:2375")
    monkeypatch.setenv("DOCKER_CONTEXT", "other-host")
    client = Mock()
    client.__enter__ = Mock(return_value=client)
    client.__exit__ = Mock(return_value=False)
    client.recv.side_effect = [b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}", b""]
    create = Mock(return_value=client)
    monkeypatch.setattr(exposure.socket, "socket", create)

    assert exposure._docker_json("/info", monotonic() + 1) == ("observed", {})
    create.assert_called_once_with(socket.AF_UNIX, socket.SOCK_STREAM)
    client.connect.assert_called_once_with("/run/docker.sock")
    client.sendall.assert_called_once_with(b"GET /info HTTP/1.0\r\nHost: localhost\r\n\r\n")
    assert all(0 < call.args[0] <= 1 for call in client.settimeout.call_args_list)
    client.connect.side_effect = PermissionError(errno.EACCES, "sensitive detail")
    assert exposure._docker_json("/info", monotonic() + 1) == ("permission_denied", None)
    client.connect.side_effect = None
    client.recv.side_effect = None
    client.recv.return_value = b"x" * 16384
    assert exposure._docker_json("/info", monotonic() + 1) == ("unknown", None)


def test_dry_run_does_not_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    ready = Mock(side_effect=AssertionError("must not check socket"))
    monkeypatch.setattr(exposure, "_docker_ready", ready)
    assert exposure.inventory(Runner(dry_run=True))["docker"]["status"] == "unknown"
    ready.assert_not_called()
