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

from lhm.core.mutations import mutation_mode
from lhm.core.runner import Runner
from lhm.modules import docker_policy, exposure


def _response(fake: FakeExec, command: str, text: str, *, code: int = 0, stderr: str = "") -> None:
    fake.responses.append((" ".join([*exposure._COMMAND, command]), code, text, stderr))


def _daemon(
    monkeypatch: pytest.MonkeyPatch,
    fake: FakeExec,
    *,
    service: str,
    unit_socket: str,
    service_substate: str = "running",
    socket_substate: str | None = "dead",
    pid: str = "123",
    invocation: str = "a" * 32,
    service_error: str = "",
    socket_error: str = "",
) -> Mock:
    path = Mock()
    path.lstat.return_value = Mock(st_mode=stat.S_IFSOCK, st_uid=0, st_dev=1, st_ino=2)
    monkeypatch.setattr(exposure, "_DOCKER_SOCKET", path)
    _response(
        fake,
        "systemctl show --property=LoadState,ActiveState,SubState,MainPID,InvocationID "
        "docker.service",
        f"LoadState=loaded\nActiveState={service}\nSubState={service_substate}\nMainPID={pid}\n"
        f"InvocationID={invocation}\n",
        code=1 if service_error else 0,
        stderr=service_error,
    )
    _response(
        fake,
        "systemctl show --property=LoadState,ActiveState,SubState docker.socket",
        f"LoadState=loaded\nActiveState={unit_socket}\n"
        + (f"SubState={socket_substate}\n" if socket_substate is not None else ""),
        code=1 if socket_error else 0,
        stderr=socket_error,
    )
    return path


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


def test_dual_stack_inventory_requires_supplemental_evidence_and_detects_drift(
    monkeypatch: pytest.MonkeyPatch, runner: Runner, fake_exec: FakeExec
) -> None:
    _daemon(monkeypatch, fake_exec, service="active", unit_socket="inactive")
    cid = "a" * 64
    responses = {
        "/info": {"FirewallBackend": {"Driver": "iptables"}},
        "/containers/json": [{"Id": cid}],
        f"/containers/{cid}/json": {
            "HostConfig": {"NetworkMode": "bridge"},
            "NetworkSettings": {
                "Ports": {
                    "443/tcp": [
                        {"HostIp": "192.0.2.10", "HostPort": "8443"},
                        {"HostIp": "[2001:0db8::10]", "HostPort": "8443"},
                    ]
                }
            },
        },
    }
    monkeypatch.setattr(
        exposure, "_docker_json", Mock(side_effect=lambda path, _: ("observed", responses[path]))
    )
    for tool in ("iptables", "ip6tables"):
        _response(fake_exec, f"{tool} -w 1 -t filter -S DOCKER-USER", "-N DOCKER-USER\n")
    _response(fake_exec, "nft list tables", "")
    snapshot = exposure.inventory(runner)
    rules = (
        docker_policy.Rule("eth0", "192.0.2.10", 8443, "tcp", ("198.51.100.0/24",)),
        docker_policy.Rule("eth0", "2001:db8::10", 8443, "tcp", ("2001:db8:1::/48",)),
    )
    before = json.dumps(snapshot)
    report = docker_policy.plan(rules, snapshot)
    assert json.dumps(snapshot) == before
    for rule in report["rules"]:
        assert rule["matched_publications"] == 1
        assert rule["blockers"] == [
            "bridge_publication_unverified",
            "forward_hook_unverified",
            "local_interface_ip_unverified",
            "nat_only_routing_unverified",
        ]
    snapshot["local_interfaces"] = {
        "status": "observed",
        "addresses": {"eth0": ["192.0.2.10", "2001:db8::10"]},
    }
    snapshot["firewall"]["docker_user_forward_hook"] = {"ipv4": "observed", "ipv6": "observed"}
    snapshot["docker"]["routing"] = "nat_only"
    container = snapshot["docker"]["containers"][0]
    container["networking"] = "bridge"
    assert docker_policy.plan(rules, snapshot)["status"] == "planned"
    host = container["ports"][1]["host"]
    assert host is not None
    host["port"] = 9443
    report = docker_policy.plan(rules, snapshot)
    assert report["rules"][0]["blockers"] == []
    assert report["rules"][1]["blockers"] == ["no_exact_publication"]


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


@pytest.mark.parametrize("substate", ["listening", "running"])
def test_active_service_with_active_socket_observes_docker(
    substate: str, monkeypatch: pytest.MonkeyPatch, runner: Runner, fake_exec: FakeExec
) -> None:
    _daemon(
        monkeypatch, fake_exec, service="active", unit_socket="active", socket_substate=substate
    )
    hostnet = "b" * 64
    responses = {
        "/info": {"FirewallBackend": {"Driver": "iptables"}},
        "/containers/json": [{"Id": hostnet}],
        f"/containers/{hostnet}/json": {
            "Name": "/host-app",
            "HostConfig": {"NetworkMode": "host"},
            "NetworkSettings": {"Ports": {}},
        },
    }
    monkeypatch.setattr(
        exposure, "_docker_json", Mock(side_effect=lambda path, _: ("observed", responses[path]))
    )

    docker = exposure.inventory(runner)["docker"]
    assert docker["status"] == "observed"
    assert docker["firewall_backend"] == "iptables"
    assert docker["containers"] == [{"name": "host-app", "networking": "host", "ports": []}]


@pytest.mark.parametrize(
    ("service", "service_substate", "pid", "socket_substate", "expected"),
    [
        ("inactive", "dead", "0", "listening", "absent"),
        ("activating", "start", "123", "listening", "unknown"),
        ("active", "exited", "123", "running", "unknown"),
        ("active", "running", "0", "running", "unknown"),
        ("active", "running", "4194304", "running", "unknown"),
        ("active", "running", "123", "unknown", "unknown"),
        ("active", "running", "123", None, "unknown"),
    ],
)
def test_socket_activation_is_not_triggered(
    service: str,
    service_substate: str,
    pid: str,
    socket_substate: str | None,
    expected: str,
    monkeypatch: pytest.MonkeyPatch,
    runner: Runner,
    fake_exec: FakeExec,
) -> None:
    _daemon(
        monkeypatch,
        fake_exec,
        service=service,
        service_substate=service_substate,
        pid=pid,
        unit_socket="active",
        socket_substate=socket_substate,
    )
    request = Mock(side_effect=AssertionError("must not connect"))
    monkeypatch.setattr(exposure, "_docker_json", request)

    assert exposure.inventory(runner)["docker"]["status"] == expected
    request.assert_not_called()


@pytest.mark.parametrize(
    ("service_error", "socket_error", "expected"),
    [
        ("LoadState=not-found", "", "unknown"),
        ("", "LoadState=not-found\nActiveState=inactive", "unknown"),
        ("", "Permission denied", "permission_denied"),
    ],
)
def test_systemctl_stderr_is_not_unit_state(
    service_error: str,
    socket_error: str,
    expected: str,
    monkeypatch: pytest.MonkeyPatch,
    runner: Runner,
    fake_exec: FakeExec,
) -> None:
    _daemon(
        monkeypatch,
        fake_exec,
        service="active",
        unit_socket="inactive",
        service_error=service_error,
        socket_error=socket_error,
    )
    request = Mock(side_effect=AssertionError("must not connect"))
    monkeypatch.setattr(exposure, "_docker_json", request)

    assert exposure.inventory(runner)["docker"]["status"] == expected
    request.assert_not_called()


@pytest.mark.parametrize(
    ("service_extra", "socket_extra", "socket_result", "expected"),
    [
        ("", "", "", "observed"),
        ("", "", "echo LoadState=not-found; echo ActiveState=inactive; exit 1", "observed"),
        ("", "", "echo LoadState=not-found >&2; echo ActiveState=inactive >&2; exit 1", "unknown"),
        ("", "", "echo 'Permission denied' >&2; exit 1", "permission_denied"),
        ("MainPID=0", "", "", "unknown"),
        ("SubState=running", "", "", "unknown"),
        ("", "ActiveState=activating", "", "unknown"),
        ("", "LoadState=loaded", "", "unknown"),
    ],
)
def test_systemctl_wrapper_unit_state(
    service_extra: str,
    socket_extra: str,
    socket_result: str,
    expected: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = Mock()
    path.lstat.return_value = Mock(st_mode=stat.S_IFSOCK, st_uid=0, st_dev=1, st_ino=2)
    monkeypatch.setattr(exposure, "_DOCKER_SOCKET", path)
    stub = tmp_path / "systemctl"
    stub.write_text(
        "#!/bin/bash\n"
        "if [[ $3 == docker.service ]]; then\n"
        f"  echo '{service_extra}'\n"
        "  echo 'LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=123'\n"
        f"  echo 'InvocationID={'a' * 32}'\n"
        "else\n"
        f"  {socket_result}\n"
        f"  echo '{socket_extra}'\n"
        "  echo 'LoadState=loaded\nActiveState=active\nSubState=listening'\n"
        "fi\n",
        encoding="utf-8",
    )
    stub.chmod(0o700)
    command = [f"PATH={tmp_path}" if arg.startswith("PATH=") else arg for arg in exposure._COMMAND]
    monkeypatch.setattr(exposure, "_COMMAND", command)

    assert exposure._docker_ready(Runner(), monotonic() + 3)[0] == expected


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


@pytest.mark.parametrize(
    "body",
    [
        b'{"Id":1,"Id":2}',
        b'[{"a":true,"\\u0061":false}]',
        b'{"x":NaN}',
        b"[Infinity]",
        b"[-Infinity]",
    ],
)
def test_engine_rejects_ambiguous_json(monkeypatch: pytest.MonkeyPatch, body: bytes) -> None:
    client = Mock()
    client.__enter__ = Mock(return_value=client)
    client.__exit__ = Mock(return_value=False)
    client.recv.side_effect = [b"HTTP/1.0 200 OK\r\n\r\n" + body, b""]
    monkeypatch.setattr(exposure.socket, "socket", Mock(return_value=client))
    assert exposure._docker_json("/info", monotonic() + 1) == ("unknown", None)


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
    client.recv.side_effect = [
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"2\r\n[]\r\n0\r\n\r\n",
        b"",
    ]
    assert exposure._docker_json("/info", monotonic() + 1) == ("observed", [])
    client.connect.side_effect = PermissionError(errno.EACCES, "sensitive detail")
    assert exposure._docker_json("/info", monotonic() + 1) == ("permission_denied", None)
    client.connect.side_effect = None
    client.recv.side_effect = None
    client.recv.return_value = b"x" * 16384
    assert exposure._docker_json("/info", monotonic() + 1) == ("unknown", None)


@pytest.mark.parametrize("after", [1, 2, 3, 4])
@pytest.mark.parametrize(
    "change", ["exit", "pid", "invocation", "dev", "ino", "unit", "gone", "denied", "error"]
)
def test_engine_drift_discards_everything(
    after: int, change: str, monkeypatch: pytest.MonkeyPatch, runner: Runner, fake_exec: FakeExec
) -> None:
    path = _daemon(monkeypatch, fake_exec, service="active", unit_socket="inactive")
    replies = [
        {"FirewallBackend": {"Driver": "iptables"}},
        [{"Id": "a" * 64}, {"Id": "b" * 64}],
        {"HostConfig": {"NetworkMode": "host"}},
        {"HostConfig": {"NetworkMode": "host"}},
    ]

    def get(url: str, deadline: float) -> tuple[str, object]:
        if request.call_count == after:
            if change in {"dev", "ino"}:
                setattr(path.lstat.return_value, f"st_{change}", 9)
            elif change == "gone":
                path.lstat.side_effect = FileNotFoundError
            elif change in {"error", "denied"}:
                return ("permission_denied" if change == "denied" else "unknown"), None
            else:
                fake_exec.responses.clear()
                _daemon(
                    monkeypatch,
                    fake_exec,
                    service="inactive" if change == "exit" else "active",
                    pid="456" if change == "pid" else "123",
                    invocation=("b" if change == "invocation" else "a") * 32,
                    unit_socket="active" if change == "unit" else "inactive",
                    socket_substate="running" if change == "unit" else "dead",
                )
        return "observed", replies[request.call_count - 1]

    request = Mock(side_effect=get)
    monkeypatch.setattr(exposure, "_docker_json", request)
    assert exposure._docker(runner) == {
        "status": "permission_denied" if change == "denied" else "unknown",
        "containers": [],
        "routing": "unknown",
        "firewall_backend": "unknown",
    }
    assert request.call_count == after


def test_engine_checks_each_connect_and_final_read(
    monkeypatch: pytest.MonkeyPatch, runner: Runner, fake_exec: FakeExec
) -> None:
    _daemon(
        monkeypatch, fake_exec, service="active", unit_socket="active", socket_substate="listening"
    )
    client = Mock()
    client.__enter__ = Mock(return_value=client)
    client.__exit__ = Mock(return_value=False)
    client.recv.side_effect = [b"HTTP/1.0 200 OK\r\n\r\n{}", b"", b"HTTP/1.0 200 OK\r\n\r\n[]", b""]

    def connect(address: str) -> None:
        assert len(fake_exec.calls) == client.connect.call_count * 2
        prefix, rc, out, err = fake_exec.responses[1]
        fake_exec.responses[1] = (prefix, rc, out.replace("listening", "running"), err)

    client.connect.side_effect = connect
    monkeypatch.setattr(exposure.socket, "socket", Mock(return_value=client))
    assert exposure._docker(runner)["status"] == "observed"
    assert client.connect.call_count == 2
    assert [cmd[-1] for cmd in fake_exec.calls] == ["docker.socket", "docker.service"] * 3
    assert all(0 < t < 3 for t in fake_exec.timeouts if t is not None)


def test_engine_deadline_includes_systemctl(
    monkeypatch: pytest.MonkeyPatch, runner: Runner, fake_exec: FakeExec
) -> None:
    _daemon(monkeypatch, fake_exec, service="active", unit_socket="inactive")
    monkeypatch.setattr(exposure, "monotonic", lambda: len(fake_exec.calls) * 2.0)
    request = Mock(side_effect=AssertionError("deadline expired"))
    monkeypatch.setattr(exposure, "_docker_json", request)
    assert exposure._docker(runner)["status"] == "unknown"
    assert fake_exec.timeouts == [3.0, 1.0]
    request.assert_not_called()


@pytest.mark.parametrize("invocation", ["", "0" * 32, "bad", "a" * 32 + "\nInvocationID=x"])
def test_untrusted_service_identity(
    invocation: str, monkeypatch: pytest.MonkeyPatch, runner: Runner, fake_exec: FakeExec
) -> None:
    _daemon(monkeypatch, fake_exec, service="active", unit_socket="inactive", invocation=invocation)
    assert exposure._docker(runner)["status"] == "unknown"


@pytest.mark.parametrize("code,expected", [(124, "unknown"), (127, "missing")])
def test_initial_systemctl_failure(
    code: int, expected: str, monkeypatch: pytest.MonkeyPatch, runner: Runner, fake_exec: FakeExec
) -> None:
    _daemon(monkeypatch, fake_exec, service="active", unit_socket="inactive")
    prefix, _, _, _ = fake_exec.responses[0]
    fake_exec.responses[0] = (prefix, code, "", "")
    assert exposure._docker(runner)["status"] == expected


def test_engine_final_check_denied(
    monkeypatch: pytest.MonkeyPatch, runner: Runner, fake_exec: FakeExec
) -> None:
    path = _daemon(monkeypatch, fake_exec, service="active", unit_socket="inactive")
    metadata = path.lstat.return_value
    path.lstat.side_effect = [metadata, metadata, PermissionError()]
    request = Mock(
        side_effect=[("observed", {"FirewallBackend": {"Driver": "iptables"}}), ("observed", [])]
    )
    monkeypatch.setattr(exposure, "_docker_json", request)
    docker = exposure._docker(runner)
    assert docker["status"] == "permission_denied"
    assert docker["firewall_backend"] == "unknown"
    assert request.call_count == 2


@pytest.mark.parametrize("outer", [True, False])
def test_dry_run_does_not_connect(monkeypatch: pytest.MonkeyPatch, outer: bool) -> None:
    ready = Mock(side_effect=AssertionError("must not check socket"))
    monkeypatch.setattr(exposure, "_docker_ready", ready)
    inspect = Mock(side_effect=AssertionError("must not read host files"))
    monkeypatch.setattr(exposure.caddy, "inspect", inspect)
    with mutation_mode(dry_run=outer):
        assert exposure.inventory(Runner(dry_run=not outer))["docker"]["status"] == "unknown"
    ready.assert_not_called()
