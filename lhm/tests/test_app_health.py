import ipaddress
import json
import os
import socket
import subprocess
from dataclasses import replace
from pathlib import Path
from threading import Thread
from unittest.mock import MagicMock

import pytest

from lhm.core import app_health
from lhm.core.app_health import HealthError, ProbeConfig, ProbeResult, ProcessIdentity, load_probe
from lhm.core.mutations import mutation_mode
from lhm.core.runner import Runner

STEM = "example"
CONFIG = ProbeConfig(STEM, 8080, "/healthz", "ok\n")
OLD = ProcessIdentity("1" * 32, 123, 10, 123, (1001,) * 4, (1002,) * 4, (1003, 1004))
NEW = replace(OLD, invocation_id="2" * 32, pid=456, pgrp=456, start_ticks=20)
VALID_JSON = b'{"port":8080,"path":"/healthz","expected_body":"ok\\n"}'


def _expected(process: ProcessIdentity) -> tuple[int, str]:
    return process.pid, process.invocation_id


@pytest.fixture
def probe_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(app_health, "_ROOT_UID", os.geteuid())
    monkeypatch.setattr(
        app_health, "_open_root", lambda: os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    )
    path = tmp_path / f"etc/lhm/app-service/{STEM}.probe"
    path.parent.mkdir(parents=True)
    for directory in (path.parent, path.parent.parent, tmp_path / "etc"):
        directory.chmod(0o755)
    path.write_bytes(VALID_JSON)
    path.chmod(0o644)
    return path


def test_config_only_does_not_contact_service(
    probe_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(socket, "socket", lambda *args: pytest.fail("unexpected socket"))
    with mutation_mode(dry_run=True):
        assert load_probe(STEM) == CONFIG
        with pytest.raises(HealthError, match="requires apply"):
            app_health.probe(Runner(), CONFIG, expected_process=_expected(OLD))
    assert "healthz" not in repr(CONFIG)


def test_probe_rejects_a_byte_identical_replacement(
    probe_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = load_probe(STEM)
    duplicate = probe_path.with_suffix(".copy")
    duplicate.write_bytes(probe_path.read_bytes())
    duplicate.chmod(0o644)
    duplicate.replace(probe_path)
    assert load_probe(STEM).evidence != config.evidence
    monkeypatch.setattr(socket, "socket", lambda *args: pytest.fail("unexpected socket"))
    with pytest.raises(HealthError, match="configuration changed"):
        app_health.probe(Runner(), config, expected_process=_expected(OLD))


@pytest.mark.parametrize(
    "contents",
    [
        b"{}",
        VALID_JSON[:-1] + b',"port":8080}',
        VALID_JSON[:-1] + b',"command":"false"}',
        VALID_JSON[:-1] + b',"authorization":"redacted"}',
        VALID_JSON.replace(b"8080", b"true"),
        VALID_JSON.replace(b"8080", b"65536"),
        VALID_JSON.replace(b"/healthz", b"https://127.0.0.1/healthz"),
        VALID_JSON.replace(b"/healthz", b"//other/healthz"),
        VALID_JSON.replace(b"/healthz", b"/healthz?q=1"),
        VALID_JSON.replace(b"/healthz", b"/a/../healthz"),
        VALID_JSON.replace(b"/healthz", b"/%68ealthz"),
        VALID_JSON.replace(b"/healthz", b"/healthz\\r\\n"),
        VALID_JSON.replace(b"ok\\n", b"x" * 513),
        VALID_JSON + b" " * 4096,
        b"[" * 2040 + b"]" * 2040,
    ],
)
def test_rejects_invalid_config(probe_path: Path, contents: bytes) -> None:
    probe_path.write_bytes(contents)
    with pytest.raises(HealthError):
        load_probe(STEM)


@pytest.mark.parametrize("stem", ["", ".example", "../example", "a/b", "x@1", "--all"])
def test_rejects_nonliteral_stem(stem: str) -> None:
    with pytest.raises(HealthError, match="literal service stem"):
        load_probe(stem)


@pytest.mark.parametrize(
    "kind", ["missing", "symlink", "hardlink", "fifo", "file-write", "dir-write", "dir-symlink"]
)
def test_rejects_untrusted_config(probe_path: Path, kind: str) -> None:
    if kind in {"symlink", "hardlink"}:
        renamed = probe_path.rename(probe_path.with_suffix(".other"))
        if kind == "symlink":
            probe_path.symlink_to(renamed)
        else:
            os.link(renamed, probe_path)
    elif kind in {"missing", "fifo"}:
        probe_path.unlink()
        if kind == "fifo":
            os.mkfifo(probe_path)
    elif kind == "file-write":
        probe_path.chmod(0o666)
    elif kind == "dir-write":
        probe_path.parent.chmod(0o777)
    else:
        renamed = probe_path.parent.rename(probe_path.parent.with_suffix(".other"))
        probe_path.parent.symlink_to(renamed, target_is_directory=True)
    with pytest.raises(HealthError):
        load_probe(STEM)


def test_rejects_directory_swap(probe_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    original = os.open

    def swap(name: str | Path, flags: int, *, dir_fd: int | None = None) -> int:
        if name == "app-service":
            probe_path.parent.rename(probe_path.parent.with_suffix(".old"))
            probe_path.parent.mkdir(mode=0o755)
            probe_path.write_bytes(VALID_JSON)
            probe_path.chmod(0o644)
        return original(name, flags, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", swap)
    with pytest.raises(HealthError):
        load_probe(STEM)


def test_rejects_non_root_file(probe_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_fstat = os.fstat

    def wrong_owner(fd: int) -> os.stat_result:
        original = real_fstat(fd)
        if original.st_ino != probe_path.stat().st_ino:
            return original
        fields = list(original)
        fields[4] = os.geteuid() + 1
        return os.stat_result(fields)

    monkeypatch.setattr(os, "fstat", wrong_owner)
    with pytest.raises(HealthError, match="untrusted"):
        load_probe(STEM)


@pytest.mark.parametrize("address", ["0.0.0.0", "192.0.2.8", "::", "2001:db8::8"])
@pytest.mark.parametrize("same_port", [True, False])
def test_rejects_public_listeners(address: str, same_port: bool) -> None:
    selected = _listener("127.0.0.1", CONFIG.port, 10)
    public = _listener(address, CONFIG.port if same_port else 9090, 20)
    with pytest.raises(HealthError, match="wildcard/public"):
        app_health._listeners([selected, public], {10} if same_port else {10, 20}, CONFIG.port)


def _listener(address: str, port: int, inode: int) -> app_health._TcpRow:
    endpoint = ipaddress.ip_address(address), port
    return app_health._TcpRow(endpoint, endpoint, b"0A", inode)


@pytest.mark.parametrize("inodes,other", [(set(), []), ({10}, [_listener("127.0.0.1", 8080, 11)])])
def test_rejects_missing_or_ambiguous_listener(
    inodes: set[int], other: list[app_health._TcpRow]
) -> None:
    with pytest.raises(HealthError, match="not uniquely owned"):
        app_health._listeners(
            [_listener("127.0.0.1", CONFIG.port, 10), *other], inodes, CONFIG.port
        )


def _mock_client_socket(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    conn = MagicMock(spec=socket.socket)
    conn.__enter__.return_value = conn
    conn.family = socket.AF_INET
    conn.getsockname.return_value = "127.0.0.1", 34567
    conn.getpeername.return_value = "127.0.0.1", CONFIG.port
    monkeypatch.setattr(socket, "socket", lambda *args: conn)
    return conn


@pytest.mark.parametrize(
    ("family", "local", "peer", "blocker"),
    [
        (socket.AF_INET6, ("::1", 34567), ("::1", 8080), "not IPv4"),
        (socket.AF_INET, ("127.0.0.2", 34567), ("127.0.0.1", 8080), "endpoints"),
        (socket.AF_INET, ("127.0.0.1", 34567), ("127.0.0.2", 8080), "endpoints"),
        (socket.AF_INET, ("127.0.0.1", 34567), ("127.0.0.1", 8081), "endpoints"),
    ],
)
def test_rejects_unexpected_connected_tuple(
    family: socket.AddressFamily,
    local: tuple[str, int],
    peer: tuple[str, int],
    blocker: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conn = _mock_client_socket(monkeypatch)
    conn.family = family
    conn.getsockname.return_value = local
    conn.getpeername.return_value = peer
    monkeypatch.setattr(
        app_health, "_verify_accepted", lambda *args: pytest.fail("unexpected socket verification")
    )
    with pytest.raises(HealthError, match=blocker):
        app_health._http_get(Runner(), CONFIG, NEW, 10, app_health.monotonic() + 1)
    conn.sendall.assert_not_called()


@pytest.mark.parametrize(
    ("server", "client"),
    [
        (("127.0.0.1", 8080), ("127.0.0.2", 34567)),
        (("127.0.0.2", 8080), ("127.0.0.1", 34567)),
        (("127.0.0.1", 8081), ("127.0.0.1", 34567)),
    ],
)
def test_mainpid_socket_with_same_source_port_but_wrong_tuple_is_not_attributed(
    server: tuple[str, int], client: tuple[str, int], monkeypatch: pytest.MonkeyPatch
) -> None:
    accepted = app_health._TcpRow(
        (ipaddress.IPv4Address(server[0]), server[1]),
        (ipaddress.IPv4Address(client[0]), client[1]),
        b"01",
        99,
    )
    conn = _mock_client_socket(monkeypatch)
    monkeypatch.setattr(app_health, "_tcp_snapshot", lambda *args: ([accepted], {10, 99}, 10))
    monkeypatch.setattr(app_health, "_process", lambda *args, **kwargs: NEW)
    monkeypatch.setattr(app_health, "monotonic", lambda: 0.0)

    def advance_deadline(_: float) -> None:
        monkeypatch.setattr(app_health, "monotonic", lambda: app_health._TIMEOUT)

    monkeypatch.setattr(app_health, "sleep", advance_deadline)
    with pytest.raises(HealthError, match="timed out"):
        app_health._http_get(Runner(), CONFIG, NEW, 10, app_health._TIMEOUT)
    conn.sendall.assert_not_called()


def test_checks_accepted_peer_before_sending_http(monkeypatch: pytest.MonkeyPatch) -> None:
    loopback = ipaddress.IPv4Address("127.0.0.1")
    accepted = app_health._TcpRow((loopback, CONFIG.port), (loopback, 34567), b"01", 99)
    monkeypatch.setattr(app_health, "_tcp_snapshot", lambda *args: ([accepted], {10}, 10))
    monkeypatch.setattr(app_health, "_process", lambda *args, **kwargs: NEW)
    conn = _mock_client_socket(monkeypatch)
    with pytest.raises(HealthError, match="accepted socket is not owned"):
        app_health._http_get(Runner(), CONFIG, NEW, 10, app_health.monotonic() + 1)
    conn.sendall.assert_not_called()


@pytest.mark.parametrize(
    "identity",
    [
        OLD,
        replace(NEW, invocation_id=OLD.invocation_id),
        replace(NEW, pid=OLD.pid, start_ticks=OLD.start_ticks),
        replace(NEW, start_ticks=OLD.start_ticks - 1),
        replace(NEW, uids=(1000, 1001, 1001, 1001)),
        replace(NEW, gids=(1002, 1000, 1002, 1002)),
        replace(NEW, groups=(1003,)),
    ],
)
def test_rejects_unverified_restart_before_request(
    identity: ProcessIdentity, monkeypatch: pytest.MonkeyPatch, probe_path: Path
) -> None:
    monkeypatch.setattr(app_health, "_process", lambda *args, **kwargs: identity)
    monkeypatch.setattr(app_health, "_http_get", lambda *args: pytest.fail("unexpected GET"))
    with pytest.raises(HealthError, match="fresh process|groups changed"):
        app_health.probe(
            Runner(),
            CONFIG,
            previous=ProbeResult(CONFIG, OLD),
            expected_process=_expected(identity),
        )


@pytest.mark.parametrize("groups", [(), (1002,)])
def test_explicit_root_to_nonroot_transition(
    groups: tuple[int, ...], probe_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = replace(OLD, uids=(0,) * 4, gids=(0,) * 4, groups=(0,))
    target = replace(NEW, groups=groups)
    identities = iter([root, root, target, target])
    monkeypatch.setattr(app_health, "_process", lambda *args, **kwargs: next(identities))
    monkeypatch.setattr(app_health, "_tcp_snapshot", lambda *args: ([], {10}, 10))
    get = MagicMock()
    monkeypatch.setattr(app_health, "_http_get", get)
    runner = Runner()
    baseline = app_health.probe(
        runner, CONFIG, expected_process=_expected(root), expected_ids=(0, 0)
    )
    assert baseline.process == root
    verified = app_health.probe(
        runner,
        CONFIG,
        previous=baseline,
        expected_process=_expected(target),
        expected_ids=(1001, 1002),
    )
    assert verified.process == target
    assert get.call_count == 2


@pytest.mark.parametrize(
    ("process", "expected_ids", "blocker"),
    [
        (replace(NEW, groups=()), None, "groups changed"),
        (replace(NEW, groups=()), (0, 0), "do not match"),
        (replace(NEW, uids=(0, 1001, 1001, 1001), groups=()), (1001, 1002), "do not match"),
        (replace(NEW, gids=(1002, 1002, 0, 1002), groups=()), (1001, 1002), "do not match"),
        (replace(NEW, groups=(0, 1002)), (1001, 1002), "do not match"),
        (replace(NEW, invocation_id=OLD.invocation_id, groups=()), (1001, 1002), "fresh process"),
        (replace(NEW, groups=()), (True, 1002), "two nonnegative integers"),
    ],
)
def test_invalid_identity_transition_never_sends_request(
    process: ProcessIdentity,
    expected_ids: tuple[int, int] | None,
    blocker: str,
    probe_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = replace(OLD, uids=(0,) * 4, gids=(0,) * 4, groups=(0,))
    monkeypatch.setattr(app_health, "_process", lambda *args, **kwargs: process)
    monkeypatch.setattr(app_health, "_http_get", lambda *args: pytest.fail("unexpected GET"))
    with pytest.raises(HealthError, match=blocker):
        app_health.probe(
            Runner(),
            CONFIG,
            previous=ProbeResult(CONFIG, root),
            expected_process=_expected(process),
            expected_ids=expected_ids,
        )


def test_rejects_changed_probe_before_request(
    probe_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    probe_path.write_bytes(VALID_JSON.replace(b"8080", b"8081"))
    monkeypatch.setattr(
        app_health, "_process", lambda *args, **kwargs: pytest.fail("unexpected observation")
    )
    with pytest.raises(HealthError, match="configuration changed"):
        app_health.probe(Runner(), CONFIG, expected_process=_expected(NEW))


@pytest.mark.parametrize("stable", [True, False])
def test_post_restart_identity_must_remain_stable(
    stable: bool, probe_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    identities = iter([NEW, NEW if stable else replace(NEW, pgrp=OLD.pgrp)])
    monkeypatch.setattr(app_health, "_process", lambda *args, **kwargs: next(identities))
    monkeypatch.setattr(app_health, "_tcp_snapshot", lambda *args: ([], {10}, 10))
    monkeypatch.setattr(app_health, "_http_get", lambda *args: None)
    if not stable:
        with pytest.raises(HealthError, match="changed during"):
            app_health.probe(
                Runner(), CONFIG, previous=ProbeResult(CONFIG, OLD), expected_process=_expected(NEW)
            )
    else:
        result = app_health.probe(
            Runner(), CONFIG, previous=ProbeResult(CONFIG, OLD), expected_process=_expected(NEW)
        )
        assert result.process == NEW


@pytest.fixture
def probe_clock(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    elapsed = [0.0]

    def advance(delay: float) -> None:
        elapsed[0] += delay

    monkeypatch.setattr(app_health, "monotonic", lambda: elapsed[0])
    monkeypatch.setattr(app_health, "sleep", advance)
    monkeypatch.setattr(app_health, "_TIMEOUT", 1.0)
    monkeypatch.setattr(app_health, "_READINESS_INTERVAL", 0.25)
    return elapsed


@pytest.mark.parametrize("expected", [(OLD.pid, NEW.invocation_id), (NEW.pid, OLD.invocation_id)])
def test_wrong_expected_process_blocks_before_connect(
    expected: tuple[int, str], probe_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(app_health, "_process", lambda *args, **kwargs: NEW)
    monkeypatch.setattr(
        app_health, "_tcp_snapshot", lambda *args: pytest.fail("unexpected TCP read")
    )
    with pytest.raises(HealthError, match="MainPID or InvocationID"):
        app_health.probe(Runner(), CONFIG, expected_process=expected)


def test_invocation_changed_after_connect_blocks_first_get(monkeypatch: pytest.MonkeyPatch) -> None:
    conn = _mock_client_socket(monkeypatch)
    monkeypatch.setattr(app_health, "_process", lambda *args, **kwargs: OLD)
    with pytest.raises(HealthError, match="changed before the health request"):
        app_health._http_get(Runner(), CONFIG, NEW, 10, app_health.monotonic() + 1)
    conn.sendall.assert_not_called()


@pytest.mark.parametrize(
    "changed",
    [
        replace(NEW, pid=789, invocation_id="3" * 32, start_ticks=30),
        replace(NEW, groups=()),
    ],
)
def test_change_while_waiting_for_accept_sends_no_get_even_if_old_socket_still_owned(
    changed: ProcessIdentity, probe_clock: list[float], monkeypatch: pytest.MonkeyPatch
) -> None:
    conn = _mock_client_socket(monkeypatch)
    loopback = ipaddress.IPv4Address("127.0.0.1")
    accepted = app_health._TcpRow((loopback, CONFIG.port), (loopback, 34567), b"01", 99)
    snapshot = MagicMock(side_effect=[([], {10}, 10), ([accepted], {10, 99}, 10)])
    monkeypatch.setattr(app_health, "_tcp_snapshot", snapshot)
    monkeypatch.setattr(
        app_health, "_process", lambda *args, **kwargs: changed if probe_clock[0] else NEW
    )
    with pytest.raises(HealthError, match="changed after accepting"):
        app_health._http_get(Runner(), CONFIG, NEW, 10, 1.0)
    assert probe_clock[0] > 0
    assert [args for args, _ in snapshot.call_args_list] == [(NEW.pid, CONFIG.port)] * 2
    conn.sendall.assert_not_called()


@pytest.mark.parametrize(
    ("change", "blocker"),
    [
        ("ownership", "not owned"),
        ("inode", "socket changed"),
        ("deadline", "timed out"),
    ],
)
def test_rechecks_same_socket_and_deadline_immediately_before_sending(
    change: str, blocker: str, probe_clock: list[float], monkeypatch: pytest.MonkeyPatch
) -> None:
    conn = _mock_client_socket(monkeypatch)
    loopback = ipaddress.IPv4Address("127.0.0.1")
    accepted = app_health._TcpRow((loopback, CONFIG.port), (loopback, 34567), b"01", 99)
    initial = ([accepted], {10, 99}, 10)
    snapshots = 0

    def snapshot(pid: int, port: int) -> tuple[list[app_health._TcpRow], set[int], int]:
        nonlocal snapshots
        snapshots += 1
        if snapshots == 2:
            if change == "ownership":
                return [accepted], {10}, 10
            if change == "inode":
                return [replace(accepted, inode=100)], {10, 100}, 10
            probe_clock[0] = 1.0
        return initial

    monkeypatch.setattr(app_health, "_process", lambda *args, **kwargs: NEW)
    monkeypatch.setattr(app_health, "_tcp_snapshot", snapshot)
    with pytest.raises(HealthError, match=blocker):
        app_health._http_get(Runner(), CONFIG, NEW, 10, 1.0)
    assert snapshots == 2
    conn.sendall.assert_not_called()


def test_fresh_invocation_waits_for_listener_and_shares_deadline_with_http(
    probe_clock: list[float], probe_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    loopback = ipaddress.IPv4Address("127.0.0.1")
    accepted = app_health._TcpRow((loopback, CONFIG.port), (loopback, 34567), b"01", 99)
    observations: list[float] = []
    timeouts: list[float] = []

    def observe(runner: Runner, unit: str, *, timeout: float) -> ProcessIdentity:
        observations.append(probe_clock[0])
        timeouts.append(timeout)
        return NEW

    def snapshot(pid: int, port: int) -> tuple[list[app_health._TcpRow], set[int], int]:
        assert (pid, port) == (NEW.pid, CONFIG.port)
        if probe_clock[0] < 0.5:
            app_health._listeners([], set(), port)
        return [accepted], {10, 99}, 10

    conn = _mock_client_socket(monkeypatch)
    conn.recv.side_effect = [b"HTTP/1.0 200 OK\r\n\r\nok\n", b""]
    monkeypatch.setattr(app_health, "_process", observe)
    monkeypatch.setattr(app_health, "_tcp_snapshot", snapshot)
    result = app_health.probe(
        Runner(), CONFIG, previous=ProbeResult(CONFIG, OLD), expected_process=_expected(NEW)
    )
    assert result.process == NEW
    assert observations == [0, 0.25, 0.5, 0.5, 0.5, 0.5]
    assert timeouts == [1, 0.75, 0.5, 0.5, 0.5, 0.5]
    assert [args[0] for args, _ in conn.settimeout.call_args_list] == [0.5] * 4
    conn.sendall.assert_called_once()


@pytest.mark.parametrize("restarted", [False, True])
def test_missing_listener_has_bounded_retry_only_after_restart(
    restarted: bool,
    probe_clock: list[float],
    probe_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observe = MagicMock(return_value=NEW)
    snapshots = []

    def absent(pid: int, port: int) -> None:
        snapshots.append(probe_clock[0])
        app_health._listeners([], set(), port)

    monkeypatch.setattr(app_health, "_process", observe)
    monkeypatch.setattr(app_health, "_tcp_snapshot", absent)
    monkeypatch.setattr(app_health, "_http_get", lambda *args: pytest.fail("unexpected GET"))
    with pytest.raises(HealthError, match="timed out" if restarted else "not yet listening"):
        app_health.probe(
            Runner(),
            CONFIG,
            expected_process=_expected(NEW),
            previous=ProbeResult(CONFIG, OLD) if restarted else None,
        )
    assert snapshots == ([0.0, 0.25, 0.5, 0.75] if restarted else [0.0])
    assert probe_clock[0] == (1.0 if restarted else 0.0)
    assert observe.call_count == len(snapshots)


@pytest.mark.parametrize(
    "reason",
    ["invocation", "namespace", "ownership", "alternate", "HTTP"],
)
def test_definitive_probe_failure_does_not_retry(
    reason: str, probe_clock: list[float], probe_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail() -> None:
        raise HealthError(reason)

    observe = MagicMock(return_value=NEW)
    get = MagicMock()
    snapshot = MagicMock(return_value=([], {10}, 10))
    if reason in {"invocation", "namespace"}:
        snapshot.side_effect = app_health._ListenerNotReady("not yet listening")
        changed = replace(NEW, invocation_id="3" * 32)
        observe.side_effect = [
            NEW,
            changed if reason == "invocation" else HealthError("namespace mismatch"),
        ]
    if reason in {"ownership", "alternate"}:
        bind_address = "127.0.0.1" if reason == "ownership" else "127.0.0.2"
        snapshot.side_effect = lambda *args: app_health._listeners(
            [_listener(bind_address, CONFIG.port, 11)], {10}, CONFIG.port
        )
    if reason == "HTTP":
        get.side_effect = lambda *args: fail()
    monkeypatch.setattr(app_health, "_process", observe)
    monkeypatch.setattr(app_health, "_tcp_snapshot", snapshot)
    monkeypatch.setattr(app_health, "_http_get", get)
    with pytest.raises(HealthError, match="changed|namespace|owned|HTTP"):
        app_health.probe(
            Runner(), CONFIG, previous=ProbeResult(CONFIG, OLD), expected_process=_expected(NEW)
        )
    assert probe_clock[0] == (0.25 if reason in {"invocation", "namespace"} else 0.0)
    assert snapshot.call_count == 1
    assert get.call_count == int(reason == "HTTP")


def test_slow_response_cannot_extend_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = iter([0.0, 1.0, 2.0, 3.0])
    monkeypatch.setattr(app_health, "monotonic", lambda: next(clock))
    conn = MagicMock(spec=socket.socket)
    conn.recv.return_value = b"x"
    with pytest.raises(HealthError, match="timed out"):
        app_health._response(conn, b"ok\n", 3.0)
    assert [args[0] for args, _ in conn.settimeout.call_args_list] == [3.0, 2.0, 1.0]


@pytest.mark.parametrize(
    ("response", "blocker"),
    [
        (b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n", None),
        (b"HTTP/1.0 200 OK\r\n\r\nok\n", None),
        (b"HTTP/1.1 302 Found\r\nLocation: http://example.invalid/\r\n\r\n", "HTTP 200"),
        (b"HTTP/1.1 200 OK\r\n\r\nno\n", "body did not match"),
        (b"HTTP/1.1 200 OK\r\n\r\nok\nx", "oversized"),
        (b"HTTP/1.1 200 OK\r\nX-Large: " + b"x" * 8192 + b"\r\n\r\nok\n", "oversized"),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nok\n", "encoded"),
        (b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nok\n", "encoded"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nok\n", "content length"),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nok\n",
            "content length",
        ),
    ],
)
def test_disposable_http_probe(
    response: bytes, blocker: str | None, monkeypatch: pytest.MonkeyPatch, probe_path: Path
) -> None:
    # The only listener is disposable, loopback-only, and owned by this test process.
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args: pytest.fail("unexpected DNS"))
    request = bytearray()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(2)
        port = listener.getsockname()[1]
        config = replace(CONFIG, port=port)
        probe_path.write_text(
            json.dumps({"port": port, "path": config.path, "expected_body": config.expected_body})
        )

        def serve() -> None:
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(2)
                while b"\r\n\r\n" not in request and (chunk := conn.recv(1024)):
                    request.extend(chunk)
                conn.sendall(response)

        def unit(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
            assert cmd == [
                "/usr/bin/systemctl",
                "show",
                f"--property={app_health._FIELDS}",
                "--",
                config.unit,
            ]
            assert timeout is not None and 0 < timeout <= app_health._TIMEOUT
            return subprocess.CompletedProcess(
                cmd,
                0,
                f"Id={config.unit}\nLoadState=loaded\nActiveState=active\nSubState=running\n"
                f"MainPID={os.getpid()}\nInvocationID={'1' * 32}\n",
                "",
            )

        server = Thread(target=serve)
        server.start()
        try:
            if blocker:
                with pytest.raises(HealthError, match=blocker):
                    app_health.probe(
                        Runner(exec_fn=unit), config, expected_process=(os.getpid(), "1" * 32)
                    )
            else:
                result = app_health.probe(
                    Runner(exec_fn=unit), config, expected_process=(os.getpid(), "1" * 32)
                )
                assert result.process.pid == os.getpid()
                assert result.process.pgrp == os.getpgrp()
                assert result.process.uids[1] == os.geteuid()
                assert result.process.gids[1] == os.getegid()
        finally:
            server.join(timeout=3)
        assert not server.is_alive()
        assert request == (
            f"GET /healthz HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ).encode("ascii")
