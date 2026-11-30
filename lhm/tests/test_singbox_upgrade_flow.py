"""Exercise the dual-domain CLI lifecycle with fake host and release I/O."""

import hashlib
import json
import os
from types import SimpleNamespace

import pytest
from test_singbox_integration import (
    CONFIG,
    DOMAIN_ARGS,
    DOMAINS,
    SERVICE,
    STATE,
    UNIT,
    UNIT_PATH,
    Host,
    ProfileCaddy,
    _interactive_install,
)
from test_singbox_integration import host as host
from test_singbox_integration import profile_caddy as profile_caddy

from lhm import cli
from lhm.core import singbox_display

PROFILE = f"{STATE}/profile.json"
RECEIPT = f"{STATE}/service.json"
VERSIONS = f"{STATE}/service.versions"
PENDING = f"{STATE}/service.pending"
IDENTITY = f"/etc/lhm/app-identities/{UNIT}"


def _history(data: bytes) -> tuple[dict[str, object], bytes]:
    header, payload = data.split(b"\n", 1)
    return json.loads(header), payload


@pytest.mark.parametrize("consent", [b"y\n", b"n\n"], ids=["show", "decline"])
def test_dual_domain_upgrade_rollback_and_pinned_reinstall(
    host: Host,
    profile_caddy: ProfileCaddy,
    monkeypatch: pytest.MonkeyPatch,
    consent: bytes,
) -> None:
    _interactive_install(monkeypatch)
    tty = 23
    writes: list[bytes] = []
    answers: list[bytes] = []

    def open_tty(path: str, _flags: int) -> int:
        assert path == "/dev/tty"
        return tty

    def answer(fd: int, _limit: int) -> bytes:
        assert fd == tty and not answers
        (prompt,) = writes
        assert b"Type 'y' to reveal" in prompt
        assert all(label not in prompt for label in (b"UUID:", b"Password:", b"WS path:"))
        assert host.active and host.enabled and not host.path(PENDING).exists()
        assert host.path(RECEIPT).is_file() and host.path(PROFILE).is_file()
        assert tuple(profile_caddy.routes) == DOMAINS
        answers.append(consent)
        return consent

    def write_tty(fd: int, data: bytes) -> int:
        assert fd == tty
        writes.append(data)
        return len(data)

    monkeypatch.setattr(
        singbox_display,
        "os",
        SimpleNamespace(
            **{
                name: getattr(os, name)
                for name in ("O_RDWR", "O_CLOEXEC", "O_NOCTTY", "O_NOFOLLOW", "O_NONBLOCK", "fstat")
            },
            open=open_tty,
            close=lambda _fd: None,
            read=answer,
            write=write_tty,
        ),
    )
    monkeypatch.setattr(singbox_display, "_interactive", lambda fd: fd == tty)
    monkeypatch.setattr(
        singbox_display,
        "termios",
        SimpleNamespace(TCIFLUSH=0, tcflush=lambda _fd, _mode: None, error=OSError),
    )
    monkeypatch.setattr(singbox_display, "select", lambda reads, *_args: (reads, [], []))
    install = ["install", "sing-box", *DOMAIN_ARGS]
    shared_caddy = profile_caddy.base, profile_caddy.enable, profile_caddy.collisions.copy()

    def assert_caddy(routes: dict[str, str]) -> None:
        assert (profile_caddy.base, profile_caddy.enable, profile_caddy.collisions) == shared_caddy
        assert profile_caddy.routes == routes

    assert cli.main(install) == cli.EXIT_OK
    output = host.capsys.readouterr()
    assert answers == [consent]
    retained = {path: host.path(path).read_bytes() for path in (CONFIG, PROFILE, IDENTITY)}
    vless, trojan = json.loads(retained[CONFIG])["inbounds"]
    paths: tuple[str, str] = vless["transport"]["path"], trojan["transport"]["path"]
    credentials: tuple[str, str] = vless["users"][0]["uuid"], trojan["users"][0]["password"]
    routes: dict[str, str] = dict(zip(DOMAINS, paths, strict=True))
    sensitive = (*credentials, *paths)
    assert all(
        item not in output.out + output.err and item.encode() not in writes[0] for item in sensitive
    )
    assert len(writes) == (2 if consent == b"y\n" else 1)
    if consent == b"y\n":
        assert all(item.encode() in writes[1] for item in (*DOMAINS, *sensitive))
    assert_caddy(routes)
    initial = host.path(RECEIPT).read_bytes()
    original = host.path(SERVICE).read_bytes()
    pin = host.bootstrap()
    assert original == host.running_binary == host.binary(pin.version)
    assert not host.discoveries and host.downloads == [pin]

    host.version = "1.2.4"
    invocation = host.invocation
    host.events.clear()
    assert "1.2.4" in host.run("update")
    (latest,) = host.discoveries
    assert host.downloads == [pin, latest] and host.downloads[-1] is latest
    assert host.events == ["download", "check", "try-restart"]
    assert host.invocation == invocation + 1
    upgraded = host.path(SERVICE).read_bytes()
    assert upgraded == host.running_binary == host.binary()
    receipt = json.loads(host.path(RECEIPT).read_bytes())
    high_water = {
        "version": "1.2.4",
        "archive_sha256": latest.archive_sha256,
        "binary_sha256": hashlib.sha256(upgraded).hexdigest(),
    }
    assert all(receipt[key] == value for key, value in high_water.items())
    assert receipt["profile_sha256"] == hashlib.sha256(retained[PROFILE]).hexdigest()
    history_bytes = host.path(VERSIONS).read_bytes()
    assert receipt["versions_sha256"] == hashlib.sha256(history_bytes).hexdigest()
    header, previous = _history(history_bytes)
    assert header["high_water"] == header["current"] == high_water
    assert previous == original
    assert all(host.path(path).read_bytes() == data for path, data in retained.items())
    assert_caddy(routes)

    host.online = False
    host.events.clear()
    assert pin.version in host.run("update", "--rollback")
    assert host.discoveries == [latest] and host.downloads == [pin, latest]
    assert host.events == ["check", "try-restart"] and host.active and host.enabled
    assert host.invocation == invocation + 2
    assert host.path(SERVICE).read_bytes() == host.running_binary == original
    history_bytes = host.path(VERSIONS).read_bytes()
    assert json.loads(host.path(RECEIPT).read_bytes()) == {
        **json.loads(initial),
        "versions_sha256": hashlib.sha256(history_bytes).hexdigest(),
    }
    header, previous = _history(history_bytes)
    assert header["high_water"] == high_water and previous == upgraded
    assert header["current"] == {
        "version": pin.version,
        "archive_sha256": pin.archive_sha256,
        "binary_sha256": hashlib.sha256(original).hexdigest(),
    }
    assert all(host.path(path).read_bytes() == data for path, data in retained.items())
    assert_caddy(routes)

    host.events.clear()
    host.run("uninstall")
    assert host.events == ["routes-removed", "stop", "disable", "daemon-reload"]
    assert_caddy({})
    assert not (host.loaded or host.active or host.enabled)
    assert all(
        not host.path(path).exists() for path in (SERVICE, UNIT_PATH, RECEIPT, VERSIONS, PENDING)
    )
    assert all(host.path(path).read_bytes() == data for path, data in retained.items())

    host.online = True
    assert cli.main(install) == cli.EXIT_OK
    assert host.active and host.enabled and answers == [consent]
    assert len(writes) == (2 if consent == b"y\n" else 1)
    assert host.discoveries == [latest] and host.downloads == [pin, latest, pin]
    assert host.path(SERVICE).read_bytes() == host.running_binary == original
    assert host.path(RECEIPT).read_bytes() == initial
    assert all(host.path(path).read_bytes() == data for path, data in retained.items())
    assert_caddy(routes)


@pytest.mark.parametrize(
    ("action", "args"),
    [("install", DOMAIN_ARGS), ("update", ()), ("update", ("--rollback",)), ("uninstall", ())],
)
def test_dry_run_offline_without_host_calls(host: Host, action: str, args: tuple[str, ...]) -> None:
    host.online = False
    before = host.snapshot()
    host.run(action, *args, "--dry-run", status="PLANNED")
    assert host.snapshot() == before
    assert not (host.commands or host.events or host.discoveries or host.downloads)


def test_unsupported_release_fails_before_changing_installation(
    host: Host, profile_caddy: ProfileCaddy
) -> None:
    host.run("install", *DOMAIN_ARGS)
    host.version = "1.2.4"
    host.supported_release = False
    before = host.snapshot()
    routes = profile_caddy.routes.copy()
    invocation = host.invocation
    host.events.clear()

    detail = host.run("update", status="FAIL")
    assert "unsupported GitHub release attestation" in detail
    assert len(host.discoveries) == 1 and host.downloads[-1] is host.discoveries[0]
    assert host.events == ["download"]
    assert host.snapshot() == before and profile_caddy.routes == routes
    assert host.active and host.enabled and host.invocation == invocation
