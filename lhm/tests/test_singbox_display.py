"""Credential reveal tests using a real controlling PTY and a disposable config."""

import errno
import hashlib
import json
import os
import pty
import signal
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from select import select
from time import monotonic

import pytest

from lhm.core import singbox_authorization as auth
from lhm.core import singbox_display as display
from lhm.core import singbox_service as service
from lhm.core import singbox_service_host as paths
from lhm.core.app_identity import Proof
from lhm.core.confirm import BYPASS_ENV
from lhm.core.singbox_profile import add_reality, extract_reality, generate_config
from lhm.core.singbox_reality import RealityKeypair, RealitySettings

_DOMAINS = ("vless.example.net", "trojan.example.net")
_UUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
_PASSWORD = "b" * 64
_PATHS = ("/cccccccc-cccc-4ccc-8ccc-cccccccccccc", "/dddddddd-dddd-4ddd-8ddd-dddddddddddd")
_PROMPT = b"Type 'y' to reveal: "
_REALITY = RealitySettings(
    "connect.example.org:8443", "target.example.net", "target.example.net:443"
)
_KEYPAIR = RealityKeypair("T" * 42 + "A", "Q" * 42 + "A")


@dataclass
class Profile:
    root: Path
    path: Path
    digest: str
    paths: tuple[str, str] = _PATHS
    reality: RealitySettings | None = None
    public_key: str | None = None
    reality_only: bool = False
    still_committed: Callable[[], bool] | None = None

    def offer(self) -> bool:
        return display.offer_profile(
            domains=_DOMAINS,
            paths=self.paths,
            config_digest=self.digest,
            root=self.root,
            reality=self.reality,
            public_key=self.public_key,
            reality_only=self.reality_only,
            still_committed=self.still_committed,
        )


@pytest.fixture
def profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Profile:
    monkeypatch.delenv(BYPASS_ENV, raising=False)
    monkeypatch.setattr(paths, "ROOT_UID", os.geteuid())
    proof = Proof(os.geteuid(), os.getegid(), "1" * 32, stage="account")
    monkeypatch.setattr(auth, "identity", lambda _etc, _receipts: proof)
    payload = json.loads(generate_config())
    vless, trojan = payload["inbounds"]
    vless["users"] = [{"uuid": _UUID}]
    trojan["users"] = [{"password": _PASSWORD}]
    vless["transport"]["path"], trojan["transport"]["path"] = _PATHS
    data = json.dumps(payload).encode()
    path = tmp_path / service.CONFIG.relative_to("/")
    path.parent.mkdir(parents=True)
    path.parent.parent.chmod(0o755)
    path.parent.chmod(0o750)
    path.write_bytes(data)
    path.chmod(0o640)
    return Profile(tmp_path, path, hashlib.sha256(data).hexdigest())


@pytest.fixture
def reality_profile(profile: Profile) -> Profile:
    data = add_reality(profile.path.read_bytes(), _REALITY, "1.1.1.1", _KEYPAIR)
    profile.path.write_bytes(data)
    profile.digest = hashlib.sha256(data).hexdigest()
    profile.reality = _REALITY
    profile.public_key = _KEYPAIR.public_key
    return profile


def _pty_offer(
    profile: Profile,
    answer: bytes = b"y\n",
    *,
    redirect: int | None = None,
    on_prompt: Callable[[], None] | None = None,
) -> tuple[bool, bytes, bytes]:
    read_end, write_end = os.pipe()
    pid, master = pty.fork()
    if pid == 0:
        try:
            if redirect is not None:
                os.dup2(read_end if redirect == 0 else write_end, redirect)
            os.close(read_end)
            os.close(write_end)
            sys.stdin = os.fdopen(0, closefd=False)
            sys.stdout = os.fdopen(1, "w", closefd=False)
            sys.stderr = os.fdopen(2, "w", closefd=False)
            os._exit(0 if profile.offer() else 1)
        except BaseException:
            os._exit(2)
    os.close(write_end)
    output = bytearray()
    sent = False
    finished = False
    deadline = monotonic() + 5
    try:
        while True:
            assert select([master], [], [], max(0, deadline - monotonic()))[0]
            try:
                chunk = os.read(master, 4096)
            except OSError as exc:
                if exc.errno != errno.EIO:  # Linux PTY slave closed.
                    raise
                break
            if not chunk:
                break
            output += chunk
            if not sent and _PROMPT in output:
                assert _UUID.encode() not in output and _PASSWORD.encode() not in output
                assert _KEYPAIR.public_key.encode() not in output
                if on_prompt is not None:
                    on_prompt()
                os.write(master, answer)
                sent = True
        _, status = os.waitpid(pid, 0)
        finished = True
        exit_code = os.waitstatus_to_exitcode(status)
        assert exit_code in (0, 1)
        redirected = os.read(read_end, 4096)
        return exit_code == 0, bytes(output).replace(b"\r\n", b"\n"), redirected
    finally:
        if not finished:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        os.close(master)
        os.close(read_end)


def test_exact_client_settings_after_terminal_consent(profile: Profile) -> None:
    shown, tty, redirected = _pty_offer(profile)
    assert shown and not redirected
    expected = f"""VLESS {_DOMAINS[0]}:443
  UUID: {_UUID}
  WS path: {_PATHS[0]}
  TLS: enabled
  SNI: {_DOMAINS[0]}
  Host: {_DOMAINS[0]}
  Encryption: none
Trojan {_DOMAINS[1]}:443
  Password: {_PASSWORD}
  WS path: {_PATHS[1]}
  TLS: enabled
  SNI: {_DOMAINS[1]}
  Host: {_DOMAINS[1]}
""".encode()
    assert expected in tty


@pytest.mark.parametrize("reality_only", [False, True])
def test_reality_settings_after_terminal_consent(
    reality_profile: Profile, reality_only: bool
) -> None:
    reality_profile.reality_only = reality_only
    fields = extract_reality(reality_profile.path.read_bytes())
    assert fields is not None
    shown, tty, redirected = _pty_offer(reality_profile)
    assert shown and not redirected
    websocket, reality = tty.split(b"VLESS REALITY ")
    expected = f"""{_REALITY.endpoint}
  UUID: {fields.uuid}
  Flow: xtls-rprx-vision (Vision)
  Server name: {_REALITY.server_name}
  Public key: {_KEYPAIR.public_key}
  Short ID: {fields.short_id}
""".encode()
    assert reality == expected
    assert _KEYPAIR.private_key.encode() not in tty
    if reality_only:
        assert b"WebSocket" not in websocket
        assert _UUID.encode() not in websocket and _PASSWORD.encode() not in websocket
    else:
        assert f"VLESS WebSocket {_DOMAINS[0]}:443\n  UUID: {_UUID}\n".encode() in websocket
        assert (
            f"Trojan WebSocket {_DOMAINS[1]}:443\n  Password: {_PASSWORD}\n".encode() in websocket
        )
        assert all(path.encode() in websocket for path in _PATHS)


def test_reality_not_revealed_if_commit_no_longer_matches(reality_profile: Profile) -> None:
    reality_profile.still_committed = lambda: False
    shown, tty, redirected = _pty_offer(reality_profile)
    assert not shown and not redirected
    assert _PROMPT in tty
    assert b"VLESS" not in tty


def test_reality_rejects_private_key_supplied_as_public(reality_profile: Profile) -> None:
    reality_profile.public_key = _KEYPAIR.private_key
    shown, tty, redirected = _pty_offer(reality_profile)
    assert _PROMPT in tty
    assert not shown and not redirected
    assert b"VLESS" not in tty and b"Trojan" not in tty
    assert _KEYPAIR.private_key.encode() not in tty


@pytest.mark.parametrize("public_key", [None, "invalid"])
def test_reality_rejects_missing_or_invalid_public_key(
    reality_profile: Profile, public_key: str | None
) -> None:
    reality_profile.public_key = public_key
    assert _pty_offer(reality_profile) == (False, b"", b"")


def test_reality_not_revealed_without_consent(reality_profile: Profile) -> None:
    shown, tty, redirected = _pty_offer(reality_profile, b"\n")
    assert not shown and not redirected
    assert _PROMPT in tty
    assert b"VLESS" not in tty


@pytest.mark.parametrize("redirect", [0, 1, 2])
def test_no_reality_output_on_redirection(reality_profile: Profile, redirect: int) -> None:
    assert _pty_offer(reality_profile, redirect=redirect) == (False, b"", b"")


@pytest.mark.parametrize("answer", [b"\n", b"yes\n", b"Y\n", b"\x04"])
def test_decline_does_not_read_config(
    profile: Profile, monkeypatch: pytest.MonkeyPatch, answer: bytes
) -> None:
    def fail(_root: Path) -> None:
        pytest.fail("config read without explicit consent")

    monkeypatch.setattr(display, "display_config", fail)
    shown, tty, redirected = _pty_offer(profile, answer)
    assert not shown and not redirected
    assert _PROMPT in tty
    assert _UUID.encode() not in tty and _PASSWORD.encode() not in tty


@pytest.mark.parametrize("redirect", [0, 1, 2])
def test_no_output_when_any_standard_stream_is_redirected(profile: Profile, redirect: int) -> None:
    assert _pty_offer(profile, redirect=redirect) == (False, b"", b"")


def test_no_output_with_unattended_confirmation_bypass(
    profile: Profile, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(BYPASS_ENV, "1")
    assert _pty_offer(profile) == (False, b"", b"")


@pytest.mark.parametrize("directory", [True, False])
def test_display_requires_installed_modes(profile: Profile, directory: bool) -> None:
    path = profile.path.parent if directory else profile.path
    path.chmod(0o755 if directory else 0o644)
    assert display.display_config(profile.root) is None


def test_config_changed_while_waiting_for_consent_is_not_displayed(profile: Profile) -> None:
    def replace_config() -> None:
        profile.path.write_bytes(profile.path.read_bytes().replace(b'"info"', b'"debug"'))

    shown, tty, redirected = _pty_offer(profile, on_prompt=replace_config)
    assert not shown and not redirected
    assert _PROMPT in tty
    assert _UUID.encode() not in tty and _PASSWORD.encode() not in tty


@pytest.mark.parametrize("drift", ["digest", "paths", "symlink", "hardlink", "mode", "control"])
def test_unverified_config_does_not_reveal(profile: Profile, drift: str) -> None:
    if drift == "digest":
        profile.digest = "0" * 64
    elif drift == "paths":
        profile.paths = (_PATHS[1], _PATHS[0])
    elif drift == "symlink":
        source = profile.path.rename(profile.path.with_suffix(".old"))
        profile.path.symlink_to(source)
    elif drift == "hardlink":
        os.link(profile.path, profile.path.with_suffix(".old"))
    elif drift == "mode":
        profile.path.chmod(0o644)
    else:
        data = profile.path.read_bytes().replace(_PASSWORD.encode(), b"malicious\\u001b[2J")
        profile.path.write_bytes(data)
        profile.digest = hashlib.sha256(data).hexdigest()
    shown, tty, redirected = _pty_offer(profile)
    assert not shown and not redirected
    assert _PROMPT in tty
    assert b"VLESS " not in tty and b"Trojan " not in tty and b"\x1b[2J" not in tty
    assert _UUID.encode() not in tty and _PASSWORD.encode() not in tty
