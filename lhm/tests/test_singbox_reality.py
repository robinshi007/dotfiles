"""Test the REALITY input boundary and the private native subprocess path."""

import hashlib
import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest

from lhm.core import singbox_reality as reality
from lhm.core.runner import Runner
from lhm.core.runner_process import StreamRequest

_PRIVATE = "B" * 42 + "A"
_PUBLIC = "C" * 42 + "A"
_KEYPAIR_OUTPUT = f"PrivateKey: {_PRIVATE}\nPublicKey: {_PUBLIC}\n"
_DEFAULTS = {
    "endpoint": "proxy.example:8443",
    "server_name": "cover.example",
    "handshake_target": "fallback.example:443",
}


def test_settings_accept_a_canonical_ipv4_or_dns_endpoint() -> None:
    dns = reality.RealitySettings("Proxy.Example:8443", "Cover.Example", "Fallback.Example:443")
    ip = reality.RealitySettings("192.0.2.5:8443", "cover.example", "fallback.example:443")
    assert dns == reality.RealitySettings(**_DEFAULTS)
    assert ip.endpoint == "192.0.2.5:8443"
    assert ip.handshake_host == "fallback.example"


@pytest.mark.parametrize(
    "field, invalid",
    [
        ("endpoint", "proxy.example"),
        ("endpoint", "https://proxy.example:8443"),
        ("endpoint", "proxy.example:0443"),
        ("endpoint", "proxy.example.:8443"),
        ("endpoint", "proxy.example:8443\n"),
        ("endpoint", "[2001:db8::1]:8443"),
        ("server_name", "proxy"),
        ("server_name", "*.proxy.example"),
        ("server_name", "proxy.example:443"),
        ("server_name", "próxy.example"),
        ("server_name", "192.0.2.5"),
        ("handshake_target", "fallback.example:8443"),
        ("handshake_target", "192.0.2.5:443"),
        ("handshake_target", "a" * 64 + ".example:443"),
    ],
)
def test_settings_reject_ambiguous_or_unsafe_syntax(field: str, invalid: str) -> None:
    with pytest.raises(ValueError, match="REALITY"):
        reality.RealitySettings(**{**_DEFAULTS, field: invalid})


@pytest.mark.parametrize("ip", ["fallback.example", "127.0.0.1", "224.0.0.1", "::1"])
def test_pinned_address_is_a_public_ipv4_literal(ip: str) -> None:
    with pytest.raises(ValueError, match="public IPv4"):
        reality.pinned_handshake_ip(ip)


def _fake_binary(tmp_path: Path, code: str) -> tuple[Path, str]:
    binary = tmp_path / "verified sing-box"
    payload = (
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "assert sys.argv[1:] == ['generate', 'reality-keypair']\n"
        f"{code}\n"
    ).encode()
    binary.write_bytes(payload)
    binary.chmod(0o700)
    return binary, hashlib.sha256(payload).hexdigest()


def _generate(binary: Path, expected_digest: str) -> reality.RealityKeypair:
    fd = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        return reality.generate_keypair(fd, expected_digest)
    finally:
        os.close(fd)


def test_keypair_stream_is_pinned_bounded_and_private(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    binary, digest = _fake_binary(tmp_path, "sys.exit(1)")
    caplog.set_level(logging.INFO, logger="lhm.runner")

    def stream(request: StreamRequest) -> subprocess.CompletedProcess[bytes]:
        assert request.cmd == [f"/proc/self/fd/{fd}", "generate", "reality-keypair"]
        assert request.pass_fds == (fd,) and request.env == {} and request.stdin is None
        assert request.timeout == 5 and request.max_stdout == request.max_stderr == 256
        return subprocess.CompletedProcess(request.cmd, 0, _KEYPAIR_OUTPUT.encode(), b"hidden")

    runner = Runner(stream_fn=stream)
    with binary.open("rb") as file:
        fd = file.fileno()
        assert reality.generate_keypair(fd, digest, runner=runner).public_key == _PUBLIC
    audit = caplog.text + repr(runner.history)
    assert _PRIVATE not in audit and _PUBLIC not in audit and "hidden" not in audit


def test_verified_candidate_generates_keys_without_publishing_output(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    binary, digest = _fake_binary(
        tmp_path, f"print({_KEYPAIR_OUTPUT!r}, end=''); print('stderr', file=sys.stderr)"
    )
    result = _generate(binary, digest)
    assert capfd.readouterr() == ("", "")
    assert result.public_key == _PUBLIC
    if result.private_key != _PRIVATE or _PRIVATE in repr(result):
        pytest.fail("private key handling violated the keypair boundary")
    assert list(tmp_path.iterdir()) == [binary]


@pytest.mark.parametrize(
    "output, exitcode",
    [
        (_KEYPAIR_OUTPUT, 1),
        (_KEYPAIR_OUTPUT + "extra", 0),
        (_KEYPAIR_OUTPUT + _KEYPAIR_OUTPUT, 0),
        (_KEYPAIR_OUTPUT.replace(_PUBLIC, _PRIVATE), 0),
        (_KEYPAIR_OUTPUT.replace(_PUBLIC, _PUBLIC[:-1] + "B"), 0),
        (_KEYPAIR_OUTPUT.replace(_PUBLIC, "A" * 43), 0),
        (_KEYPAIR_OUTPUT.replace(_PUBLIC, _PUBLIC + "="), 0),
        ("X" * 65536, 0),
    ],
)
def test_bad_native_output_fails_closed(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], output: str, exitcode: int
) -> None:
    binary, digest = _fake_binary(
        tmp_path,
        f"print({output!r}, end=''); print({_PRIVATE!r}, file=sys.stderr); sys.exit({exitcode})",
    )
    with pytest.raises(ValueError, match="REALITY") as exc:
        _generate(binary, digest)
    assert capfd.readouterr() == ("", "")
    if _PRIVATE in str(exc.value) or exc.value.__context__ is not None:
        pytest.fail("keygen failure disclosed private output")


def test_native_keygen_times_out_even_after_stdout_closes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary, digest = _fake_binary(tmp_path, "os.close(1); import time; time.sleep(30)")
    monkeypatch.setattr(reality, "_KEYPAIR_TIMEOUT", 0.2)
    with pytest.raises(ValueError, match="key generation failed") as exc:
        _generate(binary, digest)
    assert exc.value.__context__ is None


def test_native_keygen_executes_the_verified_inode_after_its_name_is_replaced(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    trusted, digest = _fake_binary(tmp_path, f"print({_KEYPAIR_OUTPUT!r}, end='')")
    parked = tmp_path / "parked"
    marker = tmp_path / "wrong executable ran"
    capture = reality._capture_keypair

    def swap_after_digest(fd: int, *, runner: Runner | None) -> bytes | None:
        trusted.rename(parked)
        _fake_binary(tmp_path, f"open({str(marker)!r}, 'w').close()")
        return capture(fd, runner=runner)

    monkeypatch.setattr(reality, "_capture_keypair", swap_after_digest)
    result = _generate(trusted, digest)
    assert result.public_key == _PUBLIC
    assert not marker.exists()
    assert capfd.readouterr() == ("", "")


def test_native_keygen_rejects_a_wrong_digest_before_executing(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    trusted, digest = _fake_binary(tmp_path, f"print({_KEYPAIR_OUTPUT!r}, end='')")
    trusted.rename(tmp_path / "parked")
    marker = tmp_path / "wrong executable ran"
    replaced, _ = _fake_binary(tmp_path, f"open({str(marker)!r}, 'w').close()")
    with pytest.raises(ValueError, match="key generation failed"):
        _generate(replaced, digest)
    assert not marker.exists()
    assert capfd.readouterr() == ("", "")


def test_native_keygen_rejects_a_concurrently_writable_binary(tmp_path: Path) -> None:
    binary, digest = _fake_binary(tmp_path, f"print({_KEYPAIR_OUTPUT!r}, end='')")
    binary.chmod(0o720)
    with pytest.raises(ValueError, match="key generation failed"):
        _generate(binary, digest)
