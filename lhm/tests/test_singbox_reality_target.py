"""The REALITY preflight uses only injected network evidence in tests."""

import json
import socket
import ssl
import subprocess
import sys
from contextlib import nullcontext

import pytest

from lhm.core import singbox_reality_target as target
from lhm.core.mutations import mutation_mode
from lhm.core.runner import Runner

_HOST = "target.example.dev"
_TARGET = f"{_HOST}:443"
_SNI = "cert.example.dev"
_ENDPOINT = "proxy.example.dev:8443"
_DOMAINS = ("trojan.example.dev", "vless.example.dev")
_PUBLIC_IP = "1.1.1.1"


class FakeNetwork:
    def __init__(self) -> None:
        self.answers: dict[str, list[str]] = {
            _HOST: ["8.8.8.8", "2606:4700::1111", _PUBLIC_IP],
            "proxy.example.dev": ["2.2.2.2"],
            _DOMAINS[0]: ["3.3.3.3"],
            _DOMAINS[1]: ["4.4.4.4"],
        }
        self.local = [("inet", "127.0.0.1"), ("inet6", "::1")]
        self.calls: list[str] = []
        self.tls_args: list[str] = []
        self.tls_rc = 0
        self.dns_rc = 0
        self.runner = Runner(exec_fn=self.run)

    def run(self, argv: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        assert timeout is not None and 0 < timeout <= 5.0
        if argv[4] == "/usr/sbin/ip":
            assert argv[5:] == ["-j", "address", "show"]
            self.calls.append("interfaces")
            rows = [{"addr_info": [{"family": family, "local": ip} for family, ip in self.local]}]
            return subprocess.CompletedProcess(argv, 0, json.dumps(rows), "")
        assert argv[4:7] == [sys.executable, "-I", "-c"]
        if argv[7] == target._DNS:
            self.calls.append("dns")
            assert _SNI not in argv[8:]
            rows = [self.answers.get(name, []) for name in argv[8:]]
            return subprocess.CompletedProcess(argv, self.dns_rc, json.dumps(rows), "raw DNS")
        assert argv[7] == target._TLS
        self.calls.append("tls")
        self.tls_args = argv[8:10]
        assert float(argv[-1]) == timeout
        return subprocess.CompletedProcess(argv, self.tls_rc, "", "raw TLS")

    def preflight(self, *, endpoint: str = _ENDPOINT, value: str = _TARGET) -> str:
        return target.preflight(
            self.runner, value, endpoint=endpoint, domains=_DOMAINS, server_name=_SNI
        )


def test_preflight_selects_one_ipv4_and_dials_only_the_pin_with_configured_sni() -> None:
    network = FakeNetwork()
    assert network.preflight() == _PUBLIC_IP
    assert network.calls == ["dns", "interfaces", "tls"]
    assert network.tls_args == [_PUBLIC_IP, _SNI]
    assert not network.runner.history


@pytest.mark.parametrize(
    "address",
    ["::1", "127.0.0.1", "192.0.2.9", "100.64.0.1", "224.0.0.1", "ff02::1", "::ffff:8.8.8.8"],
)
def test_every_dns_answer_must_be_public_unicast(address: str) -> None:
    network = FakeNetwork()
    network.answers[_HOST].append(address)
    with pytest.raises(target.TargetError, match="every REALITY target address"):
        network.preflight()
    assert network.calls == ["dns"]


@pytest.mark.parametrize("name", ["proxy.example.dev", *_DOMAINS])
def test_refuses_sharing_any_answer_with_endpoint_or_both_domains(name: str) -> None:
    network = FakeNetwork()
    network.answers[name].append("2606:4700::1111")
    with pytest.raises(target.TargetError, match="overlap"):
        network.preflight()
    assert network.calls == ["dns", "interfaces"]


def test_refuses_literal_endpoint_and_local_interface_overlaps() -> None:
    network = FakeNetwork()
    with pytest.raises(target.TargetError, match="overlap"):
        network.preflight(endpoint=f"{_PUBLIC_IP}:8443")
    network.local.append(("inet6", "2606:4700::1111"))
    with pytest.raises(target.TargetError, match="overlap"):
        network.preflight()
    assert "tls" not in network.calls


@pytest.mark.parametrize("evidence", ["dns-timeout", "unresolved", "ipv6-only", "empty-interfaces"])
def test_refuses_incomplete_evidence(evidence: str) -> None:
    network = FakeNetwork()
    if evidence == "dns-timeout":
        network.dns_rc = 124
    elif evidence == "unresolved":
        del network.answers[_DOMAINS[1]]
    elif evidence == "ipv6-only":
        network.answers[_HOST] = ["2606:4700::1111"]
    else:
        network.local.clear()
    with pytest.raises(target.TargetError) as error:
        network.preflight()
    assert "raw DNS" not in str(error.value) and "tls" not in network.calls


def test_failed_tls_proof_is_not_retried_with_another_address() -> None:
    network = FakeNetwork()
    network.tls_rc = 1
    with pytest.raises(target.TargetError, match="trusted TLS 1.3") as error:
        network.preflight()
    assert "raw TLS" not in str(error.value)
    assert network.calls == ["dns", "interfaces", "tls"]
    assert network.tls_args == [_PUBLIC_IP, _SNI]


@pytest.mark.parametrize(
    "value", ["localhost:443", "https://example.dev:443", "1.1.1.1:443", "example.dev:8443", _HOST]
)
def test_pure_validation_rejects_invalid_fqdn_port(value: str) -> None:
    network = FakeNetwork()
    with pytest.raises(target.TargetError):
        network.preflight(value=value)
    assert not network.calls


def test_case_insensitive_name_overlap_and_dry_run_do_not_probe() -> None:
    network = FakeNetwork()
    with pytest.raises(target.TargetError, match="overlaps"):
        network.preflight(endpoint=f"{_HOST.upper()}:8443")
    with mutation_mode(dry_run=True), pytest.raises(target.TargetError, match="dry-run"):
        network.preflight()
    network.runner.dry_run = True
    with pytest.raises(target.TargetError, match="dry-run"):
        network.preflight()
    assert not network.calls and not network.runner.planned
    assert target.parse_target(f"{_HOST.upper()}:443") == _HOST


def test_dns_child_rejects_temporary_aaaa_error_after_successful_a(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    families: list[int] = []

    def resolve(
        name: str, port: int, family: int, kind: int, proto: int
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        assert (name, port, kind, proto) == (
            _HOST + ".",
            443,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
        )
        families.append(family)
        if family == socket.AF_INET6:
            raise socket.gaierror(socket.EAI_AGAIN, "mock timeout")
        return [(family, kind, proto, "", (_PUBLIC_IP, port))]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(sys, "argv", ["-c", _HOST])
    with pytest.raises(socket.gaierror, match="mock timeout"):
        exec(target._DNS, {})
    assert families == [socket.AF_INET, socket.AF_INET6]


def test_tls_child_uses_system_trust_hostname_and_only_tls13(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    context = ssl.create_default_context()
    calls: list[str] = []

    class TCP:
        def settimeout(self, timeout: float) -> None:
            assert timeout == 4

        def connect(self, peer: tuple[str, int]) -> None:
            assert peer == (_PUBLIC_IP, 443)
            calls.append("connect")

        def version(self) -> str:
            return "TLSv1.3"

        def getpeername(self) -> tuple[str, int]:
            return (_PUBLIC_IP, 443)

    tcp = TCP()

    def wrap_socket(connection: TCP, *, server_hostname: str) -> nullcontext[TCP]:
        assert connection is tcp and server_hostname == _SNI
        assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
        assert context.minimum_version == context.maximum_version == ssl.TLSVersion.TLSv1_3
        calls.append("handshake")
        return nullcontext(tcp)

    def socket_factory(family: int, kind: int) -> nullcontext[TCP]:
        assert family == socket.AF_INET and kind == socket.SOCK_STREAM
        return nullcontext(tcp)

    monkeypatch.setattr(socket, "socket", socket_factory)
    monkeypatch.setattr(ssl, "create_default_context", lambda: context)
    monkeypatch.setattr(context, "wrap_socket", wrap_socket)
    monkeypatch.setattr(sys, "argv", ["-c", _PUBLIC_IP, _SNI, "4"])
    exec(target._TLS, {})
    assert calls == ["connect", "handshake"]
