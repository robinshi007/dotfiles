"""Opt-in, offline native acceptance for the generated sing-box profiles."""

import argparse
import hashlib
import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from secrets import token_hex
from select import select
from tempfile import TemporaryDirectory
from threading import Lock, Thread
from time import monotonic, sleep
from typing import NoReturn
from uuid import uuid4

PINS = {
    "1.14.5": "ca57e405be6b7dc79a0efa91823a0cc4d81138cbe4a9aacbfd749c65e6fca3b2",
    "1.14.6": "273e16c1c7881bee94d71e2e38f5bbb5e14971995fd8dd4e145394bf6d23311b",
}
# Debian caddy 2.6.2-12+deb13u1 amd64, extracted from the previously verified .deb.
CADDY_SHA256 = "43c709fc86caeab63a9fc1677d15868039c4f4eaf3ef4e5c1328f46af799a589"
CADDY_DOMAINS = ("vless-fixture.test", "trojan-fixture.test")
LOOPBACK = "127.0.0.1"
# Product config requires a public IPv4 literal. Assign it only to the new namespace's lo.
TLS_IP = "192.0.0.9"
TLS_NAME = "reality-fixture.test"
NATIVE_PORT = 8443
ENV = {"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"}


class Failure(Exception):
    """Only fixed, redacted labels may be reported."""


def require(condition: bool, label: str) -> None:
    if not condition:
        raise Failure(label)


def command(*args: str | Path) -> bytes:
    return subprocess.check_output(
        args, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENV, timeout=10
    )


def stage_binary(archive: Path, work: Path, version: str) -> tuple[Path, str]:
    binary = work / version
    member_name = f"sing-box-{version}-linux-amd64/sing-box"
    binary_digest = hashlib.sha256()
    with archive.open("rb") as original, (work / "archive.tmp").open("w+b") as staged:
        shutil.copyfileobj(original, staged)
        staged.seek(0)
        require(hashlib.file_digest(staged, "sha256").hexdigest() == PINS[version], "archive-pin")
        staged.seek(0)
        with tarfile.open(fileobj=staged, mode="r:gz") as tar:
            member = tar.getmember(member_name)
            require(member.isfile(), "archive-member")
            source = tar.extractfile(member)
            if source is None:
                raise Failure("archive-member")
            with source, binary.open("xb") as destination:
                while chunk := source.read(1024 * 1024):
                    binary_digest.update(chunk)
                    destination.write(chunk)
    (work / "archive.tmp").unlink()
    binary.chmod(0o500)
    require(
        command(binary, "version").splitlines()[0] == f"sing-box version {version}".encode(),
        "binary-version",
    )
    return binary, binary_digest.hexdigest()


def stage_caddy(source: Path, work: Path) -> Path:
    binary = work / "caddy"
    shutil.copyfile(source, binary)
    with binary.open("rb") as staged:
        require(hashlib.file_digest(staged, "sha256").hexdigest() == CADDY_SHA256, "caddy-pin")
    binary.chmod(0o500)
    return binary


@contextmanager
def process(*args: str | Path) -> Iterator[subprocess.Popen[bytes]]:
    with subprocess.Popen(
        args,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=ENV,
    ) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)


def ready(child: subprocess.Popen[bytes], host: str, port: int) -> None:
    deadline = monotonic() + 5
    while child.poll() is None and monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.25):
                return
        except OSError:
            sleep(0.025)
    raise Failure("listener-readiness")


@contextmanager
def tls_target(work: Path) -> Iterator[subprocess.Popen[bytes]]:
    cert, key = work / "tls.pem", work / "tls.key"
    command(
        "/usr/bin/openssl",
        "req",
        *"-x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1".split(),
        "-subj",
        f"/CN={TLS_NAME}",
        "-addext",
        f"subjectAltName=DNS:{TLS_NAME}",
        "-keyout",
        key,
        "-out",
        cert,
    )
    with process(
        "/usr/bin/openssl",
        "s_server",
        "-accept",
        f"{TLS_IP}:443",
        "-cert",
        cert,
        "-key",
        key,
        *"-tls1_3 -alpn h2,http/1.1 -www".split(),
    ) as child:
        ready(child, TLS_IP, 443)
        context = ssl.create_default_context(cafile=str(cert))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        with socket.create_connection((TLS_IP, 443), timeout=5) as connection:
            with context.wrap_socket(connection, server_hostname=TLS_NAME) as tls:
                require(tls.version() == "TLSv1.3", "target-tls")
        yield child


@contextmanager
def caddy_site(
    binary: Path, work: Path, paths: tuple[str, str]
) -> Iterator[tuple[subprocess.Popen[bytes], ssl.SSLContext, Path]]:
    from lhm.core import caddy_files
    from lhm.core.caddy_config import ManagedConfig

    rendered = caddy_files.render_config(ManagedConfig(None, CADDY_DOMAINS, paths))
    global_options = (
        f"\tadmin unix/{caddy_files.ADMIN_SOCKET}|0600\n\tauto_https disable_redirects\n"
    )
    require(rendered.count(global_options) == 1, "caddy-render")
    # Keep rendered WS sites verbatim. Scope Caddy away from the TLS target's address.
    managed = rendered.replace(
        global_options,
        f"\tadmin off\n\tdefault_bind {LOOPBACK}\n\tauto_https disable_redirects\n"
        "\tlocal_certs\n\tskip_install_trust\n",
        1,
    )
    (work / "managed.caddy").write_text(managed, encoding="ascii")
    config = work / "Caddyfile"
    config.write_text("import managed.caddy\n", encoding="ascii")
    with process(binary, "run", "--config", config, "--adapter", "caddyfile") as child:
        ready(child, LOOPBACK, 443)
        ca = work / ".local/share/caddy/pki/authorities/local/root.crt"
        deadline = monotonic() + 5
        while not ca.is_file() and child.poll() is None and monotonic() < deadline:
            sleep(0.025)
        require(ca.is_file(), "caddy-local-ca")
        context = ssl.create_default_context(cafile=str(ca))
        for domain in CADDY_DOMAINS:
            deadline = monotonic() + 5
            while child.poll() is None and monotonic() < deadline:
                try:
                    with socket.create_connection((LOOPBACK, 443), timeout=1) as connection:
                        with context.wrap_socket(connection, server_hostname=domain):
                            break
                except OSError:
                    sleep(0.025)
            else:
                raise Failure("caddy-tls-readiness")
        yield child, context, ca


def websocket_status(context: ssl.SSLContext, sni: str, host: str, path: str) -> int:
    with socket.create_connection((LOOPBACK, 443), timeout=3) as connection:
        with context.wrap_socket(connection, server_hostname=sni) as tls:
            tls.sendall(
                (
                    f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                    "Connection: Upgrade\r\nUpgrade: websocket\r\n"
                    "Sec-WebSocket-Version: 13\r\n"
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                ).encode("ascii")
            )
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                if response.status == 101:
                    require(
                        response.getheader("Sec-WebSocket-Accept")
                        == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
                        "caddy-websocket-accept",
                    )
                return response.status


def verify_caddy(context: ssl.SSLContext, paths: tuple[str, str]) -> None:
    for i, label in enumerate(("vless", "trojan")):
        sni, other = CADDY_DOMAINS[i], CADDY_DOMAINS[1 - i]
        own_path, cross_path = paths[i], paths[1 - i]
        for host, path, expected in (
            (sni, own_path, 101),
            (sni, cross_path, 404),
            (sni, "/_lhm-unassigned", 404),
            (other, cross_path, 421),
        ):
            require(
                websocket_status(context, sni, host, path) == expected, f"caddy-{label}-{expected}"
            )


class ProtectedHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = self.path.encode("ascii")
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


class ProtectedHTTP(HTTPServer):
    def __init__(self) -> None:
        super().__init__((LOOPBACK, 0), ProtectedHandler)
        self._lock = Lock()
        self._connections = 0

    @property
    def connections(self) -> int:
        with self._lock:
            return self._connections

    def get_request(self) -> tuple[socket.socket, tuple[str, int]]:
        connection, address = super().get_request()
        with self._lock:
            self._connections += 1
        connection.settimeout(2)
        return connection, address

    def handle_error(self, request: object, client_address: object) -> None:
        pass


def exchange(proxy: int, upstream: ProtectedHTTP, *, allowed: bool) -> None:
    before = upstream.connections
    path = "/" + token_hex(16)
    url = f"http://{LOOPBACK}:{upstream.server_port}{path}"
    client = http.client.HTTPConnection(LOOPBACK, proxy, timeout=3)
    try:
        # Connect and submit before the rejection path: an absent local proxy cannot pass.
        client.connect()
        client.request("GET", url)
        try:
            response = client.getresponse()
            matched = response.status == 200 and response.read(128) == path.encode("ascii")
        except (OSError, http.client.HTTPException):
            matched = False
    finally:
        client.close()
    if allowed:
        require(matched and upstream.connections == before + 1, "positive-upstream")
    else:
        # Observe beyond the rejected HTTP exchange, including TCP accepts with no request.
        sleep(0.5)
        require(not matched and upstream.connections == before, "negative-upstream")


def client_config(
    port: int, endpoint: str, uuid: str, flow: str, server_name: str, key: str, short_id: str
) -> dict[str, object]:
    host, endpoint_port = endpoint.rsplit(":", 1)
    require((host, int(endpoint_port)) == (LOOPBACK, NATIVE_PORT), "generated-endpoint")
    outbound = {
        "type": "vless",
        "server": host,
        "server_port": int(endpoint_port),
        "uuid": uuid,
        "flow": flow,
        "tls": {
            "enabled": True,
            "server_name": server_name,
            "utls": {"enabled": True, "fingerprint": "chrome"},
            "reality": {"enabled": True, "public_key": key, "short_id": short_id},
        },
    }
    return {
        "inbounds": [{"type": "mixed", "listen": LOOPBACK, "listen_port": port}],
        "outbounds": [outbound],
    }


def verify_profile(binary: Path, expected_digest: str, work: Path, caddy: Path | None) -> None:
    from lhm.core.singbox_profile import (
        add_reality,
        extract_paths,
        extract_reality,
        generate_config,
    )
    from lhm.core.singbox_reality import RealitySettings, generate_keypair

    settings = RealitySettings(f"{LOOPBACK}:{NATIVE_PORT}", TLS_NAME, f"{TLS_NAME}:443")
    with binary.open("rb") as executable:
        keys = generate_keypair(executable.fileno(), expected_digest)
        wrong_key = generate_keypair(executable.fileno(), expected_digest).public_key
    # Supply an isolated target proof input to the real generator; never replace the
    # resulting native handshake target, authentication or any other config field.
    data = add_reality(generate_config(), settings, TLS_IP, keys)
    profile = extract_reality(data)
    if profile is None:
        raise Failure("generated-profile")
    server = work / "server.json"
    server.write_bytes(data)
    command(binary, "check", "-c", server)

    wrong_uuid = str(uuid4())
    short = bytes.fromhex(profile.short_id)
    wrong_short = bytes([short[0] ^ 1]).hex() + short[1:].hex()
    if int(wrong_short, 16) == 0:
        wrong_short = "02" + short[1:].hex()
    require(wrong_uuid != profile.uuid and wrong_key != keys.public_key, "negative-credentials")
    valid = (profile.uuid, keys.public_key, profile.short_id)
    cases = (
        ("valid-before", valid, True),
        ("wrong-uuid", (wrong_uuid, valid[1], valid[2]), False),
        ("wrong-public-key", (valid[0], wrong_key, valid[2]), False),
        ("wrong-short-id", (valid[0], valid[1], wrong_short), False),
        ("valid-after", valid, True),
    )
    paths = extract_paths(data)
    caddy_runtime = caddy_site(caddy, work, paths) if caddy else nullcontext()
    with tls_target(work) as tls, ProtectedHTTP() as upstream, caddy_runtime as web:
        thread = Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        try:
            with process(binary, "run", "-c", server) as backend:
                ready(backend, LOOPBACK, NATIVE_PORT)
                for port, (case, (uuid, key, short_id), allowed) in enumerate(cases, 10801):
                    client = work / "client.json"
                    config = client_config(
                        port,
                        settings.endpoint,
                        uuid,
                        profile.flow,
                        profile.server_name,
                        key,
                        short_id,
                    )
                    client.write_text(json.dumps(config), encoding="utf-8")
                    try:
                        command(binary, "check", "-c", client)
                        with process(binary, "run", "-c", client) as frontend:
                            ready(frontend, LOOPBACK, port)
                            exchange(port, upstream, allowed=allowed)
                            if web and case == "valid-before":
                                verify_caddy(web[1], paths)
                            require(
                                all(child.poll() is None for child in (frontend, backend, tls)),
                                "child-liveness",
                            )
                            if web:
                                require(web[0].poll() is None, "caddy-liveness")
                    except Exception:
                        raise Failure(case) from None
                    print(f"PASS {binary.name} {case}", flush=True)
        finally:
            upstream.shutdown()
            thread.join()
        require(
            upstream.connections == 2 and not select([upstream], [], [], 0)[0],
            "final-upstream-count",
        )
        if web:
            print(f"PASS {binary.name} caddy-coexistence", flush=True)


def websocket_client_config(
    port: int, kind: str, domain: str, path: str, auth_field: str, auth: str, ca: Path
) -> dict[str, object]:
    return {
        "certificate": {"store": "none", "certificate_path": str(ca)},
        "inbounds": [{"type": "mixed", "listen": LOOPBACK, "listen_port": port}],
        "outbounds": [
            {
                "type": kind,
                "server": LOOPBACK,
                "server_port": 443,
                auth_field: auth,
                "tls": {"enabled": True, "server_name": domain},
                "transport": {"type": "ws", "path": path, "headers": {"Host": domain}},
            }
        ],
    }


def verify_websocket(binary: Path, work: Path, caddy: Path) -> None:
    from lhm.core.singbox_profile import TROJAN_PORT, VLESS_PORT, extract_paths, generate_config

    data = generate_config()
    paths = extract_paths(data)
    inbounds = {inbound["type"]: inbound for inbound in json.loads(data)["inbounds"]}
    require(inbounds.keys() == {"vless", "trojan"}, "ws-only-profile")
    server = work / "ws-server.json"
    server.write_bytes(data)
    command(binary, "check", "-c", server)
    with ProtectedHTTP() as upstream:
        thread = Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        try:
            with (
                caddy_site(caddy, work, paths) as (web, context, ca),
                process(binary, "run", "-c", server) as backend,
            ):
                ready(backend, LOOPBACK, VLESS_PORT)
                ready(backend, LOOPBACK, TROJAN_PORT)
                protocols = (("vless", "uuid", str(uuid4())), ("trojan", "password", token_hex(32)))
                for i, (kind, field, wrong) in enumerate(protocols):
                    domain, path = CADDY_DOMAINS[i], paths[i]
                    port = 10811 + i
                    valid = inbounds[kind]["users"][0][field]
                    require(isinstance(valid, str) and wrong != valid, "ws-negative-credential")
                    for case, auth, allowed in (
                        ("valid-before", valid, True),
                        ("wrong-auth", wrong, False),
                        ("valid-after", valid, True),
                    ):
                        label = f"ws-{kind}-{case}"
                        client = work / "ws-client.json"
                        config = websocket_client_config(port, kind, domain, path, field, auth, ca)
                        client.write_text(json.dumps(config), encoding="utf-8")
                        try:
                            command(binary, "check", "-c", client)
                            with process(binary, "run", "-c", client) as frontend:
                                ready(frontend, LOOPBACK, port)
                                exchange(port, upstream, allowed=allowed)
                                if not allowed:
                                    require(
                                        websocket_status(context, domain, domain, path) == 101,
                                        "ws-route-liveness",
                                    )
                                require(
                                    all(child.poll() is None for child in (frontend, backend, web)),
                                    "ws-child-liveness",
                                )
                        except Exception:
                            raise Failure(label) from None
                        print(f"PASS {binary.name} {label}", flush=True)
        finally:
            upstream.shutdown()
            thread.join()
        require(
            upstream.connections == 4 and not select([upstream], [], [], 0)[0],
            "ws-final-upstream-count",
        )
    print(f"PASS {binary.name} ws-authentication", flush=True)


def isolated(mode: str, parent_net: str, inputs: list[str]) -> int:
    require(
        mode in {"--prerequisites", "--isolated-acceptance", "--websocket-only"},
        "opt-in-or-arguments",
    )
    require(os.uname().machine == "x86_64", "linux-amd64")
    require(
        os.getpid() == 1
        and os.readlink("/proc/self/ns/net") != parent_net
        and {name for _, name in socket.if_nameindex()} == {"lo"},
        "namespace",
    )
    command("/usr/sbin/ip", "link", "set", "lo", "up")
    command("/usr/sbin/ip", "addr", "add", f"{TLS_IP}/32", "dev", "lo")
    os.umask(0o077)
    temp_parent = "/tmp/opencode" if Path("/tmp/opencode").is_dir() else "/tmp"
    with TemporaryDirectory(prefix="lhm-reality-", dir=temp_parent) as temporary:
        work = Path(temporary)
        ENV.update({"HOME": str(work), "TMPDIR": str(work)})
        if mode == "--websocket-only":
            require(len(inputs) == 2, "opt-in-or-arguments")
            sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
            binary, _ = stage_binary(Path(inputs[0]), work, "1.14.5")
            caddy = stage_caddy(Path(inputs[1]), work)
            verify_websocket(binary, work, caddy)
            return 0
        binaries = [
            stage_binary(Path(archive), work, version)
            for version, archive in zip(PINS, inputs[:2], strict=True)
        ]
        if mode == "--prerequisites":
            with tls_target(work):
                print("PASS prerequisites")
        else:
            sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
            caddy = stage_caddy(Path(inputs[2]), work) if len(inputs) == 3 else None
            for binary, digest in binaries:
                try:
                    web = caddy if binary.name == "1.14.6" else None
                    verify_profile(binary, digest, work, web)
                    if web:
                        verify_websocket(binary, work, web)
                except Failure as exc:
                    raise Failure(f"{binary.name} {exc}") from None
            print("PASS generated-profile")
    return 0


class RedactedParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise Failure("opt-in-or-arguments")


def main(args: list[str]) -> int:
    if len(args) in {5, 6} and args[0] == "_isolated":
        return isolated(args[1], args[2], args[3:])
    parser = RedactedParser(add_help=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prerequisites", action="store_true")
    mode.add_argument("--isolated-acceptance", action="store_true")
    mode.add_argument("--websocket-only", action="store_true")
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path, nargs="?")
    parser.add_argument("--caddy", type=Path)
    options = parser.parse_args(args)
    require(not options.prerequisites or options.caddy is None, "opt-in-or-arguments")
    if options.websocket_only:
        require(options.candidate is None and options.caddy is not None, "opt-in-or-arguments")
        selected = "--websocket-only"
    else:
        require(options.candidate is not None, "opt-in-or-arguments")
        selected = "--prerequisites" if options.prerequisites else "--isolated-acceptance"
    unshare = "/usr/bin/unshare --user --map-root-user --net --pid --fork --kill-child"
    result = subprocess.run(
        [
            *unshare.split(),
            sys.executable,
            "-IB",
            Path(__file__).resolve(),
            "_isolated",
            selected,
            os.readlink("/proc/self/ns/net"),
            options.baseline.resolve(),
            *([options.candidate.resolve()] if options.candidate else []),
            *([options.caddy.resolve()] if options.caddy else []),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=ENV,
        timeout=120,
        check=False,
    )
    if not result.stdout:
        raise Failure("namespace-or-runtime")
    sys.stdout.buffer.write(result.stdout)
    return result.returncode


if __name__ == "__main__":
    try:
        status = main(sys.argv[1:])
    except Failure as exc:
        print(f"FAIL {exc}")
        status = 1
    except (Exception, KeyboardInterrupt):
        print("FAIL runtime")
        status = 1
    raise SystemExit(status)
