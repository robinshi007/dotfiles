"""Opt-in, offline acceptance for a pinned Caddy/CrowdSec lab stack."""

import fcntl
import hashlib
import http.client
import json
import os
import re
import resource
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from typing import BinaryIO, Protocol

SENTINEL = Path("/run/lhm-waf-disposable")
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
NETNS = Path("/proc/self/ns/net")
PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
LAPI, APPSEC, EDGE, CONTROL = 8081, 7422, 18880, 18881
PEER, OTHER_PEER = "127.0.0.2", "127.0.0.3"
SITE = "waf-acceptance.test"
GUARDED, OTHER_ROUTE, LIMIT = "/candidate", "/probe", 10
HEADER = {"X-Lhm-Waf-Diagnostic": "block"}
BINARIES = {"caddy", "crowdsec", "cscli"}
REQUIRED = BINARIES | {"fixtures/config.yaml", "fixtures/acquis.yaml"}
MACHINE_CREDS = "fixtures/local_api_credentials.yaml"
STRICT_CONFIG = "trial-Caddyfile"
STRICT_HANDLER = "http.handlers.lhm_appsec_strict"
STRICT_LAPI, STRICT_APPSEC, STRICT_BACKEND = 18081, 17422, 18882
STRICT_SEAM = Path(__file__).resolve().parent / "waf-strict/trial/Caddyfile"
STRICT_ARTIFACTS = STRICT_SEAM.parents[1] / "artifact-sha256.json"
# Independently reviewed header-guard build (linux/amd64; GOAMD64=v1).
STRICT_ARTIFACTS_SHA256 = "7f84eeb9c2331bf8920a64ff7c0dbc95d1721a8ba2fe7174ac5c52ff418a3780"
MODULES = {
    b"crowdsec",
    b"http.handlers.crowdsec",
    b"http.handlers.appsec",
    b"http.handlers.rate_limit",
}


class TrialCaddy(Protocol):
    def await_failure(self, timeout: float) -> None: ...


type TrialCaddyStart = Callable[[ExitStack, Path, Path, bytes], TrialCaddy]


class Skip(Exception):
    pass


class Failed(Exception):
    pass


class QualificationFailed(Failed):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise Failed(message)


def tool(name: str) -> str:
    path = shutil.which(name, path=PATH)
    if path is None:
        raise Skip(f"{name} is unavailable")
    return path


def attested_guest(*, isolated: bool = False) -> None:
    if not isolated and os.geteuid() == 0:
        raise Skip("run from a non-root disposable guest console")
    try:
        info = SENTINEL.lstat()
        valid = (
            stat.S_ISREG(info.st_mode)
            # The outer process sees the real root owner. VM root is unmapped
            # in the inner user namespace and cannot equal its sole mapped UID.
            and (info.st_uid != 0 if isolated else info.st_uid == 0)
            and not info.st_mode & 0o222
            and 0 < info.st_size <= 64
            and SENTINEL.read_bytes() == BOOT_ID.read_bytes()
        )
    except OSError:
        valid = False
    if not valid:
        raise Skip("missing or invalid root-owned, current-boot disposable guest attestation")
    detect = tool("systemd-detect-virt")
    for flag, expected in (("--vm", 0), ("--container", 1)):
        result = subprocess.run(
            [detect, flag, "--quiet"], env={"PATH": PATH}, timeout=3, check=False
        )
        if result.returncode != expected:
            raise Skip("a detectable VM, not a container, is required")


def pins(
    assets: Path, *, strict_pin: str | None = None, verified: dict[str, str] | None = None
) -> dict[str, Path]:
    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        values = dict(pairs)
        require(len(values) == len(pairs), "duplicate asset pin")
        return values

    try:
        data = (assets / "sha256.json").read_bytes()
        if strict_pin is not None:
            require(hashlib.sha256(data).hexdigest() == strict_pin, "strict manifest pin mismatch")
        manifest = json.loads(data, object_pairs_hook=unique)
    except FileNotFoundError:
        raise Skip("missing asset manifest sha256.json") from None
    except ValueError:
        raise Failed("invalid asset manifest") from None
    require(isinstance(manifest, dict), "asset manifest must be a JSON object")
    required = REQUIRED | ({STRICT_CONFIG} if strict_pin is not None else set())
    if not required <= manifest.keys():
        raise Skip("manifest lacks required binary or fixture pins")
    if strict_pin is not None:
        reviewed = STRICT_ARTIFACTS.read_bytes()
        require(
            hashlib.sha256(reviewed).hexdigest() == STRICT_ARTIFACTS_SHA256,
            "strict artifact manifest differs from the independently reviewed pin",
        )
        for name, expected in json.loads(reviewed).items():
            require(manifest[name] == expected, f"strict bundle pin does not match reviewed {name}")
    result: dict[str, Path] = {}
    for name, sha256 in sorted(manifest.items()):
        relative = Path(name)
        fixture = (
            re.fullmatch(r"fixtures/(?:[a-zA-Z0-9._-]+/)*[a-zA-Z0-9._-]+", name)
            and ".." not in relative.parts
            and name != MACHINE_CREDS
            and relative.suffix in {".yaml", ".yml", ".json"}
        )
        require(name in required or bool(fixture), "invalid pinned asset name")
        require(
            isinstance(sha256, str) and bool(re.fullmatch(r"[a-f0-9]{64}", sha256)),
            "invalid SHA-256 pin",
        )
        path = assets / relative
        if not path.exists():
            raise Skip("a pinned binary or fixture is missing")
        require(path.resolve() == path and path.is_file(), "assets must be regular files")
        with path.open("rb") as source:
            require(
                hashlib.file_digest(source, "sha256").hexdigest() == sha256,
                f"SHA-256 mismatch: {name}",
            )
        if name in BINARIES:
            require(os.access(path, os.X_OK), f"pinned binary is not executable: {name}")
        result[name] = path
        if verified is not None:
            verified[name] = sha256
    return result


def run(stage: str, args: list[str | Path], work: Path, env: dict[str, str]) -> bytes:
    try:
        return subprocess.run(
            args,
            cwd=work,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=15,
            check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        raise Failed(f"{stage} failed") from None


def stop(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def start(
    stack: ExitStack,
    stage: str,
    args: list[str | Path],
    port: int,
    work: Path,
    env: dict[str, str],
    *,
    config_input: BinaryIO | None = None,
) -> subprocess.Popen[bytes]:
    proc = subprocess.Popen(
        args,
        cwd=work,
        env=env,
        stdin=config_input if config_input is not None else subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    stack.callback(stop, proc)
    wait_listener(proc, stage, port)
    return proc


def wait_listener(proc: subprocess.Popen[bytes], stage: str, port: int) -> None:
    deadline = monotonic() + 15
    while proc.poll() is None and monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return
        except ConnectionRefusedError:
            sleep(0.05)
    raise Failed(f"{stage} did not listen on loopback port {port}")


def unavailable(port: int) -> None:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            raise Failed(f"loopback port {port} is unexpectedly still listening")
    except ConnectionRefusedError:
        pass


@dataclass(frozen=True)
class Observation:
    status: int | None
    body: bytes
    hits: int


class Counter:
    def __init__(self, stack: ExitStack, *, port: int = 0) -> None:
        self.hits = 0
        self.status = 200
        self.lock = threading.Lock()
        counter = self

        class Backend(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                with counter.lock:
                    counter.hits += 1
                    status = counter.status
                self.send_response(status)
                self.end_headers()
                if status == 200:
                    self.wfile.write(b"lhm counting backend")

            def log_message(self, format: str, *_args: object) -> None:
                pass

        server = stack.enter_context(HTTPServer(("127.0.0.1", port), Backend))
        self.port = int(server.server_address[1])
        thread = threading.Thread(
            target=server.serve_forever,
            daemon=True,
            kwargs={
                "poll_interval": 0.05,
            },
        )
        thread.start()
        stack.callback(server.shutdown)

    def count(self) -> int:
        with self.lock:
            return self.hits

    def observe(
        self,
        stage: str,
        path: str,
        *,
        port: int = EDGE,
        peer: str = PEER,
        diagnostic: bool = False,
        host: str | None = None,
    ) -> Observation:
        before = self.count()
        headers = dict(HEADER) if diagnostic else {}
        if host is not None:
            headers["Host"] = host
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5, source_address=(peer, 0))
        try:
            conn.request("GET", path, headers=headers)
            response = conn.getresponse()
        except (http.client.RemoteDisconnected, ConnectionResetError):
            return Observation(None, b"", self.count() - before)
        except (OSError, http.client.HTTPException):
            raise Failed(f"{stage}: request did not complete within the HTTP bounds") from None
        else:
            return Observation(response.status, response.read(1024), self.count() - before)
        finally:
            conn.close()

    def get(
        self,
        stage: str,
        path: str,
        status: int | None,
        *,
        port: int = EDGE,
        peer: str = PEER,
        diagnostic: bool = False,
        host: str | None = None,
    ) -> None:
        observed = self.observe(stage, path, port=port, peer=peer, diagnostic=diagnostic, host=host)
        require(
            observed.status == status, f"{stage}: expected HTTP {status}, got {observed.status}"
        )
        require(observed.hits == int(status == 200), f"{stage}: wrong upstream hit count")
        require(
            (observed.body == b"lhm counting backend") == (status == 200),
            f"{stage}: unexpected upstream response marker",
        )


@dataclass(frozen=True)
class LabConfig:
    text: str
    artifact_digest: str
    policy_digest: str
    rendered_digest: str


def digest_file(path: Path) -> str:
    with path.open("rb") as artifact:
        return hashlib.file_digest(artifact, "sha256").hexdigest()


def candidate_config(work: Path, binary: Path, upstream: int) -> LabConfig:
    # -I intentionally excludes PYTHONPATH; use the reviewed checkout, not an installed LHM.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from lhm.core.waf_policy import WafPolicy
    from lhm.modules import caddy, waf

    digest = digest_file(binary)
    policy = WafPolicy(
        version=1,
        site=SITE,
        route=GUARDED,
        method="GET",
        limit=LIMIT,
        window_seconds=60,
        body_max_bytes=1024,
        artifact_sha256=digest,
        expected_modules=tuple(module.decode("ascii") for module in MODULES),
    )
    caddy.ADMIN_SOCKET = work / "admin.sock"
    caddy.ACCESS_LOG = work / "candidate-access.log"
    baseline = caddy.desired_conf(site=SITE, upstream=f"127.0.0.1:{upstream}")
    candidate = waf.render_candidate(current=baseline, policy=policy, opted_in=True)
    waf.check_candidate(candidate, binary=binary)
    text = candidate.caddyfile
    # Change only the lab transport and state paths, not the generated route or WAF app.
    global_part, catchall, rest = text.partition("\nhttp:// {\n")
    _, site, route = rest.partition(f"\n{SITE} {{\n")
    admin = f"admin unix/{caddy.ADMIN_SOCKET}"
    require(
        bool(catchall and site and admin in global_part and str(caddy.ACCESS_LOG) in route),
        "cannot bind the rendered candidate safely inside the lab",
    )
    global_part = global_part.replace(admin, f"{admin}\n\tpersist_config off")
    global_part = global_part.replace(
        "auto_https disable_redirects", "auto_https off\n\tdefault_bind 127.0.0.1"
    )
    return LabConfig(
        f"{global_part}\nhttp://{SITE}:{EDGE} {{\n{route}",
        digest,
        policy.fingerprint,
        hashlib.sha256(text.encode()).hexdigest(),
    )


def response_oracle(backend: Counter, stub: Counter) -> list[str]:
    failures: list[str] = []
    for status in (404, 418):
        with stub.lock:
            before, stub.status = stub.hits, status
        observed = backend.observe(f"AppSec HTTP {status}", GUARDED, peer=OTHER_PEER, host=SITE)
        require(
            stub.count() == before + 1, f"AppSec HTTP {status}: stub not consulted exactly once"
        )
        outcome = "QUALIFICATION FAILED" if observed.hits else "DIAGNOSTIC"
        print(
            f"{outcome}: AppSec HTTP {status}; Caddy HTTP {observed.status}; "
            f"upstream hits={observed.hits}",
            flush=True,
        )
        if observed.hits:
            failures.append(f"candidate reached upstream after AppSec HTTP {status}")
        else:
            require(
                observed.status is not None and 400 <= observed.status < 600,
                f"AppSec HTTP {status}: expected an explicit rejection",
            )
        backend.get("other route remains available during AppSec stub", OTHER_ROUTE, 200, host=SITE)
    return failures


def wait_decision(backend: Counter, status: int) -> None:
    deadline = monotonic() + 75
    while monotonic() < deadline:
        result = backend.observe("streamed decision", GUARDED, host=SITE)
        require(result.status in {200, 403, 429}, "unexpected streamed-decision response")
        require(result.hits == int(result.status == 200), "wrong streamed-decision upstream count")
        if result.status == status:
            return
        sleep(10)
    raise Failed(f"decision stream did not converge to HTTP {status}")


def caddyfile(upstream: int) -> str:
    """Credential-delivery trial only; never feeds the candidate qualification path."""
    return f"""{{
    admin off
    auto_https off
    persist_config off
    default_bind 127.0.0.1
    crowdsec {{
        api_url http://127.0.0.1:{LAPI}
        api_key {{env.LHM_WAF_KEY}}
        appsec_url http://127.0.0.1:{APPSEC}/
        disable_streaming
        enable_hard_fails
        lapi_timeout 2s
        appsec_timeout 2s
    }}
}}
http://127.0.0.1:{EDGE} {{
    route {{
        rate_limit {{
            zone lhm_acceptance {{
                match {{
                    method GET
                    path /limited
                }}
                key {{http.request.remote.host}}
                events 2
                window 1m
            }}
        }}
        crowdsec
        appsec
        reverse_proxy 127.0.0.1:{upstream}
    }}
    handle_errors {{
        respond "{{err.status_text}}" {{err.status_code}}
    }}
}}
http://127.0.0.1:{CONTROL} {{
    reverse_proxy 127.0.0.1:{upstream}
}}
"""


def qualify_candidate(
    stack: ExitStack,
    work: Path,
    binary: Path,
    env: dict[str, str],
    key: bytes,
    cscli: list[Path | str],
    start_lapi: Callable[[], subprocess.Popen[bytes]],
    start_appsec: Callable[[], subprocess.Popen[bytes]],
) -> None:
    backend = Counter(stack)
    lab = candidate_config(work, binary, backend.port)
    from lhm.modules import caddy

    config = work / "Caddyfile"
    config.write_text(lab.text)
    adapt_args = [binary, "adapt", "--config", config, "--adapter", "caddyfile"]
    expected = caddy._fingerprint(run("adapt local candidate", adapt_args, work, env).decode())

    def verify(edge: subprocess.Popen[bytes]) -> None:
        require(edge.poll() is None, "rendered Caddy candidate has exited")
        require(
            digest_file(Path(f"/proc/{edge.pid}/exe")) == lab.artifact_digest,
            "running Caddy does not match the artifact pin",
        )
        deadline = monotonic() + 5
        while edge.poll() is None and monotonic() < deadline:
            try:
                if caddy._fingerprint(caddy._runtime_json(edge.pid)) == expected:
                    return
            except (OSError, caddy.CaddyError):
                pass
            sleep(0.05)
        raise Failed("active handlers/config differ from the adapted local candidate")

    def launch() -> subprocess.Popen[bytes]:
        caddy.ADMIN_SOCKET.unlink(missing_ok=True)  # Our private socket; a fatal exit can leave it.
        edge = start(
            stack,
            "rendered Caddy candidate",
            [binary, "run", "--config", config, "--adapter", "caddyfile"],
            EDGE,
            work,
            {**env, "LHM_CROWDSEC_API_KEY": key.decode("ascii")},
        )
        verify(edge)
        return edge

    lapi = start_lapi()
    appsec = start_appsec()
    edge = launch()
    backend.get("benign GET", GUARDED, 200, host=SITE)
    backend.get("real AppSec diagnostic header", GUARDED, 403, diagnostic=True, host=SITE)
    backend.get("benign GET after AppSec denial", GUARDED, 200, host=SITE)
    decision = [*cscli, "decisions", "add", "--ip", PEER, "--type", "ban"]
    decision += ["--duration", "3m", "--reason", "lhm-waf-acceptance"]
    run("add temporary IP decision", decision, work, env)
    wait_decision(backend, 403)
    backend.get("other peer unaffected by decision", GUARDED, 200, peer=OTHER_PEER, host=SITE)
    run("delete local decision", [*cscli, "decisions", "delete", "--ip", PEER], work, env)
    wait_decision(backend, 200)

    stop(edge)
    edge = launch()
    for _ in range(LIMIT):
        backend.get("rate allowance", GUARDED, 200, host=SITE)
    backend.get("rate exhausted", GUARDED, 429, host=SITE)
    backend.get("other route not rate-limited", OTHER_ROUTE, 200, host=SITE)
    backend.get("other peer has own budget", GUARDED, 200, peer=OTHER_PEER, host=SITE)

    stop(appsec)
    unavailable(APPSEC)
    require(lapi.poll() is None, "LAPI exited during AppSec-only outage")
    with socket.create_connection(("127.0.0.1", LAPI), timeout=1):
        pass
    backend.get("AppSec connection refusal", GUARDED, 500, peer=OTHER_PEER, host=SITE)
    backend.get("other route during AppSec outage", OTHER_ROUTE, 200, host=SITE)
    with ExitStack() as stub_scope:
        failures = response_oracle(backend, Counter(stub_scope, port=APPSEC))
    verify(edge)
    appsec = start_appsec()
    backend.get("AppSec recovery", GUARDED, 200, peer=OTHER_PEER, host=SITE)
    backend.get("AppSec again enforces", GUARDED, 403, peer=OTHER_PEER, diagnostic=True, host=SITE)

    stop(lapi)
    unavailable(LAPI)
    require(appsec.poll() is None, "AppSec exited before the LAPI failure probe")
    try:
        edge.wait(timeout=75)  # Observe at least one configured 60 s streaming interval.
    except subprocess.TimeoutExpired:
        result = backend.observe("LAPI-only outage", GUARDED, peer=OTHER_PEER, host=SITE)
        print(
            f"DIAGNOSTIC: LAPI offline; guarded HTTP {result.status}; upstream hits={result.hits}",
            flush=True,
        )
        if result.hits or result.status is None or not 400 <= result.status < 600:
            failures.append("guarded route did not reject while LAPI was unavailable")
        backend.get("other route during LAPI outage", OTHER_ROUTE, 200, host=SITE)
        stop(edge)
    else:
        unavailable(EDGE)
        print("DIAGNOSTIC: LAPI outage stopped Caddy; both routes unavailable", flush=True)
        failures.append("LAPI outage took the other route offline")
    stop(appsec)
    start_lapi()
    start_appsec()
    edge = launch()
    backend.get("guarded route recovers", GUARDED, 200, host=SITE)
    backend.get("AppSec still enforces after restart", GUARDED, 403, diagnostic=True, host=SITE)
    backend.get("other route recovers", OTHER_ROUTE, 200, host=SITE)
    verify(edge)
    print(
        f"LAB ONLY (not reusable): artifact={lab.artifact_digest} policy={lab.policy_digest} "
        f"rendered={lab.rendered_digest} active_handlers_config={expected}",
        flush=True,
    )
    if failures:
        raise QualificationFailed("; ".join(failures))


def strict_release(output: bytes) -> bool:
    versions = [line for line in output.splitlines() if line.startswith(b"version:")]
    return versions == [b"version: v1.8.1-909b5157"]


def strict_anomaly(backend: Counter, stub: Counter, status: int) -> None:
    with stub.lock:
        before, stub.status = stub.hits, status
    result = backend.observe(f"strict: local AppSec HTTP {status}", GUARDED)
    print(
        f"STRICT TRIAL: AppSec HTTP {status}; Caddy HTTP {result.status}; "
        f"upstream hits={result.hits}",
        flush=True,
    )
    require(
        stub.count() == before + 1 and result.status == 503 and result.hits == 0,
        f"strict: AppSec HTTP {status} did not produce 503 with zero upstream hits",
    )


def strict_trial(
    stack: ExitStack,
    work: Path,
    assets: dict[str, Path],
    verified: dict[str, str],
    env: dict[str, str],
    key: bytes,
    start_lapi: Callable[[], subprocess.Popen[bytes]],
    start_appsec: Callable[[], subprocess.Popen[bytes]],
) -> None:
    secret_free = assets[STRICT_CONFIG].read_bytes()
    require(
        hashlib.sha256(secret_free).hexdigest() == verified[STRICT_CONFIG]
        and secret_free == STRICT_SEAM.read_bytes(),
        "trial config does not match the pinned fixed HTTP/1 seam",
    )
    binary = assets["caddy"]
    conf = work / STRICT_CONFIG
    conf.write_bytes(secret_free)
    adapted = run(
        "adapt pinned strict trial",
        [binary, "adapt", "--config", conf, "--adapter", "caddyfile"],
        work,
        env,
    )
    # Run from these exact bytes, not an editable config path. The fixed seam
    # intentionally has no admin endpoint, so this is a launch check.
    fd = os.memfd_create("lhm-waf-strict-config", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    with os.fdopen(fd, "w+b") as config:
        config.write(adapted)
        config.flush()
        fcntl.fcntl(
            fd,
            fcntl.F_ADD_SEALS,
            fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL,
        )
        config.seek(0)
        lapi = start_lapi()
        appsec = start_appsec()
        backend = Counter(stack, port=STRICT_BACKEND)
        edge = start(
            stack,
            "pinned strict trial Caddy",
            [binary, "run", "--config", "-"],
            EDGE,
            work,
            {**env, "LHM_TRIAL_APPSEC_KEY": key.decode("ascii")},
            config_input=config,
        )

    def verify(proc: subprocess.Popen[bytes], name: str) -> None:
        require(
            proc.poll() is None and digest_file(Path(f"/proc/{proc.pid}/exe")) == verified[name],
            f"running {name} does not match the strict trial artifact pin",
        )

    for proc, name in ((edge, "caddy"), (lapi, "crowdsec"), (appsec, "crowdsec")):
        verify(proc, name)
    backend.get("strict: real CrowdSec allow", GUARDED, 200)
    backend.get("strict: real CrowdSec diagnostic deny", GUARDED, 403, diagnostic=True)
    stop(appsec)
    unavailable(STRICT_APPSEC)
    backend.get("strict: connection refusal", GUARDED, 503)
    with ExitStack() as stub_scope:
        stub = Counter(stub_scope, port=STRICT_APPSEC)
        for status in (404, 418):
            strict_anomaly(backend, stub, status)
    verify(start_appsec(), "crowdsec")
    backend.get("strict: real CrowdSec recovers", GUARDED, 200)
    backend.get("strict: real CrowdSec still denies", GUARDED, 403, diagnostic=True)
    verify(edge, "caddy")
    print(
        f"STRICT TRIAL ONLY: caddy={verified['caddy']} crowdsec={verified['crowdsec']} "
        f"config={verified[STRICT_CONFIG]} loaded_json={hashlib.sha256(adapted).hexdigest()}",
        flush=True,
    )


def accept(
    work: Path,
    assets: dict[str, Path],
    *,
    backend_port: int = 0,
    trial_caddy_start: TrialCaddyStart | None = None,
    trial_credential_guard: Callable[[], None] | None = None,
    strict_verified: dict[str, str] | None = None,
) -> None:
    require(
        (trial_caddy_start is None) == (trial_credential_guard is None),
        "the trial requires a credential guard",
    )
    require(
        strict_verified is None or trial_caddy_start is None,
        "strict and credential trial flavors cannot be combined",
    )
    env: dict[str, str] = dict.fromkeys(
        ("HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR"),
        str(work),
    )
    env["PATH"] = PATH
    for name, source in assets.items():
        if name.startswith("fixtures/"):
            dest = work / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            data = source.read_bytes()
            if strict_verified is not None:
                require(
                    hashlib.sha256(data).hexdigest() == strict_verified[name],
                    f"strict fixture no longer matches pin: {name}",
                )
            text = data.decode().replace("@WORK@", str(work))
            if strict_verified is not None:
                text = text.replace("@LAPI@", str(STRICT_LAPI)).replace(
                    "@APPSEC@", str(STRICT_APPSEC)
                )
            dest.write_text(text)
    for directory in ("fixtures/acquis.d", "fixtures/hub", "data"):
        (work / directory).mkdir(exist_ok=True)
    config = work / "fixtures/config.yaml"
    crowdsec = [assets["crowdsec"], "-c", config]
    cscli = [assets["cscli"], "-c", config]
    caddy = assets["caddy"]
    modules = run("Caddy module inventory", [caddy, "list-modules"], work, env).splitlines()
    if strict_verified is None:
        require(MODULES <= set(modules), "pinned Caddy lacks required stock WAF modules")
    else:
        require(
            digest_file(caddy) == strict_verified["caddy"]
            and {b"crowdsec", STRICT_HANDLER.encode()} <= set(modules)
            and b"http.handlers.appsec" not in modules,
            "strict trial requires the patched handler, not stock AppSec",
        )
        for name in ("crowdsec", "cscli"):
            flag = "-version" if name == "crowdsec" else "version"
            require(
                digest_file(assets[name]) == strict_verified[name]
                and strict_release(run(f"{name} version", [assets[name], flag], work, env)),
                f"strict trial requires pinned {name} v1.8.1",
            )
    if trial_credential_guard is not None:
        trial_credential_guard()
    run(
        "register disposable machine",
        [
            *cscli,
            "machines",
            "add",
            "--auto",
            "--force",
            "--file",
            work / MACHINE_CREDS,
        ],
        work,
        env,
    )
    if trial_credential_guard is not None:
        trial_credential_guard()
    key = run(
        "register disposable bouncer",
        [
            *cscli,
            "bouncers",
            "add",
            "lhm-waf-acceptance",
            "-o",
            "raw",
        ],
        work,
        env,
    ).strip()
    require(bool(re.fullmatch(rb"[a-zA-Z0-9_-]{16,128}", key)), "unexpected bouncer key format")
    with ExitStack() as stack:

        def start_lapi() -> subprocess.Popen[bytes]:
            port = STRICT_LAPI if strict_verified is not None else LAPI
            return start(stack, "LAPI", [*crowdsec, "-no-cs"], port, work, env)

        def start_appsec() -> subprocess.Popen[bytes]:
            port = STRICT_APPSEC if strict_verified is not None else APPSEC
            return start(stack, "AppSec", [*crowdsec, "-no-api"], port, work, env)

        if strict_verified is not None:
            strict_trial(stack, work, assets, strict_verified, env, key, start_lapi, start_appsec)
            return
        if trial_caddy_start is None:
            qualify_candidate(stack, work, caddy, env, key, cscli, start_lapi, start_appsec)
            return

        print("DIAGNOSTIC ONLY: LiveBouncer credential trial; not candidate qualification")

        def start_caddy() -> TrialCaddy:
            return trial_caddy_start(stack, caddy, caddy_conf, key)

        lapi = start_lapi()
        appsec = start_appsec()
        backend = Counter(stack, port=backend_port)
        caddy_conf = work / "Caddyfile"
        caddy_conf.write_text(caddyfile(backend.port))
        edge = start_caddy()

        backend.get("benign GET", "/probe", 200)
        backend.get("AppSec diagnostic header", "/probe", 403, diagnostic=True)
        backend.get("benign GET after AppSec denial", "/probe", 200)

        run(
            "add one-minute local decision",
            [
                *cscli,
                "decisions",
                "add",
                "--ip",
                PEER,
                "--type",
                "ban",
                "--duration",
                "1m",
                "--reason",
                "lhm-waf-acceptance",
            ],
            work,
            env,
        )
        backend.get("live IP decision", "/probe", 403)
        backend.get("same route, different socket peer", "/probe", 200, peer=OTHER_PEER)
        run("delete local decision", [*cscli, "decisions", "delete", "--ip", PEER], work, env)
        backend.get("decision removed", "/probe", 200)

        backend.get("rate allowance 1", "/limited", 200)
        backend.get("rate allowance 2", "/limited", 200)
        backend.get("rate exhausted", "/limited", 429)
        backend.get("different route is not limited", "/probe", 200)
        backend.get("different peer has its own budget", "/limited", 200, peer=OTHER_PEER)
        backend.get("first peer remains limited", "/limited", 429)

        stop(appsec)
        unavailable(APPSEC)
        require(lapi.poll() is None, "LAPI exited during AppSec-only outage")
        with socket.create_connection(("127.0.0.1", LAPI), timeout=1):
            pass
        backend.get("AppSec-only outage", "/probe", 500)
        backend.get("unprotected listener during AppSec outage", "/probe", 200, port=CONTROL)
        appsec = start_appsec()
        backend.get("AppSec recovery", "/probe", 200)
        backend.get("AppSec still enforces after recovery", "/probe", 403, diagnostic=True)

        stop(lapi)
        unavailable(LAPI)
        require(appsec.poll() is None, "AppSec exited before the LAPI failure probe")
        backend.get("LAPI hard failure disconnects without forwarding", "/probe", None)
        edge.await_failure(timeout=5)
        unavailable(EDGE)
        unavailable(CONTROL)
        stop(appsec)
        start_lapi()
        start_appsec()
        start_caddy()
        backend.get("protected listener recovers after restart", "/probe", 200)
        backend.get("AppSec still enforces after restart", "/probe", 403, diagnostic=True)
        backend.get("control listener recovers after restart", "/probe", 200, port=CONTROL)


def main(args: list[str]) -> int:
    try:
        stock = len(args) == 2 and args[0] == "--disposable-guest"
        strict = len(args) == 4 and args[:2] == ["--disposable-guest", "--strict-trial"]
        if stock or strict:
            attested_guest()
            assets = Path(args[2] if strict else args[1])
            extra = args[3:] if strict else []
            if strict:
                require(
                    re.fullmatch(r"[a-f0-9]{64}", extra[0]) is not None,
                    "strict trial requires the reviewed SHA-256 of sha256.json",
                )
            if not assets.is_absolute():
                raise Skip("asset directory must be absolute")
            assets = assets.resolve()
            if not (assets / "sha256.json").is_file():
                raise Skip("missing asset manifest sha256.json")
            unshare = tool("unshare")
            os.execve(
                unshare,
                [
                    unshare,
                    "--user",
                    "--map-root-user",
                    "--net",
                    "--",
                    sys.executable,
                    "-I",
                    str(Path(__file__).resolve()),
                    "--isolated",
                    str(assets),
                    os.readlink(NETNS),
                    *extra,
                ],
                {"PATH": PATH},
            )
        if len(args) not in {3, 4} or args[0] != "--isolated":
            raise Skip(
                "explicit opt-in required: --disposable-guest "
                "[--strict-trial] /absolute/asset-directory [strict-manifest-sha256]"
            )
        mapping = Path("/proc/self/uid_map").read_text().split()
        if (
            len(mapping) != 3
            or mapping[0] != "0"
            or mapping[1] == "0"
            or mapping[2] != "1"
            or os.geteuid() != 0
            or os.readlink(NETNS) == args[2]
            or [name for _, name in socket.if_nameindex()] != ["lo"]
        ):
            raise Skip("a new user and loopback-only network namespace is required")
        attested_guest(isolated=True)
        strict_pin = args[3] if len(args) == 4 else None
        verified: dict[str, str] = {}
        assets = pins(Path(args[1]), strict_pin=strict_pin, verified=verified)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.umask(0o077)
        with TemporaryDirectory(prefix="lhm-waf-", dir="/dev/shm") as directory:
            work = Path(directory)
            run(
                "enable only isolated loopback",
                [tool("ip"), "link", "set", "lo", "up"],
                work,
                {"PATH": PATH},
            )
            if strict_pin is None:
                accept(work, assets)
            else:
                accept(work, assets, strict_verified=verified)
        if strict_pin is None:
            print("Local lab checks completed; this is not production WAF qualification.")
        else:
            print("Strict trial checks completed for bodyless HTTP/1 GET only; not production.")
        return 0
    except Skip as exc:
        print(f"SKIP: {exc}", file=sys.stderr)
        return 77
    except QualificationFailed as exc:
        print(f"QUALIFICATION FAILED: {exc}", file=sys.stderr)
        return 1
    except Failed as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, subprocess.SubprocessError):
        print("FAIL: could not run or clean up the isolated WAF stack", file=sys.stderr)
        return 1


def interrupted(_signum: int, _frame: object) -> None:
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)
