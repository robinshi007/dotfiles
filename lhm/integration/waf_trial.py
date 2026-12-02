"""Run only the bounded live-query WAF trial in an attested, offline VM."""

import errno
import hashlib
import json
import os
import re
import resource
import signal
import socket
import stat
import struct
import subprocess
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from types import ModuleType
from uuid import uuid4

PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
SENTINEL = Path("/run/lhm-waf-disposable")
SWAPS = Path("/proc/swaps")
SITE = "http://127.0.0.1:18880"
BACKEND = "127.0.0.1:18882"
BACKEND_PORT = 18882
CREDENTIAL = "waf-api-key"
KEY = re.compile(rb"[a-zA-Z0-9_-]{16,128}")
UNIT = re.compile(r"lhm-waf-trial-[0-9a-f]{32}\.service")
DIGEST = re.compile(r"[0-9a-f]{64}")
LIMIT = 1 << 20
FIELDS = {"site", "backend", "launcher_sha256", "renderer_sha256", "policy_sha256", "assets_sha256"}
NULL_IO = dict.fromkeys(("stdin", "stdout", "stderr"), subprocess.DEVNULL)
UNIT_FIELDS = (
    "Id,Description,Transient,InvocationID,LoadState,ActiveState,Job,MainPID,"
    "ExecMainCode,ExecMainStatus"
)


class TrialError(ValueError):
    """A trial prerequisite or invariant could not be verified."""


class UnresolvedCleanup(TrialError):
    """An individually reported trial unit could not be verified stopped."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise TrialError(message)


def tool(name: str) -> str:
    for directory in PATH.split(":"):
        path = Path(directory) / name
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    raise TrialError(f"required tool unavailable: {name}")


def trusted_file(path: Path) -> None:
    require(
        path.is_absolute() and path.resolve() == path,
        "trial inputs require real absolute paths",
    )
    info = path.lstat()
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == 0
        and info.st_nlink == 1
        and not info.st_mode & 0o6022,
        "trial inputs must be regular root-owned files without group/other writes or set-ID bits",
    )
    for parent in path.parents:
        info = parent.lstat()
        require(
            stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
            "trial input directories must be root-owned and not writable by others",
        )


def require_no_swap() -> None:
    try:
        with SWAPS.open("rb") as handle:
            header = handle.readline(256)
            require(
                header.endswith(b"\n")
                and header.split() == [b"Filename", b"Type", b"Size", b"Used", b"Priority"],
                "cannot verify zero active swap in the guest",
            )
            require(not handle.read(1), "active swap is not allowed in the disposable guest")
    except OSError:
        raise TrialError("cannot verify zero active swap in the guest") from None


def guest_gate() -> None:
    require(os.geteuid() != 0, "run as a dedicated non-root disposable VM user")
    trusted_file(SENTINEL)
    require(
        not SENTINEL.stat().st_mode & 0o222
        and 0 < SENTINEL.stat().st_size <= 64
        and SENTINEL.read_bytes() == Path("/proc/sys/kernel/random/boot_id").read_bytes(),
        "missing current-boot disposable guest proof",
    )
    detect = tool("systemd-detect-virt")
    for flag, expected in (("--vm", 0), ("--container", 1)):
        result = subprocess.run(
            [detect, flag, "--quiet"], env={"PATH": PATH}, timeout=3, check=False, **NULL_IO
        )
        require(result.returncode == expected, "a detectable VM, not a container, is required")
    require(
        [name for _, name in socket.if_nameindex()] == ["lo"],
        "remove every non-loopback network interface from the guest before testing",
    )
    require(
        not Path("/proc/sys/kernel/core_pattern").read_text().startswith("|"),
        "the disposable guest must not pipe core dumps to a collector",
    )
    require_no_swap()


def pin(path: Path, expected: str) -> bytes:
    trusted_file(path)
    with path.open("rb") as handle:
        data = handle.read(LIMIT + 1)
    require(len(data) <= LIMIT, "trial input exceeds the size bound")
    require(
        hashlib.sha256(data).hexdigest() == expected,
        f"trial input SHA-256 mismatch: {path.name}",
    )
    return data


def manifest(data: bytes) -> dict[str, str]:
    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        items = dict(pairs)
        require(len(items) == len(pairs), "duplicate trial manifest field")
        return items

    fields = json.loads(data, object_pairs_hook=unique)
    require(
        isinstance(fields, dict)
        and fields.keys() == FIELDS
        and all(isinstance(value, str) for value in fields.values()),
        "unexpected trial manifest fields",
    )
    require(fields["site"] == SITE and fields["backend"] == BACKEND, "unsupported trial topology")
    require(
        all(DIGEST.fullmatch(fields[name]) is not None for name in FIELDS - {"site", "backend"}),
        "invalid trial SHA-256 pin",
    )
    return fields


def load_renderer(path: Path, expected: str) -> ModuleType:
    source = pin(path, expected)
    module = ModuleType("_lhm_waf_trial_renderer")
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(source, str(path), "exec"), module.__dict__)
    return module


def manager_env() -> dict[str, str]:
    runtime = f"/run/user/{os.geteuid()}"
    bus = Path(runtime) / "bus"
    info = bus.lstat()
    require(
        stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid(),
        "a local systemd user manager is required",
    )
    return {
        "PATH": PATH,
        "XDG_RUNTIME_DIR": runtime,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={bus}",
    }


def child(unit: str, binary: Path, config: Path, digest: str) -> None:
    guest_gate()
    require(UNIT.fullmatch(unit) is not None, "invalid trial unit name")
    trusted_file(binary)
    with config.open("rb") as handle:
        data = handle.read(LIMIT + 1)
    require(
        len(data) <= LIMIT and hashlib.sha256(data).hexdigest() == digest,
        "rendered trial policy changed",
    )
    creds = Path(f"/run/user/{os.geteuid()}/credentials") / unit
    require(os.environ.get("CREDENTIALS_DIRECTORY") == str(creds), "no unit-scoped credential")
    fd = os.open(creds / CREDENTIAL, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        require(
            stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077,
            "unit credential is not private",
        )
        key = handle.read(129)
    require(KEY.fullmatch(key) is not None, "unusable unit credential")
    env: dict[str, str] = dict.fromkeys(
        ("HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR"),
        str(config.parent),
    )
    env.update({"PATH": PATH, "LHM_WAF_KEY": key.decode("ascii")})
    # Give Caddy the exact verified bytes without reopening a mutable work file.
    with os.fdopen(os.memfd_create("lhm-waf-trial-policy", os.MFD_CLOEXEC), "w+b") as policy:
        policy.write(data)
        policy.flush()
        policy.seek(0)
        os.dup2(policy.fileno(), 0)
        os.execve(binary, [str(binary), "run", "--config", "-", "--adapter", "caddyfile"], env)


def unit_args(
    unit: str, owner: str, source: Path, binary: Path, config: Path, digest: str
) -> list[str]:
    return [
        tool("systemd-run"),
        "--user",
        "--no-ask-password",
        "--quiet",
        "--wait",
        "--service-type=exec",
        "--expand-environment=no",
        f"--unit={unit}",
        f"--description={owner}",
        f"--working-directory={config.parent}",
        f"--property=LoadCredential={CREDENTIAL}:{source}",
        "--property=NoNewPrivileges=yes",
        "--property=LimitCORE=0",
        "--property=UMask=0077",
        "--property=StandardInput=null",
        "--property=StandardOutput=null",
        "--property=StandardError=null",
        "--property=RuntimeMaxSec=120s",
        "--property=TimeoutStartSec=15s",
        "--property=TimeoutStopSec=3s",
        "--property=KillMode=control-group",
        "--property=CollectMode=inactive",
        "--property=Restart=no",
        "--",
        str(Path(sys.executable).resolve()),
        "-I",
        str(Path(__file__).resolve()),
        "--credential-child",
        unit,
        str(binary),
        str(config),
        digest,
    ]


def deliver(listener: socket.socket, proc: subprocess.Popen[bytes], unit: str, key: bytes) -> None:
    deadline = monotonic() + 12
    recipient = re.compile(rb"\0[0-9a-fA-F]+/unit/" + re.escape(f"{unit}/{CREDENTIAL}".encode()))
    listener.settimeout(0.25)
    while proc.poll() is None and monotonic() < deadline:
        try:
            conn, peer = listener.accept()
        except TimeoutError:
            continue
        with conn:
            peer_cred = conn.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
            )
            _, uid, _ = struct.unpack("3i", peer_cred)
            if uid != os.geteuid() or not isinstance(peer, bytes) or not recipient.fullmatch(peer):
                continue
            require_no_swap()
            conn.settimeout(0.5)
            conn.sendall(key)
            return
    raise TrialError("systemd did not request the unit's private runtime credential")


@contextmanager
def defer_interrupts() -> Iterator[None]:
    """Register cleanup before honoring signals; do not interrupt the bounded cleanup."""
    pending = False

    def remember(_signum: int, _frame: object) -> None:
        nonlocal pending
        pending = True

    previous = {}
    try:
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous[signum] = signal.signal(signum, remember)
        yield
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
    if pending:
        raise KeyboardInterrupt


@dataclass
class TrialUnit:
    name: str
    owner: str
    env: dict[str, str]
    client: subprocess.Popen[bytes] | None = None
    observed: bool = False
    invocation: str = ""

    @staticmethod
    def idle(fields: dict[str, str]) -> bool:
        return fields.get("Job") in {"", "0"} and fields.get("MainPID") == "0"

    def inspect(self) -> dict[str, str]:
        result = subprocess.run(
            [
                tool("systemctl"),
                "--user",
                "--no-ask-password",
                "show",
                "--all",
                f"--property={UNIT_FIELDS}",
                self.name,
            ],
            timeout=3,
            env=self.env,
            text=True,
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        fields: dict[str, str] = {}
        for line in result.stdout.splitlines():
            name, sep, value = line.partition("=")
            require(bool(sep) and name not in fields, "unrecognized trial unit state")
            fields[name] = value
        require(fields.get("Id") == self.name, "cannot identify trial unit")
        if fields.get("LoadState") == "not-found":
            require(
                result.returncode in {0, 1, 4}
                and fields.get("ActiveState") == "inactive"
                and self.idle(fields),
                "cannot verify trial unit is unloaded",
            )
            return fields
        require(
            result.returncode == 0
            and fields.get("LoadState") == "loaded"
            and fields.get("Transient") == "yes"
            and fields.get("Description") == self.owner,
            "trial unit ownership could not be verified",
        )
        invocation = fields.get("InvocationID", "")
        if invocation and invocation != "0" * 32:
            require(
                re.fullmatch("[0-9a-f]{32}", invocation) is not None
                and (not self.invocation or self.invocation == invocation),
                "trial unit invocation changed",
            )
            self.invocation = invocation
        else:
            require(
                fields.get("ActiveState") == "inactive" and self.idle(fields),
                "trial unit invocation could not be verified",
            )
        self.observed = True
        return fields

    def await_failure(self, timeout: float) -> None:
        deadline = monotonic() + timeout
        while monotonic() < deadline:
            fields = self.inspect()
            if fields.get("ActiveState") == "failed" and self.idle(fields):
                status = fields.get("ExecMainStatus", "")
                require(
                    fields.get("ExecMainCode") == "1"
                    and re.fullmatch(r"[1-9]\d{0,2}", status) is not None
                    and int(status) <= 255,
                    "systemd did not record a nonzero Caddy exit",
                )
                return
            if fields.get("LoadState") == "not-found":
                break
            sleep(0.05)
        raise TrialError("systemd did not verify Caddy exited after LAPI loss")

    def control(self, verb: str) -> None:
        subprocess.run(
            [tool("systemctl"), "--user", "--no-ask-password", verb, self.name],
            timeout=8,
            env=self.env,
            check=True,
            start_new_session=True,
            **NULL_IO,
        )

    def reap_client(self) -> None:
        if self.client is not None and self.client.poll() is None:
            self.client.terminate()
            try:
                self.client.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.client.kill()
                self.client.wait(timeout=2)

    def cleanup(self) -> None:
        with defer_interrupts():
            try:
                try:
                    fields = self.inspect()
                    if fields.get("LoadState") == "not-found":
                        # A lost wait-client does not prove the manager received its start request.
                        require(self.observed, "the unit's start was not observed")
                        return
                    self.control("stop")
                    fields = self.inspect()
                    if fields.get("ActiveState") == "failed" and self.idle(fields):
                        self.control("reset-failed")
                        fields = self.inspect()
                    require(
                        fields.get("ActiveState") == "inactive" and self.idle(fields),
                        "trial unit remains active, failed, or queued",
                    )
                finally:
                    self.reap_client()
            except (OSError, ValueError, subprocess.SubprocessError):
                message = f"unresolved trial unit cleanup: {self.name}"
                # ExitStack may be unwinding more than one independently owned unit.
                print(f"BLOCKED/FAIL: {message}", file=sys.stderr)
                raise UnresolvedCleanup(message) from None


def start_caddy(
    stack: ExitStack,
    binary: Path,
    config: Path,
    key: bytes,
    *,
    renderer: ModuleType,
    digest: str,
    env: dict[str, str],
) -> TrialUnit:
    guest_gate()
    renderer.unavailable(renderer.EDGE)
    renderer.unavailable(renderer.CONTROL)
    unit = TrialUnit(f"lhm-waf-trial-{uuid4().hex}.service", f"LHM WAF trial {uuid4().hex}", env)
    require(unit.inspect().get("LoadState") == "not-found", "trial unit name is already in use")
    with TemporaryDirectory(prefix="cred-", dir=config.parent) as directory:
        source = Path(directory) / "key"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(source))
            listener.listen(4)
            with defer_interrupts():
                proc = subprocess.Popen(
                    unit_args(unit.name, unit.owner, source, binary, config, digest),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                unit.client = proc
                stack.callback(unit.cleanup)
            deliver(listener, proc, unit.name, key)
    renderer.wait_listener(proc, "credential-backed trial Caddy", renderer.EDGE)
    require(
        unit.inspect().get("ActiveState") == "active",
        "systemd did not verify the trial unit active",
    )
    return unit


def execute_trial(bundle: Path, expected: str) -> None:
    guest_gate()
    require(DIGEST.fullmatch(expected) is not None, "provide a reviewed trial manifest SHA-256")
    launcher = Path(__file__).absolute()
    trusted_file(Path(sys.executable).resolve())
    profile = manifest(pin(bundle / "trial.json", expected))
    pin(launcher, profile["launcher_sha256"])
    pin(bundle / "sha256.json", profile["assets_sha256"])
    renderer = load_renderer(launcher.with_name("waf_acceptance.py"), profile["renderer_sha256"])
    desired = renderer.caddyfile(BACKEND_PORT).encode("utf-8")
    require(
        hashlib.sha256(desired).hexdigest() == profile["policy_sha256"],
        "the shared renderer did not produce the pinned trial policy",
    )
    try:
        assets = renderer.pins(bundle)
        for path in assets.values():
            trusted_file(path)
            try:
                os.getxattr(path, "security.capability", follow_symlinks=False)
            except OSError as exc:
                if exc.errno not in {errno.ENODATA, errno.ENOTSUP}:
                    raise
            else:
                raise TrialError("file capabilities are not permitted in the trial bundle")
        env = manager_env()
        for port in (renderer.EDGE, renderer.CONTROL, renderer.LAPI, renderer.APPSEC, BACKEND_PORT):
            renderer.unavailable(port)
        with TemporaryDirectory(prefix="lhm-waf-trial-", dir="/dev/shm") as directory:

            def launch(stack: ExitStack, binary: Path, config: Path, key: bytes) -> TrialUnit:
                return start_caddy(
                    stack,
                    binary,
                    config,
                    key,
                    renderer=renderer,
                    digest=profile["policy_sha256"],
                    env=env,
                )

            renderer.accept(
                Path(directory),
                assets,
                backend_port=BACKEND_PORT,
                trial_caddy_start=launch,
                trial_credential_guard=require_no_swap,
            )
    except (renderer.Skip, renderer.Failed) as exc:
        raise TrialError(str(exc)) from None


def main(args: list[str]) -> int:
    is_child = len(args) == 5 and args[0] == "--credential-child"
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.umask(0o077)
        if is_child:
            child(args[1], Path(args[2]), Path(args[3]), args[4])
            return 1  # Only exec is success.
        require(
            len(args) == 3 and args[0] == "--disposable-guest",
            "usage: --disposable-guest /absolute/bundle REVIEWED_TRIAL_MANIFEST_SHA256",
        )
        execute_trial(Path(args[1]), args[2])
        print("PASS: bounded loopback LiveBouncer trial, not production qualification")
        return 0
    except FileNotFoundError:
        message = "guest proof, local user manager, or pinned input is missing"
    except UnresolvedCleanup:
        return 1  # Each affected unit was already reported during cleanup.
    except TrialError as exc:
        message = str(exc)
    except (OSError, ValueError, subprocess.SubprocessError):
        message = "trial execution or cleanup failed"
    if not is_child:
        print(f"BLOCKED/FAIL: {message}", file=sys.stderr)
    return 1


def interrupted(_signum: int, _frame: object) -> None:
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)
