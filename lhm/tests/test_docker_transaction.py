"""Exercise the real fork/lock protocol with a file-backed, offline filter."""

import os
import signal
import socket
import subprocess
from dataclasses import replace
from pathlib import Path
from time import monotonic, sleep

import pytest

from lhm.core.files import locked_target
from lhm.core.runner import Runner
from lhm.core.runner_process import StreamRequest, _defer_spawn_sigint
from lhm.modules import docker_persistent, firewall
from lhm.modules import docker_transaction as tx
from lhm.modules.docker_live import Snapshot
from lhm.modules.docker_policy import Rule

RULE = Rule("eth0", "192.0.2.3", 8443, "tcp", ("198.51.100.7/32",))
BEFORE = Snapshot(
    "eth0",
    "192.0.2.3",
    "198.51.100.7/32",
    "172.17.0.2",
    8443,
    443,
    (":DOCKER-USER - [0:0]", "-A DOCKER-USER -j RETURN"),
)
CHAIN = "LHM-0123456789abcdef"
RULES = tx._render(CHAIN, BEFORE)
INSTALLED = (
    BEFORE.filter_rules[0],
    f":{CHAIN} - [0:0]",
    f"-A {RULES.jump}",
    BEFORE.filter_rules[1],
    f"-A {RULES.allow}",
    f"-A {RULES.drop}",
)


def test_render() -> None:
    assert RULES.script(False).decode() == (
        f"*filter\n-N {CHAIN}\n-A {CHAIN} -s 198.51.100.7/32 -j RETURN\n-A {CHAIN} -j DROP\n"
        "-I DOCKER-USER -d 172.17.0.2/32 -i eth0 -o docker0 -p tcp -m tcp --dport 443 "
        "-m conntrack --ctstate NEW --ctorigdst 192.0.2.3 --ctorigdstport 8443 "
        f"--ctdir ORIGINAL -j {CHAIN}\nCOMMIT\n"
    )
    assert RULES.script(True).decode().splitlines() == [
        "*filter",
        f"-D {RULES.jump}",
        f"-D {RULES.allow}",
        f"-D {RULES.drop}",
        f"-X {CHAIN}",
        "COMMIT",
    ]
    assert RULES.baseline(INSTALLED) == BEFORE.filter_rules
    for changed in (
        tuple(line.replace(" -o docker0", "") for line in INSTALLED),
        INSTALLED[:-1],
        (*INSTALLED, f"-A OTHER -j {CHAIN}"),
        (*INSTALLED[:2], BEFORE.filter_rules[1], *INSTALLED[2:]),
    ):
        with pytest.raises(tx.DockerTransactionError):
            RULES.baseline(changed)


@pytest.fixture
def offline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Runner:
    monkeypatch.setattr(docker_persistent, "_ROOT", tmp_path)
    monkeypatch.setattr(docker_persistent, "_OWNER", os.geteuid())
    lock = tmp_path / "run/lhm-firewall"
    lock.parent.mkdir(mode=0o700)
    state = tmp_path / "state"
    mode = tmp_path / "mode"
    mode.write_text("")
    state.write_text("before")
    monkeypatch.setattr(firewall, "UFW_LOCK_TARGET", lock)
    monkeypatch.setattr(firewall, "_UFW_ROOT", tmp_path)
    monkeypatch.setattr(tx, "_WINDOW", 0.25)
    monkeypatch.setattr(tx, "sleep", lambda seconds: sleep(min(seconds, 0.02)))
    monkeypatch.setattr(tx, "_check_backend", lambda: None)
    monkeypatch.setattr(tx.secrets, "token_hex", lambda size: CHAIN[4:])

    def read_filter(runner: Runner) -> tuple[str, ...]:
        with pytest.raises(BlockingIOError), locked_target(lock):
            pass
        lines = INSTALLED if state.read_text() == "active" else BEFORE.filter_rules
        if mode.read_text() == "tamper" and lines == INSTALLED:
            return lines[:-1]
        if mode.read_text() == "duplicate" and lines == INSTALLED:
            return (*lines, f"-A OTHER -j {CHAIN}")
        if mode.read_text() == "ambiguous" and (tmp_path / "tested").exists():
            return (*lines, f"-A OTHER -g {CHAIN}")
        if (
            mode.read_text() == "unrelated"
            and state.read_text() != "before"
            or mode.read_text() == "race"
            and (tmp_path / "tested").exists()
        ):
            return (*lines, "-A OTHER -j RETURN")
        return lines

    active_checks = 0

    def observe(runner: Runner, rule: Rule) -> Snapshot:
        nonlocal active_checks
        assert rule == RULE
        snapshot = replace(BEFORE, filter_rules=read_filter(runner))
        if state.read_text() == "active":
            active_checks += 1
        case = mode.read_text()
        if (
            case == "preflight"
            or (case == "active" and active_checks > 1)
            or (case == "postcheck" and state.read_text() == "removed")
        ):
            return replace(snapshot, daemon=("changed",))
        return snapshot

    def stream(request: StreamRequest) -> subprocess.CompletedProcess[bytes]:
        assert request.env == {"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"}
        assert request.timeout == 5 and request.cwd == Path("/")
        test = "--test" in request.cmd
        assert request.cmd == [
            "/usr/sbin/iptables-restore",
            "--wait",
            "2",
            "--noflush",
            *(["--test"] if test else []),
        ]
        remove = request.stdin == RULES.script(True)
        assert request.stdin == RULES.script(remove)
        with (tmp_path / "calls").open("a") as log:
            log.write(("test " if test else "") + ("remove\n" if remove else "apply\n"))
        if test and remove:
            (tmp_path / "tested").touch()
        rc = 0
        if not test:
            case = mode.read_text()
            if case == "no commit":
                return subprocess.CompletedProcess(request.cmd, 1, b"", b"")
            if case == "remove failed" and remove:
                return subprocess.CompletedProcess(request.cmd, 1, b"", b"")
            state.write_text("removed" if remove else "active")
            if not remove and case == "timeout":
                if os.fork() == 0:
                    os.setsid()
                    sleep(0.5)
                    state.write_text("late commit")
                    os._exit(0)
                sleep(10)
            if not remove and case == "killed writer":
                os.kill(os.getpid(), signal.SIGKILL)
            if not remove and case in ("killed supervisor", "hung supervisor"):
                supervisor = os.getppid()
                reader, writer = os.pipe()
                if not os.fork():
                    try:
                        os.setsid()
                        os.write(writer, b"R")
                        sleep(0.8)
                        state.write_text("late commit")
                    finally:
                        os._exit(0)
                os.close(writer)
                assert os.read(reader, 1) == b"R"
                os.close(reader)
                os.kill(
                    supervisor, signal.SIGKILL if case == "killed supervisor" else signal.SIGSTOP
                )
                sleep(10)
            if (not remove and case == "commit error") or (remove and case == "inverse error"):
                rc = 1
        return subprocess.CompletedProcess(request.cmd, rc, b"", b"")

    monkeypatch.setattr(tx.docker_live, "observe", observe)
    monkeypatch.setattr(tx.docker_live, "read_filter", read_filter)
    return Runner(stream_fn=stream)


@pytest.mark.parametrize("late", [b"R", b"V"])
@pytest.mark.parametrize("delay", [0.0, 0.01])
def test_queued_at_deadline(
    offline: Runner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, late: bytes, delay: float
) -> None:
    select = tx.select.select
    now = 0.0

    def queued(
        readers: list[socket.socket],
        writes: list[socket.socket],
        errors: list[socket.socket],
        timeout: float,
    ) -> tuple[list[socket.socket], list[socket.socket], list[socket.socket]]:
        nonlocal now
        ready = select(readers, writes, errors, timeout)
        if len(readers) == 2 and readers[1] in ready[0]:
            assert now == 0.0, "supervisor continued after deadline"
            if readers[1].recv(1, socket.MSG_PEEK) == late:
                now += timeout + delay
        return ready

    monkeypatch.setattr(tx, "monotonic", lambda: now)
    monkeypatch.setattr(tx.select, "select", queued)
    with pytest.raises(tx.DockerTransactionError, match="timeout"):
        tx.run_temporary(offline, RULE, BEFORE)
    expected = "before" if late == b"R" else "removed"
    assert (tmp_path / "state").read_text() == expected
    if late == b"R":
        assert (tmp_path / "calls").read_text() == "test apply\n"


def test_refuse_stale_or_dry_run(offline: Runner, tmp_path: Path) -> None:
    with pytest.raises(tx.DockerNotApplied, match="existing LHM-"):
        tx.run_temporary(offline, RULE, replace(BEFORE, filter_rules=INSTALLED))
    with pytest.raises(tx.DockerNotApplied, match="dry-run"):
        tx.run_temporary(replace(offline, dry_run=True), RULE, BEFORE)
    assert not (tmp_path / "calls").exists()


def test_no_authorization_without_caller_ack(
    offline: Runner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    caller = os.getpid()
    send = socket.socket.sendall

    def disconnect(channel: socket.socket, data: bytes) -> None:
        if os.getpid() == caller and data.startswith(b"A"):
            raise BrokenPipeError
        send(channel, data)

    monkeypatch.setattr(socket.socket, "sendall", disconnect)
    with pytest.raises(tx.DockerTransactionError, match="supervisor failed") as failure:
        tx.run_temporary(offline, RULE, BEFORE)
    assert not isinstance(failure.value, tx.DockerNotApplied)
    assert (tmp_path / "calls").read_text() == "test apply\n"


def test_success_and_signals(offline: Runner, tmp_path: Path) -> None:
    previous = tx._subreaper()
    old = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    try:
        handlers = [signal.getsignal(sig) for sig in tx._SIGNALS]
        tx.run_temporary(offline, RULE, BEFORE)
        assert tx._subreaper() == previous
        assert signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN
        assert handlers == [signal.getsignal(sig) for sig in tx._SIGNALS]
    finally:
        signal.signal(signal.SIGCHLD, old)
    assert (tmp_path / "calls").read_text() == "test apply\napply\ntest remove\nremove\n"
    assert (tmp_path / "state").read_text() == "removed"
    assert (tmp_path / "run/.lhm-firewall.lhm.lock").is_file()
    assert not (tmp_path / "etc/ufw").exists()


def test_invalid_journal_blocks_temporary(offline: Runner, tmp_path: Path) -> None:
    directory = tmp_path / "var/lib/lhm/docker-policy"
    for parent in (directory.parents[2], directory.parents[1], directory.parent, directory):
        parent.mkdir(mode=0o700)
    (directory / "state.json").symlink_to(tmp_path / "missing")
    with pytest.raises(tx.DockerNotApplied, match="persistent Docker policy"):
        tx.run_temporary(offline, RULE, BEFORE)
    assert not (tmp_path / "tested").exists()


def test_firewall_contention_prevents_preflight(offline: Runner, tmp_path: Path) -> None:
    with locked_target(firewall.UFW_LOCK_TARGET):
        with pytest.raises(tx.DockerNotApplied, match="UFW lock"):
            tx.run_temporary(offline, RULE, BEFORE)
    assert not (tmp_path / "calls").exists()


@pytest.mark.parametrize(
    ("case", "error", "end"),
    [
        ("preflight", "not applied", "before"),
        ("no commit", "restriction absent", "before"),
        ("commit error", "restriction absent", "removed"),
        ("killed writer", "restriction absent", "removed"),
        ("inverse error", "restriction removed", "removed"),
        ("active", "snapshot changed", "removed"),
        ("postcheck", "snapshot changed", "removed"),
        ("unrelated", "snapshot changed", "removed"),
        ("tamper", "manual intervention", "active"),
        ("duplicate", "manual intervention", "active"),
        ("ambiguous", "manual intervention", "active"),
        ("race", "restriction removed", "removed"),
        ("remove failed", "manual intervention", "active"),
        ("timeout", "timeout", "removed"),
    ],
)
def test_failure(offline: Runner, tmp_path: Path, case: str, error: str, end: str) -> None:
    (tmp_path / "mode").write_text(case)
    with pytest.raises(tx.DockerTransactionError, match=error) as failure:
        tx.run_temporary(offline, RULE, BEFORE)
    assert isinstance(failure.value, tx.DockerNotApplied) == (case == "preflight")
    if case == "timeout":
        sleep(0.55)
    assert (tmp_path / "state").read_text() == end
    if case in ("preflight", "tamper", "duplicate"):
        assert "remove" not in (tmp_path / "calls").read_text()
    if case == "ambiguous":
        assert "remove" not in (tmp_path / "calls").read_text().splitlines()
    if case == "race":
        assert (tmp_path / "calls").read_text().endswith("test remove\ntest remove\nremove\n")


@pytest.mark.parametrize("case", ["killed supervisor", "hung supervisor"])
def test_fallback_reaps_setsid_before_inverse(
    offline: Runner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    (tmp_path / "mode").write_text(case)
    monkeypatch.setattr(tx, "_GRACE", 0.15)
    with pytest.raises(tx.DockerTransactionError, match="restriction absent: supervisor"):
        tx.run_temporary(offline, RULE, BEFORE)
    with pytest.raises(ChildProcessError):
        os.waitpid(-1, os.WNOHANG)
    sleep(0.85)
    assert (tmp_path / "state").read_text() == "removed"
    assert (tmp_path / "calls").read_text() == "test apply\napply\ntest remove\nremove\n"


def test_sigint_during_fallback(
    offline: Runner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "mode").write_text("killed supervisor")
    previous = signal.getsignal(signal.SIGINT)
    stream = offline.stream_fn
    assert stream is not None
    quiesce = tx._quiesce
    interrupted = drained = False

    def interrupt(request: StreamRequest) -> subprocess.CompletedProcess[bytes]:
        nonlocal interrupted
        if request.stdin == RULES.script(True) and "--test" not in request.cmd:
            interrupted = True
            with _defer_spawn_sigint():
                os.kill(os.getpid(), signal.SIGINT)
        return stream(request)

    def check_drain() -> bool:
        nonlocal drained
        clean = quiesce()
        if interrupted:
            assert signal.getsignal(signal.SIGINT) == signal.SIG_IGN
            with pytest.raises(BlockingIOError), locked_target(firewall.UFW_LOCK_TARGET):
                pass
            with pytest.raises(ChildProcessError):
                os.waitpid(-1, os.WNOHANG)
            drained = True
        return clean

    monkeypatch.setattr(tx, "_quiesce", check_drain)
    try:
        with pytest.raises(tx.DockerTransactionError, match="restriction absent: supervisor"):
            tx.run_temporary(replace(offline, stream_fn=interrupt), RULE, BEFORE)
    except KeyboardInterrupt:
        pytest.fail("SIGINT escaped fallback")
    assert interrupted and drained
    assert signal.getsignal(signal.SIGINT) == previous
    assert (tmp_path / "state").read_text() == "removed"


def test_refuse_unrelated_child(offline: Runner, tmp_path: Path) -> None:
    reader, writer = os.pipe()
    pid = os.fork()
    if not pid:
        os.close(writer)
        os.read(reader, 1)
        os._exit(0)
    os.close(reader)
    try:
        with pytest.raises(tx.DockerNotApplied, match="dedicated"):
            tx.run_temporary(offline, RULE, BEFORE)
        assert not (tmp_path / "calls").exists()
    finally:
        os.close(writer)
        assert os.waitpid(pid, 0) == (pid, 0)


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGKILL])
def test_owner_loss(
    offline: Runner, tmp_path: Path, sig: signal.Signals, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tx, "_WINDOW", 10)
    pid = os.fork()
    if not pid:
        try:
            tx.run_temporary(offline, RULE, BEFORE)
        except tx.DockerTransactionError as exc:
            os._exit(0 if "interrupted" in str(exc) else 1)
        finally:
            os._exit(1)
    deadline = monotonic() + 3
    state = tmp_path / "state"
    while state.read_text() != "active" and monotonic() < deadline:
        sleep(0.01)
    os.kill(pid, sig)
    assert os.waitpid(pid, 0)[1] == (sig if sig == signal.SIGKILL else 0)
    while state.read_text() != "removed" and monotonic() < deadline:
        sleep(0.01)
    assert state.read_text() == "removed"
