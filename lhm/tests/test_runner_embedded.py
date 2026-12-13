"""Offline cancellation tests for the isolated guard kernel."""

import os
import select
import signal
import subprocess
import sys
from pathlib import Path
from time import monotonic, sleep

import pytest

from lhm.core import runner_process
from lhm.core.runner_process import StreamError, StreamRequest, run_bounded

TREE = """
import os, sys, time
if os.fork() == 0:
    os.write(int(sys.argv[2]), b"R")
    os.write(1, b"ready")
    os.close(1)
    os.close(2)
    time.sleep(0.45)
    open(sys.argv[1], "w").close()
    os._exit(0)
time.sleep(float(sys.argv[3]))
sys.exit(19)
"""


@pytest.mark.parametrize("mode", ["timeout", "outer", "early"])
def test_embedded_descendants(tmp_path: Path, mode: str, monkeypatch: pytest.MonkeyPatch) -> None:
    marker = tmp_path / "survived"
    read, write = os.pipe()
    delay = "0.1" if mode == "early" else "0.8"
    cmd = [sys.executable, "-I", "-S", "-c", TREE, str(marker), str(write), delay]
    with os.fdopen(read, "rb") as reader:
        with os.fdopen(write, "wb"):
            if mode == "outer":
                kernel = Path(runner_process.__file__).read_text()
                script = kernel + (
                    f"\nrun_bounded(StreamRequest({cmd!r}, pass_fds=({write},)), embedded=True)"
                )
                with subprocess.Popen(
                    [sys.executable, "-I", "-S", "-c", script],
                    pass_fds=(write,),
                    start_new_session=True,
                ) as guard:
                    try:
                        assert select.select([reader], [], [], 5)[0]
                        assert reader.read(1) == b"R"
                    finally:
                        os.killpg(guard.pid, signal.SIGKILL)
                        guard.wait(timeout=1)
            else:
                request = StreamRequest(cmd, timeout=5, pass_fds=(write,))
                if mode == "timeout":
                    # Expire only after the descendant exists, independent of interpreter startup.
                    def expire(_: bytes) -> None:
                        monkeypatch.setattr(runner_process, "monotonic", lambda: monotonic() + 6)

                    with pytest.raises(StreamError, match="timeout"):
                        run_bounded(request, embedded=True, sink=expire)
                else:
                    assert run_bounded(request, embedded=True).returncode == 19
                assert select.select([reader], [], [], 0)[0] and reader.read(1) == b"R"
        assert select.select([reader], [], [], 0.3)[0] and reader.read(1) == b""
    sleep(0.46)
    assert not marker.exists()


def test_embedded_status_and_pipes() -> None:
    code = "import os; os.write(1, os.read(0, 4)); os.write(2, b'err'); os.kill(os.getpid(), 15)"
    request = StreamRequest([sys.executable, "-I", "-S", "-c", code], stdin=b"data")
    result = run_bounded(request, embedded=True)
    assert (result.returncode, result.stdout, result.stderr) == (-signal.SIGTERM, b"data", b"err")
    with pytest.raises(StreamError):
        run_bounded(StreamRequest(["/nonexistent/command"]), embedded=True)


def test_owner_death_during_blocked_spawn() -> None:
    read, write = os.pipe()
    kernel = Path(runner_process.__file__).read_text()
    blocked = f"""
import os, subprocess, time
def blocked(*args, **kwargs):
    os.write({write}, b'R')
    time.sleep(0.9)
    os._exit(1)
subprocess.Popen = blocked
"""
    script = kernel + (
        f"\n_SUPERVISOR = {blocked!r} + _SUPERVISOR\n"
        f"run_bounded(StreamRequest(['dummy'], pass_fds=({write},)), embedded=True)"
    )
    with os.fdopen(read, "rb") as reader:
        with (
            os.fdopen(write, "wb"),
            subprocess.Popen(
                [sys.executable, "-I", "-S", "-c", script], pass_fds=(write,)
            ) as guard,
        ):
            try:
                assert select.select([reader], [], [], 5)[0] and reader.read(1) == b"R"
            finally:
                guard.kill()
                guard.wait(timeout=1)
        assert select.select([reader], [], [], 0.4)[0] and reader.read(1) == b""


@pytest.mark.parametrize("embedded", [False, True])
def test_closed_owner_candidate_rejected(embedded: bool) -> None:
    control, owner = os.pipe()
    os.close(control)
    os.close(owner)
    for fd in (owner, -1, True):
        with pytest.raises(StreamError, match="stream execution failed"):
            run_bounded(StreamRequest(["/bin/true"], pass_fds=(fd,)), embedded=embedded)


@pytest.mark.parametrize("embedded", [False, True])
def test_interrupt_during_spawn(monkeypatch: pytest.MonkeyPatch, embedded: bool) -> None:
    previous = signal.getsignal(signal.SIGINT)
    start = runner_process._start
    children: list[subprocess.Popen[bytes]] = []

    def interrupt(
        request: StreamRequest, cmd: list[str], fds: tuple[int, ...]
    ) -> subprocess.Popen[bytes]:
        proc = start(request, cmd, fds)
        children.append(proc)
        os.kill(os.getpid(), signal.SIGINT)
        return proc

    monkeypatch.setattr(runner_process, "_start", interrupt)
    try:
        with pytest.raises(KeyboardInterrupt):
            run_bounded(StreamRequest(["/bin/sleep", "0.8"]), embedded=embedded)
        assert signal.getsignal(signal.SIGINT) is previous
        (child,) = children
        assert child.returncode == -signal.SIGKILL
        with pytest.raises(ProcessLookupError):
            os.killpg(child.pid, 0)
    finally:
        for proc in children:
            if proc.returncode is None:
                runner_process._kill_tree(proc)
