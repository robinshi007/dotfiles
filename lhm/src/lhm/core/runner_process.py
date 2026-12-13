"""Bounded subprocess kernel. Also embedded verbatim in standalone guards."""

import logging
import math
import os
import selectors
import signal
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from threading import current_thread, main_thread
from time import monotonic, sleep
from types import FrameType


class StreamError(RuntimeError):
    """A sanitized execution failure, never including command or pipe data."""


@dataclass(frozen=True, repr=False)
class StreamRequest:
    cmd: list[str]
    timeout: float = 30.0
    max_stdout: int = 1 << 20
    max_stderr: int = 1 << 20
    max_output: int | None = None
    stdin: bytes | None = None
    env: Mapping[str, str] = field(default_factory=dict)
    pass_fds: tuple[int, ...] = ()
    cwd: Path | None = None
    uid: int | None = None
    gid: int | None = None
    groups: tuple[int, ...] | None = None
    umask: int = -1


@dataclass(frozen=True)
class StreamResult:
    returncode: int | None
    stdout: bytes = field(default=b"", repr=False)
    stderr: bytes = field(default=b"", repr=False)

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    @property
    def was_dry_run(self) -> bool:
        return self.returncode is None


StreamFn = Callable[[StreamRequest], subprocess.CompletedProcess[bytes]]


# The guard alone holds the control writer. Even SIGKILL of the guard wakes
# this private session leader. Report the command's status separately because
# cleanup kills the supervisor itself, including on an early command exit.
_SUPERVISOR = """
import os, select, signal, subprocess, sys, threading

control, status = map(int, sys.argv[1:3])
fds = tuple(map(int, sys.argv[4:4 + int(sys.argv[3])]))

def watch_owner():
    try:
        os.read(control, 1)
    finally:
        os.killpg(os.getpid(), signal.SIGKILL)

try:
    watch = select.poll()
    watch.register(control, select.POLLIN)
    if not watch.poll(0):
        threading.Thread(target=watch_owner, daemon=True).start()
        child = subprocess.Popen(sys.argv[4 + len(fds):], pass_fds=fds)
        os.write(status, str(child.wait()).encode("ascii"))
finally:
    os.killpg(os.getpid(), signal.SIGKILL)
"""


@contextmanager
def _defer_spawn_sigint() -> Iterator[None]:
    """Keep SIGINT out of the gap between starting a session and owning its PID."""
    previous = signal.getsignal(signal.SIGINT)
    if current_thread() is not main_thread() or previous is None or previous == signal.SIG_IGN:
        yield
        return
    interrupted = False

    def remember(signum: int, frame: FrameType | None) -> None:
        nonlocal interrupted
        interrupted = True

    signal.signal(signal.SIGINT, remember)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, previous)
    if interrupted:
        raise KeyboardInterrupt


def _kill_tree(proc: subprocess.Popen[bytes]) -> None:
    """Kill the initial process group and reap its leader without waiting for pipe EOF."""
    try:
        if proc.returncode is None:
            os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:  # pragma: no cover - hostile environment
        proc.kill()
    try:
        proc.wait(timeout=0.5)
    except subprocess.TimeoutExpired:  # pragma: no cover - unkillable leader
        logging.getLogger("lhm.runner").warning(
            "pid=%d survived SIGKILL; not waiting further", proc.pid
        )
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:  # pragma: no cover - close rarely fails
                pass


def _pump(
    request: StreamRequest,
    remaining: Callable[[], float],
    receive: Callable[[bool, bytes], None],
    embedded: bool,
) -> int:
    fds = request.pass_fds
    # Reject stale descriptors before an internal pipe can reuse their numbers.
    for fd in fds:
        if type(fd) is not int or fd < 0:
            raise StreamError("stream execution failed")
        os.fstat(fd)
    cmd = request.cmd
    status = None
    with ExitStack() as guard, ExitStack() as supervisor:
        if embedded:
            control, owner = os.pipe2(os.O_CLOEXEC)
            guard.callback(os.close, owner)
            supervisor.callback(os.close, control)
            status, report = os.pipe2(os.O_CLOEXEC)
            guard.callback(os.close, status)
            supervisor.callback(os.close, report)
            args = [str(control), str(report), str(len(fds)), *map(str, fds)]
            cmd = [sys.executable, "-I", "-S", "-c", _SUPERVISOR, *args, *request.cmd]
            fds = (*fds, control, report)
        proc = None
        try:
            with _defer_spawn_sigint():
                proc = _start(request, cmd, fds)
            supervisor.close()
            return _communicate(proc, request, remaining, receive, status)
        except BaseException:
            if proc is not None:
                _kill_tree(proc)
            raise


def _start(request: StreamRequest, cmd: list[str], fds: tuple[int, ...]) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE if request.stdin else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
        start_new_session=True,
        env=request.env,
        pass_fds=fds,
        cwd=request.cwd,
        user=request.uid,
        group=request.gid,
        extra_groups=request.groups,
        umask=request.umask,
    )


def _communicate(
    proc: subprocess.Popen[bytes],
    request: StreamRequest,
    remaining: Callable[[], float],
    receive: Callable[[bool, bytes], None],
    status: int | None,
) -> int:
    pending = memoryview(request.stdin or b"")
    with selectors.DefaultSelector() as pipes:
        for pipe in (proc.stdout, proc.stderr, proc.stdin):
            if pipe is not None:
                os.set_blocking(pipe.fileno(), False)
                event = selectors.EVENT_WRITE if pipe is proc.stdin else selectors.EVENT_READ
                pipes.register(pipe, event)
        # Do not poll/reap the leader while descendants may still hold pipes.
        while pipes.get_map():
            for key, event in pipes.select(remaining()):
                remaining()
                try:
                    if event & selectors.EVENT_WRITE:
                        pending = pending[os.write(key.fd, pending[:65536]) :]
                        if pending:
                            continue
                    else:
                        chunk = os.read(key.fd, 65536)
                        if chunk:
                            receive(key.fileobj is proc.stdout, chunk)
                            continue
                except BlockingIOError:
                    continue
                pipes.unregister(key.fd)
                if key.fileobj is proc.stdin and proc.stdin is not None:
                    proc.stdin.close()
                elif key.fileobj is proc.stdout and proc.stdout is not None:
                    proc.stdout.close()
                elif proc.stderr is not None:
                    proc.stderr.close()
    # Keep the leader's PID reserved until the final deadline check. A
    # descendant can close both output pipes and continue in this group.
    while os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
        sleep(min(0.01, remaining()))
    if status is not None:
        code = os.read(status, 16)
        if not code:
            raise StreamError("stream execution failed")
        result = int(code)
        remaining()
        proc.wait(timeout=0)
        return result
    remaining()
    return proc.wait(timeout=0)


def run_bounded(
    request: StreamRequest,
    *,
    sink: Callable[[bytes], None] | None = None,
    executor: StreamFn | None = None,
    embedded: bool = False,
) -> StreamResult:
    """Capture bytes or use a nonblocking sink. Embedded commands also track guard death."""
    limits = [request.max_stdout, request.max_stderr]
    if request.max_output is not None:
        limits.append(request.max_output)
    drop = request.uid is not None or request.gid is not None or request.groups is not None
    if (
        not math.isfinite(request.timeout)
        or request.timeout <= 0
        or any(type(limit) is not int or limit < 0 for limit in limits)
        or (drop and None in (request.uid, request.gid, request.groups))
        or (
            drop
            and any(
                type(i) is not int or i < 0
                for i in (request.uid, request.gid, *(request.groups or ()))
            )
        )
        or request.env is None
        or not -1 <= request.umask <= 0o777
    ):
        raise StreamError("invalid stream options")
    deadline = monotonic() + request.timeout
    stdout, stderr = bytearray(), bytearray()
    stdout_size = 0

    def remaining() -> float:
        seconds = deadline - monotonic()
        if seconds <= 0:
            raise StreamError("stream timeout")
        return seconds

    def receive(out: bool, chunk: bytes) -> None:
        nonlocal stdout_size
        if out:
            stdout_size += len(chunk)
        stderr_size = len(stderr) + (0 if out else len(chunk))
        if (
            stdout_size > request.max_stdout
            or stderr_size > request.max_stderr
            or (request.max_output is not None and stdout_size + stderr_size > request.max_output)
        ):
            raise StreamError("stream output limit exceeded")
        if out and sink is not None:
            try:
                sink(chunk)
            except Exception:
                raise StreamError("stream sink failed") from None
        else:
            (stdout if out else stderr).extend(chunk)

    try:
        if executor is None:
            status = _pump(request, remaining, receive, embedded)
        else:
            try:
                completed = executor(request)
            except subprocess.TimeoutExpired:
                raise StreamError("stream timeout") from None
            except Exception:
                raise StreamError("stream execution failed") from None
            remaining()
            if completed.stdout:
                receive(True, completed.stdout)
            if completed.stderr:
                receive(False, completed.stderr)
            status = completed.returncode
            remaining()
    except subprocess.TimeoutExpired:
        raise StreamError("stream timeout") from None
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError, TypeError, IndexError):
        raise StreamError("stream execution failed") from None
    return StreamResult(status, bytes(stdout), bytes(stderr))
