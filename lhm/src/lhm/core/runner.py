"""Subprocess execution with timeouts, structured logging and dry-run support."""

import locale
import logging
import shlex
import signal
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from threading import current_thread, main_thread
from time import perf_counter
from types import FrameType

from lhm.core import colors
from lhm.core.mutations import mutations_allowed
from lhm.core.runner_process import (
    StreamError,
    StreamFn,
    StreamRequest,
    StreamResult,
    _kill_tree,
    run_bounded,
)

logger = logging.getLogger("lhm.runner")

DEFAULT_TIMEOUT = 30.0

ExecFn = Callable[[list[str], float | None], subprocess.CompletedProcess[str]]


@dataclass(frozen=True)
class CommandResult:
    """Outcome of one command invocation."""

    cmd: list[str]
    returncode: int | None  # None for a planned (dry-run) command: nothing ran.
    stdout: str
    stderr: str
    duration_s: float
    was_dry_run: bool = False

    @property
    def ok(self) -> bool:
        """True only for a command that actually exited with status 0."""
        return self.returncode == 0


class CommandError(RuntimeError):
    """Raised when a command exits non-zero and ``check`` was requested."""

    def __init__(self, result: CommandResult) -> None:
        self.result = result
        message = f"command failed (rc={result.returncode}): {shlex.join(result.cmd)}"
        if result.stderr.strip():
            message += f"\n{result.stderr.strip()}"
        super().__init__(message)


@contextmanager
def _defer_sigint() -> Iterator[None]:
    """Hold a foreground interrupt until the detached child has exited."""
    if current_thread() is not main_thread():
        yield
        return
    previous = signal.getsignal(signal.SIGINT)
    if previous is None or previous == signal.SIG_IGN:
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


def _default_exec(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
    if timeout is None:
        with _defer_sigint():
            return _execute(cmd, timeout)
    return _execute(cmd, timeout)


def _execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
    # Match Popen's text-mode encoding without translating line endings here.
    encoding = "utf-8" if sys.flags.utf8_mode else locale.getencoding()
    try:
        # No stdin argument: inherit ours, as the previous subprocess.run did.
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except FileNotFoundError as exc:
        return subprocess.CompletedProcess(cmd, 127, "", f"{cmd[0]}: command not found ({exc})")

    try:
        stdout_bytes, stderr_bytes = proc.communicate(timeout=timeout)
        stdout = stdout_bytes.decode(encoding, errors="replace")
        stderr = stderr_bytes.decode(encoding, errors="replace")
    except subprocess.TimeoutExpired:
        # Killing the group is the only bounded way to stop grandchildren
        # (apt-get, dpkg, ...) from mutating the system after we gave up.
        _kill_tree(proc)
        return subprocess.CompletedProcess(cmd, 124, "", f"{cmd[0]}: timed out after {timeout}s")
    except BaseException:
        _kill_tree(proc)
        raise
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)


@dataclass
class Runner:
    """Wraps and logs commands, with a timeout unless explicitly disabled.

    In dry-run mode only the fixed offline swap inventory probe can execute. Other
    commands are recorded in ``planned`` and never executed; a
    placeholder result with ``returncode=None`` and ``was_dry_run=True`` is
    returned. Such a result is not ``ok``: nothing was observed to succeed.
    """

    dry_run: bool = False
    verbose: bool = False
    exec_fn: ExecFn = _default_exec
    planned: list[list[str]] = field(default_factory=list)
    history: list[CommandResult] = field(default_factory=list)
    stream_fn: StreamFn | None = None

    def stream(
        self,
        cmd: Sequence[str],
        *,
        timeout: float = DEFAULT_TIMEOUT,
        max_stdout: int = 1 << 20,
        max_stderr: int = 1 << 20,
        max_output: int | None = None,
        stdin: bytes | None = None,
        sink: Callable[[bytes], None] | None = None,
        env: Mapping[str, str] | None = None,
        pass_fds: tuple[int, ...] = (),
        cwd: Path | None = None,
        uid: int | None = None,
        gid: int | None = None,
        groups: tuple[int, ...] | None = None,
        umask: int = -1,
        check: bool = True,
    ) -> StreamResult:
        """Run with an exact (default empty) environment and no captured data in audits."""
        if self.dry_run or not mutations_allowed():
            self.planned.append(["<stream>"])
            logger.info("dry-run planned stream")
            return StreamResult(None)
        request = StreamRequest(
            list(cmd),
            timeout=timeout,
            max_stdout=max_stdout,
            max_stderr=max_stderr,
            max_output=max_output,
            stdin=stdin,
            env={} if env is None else env,
            pass_fds=pass_fds,
            cwd=cwd,
            uid=uid,
            gid=gid,
            groups=groups,
            umask=umask,
        )
        return self._stream(request, "<stream>", sink, check)

    def probe_swap_inventory(self, root: Path) -> StreamResult:
        """Fixed local unit-file inventory; never contact the running system manager."""
        if not root.is_absolute():
            raise StreamError("invalid swap inventory root")
        request = StreamRequest(
            [
                "/usr/bin/systemctl",
                f"--root={root}",
                "--no-pager",
                "--no-legend",
                "--full",
                "list-unit-files",
            ],
            timeout=20.0,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
        return self._stream(request, "<swap-inventory>", None, False)

    def _stream(
        self,
        request: StreamRequest,
        label: str,
        sink: Callable[[bytes], None] | None,
        check: bool,
    ) -> StreamResult:
        if self.stream_fn is None and self.exec_fn is not _default_exec:
            raise StreamError("custom exec_fn requires an explicit stream_fn")
        start = perf_counter()
        try:
            result = run_bounded(request, sink=sink, executor=self.stream_fn)
        except StreamError:
            logger.info("cmd=%s failed duration=%.3fs", label, perf_counter() - start)
            raise
        duration = perf_counter() - start
        self.history.append(CommandResult([label], result.returncode, "", "", duration))
        logger.info("cmd=%s rc=%d duration=%.3fs", label, result.returncode, duration)
        if check and not result.ok:
            raise StreamError(f"stream failed (rc={result.returncode})")
        return result

    def run(
        self,
        cmd: Sequence[str],
        timeout: float | None = DEFAULT_TIMEOUT,
        check: bool = True,
        *,
        redact: frozenset[int] = frozenset(),
        preserve_newlines: bool = False,
    ) -> CommandResult:
        """Run a command, normalizing CRLF and CR to LF unless requested otherwise."""
        argv = [str(part) for part in cmd]
        reported = ["<hidden>" if index in redact else value for index, value in enumerate(argv)]
        if self.dry_run or not mutations_allowed():
            self.planned.append(reported)
            logger.info("dry-run planned cmd=%s timeout=%ss", shlex.join(reported), timeout)
            return CommandResult(reported, None, "", "", 0.0, was_dry_run=True)

        start = perf_counter()
        # Echo only in color mode (TTY) or verbose: piped plain output stays clean.
        try:
            if colors.enabled() or self.verbose:
                colors.command(reported)
        except OSError:
            pass  # An output failure must not prevent command execution.
        completed = self.exec_fn(argv, timeout)
        duration = perf_counter() - start
        stdout, stderr = completed.stdout or "", completed.stderr or ""
        if not preserve_newlines:
            stdout = stdout.replace("\r\n", "\n").replace("\r", "\n")
            stderr = stderr.replace("\r\n", "\n").replace("\r", "\n")
        result = CommandResult(
            reported,
            completed.returncode,
            stdout,
            stderr,
            duration,
        )
        self.history.append(result)
        logger.info(
            "cmd=%s rc=%d duration=%.3fs",
            shlex.join(reported),
            result.returncode,
            duration,
        )
        if check and not result.ok:
            raise CommandError(result)
        return result

    def capture(self, cmd: Sequence[str], timeout: float = DEFAULT_TIMEOUT) -> str:
        return self.run(cmd, timeout=timeout, check=True).stdout
