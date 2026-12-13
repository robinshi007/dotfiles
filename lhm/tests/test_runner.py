import errno
import logging
import os
import select
import signal
import subprocess
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import pytest
from conftest import FakeExec

from lhm.core import runner_process
from lhm.core.files import locked_target
from lhm.core.mutations import mutation_mode
from lhm.core.runner import CommandError, Runner, StreamError, StreamRequest


def test_run_returns_typed_result(fake_exec: Any) -> None:
    fake_exec.responses.append(("echo hi", 0, "hi\n", ""))
    runner = Runner(exec_fn=fake_exec)
    result = runner.run(["echo", "hi"], timeout=5.0)
    assert result.ok
    assert result.stdout == "hi\n"
    assert result.cmd == ["echo", "hi"]


def test_stream_duplex_raw_bytes(tmp_path: Path) -> None:
    data = b"\xff\r\n" * 100000
    script = (
        "import os, sys\n"
        "assert os.getcwd() == sys.argv[1] and os.umask(0) == 63\n"
        "os.write(2, b'x' * 200000)\n"
        "os.write(1, os.read(int(sys.argv[2]), 4) + sys.stdin.buffer.read())"
    )
    with (tmp_path / "fd").open("w+b") as f:
        f.write(b"head")
        f.seek(0)
        result = Runner().stream(
            [sys.executable, "-c", script, str(tmp_path), str(f.fileno())],
            stdin=data,
            cwd=tmp_path,
            pass_fds=(f.fileno(),),
            umask=0o077,
            max_output=500004,
        )
    assert result.ok and result.stdout == b"head" + data and result.stderr == b"x" * 200000
    assert Runner().stream(["/usr/bin/env"], env={"TEST": "yes"}).stdout == b"TEST=yes\n"


@pytest.mark.parametrize(("out", "err", "total"), [(3, 3, 5), (2, 3, 6), (3, 2, 6)])
def test_stream_limits(out: int, err: int, total: int) -> None:
    with pytest.raises(StreamError, match="limit"):
        Runner().stream(
            [sys.executable, "-c", "import os;os.write(1,b'abc');os.write(2,b'def')"],
            max_stdout=out,
            max_stderr=err,
            max_output=total,
        )


@pytest.mark.parametrize("failure", ["timeout", "sink", "limit"])
def test_stream_cleans_group_under_backpressure(
    failure: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    read_fd, write_fd = os.pipe()
    script = "import os,time\nif os.fork(): os._exit(0)\nos.write(1,b'ab')\ntime.sleep(30)\n"
    elapsed = 0.0
    monkeypatch.setattr(runner_process, "monotonic", lambda: time.monotonic() + elapsed)

    def sink(chunk: bytes) -> None:
        nonlocal elapsed
        if failure == "sink":
            raise ValueError("secret")
        if failure == "timeout":
            elapsed = 11.0  # Expire the deadline only once the descendant is running.

    with os.fdopen(read_fd, "rb") as reader:
        with os.fdopen(write_fd, "wb"), pytest.raises(StreamError, match=failure) as error:
            Runner().stream(
                [sys.executable, "-S", "-c", script],
                stdin=b"x" * 1000000,
                pass_fds=(write_fd,),
                timeout=10,
                sink=sink,
                max_stdout=1 if failure == "limit" else 2,
            )
        assert "secret" not in str(error.value)
        if failure == "timeout":
            assert elapsed == 11.0
        assert select.select([reader], [], [], 3)[0] and reader.read(1) == b""


@pytest.mark.parametrize("guard", [False, True])
def test_stream_gate_and_fixed_probe(fake_exec: FakeExec, guard: bool) -> None:
    calls: list[StreamRequest] = []

    def probe(request: StreamRequest) -> subprocess.CompletedProcess[bytes]:
        calls.append(request)
        return subprocess.CompletedProcess(request.cmd, 0, b"", b"")

    runner = Runner(dry_run=not guard, exec_fn=fake_exec, stream_fn=probe)
    with mutation_mode(dry_run=guard):
        result = runner.stream(["secret"])
        assert result.was_dry_run and not result.ok and result.returncode is None
        assert not fake_exec.calls and runner.planned and "secret" not in repr(runner.planned)
        assert runner.probe_swap_inventory(Path("/")).ok
    assert [request.cmd for request in calls] == [
        ["/usr/bin/systemctl", "--root=/", "--no-pager", "--no-legend", "--full", "list-unit-files"]
    ]
    assert calls[0].timeout == 20.0 and not fake_exec.calls


def test_stream_never_falls_back_to_legacy_executor(fake_exec: FakeExec) -> None:
    runner = Runner(exec_fn=fake_exec)
    for invoke in (
        lambda: runner.stream(["fake"]),
        lambda: runner.stream(["fake"], max_output=1, check=False),
        lambda: runner.stream(["fake"], stdin=b""),
        lambda: runner.stream(["fake"], env={}),
        lambda: runner.stream(["fake"], pass_fds=(7,)),
        lambda: runner.stream(["fake"], cwd=Path("/")),
        lambda: runner.stream(["fake"], uid=123, gid=456, groups=()),
        lambda: runner.stream(["fake"], umask=0),
        lambda: runner.stream(["fake"], sink=lambda chunk: None),
        lambda: runner.probe_swap_inventory(Path("/")),
    ):
        with pytest.raises(StreamError, match="stream_fn"):
            invoke()
    assert not fake_exec.calls


def test_deadline_checked_before_reaping_group_leader(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 0.0
    waitid = os.waitid

    def observe(kind: int, pid: int, flags: int) -> os.waitid_result | None:
        nonlocal now
        status = waitid(kind, pid, flags)
        if status is not None:
            assert flags & os.WNOWAIT
            now = 31.0
        return status

    monkeypatch.setattr(runner_process, "monotonic", lambda: now)
    monkeypatch.setattr(os, "waitid", observe)
    script = "import os,time\nif os.fork(): os._exit(0)\nos.close(1); os.close(2); time.sleep(30)"
    read_fd, write_fd = os.pipe()
    with os.fdopen(read_fd, "rb") as reader:
        with os.fdopen(write_fd, "wb"), pytest.raises(StreamError, match="timeout"):
            Runner().stream([sys.executable, "-S", "-c", script], pass_fds=(write_fd,))
        assert select.select([reader], [], [], 3)[0] and reader.read(1) == b""


def test_embedded_kernel_isolates_outer_group() -> None:
    script = "import os;print(os.getpgrp())"
    request = StreamRequest([sys.executable, "-S", "-c", script])
    assert int(runner_process.run_bounded(request, embedded=True).stdout) != os.getpgrp()


def test_stream_fake_sensitive_output(
    fake_exec: FakeExec, caplog: pytest.LogCaptureFixture
) -> None:
    def execute(request: StreamRequest) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(request.cmd, 1, b"secret\r\n", b"secret")

    runner = Runner(exec_fn=fake_exec, stream_fn=execute, verbose=True)
    with caplog.at_level(logging.INFO):
        result = runner.stream(["secret"], check=False)
        assert result.stdout == b"secret\r\n" and result.stderr == b"secret"
        with pytest.raises(StreamError) as error:
            runner.stream(["secret"])
        with pytest.raises(StreamError, match="limit"):
            runner.stream(["secret"], max_output=10)
    assert runner.history and "secret" not in repr(runner.history) + str(error.value) + caplog.text
    assert "secret" not in repr(result)
    assert not fake_exec.calls


def test_injected_stream_executor() -> None:
    requests: list[StreamRequest] = []
    chunks: list[bytes] = []

    def execute(request: StreamRequest) -> subprocess.CompletedProcess[bytes]:
        requests.append(request)
        return subprocess.CompletedProcess(request.cmd, 0, b"\xff", b"")

    result = Runner(stream_fn=execute).stream(
        ["fake"], uid=123, gid=456, groups=(), env={}, sink=chunks.append
    )
    (request,) = requests
    assert (request.uid, request.gid, request.groups, request.env) == (123, 456, (), {})
    assert result.ok and not result.stdout and chunks == [b"\xff"]


def test_stream_rejects_partial_identity_and_bad_bounds() -> None:
    runner = Runner(stream_fn=lambda _: pytest.fail("invalid stream request executed"))
    with pytest.raises(StreamError):
        runner.stream(["fake"], uid=123, gid=456)
    with pytest.raises(StreamError):
        runner.stream(["fake"], timeout=float("nan"))
    with pytest.raises(StreamError):
        runner.stream(["fake"], max_stdout=-1)


def test_stream_sanitizes_execution_errors() -> None:
    def fail(request: StreamRequest) -> subprocess.CompletedProcess[bytes]:
        raise RuntimeError("secret")

    for runner in (Runner(stream_fn=fail), Runner()):
        with pytest.raises(StreamError) as error:
            runner.stream(["/missing/secret"])
        assert "secret" not in str(error.value)


def test_stream_timeout_after_pipe_eof() -> None:
    script = "import os,time;os.close(1);os.close(2);time.sleep(5)"
    with pytest.raises(StreamError, match="timeout"):
        Runner().stream([sys.executable, "-c", script], timeout=0.2)


def test_standalone_kernel() -> None:
    from lhm.core import runner_process

    source = Path(runner_process.__file__).read_text()
    script = source + "\nassert run_bounded(StreamRequest(['/usr/bin/env'])).stdout == b''"
    assert Runner().stream([sys.executable, "-I", "-S", "-c", script]).ok


@pytest.mark.parametrize("timeout", [7.0, None])
def test_run_passes_timeout(fake_exec: FakeExec, timeout: float | None) -> None:
    runner = Runner(exec_fn=fake_exec)
    runner.run(["true"], timeout=timeout)
    assert fake_exec.timeouts == [timeout]


def test_run_check_raises_with_result(fake_exec: Any) -> None:
    fake_exec.responses.append(("false", 3, "", "boom"))
    runner = Runner(exec_fn=fake_exec)
    with pytest.raises(CommandError) as excinfo:
        runner.run(["false"])
    assert excinfo.value.result.returncode == 3
    assert "boom" in str(excinfo.value)


def test_run_check_false_does_not_raise(fake_exec: Any) -> None:
    fake_exec.responses.append(("false", 1, "", ""))
    runner = Runner(exec_fn=fake_exec)
    assert runner.run(["false"], check=False).returncode == 1


def test_dry_run_records_never_executes(fake_exec: Any) -> None:
    runner = Runner(dry_run=True, exec_fn=fake_exec)
    result = runner.run(["systemctl", "restart", "ssh"])
    assert result.was_dry_run
    assert result.returncode is None
    assert not result.ok
    assert runner.planned == [["systemctl", "restart", "ssh"]]
    assert fake_exec.calls == []
    assert runner.history == []


def test_dry_run_does_not_enforce_check(fake_exec: Any) -> None:
    result = Runner(dry_run=True, exec_fn=fake_exec).run(["systemctl", "daemon-reload"])
    assert result.was_dry_run
    assert not result.ok
    assert fake_exec.calls == []


@pytest.mark.parametrize("dry_run", [False, True])
def test_redacted_arguments_stay_out_of_diagnostics(
    dry_run: bool, fake_exec: Any, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture
) -> None:
    secret = "example-argument-to-hide"
    runner = Runner(dry_run=dry_run, verbose=True, exec_fn=fake_exec)
    with caplog.at_level(logging.INFO):
        result = runner.run(["example", secret], redact=frozenset({1}))
    assert result.cmd == ["example", "<hidden>"]
    assert secret not in caplog.text + capsys.readouterr().out
    assert fake_exec.calls == ([] if dry_run else [["example", secret]])
    assert runner.planned == ([["example", "<hidden>"]] if dry_run else [])


def test_live_returncode_passes_through() -> None:
    result = Runner().run([sys.executable, "-c", "raise SystemExit(7)"], check=False)
    assert result.returncode == 7
    assert not result.ok
    assert not result.was_dry_run


def test_native_newlines_can_be_preserved() -> None:
    script = r"import os; os.write(1, b'a\r\nb\rc\n'); os.write(2, b'd\re\r\nf\n')"
    argv = [sys.executable, "-c", script]
    runner = Runner()

    normalized = runner.run(argv)
    preserved = runner.run(argv, preserve_newlines=True)

    assert (normalized.stdout, normalized.stderr) == ("a\nb\nc\n", "d\ne\nf\n")
    assert (preserved.stdout, preserved.stderr) == ("a\r\nb\rc\n", "d\re\r\nf\n")


def test_fake_exec_accepts_newline_option_without_changing_contract(fake_exec: Any) -> None:
    fake_exec.responses.append(("example", 0, "out\r\n", "err\r"))
    runner = Runner(exec_fn=fake_exec)

    normalized = runner.run(["example"], timeout=5)
    preserved = runner.run(["example"], timeout=5, preserve_newlines=True)

    assert (normalized.stdout, normalized.stderr) == ("out\n", "err\n")
    assert (preserved.stdout, preserved.stderr) == ("out\r\n", "err\r")
    assert fake_exec.calls == [["example"], ["example"]]
    assert fake_exec.timeouts == [5, 5]


def test_missing_binary_is_127(tmp_path: Path) -> None:
    result = Runner().run([str(tmp_path / "does-not-exist")], check=False)
    assert result.returncode == 127
    assert "command not found" in result.stderr


def test_timeout_kills_same_session_children(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ready = tmp_path / "grandchild"
    os.mkfifo(ready)
    script = (
        "import os, time\n"
        "if os.fork(): time.sleep(30)\n"
        f"fd = os.open({str(ready)!r}, os.O_WRONLY)\n"
        "os.write(fd, b'1')\n"
        "time.sleep(30)\n"
    )
    communicate = subprocess.Popen.communicate
    with os.fdopen(os.open(ready, os.O_RDONLY | os.O_NONBLOCK), "rb") as reader:
        # Start the real communicate timeout only after the grandchild holds the FIFO.
        def after_start(proc: subprocess.Popen[bytes], *, timeout: float) -> tuple[bytes, bytes]:
            assert select.select([reader], [], [], 15)[0] and reader.read(1) == b"1"
            return communicate(proc, timeout=timeout)

        monkeypatch.setattr(subprocess.Popen, "communicate", after_start)
        result = Runner().run([sys.executable, "-S", "-c", script], timeout=0.2, check=False)
        assert result.returncode == 124
        assert "timed out after 0.2s" in result.stderr
        assert select.select([reader], [], [], 3)[0] and reader.read(1) == b""


def test_unlimited_command_defers_sigint_until_detached_child_finishes(tmp_path: Path) -> None:
    marker = tmp_path / "child-finished"
    lock = tmp_path / ".control.lhm.lock"
    original_sigint = signal.getsignal(signal.SIGINT)
    script = """\
import fcntl
import os
import signal
import sys
import time
from pathlib import Path

view, lock, marker = map(Path, sys.argv[1:])
assert os.getsid(0) == os.getpid()
os.kill(os.getppid(), signal.SIGINT)
time.sleep(0.5)
assert view.is_dir()
with lock.open("rb") as handle:
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        pass
    else:
        raise AssertionError("transaction lock released before child exited")
marker.touch()
"""
    with (
        pytest.raises(KeyboardInterrupt),
        locked_target(tmp_path / "control"),
        TemporaryDirectory(dir=tmp_path) as view,
    ):
        Runner().run([sys.executable, "-c", script, view, str(lock), str(marker)], timeout=None)
    assert marker.is_file()
    assert not Path(view).exists()
    assert signal.getsignal(signal.SIGINT) == original_sigint


def test_escaped_child_cannot_wedge_timeout_cleanup() -> None:
    # The grandchild leaves the session (setsid) but keeps our pipe write ends:
    # the timeout path must return promptly instead of waiting for EOF.
    script = (
        "import subprocess, time\n"
        "subprocess.Popen(['sleep', '3'], start_new_session=True)\n"
        "time.sleep(30)\n"
    )
    start = time.monotonic()
    result = Runner().run([sys.executable, "-c", script], timeout=0.2, check=False)
    elapsed = time.monotonic() - start
    assert result.returncode == 124
    assert elapsed < 2.0


def test_capture_returns_stdout(fake_exec: Any) -> None:
    fake_exec.responses.append(("ss -tulpn", 0, "tcp LISTEN\n", ""))
    assert Runner(exec_fn=fake_exec).capture(["ss", "-tulpn"]) == "tcp LISTEN\n"


def test_commands_are_logged(fake_exec: Any, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="lhm.runner"):
        Runner(exec_fn=fake_exec).run(["true"])
    assert "cmd=true" in caplog.text
    assert "rc=0" in caplog.text
    assert "duration=" in caplog.text


def test_executed_command_is_echoed_in_color_mode(fake_exec: Any) -> None:
    import io

    from lhm.core import colors

    stream = io.StringIO()
    stream.isatty = lambda: True  # type: ignore[method-assign]
    colors.configure("always")
    colors.set_output(stream)
    try:
        Runner(exec_fn=fake_exec).run(["systemctl", "restart", "ssh"])
    finally:
        colors.set_output(None)
    assert "$ systemctl restart ssh" in stream.getvalue()


@pytest.mark.parametrize("check", [False, True])
@pytest.mark.parametrize("output_errno", [errno.EPIPE, errno.ENOSPC])
def test_verbose_output_failure_preserves_command_failure(
    fake_exec: Any, monkeypatch: pytest.MonkeyPatch, check: bool, output_errno: int
) -> None:
    from lhm.core import colors

    echoes: list[list[str]] = []

    def fail_echo(argv: list[str]) -> None:
        echoes.append(argv)
        raise OSError(output_errno, "stdout write failed")

    colors.configure("never")
    monkeypatch.setattr(colors, "command", fail_echo)
    fake_exec.responses.append(("false", 3, "", "boom"))
    runner = Runner(verbose=True, exec_fn=fake_exec)

    if check:
        with pytest.raises(CommandError) as excinfo:
            runner.run(["false"])
        result = excinfo.value.result
    else:
        result = runner.run(["false"], check=False)

    assert echoes == fake_exec.calls == [["false"]]
    assert result.returncode == 3
    assert result.stderr == "boom"


def test_dry_run_echoes_no_command(fake_exec: Any) -> None:
    import io

    from lhm.core import colors

    stream = io.StringIO()
    colors.configure("always")
    colors.set_output(stream)
    try:
        Runner(dry_run=True, exec_fn=fake_exec).run(["systemctl", "restart", "ssh"])
    finally:
        colors.set_output(None)
    assert stream.getvalue() == ""
