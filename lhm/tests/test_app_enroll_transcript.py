"""Read-only tests of the VM runner's health-failure transcript check."""

import os
import pty
import selectors
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT = Path(__file__).resolve().parents[1]
RUNNER = PROJECT / "integration/app-enroll/run.sh"
PROMPT = b"Apply this plan? type 'y' to continue: "
REASON = b"application health response body did not match"
JOB_PATH = b"; start job /org/freedesktop/systemd1/job/"
JOB = JOB_PATH + b"17"
RECOVERY = (
    b"; keep pending, identity, data and non-root unit files for manual recovery; "
    b"do not retry enrollment or restore a privileged unit"
)
LOCK_RETAINED = b"; enrollment lock retained"
WARNING = b"; the service may still be running; no cancellation or stop attempted"
ACTIVE = b"; observed ActiveState=active MainPID="
INVOCATION = b"a" * 32
REPORT = b"FAIL     app-enroll: " + REASON + JOB + WARNING + RECOVERY + LOCK_RETAINED + b"\n"
WRONG = REPORT.replace(REASON, b"job failed; unrelated message: " + REASON)


def _check_transcript(work: Path, transcript: bytes) -> subprocess.CompletedProcess[bytes]:
    (work / "health").write_bytes(transcript)
    source = RUNNER.read_text()
    # Execute only the transcript assertions, never source or run the VM runner.
    check = source.split("        prompted health\n", 1)[1].split(
        '        trusted_file "$pending"', 1
    )[0]
    start = source.index("\nprompted() {")
    end = source.index("\n}\n", start) + 2
    return subprocess.run(
        [
            "/bin/bash",
            "-eu",
            "-c",
            'export LC_ALL=C\nwork=$1\nfail() { printf "%s\\n" "$*" >&2; exit 1; }'
            + source[start:end]
            + "\nprompted health\n"
            + check,
            "fixture",
            str(work),
        ],
        capture_output=True,
        timeout=5,
    )


def test_health_failure_with_terminal_input_and_piped_output(tmp_path: Path) -> None:
    report = REPORT.replace(WARNING, ACTIVE + b"1179 InvocationID=" + INVOCATION + WARNING)
    detail = report.removeprefix(b"FAIL     app-enroll: ").removesuffix(b"\n").decode("ascii")
    fixture = """
import sys
from lhm.core.confirm import confirm_once
from lhm.core.report import Status, StepResult, print_steps

assert confirm_once(["[fixture] no enrollment"], allow_bypass=False)
print_steps([StepResult("app-enroll", Status.FAIL, sys.argv[1])])
raise SystemExit(1)
"""
    log = tmp_path / "tee.log"
    master, slave = pty.openpty()
    try:
        with (
            subprocess.Popen(
                [
                    "/bin/bash",
                    "-o",
                    "pipefail",
                    "-c",
                    '/usr/bin/timeout --foreground 5 "$1" -c "$2" "$3" 2>&1 | tee "$4"',
                    "fixture",
                    sys.executable,
                    fixture,
                    detail,
                    str(log),
                ],
                stdin=slave,
                stdout=subprocess.PIPE,
                bufsize=0,
                env={
                    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                    "LC_ALL": "C",
                    "PYTHONPATH": str(PROJECT / "src"),
                },
            ) as proc,
            selectors.DefaultSelector() as ready,
        ):
            assert proc.stdout is not None
            ready.register(proc.stdout, selectors.EVENT_READ)
            before = b""
            while not before.endswith(PROMPT):
                assert ready.select(3), "fixture prompt did not reach tee"
                chunk = os.read(proc.stdout.fileno(), 4096)
                assert chunk, before
                before += chunk
            os.write(master, b"y\n")  # Only the isolated confirm/render fixture reads this.
            after, _ = proc.communicate(timeout=5)
        assert proc.returncode == 1
        transcript = log.read_bytes()
        assert transcript == before + after == b"[fixture] no enrollment\n" + PROMPT + report
    finally:
        os.close(slave)
        os.close(master)
    result = _check_transcript(tmp_path, transcript)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("transcript", "accepted"),
    [
        pytest.param(PROMPT + b"\n" + REPORT, True, id="canonical"),
        pytest.param(PROMPT + b"\n" + WRONG, False, id="wrong-primary-reason"),
        pytest.param(WRONG + PROMPT + REPORT, False, id="early-wrong-reason"),
        pytest.param(PROMPT + WRONG + REPORT, False, id="wrong-then-right"),
        pytest.param(REPORT + PROMPT + b"\n", False, id="stale-before-prompt"),
        pytest.param(REPORT + PROMPT + REPORT, False, id="stale-and-current"),
        pytest.param(b"prefix " + REPORT + PROMPT + REPORT, False, id="prefixed-stale-and-current"),
        pytest.param(PROMPT + REPORT + REPORT, False, id="duplicate"),
        pytest.param(PROMPT + REPORT.removesuffix(b"\n") + REPORT, False, id="joined-duplicate"),
        pytest.param(b"prefix " + PROMPT + REPORT, False, id="prefixed-prompt"),
        pytest.param(PROMPT + b"prefix " + REPORT, False, id="prefixed-report"),
        pytest.param(PROMPT + b"\0" + REPORT, False, id="nul-prefix"),
        pytest.param(PROMPT + REPORT.removesuffix(b"\n"), False, id="truncated-line"),
        pytest.param(PROMPT + b"\n" + REPORT.replace(JOB, b""), False, id="missing-job"),
        pytest.param(PROMPT + b"\n" + REPORT.replace(RECOVERY, b""), False, id="missing-recovery"),
        pytest.param(PROMPT + REPORT.replace(LOCK_RETAINED, b""), False, id="missing-lock-suffix"),
        pytest.param(
            PROMPT + REPORT.replace(LOCK_RETAINED, LOCK_RETAINED * 2), False, id="extra-lock-suffix"
        ),
        pytest.param(
            PROMPT + REPORT.replace(WARNING, b"; runtime unknown"), False, id="missing-evidence"
        ),
    ],
)
def test_health_failure_requires_one_complete_report(
    tmp_path: Path, transcript: bytes, accepted: bool
) -> None:
    result = _check_transcript(tmp_path, transcript)
    assert (result.returncode == 0) == accepted, result.stderr


@pytest.mark.parametrize(
    ("job_id", "accepted"),
    [(b"0", False), (b"01", False), (b"1", True), (b"4294967295", True), (b"4294967296", False)],
)
def test_health_failure_requires_a_positive_uint32_job(
    tmp_path: Path, job_id: bytes, accepted: bool
) -> None:
    result = _check_transcript(tmp_path, PROMPT + REPORT.replace(JOB, JOB_PATH + job_id))
    assert (result.returncode == 0) == accepted, result.stderr


@pytest.mark.parametrize(
    ("runtime", "accepted"),
    [
        (b"; may still run", False),
        (b"; the service may still be running", False),
        (b"; observed ActiveState=inactive MainPID=0 InvocationID=(none)" + WARNING, True),
        (ACTIVE + b"1234567890 InvocationID=" + INVOCATION + WARNING, True),
        (b"; observed ActiveState=garbage MainPID=0 InvocationID=(none)" + WARNING, False),
        (ACTIVE + b"12345678901 InvocationID=(none)" + WARNING, False),
        (ACTIVE + b"12 InvocationID=" + INVOCATION.upper() + WARNING, False),
        (ACTIVE + b"12 InvocationID=" + INVOCATION, False),
    ],
)
def test_health_failure_requires_canonical_runtime(
    tmp_path: Path, runtime: bytes, accepted: bool
) -> None:
    result = _check_transcript(tmp_path, PROMPT + REPORT.replace(WARNING, runtime))
    assert (result.returncode == 0) == accepted, result.stderr
