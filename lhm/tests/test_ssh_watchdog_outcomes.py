import errno
import fcntl
import json
import os
import signal
import stat
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest

from lhm.core.report import Status
from lhm.core.runner import Runner
from lhm.modules import ssh_watchdog as watchdog

TXID = "ab" * 16
OTHER_ID = "cd" * 16
BOOT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
OTHER_BOOT = "00000000-1111-2222-3333-444444444444"
TIMER = f"lhm-ssh-rollback-{TXID}.timer"
NOW = 44_000.0
DEADLINE = NOW + 4


@dataclass
class Clock:
    now: float = NOW
    on_sleep: Callable[[], None] = lambda: None

    def monotonic(self) -> float:
        return self.now

    def sleep(self, delay: float) -> None:
        assert 0 < delay <= 5
        self.now += delay
        self.on_sleep()


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, clock: Clock) -> Path:
    state = tmp_path / "state"
    boot_file = tmp_path / "boot_id"
    boot_file.write_text(f"{BOOT}\n")
    monkeypatch.setattr(watchdog, "_BOOT_ID_PATH", boot_file, raising=False)
    monkeypatch.setattr(watchdog, "_STATE_DIR", state)
    monkeypatch.setattr(watchdog, "_ROOT_UID", os.geteuid())
    monkeypatch.setattr(watchdog, "time", SimpleNamespace(monotonic=clock.monotonic))
    trusted = watchdog._trusted

    def trust_tmp_ancestors(info: os.stat_result, path: Path, *, directory: bool) -> None:
        if path not in tmp_path.parents:
            trusted(info, path, directory=directory)

    monkeypatch.setattr(watchdog, "_trusted", trust_tmp_ancestors)
    state.mkdir(mode=0o700)
    return state


def put_marker(
    state: Path, *, phase: str = "awaiting-confirm", txid: str = TXID, deadline: float = DEADLINE
) -> watchdog.Pending:
    # Literal v1 journal, as left by both installed v4 and v5 workers.
    marker = state / "pending.json"
    marker.write_text(json.dumps(dict(version=1, id=txid, deadline=deadline, phase=phase, data={})))
    marker.chmod(0o600)
    pending = watchdog.current()
    assert pending is not None
    return pending


def manager(
    *,
    stop_rc: int = 0,
    loaded: str = "loaded",
    active: str = "inactive",
    substate: str = "dead",
    show_rc: int = 0,
    on_stop: Callable[[], None] = lambda: None,
) -> Runner:
    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        assert timeout is not None and 0 < timeout <= 10
        assert cmd[:2] == ["/usr/bin/systemctl", "--system"]
        assert cmd[-1] == TIMER
        if cmd[2] == "stop":
            on_stop()
            return subprocess.CompletedProcess(cmd, stop_rc, "", "")
        assert cmd[2] == "show"
        output = f"Id={TIMER}\nLoadState={loaded}\nActiveState={active}\nSubState={substate}\n"
        return subprocess.CompletedProcess(cmd, show_rc, output, "")

    return Runner(exec_fn=execute)


def wait(ticket: watchdog.WaitTicket, clock: Clock) -> tuple[Status, str]:
    result = watchdog.wait_for_outcome(ticket, clock=clock.monotonic, sleep=clock.sleep)
    return result.status, result.detail.lower()


def test_confirm_survives_a_replacement_transaction(state: Path, clock: Clock) -> None:
    pending = put_marker(state)
    ticket = watchdog.ticket_for(pending)
    assert ticket == watchdog.WaitTicket(TXID, BOOT, DEADLINE)
    runner = manager(loaded="not-found", on_stop=lambda: assert_recoverable(pending))
    watchdog.finish_confirm(runner, pending)
    assert [row.cmd[2] for row in runner.history] == ["stop", "show"]
    assert watchdog.current() is None
    (receipt,) = state.iterdir()
    assert TXID in receipt.name and stat.S_IMODE(receipt.stat().st_mode) == 0o600
    put_marker(state, txid=OTHER_ID)
    status, detail = wait(ticket, clock)
    assert status is Status.OK and "confirmed" in detail


def assert_recoverable(pending: watchdog.Pending) -> None:
    assert watchdog.current() == watchdog.Pending(
        pending.id, pending.deadline, "failed", pending.data
    )


@pytest.mark.parametrize(
    "stop_rc,loaded,active,substate,show_rc",
    [
        (1, "not-found", "inactive", "dead", 0),
        (124, "loaded", "inactive", "dead", 0),
        (0, "loaded", "active", "waiting", 0),
        (0, "loaded", "inactive", "waiting", 0),
        (0, "error", "inactive", "dead", 0),
        (0, "not-found", "inactive", "dead", 1),
    ],
)
def test_ambiguous_disarm_leaves_failed_marker_and_no_receipt(
    state: Path, clock: Clock, stop_rc: int, loaded: str, active: str, substate: str, show_rc: int
) -> None:
    pending = put_marker(state)
    ticket = watchdog.ticket_for(pending)
    with pytest.raises(watchdog.WatchdogError):
        watchdog.finish_confirm(
            manager(
                stop_rc=stop_rc, loaded=loaded, active=active, substate=substate, show_rc=show_rc
            ),
            pending,
        )
    existing = watchdog.current()
    assert existing is not None and existing.id == TXID and existing.phase == "failed"
    assert list(state.iterdir()) == [state / "pending.json"]
    status, detail = wait(ticket, clock)
    assert status is Status.FAIL and "recovery required" in detail
    assert f"`lhm apply ssh-hardening recover {TXID}`" in detail
    assert "rolled back" not in detail


def test_rollback_receipt_is_distinct_from_in_progress_or_failed_recovery(
    state: Path, clock: Clock
) -> None:
    pending = put_marker(state)
    ticket = watchdog.ticket_for(pending)
    clock.now = DEADLINE
    recovering = watchdog.update(pending, phase="failed")
    runner = manager(loaded="not-found", stop_rc=1)
    completed = False

    def complete_recovery() -> None:
        nonlocal completed
        if not completed:
            watchdog.finish_rollback(runner, recovering)
            completed = True

    clock.on_sleep = complete_recovery
    status, detail = wait(ticket, clock)
    assert completed
    assert status is Status.FAIL and "rolled back" in detail and "verified" in detail
    assert watchdog.current() is None


@pytest.mark.parametrize("change", ["data", "phase", "deadline", "id", "expired"])
def test_confirmation_refuses_non_live_marker(state: Path, clock: Clock, change: str) -> None:
    pending = put_marker(state)
    runner = manager()
    if change == "data":
        watchdog.update(pending, written=True)
    if change == "phase":
        watchdog.update(pending, phase="failed")
    if change == "deadline":
        put_marker(state, deadline=DEADLINE + 1)
    if change == "id":
        put_marker(state, txid=OTHER_ID)
    if change == "expired":
        clock.now = DEADLINE
    before = watchdog.current()
    with pytest.raises(watchdog.WatchdogError):
        watchdog.finish_confirm(runner, pending)
    assert watchdog.current() == before
    assert not runner.history


def test_old_cleanup_leaves_an_unknown_outcome_not_a_success(state: Path, clock: Clock) -> None:
    pending = put_marker(state)
    ticket = watchdog.ticket_for(pending)
    watchdog.clear(manager(stop_rc=1), pending)
    assert watchdog.current() is None
    assert not list(state.iterdir())
    status, detail = wait(ticket, clock)
    assert status is Status.FAIL and "unverified" in detail
    assert clock.now <= DEADLINE + 60


@pytest.mark.parametrize(
    "corruption",
    [
        "txid",
        "boot_id",
        "deadline",
        "version",
        "outcome",
        "duplicate",
        "extra",
        "mode",
        "symlink",
        "hardlink",
        "fifo",
    ],
)
def test_wait_refuses_untrusted_receipts(state: Path, clock: Clock, corruption: str) -> None:
    pending = put_marker(state)
    ticket = watchdog.ticket_for(pending)
    watchdog.finish_confirm(manager(), pending)
    (receipt,) = state.iterdir()
    if corruption == "mode":
        receipt.chmod(0o644)
    elif corruption == "symlink":
        spare = receipt.with_name("spare")
        receipt.rename(spare)
        receipt.symlink_to(spare)
    elif corruption == "hardlink":
        os.link(receipt, receipt.with_name("spare"))
    elif corruption == "fifo":
        receipt.unlink()
        os.mkfifo(receipt, 0o600)
    elif corruption == "duplicate":
        receipt.write_text(receipt.read_text()[:-1] + ',"outcome":"confirmed"}')
    else:
        replacements = {
            "txid": OTHER_ID,
            "boot_id": OTHER_BOOT,
            "deadline": DEADLINE + 1,
            "version": True,
            "outcome": "failed",
            "extra": 0,
        }
        obj = json.loads(receipt.read_text())
        obj[corruption] = replacements[corruption]
        receipt.write_text(json.dumps(obj))
    status, detail = wait(ticket, clock)
    assert status is Status.FAIL and "unverified" in detail


def test_wait_rejects_previous_boot_and_untrusted_directory(state: Path, clock: Clock) -> None:
    pending = put_marker(state)
    ticket = watchdog.ticket_for(pending)
    watchdog.finish_confirm(manager(), pending)
    status, detail = wait(watchdog.WaitTicket(TXID, OTHER_BOOT, DEADLINE), clock)
    assert status is Status.FAIL and "boot id changed" in detail
    state.chmod(0o755)
    status, detail = wait(ticket, clock)
    assert status is Status.FAIL and "0700" in detail


@pytest.mark.parametrize("replacement", ["directory", "marker", "deadline"])
def test_disarm_race_cannot_publish_confirmation(
    state: Path, clock: Clock, replacement: str
) -> None:
    pending = put_marker(state)

    def change() -> None:
        if replacement == "directory":
            state.rename(state.with_name("detached"))
            state.mkdir(mode=0o700)
            put_marker(state)
        elif replacement == "marker":
            put_marker(state, txid=OTHER_ID)
        else:
            clock.now = DEADLINE

    with pytest.raises(watchdog.WatchdogError):
        watchdog.finish_confirm(manager(on_stop=change), pending)
    assert list(state.iterdir()) == [state / "pending.json"]
    existing = watchdog.current()
    assert existing is not None
    if replacement == "directory":
        assert existing == pending
        assert list(state.with_name("detached").iterdir()) == [
            state.with_name("detached") / "pending.json"
        ]
    elif replacement == "marker":
        assert existing.id == OTHER_ID
    else:
        assert existing.phase == "failed"


def test_wait_does_not_accept_receipt_until_publish_finishes(
    state: Path, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    pending = put_marker(state)
    ticket = watchdog.ticket_for(pending)
    sync = os.fsync
    observed_uncommitted = False

    def fail_once(fd: int) -> None:
        nonlocal observed_uncommitted
        if (
            stat.S_ISDIR(os.fstat(fd).st_mode)
            and any(file.name == f"outcome-{TXID}.json" for file in state.iterdir())
            and not observed_uncommitted
        ):
            assert_recoverable(pending)
            result = watchdog.wait_for_outcome(
                ticket,
                clock=lambda: DEADLINE + 60,
                sleep=lambda _: pytest.fail("grace already exhausted"),
            )
            assert result.status is Status.FAIL
            observed_uncommitted = True
            raise OSError(errno.EIO, "injected receipt fsync failure")
        sync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail_once)
        with pytest.raises(watchdog.WatchdogError, match="injected receipt fsync failure"):
            watchdog.finish_confirm(manager(), pending)
    assert observed_uncommitted
    existing = watchdog.current()
    assert existing is not None and existing.phase == "failed" and existing.id == TXID
    retry = manager(loaded="not-found")
    assert watchdog.finish_recorded_outcome(retry, existing) == "confirmed"
    assert [cmd.cmd[2] for cmd in retry.history] == ["show"]
    status, detail = wait(ticket, clock)
    assert status is Status.OK and "confirmed" in detail


def test_confirmation_does_not_stop_before_recovery_marker_is_synced(
    state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pending = put_marker(state)
    runner = manager()
    sync = os.fsync

    def fail_marker_sync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            assert_recoverable(pending)
            raise OSError(errno.EIO, "injected recovery marker fsync failure")
        sync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail_marker_sync)
        with pytest.raises(watchdog.WatchdogError, match="injected recovery marker fsync failure"):
            watchdog.finish_confirm(runner, pending)
    assert not runner.history
    assert_recoverable(pending)
    assert list(state.iterdir()) == [state / "pending.json"]


def test_publisher_never_replaces_a_colliding_receipt(
    state: Path, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    pending = put_marker(state)
    ticket = watchdog.ticket_for(pending)
    receipt = state / f"outcome-{TXID}.json"
    link = os.link

    def collide(
        src: str, dst: str, *, src_dir_fd: int, dst_dir_fd: int, follow_symlinks: bool
    ) -> None:
        receipt.write_bytes(b"untouched")
        receipt.chmod(0o600)
        link(
            src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd, follow_symlinks=follow_symlinks
        )

    with monkeypatch.context() as patch:
        patch.setattr(os, "link", collide)
        with pytest.raises(watchdog.WatchdogError):
            watchdog.finish_confirm(manager(), pending)
    assert receipt.read_bytes() == b"untouched"
    existing = watchdog.current()
    assert existing is not None and existing.phase == "failed"
    with pytest.raises(watchdog.WatchdogError, match="invalid SSH watchdog receipt"):
        watchdog.finish_recorded_outcome(manager(), existing)
    status, detail = wait(ticket, clock)
    assert status is Status.FAIL and "recovery required" in detail


@pytest.mark.parametrize(
    "boundary",
    ["stop", "before-link", "after-link", "receipt-sync", "before-removal", "after-removal"],
)
def test_killed_publisher_keeps_recovery_possible(
    state: Path, clock: Clock, monkeypatch: pytest.MonkeyPatch, boundary: str
) -> None:
    backup = state.parent / "backup"
    backup.write_bytes(b"original")
    pending = watchdog.update(put_marker(state), backup=backup.name)
    ticket = watchdog.ticket_for(pending)
    receipt = state / f"outcome-{TXID}.json"
    marker = state / "pending.json"
    link, unlink, sync = os.link, os.unlink, os.fsync

    def kill() -> None:
        os.kill(os.getpid(), signal.SIGKILL)

    def stop() -> None:
        if boundary == "stop":
            kill()

    def publish(
        src: str, dst: str, *, src_dir_fd: int, dst_dir_fd: int, follow_symlinks: bool
    ) -> None:
        if boundary == "before-link":
            kill()
        link(
            src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd, follow_symlinks=follow_symlinks
        )
        if boundary == "after-link":
            kill()

    def fsync(fd: int) -> None:
        if boundary == "receipt-sync" and stat.S_ISDIR(os.fstat(fd).st_mode) and receipt.exists():
            kill()
        sync(fd)

    def remove(path: str, *, dir_fd: int | None = None) -> None:
        if path == marker.name and boundary == "before-removal":
            kill()
        unlink(path, dir_fd=dir_fd)
        if path == marker.name and boundary == "after-removal":
            kill()

    pid = os.fork()
    if pid == 0:
        try:
            with monkeypatch.context() as patch:
                patch.setattr(os, "link", publish)
                patch.setattr(os, "fsync", fsync)
                patch.setattr(os, "unlink", remove)
                watchdog.finish_confirm(manager(on_stop=stop), pending)
        finally:
            os._exit(1)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == -signal.SIGKILL
    assert backup.read_bytes() == b"original"
    if boundary == "after-removal":
        # Removal is after the durable receipt. The process lock was released on death.
        assert watchdog.current() is None
        assert wait(ticket, clock)[0] is Status.OK
        return
    assert_recoverable(pending)
    recovering = watchdog.current()
    assert recovering is not None
    assert wait(ticket, clock)[0] is Status.FAIL
    if boundary in {"stop", "before-link"}:
        retry = manager(loaded="not-found")
        assert watchdog.finish_recorded_outcome(retry, recovering) is None
        assert not retry.history
        watchdog.finish_rollback(retry, recovering)
        assert "rolled back; restoration verified" in wait(ticket, clock)[1]
    else:
        assert receipt.stat().st_nlink == (2 if boundary == "after-link" else 1)
        with pytest.raises(watchdog.WatchdogError, match="timer not verified inactive"):
            watchdog.finish_recorded_outcome(
                manager(active="active", substate="waiting"), recovering
            )
        assert_recoverable(pending)
        assert (
            watchdog.finish_recorded_outcome(manager(loaded="not-found"), recovering) == "confirmed"
        )
        assert receipt.stat().st_nlink == 1
        assert wait(ticket, clock)[0] is Status.OK
    assert watchdog.current() is None
    assert list(state.iterdir()) == [receipt]


def test_reader_respects_cleanup_lock_and_failed_removal_sync_preserves_retry(
    state: Path, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    pending = put_marker(state)
    ticket = watchdog.ticket_for(pending)
    sync = os.fsync
    receipt = state / f"outcome-{TXID}.json"
    removal_seen = False

    def fail_removal_sync(fd: int) -> None:
        nonlocal removal_seen
        if stat.S_ISDIR(os.fstat(fd).st_mode) and not removal_seen and watchdog.current() is None:
            assert receipt.exists()
            result = watchdog.wait_for_outcome(
                ticket,
                clock=lambda: DEADLINE + 60,
                sleep=lambda _: pytest.fail("grace already exhausted"),
            )
            assert result.status is Status.FAIL and "unverified" in result.detail
            removal_seen = True
            raise OSError(errno.EIO, "injected marker removal fsync failure")
        sync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail_removal_sync)
        with pytest.raises(watchdog.WatchdogError, match="injected marker removal fsync failure"):
            watchdog.finish_confirm(manager(), pending)
    assert removal_seen
    assert_recoverable(pending)
    recovering = watchdog.current()
    assert recovering is not None
    recorded = receipt.stat()
    with receipt.open("rb") as another_process:
        fcntl.flock(another_process.fileno(), fcntl.LOCK_EX)
        retry = manager()
        with pytest.raises(watchdog.WatchdogError) as busy:
            watchdog.finish_recorded_outcome(retry, recovering)
        assert isinstance(busy.value.__cause__, BlockingIOError)
        assert not retry.history
        assert_recoverable(pending)
    assert watchdog.finish_recorded_outcome(manager(), recovering) == "confirmed"
    assert os.path.samestat(recorded, receipt.stat())
    assert wait(ticket, clock)[0] is Status.OK


def test_pending_reader_retries_unlinked_inode(
    state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pending = put_marker(state)
    marker = state / "pending.json"
    replacement = state / ".replacement"
    raw = json.loads(marker.read_text()) | {"phase": "failed"}
    replacement.write_text(json.dumps(raw))
    replacement.chmod(0o600)
    open_file = os.open

    def replace_while_open(
        path: str, flags: int, mode: int = 0o777, *, dir_fd: int | None = None
    ) -> int:
        fd = open_file(path, flags, mode, dir_fd=dir_fd)
        if path == marker.name and replacement.exists():
            replacement.replace(marker)
            assert os.fstat(fd).st_nlink == 0
        return fd

    monkeypatch.setattr(os, "open", replace_while_open)
    assert_recoverable(pending)


def test_timer_show_timeout_preserves_retryable_state(state: Path) -> None:
    pending = put_marker(state, phase="failed")
    runner = manager(show_rc=124)
    with pytest.raises(watchdog.WatchdogError, match="timed out") as error:
        watchdog.finish_rollback(runner, pending)
    cause = error.value.__cause__
    assert isinstance(cause, TimeoutError) and cause.errno == errno.ETIMEDOUT
    assert [row.cmd[2] for row in runner.history] == ["show"]
    assert watchdog.current() == pending
    assert list(state.iterdir()) == [state / "pending.json"]


def test_expired_wait_uses_only_the_remaining_grace(state: Path, clock: Clock) -> None:
    pending = put_marker(state)
    ticket = watchdog.ticket_for(pending)
    clock.now = DEADLINE + 20
    assert wait(ticket, clock)[0] is Status.FAIL
    assert clock.now == DEADLINE + 30
    clock.now = DEADLINE + 40
    assert wait(ticket, clock)[0] is Status.FAIL
    assert clock.now == DEADLINE + 40
    assert watchdog.current() == pending


def test_wait_interrupt_propagates_without_mutating_marker(state: Path, clock: Clock) -> None:
    pending = put_marker(state)
    ticket = watchdog.ticket_for(pending)

    def interrupt(_: float) -> None:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        watchdog.wait_for_outcome(ticket, clock=clock.monotonic, sleep=interrupt)
    assert watchdog.current() == pending
    assert list(state.iterdir()) == [state / "pending.json"]
