"""Offline lifecycle with real journal I/O and an in-memory Docker firewall."""

import errno
import os
import stat
import sys
from contextlib import nullcontext
from dataclasses import dataclass, replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from lhm import cli
from lhm.core.runner import Runner
from lhm.modules import docker_live, docker_restrict, firewall
from lhm.modules import docker_persistent as dp
from lhm.modules import docker_transaction as tx
from lhm.modules.docker_policy import Rule

RULE = Rule("eth0", "192.0.2.3", 8443, "tcp", ("198.51.100.7/32",))
BEFORE = docker_live.Snapshot(
    "eth0",
    "192.0.2.3",
    RULE.source_cidrs[0],
    "172.17.0.2",
    8443,
    443,
    (":DOCKER-USER - [0:0]", "-A DOCKER-USER -j RETURN"),
    endpoint=("a" * 64,),
)
FLAG = "--confirm-persistent"
INSTALL = ["docker-policy", "install", "policy.json", FLAG]
RECOVER = ["docker-policy", "recover", FLAG]
REMOVE = ["docker-policy", "remove", FLAG]
STATUS = ["docker-policy", "status"]


@dataclass
class Host:
    file: Path
    live: docker_live.Snapshot = BEFORE
    failure: str = ""
    writes: int = 0
    tests: int = 0

    def restore(
        self, runner: Runner, script: bytes, *, test: bool, pass_fds: tuple[int, ...] = ()
    ) -> None:
        if test:
            self.tests += 1
            if self.failure == "test":
                raise OSError
            if self.failure == "race":
                self.live = replace(BEFORE, links=(99,))
            return
        assert pass_fds == (17, 18)
        state = dp.read_state()
        assert state is not None
        self.writes += 1
        if self.failure == "no-commit":
            raise TimeoutError
        rules = tx._render(state.chain, BEFORE)
        removing = state.phase == "removing"
        assert script == rules.script(removing)
        if removing:
            lines = rules.baseline(self.live.filter_rules)
        else:
            assert state.phase == "pending"
            lines = (
                BEFORE.filter_rules[0],
                f":{state.chain} - [0:0]",
                f"-A {rules.jump}",
                BEFORE.filter_rules[1],
                f"-A {rules.allow}",
                f"-A {rules.drop}",
            )
        if self.failure == "unrelated":
            lines = (*lines, "-A OTHER -j RETURN")
        self.live = replace(self.live, filter_rules=lines)
        if self.failure == "timeout":
            raise TimeoutError


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Host:
    (tmp_path / "var").mkdir(mode=0o755)
    (tmp_path / "var/lib").mkdir(mode=0o755)
    host = Host(tmp_path / "var/lib/lhm/docker-policy/state.json")
    monkeypatch.setattr(dp, "_ROOT", tmp_path)
    monkeypatch.setattr(dp, "_OWNER", os.geteuid())
    monkeypatch.setattr(os, "getuid", lambda: 0)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(docker_restrict, "_local_console", lambda: True)
    monkeypatch.setattr(docker_restrict, "_trusted_runtime", lambda: True)
    monkeypatch.setattr(docker_restrict, "_host", lambda runner: True)
    monkeypatch.setattr(docker_restrict, "_rule", lambda path: RULE)
    monkeypatch.setattr(docker_restrict, "authorize", lambda: True)
    monkeypatch.setattr(docker_restrict, "_active_install", lambda: nullcontext(17))
    monkeypatch.setattr(dp, "locked_target", lambda target: nullcontext(18))
    monkeypatch.setattr(docker_live, "observe", lambda runner, rule: host.live)
    monkeypatch.setattr(docker_live, "read_filter", lambda runner: host.live.filter_rules)
    monkeypatch.setattr(tx, "_restore", host.restore)
    return host


@pytest.mark.parametrize(
    "args",
    [
        INSTALL[:-1],
        INSTALL + [FLAG],
        RECOVER[:-1],
        REMOVE[:-1],
        STATUS + [FLAG],
        REMOVE[:-1] + ["--confirm-p"],
        ["--dry-run", *INSTALL],
        ["--json", *RECOVER],
    ],
)
def test_usage(args: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dp, "run", lambda *args: pytest.fail("dispatch"))
    with pytest.raises(SystemExit) as exc:
        cli.main(args)
    assert exc.value.code == cli.EXIT_USAGE


def test_lifecycle(host: Host) -> None:
    assert cli.main(STATUS) == cli.EXIT_OK and not host.file.parent.exists()
    assert cli.main(INSTALL) == cli.EXIT_OK
    state = dp.read_state()
    assert state and state.phase == "active" and state.container_id == "a" * 64
    assert stat.S_IMODE(host.file.stat().st_mode) == 0o600
    assert stat.S_IMODE(host.file.parent.stat().st_mode) == 0o700
    with pytest.raises(PermissionError):
        firewall.require_no_docker_policy()
    assert cli.main(INSTALL) == cli.EXIT_FAIL
    assert cli.main(STATUS) == cli.EXIT_OK
    assert cli.main(RECOVER) == cli.EXIT_OK
    assert host.tests == host.writes == 1
    host.live = BEFORE
    assert cli.main(STATUS) == cli.EXIT_FAIL
    assert cli.main(REMOVE) == cli.EXIT_FAIL
    assert cli.main(RECOVER) == cli.EXIT_OK
    assert dp.read_state() == state
    assert cli.main(REMOVE) == cli.EXIT_OK
    assert host.live == BEFORE and not host.file.exists()
    assert host.tests == host.writes == 3


@pytest.mark.parametrize("failure", ["test", "race", "unrelated"])
def test_install_failure(host: Host, failure: str) -> None:
    host.failure = failure
    assert cli.main(INSTALL) == cli.EXIT_FAIL
    if failure in ("test", "race"):
        assert not host.file.exists() and host.writes == 0
    else:
        state = dp.read_state()
        assert state and state.phase == "pending"
        assert cli.main(RECOVER) == cli.EXIT_FAIL
        assert host.writes == 1


def test_remove_failure(host: Host) -> None:
    assert cli.main(INSTALL) == cli.EXIT_OK
    host.failure = "unrelated"
    assert cli.main(REMOVE) == cli.EXIT_FAIL
    state = dp.read_state()
    assert state and state.phase == "removing"
    assert cli.main(RECOVER) == cli.EXIT_FAIL
    assert host.writes == 2


def test_timeout_committed_once(host: Host) -> None:
    host.failure = "timeout"
    assert cli.main(INSTALL) == cli.EXIT_OK
    assert cli.main(STATUS) == cli.EXIT_OK
    assert cli.main(REMOVE) == cli.EXIT_OK
    assert not host.file.exists() and host.writes == 2


def test_timeout_unchanged(host: Host) -> None:
    host.failure = "no-commit"
    assert cli.main(INSTALL) == cli.EXIT_FAIL
    assert not host.file.exists() and host.writes == 1
    host.failure = ""
    assert cli.main(INSTALL) == cli.EXIT_OK
    previous = dp.read_state()
    host.failure = "no-commit"
    assert cli.main(REMOVE) == cli.EXIT_FAIL
    assert dp.read_state() == previous and host.writes == 3


@pytest.mark.parametrize("failure", ["nat", "endpoint", "console", "journal-sync"])
def test_precommit_failure_restores_previous(
    host: Host, failure: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert cli.main(INSTALL) == cli.EXIT_OK
    previous = dp.read_state()
    host.live = BEFORE
    save = dp._save

    def changed(state: dp.State | None) -> None:
        save(state)
        if state and state.phase == "pending":
            if failure == "journal-sync":
                raise OSError
            if failure == "console":
                monkeypatch.setattr(docker_restrict, "_local_console", lambda: False)
            elif failure == "nat":
                host.live = replace(BEFORE, nat_rules=("changed",))
            else:
                host.live = replace(BEFORE, endpoint=("b" * 64,))

    monkeypatch.setattr(dp, "_save", changed)
    assert cli.main(RECOVER) == cli.EXIT_FAIL
    assert dp.read_state() == previous and host.writes == 1


@pytest.mark.parametrize("phase", ["pending", "removing"])
def test_interrupted_absent_cleanup(
    host: Host, phase: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert cli.main(INSTALL) == cli.EXIT_OK
    state = dp.read_state()
    assert state
    dp._save(replace(state, phase=phase))
    host.live = replace(BEFORE, endpoint=("b" * 64,))
    assert cli.main(REMOVE) == cli.EXIT_FAIL
    host.live = BEFORE
    assert cli.main(RECOVER) == cli.EXIT_FAIL
    monkeypatch.setattr(docker_restrict, "authorize", lambda: False)
    assert cli.main(REMOVE) == cli.EXIT_ABORT and host.file.exists()
    monkeypatch.setattr(docker_restrict, "authorize", lambda: True)
    assert cli.main(REMOVE) == cli.EXIT_OK
    assert not host.file.exists() and host.tests == host.writes == 1


@pytest.mark.parametrize("remove", [False, True])
def test_transient_identity_drift_no_second_observation(
    host: Host, remove: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    if remove:
        assert cli.main(INSTALL) == cli.EXIT_OK
    observations = 0

    def observe(runner: Runner, rule: Rule) -> docker_live.Snapshot:
        nonlocal observations
        if host.writes == 1 + int(remove):
            observations += 1
            if observations == 1:
                raise docker_live.DockerLiveError("endpoint identity changed")
        return host.live

    monkeypatch.setattr(docker_live, "observe", observe)
    assert cli.main(REMOVE if remove else INSTALL) == cli.EXIT_FAIL
    state = dp.read_state()
    assert state and state.phase == ("removing" if remove else "pending")
    assert observations == 1 and host.writes == 1 + int(remove)


@pytest.mark.parametrize("remove", [False, True])
@pytest.mark.parametrize("error", [errno.EIO, errno.EINTR])
def test_final_directory_fsync(
    host: Host, remove: bool, error: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    if remove:
        assert cli.main(INSTALL) == cli.EXIT_OK
    sync = os.fsync
    attempts = 0

    def fail_once(fd: int) -> None:
        nonlocal attempts
        if host.writes == 1 + int(remove) and stat.S_ISDIR(os.fstat(fd).st_mode):
            attempts += 1
            if attempts == 1:
                raise OSError(error, "interrupted sync")
        sync(fd)

    monkeypatch.setattr(os, "fsync", fail_once)
    result = cli.main(REMOVE if remove else INSTALL)
    assert attempts == 2 and host.writes == 1 + int(remove)
    if error == errno.EINTR:
        assert result == cli.EXIT_OK and host.file.exists() != remove
    else:
        assert result == cli.EXIT_FAIL
        state = dp.read_state()
        assert state and state.phase == ("removing" if remove else "pending")


def test_unlink_sync_failure_restores_without_live_probe(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert cli.main(INSTALL) == cli.EXIT_OK
    sync = os.fsync

    def fail_unlinked(fd: int) -> None:
        if not host.file.exists() and stat.S_ISDIR(os.fstat(fd).st_mode):
            monkeypatch.setattr(docker_live, "observe", lambda *args: pytest.fail("live probe"))
            raise OSError(errno.EIO, "unlink sync failed")
        sync(fd)

    monkeypatch.setattr(os, "fsync", fail_unlinked)
    assert cli.main(REMOVE) == cli.EXIT_FAIL
    state = dp.read_state()
    assert state and state.phase == "removing"
    assert host.writes == 2


@pytest.mark.parametrize("remove", [False, True])
def test_persistent_sync_error_retains_interruption(
    host: Host, remove: bool, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    if remove:
        assert cli.main(INSTALL) == cli.EXIT_OK
    sync = os.fsync

    def fail_after_commit(fd: int) -> None:
        if host.writes == 1 + int(remove) and stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError
        sync(fd)

    monkeypatch.setattr(os, "fsync", fail_after_commit)
    assert cli.main(REMOVE if remove else INSTALL) == cli.EXIT_FAIL
    state = dp.read_state()
    assert state and state.phase == ("removing" if remove else "pending")
    assert host.writes == 1 + int(remove)
    message = capsys.readouterr().err
    assert "manual intervention required" in message and "Do not retry blindly" in message


def test_timeout_with_surviving_writer(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    host.failure = "no-commit"
    monkeypatch.setattr(tx, "_dedicated", Mock(side_effect=tx.DockerTransactionError()))
    assert cli.main(INSTALL) == cli.EXIT_FAIL
    state = dp.read_state()
    assert state and state.phase == "pending" and host.writes == 1


def test_writer_inherits_locks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tx, "_check_backend", lambda: None)
    writer = tmp_path / "writer"
    with (tmp_path / "install").open("w") as install, (tmp_path / "firewall").open("w") as fw:
        fds = (install.fileno(), fw.fileno())
        writer.write_text(
            f"#!{sys.executable}\nimport os\n"
            f"assert os.fstat({fds[0]}).st_ino == {os.fstat(fds[0]).st_ino}\n"
            f"assert os.fstat({fds[1]}).st_ino == {os.fstat(fds[1]).st_ino}\n"
        )
        writer.chmod(0o700)
        monkeypatch.setattr(tx, "_RESTORE", writer)
        tx._restore(Runner(), b"offline", test=False, pass_fds=fds)


@pytest.mark.parametrize("change", ["container", "target", "port", "partial", "foreign"])
def test_drift(host: Host, change: str) -> None:
    assert cli.main(INSTALL) == cli.EXIT_OK
    lines = host.live.filter_rules
    host.live = {
        "container": replace(BEFORE, endpoint=("a" * 63 + "b",)),
        "target": replace(BEFORE, container_ip="172.17.0.3"),
        "port": replace(BEFORE, container_port=444),
        "partial": replace(BEFORE, filter_rules=lines[:-1]),
        "foreign": replace(BEFORE, filter_rules=(*lines, lines[-1])),
    }[change]
    assert cli.main(RECOVER) == cli.main(REMOVE) == cli.EXIT_FAIL
    assert host.file.exists() and host.tests == host.writes == 1


@pytest.mark.parametrize(
    "damage",
    [
        "mode",
        "parent",
        "link",
        "symlink",
        "owner",
        "duplicate",
        "chain",
        "extra",
        "truncated",
    ],
)
def test_untrusted_state(host: Host, damage: str, monkeypatch: pytest.MonkeyPatch) -> None:
    assert cli.main(INSTALL) == cli.EXIT_OK
    file = host.file
    if damage == "mode":
        file.chmod(0o640)
    elif damage == "parent":
        file.parent.chmod(0o755)
    elif damage == "link":
        file.with_suffix(".link").hardlink_to(file)
    elif damage == "symlink":
        directory = file.parent.rename(file.parent.with_name("moved"))
        file.parent.symlink_to(directory)
    elif damage == "owner":
        monkeypatch.setattr(dp, "_OWNER", -1)
    else:
        data = file.read_bytes()
        file.write_bytes(
            {
                "duplicate": b'{"version":1,' + data[1:],
                "chain": data.replace(b"LHM-", b"BAD-"),
                "extra": b'{"other":0,' + data[1:],
                "truncated": data[:-1],
            }[damage]
        )
    with pytest.raises(PermissionError):
        firewall.require_no_docker_policy()
    assert cli.main(STATUS) == cli.main(RECOVER) == cli.main(REMOVE) == cli.EXIT_FAIL
    assert host.tests == host.writes == 1


def test_failed_journal_fsync(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    (host.file.parent.parent).mkdir(mode=0o700)
    host.file.parent.mkdir(mode=0o700)
    monkeypatch.setattr(os, "fsync", Mock(side_effect=OSError()))
    assert cli.main(INSTALL) == cli.EXIT_FAIL
    assert not list(host.file.parent.iterdir())
    assert host.tests == 1 and host.writes == 0


def test_authorization_and_locked_reread(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LHM_CONFIRM_BYPASS", "1")
    monkeypatch.setattr(docker_restrict, "authorize", lambda: False)
    assert cli.main(INSTALL) == cli.EXIT_ABORT
    assert not host.file.exists()
    monkeypatch.setattr(docker_restrict, "authorize", lambda: True)
    lock = Mock(return_value=nullcontext(18))
    monkeypatch.setattr(dp, "locked_target", lock)
    monkeypatch.setattr(dp, "read_state", Mock(side_effect=[None, ValueError()]))
    assert cli.main(INSTALL) == cli.EXIT_FAIL
    lock.assert_called_once_with(firewall.UFW_LOCK_TARGET)
    assert host.tests == host.writes == 0
