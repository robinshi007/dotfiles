"""CLI contract for explicit fresh application service enrollment."""

import json
import os
from pathlib import Path
from unittest.mock import Mock

import pytest
from conftest import FakeExec

from lhm import cli
from lhm.core.confirm import BYPASS_ENV
from lhm.core.runner import Runner
from lhm.modules import app_enroll, app_service

UNIT = "myapp.service"
APPLY = ["apply", "app-service", UNIT]


@pytest.fixture(autouse=True)
def use_fake_runner(fake_exec: FakeExec, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "Runner", lambda **kwargs: Runner(exec_fn=fake_exec, **kwargs))


@pytest.fixture
def unit_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(cli, "is_root", lambda: True)
    monkeypatch.setattr(app_enroll, "is_root", lambda: True)
    monkeypatch.setattr(app_service, "_open_system_dir", lambda: os.open(tmp_path, os.O_DIRECTORY))
    return tmp_path


@pytest.mark.parametrize("args", [["apply", "all"], ["query", "app-service", UNIT]])
def test_enroll_is_available_only_on_explicit_app_service_apply(
    args: list[str], fake_exec: FakeExec
) -> None:
    with pytest.raises(SystemExit) as error:
        cli.main([*args, "--enroll", "--dry-run"])
    assert error.value.code == cli.EXIT_USAGE
    assert fake_exec.calls == []


@pytest.mark.parametrize("flag", ["--e", "--en", "--enr", "--enro", "--enrol"])
def test_enroll_requires_an_exact_flag(
    flag: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    runner = Mock(side_effect=AssertionError("runner constructed before rejecting flag"))
    confirm = Mock(side_effect=AssertionError("confirmation before rejecting flag"))
    monkeypatch.setattr(cli, "Runner", runner)
    monkeypatch.setattr(app_enroll, "confirm_once", confirm)

    with pytest.raises(SystemExit) as error:
        cli.main([*APPLY, flag])
    assert error.value.code == cli.EXIT_USAGE
    assert f"unrecognized arguments: {flag}" in capsys.readouterr().err
    runner.assert_not_called()
    confirm.assert_not_called()


def test_enroll_dry_run_plans_without_root_or_commands(
    fake_exec: FakeExec, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    root_check = Mock(side_effect=AssertionError("root check in dry-run"))
    open_system_dir = Mock(side_effect=AssertionError("host preflight in dry-run"))
    monkeypatch.setattr(cli, "is_root", root_check)
    monkeypatch.setattr(app_enroll, "is_root", root_check)
    monkeypatch.setattr(app_service, "_open_system_dir", open_system_dir)
    prompt = Mock(side_effect=AssertionError("prompt in dry-run"))
    monkeypatch.setattr("builtins.input", prompt)

    assert cli.main([*APPLY, "--enroll", "--dry-run", "--json"]) == cli.EXIT_OK
    output = capsys.readouterr()
    (step,) = json.loads(output.out)
    assert step["status"] == "PLANNED"
    assert UNIT in step["detail"]
    assert "enroll" in step["detail"].casefold()
    assert "dry-run" in output.err
    assert fake_exec.calls == []
    root_check.assert_not_called()
    open_system_dir.assert_not_called()
    prompt.assert_not_called()


@pytest.mark.parametrize("unit", ["myapp", "sshd.service", "myapp@foo.service", "../myapp.service"])
def test_enroll_rejects_unsafe_unit_in_dry_run(
    unit: str, fake_exec: FakeExec, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["apply", "app-service", unit, "--enroll", "--dry-run", "--json"]) == (
        cli.EXIT_FAIL
    )
    (step,) = json.loads(capsys.readouterr().out)
    assert step["status"] == "FAIL"
    assert fake_exec.calls == []


def test_live_enroll_requires_effective_root(
    fake_exec: FakeExec, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "is_root", lambda: False)
    assert cli.main([*APPLY, "--enroll"]) == cli.EXIT_FAIL
    assert "requires root" in capsys.readouterr().err
    assert fake_exec.calls == []


def test_enroll_refuses_existing_unit_before_confirmation(
    unit_dir: Path,
    fake_exec: FakeExec,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    existing = unit_dir / UNIT
    existing.touch()
    prompt = Mock(side_effect=AssertionError("confirmation before fresh preflight"))
    monkeypatch.setattr(app_enroll, "confirm_once", prompt)

    assert cli.main([*APPLY, "--enroll", "--json"]) == cli.EXIT_FAIL
    (step,) = json.loads(capsys.readouterr().out)
    assert step["status"] == "FAIL"
    assert "already exists" in step["detail"]
    assert list(unit_dir.iterdir()) == [existing]
    assert fake_exec.calls == []
    prompt.assert_not_called()


@pytest.mark.parametrize("interactive", [False, True])
def test_enroll_cannot_bypass_approval(
    interactive: bool,
    unit_dir: Path,
    fake_exec: FakeExec,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    preflight = Mock(return_value=object())
    monkeypatch.setattr(app_enroll, "_preflight", preflight)
    monkeypatch.setenv(BYPASS_ENV, "1")
    monkeypatch.setattr("sys.stdin.isatty", lambda: interactive)
    prompt = Mock(return_value="n")
    monkeypatch.setattr("builtins.input", prompt)

    assert cli.main([*APPLY, "--enroll", "--json"]) == cli.EXIT_ABORT
    output = capsys.readouterr()
    (step,) = json.loads(output.out)
    assert step["status"] == "ABORTED"
    if interactive:
        assert "exclusive maintenance window" in output.err
        prompt.assert_called_once()
    else:
        assert "stdin is not a TTY" in output.err
        prompt.assert_not_called()
    preflight.assert_called_once()
    assert list(unit_dir.iterdir()) == []
    assert fake_exec.calls == []
