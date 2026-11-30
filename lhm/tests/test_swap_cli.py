import json
from unittest.mock import Mock

import pytest
from conftest import FakeExec

from lhm import cli
from lhm.core.report import Status, StepResult
from lhm.core.runner import Runner
from lhm.modules import swap


@pytest.mark.parametrize(
    ("flags", "root", "status", "exit_code"),
    [
        (["--dry-run"], False, Status.PLANNED, cli.EXIT_OK),
        (["--dry-run"], False, Status.SKIPPED, cli.EXIT_OK),
        ([], True, Status.ABORTED, cli.EXIT_ABORT),
        ([], True, Status.FAIL, cli.EXIT_FAIL),
        ([], False, None, cli.EXIT_FAIL),
    ],
)
def test_apply_swap_dispatch(
    flags: list[str],
    root: bool,
    status: Status | None,
    exit_code: int,
    fake_exec: FakeExec,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    args = ["apply", "swap", "--json", *flags]

    def stub_apply(runner: Runner) -> list[StepResult]:
        assert runner.dry_run == bool(flags)
        assert status is not None
        if status is Status.PLANNED:
            print("Plan: apply swap")
        return [StepResult("swap", status, "stub result")]

    apply = Mock(side_effect=stub_apply)
    monkeypatch.setattr(swap, "apply", apply)
    runner = Runner(dry_run=bool(flags), exec_fn=fake_exec)
    runner_factory = Mock(return_value=runner)
    monkeypatch.setattr(cli, "Runner", runner_factory)
    monkeypatch.setattr(cli, "is_root", lambda: root)

    assert cli.main(args) == exit_code
    runner_factory.assert_called_once_with(dry_run=bool(flags), verbose=False)
    captured = capsys.readouterr()
    if status is None:
        apply.assert_not_called()
        assert "apply requires root" in captured.err
    else:
        apply.assert_called_once_with(runner)
        assert json.loads(captured.out) == [
            {"name": "swap", "status": status.value, "detail": "stub result"}
        ]
        assert ("Plan: apply swap" in captured.err) == (status is Status.PLANNED)
    assert fake_exec.calls == []


def test_apply_all_does_not_dispatch_swap(
    fake_exec: FakeExec, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert cli.resolve("swap") is not None
    apply = Mock(return_value=[StepResult("stub", Status.PLANNED, "stub result")])
    resolve = Mock(return_value=Mock(apply=apply))
    monkeypatch.setattr(cli, "resolve", resolve)
    runner = Runner(dry_run=True, exec_fn=fake_exec)
    monkeypatch.setattr(cli, "Runner", lambda **_kwargs: runner)

    args = ["apply", "all", "--dry-run", "--webhook", "https://example.test", "--target", "/backup"]
    assert cli.main(args) == cli.EXIT_OK
    invoked = [call.args[0] for call in resolve.call_args_list]
    assert invoked
    assert "swap" not in invoked
    assert fake_exec.calls == []
