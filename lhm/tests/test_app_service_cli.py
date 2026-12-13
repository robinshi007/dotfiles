"""CLI contract for explicit application service hardening."""

import json
from pathlib import Path
from unittest.mock import Mock

import pytest
from conftest import FakeExec
from test_app_service import CONTENT, UNIT, Host

from lhm import cli, cli_parser, cli_query
from lhm.core.confirm import BYPASS_ENV, confirm_once
from lhm.core.runner import Runner
from lhm.modules import MODULES, app_service, resolve, sandbox


@pytest.fixture(autouse=True)
def use_fake_runner(fake_exec: FakeExec, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "Runner", lambda **kwargs: Runner(exec_fn=fake_exec, **kwargs))


@pytest.fixture
def live_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Host:
    host = Host(tmp_path, monkeypatch)
    monkeypatch.setattr(cli, "is_root", lambda: True)
    monkeypatch.setattr(cli, "Runner", lambda **_kwargs: host.runner)
    return host


@pytest.mark.parametrize("command", ["query", "apply"])
def test_app_service_requires_one_explicit_unit(command: str) -> None:
    parser = cli_parser.build_parser()
    prefix = [command, "app-service"]
    for units in ([], ["myapp.service", "other.service"]):
        with pytest.raises(SystemExit) as error:
            parser.parse_args([*prefix, *units])
        assert error.value.code == cli.EXIT_USAGE


@pytest.mark.parametrize("args", [["apply"], ["apply", "app-service"]])
def test_apply_app_service_help_describes_verification(
    args: list[str], fake_exec: FakeExec, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as error:
        cli.main([*args, "--help"])
    assert error.value.code == cli.EXIT_OK
    help_text = " ".join(capsys.readouterr().out.split())
    assert "verify an already-managed application service" in help_text
    assert "harden one application service" not in help_text
    assert fake_exec.calls == []


@pytest.mark.parametrize(
    "options",
    [[], ["--user", "myapp", "--group", "myapp", "--state-directory", "myapp"]],
)
def test_apply_app_service_dry_run_json_is_unprivileged(
    options: list[str],
    fake_exec: FakeExec,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(cli, "is_root", lambda: False)
    args = ["apply", "app-service", "myapp.service", "--dry-run", "--json", *options]
    assert cli.main(args) == cli.EXIT_OK
    output = capsys.readouterr()
    (step,) = json.loads(output.out)
    assert step["status"] == "PLANNED"
    assert "user/group myapp, /var/lib/myapp (0750), UMask=0027" in step["detail"]
    assert "no online installation or migration" in step["detail"]
    assert "dry-run" in output.err
    assert fake_exec.calls == []


def test_live_apply_app_service_requires_effective_root(
    fake_exec: FakeExec,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(cli, "is_root", lambda: False)
    assert cli.main(["apply", "app-service", "myapp.service"]) == cli.EXIT_FAIL
    assert "requires root" in capsys.readouterr().err
    assert fake_exec.calls == []


@pytest.mark.parametrize("flag", ["--user", "--group", "--state-directory"])
def test_apply_app_service_rejects_mismatched_identity(
    flag: str, fake_exec: FakeExec, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as error:
        cli.main(["apply", "app-service", "myapp.service", flag, "other", "--dry-run"])
    assert error.value.code == cli.EXIT_USAGE
    assert f"{flag} must match" in capsys.readouterr().err
    assert fake_exec.calls == []


@pytest.mark.parametrize("unit", ["myapp", "ssh.service", "myapp@foo.service", "../myapp.service"])
def test_apply_app_service_refuses_unsafe_unit_even_in_dry_run(
    unit: str, fake_exec: FakeExec, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["apply", "app-service", unit, "--dry-run", "--json"]) == cli.EXIT_FAIL
    (step,) = json.loads(capsys.readouterr().out)
    assert step["status"] == "FAIL"
    assert fake_exec.calls == []


def test_query_app_service_reports_unit_state_not_health(
    fake_exec: FakeExec, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "is_root", lambda: False)
    probe = Mock(side_effect=AssertionError("query must never call the HTTP probe"))
    monkeypatch.setattr(app_service.app_health, "probe", probe)
    properties: dict[str, str] = dict.fromkeys(app_service._FIELDS, "")
    properties.update(
        Id="myapp.service",
        Names="myapp.service",
        FragmentPath="/etc/systemd/system/myapp.service",
        LoadState="loaded",
        ActiveState="active",
        MainPID="123",
        User="myapp",
        Group="myapp",
        StateDirectory="myapp",
        UMask="0027",
    )
    response = "\n".join(f"{key}={value}" for key, value in properties.items())
    fake_exec.responses.append(
        ("/usr/bin/systemctl --system --no-ask-password show", 0, response, "")
    )
    args = ["query", "app-service", "myapp.service", "--json"]
    assert cli.main(args) == cli.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert (payload["unit"], payload["status"], payload["health"], payload["ActiveState"]) == (
        "myapp.service",
        "observed",
        "not_checked",
        "active",
    )
    assert len(fake_exec.calls) == 1
    assert fake_exec.calls[0][-2:] == ["--", "myapp.service"]
    fake_exec.calls.clear()

    assert cli.main([*args, "--dry-run"]) == cli.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "unknown"
    assert payload["health"] == "not_checked"
    assert "ActiveState" not in payload
    assert fake_exec.calls == []
    probe.assert_not_called()


@pytest.mark.parametrize("deployment", ["new", "unmanaged", "root-process"])
def test_live_apply_app_service_refuses_unsupported_transitions_without_changes(
    deployment: str, live_host: Host, capsys: pytest.CaptureFixture[str]
) -> None:
    if deployment == "unmanaged":
        live_host.dropin_dir.mkdir(mode=0o755)
        live_host.dropin.write_bytes(CONTENT)
        live_host.dropin.chmod(0o644)
    elif deployment == "root-process":
        live_host.existing_deployment()
        live_host.kernel_uid = 0
    disk_before = live_host.disk()
    paths_before = set(live_host.root.rglob("*"))

    assert cli.main(["apply", "app-service", UNIT, "--json"]) == cli.EXIT_FAIL
    (step,) = json.loads(capsys.readouterr().out)
    assert step["status"] == "FAIL"
    assert "online migration is unsupported" in step["detail"]
    assert "does not bootstrap or adopt" in step["detail"]
    assert live_host.disk() == disk_before
    assert set(live_host.root.rglob("*")) == paths_before
    assert not live_host.runner.history
    live_host.confirm.assert_not_called()
    live_host.probe.assert_not_called()
    live_host.provision.assert_not_called()


def test_live_apply_app_service_prompts_once_and_reports_refusal_as_json(
    live_host: Host,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    live_host.existing_deployment()
    before = live_host.disk()
    monkeypatch.setenv(BYPASS_ENV, "1")
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    reply = Mock(return_value="n")
    monkeypatch.setattr("builtins.input", reply)
    confirm = Mock(wraps=confirm_once)
    monkeypatch.setattr(app_service, "confirm_once", confirm)

    assert cli.main(["apply", "app-service", UNIT, "--json"]) == cli.EXIT_ABORT
    output = capsys.readouterr()
    (step,) = json.loads(output.out)
    assert step["status"] == "ABORTED"
    assert f"Application service: {UNIT}" in output.err
    assert "Verify existing settings, current process and local health; no restart." in output.err
    confirm.assert_called_once()
    reply.assert_called_once()
    assert confirm.call_args.kwargs == {"allow_bypass": False}
    assert live_host.disk() == before
    assert len(live_host.runner.history) == 1
    live_host.probe.assert_not_called()


def test_app_service_is_not_implicit_in_all_or_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    assert isinstance(resolve("app-service"), app_service.AppServiceModule)
    assert all(module.name != "app-service" for module in MODULES)
    query_all = Mock(return_value=cli.EXIT_OK)
    monkeypatch.setattr(cli_query, "_query_all", query_all)
    assert cli.main(["query", "all", "--dry-run", "--json"]) == cli.EXIT_OK
    assert "app-service" not in query_all.call_args.args[1]
    assert "app-service" not in cli.APPLY_ALL_ORDER
    assert set(sandbox.WHITELIST) == {"nginx", "fail2ban"}
