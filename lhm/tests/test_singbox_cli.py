"""Exercise sing-box lifecycle parsing and dispatch without host operations."""

import json
from pathlib import Path

import pytest

from lhm import cli
from lhm.core.mutations import mutations_allowed
from lhm.core.report import Status, StepResult
from lhm.core.runner import Runner
from lhm.core.singbox_reality import RealitySettings

DOMAIN_FLAGS = ["--vless-domain", "vless.example.org", "--trojan-domain", "trojan.example.org"]
SERVICE_PROFILE = ["install", "sing-box", "--type", "service", *DOMAIN_FLAGS]
REALITY_FLAGS = [
    "--reality-endpoint",
    "proxy.example.org:8443",
    "--reality-server-name",
    "target.example.net",
    "--reality-handshake-target",
    "target.example.net:443",
]
ADD_REALITY = ["configure", "sing-box", "--add-reality", *REALITY_FLAGS]


@pytest.mark.parametrize(
    "argv",
    [
        ["install", "singbox"],
        ["update", "sing"],
        ["uninstall", "singbox"],
        ["inst", "sing-box"],
        ["--dry", "install", "sing-box"],
        ["install", "sing-box", "--dry"],
        ["install", "sing-box", "--typ", "client"],
        ["install", "sing-box", "--type", "cli"],
        ["install", "sing-box", "--type", "service", "--conf", "config.json"],
        ["install", "sing-box", "--config", "config.json"],
        ["install", "sing-box", "--type", "client", "--config", "config.json"],
        ["install", "sing-box", "--type", "service", "--domain", "proxy.example.org"],
        ["install", "sing-box", *DOMAIN_FLAGS],
        ["install", "sing-box", "--type", "client", *DOMAIN_FLAGS],
        ["install", "sing-box", "--type", "service", "--vless-domain", "vless.example.org"],
        ["install", "sing-box", "--type", "service", "--trojan-domain", "trojan.example.org"],
        ["install", "sing-box", "--type", "service", *DOMAIN_FLAGS, "--config", "config.json"],
        [
            "install",
            "sing-box",
            "--type",
            "service",
            "--vless-domain",
            "proxy.example.org",
            "--trojan-domain",
            "PROXY.example.org",
        ],
        [
            "install",
            "sing-box",
            "--type",
            "service",
            "--vless-domain",
            "*.example.org",
            "--trojan-domain",
            "trojan.example.org",
        ],
        ["install", "sing-box", "--type", "service", "--vless-dom", "proxy.example.org"],
        ["install", "sing-box", "--yes"],
        ["install", "sing-box", "--rollback"],
        ["update", "sing-box", "--config", "config.json"],
        ["uninstall", "sing-box", "--config", "config.json"],
        ["uninstall", "sing-box", "--rollback"],
        ["update", "sing-box", "--type", "service", *DOMAIN_FLAGS],
        ["uninstall", "sing-box", "--type", "service", *DOMAIN_FLAGS],
        ["apply", "caddy", *DOMAIN_FLAGS],
        ["apply", "sing-box"],
        [*SERVICE_PROFILE, *REALITY_FLAGS],
        [*SERVICE_PROFILE, "--with-reality"],
        [*SERVICE_PROFILE, "--with-reality", *REALITY_FLAGS[:-2]],
        ["install", "sing-box", "--type", "service", "--with-reality", *REALITY_FLAGS],
        ["install", "sing-box", "--type", "client", "--with-reality", *REALITY_FLAGS],
        [
            "install",
            "sing-box",
            "--type",
            "service",
            "--config",
            "/config.json",
            "--with-reality",
            *REALITY_FLAGS,
        ],
        [*SERVICE_PROFILE, "--with-real", *REALITY_FLAGS],
        [*SERVICE_PROFILE, "--add-reality", *REALITY_FLAGS],
        ["configure", "singbox", "--add-reality", *REALITY_FLAGS],
        ["configure", "sing-box"],
        ["configure", "sing-box", *REALITY_FLAGS],
        ["configure", "sing-box", "--add-reality", *REALITY_FLAGS[:-2]],
        ["configure", "sing-box", "--with-reality", *REALITY_FLAGS],
        ["configure", "sing-box", "--add-real", *REALITY_FLAGS],
        ["configure", "sing-box", "--add-reality", "--reality-end", *REALITY_FLAGS[1:]],
        [*ADD_REALITY[:4], "proxy.example.org:443", *REALITY_FLAGS[2:]],
        [*ADD_REALITY[:4], "[::1]:8443", *REALITY_FLAGS[2:]],
        [*ADD_REALITY[:-3], "single-label", *REALITY_FLAGS[-2:]],
        [*ADD_REALITY[:-1], "192.0.2.1:443"],
        [*ADD_REALITY[:-1], "target.example.net:8443"],
        [*ADD_REALITY, "--type", "service"],
        [*ADD_REALITY, "--config", "/config.json"],
        [*ADD_REALITY, *DOMAIN_FLAGS],
        [*ADD_REALITY, "--version", "1.14.5"],
        [*ADD_REALITY, "--rollback"],
        ["update", "sing-box", "--add-reality", *REALITY_FLAGS],
        ["uninstall", "sing-box", *REALITY_FLAGS],
    ],
)
def test_invalid_usage_never_constructs_runner(
    argv: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def unexpected(**_kwargs: object) -> Runner:
        pytest.fail("invalid arguments reached runner construction")

    monkeypatch.setattr(cli, "Runner", unexpected)
    with pytest.raises(SystemExit) as error:
        cli.main(argv)
    assert error.value.code == cli.EXIT_USAGE


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["--dry-run", "install", "sing-box"], ("install", None, None, None)),
        (
            ["install", "sing-box", "--type", "service", "--config", "config.json", "--dry-run"],
            ("install", "service", Path("config.json"), None),
        ),
        (
            ["install", "sing-box", "--type", "service", *DOMAIN_FLAGS, "--dry-run"],
            ("install", "service", None, ("vless.example.org", "trojan.example.org")),
        ),
        (["update", "sing-box", "--dry-run"], ("update", None, None, None)),
        (
            ["update", "sing-box", "--type", "client", "--dry-run"],
            ("update", "client", None, None),
        ),
        (["uninstall", "sing-box", "--dry-run"], ("uninstall", None, None, None)),
        (
            ["uninstall", "sing-box", "--type", "service", "--dry-run"],
            ("uninstall", "service", None, None),
        ),
    ],
)
def test_dry_run_dispatch_and_json(
    argv: list[str],
    expected: tuple[str, str | None, Path | None, tuple[str, str] | None],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def no_root_check() -> bool:
        pytest.fail("dry-run must not require root")

    def lifecycle(
        runner: Runner,
        *,
        action: str,
        mode: str | None,
        config: Path | None,
        domains: tuple[str, str] | None,
        display_credentials: bool,
    ) -> list[StepResult]:
        assert runner.dry_run
        assert not mutations_allowed()
        assert not display_credentials
        assert (action, mode, config, domains) == expected
        print("fake lifecycle plan")
        return [StepResult("sing-box", Status.PLANNED)]

    monkeypatch.setattr(cli, "is_root", no_root_check)
    monkeypatch.setattr(cli.singbox_module, "lifecycle", lifecycle)

    assert cli.main([*argv, "--json"]) == cli.EXIT_OK
    output = capsys.readouterr()
    assert json.loads(output.out) == [{"name": "sing-box", "status": "PLANNED", "detail": ""}]
    assert "dry-run: no changes will be made" in output.err
    assert "fake lifecycle plan" in output.err


@pytest.mark.parametrize("action", ["install", "update", "uninstall"])
def test_real_invocation_requires_root(
    action: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def unexpected(*_args: object, **_kwargs: object) -> list[StepResult]:
        pytest.fail("non-root invocation reached the module")

    monkeypatch.setattr(cli, "is_root", lambda: False)
    monkeypatch.setattr(cli.singbox_module, "lifecycle", unexpected)
    assert cli.main([action, "sing-box"]) == cli.EXIT_FAIL
    assert f"{action} requires root" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("argv", "domains"),
    [
        (
            [*SERVICE_PROFILE, "--with-reality", *REALITY_FLAGS],
            ("vless.example.org", "trojan.example.org"),
        ),
        (ADD_REALITY, None),
    ],
)
@pytest.mark.parametrize(
    ("flags", "redirect"),
    [
        ([], None),
        (["--dry-run"], None),
        (["--json"], None),
        (["--verbose"], None),
        ([], "stdin"),
        ([], "stdout"),
        ([], "stderr"),
    ],
)
def test_reality_dispatch_and_display_mask(
    argv: list[str],
    domains: tuple[str, str] | None,
    flags: list[str],
    redirect: str | None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def lifecycle(runner: Runner, **kwargs: object) -> list[StepResult]:
        assert runner.dry_run == ("--dry-run" in flags)
        assert runner.verbose == ("--verbose" in flags)
        assert kwargs == {
            "action": argv[0],
            "mode": "service",
            "config": None,
            "domains": domains,
            "display_credentials": not flags and redirect is None,
            "reality": RealitySettings(
                "proxy.example.org:8443", "target.example.net", "target.example.net:443"
            ),
        }
        return [StepResult("sing-box", Status.PLANNED)]

    for name in ("stdin", "stdout", "stderr"):
        monkeypatch.setattr(getattr(cli.sys, name), "isatty", lambda name=name: name != redirect)
    monkeypatch.setattr(cli, "is_root", lambda: True)
    monkeypatch.setattr(cli.singbox_module, "lifecycle", lifecycle)
    assert cli.main([*argv, *flags]) == cli.EXIT_OK


@pytest.mark.parametrize("action", ["install", "update", "uninstall"])
def test_ordinary_lifecycle_does_not_pass_rollback(
    action: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def lifecycle(runner: Runner, **kwargs: object) -> list[StepResult]:
        assert runner.dry_run and kwargs["action"] == action
        assert "rollback" not in kwargs
        return [StepResult("sing-box", Status.PLANNED)]

    monkeypatch.setattr(cli.singbox_module, "lifecycle", lifecycle)
    assert cli.main([action, "sing-box", "--dry-run"]) == cli.EXIT_OK


def test_only_explicit_update_rollback_passes_rollback(monkeypatch: pytest.MonkeyPatch) -> None:
    def lifecycle(runner: Runner, **kwargs: object) -> list[StepResult]:
        assert runner.dry_run
        assert kwargs == {"action": "update", "mode": "service", "rollback": True}
        return [StepResult("sing-box", Status.PLANNED)]

    monkeypatch.setattr(cli.singbox_module, "lifecycle", lifecycle)
    assert cli.main(["update", "sing-box", "--rollback", "--type", "service", "--dry-run"]) == (
        cli.EXIT_OK
    )


@pytest.mark.parametrize(
    ("status", "exit_code"),
    [(Status.CHANGED, cli.EXIT_OK), (Status.FAIL, cli.EXIT_FAIL), (Status.ABORTED, cli.EXIT_ABORT)],
)
def test_live_result_uses_module_confirmation_and_status(
    status: Status,
    exit_code: int,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def unexpected(*_args: object, **_kwargs: object) -> bool:
        pytest.fail("CLI must leave confirmation to the module")

    def lifecycle(
        runner: Runner,
        *,
        action: str,
        mode: str | None,
        config: Path | None,
        domains: tuple[str, str] | None,
        display_credentials: bool,
    ) -> list[StepResult]:
        assert not runner.dry_run
        assert not display_credentials
        assert (action, mode, config, domains) == ("install", "client", None, None)
        return [StepResult("sing-box", status)]

    monkeypatch.setattr(cli, "is_root", lambda: True)
    monkeypatch.setattr(cli, "confirm_once", unexpected)
    monkeypatch.setattr(cli.singbox_module, "lifecycle", lifecycle)
    assert cli.main(["install", "sing-box", "--type", "client"]) == exit_code
    assert f"{status:<8} sing-box" in capsys.readouterr().out
