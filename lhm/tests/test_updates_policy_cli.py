import json

import pytest

from lhm import cli
from lhm.modules import updates

WINDOW = "Sun 03:00-04:00"
CONFIGURE = ["--maintenance-window", WINDOW, "--timezone", "UTC"]


@pytest.mark.parametrize(
    ("flags", "error"),
    [
        (["--maintenance-window", WINDOW], "requires --timezone"),
        (["--timezone", "UTC"], "requires --maintenance-window"),
        ([*CONFIGURE, "--security-only"], "not allowed with argument"),
    ],
)
def test_incomplete_or_ambiguous_policy_is_a_usage_error(
    flags: list[str], error: str, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["apply", "updates", *flags])
    assert exc.value.code == cli.EXIT_USAGE
    assert error in capsys.readouterr().err


@pytest.mark.parametrize(
    "flags",
    [
        ["--restart-service", "foo.service"],
        [*CONFIGURE, "--restart-service", "foo.service"],
        [*CONFIGURE, "--restart-service"],
    ],
)
def test_restart_service_is_rejected_before_work(
    flags: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def unexpected_runner(**kwargs: object) -> None:
        pytest.fail("updates must reject automatic restarts before creating a runner")

    monkeypatch.setattr(cli, "Runner", unexpected_runner)
    with pytest.raises(SystemExit) as exc:
        cli.main(["apply", "updates", *flags])
    assert exc.value.code == cli.EXIT_USAGE
    assert "automatic restart not supported; omit for report-only" in capsys.readouterr().err


def test_report_only_policy_options_are_forwarded_to_updates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    received: dict[str, object] = {}

    def capture(name: str, runner: cli.Runner, as_json: bool, **options: object) -> int:
        assert name == "updates"
        received.update(options)
        return cli.EXIT_OK

    monkeypatch.setattr(cli, "_run_module", capture)
    assert cli.main(["apply", "updates", *CONFIGURE]) == cli.EXIT_OK
    assert received == {
        "maintenance_window": WINDOW,
        "timezone": "UTC",
    }


@pytest.mark.parametrize("targets", [[], ["foo.service"]])
def test_query_updates_shows_window_and_report_only_mode(
    targets: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    policy = {
        "status": "configured",
        "window": WINDOW,
        "timezone": "UTC",
        "next_window_start": "2026-11-29T03:00:00+00:00",
        "next_window_end": "2026-11-29T04:00:00+00:00",
    }
    _stub_inspect(monkeypatch, {**policy, "restart_services": targets})

    assert cli.main(["query", "updates", "--dry-run"]) == cli.EXIT_OK
    text = capsys.readouterr().out
    assert WINDOW in text
    assert "UTC" in text
    assert policy["next_window_start"] in text
    assert policy["next_window_end"] in text
    assert "report-only" in text
    assert "foo.service" not in text
    assert cli.main(["query", "updates", "--dry-run", "--json"]) == cli.EXIT_OK
    assert json.loads(capsys.readouterr().out)["maintenance_policy"] == {
        **policy,
        "restart_mode": "report-only",
    }


def test_query_updates_preserves_unknown_policy_access(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    policy: dict[str, object] = {"status": "unknown", "error": "permission denied"}
    _stub_inspect(monkeypatch, policy)

    assert cli.main(["query", "updates", "--dry-run"]) == cli.EXIT_OK
    text = capsys.readouterr().out
    status = next(line for line in text.splitlines() if line.startswith("maintenance policy "))
    assert status.split()[-1] == "unknown"
    assert "permission denied" in text
    assert "report-only" not in text
    assert cli.main(["query", "updates", "--dry-run", "--json"]) == cli.EXIT_OK
    assert json.loads(capsys.readouterr().out)["maintenance_policy"] == policy


def _stub_inspect(monkeypatch: pytest.MonkeyPatch, policy: dict[str, object]) -> None:
    monkeypatch.setattr(
        updates,
        "inspect",
        lambda _runner: {
            "installed": True,
            "apt_conf_current": True,
            "apt_conf": "/etc/apt/apt.conf.d/51-lhm",
            "maintenance_policy": policy,
        },
    )
