"""The explicit site WAF preview never dispatches host operations."""

import json
import os
from pathlib import Path

import pytest

from lhm import cli
from lhm.core import caddy_files, maintenance
from lhm.modules import waf


@pytest.fixture(autouse=True)
def no_host_operations(monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected(*_args: object, **_kwargs: object) -> None:
        pytest.fail("WAF preview must not dispatch host operations")

    monkeypatch.setattr(cli, "Runner", unexpected)
    monkeypatch.setattr(cli, "is_root", unexpected)
    monkeypatch.setattr(cli, "confirm_once", unexpected)
    monkeypatch.setattr(cli, "_handle_apply", unexpected)
    monkeypatch.setattr(caddy_files, "read", unexpected)
    monkeypatch.setattr(waf.caddy, "desired_conf", unexpected)
    monkeypatch.setattr(waf, "check_candidate", unexpected)


@pytest.fixture
def policy_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # Keep the production reader and trust checks, but give it a private test root.
    monkeypatch.setattr(
        maintenance, "_open_root", lambda: os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    )
    monkeypatch.setattr(maintenance, "_ROOT_UID", os.geteuid())
    return tmp_path / "policy.json"


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["waf", "--policy", "missing.json"], "requires --dry-run"),
        (["waf", "--dry-run"], "arguments are required: --policy"),
        (["all", "--dry-run", "--policy", "missing.json"], "unrecognized arguments"),
        (["firewall", "--dry-run", "--policy", "missing.json"], "unrecognized arguments"),
        (
            [
                "caddy",
                "--dry-run",
                "--site",
                "example.com",
                "--upstream",
                "127.0.0.1:8080",
                "--policy",
                "missing.json",
            ],
            "unrecognized arguments",
        ),
    ],
)
def test_waf_policy_is_explicit_and_preview_only(
    args: list[str], message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as error:
        cli.main(["apply", *args])
    assert error.value.code == cli.EXIT_USAGE
    output = capsys.readouterr()
    assert output.out == ""
    assert message in output.err


def test_waf_is_not_in_the_default_apply_order() -> None:
    assert "waf" not in cli.APPLY_ALL_ORDER


@pytest.mark.parametrize("global_flag", [False, True])
@pytest.mark.parametrize("as_json", [False, True])
def test_preview_loads_a_site_policy_without_dispatching_host_operations(
    global_flag: bool,
    as_json: bool,
    policy_file: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    policy = {
        "version": 1,
        "site": "example.com",
        "route": "/login",
        "method": "POST",
        "limit": 10,
        "window_seconds": 60,
        "body_max_bytes": 65536,
        "artifact_sha256": "0" * 64,
        "expected_modules": ["http.handlers.appsec"],
    }
    text = json.dumps(policy)
    policy_file.write_text(text, encoding="utf-8")
    policy_file.chmod(0o644)
    args = ["apply", "waf", "--policy", "/policy.json"]
    if as_json:
        args.append("--json")
    command = ["--dry-run", *args] if global_flag else [*args, "--dry-run"]

    assert cli.main(command) == cli.EXIT_OK
    output = capsys.readouterr()
    assert output.err == ""
    if as_json:
        report = json.loads(output.out)
        assert {key: report[key] for key in policy if key != "version"} == {
            key: value for key, value in policy.items() if key != "version"
        }
        assert report["status"] == "blocked"
        assert report["peer_mode"] == "direct"
        assert report["dry_run"] is True
        assert report["applied"] is False
        assert report["candidate_verified"] is False
        assert report["enforcement_verified"] is False
        assert report["host_evidence"] == "not_collected"
        assert "No current managed Caddy configuration supplied" in report["reason"]
    else:
        assert "blocked for example.com" in output.out
        assert "POST /login (direct peer)" in output.out
        assert "nothing applied; protection not verified" in output.out
        assert "No current managed Caddy configuration supplied" in output.out
    assert policy_file.read_text(encoding="utf-8") == text


@pytest.mark.parametrize(
    ("contents", "message"),
    [(None, "WAF policy file is missing"), ("{malformed", "invalid WAF policy JSON")],
)
def test_missing_or_invalid_policy_fails_without_fallback(
    contents: str | None,
    message: str,
    policy_file: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    if contents is not None:
        policy_file.write_text(contents, encoding="utf-8")
        policy_file.chmod(0o644)

    assert (
        cli.main(["apply", "waf", "--policy", "/policy.json", "--dry-run", "--json"])
        == cli.EXIT_FAIL
    )
    output = capsys.readouterr()
    assert output.err == ""
    report = json.loads(output.out)
    assert report["status"] == "invalid_policy"
    assert report["applied"] is False
    assert report["error"] == message
