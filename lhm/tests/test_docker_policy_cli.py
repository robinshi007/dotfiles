"""Docker firewall policy preview must never dispatch host operations."""

import json
from pathlib import Path

import pytest

from lhm import cli, cli_query
from lhm.core.runner import Runner
from lhm.modules import docker_policy, exposure

RULE = {
    "ingress_iface": "eth0",
    "published_ip": "192.0.2.10",
    "published_port": 8443,
    "proto": "tcp",
    "source_cidrs": ["198.51.100.0/24"],
}


@pytest.fixture(autouse=True)
def no_host_operations(monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected(*_args: object, **_kwargs: object) -> None:
        pytest.fail("Docker policy preview must not dispatch host operations")

    monkeypatch.setattr(cli, "Runner", unexpected)
    monkeypatch.setattr(cli, "is_root", unexpected)
    monkeypatch.setattr(cli, "confirm_once", unexpected)
    monkeypatch.setattr(cli, "_handle_apply", unexpected)
    monkeypatch.setattr(exposure, "inventory", unexpected)


@pytest.fixture
def policy_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # The test scratch directory may be under world-writable /tmp.
    # CLI tests use the actual parser but leave path trust checks to the core tests.
    monkeypatch.setattr(docker_policy, "_trusted", lambda _info: True)
    return tmp_path / "policy.json"


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["apply", "firewall", "--docker-policy", "missing.json"], "requires --dry-run"),
        (["apply", "firewall", "--dry-run", "--docker-exposure", "x"], "requires"),
        (["apply", "firewall", "--docker-policy", "p", "--docker-exposure", "x"], "requires"),
        (
            ["apply", "firewall", "--dry-run", "--allow", "443/tcp", "--docker-policy", "x"],
            "not allowed with argument",
        ),
        (
            ["apply", "all", "--dry-run", "--docker-policy", "missing.json"],
            "unrecognized arguments",
        ),
        (
            ["query", "firewall", "--docker-policy", "missing.json"],
            "unrecognized arguments",
        ),
    ],
)
def test_policy_option_is_preview_only_and_exclusive(
    args: list[str], message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(args)
    assert exc.value.code == cli.EXIT_USAGE
    out = capsys.readouterr()
    assert out.out == ""
    assert message in out.err
    assert "--docker-policy" in out.err


@pytest.mark.parametrize("source", ["missing", "invalid"])
@pytest.mark.parametrize("as_json", [False, True])
def test_policy_input_failure_does_not_fall_back_to_firewall(
    source: str, as_json: bool, policy_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    if source == "invalid":
        policy_file.write_text("{malformed", encoding="utf-8")

    command = ["apply", "firewall", "--docker-policy", str(policy_file), "--dry-run"]
    assert cli.main([*command, "--json"] if as_json else command) == cli.EXIT_FAIL
    output = capsys.readouterr()
    message = "invalid UTF-8 JSON input" if source == "invalid" else "cannot safely read JSON"
    if as_json:
        report = json.loads(output.out)
        assert report["status"] == "invalid_policy"
        assert report["applied"] is False
        assert message in report["error"]
        assert output.err == ""
    else:
        assert output.out == ""
        assert "Docker policy:" in output.err
        assert message in output.err
        assert "Traceback" not in output.err


def test_json_preview_reports_unknown_evidence_and_does_not_apply_rules(
    policy_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    text = json.dumps({"version": 1, "rules": [RULE]})
    policy_file.write_text(text, encoding="utf-8")

    assert (
        cli.main(["apply", "firewall", "--docker-policy", str(policy_file), "--dry-run", "--json"])
        == cli.EXIT_OK
    )
    output = capsys.readouterr()
    assert output.err == ""
    preview = json.loads(output.out)
    assert preview["status"] == "blocked"
    assert preview["dry_run"] is True
    assert preview["applied"] is False
    assert preview["host_evidence"] == "not_collected"
    assert preview["enforcement_verified"] is False
    assert preview["internet_reachability"] == "unknown"
    [rule] = preview["rules"]
    assert rule["rule"] == RULE
    assert rule["status"] == "blocked"
    assert "forward_hook_unverified" in rule["blockers"]
    assert policy_file.read_text(encoding="utf-8") == text


def test_text_preview_cautions_against_inferring_protection(
    policy_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy_file.write_text(json.dumps({"version": 1, "rules": [RULE]}), encoding="utf-8")

    assert cli.main(["--dry-run", "apply", "firewall", "--docker-policy", str(policy_file)]) == (
        cli.EXIT_OK
    )
    output = capsys.readouterr()
    assert output.err == ""
    assert "preview (dry-run only): blocked" in output.out
    assert "No host evidence collected; no rules applied; protection not verified." in output.out
    assert "eth0 192.0.2.10 8443/tcp: blocked" in output.out
    assert "198.51.100.0/24" in output.out
    assert "Internet reachability: unknown (not tested)" in output.out


@pytest.mark.parametrize("firewall", [True, False])
def test_offline_formatter_roundtrip(
    policy_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    runner: Runner,
    firewall: bool,
) -> None:
    policy_file.write_text(json.dumps({"version": 1, "rules": [RULE]}))
    snapshot = policy_file.with_name("exposure.json")
    routed = [{"HostIp": ip, "HostPort": ""} for ip in ("0.0.0.0", "::")]
    _, ports = exposure._docker_ports(
        {
            "Ports": {
                "443/tcp": [{"HostIp": "192.0.2.10", "HostPort": "8443"}],
                "80/tcp": routed,
                "80/udp": routed,
            }
        }
    )
    assert ports[1] == ports[2] and ports[3] == ports[4]
    evidence: exposure.Inventory = {
        "listeners_status": "observed",
        "listeners": [],
        "caddy": {},
        "firewall": {},
        "internet_reachability": "unknown",
        "docker": {
            "status": "observed",
            "routing": "unknown",
            "firewall_backend": "iptables",
            "containers": [{"name": "web", "networking": "other", "ports": ports}],
        },
    }
    with monkeypatch.context() as patch:
        patch.setattr(exposure, "inventory", lambda _: evidence)
        patch.setattr(cli_query, "_query_ufw", lambda _: ([], [], {"available": False}, []))
        patch.setattr(cli_query.firewall_module, "caddy_ingress", lambda _: [])
        assert cli_query._query_exposure(runner, firewall=firewall, as_json=True) == cli.EXIT_OK
    snapshot.write_text(capsys.readouterr().out)
    projected = docker_policy.load_exposure(snapshot)
    assert projected["docker"]["containers"][0]["ports"] == [ports[0], ports[1], ports[3]]
    args = [
        "--dry-run",
        "apply",
        "firewall",
        "--docker-policy",
        str(policy_file),
        "--docker-exposure",
        str(snapshot),
    ]
    assert cli.main([*args, "--json"]) == cli.EXIT_OK
    preview = json.loads(capsys.readouterr().out)
    assert preview["host_evidence"] == "offline_snapshot"
    assert preview["status"] == "blocked"
    assert preview["rules"][0]["matched_publications"] == 1
    assert "routed_or_unknown_publication" in preview["rules"][0]["blockers"]
    assert cli.main(args) == cli.EXIT_OK
    text = capsys.readouterr().out
    assert "host_evidence=offline_snapshot" in text
    assert "Matched publications: 1" in text
    with pytest.raises(SystemExit) as exc:
        cli.main([*args, "--docker-exposure", str(snapshot)])
    assert exc.value.code == cli.EXIT_USAGE
    capsys.readouterr()
    snapshot.write_text("{}")
    assert cli.main([*args, "--json"]) == cli.EXIT_FAIL
    assert json.loads(capsys.readouterr().out)["status"] == "invalid_exposure"
    snapshot.unlink()
    assert cli.main(args) == cli.EXIT_FAIL
    assert "Docker exposure:" in capsys.readouterr().err
