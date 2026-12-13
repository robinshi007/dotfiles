"""CLI compatibility and reporting for local exposure and logging."""

import json
import stat
from pathlib import Path
from unittest.mock import MagicMock, Mock, call

import pytest
from conftest import FakeExec

from lhm import checkers, cli, cli_query, cli_rollback
from lhm.core import caddy_files, checks
from lhm.core.files import locked_target
from lhm.core.runner import Runner
from lhm.modules import exposure, firewall
from lhm.modules import logging as logging_module


@pytest.fixture
def journal_dropin(tmp_path: Path, runner: Runner, monkeypatch: pytest.MonkeyPatch) -> Path:
    journal = tmp_path / "99-lhm.conf"
    journal.write_text(logging_module.desired_journald("server"))
    logrotate = tmp_path / "lhm-audit"
    logrotate.write_text(logging_module.desired_logrotate())
    monkeypatch.setattr(logging_module, "JOURNALD_DROPIN", journal)
    monkeypatch.setattr(logging_module, "LOGROTATE_CONF", logrotate)
    monkeypatch.setattr(logging_module, "PROC_DIR", tmp_path / "proc")
    monkeypatch.setattr(cli, "Runner", lambda **kwargs: Runner(exec_fn=runner.exec_fn, **kwargs))
    return journal


@pytest.mark.parametrize("profile", ["invalid", "small-server"])
def test_invalid_logging_profile_is_usage_error(
    profile: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def unexpected_apply(*_args: object, **_kwargs: object) -> int:
        pytest.fail("invalid profile reached apply")

    monkeypatch.setattr(cli, "_handle_apply", unexpected_apply)
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["apply", "logging", "--profile", profile, "--dry-run"])
    assert excinfo.value.code == cli.EXIT_USAGE
    assert "invalid choice" in capsys.readouterr().err


def test_explicit_logging_profile_plans_the_smaller_budget(
    journal_dropin: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    default = logging_module.desired_journald()
    journal_dropin.write_text(default)
    command = ["apply", "logging", "--dry-run", "--profile", "server"]
    assert cli.main(command) == cli.EXIT_OK
    text = capsys.readouterr().out
    assert "journald profile: server" in text
    assert f"PLANNED  write {journal_dropin}" in text
    assert journal_dropin.read_text() == default


@pytest.mark.parametrize(
    "command",
    [
        ["logging"],
        ["all", "--webhook", "https://example.invalid", "--target", "/unused"],
    ],
)
@pytest.mark.parametrize("marker", [None, "small-server\n"])
def test_plain_apply_previews_preserving_the_existing_logging_budget(
    command: list[str],
    marker: str | None,
    journal_dropin: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(cli, "APPLY_ALL_ORDER", ("logging",))
    pending = logging_module._pending_path()
    if marker is not None:
        pending.write_text(marker)
    assert cli.main(["apply", *command, "--dry-run"]) == cli.EXIT_OK
    text = capsys.readouterr().out
    assert "journald profile: server" in text
    assert f"{journal_dropin} already current" in text
    assert f"SKIPPED  write {journal_dropin}" in text
    assert journal_dropin.read_text() == logging_module.desired_journald("server")
    if marker is not None:
        assert "PLANNED  restart systemd-journald" in text
        assert pending.read_text() == marker


def test_default_ports_and_firewall_keep_legacy_json(
    runner: Runner, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def unexpected_inventory(_runner: Runner) -> exposure.Inventory:
        pytest.fail("default query invoked the exposure view")

    monkeypatch.setattr(cli, "Runner", lambda **_kwargs: runner)
    monkeypatch.setattr(exposure, "inventory", unexpected_inventory)
    monkeypatch.setattr(
        checks,
        "listening_ports",
        lambda _runner: [checks.PortRecord("tcp", "LISTEN", "127.0.0.1", 80, "*", None)],
    )
    monkeypatch.setattr(checks, "ufw_status", lambda _runner: None)
    monkeypatch.setattr(firewall, "caddy_ingress", lambda _runner: ())

    assert cli.main(["query", "ports", "--json"]) == cli.EXIT_OK
    assert json.loads(capsys.readouterr().out) == [
        {"proto": "tcp", "address": "127.0.0.1", "port": 80, "state": "LISTEN", "process": None}
    ]
    assert cli.main(["query", "firewall", "--json"]) == cli.EXIT_OK
    assert json.loads(capsys.readouterr().out) == {
        "available": False,
        "note": "not configured by lhm",
        "caddy_ingress": [],
        "caddy_ingress_retention": "existing rules remain if Caddy is removed",
    }


@pytest.fixture
def logging_only_check(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        checkers,
        "CHECKERS",
        dict.fromkeys(checkers.CHECKERS, lambda _runner: (True, "current"))
        | {"logging": checkers.check_logging},
    )


@pytest.mark.usefixtures("logging_only_check")
def test_query_and_check_report_unverified_logging_as_unknown(
    journal_dropin: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert cli.main(["query", "logging", "--json"]) == cli.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["journald_dropin"] == str(journal_dropin)
    assert payload["profile"] == "server"
    assert payload["journal_persistent"] is None
    assert payload["merged_current"] is None

    assert cli.main(["check", "--json"]) == cli.EXIT_FAIL
    rows = json.loads(capsys.readouterr().out)
    assert next(row for row in rows if row["area"] == "logging") == {
        "area": "logging",
        "state": "UNKNOWN",
        "detail": "merged on-disk journald policy unverified, active persistent journal unverified",
    }


@pytest.mark.usefixtures("logging_only_check", "journal_dropin")
@pytest.mark.parametrize(
    ("unreadable", "current", "verdict", "exit_code", "reason"),
    [
        (False, False, "needs-change", cli.EXIT_OK, "missing or differs"),
        (True, None, "UNKNOWN", cli.EXIT_FAIL, "unreadable or malformed"),
    ],
)
@pytest.mark.parametrize(
    ("path_name", "current_key", "label"),
    [
        ("JOURNALD_DROPIN", "journald_current", "journald drop-in"),
        ("LOGROTATE_CONF", "logrotate_current", "logrotate config"),
    ],
)
def test_logging_query_and_check_distinguish_unreadable_from_absent(
    unreadable: bool,
    current: bool | None,
    verdict: str,
    exit_code: int,
    reason: str,
    path_name: str,
    current_key: str,
    label: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = getattr(logging_module, path_name)
    path.unlink()
    if unreadable:
        path.mkdir()

    assert cli.main(["query", "logging", "--json"]) == cli.EXIT_OK
    assert json.loads(capsys.readouterr().out)[current_key] is current
    assert cli.main(["check", "--json"]) == exit_code
    rows = json.loads(capsys.readouterr().out)
    logging = next(row for row in rows if row["area"] == "logging")
    assert logging["state"] == verdict
    assert f"{label} {reason}" in logging["detail"]


@pytest.mark.usefixtures("logging_only_check", "journal_dropin")
def test_logging_merged_policy_conflict_is_nonzero(
    fake_exec: FakeExec, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_exec.responses.append(
        (
            "systemd-analyze --no-pager cat-config systemd/journald.conf",
            0,
            "# /etc/systemd/journald.conf.d/zz-override.conf\n[Journal]\nStorage=volatile\n",
            "",
        )
    )
    assert cli.main(["query", "logging", "--json"]) == cli.EXIT_OK
    assert json.loads(capsys.readouterr().out)["merged_current"] is False
    assert cli.main(["check", "--json"]) == cli.EXIT_FAIL
    rows = json.loads(capsys.readouterr().out)
    logging = next(row for row in rows if row["area"] == "logging")
    assert logging["state"] == "needs-change"
    assert "merged on-disk journald policy differs" in logging["detail"]


@pytest.mark.parametrize(
    ("marker_text", "reason"),
    [("server\n", "apply logging --profile server"), (None, "cannot read")],
)
def test_journald_rollback_refuses_pending_state_added_during_confirmation(
    marker_text: str | None,
    reason: str,
    journal_dropin: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    backup = journal_dropin.with_suffix(".conf.bak")
    backup.write_text(logging_module.desired_journald())
    marker = logging_module._pending_path()
    original = journal_dropin.read_text()
    read = logging_module._read

    def read_under_lock(path: Path) -> str | None:
        if path == marker:
            with pytest.raises(BlockingIOError), locked_target(journal_dropin):
                pytest.fail("pending state read outside the journald target lock")
        return read(path)

    def confirm(_plan: list[str]) -> bool:
        with locked_target(journal_dropin):
            if marker_text is None:
                marker.mkdir()
            else:
                marker.write_text(marker_text)
        return True

    monkeypatch.setattr(logging_module, "_read", read_under_lock)
    monkeypatch.setattr(cli_rollback, "is_root", lambda: True)
    monkeypatch.setattr(cli_rollback, "confirm_once", confirm)
    assert cli.main(["rollback", str(journal_dropin)]) == cli.EXIT_FAIL
    stderr = capsys.readouterr().err
    assert reason in stderr
    assert "query logging" in stderr
    assert journal_dropin.read_text() == original
    assert backup.read_text() == logging_module.desired_journald()
    assert not backup.with_suffix(".bak.1").exists()


@pytest.mark.parametrize("target", ["ports", "firewall"])
@pytest.mark.parametrize("options", [["--inventory"], ["--view"], ["--view", "invalid"]])
def test_query_rejects_invalid_exposure_options(
    target: str,
    options: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def unexpected_query(*_args: object, **_kwargs: object) -> int:
        pytest.fail("invalid view option reached query")

    monkeypatch.setattr(cli_query, "handle_query", unexpected_query)
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["query", target, *options])
    assert excinfo.value.code == cli.EXIT_USAGE
    assert options[0] in capsys.readouterr().err


@pytest.mark.parametrize("target", ["ports", "firewall"])
def test_exposure_view_separates_unknown_evidence(
    target: str, runner: Runner, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    evidence: exposure.Inventory = {
        "listeners_status": "permission_denied",
        "listeners": [],
        "docker": {
            "status": "unknown",
            "firewall_backend": "unknown",
            "containers": [],
            "routing": "unknown",
        },
        "firewall": {"docker_user": {"ipv4": "permission_denied", "ipv6": "unknown"}},
        "caddy": {"managed": None, "active": None, "site": None, "upstream": None},
        "internet_reachability": "unknown",
    }
    calls = []

    def inventory(probe_runner: Runner) -> exposure.Inventory:
        calls.append(probe_runner)
        return evidence

    monkeypatch.setattr(cli, "Runner", lambda **_kwargs: runner)
    monkeypatch.setattr(exposure, "inventory", inventory)
    monkeypatch.setattr(checks, "ufw_status", lambda _runner: None)
    monkeypatch.setattr(firewall, "caddy_ingress", lambda _runner: ())

    command = ["query", target, "--view", "exposure"]
    assert cli.main([*command, "--json"]) == cli.EXIT_OK
    data = json.loads(capsys.readouterr().out)
    if target == "firewall":
        assert data.pop("ufw") == {"available": False}
        assert data["caddy"].pop("auto_ingress") == []
        assert "remain" in data["caddy"].pop("ingress_retention")
    assert data == evidence
    assert calls == [runner]

    assert cli.main(command) == cli.EXIT_OK
    text = capsys.readouterr().out
    for label in ("Host listeners", "Docker publications", "Managed reverse proxy"):
        assert f"== {label}" in text
    assert "permission_denied" in text
    assert "Internet reachability: unknown (not tested)" in text
    assert "secure" not in text
    if target == "firewall":
        assert "== UFW configured rules ==" in text
        assert "not verified; no automatic rules" in text
    assert calls == [runner, runner]


@pytest.mark.parametrize("target", ["ports", "firewall"])
@pytest.mark.parametrize(
    ("ss_rc", "ss_output", "listener_status", "docker_http", "docker_status"),
    [
        (
            1,
            "Cannot open netlink socket: Permission denied\n",
            "permission_denied",
            b"503 Service Unavailable\r\n\r\n",
            "unknown",
        ),
        (0, "", "observed", b"200 OK\r\n\r\n[]", "observed"),
    ],
    ids=["unavailable", "observed-empty"],
)
def test_exposure_view_distinguishes_failed_probes_from_empty_observations(
    target: str,
    ss_rc: int,
    ss_output: str,
    listener_status: str,
    docker_http: bytes,
    docker_status: str,
    fake_exec: FakeExec,
    runner: Runner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(cli, "Runner", lambda **_kwargs: runner)
    monkeypatch.setattr(caddy_files, "CADDYFILE", tmp_path / "Caddyfile")
    monkeypatch.setattr(caddy_files, "INSTALL_HOLD", tmp_path / "install-hold.conf")
    path = Mock()
    path.lstat.return_value = Mock(st_mode=stat.S_IFSOCK, st_uid=0, st_dev=26, st_ino=18452)
    monkeypatch.setattr(exposure, "_DOCKER_SOCKET", path)
    sock = MagicMock()
    monkeypatch.setattr(exposure.socket, "socket", Mock(return_value=sock))
    conn = sock.__enter__.return_value
    conn.recv.side_effect = [b"HTTP/1.0 200 OK\r\n\r\n{}", b"", b"HTTP/1.0 " + docker_http, b""] * 2
    prefix = " ".join(exposure._COMMAND)
    for family in ("-4", "-6"):
        fake_exec.responses.append((f"{prefix} ss -H -O -tulpn {family}", ss_rc, ss_output, ""))
    fake_exec.responses.extend(
        [
            (
                f"{prefix} systemctl show --property=LoadState,ActiveState,SubState,MainPID,"
                "InvocationID docker.service",
                0,
                "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=123\n"
                "InvocationID=7f17e671a79c4ca7b19f373523501da2\n",
                "",
            ),
            (
                f"{prefix} systemctl show --property=LoadState,ActiveState,SubState docker.socket",
                0,
                "LoadState=loaded\nActiveState=inactive\nSubState=dead\n",
                "",
            ),
            ("ufw status verbose", 1, "", "Permission denied"),
        ]
    )

    command = ["query", target, "--view", "exposure", "--color=never"]
    assert cli.main([*command, "--json"]) == cli.EXIT_OK
    data = json.loads(capsys.readouterr().out)
    assert (data["listeners_status"], data["listeners"]) == (listener_status, [])
    assert data["docker"] == {
        "status": docker_status,
        "containers": [],
        "firewall_backend": "unknown",
        "routing": "unknown",
    }
    assert data["internet_reachability"] == "unknown"
    if target == "firewall":
        assert data["ufw"] == {"available": False}

    assert cli.main(command) == cli.EXIT_OK
    text = capsys.readouterr().out
    rows = {tuple(line.split()) for line in text.splitlines()}
    assert ("status", listener_status) in rows
    assert ("Docker", "status", docker_status) in rows
    assert "Internet reachability: unknown (not tested)" in text
    assert "secure" not in text.lower() and "clean" not in text.lower()
    engine_gets = [
        call(b"GET /info HTTP/1.0\r\nHost: localhost\r\n\r\n"),
        call(b"GET /containers/json HTTP/1.0\r\nHost: localhost\r\n\r\n"),
    ]
    assert conn.sendall.call_args_list == engine_gets * 2
