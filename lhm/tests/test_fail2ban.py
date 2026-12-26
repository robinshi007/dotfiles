import base64
import configparser
import errno
import hashlib
import json
import os
import re
import shlex
import socket
import subprocess
from argparse import Namespace
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Literal
from unittest.mock import Mock

import pytest
from conftest import FakeExec

from lhm.core import caddy_files, caddy_guard, caddy_runtime
from lhm.core.colors import Color
from lhm.core.files import locked_target
from lhm.core.report import Status
from lhm.core.runner import Runner
from lhm.modules import docker_persistent, fail2ban, firewall, ssh_runtime
from lhm.modules import fail2ban_client as client
from lhm.modules import fail2ban_policy as policy
from lhm.modules import fail2ban_recovery as recovery

JAIL_STATUS = """Status for the jail: sshd
|- Filter
|  |- Currently failed: 3
|  |- Total failed:     12
|  `- Journal matches:  _SYSTEMD_UNIT=sshd.service + _COMM=sshd
`- Actions
   |- Currently banned: 1
   |- Total banned:     4
   `- Banned IP list:   203.0.113.9
"""

DEBUG_DUMP = """['set', 'sshd', 'maxretry', 3]
['set', 'sshd', 'findtime', '30m']
['set', 'sshd', 'bantime', '8h']
['set', 'sshd', 'bantime.increment', True]
['set', 'sshd', 'bantime.factor', '3']
['set', 'sshd', 'action', 'nftables-multiport', 'port', '22345']
"""

SS_PORT_22345 = (
    "State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n"
    'LISTEN 0 128 0.0.0.0:22345 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
)

SSHD_ACTIONS_OUT = "The jail sshd has the following actions:\nnftables-multiport\n"

SSHD_ACTIONSTART_22345 = (
    "nft add table inet f2b-table\n"
    "nft -- add chain inet f2b-table f2b-chain \\{ type filter hook input priority -1 \\; \\}\n"
    "nft add set inet f2b-table addr-set-sshd \\{ type ipv4_addr\\; \\}\n"
    "nft add rule inet f2b-table f2b-chain meta l4proto tcp tcp dport \\{ 22345 \\} "
    "ip saddr @addr-set-sshd reject\n"
)

NFT_SSHD_CHAIN_22345 = """table inet f2b-table {
    chain f2b-chain {
        type filter hook input priority -1; policy accept;
        meta l4proto tcp tcp dport 22345 ip saddr @addr-set-sshd reject
    }
}
"""

NFT_SSHD_SET_V4_203 = """table inet f2b-table {
    set addr-set-sshd {
        type ipv4_addr
        elements = { 203.0.113.9 }
    }
}
"""


def _mock_ssh_ports(fake_exec: Any, ports: tuple[int, ...] = (22345,)) -> None:
    lines = ["State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process"]
    for idx, port in enumerate(ports, start=3):
        lines.append(
            f'LISTEN 0 128 0.0.0.0:{port} 0.0.0.0:* users:(("sshd",pid=1,fd={idx}))'
        )
    fake_exec.responses.extend(
        [
            ("systemctl is-active ssh.socket", 3, "inactive\n", ""),
            ("systemctl is-active sshd.socket", 3, "inactive\n", ""),
            ("ss -tlnp", 0, "\n".join(lines) + "\n", ""),
        ]
    )


@pytest.fixture
def jail_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    target = tmp_path / "etc" / "fail2ban" / "jail.d" / "99-lhm.local"
    monkeypatch.setattr(fail2ban, "JAIL_DROPIN", target)
    return target


@pytest.fixture
def filter_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    target = tmp_path / "etc" / "fail2ban" / "filter.d" / "caddy-lhm.conf"
    monkeypatch.setattr(fail2ban, "CADDY_FILTER", target)
    return target


@pytest.fixture
def files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_exec: FakeExec) -> Path:
    """Drop-in, filter, dbfile and the legacy jail.local under one tmp root."""
    root = tmp_path / "etc" / "fail2ban"
    fake_exec.responses.append(("/usr/sbin/nft -j list chains", 0, '{"nftables":[]}', ""))
    monkeypatch.setattr(firewall, "UFW_LOCK_TARGET", tmp_path / "lhm-firewall")
    monkeypatch.setattr(docker_persistent, "_ROOT", tmp_path)
    monkeypatch.setattr(docker_persistent, "_OWNER", os.geteuid())
    root.parent.mkdir(mode=0o755)
    monkeypatch.setattr(caddy_files, "CADDYFILE", root.parent / "caddy" / "Caddyfile")
    monkeypatch.setattr(fail2ban, "JAIL_DROPIN", root / "jail.d" / "99-lhm.local")
    monkeypatch.setattr(fail2ban, "CADDY_FILTER", root / "filter.d" / "caddy-lhm.conf")
    monkeypatch.setattr(
        fail2ban, "CADDY_ACCESS_FILTER", root / "filter.d" / "caddy-lhm-access.conf"
    )
    monkeypatch.setattr(policy, "CADDY_ACCESS_LOG", tmp_path / "log" / "access.log")
    monkeypatch.setattr(fail2ban, "LEGACY_JAIL_LOCAL", root / "jail.local")
    monkeypatch.setattr(fail2ban, "DBFILE", tmp_path / "lib" / "fail2ban.sqlite3")
    monkeypatch.setattr(
        ssh_runtime, "SSHD_DROPIN", root.parent / "ssh" / "sshd_config.d" / "99-lhm.conf"
    )
    return root


def _fake_tools(
    fake_exec: Any,
    *,
    active: bool = True,
    nft_chain: str | None = NFT_SSHD_CHAIN_22345,
) -> None:
    """Baseline probe answers: installed, active, sshd jail, increment & live actions."""
    fake_exec.responses.extend(
        [
            ("dpkg-query", 0, "install ok installed", ""),
            (
                "systemctl is-active fail2ban",
                0 if active else 3,
                "active\n" if active else "inactive\n",
                "",
            ),
            ("fail2ban-client status sshd", 0, JAIL_STATUS, ""),
            ("fail2ban-client get sshd bantime", 0, "28800\n", ""),
            ("fail2ban-client get sshd actions", 0, SSHD_ACTIONS_OUT, ""),
            (
                "fail2ban-client get sshd action nftables-multiport actionstart",
                0,
                SSHD_ACTIONSTART_22345,
                "",
            ),
            ("fail2ban-client -d", 0, DEBUG_DUMP, ""),
            ("systemctl list-unit-files caddy.service", 0, "UNIT FILE STATE PRESET\n", ""),
            ("nft --numeric list set inet f2b-table addr-set-sshd", 0, NFT_SSHD_SET_V4_203, ""),
        ]
    )
    if nft_chain is not None:
        fake_exec.responses.append(
            ("nft --numeric list chain inet f2b-table f2b-chain", 0, nft_chain, "")
        )
    _mock_ssh_ports(fake_exec)


def test_template_has_strict_sshd_values(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(policy.socket, "gethostname", lambda: "box1")
    text = policy.desired_conf()
    assert "port = 22345" in text
    assert "mode = aggressive" in text
    assert "maxretry = 3" in text
    assert "findtime = 30m" in text
    assert "bantime = 8h" in text
    assert "bantime.increment = true" in text
    assert "bantime.factor = 3" in text
    assert "bantime.maxtime = 4w" in text
    assert "bantime.rndtime = 30m" in text
    assert "sender = fail2ban@box1" in text
    assert "backend = systemd" in text
    assert "banaction = nftables-multiport" in text
    # bantime/findtime/maxretry belong per jail, not in [DEFAULT].
    default = text.split("[sshd]")[0]
    assert "bantime" not in default
    assert "findtime" not in default
    assert "maxretry" not in default
    # dbfile stays at the packaging default: no active setting for it.
    assert "dbfile =" not in text


def test_template_renders_caddy_disabled_by_default() -> None:
    text = policy.desired_conf()
    caddy = text.split("[caddy]")[1]
    assert "enabled = false" in caddy
    assert "port = 80,443" in caddy
    assert "journalmatch = _SYSTEMD_UNIT=caddy.service" in caddy
    assert "filter = caddy-lhm" in caddy
    assert "bantime = 1h" in caddy
    assert "bantime.increment = true" in caddy


def test_template_renders_caddy_enabled() -> None:
    text = policy.desired_conf(caddy=True, caddy_maxretry="7")
    caddy = text.split("[caddy]")[1]
    assert "enabled = true" in caddy
    assert "maxretry = 7" in caddy


def test_bantime_seconds_helper() -> None:
    assert policy.seconds("8h") == 28800
    assert policy.seconds("4w") == 2419200
    assert policy.seconds("30m") == 1800
    assert policy.seconds("3600") == 3600
    assert policy.seconds("soon") is None


def test_caddy_filter_matches_abuse_statuses() -> None:
    text = policy.desired_caddy_filter()
    assert "datepattern = {NONE}" in text
    assert '"remote_ip":"<HOST>"' in text
    assert "(?:401|403|404|429)" in text


def _match(pattern: str, line: str) -> str | None:
    """Mimic fail2ban's <HOST> capture with a simple IPv4 group."""
    import re

    source = pattern.replace("<HOST>", r"(?P<host>\d{1,3}(?:\.\d{1,3}){3})")
    match = re.search(source, line)
    return match.group("host") if match else None


def test_caddy_regex_matches_each_status_with_correct_host() -> None:
    import re

    text = policy.desired_caddy_filter()
    body = text.split("failregex =", 1)[1]
    patterns = [" ".join(line.split()) for line in body.strip().splitlines()]
    assert len(patterns) == 2

    def host_of(line: str) -> str | None:
        for pattern in patterns:
            host = _match(pattern, line)
            if host is not None:
                return host
        return None

    for status in (401, 403, 404, 429):
        line = (
            '{"level":"info","ts":1,"logger":"http.log.access","msg":"handled request",'
            '"request":{"remote_ip":"203.0.113.9","remote_port":"1","proto":"HTTP/1.1",'
            '"method":"GET","host":"x","uri":"/y"},"status":'
            f"{status}"
            ',"size":1}'
        )
        assert host_of(line) == "203.0.113.9"
    # status before remote_ip must match through the second pattern.
    reversed_line = '{"status":403,"request":{"remote_ip":"198.51.100.4","uri":"/z"},"size":0}'
    assert host_of(reversed_line) == "198.51.100.4"
    assert re.search(r"<HOST>", text)


def test_caddy_regex_ignores_benign_lines() -> None:
    text = policy.desired_caddy_filter()
    body = text.split("failregex =", 1)[1]
    patterns = [" ".join(line.split()) for line in body.strip().splitlines()]

    def host_of(line: str) -> str | None:
        for pattern in patterns:
            host = _match(pattern, line)
            if host is not None:
                return host
        return None

    benign = [
        '{"request":{"remote_ip":"198.51.100.21","uri":"/ok"},"status":200,"size":5}',
        '{"request":{"remote_ip":"198.51.100.22","uri":"/404"},"status":200,"size":5}',
        'time=2024-01-01T00:00:00Z level=info msg="handled" remote_ip=198.51.100.24 status=404',
        '{"request":{"remote_ip":"198.51.100.25","uri":"/a"},"status":302,"size":0}',
    ]
    for line in benign:
        assert host_of(line) is None, line


CADDY_26_401 = (
    '{"level":"error","ts":1795575108.713024,"logger":"http.log.access.log0",'
    '"msg":"handled request","request":{"remote_ip":"127.0.0.1","remote_port":"47700",'
    '"proto":"HTTP/1.1","method":"GET","host":"127.0.0.1:35263",'
    '"uri":"/private?target=%22status%22","headers":{"User-Agent":["Python-urllib/3.13"],'
    '"X-Forwarded-For":["198.51.100.4"],"Authorization":[],"Connection":["close"],'
    '"Accept-Encoding":["identity"]}},"user_id":"","duration":0.000004969,"size":0,"status":401,'
    '"resp_headers":{"Www-Authenticate":["Basic"],"Content-Type":[],"Server":["Caddy"]}}'
)


def _access_sample(
    remote_ip: str,
    *,
    status: int = 401,
    path: str = "/private",
    ts: float = 1795597219.1234567,
) -> str:
    record: dict[str, object] = {
        "level": "info",
        "ts": ts,
        "logger": "http.log.access.log0",
        "msg": "handled request",
        "request": {
            "remote_ip": remote_ip,
            "remote_port": "53451",
            "client_ip": "192.0.2.70",
            "proto": "HTTP/2.0",
            "method": "GET",
            "host": "edge.example",
            "uri": f'{path}?x=","status":401,"uri":"/private"',
            "headers": {
                "X-Forwarded-For": ["198.51.100.40"],
                "Authorization": ["REDACTED"],
                "Lhm_Auth": ["protected"],
            },
            "tls": {
                "resumed": False,
                "version": 772,
                "cipher_suite": 4865,
                "proto": "h2",
                "server_name": "edge.example",
            },
        },
        "bytes_read": 0,
        "user_id": "",
        "duration": 0.004031863,
        "size": 0,
        "status": status,
        "resp_headers": {"Www-Authenticate": ['Basic realm="restricted"']},
    }
    return json.dumps(record, separators=(",", ":"))


@pytest.mark.parametrize("ts", [1795597219, 1795597219.1, 1795597219.1234567])
def test_access_filter_uses_only_socket_peer_for_protected_401(ts: float) -> None:
    parser = configparser.ConfigParser()
    paths = ("/private", "/other/auth", "/", "/a.b/")
    parser.read_string(policy.desired_caddy_filter(protected_paths=paths))
    date = parser["Definition"]["datepattern"].replace("{EPOCH}", r"\d{10,11}\b(?:\.\d{3,6})?")
    fail = parser["Definition"]["failregex"].replace("<ADDR>", r"(?P<ip>[\dA-Fa-f.:]+)")

    def peer(line: str) -> str | None:
        without_date = re.sub(date, lambda match: match[0][: match.start(1) - match.start()], line)
        match = re.fullmatch(fail, without_date)
        return match.group("ip") if match else None

    assert peer(CADDY_26_401) == "127.0.0.1"
    for ip in ("203.0.113.9", "2001:db8::9"):
        assert peer(_access_sample(ip, ts=ts)) == ip
        for path in (
            "/",
            "/a%2Eb",
            "/other/auth",
            "/PRIVATE",
            "/%70rivate",
            "/%50rivate",
            "//private",
            "/" * 32 + "private",
            "/./private",
            "/private/",
            "/other//./AUTH/",
            "/other%2F%2e%2fa%75th",
        ):
            assert peer(_access_sample(ip, path=path, ts=ts)) == ip
        for path in (
            "",
            "/axb",
            "/private/no",
            "/private-other",
            "/%2570rivate",
            "/public",
            "/../private",
            "/private%3Fpublic",
            "/other/auth%2Fextra",
            "/" * 33 + "private",
            "/" * 4096 + "private",
        ):
            assert peer(_access_sample(ip, path=path, ts=ts)) is None
        for status in (200, 403, 404, 429):
            assert peer(_access_sample(ip, status=status, ts=ts)) is None
            assert peer(_access_sample(ip, path="//%70RIVATE/", status=status, ts=ts)) is None


def test_caddy_filter_with_fail2ban_regex(tmp_path: Path) -> None:
    location = os.environ.get("LHM_TEST_FAIL2BAN_REGEX")
    if location is None:
        pytest.skip("set LHM_TEST_FAIL2BAN_REGEX to test the installed regex engine")
    binary = Path(location)
    assert binary.is_absolute() and binary.is_file() and os.access(binary, os.X_OK)

    config = tmp_path / "filter.d" / "caddy.conf"
    config.parent.mkdir()
    config.write_text(
        policy.desired_caddy_filter(protected_paths=("/private", "/other/auth")), encoding="utf-8"
    )
    lines = [
        CADDY_26_401,
        _access_sample("203.0.113.1", path="//%70RIVATE/", ts=1795597219),
        _access_sample("2001:db8::2", path="/other%2F%2e%2fa%75th", ts=1795597219.1),
        _access_sample("203.0.113.3", path="/" * 32 + "private", ts=1795597219.1234567),
        _access_sample("203.0.113.4", path="/" * 33 + "private"),
        _access_sample("203.0.113.5", path="/public?next=/private"),
        _access_sample("203.0.113.6", path="//%70RIVATE/", status=403),
        _access_sample("203.0.113.7", ts=123),
    ]
    log = tmp_path / "synthetic.log"
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = subprocess.run(
        [binary, "-c", tmp_path, "--raw", "--usedns=no", "-o", "ip", log, "caddy"],
        cwd=tmp_path,
        env={"HOME": str(tmp_path), "LC_ALL": "C", "TZ": "UTC"},
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    assert result.stdout.splitlines() == ["127.0.0.1", "203.0.113.1", "2001:db8::2", "203.0.113.3"]


def test_invalid_duration_is_refused(fake_exec: Any, files: Path) -> None:
    results = fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec), bantime="soon")
    assert results[0].status is Status.FAIL
    assert "invalid bantime" in results[0].detail
    assert fake_exec.calls == []
    assert not (files / "jail.d" / "99-lhm.local").exists()


@pytest.mark.parametrize("value", ["0", "0s", "0m", "0h", "0d", "0w"])
@pytest.mark.parametrize("field", ["bantime", "findtime"])
def test_zero_duration_is_refused(
    fake_exec: FakeExec, files: Path, field: Literal["bantime", "findtime"], value: str
) -> None:
    runner = Runner(exec_fn=fake_exec)
    if field == "bantime":
        results = fail2ban.apply_fail2ban(runner, bantime=value)
    else:
        results = fail2ban.apply_fail2ban(runner, findtime=value)
    assert results[0].status is Status.FAIL
    assert f"invalid {field}" in results[0].detail
    assert "strictly positive" in results[0].detail
    assert fake_exec.calls == []
    assert not (files / "jail.d" / "99-lhm.local").exists()


@pytest.mark.parametrize("field", ["maxretry", "caddy_maxretry"])
def test_zero_retry_is_refused(
    fake_exec: FakeExec, files: Path, field: Literal["maxretry", "caddy_maxretry"]
) -> None:
    runner = Runner(exec_fn=fake_exec)
    if field == "maxretry":
        results = fail2ban.apply_fail2ban(runner, caddy=True, maxretry="0")
    else:
        results = fail2ban.apply_fail2ban(runner, caddy=True, caddy_maxretry="0")
    assert results[0].status is Status.FAIL
    assert f"invalid {field}" in results[0].detail
    assert "strictly positive" in results[0].detail
    assert fake_exec.calls == []
    assert not (files / "jail.d" / "99-lhm.local").exists()


@pytest.mark.parametrize("value", ["3h", "3s", "3m", "3d", "3w", "1.5", "-1", "abc", ""])
@pytest.mark.parametrize("field", ["maxretry", "caddy_maxretry"])
def test_unit_suffixed_or_non_numeric_retry_is_refused(
    fake_exec: FakeExec, files: Path, field: Literal["maxretry", "caddy_maxretry"], value: str
) -> None:
    runner = Runner(exec_fn=fake_exec)
    if field == "maxretry":
        results = fail2ban.apply_fail2ban(runner, caddy=True, maxretry=value)
    else:
        results = fail2ban.apply_fail2ban(runner, caddy=True, caddy_maxretry=value)
    assert results[0].status is Status.FAIL
    assert f"invalid {field}" in results[0].detail
    assert "positive integer" in results[0].detail
    assert fake_exec.calls == []
    assert not (files / "jail.d" / "99-lhm.local").exists()


def test_valid_durations_and_retries_still_render() -> None:
    text = policy.desired_conf(
        bantime="3600", findtime="1h", maxretry="7", caddy=True, caddy_maxretry="9"
    )
    sshd = text.split("[sshd]")[1].split("[caddy]")[0]
    assert "bantime = 3600" in sshd
    assert "findtime = 1h" in sshd
    assert "maxretry = 7" in sshd
    assert "maxretry = 9" in text.split("[caddy]")[1]


def test_legacy_jail_local_is_never_written(fake_exec: Any, files: Path) -> None:
    legacy = files / "jail.local"
    legacy.parent.mkdir(parents=True)
    legacy.write_text("[dropbear]\nenabled = true\n", encoding="utf-8")
    with pytest.raises(policy.JailError, match="refusing to write"):
        policy.JailFiles(fail2ban.JAIL_DROPIN, legacy).write_managed(legacy, "overwritten")
    assert legacy.read_text(encoding="utf-8") == "[dropbear]\nenabled = true\n"


def test_apply_never_writes_the_legacy_jail_local(
    fake_exec: Any, files: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)

    written: list[Path] = []
    real = policy.write_dropin

    def spy(path: Path, content: str, mode: int | None = None) -> str:
        written.append(Path(path))
        return real(path, content, mode)

    legacy = files / "jail.local"
    legacy.parent.mkdir(parents=True)
    legacy.write_text("[dropbear]\nenabled = true\n", encoding="utf-8")
    monkeypatch.setattr(policy, "write_dropin", spy)
    _fake_tools(fake_exec)
    fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    assert written == [files / "jail.d" / "99-lhm.local"]
    assert legacy.read_text(encoding="utf-8") == "[dropbear]\nenabled = true\n"


def test_dry_run_records_no_commands(fake_exec: Any, files: Path) -> None:
    runner = Runner(dry_run=True, exec_fn=fake_exec)
    results = fail2ban.apply_fail2ban(runner)
    assert fake_exec.calls == []
    assert not (files / "jail.d" / "99-lhm.local").exists()
    assert [r.status for r in results] == [
        Status.PLANNED,
        Status.PLANNED,
        Status.PLANNED,
    ]
    planned = [" ".join(cmd) for cmd in runner.planned]
    assert any("apt-get install" in cmd and "fail2ban" in cmd for cmd in planned)
    assert "systemctl enable --now fail2ban" in planned


def test_dry_run_with_caddy_plans_both_files(
    fake_exec: Any, files: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    runner = Runner(dry_run=True, exec_fn=fake_exec)
    results = fail2ban.apply_fail2ban(runner, caddy=True)
    out = capsys.readouterr().out
    assert str(files / "jail.d" / "99-lhm.local") in out
    assert str(files / "filter.d" / "caddy-lhm.conf") in out
    assert "caddy jail enabled in the drop-in" in out
    assert "caddy jail disabled (pass --caddy)" not in out
    # install, drop-in, filter and the activation command are all planned.
    assert [r.status for r in results] == [
        Status.PLANNED,
        Status.PLANNED,
        Status.PLANNED,
        Status.PLANNED,
    ]
    assert fake_exec.calls == []


def test_plan_mentions_legacy_jail_local(
    fake_exec: Any, files: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fail2ban.apply_fail2ban(Runner(dry_run=True, exec_fn=fake_exec))
    out = capsys.readouterr().out
    assert "preserved untouched" in out
    assert "jail.d/*.local wins" in out


def test_caddy_warns_when_unit_cannot_be_probed(
    fake_exec: Any, files: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # In a dry-run the unit is never probed, so the plan warns instead.
    fail2ban.apply_fail2ban(Runner(dry_run=True, exec_fn=fake_exec), caddy=True)
    out = capsys.readouterr().out
    assert "WARNING" in out


def test_apply_installs_writes_and_verifies(
    fake_exec: Any, files: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    _mock_ssh_ports(fake_exec)
    fake_exec.responses.extend(
        [
            ("dpkg-query -W -f=${Status} fail2ban", 1, "", "not installed"),
            ("dpkg-query -W -f=${Status} nftables", 1, "", "not installed"),
            ("systemctl is-active fail2ban", 3, "inactive\n", ""),
            ("systemctl is-enabled fail2ban", 1, "disabled\n", ""),
            ("fail2ban-client status sshd", 0, JAIL_STATUS, ""),
            ("fail2ban-client get sshd bantime", 0, "28800\n", ""),
            ("fail2ban-client get sshd actions", 0, SSHD_ACTIONS_OUT, ""),
            (
                "fail2ban-client get sshd action nftables-multiport actionstart",
                0,
                SSHD_ACTIONSTART_22345,
                "",
            ),
            ("fail2ban-client -d", 0, DEBUG_DUMP, ""),
            ("nft --numeric list chain inet f2b-table f2b-chain", 0, NFT_SSHD_CHAIN_22345, ""),
        ]
    )
    results = fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    names = {r.name: r.status for r in results}
    dropin = files / "jail.d" / "99-lhm.local"
    assert names["install fail2ban nftables"] is Status.CHANGED
    assert names[f"write {dropin}"] is Status.CHANGED
    assert names["enable --now fail2ban"] is Status.CHANGED
    assert results[-5].status is Status.OK
    assert "currently banned: 1" in results[-5].detail
    assert "8h effective" in results[-4].detail
    assert "incrementing bans active" in results[-3].detail
    assert results[-2].name == "verify sshd ban port"
    assert results[-2].status is Status.OK
    assert "22345" in results[-2].detail
    assert results[-1].status is Status.SKIPPED
    content = dropin.read_text(encoding="utf-8")
    assert "port = 22345" in content
    assert "bantime.increment = true" in content
    assert not (files / "jail.local").exists()
    executed = [" ".join(call) for call in fake_exec.calls]
    assert any("apt-get install" in call and "nftables" in call for call in executed)
    assert "systemctl enable --now fail2ban" in executed
    assert "systemctl reload fail2ban" not in executed


def test_apply_caddy_writes_filter_and_enables_jail(
    fake_exec: Any, files: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    _fake_tools(fake_exec)
    fake_exec.responses.extend(
        [
            ("fail2ban-client status caddy", 0, "Status for the jail: caddy\n", ""),
            (
                "systemctl list-unit-files caddy.service",
                0,
                "caddy.service enabled enabled\n",
                "",
            ),
        ]
    )
    results = fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec), caddy=True)
    dropin = files / "jail.d" / "99-lhm.local"
    caddy_filter = files / "filter.d" / "caddy-lhm.conf"
    assert caddy_filter.is_file()
    assert "datepattern = {NONE}" in caddy_filter.read_text(encoding="utf-8")
    assert "enabled = true" in dropin.read_text(encoding="utf-8").split("[caddy]")[1]
    names = {r.name: r.status for r in results}
    assert names[f"write {caddy_filter}"] is Status.CHANGED
    assert names["verify caddy jail"] is Status.OK


CADDY_RUNTIME = '{"apps":{"http":{"servers":{"srv0":{"listen":[":443"]}}}}}'
CADDY_RUNTIME_PROBE = "fake-caddy-runtime-fingerprint"
DIRECT_GENERATION = "1" * 32


@pytest.fixture
def direct_access(files: Path, monkeypatch: pytest.MonkeyPatch) -> policy.DirectAccess:
    log = policy.CADDY_ACCESS_LOG
    log.parent.mkdir()
    log.parent.chmod(0o750)
    log.write_text(CADDY_26_401 + "\n", encoding="utf-8")
    log.chmod(0o640)

    def probe(runner: Runner) -> caddy_runtime.RunningConfig | None:
        result = runner.run([CADDY_RUNTIME_PROBE], check=False)
        if not result.ok or not result.stdout:
            return None
        digest = hashlib.sha256(result.stdout.encode()).hexdigest()
        return caddy_runtime.RunningConfig("1" * 32, digest, "edge.example", log, digest)

    monkeypatch.setattr(caddy_runtime, "running_config_fingerprint", probe)
    monkeypatch.setattr(fail2ban.secrets, "token_hex", lambda size: DIRECT_GENERATION)
    monkeypatch.setattr(policy.pwd, "getpwnam", lambda name: SimpleNamespace(pw_uid=os.getuid()))
    monkeypatch.setattr(
        caddy_guard,
        "trusted_log",
        lambda path, uid: path.is_file() and not path.stat().st_mode & 0o022,
    )
    digest = hashlib.sha256(CADDY_RUNTIME.encode()).hexdigest()
    return policy.DirectAccess(digest, ("/private",), DIRECT_GENERATION)


def _fake_access_tools(
    fake_exec: Any,
    *,
    runtime: str = CADDY_RUNTIME,
    verified: bool = True,
    missing_rule: bool = False,
    absent: bool = False,
    new_jail: str | None = None,
    old_jail: str | None = None,
    nft_cleanup: tuple[int, str] = (0, '{"nftables":[]}'),
    mismatch: str | None = None,
) -> Runner:
    _fake_tools(fake_exec, nft_chain=None)
    digest = hashlib.sha256(CADDY_RUNTIME.encode()).hexdigest()
    direct = policy.DirectAccess(digest, ("/private",), DIRECT_GENERATION)
    jail = old_jail or direct.jail
    chain = """table inet f2b-table {
    chain f2b-chain {
        type filter hook input priority -1; policy accept;
        meta l4proto tcp tcp dport 22345 ip saddr @addr-set-sshd reject
        tcp dport { 80, 443 } ip saddr @addr-set-caddy-lhm-access reject
        tcp dport { 80, 443 } ip6 saddr @addr6-set-caddy-lhm-access reject
        udp dport 443 ip saddr @addr-set-caddy-lhm-access-quic reject
        udp dport 443 ip6 saddr @addr6-set-caddy-lhm-access-quic reject
    }
}
"""
    if missing_rule:
        chain = chain.replace("udp dport 443 ip6 saddr @addr6-set-caddy-lhm-access-quic reject", "")
    effective = new_jail or direct.jail
    chain = chain.replace(policy.ACCESS_JAIL, effective)
    expected_regex = "(?P<ip4>mock-compiled-attested-regex)"
    guard = policy.access_guard(direct).replace("%%", "%")
    fake_exec.responses.extend(
        [
            ("systemctl is-enabled fail2ban", 1, "disabled\n", ""),
            ("/usr/bin/python3 -I -c", 0, expected_regex, ""),
            (CADDY_RUNTIME_PROBE, 0 if verified else 1, runtime, ""),
            (f"fail2ban-client status {jail}", 0, f"Status for the jail: {jail}\n", ""),
            (f"fail2ban-client status {effective}", 0, f"Status for the jail: {effective}\n", ""),
            (
                f"fail2ban-client get {effective} logpath",
                0,
                f"Current monitored log file(s):\n`- {policy.CADDY_ACCESS_LOG}\n",
                "",
            ),
            (
                f"fail2ban-client get {effective} actions",
                0,
                "The jail has the following actions:\nnftables-multiport, nftables-caddy-quic",
                "",
            ),
            (
                f"fail2ban-client get {effective} failregex",
                0,
                "The following regular expression are defined:\n"
                f"`- [0]: {'wrong' if mismatch == 'regex' else expected_regex}\n",
                "",
            ),
            (
                f"fail2ban-client get {effective} ignorecommand",
                0,
                "" if mismatch == "guard" else guard,
                "",
            ),
            ("nft --numeric list chain inet f2b-table f2b-chain", 0, chain, ""),
            ("nft --json list ruleset", nft_cleanup[0], nft_cleanup[1], ""),
        ]
    )

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        result = fake_exec(cmd, timeout)
        if cmd[:2] == ["fail2ban-client", "status"] and cmd[-1] in {jail, effective}:
            queried = cmd[-1]
            stopped = absent
            for call in fake_exec.calls:
                if call == ["fail2ban-client", "stop", queried]:
                    stopped = True
                if call == ["fail2ban-client", "reload", "--restart"]:
                    stopped = False
            if stopped:
                return subprocess.CompletedProcess(cmd, 1, "", f"jail '{queried}' does not exist")
        return result

    return Runner(exec_fn=execute)


@pytest.mark.parametrize("missing_rule", [False, True])
def test_auto_caddy_verifies_effective_firewall_and_exact_file(
    fake_exec: Any,
    files: Path,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
    missing_rule: bool,
) -> None:
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    runner = _fake_access_tools(fake_exec, missing_rule=missing_rule)
    results = fail2ban.apply_fail2ban(
        runner, caddy_direct=True, caddy_protected_paths=("/private",)
    )
    names = {r.name: r.status for r in results}
    assert names["verify caddy log path"] is Status.OK
    assert names["verify caddy nftables action"] is (Status.FAIL if missing_rule else Status.OK)
    assert ["fail2ban-client", "-t"] in fake_exec.calls
    assert not any("banip" in cmd for cmd in fake_exec.calls)
    if missing_rule:
        assert not fail2ban.JAIL_DROPIN.exists()
        assert not fail2ban.CADDY_ACCESS_FILTER.exists()
        assert ["fail2ban-client", "stop", direct_access.jail] in fake_exec.calls
        return
    dropin = fail2ban.JAIL_DROPIN.read_text(encoding="utf-8")
    section = dropin.split(f"[{direct_access.jail}]")[1]
    assert "enabled = true\n" in section
    assert "backend = polling\n" in section
    assert f"logpath = {policy.CADDY_ACCESS_LOG} tail\n" in section
    assert "usedns = no\n" in section
    assert "maxretry = 5\n" in section
    assert direct_access.digest in section
    assert "ignorecommand = " in section
    assert fail2ban.CADDY_ACCESS_FILTER.is_file()
    assert not fail2ban.CADDY_FILTER.exists()
    fake_exec.calls.clear()
    results = fail2ban.apply_fail2ban(runner)
    assert all(r.status is not Status.FAIL for r in results)
    assert ["fail2ban-client", "reload", "--restart"] not in fake_exec.calls


@pytest.mark.parametrize("unsafe", ["stale", "changed", "unmanaged", "unsafe-log", "missing"])
def test_auto_caddy_fails_closed_and_removes_own_stale_jail(
    fake_exec: Any,
    files: Path,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
    unsafe: str,
) -> None:
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    if unsafe == "unmanaged":
        monkeypatch.setattr(caddy_runtime, "running_config_fingerprint", lambda runner: None)
    elif unsafe == "unsafe-log":
        policy.CADDY_ACCESS_LOG.chmod(0o666)
    elif unsafe == "missing":
        policy.CADDY_ACCESS_LOG.unlink()
    changed = CADDY_RUNTIME.replace("443", "444")
    runner = _fake_access_tools(
        fake_exec,
        runtime=changed if unsafe in {"stale", "changed"} else CADDY_RUNTIME,
        verified=unsafe != "stale",
    )
    path = fail2ban.JAIL_DROPIN
    path.parent.mkdir(parents=True)
    desired = policy.desired_conf(bantime="16h", caddy_mode="file", direct=direct_access)
    path.write_text(desired, encoding="utf-8")
    fail2ban.apply_fail2ban(runner)
    assert f"[{direct_access.jail}]" not in path.read_text(encoding="utf-8")
    assert not fail2ban.CADDY_ACCESS_FILTER.exists()
    assert ["fail2ban-client", "stop", direct_access.jail] in fake_exec.calls
    assert ["fail2ban-client", "reload", "--restart"] in fake_exec.calls


def test_existing_legacy_journald_mode_is_not_migrated(
    fake_exec: Any,
    files: Path,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    _fake_access_tools(fake_exec)
    jail = fail2ban.JAIL_DROPIN
    jail.parent.mkdir(parents=True)
    legacy = policy.desired_conf(caddy=True)
    jail.write_text(legacy, encoding="utf-8")
    fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    assert jail.read_text(encoding="utf-8") == legacy
    assert fail2ban.CADDY_FILTER.is_file()
    assert not fail2ban.CADDY_ACCESS_FILTER.exists()


def test_caddy_never_infers_topology_from_managed_log_and_samples(
    fake_exec: Any,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    _fake_access_tools(fake_exec)
    fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    assert not fail2ban.CADDY_ACCESS_FILTER.exists()
    assert policy.ACCESS_JAIL not in fail2ban.JAIL_DROPIN.read_text(encoding="utf-8")
    assert [CADDY_RUNTIME_PROBE] not in fake_exec.calls


def test_revoke_caddy_attestation_stops_file_jail_without_legacy_fallback(
    fake_exec: Any,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    runner = _fake_access_tools(fake_exec)
    jail = fail2ban.JAIL_DROPIN
    jail.parent.mkdir(parents=True)
    desired = policy.desired_conf(bantime="16h", caddy_mode="file", direct=direct_access)
    jail.write_text(desired, encoding="utf-8")
    results = fail2ban.apply_fail2ban(runner, caddy_revoke_direct=True)
    assert all(r.status is not Status.FAIL for r in results)
    assert jail.read_text(encoding="utf-8") == policy.desired_conf(
        bantime="16h",
        caddy_mode="unmanaged",
    )
    assert ["fail2ban-client", "stop", direct_access.jail] in fake_exec.calls
    assert not fail2ban.CADDY_FILTER.exists()
    assert [CADDY_RUNTIME_PROBE] not in fake_exec.calls
    assert not any(cmd[0] == "dpkg-query" for cmd in fake_exec.calls)
    assert ["fail2ban-client", "reload", "--restart"] not in fake_exec.calls


def _seed_file_jail(direct: policy.DirectAccess) -> None:
    jail, filter_path = fail2ban.JAIL_DROPIN, fail2ban.CADDY_ACCESS_FILTER
    jail.parent.mkdir(parents=True)
    filter_path.parent.mkdir(parents=True)
    jail.write_text(policy.desired_conf(caddy_mode="file", direct=direct), encoding="utf-8")
    filter_path.write_text(
        policy.desired_caddy_filter(protected_paths=direct.protected_paths), encoding="utf-8"
    )


def test_max_access_regex_real_argv_and_redaction() -> None:
    paths = tuple(f"/{i:02d}" + "a" * 253 for i in range(32))
    direct = policy.DirectAccess("a" * 64, paths, DIRECT_GENERATION)
    parser = configparser.ConfigParser()
    parser.read_string(policy.desired_caddy_filter(protected_paths=paths))
    regex = parser["Definition"]["failregex"]
    assert len(regex) > 128 * 1024

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        if cmd[0] == "/usr/bin/python3":
            assert all(len(chunk.encode("ascii")) <= 65536 for chunk in cmd[4:])
            code = cmd[3].replace(
                "from fail2ban.server.failregex import FailRegex",
                "from types import SimpleNamespace; "
                "FailRegex = lambda text, useDns: SimpleNamespace(getRegex=lambda: text)",
            )
            return subprocess.run(
                [*cmd[:3], code, *cmd[4:]], capture_output=True, text=True, timeout=timeout
            )
        assert cmd[:3] == ["fail2ban-client", "get", direct.jail]
        output = (
            f"The following regular expression are defined:\n`- [0]: {regex}"
            if cmd[-1] == "failregex"
            else policy.access_guard(direct).replace("%%", "%")
        )
        return subprocess.CompletedProcess(cmd, 0, output, "")

    runner = Runner(exec_fn=execute)
    client.verify_access_policy(runner, direct)
    assert runner.history[0].cmd[4:] == ["<hidden>"] * ((len(regex) + 65535) // 65536)


@pytest.mark.parametrize("mode", ["ordinary", "reauthorize", "failed"])
def test_literal_path_approval_upgrade(
    fake_exec: Any, direct_access: policy.DirectAccess, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    direct = direct_access
    legacy = " ".join((direct.digest, direct.generation, *direct.protected_paths))
    old = f"{policy.ACCESS_JAIL}-{hashlib.sha256(legacy.encode()).hexdigest()[:24]}"
    _seed_file_jail(direct)
    jail = fail2ban.JAIL_DROPIN
    jail.write_text(jail.read_text().replace(direct.jail, old))
    assert policy.read_direct_access(jail.read_text()) == direct
    runner = _fake_access_tools(fake_exec, old_jail=old)
    plans: list[str] = []

    def confirm(plan: list[str]) -> bool:
        plans.extend(plan)
        return True

    monkeypatch.setattr(fail2ban, "confirm_once", confirm)
    if mode == "failed":
        fake_exec.responses.insert(0, ("fail2ban-client -t", 1, "", "invalid configuration"))
    explicit = mode != "ordinary"
    results = fail2ban.apply_fail2ban(
        runner,
        caddy_direct=explicit,
        caddy_protected_paths=direct.protected_paths if explicit else (),
    )
    assert ["fail2ban-client", "stop", old] in fake_exec.calls
    assert old not in jail.read_text()
    assert (results[-1].status is Status.FAIL) == (mode == "failed")
    if mode == "failed":
        assert ["fail2ban-client", "-t"] in fake_exec.calls
    if mode != "reauthorize":
        assert policy.read_direct_access(jail.read_text()) is None
        return
    assert direct.jail in jail.read_text()
    assert "single percent-encoding" in "\n".join(plans)
    fake_exec.calls.clear()
    assert all(r.status is not Status.FAIL for r in fail2ban.apply_fail2ban(runner))
    assert ["fail2ban-client", "reload", "--restart"] not in fake_exec.calls
    assert direct.jail in jail.read_text()


@pytest.mark.parametrize("leftover", ["set", "rule", "unreadable"])
def test_revoke_refuses_unverified_nft_cleanup_and_retains_retry_marker(
    fake_exec: Any,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
    leftover: str,
) -> None:
    _seed_file_jail(direct_access)
    name = f"addr6-set-{direct_access.jail}-quic"
    if leftover == "set":
        ruleset = {"nftables": [{"set": {"name": name, "table": "f2b-table"}}]}
    else:
        ruleset = {"nftables": [{"rule": {"expr": [{"match": {"right": f"@{name}"}}]}}]}
    cleanup = (1, "") if leftover == "unreadable" else (0, json.dumps(ruleset))
    runner = _fake_access_tools(fake_exec, nft_cleanup=cleanup)
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    result = fail2ban.apply_fail2ban(runner, caddy_revoke_direct=True)[-1]
    assert result.status is Status.FAIL and "nftables" in result.detail
    revoked = fail2ban.JAIL_DROPIN.read_text()
    assert f"[{direct_access.jail}]" not in revoked
    assert recovery.pending_access_cleanup(revoked) == direct_access.jail
    assert ["fail2ban-client", "reload", "--restart"] not in fake_exec.calls
    fake_exec.responses.insert(0, ("nft --json list ruleset", 0, '{"nftables":[]}', ""))
    assert fail2ban.apply_fail2ban(runner, caddy_revoke_direct=True)[-1].status is Status.CHANGED
    assert recovery.pending_access_cleanup(fail2ban.JAIL_DROPIN.read_text()) is None


def test_revocation_fsync_orders_marker_stop_and_clear(
    fake_exec: Any,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_file_jail(direct_access)
    runner = _fake_access_tools(fake_exec)
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    observed: list[tuple[str | None, bool]] = []
    sync = recovery.fsync_dir

    def record_sync(path: Path) -> None:
        assert path == fail2ban.JAIL_DROPIN.parent
        sync(path)
        pending = recovery.pending_access_cleanup(fail2ban.JAIL_DROPIN.read_text())
        stopped = ["fail2ban-client", "stop", direct_access.jail] in fake_exec.calls
        observed.append((pending, stopped))

    monkeypatch.setattr(recovery, "fsync_dir", record_sync)
    assert fail2ban.apply_fail2ban(runner, caddy_revoke_direct=True)[-1].status is Status.CHANGED
    assert observed == [(direct_access.jail, False), (None, True)]


def test_revoke_does_not_stop_when_marker_fsync_fails(
    fake_exec: Any,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_file_jail(direct_access)
    runner = _fake_access_tools(fake_exec)
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)

    def failed_fsync(path: Path) -> None:
        raise OSError("fsync failed")

    monkeypatch.setattr(recovery, "fsync_dir", failed_fsync)
    assert fail2ban.apply_fail2ban(runner, caddy_revoke_direct=True)[-1].status is Status.FAIL
    assert not any(cmd[:2] == ["fail2ban-client", "stop"] for cmd in fake_exec.calls)


@pytest.mark.parametrize("override", ["filter", "precedence"])
def test_rechecks_override_after_config_validation_before_reload(
    fake_exec: Any,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
    override: str,
) -> None:
    host = _fake_access_tools(fake_exec)
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    external = (
        fail2ban.CADDY_ACCESS_FILTER.with_suffix(".local")
        if override == "filter"
        else fail2ban.JAIL_DROPIN.parent / "zzz-unmanaged.local"
    )

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        if cmd == ["fail2ban-client", "-t"]:
            external.write_text("[caddy]\nenabled = true\n")
        return host.exec_fn(cmd, timeout)

    results = fail2ban.apply_fail2ban(
        Runner(exec_fn=execute),
        caddy_direct=True,
        caddy_protected_paths=direct_access.protected_paths,
    )
    assert results[-1].status is Status.FAIL
    assert "override" in results[-1].detail or "precedence" in results[-1].detail
    assert external.exists()
    assert not fail2ban.JAIL_DROPIN.exists()
    assert ["fail2ban-client", "reload", "--restart"] not in fake_exec.calls


def test_reload_failure_restores_prior_ssh_without_resurrecting_revoked_caddy(
    fake_exec: Any,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    old = direct_access
    new = policy.DirectAccess(old.digest, old.protected_paths, "2" * 32)
    _seed_file_jail(old)
    jail_path = fail2ban.JAIL_DROPIN
    jail_path.write_text(policy.desired_conf(bantime="16h", caddy_mode="file", direct=old))
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    monkeypatch.setattr(fail2ban.secrets, "token_hex", lambda size: new.generation)
    host = _fake_access_tools(fake_exec, new_jail=new.jail)
    reloads: list[str] = []

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        result = host.exec_fn(cmd, timeout)
        if cmd == ["fail2ban-client", "reload", "--restart"]:
            reloads.append(jail_path.read_text())
            if len(reloads) == 1:
                return subprocess.CompletedProcess(cmd, 1, "", "reload failed")
        return result

    results = fail2ban.apply_fail2ban(
        Runner(exec_fn=execute),
        caddy_direct=True,
        caddy_protected_paths=old.protected_paths,
    )
    assert results[-1].status is Status.FAIL
    assert len(reloads) == 2
    assert new.jail in reloads[0]
    assert reloads[1] == policy.desired_conf(bantime="16h", caddy_mode="unmanaged")
    assert all(old.jail not in conf for conf in reloads)
    assert ["fail2ban-client", "stop", new.jail] in fake_exec.calls


@pytest.mark.parametrize("mismatch", ["regex", "guard"])
def test_bad_live_policy_is_revoked_even_with_same_policy_identity(
    fake_exec: Any,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
    mismatch: str,
) -> None:
    _seed_file_jail(direct_access)
    runner = _fake_access_tools(fake_exec, mismatch=mismatch)
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    results = fail2ban.apply_fail2ban(runner, bantime="16h")
    assert results[-1].status is Status.FAIL
    assert mismatch in results[-1].detail
    assert ["fail2ban-client", "stop", direct_access.jail] in fake_exec.calls
    assert fail2ban.JAIL_DROPIN.read_text() == policy.desired_conf(caddy_mode="unmanaged")


def test_restore_ssh_atomically_preserves_pending_new_jail_cleanup(
    fake_exec: Any,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = fail2ban.JAIL_DROPIN
    path.parent.mkdir(parents=True)
    previous = policy.desired_conf(bantime="16h")
    path.write_text(previous)
    runner = _fake_access_tools(fake_exec, mismatch="guard", nft_cleanup=(1, ""))
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    original = policy.JailFiles.write_managed
    rollback = recovery.rollback_file
    replacements: list[str] = []

    def write(self: policy.JailFiles, path_to_write: Path, content: str, **kwargs: Any) -> str:
        result = original(self, path_to_write, content, **kwargs)
        if path_to_write == path:
            replacements.append(path.read_text())
        return result

    def restore(path_to_restore: Path, *, backup: Path | None = None) -> Path:
        assert path_to_restore != path, "must not replace the jail file with an unmarked backup"
        return rollback(path_to_restore, backup=backup)

    monkeypatch.setattr(policy.JailFiles, "write_managed", write)
    monkeypatch.setattr(recovery, "rollback_file", restore)
    results = fail2ban.apply_fail2ban(
        runner, caddy_direct=True, caddy_protected_paths=direct_access.protected_paths
    )
    assert results[-1].status is Status.FAIL
    assert len(replacements) >= 3
    assert all(
        recovery.pending_access_cleanup(text) == direct_access.jail for text in replacements[1:]
    )
    assert "bantime = 16h" in replacements[-1]
    assert f"[{direct_access.jail}]" not in replacements[-1]


@pytest.mark.parametrize("request_type", ["direct", "ssh", "default"])
def test_apply_with_pending_cleanup_cannot_report_ignored_settings_as_success(
    fake_exec: Any,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
    request_type: str,
) -> None:
    _seed_file_jail(direct_access)
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    pending = recovery.record_access_revocation(
        policy.JailFiles(fail2ban.JAIL_DROPIN, fail2ban.LEGACY_JAIL_LOCAL),
        fail2ban.JAIL_DROPIN.read_text(),
        direct_access.jail,
    )
    assert recovery.pending_access_cleanup(pending) == direct_access.jail
    host = _fake_access_tools(fake_exec)
    fake_exec.responses.insert(0, ("nft --json list ruleset", 0, '{"nftables":[]}', ""))
    direct = request_type == "direct"
    results = fail2ban.apply_fail2ban(
        host,
        bantime="16h" if request_type == "ssh" else policy.SSHD_BANTIME,
        caddy_direct=direct,
        caddy_protected_paths=direct_access.protected_paths if direct else (),
    )
    assert results[-1].status is Status.FAIL and "rerun" in results[-1].detail
    assert recovery.pending_access_cleanup(fail2ban.JAIL_DROPIN.read_text()) is None
    assert "bantime = 16h" not in fail2ban.JAIL_DROPIN.read_text()
    assert [CADDY_RUNTIME_PROBE] not in fake_exec.calls
    assert ["fail2ban-client", "reload", "--restart"] not in fake_exec.calls


@pytest.mark.parametrize("fail_at", ["install", "config-test"])
@pytest.mark.parametrize("previously_absent", [True, False])
def test_first_install_autostart_is_reversed_on_failure_before_activation(
    fake_exec: Any,
    files: Path,
    monkeypatch: pytest.MonkeyPatch,
    fail_at: str,
    previously_absent: bool,
) -> None:
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    installed, active = False, False
    enable = "not-found" if previously_absent else "enabled-runtime"
    initial_enable = enable

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        response = fake_exec(cmd, timeout)
        if cmd[0] == "/usr/sbin/nft":
            return response

        def result(code: int = 0, text: str = "") -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(cmd, code, text, "")

        nonlocal installed, active, enable
        if cmd in (
            ["systemctl", "is-active", "ssh.socket"],
            ["systemctl", "is-active", "sshd.socket"],
        ):
            return result(3, "inactive\n")
        if cmd == ["ss", "-tlnp"]:
            return result(0, SS_PORT_22345)
        if cmd == ["dpkg-query", "-W", "-f=${Status}", "fail2ban"]:
            return result(1)
        if cmd == ["systemctl", "is-active", "fail2ban"]:
            if enable == "not-found":
                return result(4, "unknown")
            return result(0, "active") if active else result(3, "inactive")
        if cmd == ["systemctl", "is-enabled", "fail2ban"]:
            return result(1 if enable in {"not-found", "disabled"} else 0, enable)
        if cmd == ["systemctl", "show", "--property=LoadState", "--value", "fail2ban"]:
            return result(0, "not-found" if enable == "not-found" else "loaded")
        if cmd[:4] == ["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install"]:
            installed, active, enable = True, True, "enabled"
            return result(1 if fail_at == "install" else 0)
        if cmd == ["fail2ban-client", "-t"]:
            return result(1)
        if cmd == ["systemctl", "stop", "fail2ban"]:
            active = False
        if cmd == ["systemctl", "disable", "fail2ban"]:
            enable = "disabled"
        if cmd == ["systemctl", "enable", "--runtime", "fail2ban"]:
            enable = "enabled-runtime"
        return result()

    results = fail2ban.apply_fail2ban(Runner(exec_fn=execute))
    assert results[-1].status is Status.FAIL
    assert "packages may remain" in results[-1].detail
    assert installed and not active
    assert enable == ("disabled" if previously_absent else initial_enable)
    assert not fail2ban.JAIL_DROPIN.exists()
    assert ["fail2ban-client", "reload", "--restart"] not in fake_exec.calls
    assert ["systemctl", "enable", "--now", "fail2ban"] not in fake_exec.calls


@pytest.mark.parametrize("boot_state", ["enabled", "disabled", "enabled-runtime"])
@pytest.mark.parametrize("fail_at", ["enable", "verify"])
def test_activation_failure_restores_boot_and_active_state_independently(
    fake_exec: Any,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
    boot_state: str,
    fail_at: str,
) -> None:
    host = _fake_access_tools(fake_exec, mismatch="guard")
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    active, enable = False, boot_state

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        nonlocal active, enable
        result = host.exec_fn(cmd, timeout)
        if cmd == ["systemctl", "is-active", "fail2ban"]:
            state = "active" if active else "inactive"
            return subprocess.CompletedProcess(cmd, 0 if active else 3, state)
        if cmd == ["systemctl", "is-enabled", "fail2ban"]:
            return subprocess.CompletedProcess(cmd, 0 if enable != "disabled" else 1, enable)
        if cmd == ["systemctl", "enable", "--now", "fail2ban"]:
            active, enable = True, "enabled"
            if fail_at == "enable":
                return subprocess.CompletedProcess(cmd, 1, "", "partially applied")
        elif cmd == ["systemctl", "stop", "fail2ban"]:
            active = False
        elif cmd == ["systemctl", "disable", "fail2ban"]:
            enable = "disabled"
        elif cmd == ["systemctl", "enable", "--runtime", "fail2ban"]:
            enable = "enabled-runtime"
        return result

    results = fail2ban.apply_fail2ban(
        Runner(exec_fn=execute),
        caddy_direct=True,
        caddy_protected_paths=direct_access.protected_paths,
    )
    assert results[-1].status is Status.FAIL
    assert not active and enable == boot_state


def test_explicit_reassurance_uses_new_ticket_namespace_even_for_same_config(
    fake_exec: Any,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    old = direct_access
    new = policy.DirectAccess(old.digest, old.protected_paths, "2" * 32)
    _seed_file_jail(old)
    runner = _fake_access_tools(fake_exec, new_jail=new.jail)
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    monkeypatch.setattr(fail2ban.secrets, "token_hex", lambda size: new.generation)
    results = fail2ban.apply_fail2ban(
        runner, caddy_direct=True, caddy_protected_paths=old.protected_paths
    )
    assert all(r.status is not Status.FAIL for r in results)
    assert old.jail != new.jail
    assert ["fail2ban-client", "stop", old.jail] in fake_exec.calls
    assert fail2ban.inspect(runner)["caddy_jail"] == new.jail
    assert fail2ban.inspect(runner)["caddy_mode"] == "file"


def test_unchanged_policy_restarts_a_stopped_file_jail(
    fake_exec: Any,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_file_jail(direct_access)
    runner = _fake_access_tools(fake_exec, absent=True)
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    before = fail2ban.JAIL_DROPIN.read_bytes()
    results = fail2ban.apply_fail2ban(runner)
    assert all(r.status is not Status.FAIL for r in results)
    assert ["fail2ban-client", "reload", "--restart"] in fake_exec.calls
    assert fail2ban.JAIL_DROPIN.read_bytes() == before


def test_file_config_validation_failure_restores_previous_ssh_and_filter(
    fake_exec: Any,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = _fake_access_tools(fake_exec)
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    fake_exec.responses.insert(0, ("fail2ban-client -t", 1, "", "invalid full configuration"))
    jail, filter_path = fail2ban.JAIL_DROPIN, fail2ban.CADDY_ACCESS_FILTER
    jail.parent.mkdir(parents=True)
    filter_path.parent.mkdir(parents=True)
    jail.write_text(policy.desired_conf(bantime="16h"), encoding="utf-8")
    filter_path.write_text(
        policy.desired_caddy_filter(protected_paths=("/previous",)), encoding="utf-8"
    )
    baseline = (jail.read_bytes(), filter_path.read_bytes())
    results = fail2ban.apply_fail2ban(
        runner, caddy_direct=True, caddy_protected_paths=direct_access.protected_paths
    )
    assert results[-1].status is Status.FAIL
    assert (jail.read_bytes(), filter_path.read_bytes()) == baseline
    assert ["fail2ban-client", "reload", "--restart"] not in fake_exec.calls


def test_apply_does_not_interleave_with_caddy_transaction(fake_exec: Any, files: Path) -> None:
    with locked_target(caddy_files.CADDYFILE.parent):
        (result,) = fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    assert result.status is Status.FAIL
    assert "locked" in result.detail
    assert fake_exec.calls == []


@pytest.mark.parametrize("installed", [False, True])
@pytest.mark.parametrize("output", ['{"nftables":[{"chain":{"name":"LHM-orphan"}}]}', None])
def test_fail2ban_requires_nft_evidence_before_writes(
    fake_exec: FakeExec,
    files: Path,
    monkeypatch: pytest.MonkeyPatch,
    installed: bool,
    output: str | None,
) -> None:
    _fake_tools(fake_exec, active=installed)
    if not installed:
        fake_exec.responses.insert(0, ("dpkg-query", 1, "", "not installed"))
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        if cmd[0] == "/usr/sbin/nft":
            with pytest.raises(BlockingIOError), locked_target(firewall.UFW_LOCK_TARGET):
                pytest.fail("unlocked nft probe")
            return subprocess.CompletedProcess(cmd, int(output is None), output or "", "")
        return fake_exec(cmd, timeout)

    results = fail2ban.apply_fail2ban(Runner(exec_fn=execute))
    assert results[-1].status is Status.FAIL
    assert "LHM-" in results[-1].detail
    assert not fail2ban.JAIL_DROPIN.exists()
    assert not any("apt-get" in cmd and "install" in cmd for cmd in fake_exec.calls)


def test_apply_blocks_docker_transaction(fake_exec: FakeExec, files: Path) -> None:
    with locked_target(firewall.UFW_LOCK_TARGET):
        (result,) = fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    assert result.status is Status.FAIL
    assert not fake_exec.calls


def test_apply_checks_journal_under_lock(
    fake_exec: FakeExec, files: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unreadable() -> None:
        with pytest.raises(BlockingIOError), locked_target(firewall.UFW_LOCK_TARGET):
            pytest.fail("journal read outside firewall lock")
        raise ValueError("invalid state")

    monkeypatch.setattr(docker_persistent, "read_state", unreadable)
    (result,) = fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    assert result.status is Status.FAIL
    assert "Docker policy" in result.detail
    assert not fake_exec.calls


def test_apply_keeps_locks_through_final_verification(
    fake_exec: Any,
    files: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_tools(fake_exec)
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    verified = False

    def execute(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        nonlocal verified
        if cmd == ["fail2ban-client", "status", "sshd"]:
            verified = True
            for path in (
                caddy_files.CADDYFILE.parent,
                fail2ban.JAIL_DROPIN.parents[1],
                firewall.UFW_LOCK_TARGET,
            ):
                with pytest.raises(BlockingIOError), locked_target(path):
                    pytest.fail("verification must still hold all locks")
        return fake_exec(cmd, timeout)

    results = fail2ban.apply_fail2ban(Runner(exec_fn=execute))
    assert all(r.status is not Status.FAIL for r in results)
    assert verified


@pytest.mark.parametrize("revoke", [False, True])
def test_caddy_stop_serializes_with_firewall(
    fake_exec: FakeExec, direct_access: policy.DirectAccess, revoke: bool
) -> None:
    _seed_file_jail(direct_access)
    runner = _fake_access_tools(fake_exec)
    before = fail2ban.JAIL_DROPIN.read_bytes()
    with (
        locked_target(caddy_files.CADDYFILE.parent),
        locked_target(firewall.UFW_LOCK_TARGET),
        pytest.raises(BlockingIOError),
    ):
        fail2ban.stop_managed_caddy_access(runner, revoke=revoke)
    assert fail2ban.JAIL_DROPIN.read_bytes() == before
    assert not fake_exec.calls


def test_caddy_transition_can_revoke_only_the_file_jail(
    fake_exec: Any,
    direct_access: policy.DirectAccess,
) -> None:
    _seed_file_jail(direct_access)
    dropin = fail2ban.JAIL_DROPIN
    dropin.write_text(
        policy.desired_conf(bantime="16h", caddy_mode="file", direct=direct_access),
        encoding="utf-8",
    )
    runner = _fake_access_tools(fake_exec)
    with locked_target(caddy_files.CADDYFILE.parent):
        assert fail2ban.stop_managed_caddy_access(runner, revoke=True)
    assert dropin.read_text(encoding="utf-8") == policy.desired_conf(
        bantime="16h",
        caddy_mode="unmanaged",
    )
    assert ["fail2ban-client", "stop", direct_access.jail] in fake_exec.calls
    assert ["nft", "--json", "list", "ruleset"] in fake_exec.calls
    assert ["fail2ban-client", "reload", "--restart"] not in fake_exec.calls


def test_apply_reprobes_running_attestation_after_confirmation(
    fake_exec: Any,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = _fake_access_tools(fake_exec)

    def confirm(plan: list[str]) -> bool:
        fake_exec.responses.insert(0, (CADDY_RUNTIME_PROBE, 0, '{"changed":true}', ""))
        return True

    monkeypatch.setattr(fail2ban, "confirm_once", confirm)
    results = fail2ban.apply_fail2ban(
        runner, caddy_direct=True, caddy_protected_paths=direct_access.protected_paths
    )
    assert results[-1].status is Status.FAIL
    assert "eligibility changed" in results[-1].detail
    assert not fail2ban.JAIL_DROPIN.exists()


@pytest.mark.parametrize(("rc", "state"), [(1, ""), (3, "activating"), (0, ""), (4, "unknown")])
def test_unknown_fail2ban_service_status_cannot_trigger_activation(
    fake_exec: Any,
    files: Path,
    rc: int,
    state: str,
) -> None:
    _fake_tools(fake_exec)
    fake_exec.responses.insert(0, ("systemctl is-active fail2ban", rc, state, ""))
    (result,) = fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    assert result.status is Status.FAIL
    assert "cannot determine stable" in result.detail
    assert not fail2ban.JAIL_DROPIN.exists()
    assert not any(cmd[:2] == ["systemctl", "enable"] for cmd in fake_exec.calls)


@pytest.mark.parametrize(("extra", "status"), [("b''", 42), ("b'\\xff'", 0), ("b'x'*2**20", 0)])
def test_isolated_access_guard(extra: str, status: int) -> None:
    direct = policy.DirectAccess("a" * 64, ("/private",), DIRECT_GENERATION)
    command = policy.access_guard(direct)
    assert len(command.encode()) < 65536
    python = shlex.split(shlex.split(command)[2])[3]
    payload = re.search(r"b64decode\('([A-Za-z0-9+/=]+)'\)", python)
    assert payload
    script = base64.b64decode(payload[1]).decode()
    assert "from lhm" not in script and '"/usr/bin/systemctl"' in script
    output = b"ActiveState=active\nLoadState=loaded\nMainPID=2\nInvocationID=" + b"1" * 32
    fake = f"import os; os.write(1, {output!r} + b'\\n' + {extra})"
    script = script.replace('"/usr/bin/systemctl"', f"sys.executable, '-I', '-c', {fake!r}")
    script = script.replace(
        'if __name__ == "__main__":',
        """
pwd.getpwnam = lambda name: type("User", (), {"pw_uid": 7})
trusted_log = lambda path, uid: True
runtime_digest = lambda path, pid: sys.argv[1]
if __name__ == "__main__":""",
    )
    cmd = ["/usr/bin/python3", "-I", "-S", "-c", script, direct.digest, "/socket", "/log"]
    result = Runner().stream(cmd, check=False)
    assert (result.returncode, result.stdout, result.stderr) == (status, b"", b"")


def test_guard_reopens_rotated_file_and_refuses_writable_or_symlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    directory = tmp_path / "caddy"
    directory.mkdir(mode=0o750)
    log = directory / "access.log"
    log.write_text("first\n", encoding="utf-8")
    log.chmod(0o640)
    original = os.fstat

    def ancestors(fd: int) -> os.stat_result:
        meta = original(fd)
        path = Path(os.readlink(f"/proc/self/fd/{fd}"))
        if path not in {directory, log}:
            fields = list(meta)
            fields[0] = meta.st_mode & ~0o022
            fields[4] = 0
            return os.stat_result(fields)
        return meta

    monkeypatch.setattr(caddy_guard.os, "fstat", ancestors)
    assert caddy_guard.trusted_log(log, os.getuid())
    original_log = log.rename(directory / "rolled.log")
    log.write_text("rotated\n", encoding="utf-8")
    log.chmod(0o640)
    assert caddy_guard.trusted_log(log, os.getuid())
    assert not caddy_guard.trusted_log(log, os.getuid() + 1)
    log.chmod(0o660)
    assert not caddy_guard.trusted_log(log, os.getuid())
    log.unlink()
    log.symlink_to(original_log)
    with pytest.raises(OSError):
        caddy_guard.trusted_log(log, os.getuid())


def test_guard_binds_unix_admin_response_to_main_pid(tmp_path: Path) -> None:
    body = b'{"apps":{}}'
    with ExitStack() as cleanup, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        # Keep the filesystem socket below sun_path's limit even with a long TMPDIR.
        directory = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
        cleanup.callback(os.close, directory)
        path = Path(f"/proc/self/fd/{directory}/admin.sock")
        server.bind(str(path))
        cleanup.callback(path.unlink)
        server.listen()
        server.settimeout(2)
        with pytest.raises(ValueError, match="wrong Caddy admin socket peer"):
            caddy_guard.runtime_digest(str(path), os.getpid() + 1)
        stale, _ = server.accept()
        stale.close()

        def respond() -> None:
            connection, _ = server.accept()
            with connection:
                connection.settimeout(2)
                assert connection.recv(1024).startswith(b"GET /config/ HTTP/1.0")
                connection.sendall(b"HTTP/1.0 200 OK\r\n\r\n" + body + b"\n")

        with ThreadPoolExecutor(max_workers=1) as executor:
            response = executor.submit(respond)
            expected = hashlib.sha256(body).hexdigest()
            assert caddy_guard.runtime_digest(str(path), os.getpid()) == expected
            response.result(timeout=2)


def test_guard_rejects_service_replaced_during_admin_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    states = iter([(42, "a" * 32), (43, "b" * 32)])
    monkeypatch.setattr(caddy_guard, "service", lambda: next(states))
    monkeypatch.setattr(caddy_guard.pwd, "getpwnam", lambda name: SimpleNamespace(pw_uid=7))
    monkeypatch.setattr(caddy_guard, "trusted_log", lambda path, uid: True)
    monkeypatch.setattr(caddy_guard, "runtime_digest", lambda path, pid: "2" * 64)
    assert not caddy_guard.permits("2" * 64, "/socket", tmp_path / "access.log")


@pytest.mark.parametrize("path", ["/admin/../login", "/login?token=x", "/api/*", "/a//b"])
def test_direct_attestation_refuses_nonliteral_paths(
    fake_exec: Any,
    files: Path,
    path: str,
) -> None:
    (result,) = fail2ban.apply_fail2ban(
        Runner(exec_fn=fake_exec), caddy_direct=True, caddy_protected_paths=(path,)
    )
    assert result.status is Status.FAIL
    assert "literal protected paths" in result.detail
    assert fake_exec.calls == []


def test_auto_caddy_refuses_single_retry(
    fake_exec: Any,
    files: Path,
    direct_access: policy.DirectAccess,
) -> None:
    _fake_access_tools(fake_exec)
    (result,) = fail2ban.apply_fail2ban(
        Runner(exec_fn=fake_exec),
        caddy_maxretry="1",
        caddy_direct=True,
        caddy_protected_paths=("/private",),
    )
    assert result.status is Status.FAIL
    assert "at least 2" in result.detail
    assert not fail2ban.JAIL_DROPIN.exists()


@pytest.mark.parametrize("relative", ["jail.conf", "jail.local", "jail.d/admin.local"])
def test_external_caddy_jail_remains_authoritative(
    fake_exec: Any,
    files: Path,
    direct_access: policy.DirectAccess,
    monkeypatch: pytest.MonkeyPatch,
    relative: str,
) -> None:
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    _fake_access_tools(fake_exec)
    external = files / relative
    external.parent.mkdir(parents=True, exist_ok=True)
    baseline = "[caddy]\nenabled = true\n"
    external.write_text(baseline, encoding="utf-8")
    fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec), caddy=True)
    assert external.read_text(encoding="utf-8") == baseline
    assert "\n[caddy" not in fail2ban.JAIL_DROPIN.read_text(encoding="utf-8")
    assert not fail2ban.CADDY_FILTER.exists()
    assert not fail2ban.CADDY_ACCESS_FILTER.exists()


def test_refuses_unmanaged_file_at_managed_jail_path(fake_exec: Any, files: Path) -> None:
    path = fail2ban.JAIL_DROPIN
    path.parent.mkdir(parents=True)
    baseline = "[caddy]\nenabled = true\n"
    path.write_text(baseline, encoding="utf-8")
    (result,) = fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    assert result.status is Status.FAIL
    assert "unmanaged" in result.detail
    assert path.read_text(encoding="utf-8") == baseline
    assert fake_exec.calls == []


def test_restart_jails_when_already_active(
    fake_exec: Any, files: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A plain `systemctl reload` leaves the jail with no action (see _activate).

    fail2ban 1.0.2 reload never runs actionstart, and when banaction resolves to
    a new action name it deletes both the old and the new action: the jail then
    has no action at all, every ban only lands in the DB and the nftables table
    is never created.
    """
    (files / "jail.d").mkdir(parents=True)
    (files / "jail.d" / "99-lhm.local").write_text(policy.JAIL_HEADER, encoding="utf-8")
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    _fake_tools(fake_exec, active=True)
    results = fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    executed = [" ".join(call) for call in fake_exec.calls]
    assert "fail2ban-client reload --restart" in executed
    # The failure mode: neither a unit reload nor a jail-less `fail2ban-client
    # reload` re-runs the action's actionstart, which creates the nftables table.
    assert "systemctl reload fail2ban" not in executed
    # A bare `fail2ban-client reload` (no --restart) keeps the broken action.
    reloads = [call for call in executed if call.startswith("fail2ban-client reload")]
    assert reloads == ["fail2ban-client reload --restart"]
    assert "systemctl enable --now fail2ban" not in executed
    assert {r.name: r.status for r in results}["reload --restart fail2ban"] is Status.CHANGED


def test_restart_path_enables_when_inactive(
    fake_exec: Any, files: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (files / "jail.d").mkdir(parents=True)
    (files / "jail.d" / "99-lhm.local").write_text(policy.JAIL_HEADER, encoding="utf-8")
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    _fake_tools(fake_exec, active=False)
    fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    executed = [" ".join(call) for call in fake_exec.calls]
    assert "systemctl enable --now fail2ban" in executed
    assert "fail2ban-client reload --restart" not in executed
    assert "systemctl reload fail2ban" not in executed


def test_second_run_is_idempotent(
    fake_exec: Any, files: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dropin = files / "jail.d" / "99-lhm.local"
    dropin.parent.mkdir(parents=True)
    dropin.write_text(policy.desired_conf(), encoding="utf-8")
    dbfile = files.parent / "lib" / "fail2ban.sqlite3"
    dbfile.parent.mkdir(parents=True)
    dbfile.write_bytes(b"db")
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    _fake_tools(fake_exec)
    results = fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    statuses = [r.status for r in results]
    # install, write drop-in and reload are skipped; the caddy jail is not enabled.
    assert statuses.count(Status.SKIPPED) == 4
    assert results[-5].status is Status.OK
    assert results[-2].name == "verify sshd ban port"
    assert results[-2].status is Status.OK
    assert not (dropin.parent / "99-lhm.local.bak").exists()
    executed = [" ".join(call) for call in fake_exec.calls]
    assert not any("apt-get install" in call for call in executed)
    assert "systemctl enable --now fail2ban" not in executed
    assert "fail2ban-client reload --restart" not in executed
    assert "systemctl reload fail2ban" not in executed


def test_verify_fails_without_sshd_jail(
    fake_exec: Any, files: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    _mock_ssh_ports(fake_exec)
    fake_exec.responses.extend(
        [
            ("dpkg-query", 0, "install ok installed", ""),
            ("systemctl is-active fail2ban", 0, "active\n", ""),
            ("fail2ban-client status sshd", 1, "", "Sorry but the jail 'sshd' does not exist"),
        ]
    )
    results = fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    assert results[-1].status is Status.FAIL
    assert "does not exist" in results[-1].detail


@pytest.mark.parametrize(
    ("rc", "stderr"),
    [
        (127, "fail2ban-client: command not found"),
        (124, "fail2ban-client: timed out"),
    ],
)
def test_verify_fails_closed_when_client_missing_or_timed_out(
    rc: int, stderr: str, fake_exec: Any, files: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Required verification probes must FAIL (never SKIP) on missing binary or timeout."""
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    _mock_ssh_ports(fake_exec)
    fake_exec.responses.extend(
        [
            ("dpkg-query", 0, "install ok installed", ""),
            ("systemctl is-active fail2ban", 3, "inactive\n", ""),
            ("fail2ban-client -t", 0, "", ""),
            ("fail2ban-client status sshd", rc, "", stderr),
        ]
    )
    results = fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    verify_step = next(r for r in results if r.name == "verify sshd jail")
    assert verify_step.status is Status.FAIL
    assert f"rc={rc}" in verify_step.detail


def test_verify_skips_bantime_when_client_cannot_read(
    fake_exec: Any, files: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    _fake_tools(fake_exec)
    fake_exec.responses.insert(
        0, ("fail2ban-client get sshd bantime", 255, "", "permission denied")
    )
    results = fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    names = {r.name: r.status for r in results}
    assert names["verify bantime"] is Status.SKIPPED


def test_inspect_reports_new_paths(fake_exec: Any, files: Path) -> None:
    _fake_tools(fake_exec)
    state = fail2ban.inspect(Runner(exec_fn=fake_exec))
    assert state["jail_dropin"] == str(files / "jail.d" / "99-lhm.local")
    assert state["caddy_filter"] == str(files / "filter.d" / "caddy-lhm.conf")
    assert state["jail_current"] is False
    # no drop-in yet, so the caddy jail state is simply unknown.
    assert state["caddy_enabled"] is None
    assert state["caddy_filter_present"] is False
    assert state["legacy_jail_local_present"] is False
    assert state["dbfile_present"] is False


@pytest.mark.parametrize(
    ("custom_dbfile", "probe_errno"),
    [(False, errno.EACCES), (True, errno.EACCES), (False, errno.EIO), (True, errno.ESTALE)],
)
def test_query_reports_inaccessible_paths_as_unverifiable(
    fake_exec: Any,
    files: Path,
    monkeypatch: pytest.MonkeyPatch,
    custom_dbfile: bool,
    probe_errno: int,
) -> None:
    from lhm import checkers, cli_query

    dropin = fail2ban.JAIL_DROPIN
    dropin.parent.mkdir(parents=True)
    direct = policy.DirectAccess("a" * 64, ("/private",), DIRECT_GENERATION)
    dropin.write_text(policy.desired_conf(caddy_mode="file", direct=direct), encoding="utf-8")
    filter_path = fail2ban.CADDY_ACCESS_FILTER
    dbfile = files / "custom.sqlite3" if custom_dbfile else fail2ban.DBFILE
    if custom_dbfile:
        fake_exec.responses.append(("fail2ban-client -d", 0, f"['set', 'dbfile', '{dbfile}']", ""))
    _fake_tools(fake_exec)

    original_stat = Path.stat

    def inaccessible(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        if path in {dbfile, filter_path, fail2ban.LEGACY_JAIL_LOCAL}:
            raise OSError(probe_errno, os.strerror(probe_errno))
        return original_stat(path, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(Path, "stat", inaccessible)
    runner = Runner(exec_fn=fake_exec)
    table = Mock()
    monkeypatch.setattr(cli_query, "print_table", table)
    assert cli_query.handle_query(Namespace(target="fail2ban"), runner, as_json=False) == 0
    rows = table.call_args.args[1]
    payload = table.call_args.kwargs["payload"]
    row_colors = table.call_args.kwargs["row_colors"]
    assert payload["dbfile"] == str(dbfile)
    for key in ("dbfile_present", "caddy_filter_present", "legacy_jail_local_present"):
        assert payload[key] is None
    for label in ("dbfile present", "caddy filter", "legacy jail.local"):
        assert row_colors[rows.index([label, "unverifiable"])] == [None, Color.YELLOW]
    ok, detail = checkers.check_fail2ban(runner)
    assert not ok
    assert f"dbfile at {dbfile} unverifiable" in detail
    assert f"{filter_path} unverifiable" in detail
    assert "bantime.increment inert" not in detail


def test_apply_refuses_inaccessible_caddy_override(
    fake_exec: Any, files: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    override = fail2ban.CADDY_FILTER.with_suffix(".local")
    original_stat = Path.stat

    def denied(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        if path == override:
            raise PermissionError("permission denied")
        return original_stat(path, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(Path, "stat", denied)
    (result,) = fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec, dry_run=True), caddy=True)
    assert result.status is Status.FAIL
    assert result.detail == "permission denied"


def test_dbfile_comes_from_the_daemon_dump(fake_exec: Any, files: Path, tmp_path: Path) -> None:
    real_db = tmp_path / "var" / "lib" / "fail2ban.sqlite3"
    real_db.parent.mkdir(parents=True)
    real_db.write_bytes(b"db")
    fake_exec.responses.append(
        (
            "fail2ban-client -d",
            0,
            f"['set', 'dbfile', '{real_db}']\n",
            "",
        )
    )
    path, present = client.dbfile_path(Runner(exec_fn=fake_exec), fail2ban.DBFILE)
    assert path == real_db
    assert present is True


def test_dbfile_falls_back_to_the_packaging_default(
    fake_exec: Any, files: Path, tmp_path: Path
) -> None:
    fake_exec.responses.append(("fail2ban-client -d", 127, "", "not found"))
    path, present = client.dbfile_path(Runner(exec_fn=fake_exec), fail2ban.DBFILE)
    assert path == tmp_path / "lib" / "fail2ban.sqlite3"
    assert present is False


def test_check_includes_dropin_filter_and_dbfile(
    fake_exec: Any, files: Path, tmp_path: Path
) -> None:
    from lhm import checkers

    dropin = files / "jail.d" / "99-lhm.local"
    dropin.parent.mkdir(parents=True)
    dropin.write_text(policy.desired_conf(caddy=True), encoding="utf-8")
    dbfile = tmp_path / "lib" / "fail2ban.sqlite3"
    dbfile.parent.mkdir(parents=True)
    dbfile.write_bytes(b"db")
    fake_exec.responses.extend(
        [
            ("dpkg-query", 0, "install ok installed", ""),
            ("systemctl is-active fail2ban", 0, "active\n", ""),
            ("fail2ban-client -d", 0, f"['set', 'dbfile', '{dbfile}']\n", ""),
        ]
    )
    ok, detail = checkers.check_fail2ban(Runner(exec_fn=fake_exec))
    # caddy is enabled in the drop-in but filter.d/caddy-lhm.conf is missing.
    assert ok is False
    assert "caddy-lhm.conf missing" in detail


def test_check_reports_ok_when_everything_is_in_place(
    fake_exec: Any, files: Path, tmp_path: Path
) -> None:
    from lhm import checkers

    dropin = files / "jail.d" / "99-lhm.local"
    dropin.parent.mkdir(parents=True)
    dropin.write_text(policy.desired_conf(), encoding="utf-8")
    dbfile = tmp_path / "lib" / "fail2ban.sqlite3"
    dbfile.parent.mkdir(parents=True)
    dbfile.write_bytes(b"db")
    fake_exec.responses.extend(
        [
            ("dpkg-query", 0, "install ok installed", ""),
            ("systemctl is-active fail2ban", 0, "active\n", ""),
            ("fail2ban-client status sshd", 0, JAIL_STATUS, ""),
            ("fail2ban-client get sshd actions", 0, SSHD_ACTIONS_OUT, ""),
            (
                "fail2ban-client get sshd action nftables-multiport actionstart",
                0,
                SSHD_ACTIONSTART_22345,
                "",
            ),
            ("nft --numeric list chain inet f2b-table f2b-chain", 0, NFT_SSHD_CHAIN_22345, ""),
            (
                "fail2ban-client -d",
                0,
                f"['set', 'dbfile', '{dbfile}']\n"
                "['set', 'sshd', 'action', 'nftables-multiport', 'port', '22345']\n",
                "",
            ),
        ]
    )
    _mock_ssh_ports(fake_exec)
    ok, detail = checkers.check_fail2ban(Runner(exec_fn=fake_exec))
    assert ok is True, detail
    assert "sshd jail configured and active" in detail


def test_fail2ban_follows_custom_and_multi_ssh_ports(
    fake_exec: Any, files: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from lhm import checkers

    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    dbfile = tmp_path / "lib" / "fail2ban.sqlite3"
    dbfile.parent.mkdir(parents=True)
    dbfile.write_bytes(b"db")
    dump_multi = (
        f"['set', 'dbfile', '{dbfile}']\n"
        "['set', 'sshd', 'bantime.increment', True]\n"
        "['multi-set', 'sshd', 'action', 'nftables-multiport', "
        "[['actionstart', 'nft add rule inet f2b-table f2b-chain meta l4proto tcp "
        "tcp dport \\\\{ 22, 2222 \\\\} ip saddr @addr-set-sshd reject']]]\n"
    )
    actionstart_multi = (
        "nft add rule inet f2b-table f2b-chain meta l4proto tcp tcp dport \\{ 22, 2222 \\} "
        "ip saddr @addr-set-sshd reject\n"
    )
    nft_chain_multi = """table inet f2b-table {
    chain f2b-chain {
        type filter hook input priority -1; policy accept;
        meta l4proto tcp tcp dport { 22, 2222 } ip saddr @addr-set-sshd reject
    }
}
"""
    fake_exec.responses.extend(
        [
            ("dpkg-query", 0, "install ok installed", ""),
            ("systemctl is-active fail2ban", 0, "active\n", ""),
            ("fail2ban-client status sshd", 0, JAIL_STATUS, ""),
            ("fail2ban-client get sshd bantime", 0, "28800\n", ""),
            ("fail2ban-client get sshd actions", 0, SSHD_ACTIONS_OUT, ""),
            (
                "fail2ban-client get sshd action nftables-multiport actionstart",
                0,
                actionstart_multi,
                "",
            ),
            ("nft --numeric list chain inet f2b-table f2b-chain", 0, nft_chain_multi, ""),
            ("fail2ban-client -d", 0, dump_multi, ""),
        ]
    )
    _mock_ssh_ports(fake_exec, (22, 2222))
    results = fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    assert all(r.status is not Status.FAIL for r in results), results
    content = (files / "jail.d" / "99-lhm.local").read_text(encoding="utf-8")
    assert "port = 22,2222" in content
    ok, detail = checkers.check_fail2ban(Runner(exec_fn=fake_exec))
    assert ok is True, detail

    # Mismatched live daemon action port (only covering 22) must fail check_fail2ban.
    mismatch_exec = FakeExec(
        [
            ("dpkg-query", 0, "install ok installed", ""),
            ("systemctl is-active fail2ban", 0, "active\n", ""),
            ("fail2ban-client status sshd", 0, JAIL_STATUS, ""),
            ("fail2ban-client get sshd actions", 0, SSHD_ACTIONS_OUT, ""),
            (
                "fail2ban-client get sshd action nftables-multiport actionstart",
                0,
                "nft add rule inet f2b-table f2b-chain tcp dport 22 "
                "ip saddr @addr-set-sshd reject\n",
                "",
            ),
            (
                "nft --numeric list chain inet f2b-table f2b-chain",
                0,
                "table inet f2b-table {\n  chain f2b-chain {\n"
                "    type filter hook input priority -1; policy accept;\n"
                "    tcp dport 22 ip saddr @addr-set-sshd reject\n  }\n}\n",
                "",
            ),
            ("fail2ban-client -d", 0, f"['set', 'dbfile', '{dbfile}']\n", ""),
        ]
    )
    _mock_ssh_ports(mismatch_exec, (22, 2222))
    ok, detail = checkers.check_fail2ban(Runner(exec_fn=mismatch_exec))
    assert ok is False
    assert "do not cover SSH port(s) 22,2222" in detail


def test_check_fail2ban_returns_unknown_when_ssh_ports_unverifiable(
    fake_exec: Any, files: Path, tmp_path: Path
) -> None:
    from lhm import checkers

    dropin = files / "jail.d" / "99-lhm.local"
    dropin.parent.mkdir(parents=True)
    dropin.write_text(policy.desired_conf(), encoding="utf-8")
    dbfile = tmp_path / "lib" / "fail2ban.sqlite3"
    dbfile.parent.mkdir(parents=True)
    dbfile.write_bytes(b"db")
    fake_exec.responses.extend(
        [
            ("dpkg-query", 0, "install ok installed", ""),
            ("systemctl is-active fail2ban", 0, "active\n", ""),
            ("systemctl is-active ssh.socket", 3, "inactive\n", ""),
            ("systemctl is-active sshd.socket", 3, "inactive\n", ""),
            ("ss -tlnp", 1, "", "ss unavailable"),
            ("sshd -T", 1, "", "permission denied"),
            ("fail2ban-client status sshd", 0, JAIL_STATUS, ""),
            ("fail2ban-client get sshd actions", 0, SSHD_ACTIONS_OUT, ""),
            (
                "fail2ban-client get sshd action nftables-multiport actionstart",
                0,
                SSHD_ACTIONSTART_22345,
                "",
            ),
            ("nft --numeric list chain inet f2b-table f2b-chain", 0, NFT_SSHD_CHAIN_22345, ""),
            ("fail2ban-client -d", 0, f"['set', 'dbfile', '{dbfile}']\n", ""),
        ]
    )
    ok, detail = checkers.check_fail2ban(Runner(exec_fn=fake_exec))
    assert ok is None
    assert "SSH ports unverifiable" in detail


def test_invalid_utf8_jail_dropin_returns_unknown_preserving_drift(
    fake_exec: Any, files: Path
) -> None:
    from lhm import checkers

    # Missing drop-in is normal drift (False), not UNKNOWN.
    _fake_tools(fake_exec, active=False)
    ok_missing, detail_missing = checkers.check_fail2ban(Runner(exec_fn=fake_exec))
    assert ok_missing is False
    assert "missing or differs" in detail_missing

    # Corrupt non-UTF-8 drop-in must return UNKNOWN (None) even when other drift exists.
    dropin = files / "jail.d" / "99-lhm.local"
    dropin.parent.mkdir(parents=True)
    dropin.write_bytes(b"\xff\xfe")
    assert policy.read(dropin) is None
    text, err = policy.read_state(dropin)
    assert text is None and err is not None and "invalid UTF-8" in err
    ok, detail = checkers.check_fail2ban(Runner(exec_fn=fake_exec))
    assert ok is None
    assert "invalid UTF-8" in detail
    assert "fail2ban not active" in detail


def test_apply_fails_closed_when_ssh_ports_unconfirmed_preserving_dropin(
    fake_exec: Any,
    files: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    dropin = files / "jail.d" / "99-lhm.local"
    dropin.parent.mkdir(parents=True)
    existing = policy.desired_conf(ssh_port="2222")
    dropin.write_text(existing, encoding="utf-8")
    fake_exec.responses.extend(
        [
            ("systemctl is-active ssh.socket", 3, "inactive\n", ""),
            ("systemctl is-active sshd.socket", 3, "inactive\n", ""),
            ("ss -tlnp", 124, "", "ss timed out"),
            ("sshd -T", 0, "port 22\n", ""),
        ]
    )

    results = fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    assert results[0].status is Status.FAIL
    assert "cannot confirm effective SSH port" in results[0].detail
    assert dropin.read_text(encoding="utf-8") == existing
    assert ["sshd", "-T"] not in fake_exec.calls
    assert not any("reload" in cmd for cmd in fake_exec.calls)

    # Dry-run previews the existing port with an explicit warning.
    dry_results = fail2ban.apply_fail2ban(Runner(dry_run=True, exec_fn=fake_exec))
    out = capsys.readouterr().out
    assert all(r.status is not Status.FAIL for r in dry_results)
    assert "WARNING: effective SSH port unconfirmed in dry-run" in out
    assert "previewing port 2222" in out


@pytest.mark.parametrize(
    ("actionstart", "port_prop", "expected"),
    [
        (
            "nft add rule inet f2b-table f2b-chain meta l4proto tcp "
            "tcp dport \\{ ssh \\} ip saddr @addr-set-sshd reject\n",
            "",
            {22},
        ),
        (
            "nft add rule inet f2b-table f2b-chain meta l4proto tcp "
            "tcp dport \\{ 22, 2222 \\} ip saddr @addr-set-sshd reject\n",
            "",
            {22, 2222},
        ),
        # Fail2Ban 1.1.0 actionstart with shell variables falls back to action port property.
        (
            "nft add rule inet f2b-table f2b-chain meta l4proto $proto th dport $port reject\n",
            "2222\n",
            {2222},
        ),
        (
            "nft add rule inet f2b-table f2b-chain meta l4proto $proto th dport $port reject\n",
            "22,2222\n",
            {22, 2222},
        ),
    ],
)
def test_live_daemon_action_ports_handles_fail2ban_1_1_outputs(
    fake_exec: Any, actionstart: str, port_prop: str, expected: set[int]
) -> None:
    fake_exec.responses.extend(
        [
            ("fail2ban-client get sshd actions", 0, SSHD_ACTIONS_OUT, ""),
            (
                "fail2ban-client get sshd action nftables-multiport actionstart",
                0,
                actionstart,
                "",
            ),
            ("fail2ban-client get sshd action nftables-multiport port", 0, port_prop, ""),
        ]
    )
    assert client.live_daemon_action_ports(Runner(exec_fn=fake_exec), "sshd") == expected


def test_live_daemon_no_actions_fails_verify_and_check(
    fake_exec: Any, files: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from lhm import checkers

    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    dropin = files / "jail.d" / "99-lhm.local"
    dropin.parent.mkdir(parents=True)
    dropin.write_text(policy.desired_conf(), encoding="utf-8")
    dbfile = tmp_path / "lib" / "fail2ban.sqlite3"
    dbfile.parent.mkdir(parents=True)
    dbfile.write_bytes(b"db")
    _fake_tools(fake_exec)
    fake_exec.responses.insert(
        0, ("fail2ban-client get sshd actions", 0, "No actions for jail sshd\n", "")
    )
    fake_exec.responses.insert(0, ("fail2ban-client -d", 0, f"['set', 'dbfile', '{dbfile}']\n", ""))

    results = fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    by_name = {r.name: r for r in results}
    assert by_name["verify sshd ban port"].status is Status.FAIL
    assert "no ban actions loaded" in by_name["verify sshd ban port"].detail

    ok, detail = checkers.check_fail2ban(Runner(exec_fn=fake_exec))
    assert ok is False
    assert "no ban actions loaded" in detail


@pytest.mark.parametrize(
    ("scenario", "expected_verify", "expected_check", "detail_needle"),
    [
        ("on_demand_zero_bans", Status.OK, True, "on-demand"),
        ("missing_rule_with_active_bans", Status.FAIL, False, "f2b-chain is absent"),
        ("nft_wrong_port", Status.FAIL, False, "do not cover SSH port(s) 22345"),
        ("nft_unverified", Status.FAIL, None, "nft list chain failed"),
        ("nft_missing_binary_127", Status.FAIL, None, "rc=127"),
        ("nft_timeout_124", Status.FAIL, None, "rc=124"),
        ("unknown_ban_count", Status.FAIL, None, "active ban state unverifiable"),
        ("ipv6_ban_ipv4_only_rule", Status.FAIL, False, "no IPv6 nftables rule"),
        (
            "dual_stack_missing_v6_set_member",
            Status.FAIL,
            False,
            "missing from nftables set addr6-set-sshd",
        ),
        ("dual_stack_verified", Status.OK, True, "nftables rule verified"),
        ("daemon_unverified", Status.FAIL, None, "unverifiable"),
    ],
)
def test_sshd_live_action_and_nftables_verification_states(
    fake_exec: Any,
    files: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    scenario: str,
    expected_verify: Status,
    expected_check: bool | None,
    detail_needle: str,
) -> None:
    from lhm import checkers

    monkeypatch.setattr(fail2ban, "confirm_once", lambda plan: True)
    dropin = files / "jail.d" / "99-lhm.local"
    dropin.parent.mkdir(parents=True)
    dropin.write_text(policy.desired_conf(), encoding="utf-8")
    dbfile = tmp_path / "lib" / "fail2ban.sqlite3"
    dbfile.parent.mkdir(parents=True)
    dbfile.write_bytes(b"db")
    _fake_tools(fake_exec, nft_chain=None)
    fake_exec.responses.insert(
        0,
        (
            "fail2ban-client -d",
            0,
            f"['set', 'dbfile', '{dbfile}']\n['set', 'sshd', 'bantime.increment', True]\n",
            "",
        ),
    )
    zero_bans_status = (
        JAIL_STATUS.replace("Currently banned: 1", "Currently banned: 0").replace(
            "203.0.113.9", ""
        )
    )
    if scenario == "on_demand_zero_bans":
        fake_exec.responses.insert(0, ("fail2ban-client status sshd", 0, zero_bans_status, ""))
        fake_exec.responses.insert(
            0,
            (
                "nft --numeric list chain inet f2b-table f2b-chain",
                1,
                "",
                "Error: No such file or directory",
            ),
        )
    elif scenario == "missing_rule_with_active_bans":
        fake_exec.responses.insert(
            0,
            (
                "nft --numeric list chain inet f2b-table f2b-chain",
                1,
                "",
                "Error: No such file or directory",
            ),
        )
    elif scenario == "nft_wrong_port":
        fake_exec.responses.insert(
            0,
            (
                "nft --numeric list chain inet f2b-table f2b-chain",
                0,
                "table inet f2b-table {\n  chain f2b-chain {\n"
                "    type filter hook input priority -1; policy accept;\n"
                "    meta l4proto tcp tcp dport 22 ip saddr @addr-set-sshd reject\n"
                "  }\n}\n",
                "",
            ),
        )
    elif scenario == "nft_unverified":
        fake_exec.responses.insert(
            0,
            (
                "nft --numeric list chain inet f2b-table f2b-chain",
                1,
                "",
                "Error: Operation not permitted",
            ),
        )
    elif scenario == "nft_missing_binary_127":
        fake_exec.responses.insert(0, ("fail2ban-client status sshd", 0, zero_bans_status, ""))
        fake_exec.responses.insert(
            0,
            (
                "nft --numeric list chain inet f2b-table f2b-chain",
                127,
                "",
                "nft: No such file or directory",
            ),
        )
    elif scenario == "nft_timeout_124":
        fake_exec.responses.insert(0, ("fail2ban-client status sshd", 0, zero_bans_status, ""))
        fake_exec.responses.insert(
            0,
            (
                "nft --numeric list chain inet f2b-table f2b-chain",
                124,
                "",
                "nft: timed out",
            ),
        )
    elif scenario == "unknown_ban_count":
        fake_exec.responses.insert(
            0,
            (
                "fail2ban-client status sshd",
                0,
                "Status for the jail: sshd\n`- Actions\n",
                "",
            ),
        )
        fake_exec.responses.insert(
            0,
            (
                "nft --numeric list chain inet f2b-table f2b-chain",
                1,
                "",
                "Error: No such file or directory",
            ),
        )
    elif scenario == "ipv6_ban_ipv4_only_rule":
        v6_status = JAIL_STATUS.replace("203.0.113.9", "2001:db8::9")
        fake_exec.responses.insert(0, ("fail2ban-client status sshd", 0, v6_status, ""))
        fake_exec.responses.insert(
            0, ("nft --numeric list chain inet f2b-table f2b-chain", 0, NFT_SSHD_CHAIN_22345, "")
        )
    elif scenario in {"dual_stack_missing_v6_set_member", "dual_stack_verified"}:
        dual_status = JAIL_STATUS.replace("Currently banned: 1", "Currently banned: 2").replace(
            "203.0.113.9", "203.0.113.9 2001:db8::9"
        )
        dual_chain = (
            "table inet f2b-table {\n  chain f2b-chain {\n"
            "    type filter hook input priority -1; policy accept;\n"
            "    meta l4proto tcp tcp dport 22345 ip saddr @addr-set-sshd reject\n"
            "    meta l4proto tcp tcp dport 22345 ip6 saddr @addr6-set-sshd reject\n"
            "  }\n}\n"
        )
        v6_set = (
            "table inet f2b-table {\n  set addr6-set-sshd {\n"
            "    type ipv6_addr\n"
            + (
                "    elements = { 2001:db8::9 timeout 8h }\n"
                if scenario == "dual_stack_verified"
                else ""
            )
            + "  }\n}\n"
        )
        fake_exec.responses.insert(0, ("fail2ban-client status sshd", 0, dual_status, ""))
        fake_exec.responses.insert(
            0, ("nft --numeric list chain inet f2b-table f2b-chain", 0, dual_chain, "")
        )
        fake_exec.responses.insert(
            0, ("nft --numeric list set inet f2b-table addr6-set-sshd", 0, v6_set, "")
        )
    elif scenario == "daemon_unverified":
        fake_exec.responses.insert(
            0, ("fail2ban-client get sshd actions", 255, "", "permission denied")
        )
        fake_exec.responses.insert(
            0, ("nft --numeric list chain inet f2b-table f2b-chain", 0, NFT_SSHD_CHAIN_22345, "")
        )

    results = fail2ban.apply_fail2ban(Runner(exec_fn=fake_exec))
    step = {r.name: r for r in results}["verify sshd ban port"]
    assert step.status is expected_verify
    assert detail_needle in step.detail

    ok, detail = checkers.check_fail2ban(Runner(exec_fn=fake_exec))
    assert ok is expected_check, detail
    if expected_check is not True:
        assert detail_needle in detail
