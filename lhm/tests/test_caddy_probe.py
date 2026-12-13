"""Offline checks for Caddy's distinct route and backend probe contracts."""

import logging
from subprocess import CompletedProcess

import pytest

from lhm.core import caddy_probe
from lhm.core.caddy_config import CaddyError
from lhm.core.report import Status
from lhm.core.runner import Runner

DOMAINS = ("one.example.com", "two.example.com")
PATHS = ("/11111111-1111-4111-8111-111111111111", "/22222222-2222-4222-8222-222222222222")


def _runner(*responses: tuple[int, str]) -> Runner:
    replies = iter(responses)

    def execute(cmd: list[str], timeout: float | None) -> CompletedProcess[str]:
        assert timeout == 4
        assert cmd[:8] == [
            "curl",
            "--disable",
            "--noproxy",
            "*",
            "--connect-timeout",
            "1",
            "--max-time",
            "3",
        ]
        rc, output = next(replies)
        return CompletedProcess(cmd, rc, output, "")

    return Runner(exec_fn=execute)


def test_redirect_requires_exact_target_but_backend_accepts_404() -> None:
    runner = _runner((0, "308\nhttps://one.example.com/"), (0, "404"), (0, "503"))
    with pytest.raises(CaddyError, match="expected HTTPS redirect"):
        caddy_probe.verify_route(runner, DOMAINS[0])
    for expected in (Status.OK, Status.FAIL):
        result = caddy_probe.probe_backend(runner, site=DOMAINS[0], upstream="127.0.0.1:8080")
        assert result.status == expected


def test_singbox_redacts_urls_and_accepts_timeout_after_upgrade(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="lhm.runner")
    redirect = f"308\nhttps://{DOMAINS[0]}{PATHS[0]}?lhm=check%2Fpath"
    site = [(0, "404"), (0, "404"), (0, "421"), (28, "101")]
    runner = _runner((0, redirect), (0, "404"), *site, *site)
    caddy_probe.verify_singbox_http(runner, DOMAINS[0], *PATHS)
    assert caddy_probe.verify_singbox_https(runner, DOMAINS, paths=PATHS)
    assert caplog.text.count("<hidden>") == 10
    assert all(path not in caplog.text for path in PATHS)


@pytest.mark.parametrize("rc", [35, 60])
def test_pending_certificate_does_not_mask_other_site_failure(rc: int) -> None:
    runner = _runner((rc, "000"), (0, "404"), (0, "404"), (0, "101"))
    with pytest.raises(CaddyError, match="mismatched Host and SNI"):
        caddy_probe.verify_singbox_https(runner, DOMAINS, paths=PATHS)
