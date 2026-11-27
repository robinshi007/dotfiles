"""WAF candidate tests do not run a Caddy binary, service or network probe."""

import hashlib
import json
import subprocess
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from lhm.core import waf_policy
from lhm.core.mutations import mutation_mode
from lhm.modules import caddy, waf

SITE = "app.example.test"
UPSTREAM = "127.0.0.1:19000"
PRIVATE_OUTPUT = "private stdout, stderr or config"
ARTIFACT = b"fixture, not an executable"
BUILD_ARGS = ["build-info"]
LIST_ARGS = ["list-modules", "--packages", "--versions"]
ADAPT_ARGS = ["adapt", "--adapter", "caddyfile", "--config", "-"]


def _baseline(*, site: str = SITE, upstream: str = UPSTREAM) -> str:
    return caddy.desired_conf(site=site, upstream=upstream)


def _policy(site: str = SITE) -> waf_policy.WafPolicy:
    return waf_policy.WafPolicy(
        version=1,
        site=site,
        route="/api/login",
        method="POST",
        limit=17,
        window_seconds=45,
        body_max_bytes=65536,
        artifact_sha256=hashlib.sha256(ARTIFACT).hexdigest(),
        expected_modules=tuple(waf._MODULES),
    )


def _candidate() -> waf.Candidate:
    return waf.render_candidate(current=_baseline(), policy=_policy(), opted_in=True)


@pytest.mark.parametrize(
    ("current", "site", "opted_in"),
    [
        (_baseline(), SITE, False),
        (_baseline(), "other.example.test", True),
        (_baseline() + "# arbitrary edit\n", SITE, True),
        (_baseline() + "another.example.test {\n\trespond 200\n}\n", SITE, True),
        (_baseline(upstream="127.0.0.1:8081"), SITE, True),
        (_baseline(upstream="127.0.0.1:7422"), SITE, True),
    ],
)
def test_refuses_non_opted_in_unowned_or_conflicting_sites(
    current: str, site: str, opted_in: bool
) -> None:
    with pytest.raises(waf.WafError):
        waf.render_candidate(current=current, policy=_policy(site), opted_in=opted_in)


def test_render_is_single_site_ordered_and_secret_free(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LHM_CROWDSEC_API_KEY", PRIVATE_OUTPUT)
    candidate = _candidate()
    text = candidate.caddyfile
    assert candidate.site == SITE
    assert candidate.upstream == UPSTREAM
    assert caddy._managed_settings(text) is None
    assert "\t\tapi_key {env.LHM_CROWDSEC_API_KEY}\n" in text
    assert "\t\tappsec_timeout 2s\n" in text
    assert "appsec_fail_open" not in text
    assert PRIVATE_OUTPUT not in text
    assert text not in repr(candidate)
    assert "api_url http://127.0.0.1:8081/" in text
    assert "appsec_url http://127.0.0.1:7422/" in text
    assert "\t\tmethod POST\n" in text
    assert (
        '{http.request.uri} == "/api/login" || {http.request.uri}.startsWith("/api/login?")' in text
    )
    guarded = text.split("\t\troute @lhm_waf {\n")[1].split("\n\t\t}\n")[0]
    assert guarded.index("rate_limit {") < guarded.index("crowdsec\n")
    assert guarded.index("crowdsec\n") < guarded.index("appsec")
    assert "\t\t\t\t\tevents 17\n\t\t\t\t\twindow 45s\n" in guarded
    assert "\t\t\t\tmax_size 65536\n" in guarded
    assert "reverse_proxy" not in guarded
    assert text.index("\t\t\tappsec\n") < text.index(f"\t\treverse_proxy {UPSTREAM}")
    assert text.count("reverse_proxy") == 1
    assert '\t\trespond "{err.status_text}" {err.status_code}\n' in text


def test_preview_discloses_literal_scope_upstream_uncertainty_and_process_impact() -> None:
    candidate = _candidate()
    scope, parity, availability = candidate.limitations
    assert "literal frontend path and method" in scope
    assert "nonmatching requests retain the baseline forwarding behavior" in scope
    assert "Upstream routing parity is unverified" in parity
    assert "operator-backed evidence" in parity
    assert "entire Caddy process, including unrelated requests" in availability
    assert all(f"# {limitation}\n" in candidate.caddyfile for limitation in candidate.limitations)
    with pytest.raises(waf.WafError, match="actual frontend and upstream routing parity"):
        waf.require_activation(candidate)


class OfflineCaddy:
    def __init__(self, binary: Path) -> None:
        self.binary = binary
        self.build = "\n".join(
            f"dep\t{path}\t{version}\t{checksum}"
            for path, (version, checksum) in waf._SOURCE_MODULES.items()
        )
        self.inventory = "\n".join(
            f"{module} {version} {path}" for module, (path, version) in waf._MODULES.items()
        )
        fixture_path = Path(__file__).parent / "fixtures" / "caddy-2.6-loopback.json"
        self.base = json.loads(fixture_path.read_text())["config"]
        self._https(self.base)["listen"] = [":443"]
        self.virtual_host(self.base)["match"] = [{"host": [SITE]}]
        self.site_routes(self.base)[2]["handle"][0]["upstreams"] = [{"dial": UPSTREAM}]
        self.actual = deepcopy(self.base)
        rendered = self.site_routes(self.actual)
        connect, proxy = rendered[1:]
        self.guarded = [
            {
                "handler": "rate_limit",
                "rate_limits": {
                    "lhm_waf": {
                        "key": "{http.request.remote.host}",
                        "window": 45_000_000_000,
                        "max_events": 17,
                    },
                },
            },
            {"handler": "crowdsec"},
            {"handler": "request_body", "max_size": 65536},
            {"handler": "appsec"},
        ]
        guarded_route = {
            "match": [
                {
                    "method": ["POST"],
                    "expression": {
                        "expr": (
                            '{http.request.uri} == "/api/login" || '
                            '{http.request.uri}.startsWith("/api/login?")'
                        ),
                        "name": "lhm_waf",
                    },
                }
            ],
            "handle": [{"handler": "subroute", "routes": [{"handle": self.guarded}]}],
        }
        self.guarded_route = guarded_route
        rendered[0]["handle"].append(
            {"handler": "subroute", "routes": [connect, guarded_route, proxy]}
        )
        del rendered[1:]
        self.actual["apps"]["crowdsec"] = {
            "api_url": "http://127.0.0.1:8081/",
            "api_key": "{env.LHM_CROWDSEC_API_KEY}",
            "ticker_interval": "60s",
            "enable_streaming": True,
            "enable_hard_fails": True,
            "lapi_timeout": 2_000_000_000,
            "appsec_url": "http://127.0.0.1:7422/",
            "appsec_timeout": 2_000_000_000,
        }
        self.calls: list[list[str]] = []
        self.fail = False

    @staticmethod
    def _https(config: dict[str, Any]) -> dict[str, Any]:
        return config["apps"]["http"]["servers"]["srv1"]

    def virtual_host(self, config: dict[str, Any]) -> dict[str, Any]:
        return self._https(config)["routes"][0]

    def site_routes(self, config: dict[str, Any]) -> list[dict[str, Any]]:
        return self.virtual_host(config)["handle"][0]["routes"]

    def __call__(
        self,
        argv: list[str],
        *,
        input: str,
        env: dict[str, str],
        pass_fds: tuple[int, ...],
        **kwargs: object,
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append(argv)
        assert len(pass_fds) == 1
        assert argv[0] == f"/proc/self/fd/{pass_fds[0]}"
        assert Path(argv[0]).samefile(self.binary)
        assert env == {"LC_ALL": "C"}
        assert kwargs["capture_output"] is True
        assert kwargs["timeout"] == 5
        args = argv[1:]
        if self.fail:
            return subprocess.CompletedProcess(argv, 1, PRIVATE_OUTPUT, PRIVATE_OUTPUT)
        if args == BUILD_ARGS:
            output = self.build
        elif args == LIST_ARGS:
            output = self.inventory
        else:
            assert args == ADAPT_ARGS
            assert input in {_baseline(), _candidate().caddyfile}
            output = json.dumps(self.base if input == _baseline() else self.actual)
        return subprocess.CompletedProcess(argv, 0, output, PRIVATE_OUTPUT)


@pytest.fixture
def offline(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> OfflineCaddy:
    binary = tmp_path / "caddy"
    binary.write_bytes(ARTIFACT)
    fake = OfflineCaddy(binary)
    monkeypatch.setattr(waf.subprocess, "run", fake)
    return fake


def test_only_adapts_and_does_not_authorize_activation(offline: OfflineCaddy) -> None:
    candidate = _candidate()
    waf.check_candidate(candidate, binary=offline.binary)
    assert [call[1:] for call in offline.calls] == [BUILD_ARGS, LIST_ARGS, ADAPT_ARGS, ADAPT_ARGS]
    with pytest.raises(waf.WafError, match="no qualified fail-closed build"):
        waf.require_activation(candidate)


@pytest.mark.parametrize("fault", ["module", "version", "sum", "replacement"])
def test_unverified_inventory_is_rejected_before_adapting(
    offline: OfflineCaddy, fault: str
) -> None:
    if fault == "module":
        offline.inventory = offline.inventory.replace("http.handlers.appsec", "other.appsec")
    elif fault == "version":
        offline.build = offline.build.replace("v0.15.0", "v0.16.0")
    elif fault == "sum":
        offline.build = offline.build.replace("h1:", "h1:x")
    else:
        offline.build += "\n=>\t/private/local/module\t(devel)\t"
    with pytest.raises(waf.WafError):
        waf.check_candidate(_candidate(), binary=offline.binary)
    assert [call[1:] for call in offline.calls] == [BUILD_ARGS, LIST_ARGS]


@pytest.mark.parametrize(
    "fault", ["bypass", "order", "host", "scope", "fail-open", "inline-key", "tls"]
)
def test_adapter_cannot_silently_change_the_route(offline: OfflineCaddy, fault: str) -> None:
    if fault == "bypass":
        offline._https(offline.actual)["errors"]["routes"].append(
            {"handle": [{"handler": "reverse_proxy"}]}
        )
    elif fault == "order":
        offline.guarded[1], offline.guarded[3] = offline.guarded[3], offline.guarded[1]
    elif fault == "host":
        offline.virtual_host(offline.actual).pop("match")
    elif fault == "scope":
        offline.guarded_route.pop("match")
    elif fault == "fail-open":
        offline.actual["apps"]["crowdsec"]["appsec_fail_open"] = True
    elif fault == "inline-key":
        offline.actual["apps"]["crowdsec"]["api_key"] = PRIVATE_OUTPUT
    else:
        offline._https(offline.actual)["tls_connection_policies"] = []
    with pytest.raises(waf.WafError, match="does not match the scoped WAF route") as exc:
        waf.check_candidate(_candidate(), binary=offline.binary)
    assert PRIVATE_OUTPUT not in str(exc.value)


def test_failures_and_dry_run_do_not_echo_config(
    offline: OfflineCaddy, capsys: pytest.CaptureFixture[str]
) -> None:
    candidate = _candidate()
    with pytest.raises(waf.WafError, match="canonical"):
        waf.check_candidate(replace(candidate, caddyfile=PRIVATE_OUTPUT), binary=offline.binary)
    with mutation_mode(dry_run=True), pytest.raises(waf.WafError, match="dry-run"):
        waf.check_candidate(candidate, binary=offline.binary)
    assert offline.calls == []
    offline.fail = True
    with pytest.raises(waf.WafError, match="offline Caddy check failed") as exc:
        waf.check_candidate(candidate, binary=offline.binary)
    assert PRIVATE_OUTPUT not in str(exc.value)
    assert capsys.readouterr() == ("", "")


def test_mismatched_artifact_is_never_executed(offline: OfflineCaddy) -> None:
    offline.binary.write_bytes(b"wrong artifact")
    with pytest.raises(waf.WafError, match="policy digest"):
        waf.check_candidate(_candidate(), binary=offline.binary)
    assert offline.calls == []


def test_symlink_artifact_is_never_executed(offline: OfflineCaddy) -> None:
    link = offline.binary.with_name("link")
    link.symlink_to(offline.binary)
    with pytest.raises(waf.WafError, match="cannot read offline Caddy artifact"):
        waf.check_candidate(_candidate(), binary=link)
    assert offline.calls == []
