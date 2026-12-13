"""WAF candidate tests do not run a Caddy binary, service or network probe."""

import hashlib
import importlib.util
import json
import logging
import subprocess
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from lhm.core import caddy_files, waf_policy
from lhm.core.mutations import mutation_mode
from lhm.core.runner import Runner
from lhm.core.runner_process import StreamRequest
from lhm.modules import waf

SITE = "app.example.test"
UPSTREAM = "127.0.0.1:19000"
PRIVATE_OUTPUT = "private stdout, stderr or config"
ARTIFACT = b"fixture, not an executable"
BUILD_ARGS = ["build-info"]
LIST_ARGS = ["list-modules", "--packages", "--versions"]
ADAPT_ARGS = ["adapt", "--adapter", "caddyfile", "--config", "-"]


def _baseline(*, site: str = SITE, upstream: str = UPSTREAM) -> str:
    return caddy_files.desired_conf(site=site, upstream=upstream)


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
        expected_modules=waf.STOCK_MODULE_IDS,
    )


def _candidate() -> waf.Candidate:
    return waf.render_candidate(current=_baseline(), policy=_policy(), opted_in=True)


def test_preview_has_no_live_mutators() -> None:
    assert importlib.util.find_spec("lhm.modules.waf_activation") is None
    assert not {"activate", "apply", "disable", "rollback"} & vars(waf).keys()
    with pytest.raises(waf.WafError, match="activation unavailable"):
        waf.require_activation(_candidate())


def test_preview_rejects_mixed_policy() -> None:
    policy = replace(
        _policy(), expected_modules=(*waf.STOCK_MODULE_IDS, "http.handlers.lhm_appsec_strict")
    )
    with pytest.raises(waf.WafError, match="strict"):
        waf.render_candidate(current=_baseline(), policy=policy, opted_in=True)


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


def test_preview_requires_admin_migration() -> None:
    with pytest.raises(waf.WafError, match="lhm apply caddy"):
        waf.render_candidate(
            current=_baseline().replace("|0600", ""), policy=_policy(), opted_in=True
        )


def test_render_is_single_site_ordered_and_secret_free(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LHM_CROWDSEC_API_KEY", PRIVATE_OUTPUT)
    candidate = _candidate()
    text = candidate.caddyfile
    assert f"\tadmin unix/{caddy_files.ADMIN_SOCKET}|0600\n" in text
    assert candidate.site == SITE
    assert candidate.upstream == UPSTREAM
    assert caddy_files.managed_settings(text) is None
    assert "\t\tapi_key {env.LHM_CROWDSEC_API_KEY}\n" in text
    assert "\t\tappsec_timeout 2s\n" in text
    assert "appsec_fail_open" not in text
    assert PRIVATE_OUTPUT not in text
    assert text not in repr(candidate)
    assert "api_url http://127.0.0.1:8081/" in text
    assert "appsec_url http://127.0.0.1:7422/" in text
    assert "\t\tmethod POST\n" in text
    assert "\t\tpath /api/login /api/login/\n" in text
    assert "expression `" not in text
    guarded = text.split("\t\troute @lhm_waf {\n")[1].split("\n\t\t}\n")[0]
    assert guarded.index("rate_limit {") < guarded.index("crowdsec\n")
    assert guarded.index("crowdsec\n") < guarded.index("appsec")
    assert "\t\t\t\t\tevents 17\n\t\t\t\t\twindow 45s\n" in guarded
    assert "\t\t\t\tmax_size 65536\n" in guarded
    assert "reverse_proxy" not in guarded
    assert text.index("\t\t\tappsec\n") < text.index(f"\t\treverse_proxy {UPSTREAM}")
    assert text.count("reverse_proxy") == 1
    assert '\t\trespond "{err.status_text}" {err.status_code}\n' in text


def test_preview_discloses_normalized_scope_upstream_uncertainty_and_process_impact() -> None:
    candidate = _candidate()
    scope, parity, availability = candidate.limitations
    assert "case-insensitive" in scope
    assert "decoded" in scope and "dot segments" in scope and "repeated slashes" in scope
    assert "trailing slash" in scope and "query" in scope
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
        self.base["admin"]["listen"] = f"unix/{caddy_files.ADMIN_SOCKET}|0600"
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
                    "path": ["/api/login", "/api/login/"],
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

    def __call__(self, request: StreamRequest) -> subprocess.CompletedProcess[bytes]:
        argv = request.cmd
        pass_fds = request.pass_fds
        self.calls.append(argv)
        assert len(pass_fds) == 1
        assert argv[0] == f"/proc/self/fd/{pass_fds[0]}"
        assert Path(argv[0]).samefile(self.binary)
        assert request.env == {"LC_ALL": "C"}
        assert request.timeout == 5
        args = argv[1:]
        if args != ADAPT_ARGS:
            assert request.stdin == b""
        if self.fail:
            private = PRIVATE_OUTPUT.encode()
            return subprocess.CompletedProcess(argv, 1, private, private)
        if args == BUILD_ARGS:
            output = self.build
        elif args == LIST_ARGS:
            output = self.inventory
        else:
            assert args == ADAPT_ARGS
            assert request.stdin in {_baseline().encode(), _candidate().caddyfile.encode()}
            output = json.dumps(self.base if request.stdin == _baseline().encode() else self.actual)
        return subprocess.CompletedProcess(argv, 0, output.encode(), PRIVATE_OUTPUT.encode())


@pytest.fixture
def offline(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> OfflineCaddy:
    binary = tmp_path / "caddy"
    binary.write_bytes(ARTIFACT)
    fake = OfflineCaddy(binary)
    monkeypatch.setattr(waf, "Runner", lambda: Runner(stream_fn=fake))
    return fake


@pytest.mark.parametrize(
    ("route", "paths"), [("/", ["/"]), ("/api/login/", ["/api/login", "/api/login/"])]
)
def test_exact_paths(offline: OfflineCaddy, route: str, paths: list[str]) -> None:
    candidate = waf.render_candidate(
        current=_baseline(), policy=replace(_policy(), route=route), opted_in=True
    )
    assert f"\t\tmethod POST\n\t\tpath {' '.join(paths)}\n\t}}\n" in candidate.caddyfile
    offline.guarded_route["match"] = [{"method": ["POST"], "path": paths}]
    waf._check_adaptation(candidate, json.dumps(offline.base), json.dumps(offline.actual))


def test_only_adapts_and_does_not_authorize_activation(offline: OfflineCaddy) -> None:
    candidate = _candidate()
    waf.check_candidate(candidate, binary=offline.binary)
    assert [call[1:] for call in offline.calls] == [BUILD_ARGS, LIST_ARGS, ADAPT_ARGS, ADAPT_ARGS]
    with pytest.raises(waf.WafError, match="no qualified fail-closed build"):
        waf.require_activation(candidate)


@pytest.mark.parametrize(
    "matcher",
    [
        {"method": ["POST"], "path": ["/api/login"]},
        {"method": ["POST"], "path": ["/api/login*"]},
        {"path": ["/api/login", "/api/login/"]},
        {"method": ["POST"], "expression": {"expr": '{http.request.uri} == "/api/login"'}},
    ],
)
def test_rejects_matcher_drift(offline: OfflineCaddy, matcher: dict[str, object]) -> None:
    offline.guarded_route["match"] = [matcher]
    with pytest.raises(waf.WafError, match="does not match the scoped WAF route"):
        waf.check_candidate(_candidate(), binary=offline.binary)


@pytest.mark.parametrize("fault", ["module", "mixed", "version", "sum", "replacement"])
def test_unverified_inventory_is_rejected_before_adapting(
    offline: OfflineCaddy, fault: str
) -> None:
    if fault == "module":
        offline.inventory = offline.inventory.replace("http.handlers.appsec", "other.appsec")
    elif fault == "mixed":
        offline.inventory += "\nhttp.handlers.lhm_appsec_strict v0.15.0 trial"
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
    offline: OfflineCaddy, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="lhm.runner")
    candidate = _candidate()
    with pytest.raises(waf.WafError, match="canonical"):
        waf.check_candidate(replace(candidate, caddyfile=PRIVATE_OUTPUT), binary=offline.binary)
    with mutation_mode(dry_run=True), pytest.raises(waf.WafError, match="dry-run"):
        waf.check_candidate(candidate, binary=offline.binary)
    runner = Runner(dry_run=True, stream_fn=offline)
    with pytest.raises(waf.WafError, match="dry-run"):
        waf.check_candidate(candidate, binary=offline.binary, runner=runner)
    assert offline.calls == []
    offline.fail = True
    runner = Runner(stream_fn=offline)
    with pytest.raises(waf.WafError, match="offline Caddy check failed") as exc:
        waf.check_candidate(candidate, binary=offline.binary, runner=runner)
    assert PRIVATE_OUTPUT not in str(exc.value)
    assert PRIVATE_OUTPUT not in caplog.text + repr(runner.history)
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("output", [b"\xff", b"x" * (2**20 + 1)], ids=["utf8", "limit"])
def test_invalid_or_oversized_stream_fails_closed(offline: OfflineCaddy, output: bytes) -> None:
    def execute(req: StreamRequest) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(req.cmd, 0, output, PRIVATE_OUTPUT.encode())

    runner = Runner(stream_fn=execute)
    with pytest.raises(waf.WafError, match="offline Caddy check could not run") as exc:
        waf.check_candidate(_candidate(), binary=offline.binary, runner=runner)
    assert PRIVATE_OUTPUT not in str(exc.value)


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
