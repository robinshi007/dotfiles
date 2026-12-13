"""Offline Caddy WAF candidate checks. This module cannot publish or reload Caddy."""

import hashlib
import json
import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from io import BufferedReader
from pathlib import Path
from typing import NoReturn

from lhm.core import caddy_files, waf_policy
from lhm.core.mutations import mutations_allowed
from lhm.core.runner import Runner
from lhm.core.runner_process import StreamError
from lhm.modules import caddy

# Audited syntax, not an activation allowlist:
# https://github.com/hslatman/caddy-crowdsec-bouncer/tree/4a6ce1d3094dbfd270fecf2a91aaab81663d0cb4
# https://github.com/mholt/caddy-ratelimit/tree/12435ecef5dbb1b137eb68002b85d775a9d5cdb2
_BOUNCER = "github.com/hslatman/caddy-crowdsec-bouncer"
_RATE_LIMIT = "github.com/mholt/caddy-ratelimit"
_CADDY_MODULE = "github.com/caddyserver/caddy/v2"
_MODULES = {
    "crowdsec": (_BOUNCER, "v0.15.0"),
    "http.handlers.crowdsec": (_BOUNCER, "v0.15.0"),
    "http.handlers.appsec": (_BOUNCER, "v0.15.0"),
    "http.handlers.rate_limit": (_RATE_LIMIT, "v0.1.0"),
}
STOCK_MODULE_IDS = tuple(sorted(_MODULES))
STRICT_HANDLER = "http.handlers.lhm_appsec_strict"
# Source module sums from sum.golang.org, not hashes of an executable artifact.
_SOURCE_MODULES = {
    _CADDY_MODULE: ("v2.11.7", "h1:yj0Y4fYZGPkSvibBJ1sTWE33xC0fxztVyXEW5iIdUT4="),
    _BOUNCER: ("v0.15.0", "h1:jjYR1YpbI/FOFOdQEF+EfeubI0VZIg7dbd9gfVgAGAQ="),
    _RATE_LIMIT: ("v0.1.0", "h1:73lOvdSLSoBGPT5l61nrTzh9liax+IDfXeQDtfzNcZ4="),
}
_KEY_REF = "{env.LHM_CROWDSEC_API_KEY}"
_LAPI = f"http://{waf_policy.LAPI_ADDRESS}/"
_APPSEC = f"http://{waf_policy.APPSEC_ADDRESS}/"
_RATE_KEY = "{http.request.remote.host}"
_TIMEOUT_SECONDS = 2
_NS = 10**9
_LIMITATIONS = (
    "Caddy matches the policy method and exact decoded frontend path (case-insensitive, "
    "dot segments and repeated slashes cleaned, with or without a trailing slash, query ignored); "
    "nonmatching requests retain the baseline forwarding behavior.",
    "Upstream routing parity is unverified; upstream normalization may differ. "
    "Activation requires operator-backed "
    "evidence of actual frontend and upstream routing parity.",
    "Global CrowdSec startup hard-fail can affect availability of the entire Caddy "
    "process, including unrelated requests.",
)


class WafError(ValueError):
    """A candidate cannot be checked or activated safely."""


@dataclass(frozen=True)
class Candidate:
    policy: waf_policy.WafPolicy = field(repr=False)
    upstream: str
    caddyfile: str = field(repr=False)

    @property
    def site(self) -> str:
        return self.policy.site

    @property
    def limitations(self) -> tuple[str, ...]:
        """Safe preview output; does not include the rendered Caddyfile or any secret."""
        return _LIMITATIONS


def _paths(policy: waf_policy.WafPolicy) -> list[str]:
    path = policy.route.removesuffix("/")
    return [path, f"{path}/"] if path else ["/"]


def render_candidate(
    *, current: str | None, policy: waf_policy.WafPolicy, opted_in: bool
) -> Candidate:
    """Render only against the exact LHM-owned single-site baseline, without reading a key."""
    if opted_in is not True:
        raise WafError("WAF candidate requires explicit opt-in")
    if STRICT_HANDLER in policy.expected_modules:
        raise WafError("the strict trial handler is not a stock WAF module")
    if current is None:
        raise WafError("No current managed Caddy configuration supplied")
    settings = caddy.managed_settings(current)
    if settings is None or settings[0] != policy.site:
        raise WafError("WAF candidate requires the exact LHM-managed configuration for the site")
    _, upstream = settings
    if f"http://{upstream}/" in {_LAPI, _APPSEC}:
        raise WafError("the managed upstream collides with a WAF endpoint")
    proxy = (
        "\trespond @connect 405\n"
        "\trequest_header -Forwarded\n"
        "\trequest_header -X-Real-IP\n"
        "\trequest_header -X-Forwarded-*\n"
        f"\treverse_proxy {upstream} {{\n"
        "\t\theader_down -Server\n"
        "\t}\n"
    )
    route = (
        "\trequest_header -Forwarded\n"
        "\trequest_header -X-Real-IP\n"
        "\trequest_header -X-Forwarded-*\n"
        "\t@lhm_waf {\n"
        f"\t\tmethod {policy.method}\n"
        f"\t\tpath {' '.join(_paths(policy))}\n"
        "\t}\n"
        "\troute {\n"
        "\t\trespond @connect 405\n"
        "\t\troute @lhm_waf {\n"
        "\t\t\trate_limit {\n"
        "\t\t\t\tzone lhm_waf {\n"
        f"\t\t\t\t\tkey {_RATE_KEY}\n"
        f"\t\t\t\t\tevents {policy.limit}\n"
        f"\t\t\t\t\twindow {policy.window_seconds}s\n"
        "\t\t\t\t}\n"
        "\t\t\t}\n"
        "\t\t\tcrowdsec\n"
        "\t\t\trequest_body {\n"
        f"\t\t\t\tmax_size {policy.body_max_bytes}\n"
        "\t\t\t}\n"
        "\t\t\tappsec\n"
        "\t\t}\n"
        f"\t\treverse_proxy {upstream} {{\n"
        "\t\t\theader_down -Server\n"
        "\t\t}\n"
        "\t}\n"
    )
    # appsec_fail_open is a presence-only enabling flag in v0.15.0; omit it.
    options = (
        "\tcrowdsec {\n"
        f"\t\tapi_url {_LAPI}\n"
        f"\t\tapi_key {_KEY_REF}\n"
        "\t\tenable_hard_fails\n"
        f"\t\tlapi_timeout {_TIMEOUT_SECONDS}s\n"
        f"\t\tappsec_url {_APPSEC}\n"
        f"\t\tappsec_timeout {_TIMEOUT_SECONDS}s\n"
        "\t}\n"
    )
    admin = f"\tadmin unix/{caddy_files.ADMIN_SOCKET}|0600\n"
    if caddy.legacy_admin(current):
        raise WafError("Migrate the admin socket with lhm apply caddy before WAF preview")
    if current.count(admin) != 1 or current.count(proxy) != 1:
        raise WafError("LHM Caddy baseline changed; WAF rendering not verified")
    text = current.replace(admin, admin + options).replace(proxy, route)
    comments = "\n".join(
        f"# {line}" for line in ("LHM offline WAF candidate; do not publish", *_LIMITATIONS)
    )
    return Candidate(policy, upstream, f"{comments}\n{text}")


def _offline(runner: Runner, binary_fd: int, args: list[str], *, text: str = "") -> str:
    try:
        result = runner.stream(
            [f"/proc/self/fd/{binary_fd}", *args],
            stdin=text.encode("utf-8"),
            timeout=5,
            env={"LC_ALL": "C"},
            pass_fds=(binary_fd,),
            check=False,
        )
        if not result.ok:
            raise WafError("offline Caddy check failed")
        return result.stdout.decode("utf-8")
    except (StreamError, UnicodeError):
        raise WafError("offline Caddy check could not run") from None


def _check_inventory(inventory: str, build: str, policy: waf_policy.WafPolicy) -> None:
    entries: dict[str, list[str]] = {}
    previous = ""
    for line in build.splitlines():
        columns = line.split("\t")
        if columns[0] in {"mod", "dep"}:
            previous = columns[1] if len(columns) >= 2 else ""
            if previous in _SOURCE_MODULES:
                if previous in entries:
                    raise WafError("unexpected Caddy build metadata")
                entries[previous] = columns[2:]
        elif columns[0] == "=>" and previous in _SOURCE_MODULES:
            raise WafError("Caddy or WAF module has a build replacement")
        else:
            previous = ""
    if entries != {path: list(metadata) for path, metadata in _SOURCE_MODULES.items()}:
        raise WafError("Caddy or WAF module version metadata is missing or unsupported")
    lines = [line.split() for line in inventory.splitlines() if line.strip()]
    declared = set(policy.expected_modules)
    installed = {line[0] for line in lines}
    if STRICT_HANDLER in installed or not set(STOCK_MODULE_IDS) <= declared <= installed:
        raise WafError("WAF policy module IDs do not match the offline inventory")
    for module, (path, version) in _MODULES.items():
        if [line for line in lines if line[0] == module] != [[module, version, path]]:
            raise WafError("required Caddy WAF module identity is missing or unsupported")


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError
    return fields


def _guarded_route(policy: waf_policy.WafPolicy) -> dict[str, object]:
    handlers = [
        {
            "handler": "rate_limit",
            "rate_limits": {
                "lhm_waf": {
                    "key": _RATE_KEY,
                    "window": policy.window_seconds * _NS,
                    "max_events": policy.limit,
                }
            },
        },
        {"handler": "crowdsec"},
        {"handler": "request_body", "max_size": policy.body_max_bytes},
        {"handler": "appsec"},
    ]
    return {
        "match": [{"method": [policy.method], "path": _paths(policy)}],
        "handle": [{"handler": "subroute", "routes": [{"handle": handlers}]}],
    }


def _check_adaptation(candidate: Candidate, baseline: str, adapted: str) -> None:
    """Compare the entire adapted config, allowing just the exact WAF additions."""
    try:
        expected = json.loads(baseline, object_pairs_hook=_unique_fields)
        actual = json.loads(adapted, object_pairs_hook=_unique_fields)
        apps = expected["apps"]
        https = [
            server for server in apps["http"]["servers"].values() if server["listen"] == [":443"]
        ]
        (server,) = https
        (site,) = [
            route
            for route in server["routes"]
            if route.get("match") == [{"host": [candidate.site]}]
        ]
        (subroute,) = site["handle"]
        headers, connect, proxy = subroute["routes"]
        if (
            "crowdsec" in apps
            or subroute["handler"] != "subroute"
            or site["terminal"] is not True
            or connect
            != {
                "match": [{"method": ["CONNECT"]}],
                "handle": [{"handler": "static_response", "status_code": 405}],
            }
            or set(proxy) != {"handle"}
            or len(proxy["handle"]) != 1
            or proxy["handle"][0]["handler"] != "reverse_proxy"
            or proxy["handle"][0]["upstreams"] != [{"dial": candidate.upstream}]
        ):
            raise ValueError
        apps["crowdsec"] = {
            "api_url": _LAPI,
            "api_key": _KEY_REF,
            "ticker_interval": "60s",
            "enable_streaming": True,
            "enable_hard_fails": True,
            "lapi_timeout": _TIMEOUT_SECONDS * _NS,
            "appsec_url": _APPSEC,
            "appsec_timeout": _TIMEOUT_SECONDS * _NS,
        }
        headers["handle"].append(
            {
                "handler": "subroute",
                "routes": [connect, _guarded_route(candidate.policy), proxy],
            }
        )
        subroute["routes"] = [headers]
        matches = json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)
    except (AttributeError, IndexError, KeyError, RecursionError, TypeError, ValueError):
        raise WafError("unexpected offline Caddy adaptation") from None
    if not matches:
        raise WafError("adapted Caddy configuration does not match the scoped WAF route")


def _check_digest(handle: BufferedReader, policy: waf_policy.WafPolicy) -> None:
    handle.seek(0)
    if hashlib.file_digest(handle, "sha256").hexdigest() != policy.artifact_sha256:
        raise WafError("offline Caddy artifact does not match the policy digest")


@contextmanager
def _pinned_artifact(binary: Path, policy: waf_policy.WafPolicy) -> Iterator[int]:
    try:
        fd = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise WafError("offline Caddy artifact is not a regular file")
            with os.fdopen(fd, "rb", closefd=False) as handle:
                _check_digest(handle, policy)
                yield fd
                _check_digest(handle, policy)
        finally:
            os.close(fd)
    except OSError:
        raise WafError("cannot read offline Caddy artifact") from None


def check_candidate(
    candidate: Candidate, *, binary: Path | None = None, runner: Runner | None = None
) -> None:
    """Check an offline candidate with a caller-trusted binary, never provisioning apps.

    The policy identifies the inspected artifact, not a running process. Build
    and module reports do not establish runtime behavior or authorize activation.
    """
    if runner is None:
        runner = Runner()
    if runner.dry_run or not mutations_allowed():
        raise WafError("offline Caddy checks are disabled in dry-run mode")
    if binary is None:
        binary = caddy_files.CADDY_BINARY
    if not binary.is_absolute():
        raise WafError("offline Caddy check requires an absolute trusted binary path")
    baseline = caddy.desired_conf(site=candidate.site, upstream=candidate.upstream)
    if render_candidate(current=baseline, policy=candidate.policy, opted_in=True) != candidate:
        raise WafError("offline Caddy check requires a canonical WAF candidate")
    args = ["adapt", "--adapter", "caddyfile", "--config", "-"]
    with _pinned_artifact(binary, candidate.policy) as binary_fd:
        build = _offline(runner, binary_fd, ["build-info"])
        inventory = _offline(runner, binary_fd, ["list-modules", "--packages", "--versions"])
        _check_inventory(inventory, build, candidate.policy)
        _check_adaptation(
            candidate,
            _offline(runner, binary_fd, args, text=baseline),
            _offline(runner, binary_fd, args, text=candidate.caddyfile),
        )


def require_activation(candidate: Candidate) -> NoReturn:
    """Reject activation until a pinned build and secured deployment can qualify."""
    # v0.15.0 internal/core/appsec.go permits 404/unknown statuses, follows HTTP
    # redirects and skips certain streaming bodies. enable_hard_fails with the
    # streaming bouncer is not a guarantee of runtime LAPI freshness.
    # The secret-free baseline allows --environ. Future activation must reject
    # it in the effective Caddy unit before delivering any credentials.
    raise WafError(
        "WAF activation unavailable: no qualified fail-closed build and key integration; "
        "operator-backed evidence of actual frontend and upstream routing parity is required"
    )
