# Strict CrowdSec AppSec response trial

This is an opt-in **Caddy trial build**, not a rule engine, a sidecar, or a
qualified LHM deployment. Its handler is `lhm_appsec_strict`
(`http.handlers.lhm_appsec_strict`); the unpatched `appsec` directive is
not registered. Nothing here changes the managed Caddy configuration,
activation gate, or production traffic.

The only LHM candidate today is the pinned stock preview. Both inventories
reject a mix of stock and strict AppSec handlers. The strict lab is unvalidated
outside its bodyless HTTP/1 GET checks, not a second production flavor.
Only after real disposable-VM validation and integrated qualification should
one reviewed builder and template replace the stock target. Keep the module,
source, replacement and artifact checks; require secure key delivery and
verified routing parity before considering any change to the activation gate.

## Response contract

The [CrowdSec protocol](https://docs.crowdsec.net/docs/appsec/protocol#response-code)
specifies HTTP 200 with JSON `{"action":"allow"}`, and HTTP 403 with
`ban`, `captcha`, or `challenge`. Independently, CrowdSec **v1.8.1**
(`909b5157986a2b2c2163300fdaef5ed01289f7d2`) defines
[`BodyResponse` and `GenerateResponse`](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/appsec/appsec.go#L1816-L1868),
[tests the default allow/ban envelopes](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/appsec/appsec_remediation_test.go),
and [marshals them after writing the status without setting a JSON media type](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/appsec/config.go#L480-L495).
Use the release's **default** pass/block codes; a custom allow status is not
an accepted extension. The trial validates the JSON itself rather than
requiring a `Content-Type` the pinned producer does not set.

- Only HTTP 200 with one complete JSON object, exact `action:"allow"`, and
  `http_status` absent (protocol) or `200` (release) reaches the origin.
- A documented denial is returned as a bare 403. Challenge/captcha delivery
  is intentionally unsupported; no AppSec content, cookies, or headers are
  relayed.
- All other replies or failures (including 404, redirects, oversized or
  malformed responses, missing config and timeouts) return 503 without
  calling the next handler. The client uses numeric IPv4 loopback only,
  never follows redirects or uses a proxy, caps the exchange at 2s, and
  caps response headers and body at 32 KiB each.
- This trial supports **bodyless HTTP/1 GET only**; other methods, bodies and upgrades
  fail closed rather than receiving partial inspection. Upgrade fields or
  `Connection` upgrade tokens, and inbound proxy identity fields (`Forwarded`,
  `X-Forwarded-*`, `X-Real-IP`, and named aliases in `strict.go`) are rejected
  with HTTP 503 before AppSec or the origin is contacted, even for empty fields.
  The patched bouncer preserves inspection metadata including the escaped URI, query, original
  protocol version and diagnostic headers, overwrites reserved AppSec fields,
  and strips client-supplied AppSec headers before forwarding. The configured
  key is set only on the local inspection request; do not enable request
  header debugging or reuse a real key.

## Build and checks

On a build host with Go **1.27.4**, `unzip`, GNU `patch` and `sha256sum`,
prime a trusted Go module cache against the Go checksum database. This is
the only networked step; do not run networked tests or download executables:

```sh
export GOENV=off GOTOOLCHAIN=local GOWORK=off GOFLAGS=
export GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
module=github.com/hslatman/caddy-crowdsec-bouncer
go mod download "$module@v0.15.0"
(cd "$(go env GOMODCACHE)/$module@v0.15.0" && go mod download)
go mod download github.com/pires/go-proxyproto@v0.15.0
```

The build checks the v0.15.0 source zip SHA-256, then applies a local patch to
the pinned bouncer (`4a6ce1d3094dbfd270fecf2a91aaab81663d0cb4`) and builds
against Caddy v2.11.7, adding only the pinned indirect dependency needed
by Caddy's `reverse_proxy`.
The build fixes `linux/amd64`, `GOAMD64=v1`, disabled CGO and Go 1.27.4; it
uses `go env GOMODCACHE`, not a machine-specific cache path.

First verify independent approval of the exact source revision and all three
pins below. **Stop if approval is missing** (including for the current source;
see the mismatch below). From this directory with the verified cache, preferably
offline, run the entire block. No tests, product execution or VM staging are
permitted unless all three hashes match exactly.

```sh
(
out=/absolute/path/to/a-new-trial-build-directory
sh build.sh "$out" || exit 1
printf '%s  %s\n' \
  7f84eeb9c2331bf8920a64ff7c0dbc95d1721a8ba2fe7174ac5c52ff418a3780 artifact-sha256.json \
  57a07bb41e7e9397a3cb9d3d24570f37d0933c2df0fef606c66bb407ffaa340a "$out/caddy" \
  f6b2f349c2972bc07bf37c780186b852b8bbaef6e8c563192b5db44497db9106 trial/Caddyfile |
  sha256sum --check --strict || exit 1
"$out/caddy" list-modules | grep -F http.handlers.lhm_appsec_strict || exit 1
GOPROXY=off GONOPROXY=none GOSUMDB=off GOTOOLCHAIN=local go test -race ./... || exit 1
(cd "$out/src" && GOPROXY=off GONOPROXY=none GOSUMDB=off GOTOOLCHAIN=local GOWORK=off CGO_ENABLED=0 \
    GOTMPDIR="$out/tmp" go test -mod=readonly ./lhm-trial)
)
```

Do not stage a mismatch or update pins to match a replacement. Use the
[reviewed entries](artifact-sha256.json) in the full guest `sha256.json` and
independently review and pin that full manifest.

The Caddy test adapts the included Caddyfile and loads the route with local
synthetic endpoints. It checks the metadata and verifies one origin hit on
allow, zero on all other cases, zero AppSec hits for rejected inbound metadata,
and zero hits at a redirect target. It needs
no CrowdSec services, credentials, external shell calls, or public network.

**Current build mismatch:** With Go 1.27.4, `a057d44` reproduced the approved
Caddy SHA-256 (`57a07bb4…`). After `1048f3f` changed the idle connection pool
in `strict.go`, two builds of the current source with the same Go 1.27.4
produced `03d4289e…`. The current binary is refused pending independent review.

In the earlier offline Go 1.27.4 build and loopback-only checks, the Caddy binary,
artifact manifest, and trial Caddyfile matched the pinned SHA-256 digests.
Caddy listed `http.handlers.lhm_appsec_strict`; the strict package and Caddy
route tests passed 17 and 14 subtests, respectively. The full target VM trial
was not run, and production was not activated.

## Disposable guest trial

Run the explicit [strict-trial flavor](../waf-acceptance.md#strict-trial-separate-opt-in)
in an attested, disposable offline VM. It pairs the fixed seam with pinned
CrowdSec v1.8.1, verifies allow and diagnostic denial, and requires 503
with zero origin hits on an unavailable or anomalous AppSec reply.
This seam omits LAPI request filtering, streaming and rate limiting to
isolate AppSec; it cannot substitute for integrated LHM acceptance or lift
the production activation gate.
