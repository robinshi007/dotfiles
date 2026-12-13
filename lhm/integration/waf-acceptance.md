# Caddy/CrowdSec WAF acceptance (disposable VM only)

Run from the console of a fresh Linux VM that will be destroyed after the test.
Use a VM with no public network, host mounts or sockets, or production services
or credentials. This is not a Docker scenario. Do not enable user namespaces
on a host or relax the guest's guards to run it. The runner needs Python 3.13,
`systemd-detect-virt`, util-linux `unshare` with unprivileged user/network
namespaces permitted, `ip`, and a writable guest `/dev/shm`. It installs
nothing, does not invoke LHM apply, and starts only its own foreground
processes in a fresh network namespace containing just loopback.

After independently verifying disposability and isolation, create the
current-boot sentinel from the **guest root console** (never in a base image):

```sh
(umask 022; set -C; cat /proc/sys/kernel/random/boot_id > /run/lhm-waf-disposable) &&
  chmod 0444 /run/lhm-waf-disposable
```

Run the scenario from the repo root as a **non-root guest user**, without sudo:

```sh
python3.13 -I lhm/integration/waf_acceptance.py --disposable-guest /absolute/path/to/waf-assets
```

### Strict trial (separate opt-in)

Use a separate bundle containing `caddy` from [the fixed strict build](waf-strict/README.md),
both **CrowdSec v1.8.1** tools, the fixtures below, and a byte-for-byte copy of
[`waf-strict/trial/Caddyfile`](waf-strict/trial/Caddyfile) named `trial-Caddyfile`.
Copy the `caddy` and `trial-Caddyfile` entries from the independently
reviewed [`artifact-sha256.json`](waf-strict/artifact-sha256.json) into the
guest's full `sha256.json`; retain separately reviewed hashes for CrowdSec,
`cscli`, and all fixtures. The runner validates that reference manifest at
`7f84eeb9c2331bf8920a64ff7c0dbc95d1721a8ba2fe7174ac5c52ff418a3780`
and rejects even a newly pinned guest manifest if its strict artifact
entries differ. Supply the independently reviewed digest of the **full
guest** `sha256.json`, not the reference digest and not a digest computed
from untrusted inputs:

```sh
python3.13 -I lhm/integration/waf_acceptance.py \
  --disposable-guest --strict-trial /absolute/path/to/strict-assets REVIEWED_MANIFEST_SHA256
```

Both `crowdsec -version` and `cscli version` must report exactly
`version: v1.8.1-909b5157`. The official Linux amd64 archive
[`crowdsec-release.tgz` (asset 542509653)](https://api.github.com/repos/crowdsecurity/crowdsec/releases/assets/542509653)
has publisher SHA-256
`ae64cdab8ee49534d6c36eab4ce40b5478842a4b4abfe83f7796aace569821eb`.
Both executable members' Go build metadata identifies the upstream `v1.8.1`
tag commit `909b5157986a2b2c2163300fdaef5ed01289f7d2`. This version check
does not replace independent review of the full guest manifest and its pins.

Use `127.0.0.1:@LAPI@` in `fixtures/config.yaml` and
`127.0.0.1:@APPSEC@` in `fixtures/acquis.yaml` for this flavor; the runner
substitutes `18081` and `17422` to match the fixed seam. Caddy and the
counting backend use `18880` and `18882`, respectively.

Before module inventory, the strict runner copies Caddy into a Linux memfd,
seals it against writes and resizing, and verifies the sealed bytes against
the pin. Inventory, adaptation and launch all execute that same descriptor
via `/proc/self/fd`. The guest must permit executable memfds. This protection
does not extend to path-based CrowdSec, cscli or stock Caddy execution.

The runner checks the manifest and binaries, the registered patched handler
(not stock AppSec), the exact fixed Caddyfile, the sealed adapted JSON fed to
Caddy, and executable digests of the running processes. With real AppSec,
it requires an ordinary GET to return 200 and one backend hit, and the
diagnostic GET to return 403 and zero hits. It stops AppSec and verifies 503
with zero hits, then verifies the same result for ordinary 404 and 418
responses from a consulted loopback stub and restores real AppSec.
The default stock candidate is unchanged. Strict results apply only to
**bodyless HTTP/1 GET** with this fixed seam: no POST, streaming, integrated
LAPI decisions, production readiness or reusable activation evidence.

## Offline asset check (no VM required)

```sh
python3 -I integration/waf_acceptance.py --check-assets /absolute/bundle
python3 -I integration/waf_acceptance.py --check-assets --strict-trial /absolute/bundle "$REVIEWED_SHA256"
```

This read-only check verifies manifest names, required pins, file hashes and
binary execute permissions without probing a guest, launching processes or
activating anything. Strict mode also checks the independently reviewed
`sha256.json` digest and strict artifact pins. Use a regular, non-symlink
manifest and canonical relative names (no `./` aliases or reserved credentials).
Each input is opened without following links in any path component, then
checked and read through the same descriptor. The check does not snapshot
the bundle or create executable copies. Keep the bundle unchanged.
Exit 0 means pins verified only, 77 means skipped (e.g. missing inputs), and
1 means failure. This does not establish provenance or runtime behavior.
Disposable-VM acceptance always rechecks the bundle in isolation.

## Operator-supplied inputs

Copy a reviewed, offline bundle to the guest disk. Keep it unchanged during
the test. Verify its provenance and pins independently: a digest proves
identity, not trust. `sha256.json` is a JSON object mapping bundle-relative
filenames to expected lowercase SHA-256 hex digests. Pin all files the runner
uses, including:

| Name | Required content |
|---|---|
| `caddy` | Actual Caddy binary with `crowdsec`, `http.handlers.crowdsec`, `http.handlers.appsec`, and `http.handlers.rate_limit`; the reference syntax is Caddy 2.11.7, `hslatman/caddy-crowdsec-bouncer` 0.15.0 and `mholt/caddy-ratelimit` 0.1.0. |
| `crowdsec`, `cscli` | Compatible native binaries from the same CrowdSec release, with its actual LAPI, AppSec and SQLite support. |
| `fixtures/config.yaml` | That CrowdSec release's complete **offline** local configuration. |
| `fixtures/acquis.yaml` | Only an AppSec acquisition for `127.0.0.1:7422` and the pinned diagnostic AppSec config. |
| Other `fixtures/**/*.yaml`, `.yml`, `.json` | Local AppSec config and rule; any config files, profiles or local Hub index needed by the pinned CrowdSec version. Regular copies only, no symlinks. |

The runner copies only pinned fixture files and replaces `@WORK@` with the
path of its mode-0700 workspace. Starting from the release's local config,
use the following paths/settings; no referenced file may point outside the
workspace. Enable no Central API (`online_client` omitted), remote providers,
plugins, metrics listeners or other acquisition. The runner creates
`fixtures/acquis.d`, `fixtures/hub`, and `data` if absent.

```yaml
common:
  daemonize: false
  log_media: stdout
config_paths:
  config_dir: "@WORK@/fixtures"
  data_dir: "@WORK@/data"
  hub_dir: "@WORK@/fixtures/hub"
  index_path: "@WORK@/fixtures/hub/.index.json"
crowdsec_service:
  acquisition_path: "@WORK@/fixtures/acquis.yaml"
  acquisition_dir: "@WORK@/fixtures/acquis.d"
db_config:
  type: sqlite
  db_path: "@WORK@/data/crowdsec.db"
api:
  client:
    credentials_path: "@WORK@/fixtures/local_api_credentials.yaml"
  server:
    listen_uri: "127.0.0.1:8081"
    profiles_path: "@WORK@/fixtures/profiles.yaml"
```

Use the pinned release's local Hub layout and AppSec config format, with one
in-band rule (no other filters): header `X-Lhm-Waf-Diagnostic` exactly equals
`block`, block with HTTP 403. Do not configure any LAPI profile or scenario
that creates an IP decision from the diagnostic rule. Example
`fixtures/acquis.yaml`:

```yaml
source: appsec
listen_addr: "127.0.0.1:7422"
path: /
appsec_config: lhm/acceptance
labels:
  type: appsec
```

Example `fixtures/appsec-configs/acceptance.yaml`:

```yaml
name: lhm/acceptance
default_remediation: ban
inband_rules: [lhm/diagnostic]
```

Example `fixtures/appsec-rules/diagnostic.yaml`:

```yaml
name: lhm/diagnostic
rules:
  - zones: [HEADERS]
    variables: [x-lhm-waf-diagnostic]
    match:
      type: equals
      value: block
```

Never supply machine credentials, bouncer keys, cloud credentials, or an
existing database. The runner generates temporary machine and bouncer
credentials with the real `cscli`; the bouncer key is passed to only the
Caddy process, not on its command line. It discards component output,
disables Caddy autosave and core dumps, stops the processes, then removes
only its own temporary files on normal exit, failure, `SIGINT` or `SIGTERM`.
Destroy the guest after testing, especially after an uncatchable kill.

## Results

The runner invokes the shared LHM renderer and offline checker against the
exact owned baseline for `waf-acceptance.test` and a fixed `GET /candidate`
policy. It preserves the rendered WAF settings, including streaming, but
uses loopback HTTP, scratch state and a private Unix admin socket instead of
production transport, paths and services. Before probing and after recovery
it checks the running executable digest and compares the complete active
config from the process-owned socket with the adapted lab config. The
artifact, policy, rendered-config and active-handler/config digests in the
`LAB ONLY` line are **not reusable activation evidence**.

All probes use ordinary GETs on loopback and one custom diagnostic header.
A real counting backend measures forwarding. The runner checks:

* Benign GETs succeed around an AppSec-only diagnostic 403, before adding any
  IP decision.
* A three-minute streamed decision blocks one socket peer but not the
  other. After deletion, the runner waits for streaming to converge again.
* Ten GETs exhaust the budget for `/candidate`; `/probe` and the other
  socket peer remain unaffected.
* AppSec connection refusal gives 500, with LAPI listening and `/probe`
  available. A local stub then returns ordinary 404 and 418 responses;
  the runner proves each response came from a consulted stub and records
  the Caddy status and upstream hits separately. Any forwarded request is
  `QUALIFICATION FAILED`, not a successful diagnostic or security pass.
* During LAPI-only loss the runner observes Caddy for 75 seconds (one
  configured stream interval plus margin) and checks `/probe` if Caddy
  survives. A process-wide exit affects both routes and fails isolation.
  If Caddy survives but sends the guarded request upstream, qualification
  also fails. Both routes and real AppSec enforcement must recover.

`0` means these local assertions passed, not production qualification.
`77` means a missing opt-in, attestation, tool or asset, **not a pass**.
Failures exit nonzero. The separate credential-delivery LiveBouncer trial
deliberately uses different settings; its diagnostic output is never
accepted as evidence for this streaming candidate or for production.
