# Isolated sing-box REALITY acceptance (opt-in)

From the `lhm/` directory, run with the project Python on Linux amd64. The only
external tools are existing `unshare`, `ip`, and OpenSSL; unprivileged user,
network, and PID namespaces must be available. Use offline official archives
from independently verified staging. The fixture checks both immutable SHA-256
pins before use: 1.14.5 matches the production amd64 pin; 1.14.6 matches the
archive from the offline GitHub immutable release/attestation proof (release
460843657, asset 801232137). It never downloads or changes either archive.

Set `baseline_archive` and `candidate_archive` to the paths of the verified
1.14.5 and 1.14.6 archives, respectively.

```sh
python3 -IB integration/singbox-reality/run.py --prerequisites \
  "$baseline_archive" "$candidate_archive"
python3 -IB integration/singbox-reality/run.py --isolated-acceptance \
  "$baseline_archive" "$candidate_archive"
```

`--prerequisites` checks the namespace, pinned binaries, and a trusted local
TLS 1.3 handshake only. Full acceptance uses each pinned version as both server
and client. It generates a new server profile via production `generate_config`
and `add_reality` with a real native keypair, runs that exact config, and uses
the generated endpoint, UUID, flow, SNI, public key, and short ID to build a
native VLESS Vision client. No prebuilt sample qualifies as a pass.

The fresh namespace has only `lo` and no external route. The synthetic TLS
target binds the profile's unchanged public IPv4 literal as an address on `lo`
inside that namespace only. Its certificate, endpoint, protected HTTP nonce
echo and clients never require DNS, ACME, packages, or host listeners. This
exercises the native data plane, not public target preflight, the terminal
reveal, LHM service lifecycle, or public ACME.

For each version, the correct client must get the unique echo before and after
three isolated attempts, each changing just one credential: UUID, public key,
or short ID. Every wrong attempt uses a running, native-checked client and must
make zero TCP connections to the protected upstream (even an accepted TCP
connection without HTTP fails). Output consists only of redacted `PASS`/`FAIL`
labels. Exit zero from full acceptance requires `PASS generated-profile`.

## Optional real Caddy coexistence and WebSocket authentication

Supply the binary extracted from the verified Debian Caddy `2.6.2-12+deb13u1`
amd64 package; the binary's exact SHA-256 is pinned in the runner. The package
SHA-256 from the authenticated APT package index (see the trust chain below) is
`f173515859f273c97219cc242d625a64650fefdd136a9570acb1b5f7581c9786`.
No package install or host service is required. Set `caddy_binary` to the
path of that verified executable.

```sh
python3 -IB integration/singbox-reality/run.py --isolated-acceptance \
  "$baseline_archive" "$candidate_archive" --caddy "$caddy_binary"
```

Caddy imports the production-rendered routes for the generated WS paths. Only
global fixture settings differ: bind Caddy to `127.0.0.1`, disable its admin
API, and issue locally without installing trust. The probe trusts only the
temporary Caddy CA and connects directly to `127.0.0.1` with independent TLS
SNI and HTTP Host. For each real sing-box WS listener it requires `101` on
its own route, `404` on the other route and an unassigned path, and `421` on
Host/SNI mismatch. REALITY must transfer protected data before and after this
matrix while Caddy and the same generated sing-box backend remain running.
Success adds `PASS 1.14.6 caddy-coexistence`.

After that test exits, the runner starts Caddy and sing-box again with the
unchanged dual-WebSocket profile from `generate_config` (without REALITY) and
a fresh protected upstream. For VLESS and Trojan separately, three fresh
native client processes use the matching TLS SNI and WebSocket Host at
`127.0.0.1:443` and trust only the temporary Caddy CA. The sequence is
correct, wrong UUID/password only, then correct again. Each positive must
return HTTP 200 with its random echo and exactly one new upstream TCP accept.
Each negative must make zero accepts while the clients and servers remain
live and a separate verified WebSocket upgrade still succeeds. A timed-out
attempt can satisfy this check; the separate upgrade shows route liveness,
not server-side authentication rejection. Success requires four accepts
total and no queued connections at teardown and reports
`PASS 1.14.6 ws-authentication` separately from REALITY.

To run only the WebSocket authentication test with the pinned 1.14.5
baseline (no REALITY or coexistence claims):

```sh
python3 -IB integration/singbox-reality/run.py --websocket-only \
  "$baseline_archive" --caddy "$caddy_binary"
```

## Observed results and remaining systemd acceptance

- The full isolated run reported `PASS generated-profile`: on both 1.14.5
  and 1.14.6, valid credentials transferred data before and after the three
  single-field negatives (wrong UUID, public key, or short ID), with zero
  protected upstream connections observed from the negatives. The run also
  reported `PASS 1.14.6 caddy-coexistence` for the local matrix above.
- The full run reported `PASS 1.14.6 ws-authentication`; the earlier WS-only
  run reported `PASS 1.14.5 ws-authentication`. With pinned Caddy and its
  temporary local CA, native VLESS and Trojan clients returned four protected
  echoes per version (two per protocol). Wrong UUID and wrong password
  attempts made zero observed protected upstream TCP connections between
  successful controls. This does not prove rejection at the authentication
  boundary.
- On a disposable Debian 13 VM with real systemd PID 1 and no NIC, the fresh
  install and add-to-existing dry runs both returned `PLANNED` (exit 0). The
  fresh write command refused non-TTY confirmation (exit 3); `configure`
  refused the absence of an owned dual-domain profile (exit 1), not a prompt
  decline on an owned profile. Both units remained absent, as did the managed
  paths and service account. Dry run does not perform target preflight.
- Successful systemd install with REALITY, append to an existing managed
  WebSocket profile, and uninstall remain unverified. The native fixture and
  systemd smoke do not establish a CLI commit, post-approval target preflight,
  credential reveal, public ACME, or public reachability.

### Debian 13.8 `files systemd` VM smoke

On a disposable amd64 Debian 13.8 VM under QEMU TCG with real systemd PID 1
and the supported `files systemd` NSS policy:

| Check | Observed result |
| --- | --- |
| Offline, real interactive CLI with an explicit config | Reached pinned archive acquisition after consent; failed at DNS. |
| Constrained network, standalone HTTPS probe | Succeeded; this was not a CLI install. |
| Constrained network, real interactive CLI with an explicit config | Failed **before consent** with `PID 1 unit evidence deadline exceeded`. The generic message does not distinguish an individual call deadline from the inventory deadline. |
| Subsequent isolated preconsent check | Succeeded; it did not replay the full interactive CLI run or establish the cause of the earlier failure. |

No `singbox` account, service receipt, or pending marker was observed after the
failed CLI runs. A separately timed cold authorized proof took about 47 seconds
(about 38 seconds in PID 1 queries). The preconsent inventory budget is 30
seconds and the authorized full proof budget is 70 seconds; a single `busctl`
call is capped at 5 seconds in either phase. This is **not** acceptance of
install, reboot, update, rollback, or uninstall. Neither CLI run used the
domain flags, generated credentials or routes, or exercised Caddy or REALITY.
No host was deployed.

To repeat the smoke, use independent clean snapshots of a guest with the above
NSS policy, the same LHM revision, and a private root console. Keep one guest
offline; for the other, allow only the DNS and HTTPS needed for the stock pinned
artifact and its authorized redirects, with normal CA and hostname verification.
From the root console, create a root-only config with a free loopback port and
no `log.output`. For example, on a clean guest:

```sh
unset LHM_CONFIRM_BYPASS
umask 077
cat >/root/sing-box-smoke.json <<'EOF'
{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":18080}],
 "outbounds":[{"type":"direct","tag":"direct"}]}
EOF
lhm install sing-box --type service --config /root/sing-box-smoke.json --dry-run
lhm install sing-box --type service --config /root/sing-box-smoke.json
```

The dry run is only a preview. Answer `y` in the real foreground TTY only if
the displayed plan and identity reservation are authorized. Test HTTPS
separately against the pinned upstream asset under the same network policy;
record the result without redirect URLs. Do not substitute the transport
probe for LHM's built-in size and digest checks. For an isolated preconsent
diagnostic on another clean snapshot with the same explicit config, run from
`lhm/` as root with the guest's project Python:

```sh
PYTHONPATH=src python3 -B - <<'PY'
from pathlib import Path
from lhm.core.runner import Runner
from lhm.core.singbox_service import prepare_identity

evidence = prepare_identity(
    Runner(), root=Path("/"), owned_digest=None,
    config=Path("/root/sing-box-smoke.json"), require_config=True,
    allow_reality=False, bind_config=True,
)
if evidence is None:
    raise SystemExit("expected files systemd identity policy")
print("PASS preconsent")
PY
```

### Manual VPS acceptance: explicit-config service lifecycle

Use an operator-authorized disposable Debian VPS with private recovery console
access, verified artifact access, and the supported NSS policy. This is a
future manual check, not an instruction to deploy on a live host. Use the
explicit config above for this case; the generated profile is a separate case
below. Record `PASS`, `FAIL`, or `NOT RUN` per operation, with guest release,
architecture, systemd version, LHM revision, NSS policy, network mode, command
exit status, last completed phase, elapsed time, and any redacted error.
Capture only presence or selected version fields from receipts, never raw
profiles, keys, URLs with tokens, or credentials.

- **Install:** Require CLI success, the static `singbox` account, `service.json`
  with the pinned version, no `service.pending`, an active/enabled unit, and the
  expected loopback listener and invocation-scoped journal readiness. No
  `profile.json` is expected for this fresh explicit-config case.
- **Reboot:** Only after a known clean commit, record a changed boot ID, active
  and enabled service, a new ready invocation and the same listener, account
  IDs, config and receipt version. Readiness alone does not prove proxy traffic.
- **Update and rollback:** Run `lhm update sing-box --type service` with approved
  artifact access and verify a real version switch, readiness, and receipt
  version. A `SKIPPED` update is not switch evidence. With a verified previous
  generation, run `lhm update sing-box --type service --rollback` and verify the
  previous binary and receipt version are restored with readiness. Check the
  config and account IDs are unchanged and no pending marker remains after
  either commit.
- **Uninstall:** Run `lhm uninstall sing-box --type service`; verify the unit,
  listener, managed binary, service receipt, and version history are gone with
  no pending marker. Verify the config, logs, and static account are retained.

**Stop on unknown state** or a pending transaction; inspect markers, receipts,
and unit state read-only from the private console. Do not retry, clear locks or
markers, or proceed to reboot/update/rollback/uninstall to recover an unresolved
operation.

### Operator handoff: generated Caddy/REALITY scenarios

Use two independent disposable amd64 VM states with real systemd, persistent
ext4, files-only passwd/group NSS, and private root console access. Start with
clean sing-box state for fresh install; for `configure`, first commit and verify
the ordinary, active LHM-managed two-domain WebSocket profile. Plan for Caddy
TCP 80/443, loopback TCP 10001/10002 for WebSocket, and free IPv4 TCP 8443 for
REALITY. The stock CLI fetches the pinned bootstrap (currently sing-box 1.14.5
on amd64) over HTTPS; it has no local archive or mirror flag. Before a write
run, prepare an approved isolated artifact transport for the verified bytes
that preserves size and hash checks, and stage acquisition tools and CA trust.
Provide a compatible LHM-managed Caddy base with no route collisions, or stage
an offline mirror of the official Debian repositories for the guest's suite and
amd64, including Caddy and its full dependency closure. Use an independently
trusted Debian archive keyring scoped to the source: verify `InRelease` (or
`Release` and `Release.gpg`), the package indexes against the signed Release
hashes, and every `.deb` against those indexes, including Caddy. Do not bypass
APT authentication; a standalone `.deb` digest does not establish provenance.

Supply two distinct controlled WebSocket FQDNs and a controlled IPv4 literal
or FQDN **including `:8443`** for `REALITY_ENDPOINT`. `REALITY_SNI` is an
ASCII FQDN without a port; `REALITY_TARGET` is the explicitly authorized
handshake FQDN **including `:443`**. Use only a no-egress lab with working local
resolution for the target, both WebSocket names and any endpoint hostname.
The real preflight checks target A/AAAA answers: all must be global unicast,
at least one IPv4, with no overlap with local interfaces, the endpoint or
WebSocket addresses. The lowest IPv4 must negotiate TLS 1.3 with a certificate
trusted by the guest and matching `REALITY_SNI`.

Preview each applicable command first (the shell variables are placeholders
for the approved inputs above). Run the fresh command on its own VM, or the
baseline then configure commands on the second VM:

```sh
# Fresh VM
lhm install sing-box --type service \
  --vless-domain "$VLESS_FQDN" --trojan-domain "$TROJAN_FQDN" --with-reality \
  --reality-endpoint "$REALITY_ENDPOINT" --reality-server-name "$REALITY_SNI" \
  --reality-handshake-target "$REALITY_TARGET" --dry-run

# Second VM: WebSocket-only baseline, then append REALITY
lhm install sing-box --type service \
  --vless-domain "$VLESS_FQDN" --trojan-domain "$TROJAN_FQDN" --dry-run
lhm configure sing-box --add-reality \
  --reality-endpoint "$REALITY_ENDPOINT" --reality-server-name "$REALITY_SNI" \
  --reality-handshake-target "$REALITY_TARGET" --dry-run
```

Only after authorization and all prerequisites are in place, remove
`--dry-run`, unset `LHM_CONFIRM_BYPASS`, and have the operator review and
answer the normal prompt with `y` in the private root terminal. If verifying
credential reveal, use a separate `y` after commit on a non-recorded foreground
terminal without `--json` or `--verbose`. Never retain credentials in evidence.

- Verify committed `service.json` and `profile.json` under
  `/var/lib/lhm/sing-box/`, no pending transaction, active/enabled sing-box and
  Caddy, and the expected WebSocket and REALITY listeners. Check both local
  Caddy routes; record HTTP and HTTPS separately, including any HTTPS pending
  result rather than treating it as a pass.
- For the append case, compare before/after: unchanged binary version, Caddy
  configuration, WebSocket paths and credentials, and enablement; a new
  sing-box invocation on the already-active service. If an unrelated Caddy site
  is present, check its expected HTTPS response with normal certificate and
  hostname verification before and after, and verify that its configuration
  and response body bytes are unchanged. An identical configure repeat must
  report `SKIPPED` without changing config, receipts or invocation.
- Record any authorized native-client data transfer separately from service
  readiness. Do not infer public ACME or reachability from local checks.

Uninstall is a separate opt-in scenario on a disposable VM, not covered by
append acceptance. Verify that only the sing-box routes are removed from Caddy,
the sing-box unit and listeners are gone, and Caddy stays active with any
unrelated site's configuration and trusted HTTPS response unchanged. Verify
that the sing-box config and profile receipt are byte-identical and that its
logs and service account are retained.

**Stop at dry run** without an authorized target or any other prerequisite.
Do not substitute the native fixture, probe a public peer, or deploy on a
live host. **Stop on unknown state**, including after a failed or refused apply
or an unresolved transaction. From the private console, only inspect pending
markers, receipts and unit state read-only, without displaying or recording
credentials. Do not retry on unknown state or clear locks or markers.
