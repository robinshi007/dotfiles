# lhm — Linux Hardening & Management CLI

Status: design confirmed 2026-11-22. Python 3.13.x, stdlib only (argparse, subprocess,
pathlib, shutil, string.Template, json, hashlib, urllib.request). Dev dep: pytest via uv.

The package requires `==3.13.*`; `.python-version` selects the 3.13 minor
without pinning a patch. `uv.lock` records the dependency resolution, not the
interpreter patch.

## Scope

- Distro: Debian 12 / Ubuntu 22.04+ (systemd, apt, OpenSSH >= 8.2, ufw with nftables
  fallback deferred). Single `DistroBackend` seam, apt-only this phase.
- `query` runs unprivileged; `apply` requires root (refuse otherwise, fail closed).
- External commands go through `Runner`. `Runner.stream` enforces timeouts and
  byte limits; stream history records only a label, exit status and duration.
  With a custom `exec_fn`, streaming requires an explicit `stream_fn`.
  Dry-run executes only the fixed offline swap inventory probe.
  Isolated guards embed the same `runner_process.py` kernel. SSH permission
  repair forks only for `chmod`; the child runs no external command.

## CLI

```
lhm query system [--public-ip] [--json]
lhm query ssh|firewall|fail2ban|services|ports|sysctl|audit|updates|caddy|logging|all [--json]
lhm query ports --view exposure [--json]
lhm query firewall --view exposure [--json]
lhm check                                    # OK / needs-change / UNKNOWN; cleanup is manual
lhm install sing-box [--type client|service]
lhm install sing-box --type service --config ABSOLUTE_CONFIG_PATH
lhm install sing-box --type service --vless-domain FQDN --trojan-domain FQDN
lhm install sing-box --type service --vless-domain FQDN --trojan-domain FQDN --with-reality \
  --reality-endpoint HOST:8443 --reality-server-name FQDN --reality-handshake-target FQDN:443
lhm configure sing-box --add-reality \
  --reality-endpoint HOST:8443 --reality-server-name FQDN --reality-handshake-target FQDN:443
lhm update sing-box [--type client|service] [--rollback]
lhm uninstall sing-box [--type client|service]
lhm apply updates [--security-only]
lhm apply updates --maintenance-window 'Sun 03:00-04:00' --timezone UTC
lhm apply ssh-user NAME --key FILE [--sudo]
lhm apply ssh-hardening [--port 22345] [--ssh-user NAME] [--allow-user NAME]...
lhm apply ssh-hardening confirm ID           # accept a pending live SSH change
lhm apply ssh-hardening recover ID           # resolve a failed SSH transaction
lhm apply firewall [--allow PORT/PROTO]...   # 22345/tcp pre-allowed by default
lhm --dry-run apply firewall --docker-policy FILE [--docker-exposure FILE]
lhm docker-policy install FILE --confirm-persistent
lhm docker-policy status
lhm docker-policy recover --confirm-persistent
lhm docker-policy remove --confirm-persistent
lhm apply fail2ban [--bantime 8h] [--findtime 30m] [--maxretry 3] [--caddy-maxretry 5]
                  [--caddy | --caddy-direct --caddy-protected-path PATH ... | --caddy-revoke-direct]
lhm apply caddy --site HOSTNAME --upstream LOOPBACK:PORT
lhm apply waf --policy FILE --dry-run [--json]
lhm apply cleanup-services                   # interactive per-item selection
lhm apply swap [--dry-run]                    # explicit opt-in; never in apply all
lhm apply sysctl
lhm apply sandbox [SERVICE]...               # fixed whitelist only
lhm apply logging [--profile server]
lhm apply audit | alert [--webhook-file PATH | --webhook URL] | backup --target PATH
lhm apply all [--webhook-file PATH | --webhook URL] --target PATH [--ssh-user NAME --key FILE] [--security-only] [--caddy]
                                              # no ssh-hardening, cleanup-services, Caddy setup or swap
lhm rollback FILE                            # restore newest .bak[.N]

Global: --dry-run  --json  --verbose  --color auto|always|never.
No --yes flag: changed modules normally need one confirmation each. Standalone
apply firewall can install missing UFW before the network confirmation;
apply all keeps separate install and firewall approvals. Non-TTY write runs
fail closed unless the operation supports the environment bypass and it is enabled.
```

`query system` reads local network and clock state; it does not perform an
external IP lookup unless `--public-ip` is passed to that target. The opt-in
requests disclose egress addresses to the HTTPS lookup service and are
incompatible with dry-run. Neither `query all` nor `check` uses the lookup.
`query all` includes logging and Caddy status; `apply all` does not deploy
Caddy. `query caddy` reports disk and systemd state, not verified live routing;
`query fail2ban` separates configured Caddy mode from live jail status. Query
success means a report was produced even if probes were unavailable. `check`
exits 1 for `UNKNOWN` (unverified state) or a confirmed logging conflict
reported as `needs-change`; ordinary `needs-change` rows do not fail the check.
Unreadable or invalid UTF-8 managed files (including Fail2Ban's `99-lhm.local`
drop-in) report `UNKNOWN` and exit 1 even when other drift is present.

**Local exposure:** The opt-in exposure view leaves default query schemas
unchanged. `lhm query ports --view exposure` distinguishes host listeners from
Docker publications, which may not have corresponding sockets. Host-network
containers share the host network namespace; managed Caddy reverse proxying
is distinct from container port publishing. `lhm query firewall --view exposure`
separates UFW-visible rules, Docker publication observations and backend
state, and managed Caddy auto-ingress eligibility. Unknown Docker backend
or unavailable publication evidence is not a negative finding. These are
read-only observations, not external reachability tests. LHM does not program
Docker firewall rules or assume UFW input rules govern Docker forwarding.

**Docker policy preview:** The explicit `--docker-policy FILE` path is
dry-run only and mutually exclusive with `--allow`. The CLI reads the policy
and reports intent without collecting host inventory. Nonempty
valid policies therefore report `blocked`; success means only that a report
was produced. The preview does not run ordinary firewall apply, persist
policy, or modify Docker, UFW, iptables, or nftables. Neither query, `check`,
ordinary `apply firewall`, nor `apply all` installs a Docker policy. The
operator needs fresh read-only inventory from the target, not inference
from an empty or incomplete probe.

Policy version 1 is a JSON object with exactly `version` and `rules`. A rule
has exactly `ingress_iface`, `published_ip`, `published_port`, `proto`, and
`source_cidrs`. It proposes allowing only the given sources for new traffic
matching the specified ingress interface and original published destination.
It is not a default-deny policy and does not change unrelated endpoints.
See the [README example](README.md#preview-a-docker-firewall-policy).

The preview needs a unique, concrete bridge publication, the matching local
interface/IP, NAT-only routing without an alternate proxy or routed path,
and an exclusive iptables backend with an observed `DOCKER-USER` forwarding
hook for the address family. The pure `docker_policy.plan` function accepts
the shared `exposure.Inventory` snapshot. With `--docker-exposure FILE`,
`load_exposure` uses the trusted bounded reader and strict JSON decoder on a
saved ports or firewall exposure report. It projects Docker bindings for match
counts and diagnostics, discarding claims of completeness, bridge mode, routing,
backend, interfaces and hooks. The CLI labels this `offline_snapshot`; without
the flag it passes no inventory.
The planner does not infer the interface/address match, bridge mode, NAT-only
routing, or the forward hook from publications or chain/table presence.
Without explicit evidence, the affected rule stays `blocked`.

`DOCKER-USER` sees forwarded packets after destination NAT; matching a
published endpoint depends on the original destination. Host-local input/output
(including host networking or traffic terminated by a host proxy) is not on
that forwarding path. Docker's native nftables backend does not use that
hook; IPv6 routed traffic can reach container addresses without a host-port
mapping. An observed chain or table only establishes its presence, not its
attachment or packet traversal. Even when supplied evidence supports the plan,
the preview cannot verify effectiveness or internet reachability.

The [standalone guest test](integration/docker-policy/README.md) exercised
temporary filtering on 2026-12-13 for one IPv4 TCP bridge NAT publication
in an offline Debian 13 QEMU guest (Docker 26.1.5, iptables-nft). Only
`integration/docker-policy/run.py` drives this fixture. It is not a production
activation path and adds no automatic or persistent enforcement.

**Temporary Docker restriction (candidate):** `docker-restrict FILE
--confirm-temporary` is an opt-in command in the normal installation,
separate from offline preview, `apply` and the guest-only fixture.
The trusted active installation, host root and
non-bypassable local recovery-console confirmation are required.

UFW bootstrap, UFW updates and `docker-restrict` serialize on the same
advisory lock at `/run/.lhm-firewall.lhm.lock`, independent of `/etc/ufw`.
Removing or replacing the live inode would let writers lock different files.
Drain old versions and their pending writers before switching because the
previous lock differs. External writers are not coordinated by this lock.

Live preflight checks daemon and endpoint identity, socket ownership,
interfaces, Docker NAT and the first `FORWARD` jump to `DOCKER-USER`.
The temporary jump matches ingress, IPv4 TCP `NEW` in conntrack's `ORIGINAL`
direction, both the original published IP:port and the post-DNAT container
IP:port. The single source CIDR gets `RETURN` (not `ACCEPT`); other matching
sources get `DROP`. This does not isolate other paths.

After a restore test and snapshot recheck, a separate supervisor authorizes
the writer and starts a 60-second deadline. The writer repeatedly verifies
the active snapshot. Drift, missed heartbeats or caller loss end the window
early. Cleanup requires quiescent writers, a readable filter and an exact
owned chain, rules and first jump. Removal uses `iptables-restore --noflush`;
success requires the original filter and full live snapshot. A timeout can
still mean commit. Supervisor loss or changed rules can leave state uncertain:
no automatic retry or table flush. Verify and recover manually at the console.

On 2026-12-13 a separate [installed CLI test](README.md#temporary-docker-restriction-test-candidate)
in a full offline Debian 13 QEMU VM verified refusal without rule writes on
lock contention and rollback after a normal run (60.369 seconds). UFW was
absent, so this does not cover the later UFW configuration trust check.
Two subsequent no-NIC Debian 13 guests without UFW tested the final installed
CLI after filtering was verified. With `SIGKILL` sent to the caller alone
or the supervisor alone, rules were removed in 0.322 or 0.314 seconds,
respectively. Both runs restored nft, filter and NAT state exactly and left
no held lock, related processes or rules. Neither tested simultaneous loss.
The UFW-installed trust check has only offline coverage. These results do
not establish persistence or production readiness.

**Manual Docker policy (experimental, not production):** `docker-policy`
shares the temporary command's installed runtime, host root, local console,
live preflight and packet selector, not its supervisor or deadline. Changes
require a single confirmation flag and non-bypassable console approval.
Under the shared CLI update lock (`/run/lhm-cli-update.lock`) then the
exclusive firewall writer lock, recheck the journal, input and live snapshot.
LHM UFW bootstrap, UFW updates and temporary restrictions fail closed on
present or unverifiable state. External writers and older releases may
ignore these guards. Drain writers and resolve state before version changes.

`/var/lib/lhm/docker-policy/state.json` binds one version 1 rule to the
container ID, address, target port and random chain. Walk root-owned
directories without following links; reject group or other write access.
Require the final directory at `0700` and a root-owned, single-link regular
file at `0600` (at most 4096 bytes). Validate the schema, fsync the new file,
replace atomically and fsync the directory; also sync after unlink.

Install starts without state or LHM rules. After restore testing, journal
`pending` for insertion or `removing` for deletion before the live
`--noflush` write. Verify the underlying filter and live snapshot before
promoting to `active` or deleting state. The writer inherits both locks.
After a restore error, require no surviving child before checking the
outcome. Never replay the firewall write or retry a failed live observation:
it may indicate transient identity drift. An exact commit can still succeed
if verified on the first observation. On pre-write failure or an unchanged
live snapshot, restore the previous state only if the journal still matches.
Retry `fsync` only on `EINTR`. Any other final sync error fails the operation.
If the rename or unlink is visible, immediately attempt to restore the
interrupted journal without a live probe. If restoration cannot be confirmed,
require manual intervention.

Confirmed `remove` can delete rules in any phase only with exact ownership,
including the first jump and ordered chain. On a clean same-target baseline
without LHM rules it can retire `pending` or `removing` without a firewall
write, never `active`.

Unlocked `status` reports no state without inspecting rules; with state
only exact `active` passes. Manual `recover` accepts only `active` with
the same verified target: exact rules need no write, absent rules repeat
insertion, drift is refused. No boot hook, restart reconciliation or
automatic activation. Lost rules leave an exposure gap; recovery cannot
evict established connections. The [independent VM checklist](integration/docker-policy/README.md#installed-docker-policy-checklist-not-run)
has not been run. This experiment is for offline disposable VMs only;
neither temporary test covers this lifecycle.

**Site WAF preview:** This unprivileged command reads an explicit policy for
one site. It is not part of `apply all`, ordinary Caddy setup, UFW, or a
Fail2Ban jail. CrowdSec's Local API (LAPI) provides IP decisions to remediation
components; the separate AppSec listener inspects HTTP requests. Neither
running LAPI nor observing an IP decision proves that AppSec inspects
requests. The proposed request path defaults to the direct peer, without
trusting client-supplied forwarding headers. The CrowdSec Caddy integration
is a third-party module, not a feature of stock Caddy. Its stock module
contract is the only one supported by the preview. The candidate renderer
rejects `http.handlers.lhm_appsec_strict` in the policy, and offline binary
validation rejects it in the installed modules. The strict trial uses a
separate lab configuration and cannot authorize production activation.

The offline preview validates intent only and reports `blocked`. It does not
construct a `Runner` or read the target Caddy configuration; the renderer
refuses to produce a candidate without an explicit current configuration.
Live changes are unavailable: they would require verified prerequisites, a
site-scoped transaction with recovery, and real VM acceptance. Acceptance
must exercise the actual policy renderer
with the exact Caddy module and services, including benign traffic, AppSec
blocking, client identity, outage behavior, and recovery without affecting
other sites. Unit tests and generated plans are not that evidence.

### sing-box lifecycle

The CLI exposes only the canonical `sing-box` target under `install`, `configure`,
`update` and `uninstall`, outside `apply all`. Install defaults to `client`; `--config`
or the pair `--vless-domain` and `--trojan-domain` are only valid with
`install --type service` and cannot be combined. Update and uninstall infer a
single owned installation, but require `--type client|service` when both modes
are installed; no installed mode is also ambiguous without an explicit type.
Root is required for mutations, and the lifecycle owns the activation
confirmation. Dry-run does not download, generate credentials or run the service.

Initial install verifies the archive against the repository bootstrap pin
(1.14.5 for Linux amd64/arm64). Ordinary update discovers the latest official
stable release once and verifies the selected artifact before switching.
Explicit `update --rollback` uses the previous verified local generation
without network access. This is lifecycle design, not a claim about current
upstream release status or live validation. Client and service binaries have
independent paths and ownership receipts. The unit is
`/etc/systemd/system/sing-box.service`; it uses the dedicated `singbox` user and
group and a nologin shell. PID 1 runs the candidate's `sing-box check`
directly as that identity in a bounded transient unit with no capabilities.
LHM verifies that NSS adds no groups other than the private primary group.
The check shares the managed unit's filesystem sandbox, including any
single-file log write exception. Install then enables and starts the managed
unit (`systemctl enable --now sing-box.service`) and verifies systemd state.
After each actual start or restart it requires a stable nonzero invocation
and process identity with no foreign supplementary groups. It waits for
process-owned configured sockets and the required invocation-scoped INFO
completion record under one monotonic deadline. In file-log mode, verified
configured sockets can substitute for that record; no shared file text is
read as startup evidence. The file-log checkpoint detects rotation and
truncation only. Errors observed in the scoped journal fail either mode.
This does not prove protocol or upstream readiness.

`/etc/sing-box` is `root:singbox` mode `0750`, with `config.json` at `0640`
under the same ownership. `--config` requires a normalized absolute file path.
External and unmanaged config inputs must be `root:root` without group or other
access. An explicit repeat at the canonical path may instead verify the
managed target. LHM
does not overwrite differing canonical content. Checked service files and
directories reject extended POSIX access ACLs; checked directories also
reject default ACLs. If LHM cannot verify the ACLs, it refuses the path.
LHM refuses to change an existing config directory's group or mode when it
contains entries other than `config.json`.

stdout and stderr go to the journal; optional `log.output` must name a direct
child of `/var/log/sing-box`. The log directory is `root:singbox` mode `0750`
and the file is `singbox:singbox` mode `0640`. `ReadWritePaths` exposes the
file, not the directory. LHM does not rotate logs. Rename-and-recreate
requires an administrator to set the required ownership and mode and restart
the service with a timeout. LHM compares the live service's mounted log inode
to the host file and refuses a mismatch. With no capabilities granted, TUN,
transparent proxying, network administration, and privileged listeners are unsupported;
LHM does not configure the firewall or routing.

Install and update validate service config with the staged replacement binary
before switching the fixed executable. Update preserves active and enabled
states and restarts only an
already-active unit. If an update fails after switching binaries, attempt to
restore the previous binary and verify the prior runtime state. Uninstall
removes the mode's version history with its ownership receipt, leaving no
high-water mark to block a later pinned install. Service uninstall stops and
disables the unit before removing managed files; it retains config (including
credentials), logs, and account.

Ownership receipts match binary and unit digests before modification. Reject
unmanaged targets and never switch modes to work around a failure. The
lifecycle rechecks the reviewed state under a shared lock before changing it.
If recovery cannot complete, the pending transaction blocks subsequent changes
to that mode; the operator must inspect it rather than blindly retry.

The Caddy profile binds two distinct exact hostnames and independently generated
UUIDv4 WebSocket paths to VLESS on `127.0.0.1:10001` and Trojan on
`127.0.0.1:10002`. The profile receipt binds those pairs to the canonical
configuration digest; neither receipt nor journal stores authentication
credentials. Under the lifecycle lock and then the Caddy lock, one durable
pending transaction covers backend activation and both routes. Caddy is
published only after local backend readiness and loses just the owned routes
before backend removal, without starting an inactive Caddy or changing its boot
state. The Caddy locks serialize cooperating LHM writers;
checks immediately before publication detect drift but are not a file
compare-and-swap. Do not edit the Caddyfile directly during a transaction.
A failure or uncertain rollback reports failure and
leaves unresolved state for inspection. A confirmed local configuration may
still have trusted HTTPS pending ACME; no DNS or firewall rules are changed.
On a freshly committed profile, a separate foreground terminal opt-in can
display credentials without passing them through the normal report.

REALITY is an optional third inbound, restricted to a fresh managed Caddy
profile install (`--with-reality`) or an existing managed Caddy profile
(`configure --add-reality`). Both forms require the client endpoint (IPv4 host
or DNS name on port `8443`), TLS server name (FQDN), and handshake target
(FQDN on port `443`); those options do not stand alone. `configure` is a
profile change only, not a config replacement, domain replacement or
version switch. Activation verifies trusted TLS 1.3 with the configured server
name and pins the verified public IPv4 address of the handshake destination.
The direct VLESS Vision listener is `0.0.0.0:8443` (IPv4
TCP only), with no WebSocket transport. Caddy HTTPS remains on `443`;
adding REALITY to an existing profile does not change its Caddy routes, DNS
or firewall rules. Local listener evidence does not establish upstream
end-to-end handshake or proxy success.

Only after a committed change and an exact `y` on the same foreground
controlling terminal can LHM display the new REALITY client endpoint, UUID,
Vision flow, server name, public key and short ID. It does not display the
private key or a WebSocket path for REALITY. JSON, verbose, redirected,
bypassed and non-interactive runs do not reveal credentials.

## Execution model

Every apply module = list of Steps: `check() -> plan() -> confirm -> backup ->
execute -> verify()`. Idempotent check first: target state already reached => skip,
no confirmation. Otherwise print the full plan (file diffs, risks) and ask for
one exact `y`. Abort on anything else; completed steps are kept, print a rollback
hint.
For `apply cleanup-services`, selecting units is input to the plan, not confirmation.

`LHM_CONFIRM_BYPASS=1` (env, exact value `1`) skips the single confirmation prompt
where supported for unattended root runs and the integration suite
(`lhm/integration/`). It is not a CLI flag and never bypasses the idempotency
check or the dry-run guarantee. SSH hardening confirmation and recovery,
`apply cleanup-services`, `apply swap`, SSH chmod plans, and both phases of
the missing-UFW workflow do not honor it.

### Swap provisioning

Swap is an explicit apply target, outside the default module order and the
aggregate `check` audit. A live run that needs changes requires root, displays
the plan before mutating state, and requires a TTY and one exact `y`. Dry-run
uses local read-only evidence (including the offline systemd `.swap` unit-file
inventory), never confirms or mutates, and returns `PLANNED`, `SKIPPED` for an
already-met target, or `FAIL` when evidence or safety checks prevent a plan.
Both live and dry-run require a verified writable ext4 root filesystem before
planning or skipping; XFS and other filesystems are not supported.

For RAM of up to 2 GiB, the active swap target equals RAM; the next inclusive
RAM bounds of 8 GiB and 32 GiB target 2 GiB and 4 GiB respectively; larger
hosts target 8 GiB. Count existing active bytes from `/proc/swaps` and never
resize or disable existing swap. A positive deficit is rounded up to a page
and given one header page at `/swapfile.lhm`. The ext4 root filesystem must
retain `max(2 GiB, ceil(total_bytes / 10))` available bytes after provisioning.
Refuse insufficient space rather than reducing the allocation.

Reconcile known boot sources in `/etc/fstab` and systemd `.swap` units with
active swap; refuse inactive or unverifiable persistent sources. After
confirmation recheck state under the fstab lock. Verify activation in
`/proc/swaps` before committing persistence, then atomically replace and
verify `/etc/fstab` separately, retaining a backup. This checks configuration,
not actual activation after reboot.

## Safety rules

1. Backups: copy to a private sibling temp file and publish atomically as
   `f.bak`, `f.bak.1`, `f.bak.2`… without overwriting existing backups.
   `rollback` uses the newest number and atomically replaces the target.
   The CLI accepts only exact managed system-file paths, not aliases or
   symlinks. Restore `authorized_keys` manually as the account owner. Caddy
   and fail2ban configuration require lifecycle-aware reapply, not file rollback.
2. Appends to existing files use marked blocks. Repeated runs compare the body;
   changed content replaces only that block after a backup. Malformed blocks
   are rejected without a write:
   ```
   # ===== lhm 2026-11-22T10:00:00Z ssh-hardening begin =====
   ...content...
   # ===== lhm ssh-hardening end =====
   ```
3. Drop-in preferred over appending (sshd first-match-wins semantics would
   silently ignore tail appends): `/etc/ssh/sshd_config.d/99-lhm.conf`,
   `/etc/sysctl.d/99-lhm.conf`, `/etc/systemd/system/<svc>.service.d/99-lhm-sandbox.conf`,
   `/etc/audit/rules.d/99-lhm.rules`, `/etc/fail2ban/jail.d/99-lhm.local`,
   `/etc/systemd/system/apt-daily.service.d/51-lhm.conf` and
   `/etc/systemd/system/apt-daily-upgrade.service.d/51-lhm.conf`.
   Creating a new drop-in needs no `.bak`; identical content needs no rewrite.
4. SSH anti-lockout order (apply ssh-user -> ssh-hardening): create user, install
   authorized_keys (0700/0600, validate pubkey format first) -> only then write
   drop-in `PermitRootLogin no, PasswordAuthentication no,
   KbdInteractiveAuthentication no, Port 22345` -> `sshd -t` must pass -> gate on
   `sshd -T` effective values (port/root/password) BEFORE any reload: an earlier
   `sshd_config.d/*.conf` (e.g. Ubuntu 50-cloud-init.conf) wins first-match, so a
   mismatch rolls the drop-in back and FAILs naming the conflicting directive.
   Public keys must have a supported type and structurally valid wire fields
   with no trailing data. This is not proof of authentication.
   An active `ssh.socket` or `sshd.socket` can own the listener, so `sshd -T`
   does not establish the live port. Disable that socket and restart
   `ssh|sshd`, otherwise reload the service. When `ss -tlnp` is available,
   check for an SSH-owned listener; an unrelated listener is not a pass.
   A live change requires an observed prior listener and a successful
   post-change listener check. A socket-to-service migration preserves
   whether the listener is configured to come up on reboot.
   The per-admin `sshd -T -C` check requires public-key authentication to
   be enabled and permitted by at least one authentication chain. It also
   requires a single effective `AuthorizedKeysFile` resolving to that
   account's managed key. Ambiguous whitespace or multiple printed paths are not
   treated as evidence. The check evaluates one connection context, not
   every possible source or destination.
   After an attempted candidate write, restore or verify this run's prior
   drop-in, then recover and verify SSH runtime under the old configuration
   even if the CLI never issued a reload. A daemon may have read the
   candidate during an independent restart or socket activation; matching
   listen addresses and ports alone do not prove the old authentication
   configuration is in use. Prepare OpenSSH's privilege separation directory
   (`/run/sshd`) before validating the restored configuration. Recovery reports
   failure explicitly if the prior listener cannot be confirmed. Do not switch
   away from a socket when its original enablement cannot be read.
   SSH apply, confirmation, timed and manual recovery, and CLI rollback of the managed
   SSH drop-in serialize against the same SSH mutation lock. Confirmation and
   recovery recheck the current transaction under lock so a stale ID or a race
   at expiry cannot act on a newer or already resolved transaction. While a
   transaction is pending, refuse a new SSH hardening apply and manual rollback
   of the managed drop-in. The lock does not coordinate out-of-band changes:
   operators must not run `apply firewall` or `apply sandbox` concurrently.
   The `sshd -T` gate also checks that a non-empty effective `AllowUsers`
   includes all the selected administrators. Existing managed names are
   retained, `--allow-user` appends names, and initial discovery runs only
   when there is no managed drop-in and no explicit list. Other OpenSSH
   allowlist directives are not rewritten.

   `--ssh-user` chooses the existing non-root NSS account whose `.ssh` and
   `authorized_keys` modes are tightened to 0700/0600, independently of
   `--allow-user`. Root without a verified non-root sudo invoker must pass
   `--ssh-user NAME`, even for drop-in-only hardening. No missing paths are
   created. A mode change may only remove permission bits. Refuse symlinks,
   incorrect ownership, unsafe write or special bits and multiply linked
   `authorized_keys`. For direct root key imports, the source file and its
   parent directories must be root-owned, symlink-free and not writable by
   group or others.

   For a changed live `apply ssh-hardening`, obtain one confirmation first, then
   arm and verify a 10-minute systemd timer before any drop-in or mode change
   and print the transaction ID. Timer setup failure or unknown state fails closed.
   The timer is independent of the CLI and starts recovery if the transaction
   is still unconfirmed at expiry, even if the CLI is interrupted or killed.
   Its scope is the current boot only. PID 1 schedules transient
   `lhm-ssh-rollback-<id>.timer` and `lhm-ssh-rollback-<id>.service` units.
   LHM verifies their state and reads the monotonic deadline from systemd via
   `/run/dbus/system_bus_socket`. The volatile transaction journal is
   `/run/lhm-ssh-rollback/pending.json` (root-only, `0700` directory and `0600`
   file).

   Journal the account, durable inode identities (including `statx` birth time)
   and original modes, plus intent and completion evidence for each chmod.
   A chmod plan requires a verified foreground Linux console (not a PTY),
   `rescue.target` or `emergency.target` active and `multi-user.target`
   confirmed inactive. The operator must quiesce external key writers and
   keep that console available. The console and unit state are checked before
   confirmation and again before chmod; confirmation bypass is disabled.
   Permission-only transactions do not reload sshd, but still require a fresh
   login and confirmation. Recovery never chmods or widens permissions. After a
   journaled chmod attempt, automatic recovery can restore sshd but retains the
   failed marker and reports the targets for manual review. On an independent
   Linux console, the operator can restore the recorded original modes of
   attempted inodes after verifying identity and safety; the recovery command
   verifies the modes and finishes rollback without chmod.
   Do not modify replacements or unattempted targets.

   The worker invokes `/opt/lhm-ssh-rollback/python/bin/python3.13` with
   `-I -S -B`. It requires standalone CPython 3.13 with its own prefix-local
   stdlib and Python search paths, then adds `/opt/lhm-ssh-rollback/src` to
   import the same release's `lhm` package. Both trees and their ancestors
   must be root-owned, not group- or world-writable, and symlink-free. The
   dedicated root-controlled deployment keeps the worker independent of
   the caller's checkout, project venv, and uv runtime. Path checks protect
   the installed copy, not its provenance: provision only from trusted artifacts
   (see [README](README.md#provision-the-ssh-watchdog)).
   Arming requires matching protocol, schema and source fingerprint. This
   worker uses protocol v5 (previously v4); the journal schema remains v1.
   Resolve any pending transaction with the installed release's commands before
   upgrading the CLI and worker to a matching release. The new commands have
   no legacy aliases.

   Have local or out-of-band console access and keep any old SSH session open.
   As soon as local verification succeeds, apply flushes a client command to
   stderr and waits in the original terminal without holding the mutation lock.
   The command carries the transaction ID for a new, non-multiplexed key login
   as an approved administrator on the target port from a second terminal.
   The operator supplies the client-reachable host or SSH alias and replaces
   the example CLI path if needed with their trusted, root-controlled absolute
   path. The quoted remote command runs the authorized CLI directly through
   sudo and preserves the new session's `SSH_CONNECTION`. The new login is
   an operator test, not another CLI prompt.
   `lhm apply ssh-hardening confirm ID` requires root via an authorized
   administrator, a TTY, and one exact `y`, with no bypass. It checks the
   stock OpenSSH process ancestry for a transport that started strictly after
   local verification in this boot. It rechecks the transaction, reported
   target port and local listener before accepting. Neither the apply output
   nor `SSH_CONNECTION` proves the actual destination port or that
   public-key authentication took place.

   Terminal outcome receipts are retained for each transaction ID in the
   current boot. The original apply requires verified confirmation for its own
   ID and boot to exit zero; an absent pending marker is not proof of success.
   Verified rollback and unknown outcomes exit nonzero. Ctrl-C during this wait
   exits 130 without disarming the watchdog. In contrast, confirmation durably
   writes a `failed` marker before it stops the timer; killing confirmation
   can leave that marker with the timer already stopped.
5. Firewall order: probe the ports sshd listens on NOW (`ss -tlnp`, fallback
   `sshd -T`), allow every current SSH port AND 22345/tcp BEFORE
   `default deny incoming` + `enable`. A server still on port 22 (or `apply all`
   with only ssh-user done) must keep its current port open. When no listener can
   be probed, an explicit `--allow PORT/PROTO` is accepted only if neither
   socket is active and the standalone `sshd -T` fallback succeeds without
   any `Port` entries. Unknown socket state, incomplete active-socket
   evidence or a failed or invalid fallback blocks UFW even with `--allow`.
   Only `ALLOW`/`ALLOW IN` rules satisfy the inbound check: `ALLOW FWD` is not
   an inbound rule. Check IPv6 capability locally, not from routes or globally
   scoped addresses. Unknown capability or unknown UFW IPv6 settings block
   live apply, as does any mismatch between them. For enabled IPv6, verify
   inbound coverage for both address families. If active UFW defaults differ
   from the target, fail rather than restart UFW to change the defaults.
   On first activation, recognize Debian 13 `ufw=0.36.2-9`'s stock startup
   sysctl directive sequence at `/etc/ufw/sysctl.conf` alongside the existing
   baseline. Keep the ordinary startup and rule-order checks; conflicts with
   external firewall rules are still refused.

   The read-only `check` audits `22345/tcp` for IPv4 and, when locally
   enabled, IPv6. `OK` requires active UFW, default deny incoming, and
   corroborating UFW status and live evidence of unrestricted inbound
   coverage in every required family. Verified absence of an unrestricted
   allow in the live UFW user chain is drift; an explicit deny counts only
   when both live rule order and UFW status confirm it. Confirmed drift
   (including inactive UFW or a known non-deny incoming default) yields
   `needs-change` even with uncertainty. Otherwise, unverifiable evidence
   such as unknown or mismatched IPv6 settings yields `UNKNOWN`.
   No rules are changed.

   Installed UFW uses the normal firewall plan. Standalone changes still
   require a verified recovery console or SSH session on each run; an
   unknown PTY is refused. An unsafe or unknown dpkg state fails without
   package or firewall changes. Explicit package absence
   permits a separate install phase only for the reviewed Debian 13 archive.
   Live standalone `apply firewall` prints a notice and installs eligible
   missing UFW without a flag or install confirmation, from a verified Linux
   console as root or a verified interactive stock OpenSSH session using
   ordinary `sudo`; ambiguous sessions are refused. Keep an independent
   recovery console available for the SSH path. `apply all` still requires a
   verified console and separate install confirmation. Dry-run only shows
   the conditional install phase without checking package state or contacting APT.
   Debian packaging may enable the systemd unit for boot. Verify disabled
   configuration and inactive runtime and service before making a fresh
   network plan. Require explicit confirmation of that plan before applying
   rules or activating UFW; declining it leaves the package installed.
   Neither the `apply all` install prompt nor the post-install network
   confirmation supports the environment bypass. If the SSH session is lost,
   do not automatically continue to the next phase or resume on reconnect;
   completed changes may remain.
6. Verification uses `sshd -T`, `ss -tlnp`, `ufw status verbose`, sysctl spot
   checks, `systemd-analyze security`, audit and Fail2Ban probes.

   `apply fail2ban` and `apply alert` require verified live SSH listener ports
   from `verified_live_ssh_ports()` (`ss -tlnp` process-attributed listeners
   plus active `ssh.socket`/`sshd.socket` units, never falling back to
   `sshd -T` when `ss` fails or times out). Both modules fail closed when
   effective SSH ports cannot be confirmed.

   LHM reads configured `bantime.increment` with `fail2ban-client -d` and
   verifies live sshd enforcement via `fail2ban-client status sshd` (failing
   closed on timeout `124` or missing binary `126`/`127`), `get sshd actions`,
   `actionstart`/`port`, and `nft --numeric list chain inet f2b-table f2b-chain`.
   On-demand pending state is accepted only when `Currently banned == 0` is
   confirmed and `nft` succeeded or confirmed the table/chain absent (never on
   `nft` rc `124`/`126`/`127` or unknown ban counts). When active bans exist,
   LHM verifies per-family (`ip`/`ip6`) rules, destination ports, and nftables
   set membership (`addr-set-sshd` / `addr6-set-sshd`) for every banned IP
   family. Unreadable or non-UTF-8 `jail.d/99-lhm.local` reports `UNKNOWN`
   (`unverifiable`) rather than silently treating the drop-in as absent.

   A failed step returns a non-zero exit code. Exit codes:
   0 = all steps OK/SKIPPED/CHANGED, 1 = a step FAILed, 2 = usage error, 3 =
   ABORTED (the user or a non-TTY stdin refused the confirmation; the declined
   phase did not run, but completed phases are not undone). `apply all`
   validates option syntax and preflights the backup `--target` (ancestors,
   mode, ownership, and `.lhm-backup-dir` marker) before dispatching any module.
   Execution stops at the first FAIL (exit 1) or the first ABORTED module
   (exit 3, naming it).
   Sandbox writes a per-service pending-activation marker before changing a
   drop-in. `NeedDaemonReload` is
   tracked as tri-state (`True`/`False`/`None`) so probe failures fail closed
   during apply/verify and report `UNKNOWN` in `check`. Pending markers for
   restarted services are cleared only after **all** services in the batch
   restart cleanly. If `daemon-reload` or any
   restart fails, the step FAILs and sandbox attempts to restore each changed
   drop-in (or remove a newly created one) and checks recovery `daemon-reload`
   and affected service restarts; if recovery fails, pending markers for all
   restarted/affected services remain on disk so `lhm check` continues to flag
   stale runtime state.
   `sandbox._installed()` distinguishes loaded, `not-found` (skipped) and
   probe errors (FAIL/`UNKNOWN`). The
   whitelist excludes `ssh.service` to keep interactive sudo and
   home writes working.
   Automatic recovery is per-module and deliberately narrow — lhm only undoes
   changes it made in this run, never global host state: ssh attempts to restore
   its prior drop-in and listener, never chmods; **firewall never disables a firewall that was already
   active** (no automatic `ufw disable`, the
   hint is conditional/manual) and **audit never rewrites/replaces pre-existing
    audit rules after a live verification failure** (a load failure can leave
    `99-lhm.rules` on disk; use the manual rollback hint). A failed run may be
    partially applied; earlier modules stay applied.
   Config/listener checks (`sshd -T`, `ss -tlnp`, `ufw status`) validate the local
   configuration only, never that remote key/password login works: keep the proven
   admin session open and test key login from a second session.
   The SSH timer schedules an attempt, not a guarantee of restoration. The
   worker returns exit status `75` for transient I/O (including journal read
   `EIO`), probe failures, pending jobs, and listeners not yet ready. A failed
   recovery-time `sshd -t` (including exit `255`) also defers recovery: that
   exit code does not distinguish invalid syntax from an unavailable prerequisite.
   The transient service uses `Restart=no`, `RestartForceExitStatus=75`,
   `RestartSec=5s`, and `StartLimitIntervalSec=0` to retry only status `75`
   without a start-rate limit.
   Corrupt recovery state or external drift in the managed configuration
   instead retains the pending marker for manual recovery without overwriting
   external changes or triggering a restart loop. The `failed` phase blocks
   confirmation until the transaction is resolved; it does not diagnose an
   account or SSH key problem. Check the apply and confirmation output
   (including stderr) and the current boot's journal for `lhm-ssh-rollback-<id>.service`.
   `lhm apply ssh-hardening recover ID` requires root, a TTY, and one exact `y`
   with no bypass.
   For a matching failed transaction in the same boot, it finalizes a valid
   receipt after verifying the timer is inactive, without replaying confirmation
   or rollback. If no receipt exists, it attempts the original rollback. An
   invalid receipt blocks both paths and leaves the marker. Use the local or
   out-of-band console; see
   [README](README.md#recover-a-failed-ssh-transaction) for legacy v1 recovery
   without replacing the installed worker or deleting the marker.
7. Secrets: prefer `--webhook-file PATH` (private `0600` canonical regular file
   under a trusted parent chain, no symlinks, hard links, or leading `//`) or
   the interactive `getpass` prompt on a TTY. `--webhook URL` warns on stderr
   and exposes the URL in the original command line.
   The alert script embeds the webhook URL, so it is installed 0700 root:root
   and its `.bak` is no more permissive than 0700; unit files never contain
   the URL. Re-runs and `check` compare type, mode/owner, UTF-8 content,
   detected SSH ports, and timer status (requiring persistent `enabled`,
   rejecting `enabled-runtime`; unreadable config stays `UNKNOWN` with exit 1
   even when other drift exists).
   The alert script tracks UTC epoch windows (`@<epoch>`), persists the initial
   1-hour lookback start on first run before collection/delivery so an initial
   failure is retried instead of skipped, refuses symlink/non-regular/corrupt
   state files without overwriting them, aborts without advancing state if
   `journalctl` fails, and atomically advances the state file only after
   delivery succeeds or the window is empty. Error logs are passed to Python
   via a temp file path (`LHM_ALERT_ERRS_FILE`) rather than an environment
   variable so arbitrarily large journal bursts cannot hit Linux `MAX_ARG_STRLEN`;
   Python reads at most the last 64 KiB, takes the last 50 lines (capped at
   2,000 chars), and reports HTTP/network failures as a single sanitized stderr
   line without leaking the webhook URL or raw log content. Shell
   template values are single-quoted, so values with `'` or control characters are
   refused, not escaped. Error messages and plans only echo the webhook's scheme +
   host, never its path/query; `--verbose` prints "(content hidden: contains a
   secret)" instead of the script (the `.bak` copy and the diff are suppressed
   too). The alert script passes the URL to its Python sender via the environment.
   Non-shell templates likewise reject quotes and control characters in
   substituted values; format-specific inputs still have separate validators.
   Backup target: refuse `/`, `/home...`, `/etc...`, system subtrees (`/usr`,
   `/bin`, `/sbin`, `/lib*`, `/boot`, `/dev`, `/proc`, `/sys`, `/run`), shared
   roots (`/tmp`, `/var`, `/var/tmp`, `/var/backups`, `/var/lib`, `/opt`,
   `/srv`, `/mnt`, `/media`), symlinks, and characters outside `[A-Za-z0-9/_.-]`.
   Both traversal and file commands use `./` prefixes and `--` option
   terminators so hyphen-prefixed path components cannot be mistaken for flags.
   Create only a fresh `0700` dedicated
   directory with a `0600` `.lhm-backup-dir` marker (`lhm-backup-target-v1\n`);
   never `chmod` an existing directory. Preflight, apply and the script check
   ancestor ownership and writability, the `0700` leaf and an exact `0600`,
   single-link regular marker of exact byte length and content (`cmp -s` in
   shell, exact byte comparison in Python). The script acquires `flock` after
   these checks.
   The script uses `umask 077` (archives `0600`), validates `tar -tzf` and
   `sha256sum -c` in private staging, publishes `.sha256` before `.tar.gz`,
   and tags `tar` exit `1` as `-warn`. Rotation enumerates archives via POSIX
   globbing restricted to the strict managed filename pattern
   `lhm-backup-YYYYMMDDTHHMMSSZ(-N)?(-warn)?.tar.gz` (never word-splitting `ls`
   output), leaving non-managed files untouched with a count-only notice. Normal
   rotation protects a verified complete archive and skips pruning if none
   verifies; warning runs rotate only managed `-warn` archives.
   `verify_archive()` validates the newest managed archive and also requires at
   least one verified complete (non-`-warn`) managed archive.
8. Audit verification checks `auditctl -s` (`enabled 2`) and whether the
   normalized `auditctl -l` rule list includes the required watches and
   syscalls from `templates/audit-rules.tmpl` (supporting
   classic `-w` and audit 4.x `always,exit` watch-as-syscall forms, normalizing
   `/var/run`→`/run` and `auid!=unset`/`-1`/`4294967295`, and treating `arch=b32`
   as required on x86/x86_64 and optional on non-x86). Watch collapsing rejects
   rules carrying `arch=` or extra filters, syscall normalization preserves
   `path`/`dir`/`perm` filters and rejects duplicate `arch=`, and any `never`
   rule on `task`/`exclude` or any `never,exit` rule preceding a required rule
   marks live coverage unverified (failing closed). Unparseable output
   leaves the live comparison unverified. When the kernel is already
   locked immutable (`enabled 2`) with mismatched or unverified live rules,
   apply refuses a blind reload and fails with a reboot/manual-recovery hint.
   `lhm rollback` is a non-idempotent write: it requires root and, unless the
   bypass is set, one prompt on a TTY. It backs up the current file first (a
   rollback can itself be rolled back).

## Modules (`apply all` order, grouped)

| # | module | summary |
|---|--------|---------|
| 1 | updates | refresh APT and upgrade (`--security-only` uses a verified isolated security view); configure the independent security worker for `apt-daily-upgrade` |
| 2 | ssh | optional `ssh-user` provisioning; `ssh-hardening` is standalone |
| 3 | firewall | allow 22345/tcp and current SSH ports first, default deny incoming / allow outgoing, enable |
| 4 | fail2ban | apt install fail2ban + nftables; `jail.d/99-lhm.local` follows verified live SSH listeners (fails closed when unconfirmed), systemd backend, aggressive mode, maxretry 3, findtime 30m, incremental bantime starting at 8h, live daemon action and per-family nftables rule/set-member verification; optional Caddy jail; never edit `jail.local` |
| 5 | sysctl+sandbox | sysctl.d template (rp_filter, no icmp redirects accept, kptr_restrict=2, dmesg_restrict, unprivileged_bpf_disabled); sandbox drop-ins for nginx and fail2ban only, tri-state `NeedDaemonReload`, per-service activation markers (cleared only after batch/recovery success), and rollback on reload/restart failure |
| 6 | logging/audit/alert/backup | persistent journald + logrotate; audit immutability and order-aware normalized rule verification; daily alert via a 0700 script configured with `--webhook-file` or TTY prompt, persistent timer, file-backed log passing and first-run retry state; daily locked, staged tar backup of `/etc` and `/home` with ancestor and exact `0600` marker checks, SHA-256 manifest, and managed-name rotation |

**App service (explicit only):** `query app-service UNIT.service` and
`apply app-service UNIT.service` operate on one guarded systemd service
without changing the `sandbox` whitelist or the `all` sets. Query observes
systemd properties only. Live apply requires effective root and one
interactive confirmation (no bypass) to verify an exact committed LHM
drop-in, its existing dedicated non-root identity and state, and the running
process. It does not converge drift, provision an identity, or restart the
service. User, group, and `StateDirectory=` must match the unit stem; the
policy requires `StateDirectoryMode=0750` and `UMask=0027`, with no recursive
chown. Identity verification requires a matching per-unit receipt, files-only
NSS for `passwd`, `group`, `shadow`, and `gshadow` (`initgroups` absent or
`files`), access to `shadow` and `gshadow`, and filesystem support and
privileges to read and verify the state's `trusted.lhm_app_state` xattr.

Explicit `apply app-service UNIT.service --enroll` supports only a fresh
deployment with no pre-existing unit, identity, state, or enrollment record.
It does not convert a running root service, adopt a manual deployment, or
retry a partial enrollment. An offline cutover is an administrator operation
outside LHM, not an enrollment path. See
[README](README.md#enroll-a-fresh-application-service). Do not restore root
execution with code, configuration, or state the service account could modify.

Live verification requires the root-controlled `/etc/lhm/app-service/<stem>.probe`
UTF-8 JSON (up to 4 KiB; exact keys `port`, `path`, `expected_body`; see
[README](README.md#verify-an-existing-managed-application-service)). The
apply-only probe pins the `127.0.0.1` listener and accepted socket to `MainPID`,
rejects wildcard or non-loopback TCP listeners on the chosen port or owned by
`MainPID`, and requires an exact plain HTTP 200 response (8 KiB headers, up to
512 bytes of body, connection close within 3 seconds). The literal path is limited to
256 characters. The probe independently binds its evidence to the running
invocation. Systemd activation alone is not application health. Neither query
nor dry-run sends requests.

**Logging:** Keep the existing default journald policy; select the smaller
caps explicitly with `apply logging --profile server`. `apply all`
must not silently replace the selected profile with the default. The renamed
template retains the previously rendered contents, and existing pending
markers for the former name still identify the same profile. Journal caps
do not bound total log disk usage or manage Docker, Caddy access, or audit log
retention. `query logging` is read-only; see the
[README](README.md#server-logging-profile) for dry-run and journal checks.

**Updates:** The APT security check uses the OS codename, native architecture,
distro archive keyring and signed Release metadata. The keyring package is
`debian-archive-keyring` on Debian and `ubuntu-keyring` on Ubuntu. For a managed
source, Debian uses its security archive; Ubuntu uses its security archive or
Ubuntu Ports depending on architecture.
Refuse unsafe source options, failed refreshes and missing or unverified native
indexes. Missing indexes can still be verified by a signed empty SHA-256
digest and zero size, or skipped if optional and absent from the signed
checksums. A separate architecture-based exception applies to a configured
but unloaded `<component>/binary-all/Packages` target when the signed
`Architectures` field lists the native architecture and either omits `all`
or the signed `No-Support-for-Architecture-all` field opts `Packages` out.
This exception does not relax signed SHA-256 and size checks for loaded indexes
(including `binary-all`) or native index verification and enabled-component
coverage.
Live apply may add `lhm-security.sources` only when a security source
is absent and it can derive components from a distro-keyring-scoped base source.
The scheduled worker requires an existing scoped source and does not create one.
A missing trust anchor is not bootstrapped.
On Debian trixie, interactive primary-file migration can append `non-free` to
one unambiguous official (or becoming official) `trixie-security` binary
entry. Use the configured native `trixie` base target for exact `non-free`,
scoped to the distro keyring already or as part of the same official or
Tencent base migration. Without trusted base evidence, skip component-only
migration and proceed with the ordinary update checks.
After the private backup and replacement, check original targets and then the
added targets for the same architectures. No cached metadata is needed to
plan the edit; signed index verification after refresh is unchanged.

Normal apply uses the host's APT view for its upgrade. Manual `--security-only`
and scheduled upgrades use `apt-get` with a freshly verified, isolated
security-only view, not `unattended-upgrade`. Bootstrap installation of missing
packages uses a separate distro base plus security view. In security-only mode
its dpkg pre-install hook refuses a locked action plan that would change an
existing package. Fail closed on local unattended blacklists, whitelists or APT
pinning instead of dropping administrator exclusions. Config rollback does not
roll back package changes.

Provision the automatic worker first with `scripts/install-apt-security.sh`
from a trusted, reviewed, committed `HEAD`; follow the
[installer steps](README.md#provision-the-apt-security-worker) to verify the
commit and managed CPython image. Protocol `lhm-apt-security-v3` fingerprints
the ordered paths and content hashes in `apt_runtime.WORKER_FILES`, including
`templates/apt-security.sources.tmpl`, not the whole package or interpreter.
The CLI and worker must come from the same reviewed release. The installer
probes a private root-controlled runtime, then on first install publishes
`/usr/local/libexec/lhm-apt-security` without replacing an existing launcher.

For `--upgrade --from <reviewed-old-commit>`, `--dry-run` previews inputs
only. Operators must pause automatic tasks and drain running work first.
The installer reconstructs the old manifest from reviewed Git sources
(v2 full tree or v3 explicit list), never by executing the installed worker.
Under the APT control lock it rechecks the old installation, verifies the
candidate and replaces only the launcher. Both staged and published probes
(`--probe`, `--probe --windowed`) must match the new release exactly.
Keep the previous runtime and launcher backup. Launcher replacement is not
a crash-safe transaction with the CLI. After failure or power loss keep
automation paused, verify files before execution, recover a matching pair
and verify both probes before resuming.

Installation does not change APT or systemd timers. `apply updates` requires a
matching helper; without a maintenance policy it also requires an already
enabled, active `apt-daily-upgrade.timer` triggering `apt-daily-upgrade.service`.
Replace only verified stock commands:
`apt-daily` refreshes indexes only, and `apt-daily-upgrade` invokes the helper.
Conflicting local commands or managed drop-ins are refused. Query and check
inspect existing indexes and policy without refreshing or upgrading;
unprivileged inspection may leave the private scheduled policy unverified.

**Maintenance policy:** An explicit `apply updates --maintenance-window
WINDOW --timezone UTC` changes configuration only; it does not upgrade.
Windows are weekly, use UTC, and start and end on the same day.
`--security-only` selects an upgrade, so it cannot be combined with policy
configuration. `--timezone` is a policy setting, not a one-off override
of the stored gate.
Later standalone applies and the scheduled worker honor the same gate.
The weekly timer is non-persistent: it skips missed windows instead of
catching up on boot. Inside an open window, the worker runs the security
upgrade first and only attempts optional `needrestart` bootstrap if time
remains. Query reports the next window, configured time zone and report-only
mode. Lack of access is unknown rather than unconfigured.

Restart handling is report-only. `--restart-service` is rejected because a
systemd state snapshot cannot verify which jobs a restart would propagate.
This does not prevent package maintainer scripts from restarting services.
Service-state diagnostics do not establish application health. Machine
reboots and multi-node rolling updates are out of scope.

Runtime validation of Debian/Ubuntu release, architecture and archive trust
is not a VM test matrix. The Ubuntu 24.04 container updates scenario tests
dry-run planning, not a live transaction or scheduled execution.

**Caddy:** Start the loopback backend and deploy with explicit
`apply caddy --site HOSTNAME --upstream LOOPBACK:PORT`, which never changes UFW.
The Caddyfile pairs one DNS hostname with a loopback upstream and redirects
that site's HTTP requests to HTTPS on the same hostname. Then use a separate
confirmed `apply firewall` run for `80/tcp` and `443/tcp`; these rules are
automatic only with verified routing and listeners on an active, enabled,
LHM-managed instance. Dry-run does not perform that live probe. The Caddy plan
does not open UDP or upstream ports or remove old rules automatically. Public
access requires DNS pointing to a reachable IP.
Install the distro package with its default service held, refuse unmanaged
config takeover, validate as the service user, and attempt to restore the
previous config if activation fails. A failed loopback backend check can
leave Caddy active. A service status check does not verify public DNS, TLS or
reachability; verify the redirect and HTTPS externally.

**Fail2ban:** Load order is `jail.conf` → `jail.d/*.conf` → `jail.local` →
`jail.d/*.local`, so the lhm drop-in overrides a hand-maintained `jail.local`
without touching it. The SSH jail accepts `--bantime`, `--findtime` and
`--maxretry`. `bantime.increment` needs the dbfile (Debian/Ubuntu default
`/var/lib/fail2ban/fail2ban.sqlite3`, enabled by packaging). The drop-in uses
factor 3, a calculation capped at 4 weeks and 30 minutes of randomization.

The `caddy-lhm-access-*` file jail requires an explicit operator attestation
(`apply fail2ban --caddy-direct` and repeatable `--caddy-protected-path PATH`),
a readable JSON access log and a verified active managed Caddy config. LHM
does not infer direct-client topology or configure authentication. The filter
matches only an actual `401` on a listed path or its bounded variants
(ASCII case, single percent-encoding, optional trailing slash and up to 32
slashes per separator with `.` segments), excluding the query string, and
takes the IP from the socket peer. `--caddy-maxretry` defaults to
5 in both modes and must be at least 2 for the file jail. The file jail's
nftables actions cover TCP 80/443 and UDP 443; they do not open UFW ports.

Version only the jail identity hash with `normalized-v1`, leaving the stored
attestation and runtime digest guard unchanged. On upgrade, ordinary apply
revokes literal-only approvals. Broader matching requires a fresh
`--caddy-direct` approval with the full path list.

Bind the path list to the running config fingerprint. A mismatch or unreadable
runtime prevents new and restored bans. Reapplying fail2ban disables stale
jail state, and applying changed Caddy config or starting inactive Caddy
revokes the file jail. Before changing ingress topology, use
`--caddy-revoke-direct`; re-attest after reconfiguration only if the topology
and full protected path list are still valid. `--caddy` (also on `apply all`)
selects the legacy journald mode (401/403/404/429), and is mutually exclusive
with direct opt-in and revocation. Existing legacy jails are not migrated
automatically. Do not take over external Caddy jails or filter overrides.
Activation is
`fail2ban-client reload --restart` when the daemon is already active (jails are
restarted in place, the server and its bans stay up) and `enable --now` when it
is not: a plain `systemctl reload` never re-runs the action's `actionstart`, and
when `banaction` resolves to a new action name fail2ban 1.0.2's reload deletes
both the old and the new action, leaving the jail with no action at all — bans
then only reach the DB and the nftables table is never created.

## Templates

`templates/*.tmpl` rendered via string.Template: fail2ban jail and filters,
Caddyfile and install hold, 99-lhm-sysctl.conf, sshd hardening, audit rules,
APT security sources, journald, logrotate, alert/backup timer+service+script.
The legacy `/etc/apt/apt.conf.d/51-lhm` is not a rendered policy template.

## Code layout

```
lhm/src/lhm/cli.py            # argparse assembly, exit codes
lhm/src/lhm/checkers.py       # read-only policy evaluators for `lhm check`
lhm/src/lhm/core/runner.py    # Runner: subprocess wrapper, timeout, log, fake-injectable
lhm/src/lhm/core/confirm.py   # single confirmation, TTY gate
lhm/src/lhm/core/backup.py    # .bak policy, rollback, shared checked_path/fsync_dir
lhm/src/lhm/core/files.py     # marked-block append, drop-in write, template render
lhm/src/lhm/core/distro.py    # DistroBackend (apt impl)
lhm/src/lhm/core/checks.py    # state probes (idempotency)
lhm/src/lhm/core/report.py    # plan/verify tables, --json
lhm/src/lhm/modules/*.py      # system, updates, ssh (+ ssh_keys, ssh_config, ...), firewall, fail2ban, caddy, services, sysctl, sandbox, logging, audit, alert, backup
lhm/scripts/*                 # root installers + shared _install_common.sh
lhm/templates/*
lhm/pyproject.toml            # uv, console script lhm, dev group pytest
lhm/tests/*                   # host-management commands use a fake runner
```

## Acceptance

- `pytest` green; tests never invoke real system tools (Runner faked).
- `--dry-run` performs zero writes (tested).
- Non-TTY apply fails closed (tested).
- `LHM_CONFIRM_BYPASS=1` skips only the single prompt where supported; it
  never skips the SSH hardening confirmation or recovery prompt.
- Backup naming/rotation tested; marked-block append idempotency tested.
- sshd drop-in content validated against `sshd -T` semantics in unit tests.
- `lhm/integration/run.sh` runs the scenarios against real Ubuntu containers
  (`6_audit` degrades to SKIPPED where the kernel refuses audit netlink).
- Real 10-minute timer expiry and SSH recovery are manual checks in a
  disposable systemd VM with console access.
