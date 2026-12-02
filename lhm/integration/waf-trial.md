# Bounded LiveBouncer credential trial

This is a **separate disposable-guest diagnostic**, not the WAF acceptance
oracle or a production deployment. A passing result cannot unlock `lhm apply
waf`. The trial starts only its own unprivileged Caddy, CrowdSec, and counting
backend on guest loopback. Do not use a production VM, account, key, database,
or Caddy binary path.

## Prepare a disposable VM

1. Use a fresh Linux VM with **no virtual NICs**, host shares or production
   credentials. The guest must have only `lo`, Python 3.13, and systemd with
   `systemd-run --user`, `LoadCredential=` over Unix sockets and
   `--expand-environment=no` support. Use a fresh non-root guest account
   with a local systemd user manager and no other sessions or workloads
    under the same UID. Use a root-owned Python executable. Set up the
    disposable image without a core-dump pipe (`kernel.core_pattern` must not
    start with `|`); the trial will then disable core files with a zero limit.
    Keep all guest swap (including zram) disabled for the entire trial. The
    launcher refuses an active or unreadable/unrecognized `/proc/swaps`
    table and rechecks before generating, sending, and reading credentials.
    No sudo or install is used by the launcher.
2. Stage reviewed copies of `waf_trial.py` and `waf_acceptance.py` together
   under a root-owned directory (e.g. `/opt/lhm-waf-trial`). Stage the
   [reviewed binary and fixture bundle](waf-acceptance.md#operator-supplied-inputs),
   including `sha256.json`, the same way. Files and their ancestor directories
   must be real paths owned by root and not writable by others. Do not use
   symlinks or set-ID/capability-bearing artifacts.
3. In a trusted preparation environment, pin the reviewed trial inputs.
   This command reads the reviewed launcher, sibling renderer, and asset
   manifest and writes `trial.json`; it starts no services and uses no key:

   ```sh
   python3.13 -I - /path/to/waf_trial.py /path/to/waf-assets <<'PY'
   import hashlib, json, runpy, sys
   from pathlib import Path
   launcher, assets = map(Path, sys.argv[1:])
   renderer = launcher.with_name("waf_acceptance.py")
   config = runpy.run_path(str(renderer))["caddyfile"](18882).encode("utf-8")
   digest = lambda content: hashlib.sha256(content).hexdigest()
   profile = {
       "site": "http://127.0.0.1:18880",
       "backend": "127.0.0.1:18882",
       "launcher_sha256": digest(launcher.read_bytes()),
       "renderer_sha256": digest(renderer.read_bytes()),
       "policy_sha256": digest(config),
       "assets_sha256": digest((assets / "sha256.json").read_bytes()),
   }
   text = (json.dumps(profile, sort_keys=True, indent=2) + "\n").encode("utf-8")
   (assets / "trial.json").write_bytes(text)
   print(digest(text))
   PY
   ```

   Use the resulting manifest digest out of band, pinned **after** reviewing
   the renderer, exact policy, artifacts and fixtures; never derive it from
   an unreviewed copy on the guest. The pinned renderer also contains the
   counting backend implementation. These pins bind only the fixed trial
   policy, not a production site or LHM policy.

   The guest verifies the root-controlled launcher it was started from and
   executes only verified renderer bytes from its sibling file. Any byte
   change to either, including type-only edits, invalidates the respective
   source pin even if `policy_sha256` is unchanged. Old manifests without
   `launcher_sha256` are rejected. Regenerate the pins and outer digest
   off-guest from the reviewed revision. `policy_sha256` covers a Caddyfile
   with an environment placeholder, not a key. This credential trial does
   not import `lhm/src/lhm/modules/waf.py` or any other LHM package code:
   that module renders the separate stock streaming acceptance candidate.
   Source pins do not replace the binary or fixture pins.
4. Only after independently checking the VM and isolation, create the
   current-boot sentinel from the **guest root console**:

   ```sh
   (umask 022; set -C; cat /proc/sys/kernel/random/boot_id > /run/lhm-waf-disposable) &&
     chmod 0444 /run/lhm-waf-disposable
   ```

## Run from the disposable non-root user's console

```sh
python3.13 -I /opt/lhm-waf-trial/waf_trial.py --disposable-guest \
  /opt/waf-assets REVIEWED_TRIAL_MANIFEST_SHA256
```

Caddy runs in a randomly named, bounded systemd **user** service, with no
admin, HTTPS, autosave or access-log file. It serves `127.0.0.1:18880` and
the unprotected control at `127.0.0.1:18881`; both proxy only to the counting
backend at `127.0.0.1:18882`. The runner registers a new disposable bouncer
using the fixture LAPI and feeds its key through a private Unix socket to
`LoadCredential=`. The credential helper passes the key only in Caddy's
private child environment, never in command arguments, config, or systemd
environment properties. Component output and core dumps are disabled. On
normal completion or handled interruption the launcher checks the exact
transient unit's identity with the user manager before stopping it, then
verifies the unit inactive or unloaded with no main PID or job. A stopped
wait-client or closed port is not cleanup evidence. If it cannot verify
ownership or cleanup, it reports the unresolved unit by name and fails
without stopping an unverified unit.

The launcher cleans its own foreground processes and tmpfs workspace, but
does not promise a trace-free guest: the manager can retain unit metadata and
privileged guest or hypervisor memory inspection or snapshots are outside
the trial's control. Destroy the VM afterward, especially after an
uncatchable kill, unresolved cleanup, or loss of isolation.

## Interpret the result

`0` means this run observed benign upstream responses, an AppSec diagnostic
denial, a live per-peer decision and removal, scoped rate limiting, and
outage/restart behavior with real Caddy and CrowdSec. Requests are harmless
loopback GETs with an optional diagnostic header; the backend verifies the
actual forwarding count. `LiveBouncer` queries LAPI per request. The specific
AppSec connection-refusal probe must return 500 without forwarding; the
specific LAPI loss probe must disconnect without forwarding and terminate the
trial Caddy, taking the control listener down too. This is **not** a guarantee
for unknown, malformed or unexpected statuses, other request types, a
streaming bouncer, or production ingress. Those behaviors are unsupported
by this trial. A missing guest proof, privilege/isolation or tooling issue,
pin mismatch, probe failure, or cleanup failure is nonzero, never a pass.
