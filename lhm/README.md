# lhm — Linux Hardening & Management CLI

A stdlib-only (Python 3.13.x) command line tool to query and harden Debian 12+
and Ubuntu 22.04+ servers: system updates, SSH hardening, firewall,
fail2ban, sysctl/service sandboxing, audit, logging, alerting and backups.

**Deployment status: hold off on unattended production use of `apply all` until Linux/VM re-verification completes.**
Fixes for all 13 findings from the [2026-12-26 review of `3ed8ac9`](../docs/reviews/2026-12-26-architecture-security-reliability-review.md)
(backup rotation & marker strictness, attributed live SSH port probing, Fail2Ban
client/nftables per-family & set-member verification, fail-closed unreadable
drop-ins, audit rule filter/`never` ordering checks, sandbox batch marker
preservation, file-backed alert log delivery, `precheck.sh` `--system` uv
lookup, and scenario 04/07 hardening) are implemented in the repository.
Full Linux `pytest` and the privileged Docker/VM integration scenarios must be
re-run on a real Linux host before unattended production use.

Safety-first design:

- **Idempotent first** — every module probes current state; already-done steps are
  reported `SKIPPED` and need no confirmation.
- **Confirm before changes** — each apply shows a plan (with risks) and normally
  asks for one exact `y` per changed module. Standalone `apply firewall` can
  install missing UFW before asking to apply rules and enable it; `apply all`
  requires separate approvals for installation and activation. A refused
  confirmation exits **3** (`ABORTED`), never 0. `LHM_CONFIRM_BYPASS=1`
  (exactly `1`, no padding) skips only the prompt on operations that support
  the bypass for unattended root runs / CI. SSH hardening confirmation and
  recovery, `apply cleanup-services`, and `apply swap` do not honor it, nor
  does `apply ssh-hardening` when its plan includes chmod.
- **Backups before edits** — any modified file is backed up first (`name.ext.bak`,
  then `.bak.1`, `.bak.2`...; existing backups are never overwritten).
- **Drop-in configs preferred** — sshd/sysctl/systemd/audit use `.d/` drop-ins
  (remove the file to revert); appends to main files use marked comment blocks.
- **Dry-run everywhere** — `--dry-run` plans without writes or mutating commands.
- **Verify after apply** — every module validates its result (`sshd -T`,
  `ss -tlnp` actual listen port, `ufw status`, `augenrules --check`, ...) and
  reports PASS/FAIL; sshd writes are gated by `sshd -t` (and `sshd -T`, including
  `AllowUsers` covering the selected administrators); on failure lhm attempts
  recovery where supported.
- **No secret echo** — webhook errors show only scheme + host, and `--verbose`
  prints `(content hidden: contains a secret)` instead of the alert script (the
  `.bak` copy and its diff are suppressed too).

The repository's root `.gitignore` ignores untracked files under `secrets/`
directories at any depth. It does not protect already-tracked secrets or remove
them from Git history.

## Status of the five tasks

Work is paused at this checkpoint. Repository support and lab readiness do not
imply deployment or real-environment acceptance.

| Task | Implemented in the repository | Deployment / real-environment acceptance |
| --- | --- | --- |
| APT maintenance | Single-node weekly UTC window; restart reporting only. | Debian 13 KVM: installed v2 and upgraded to v3. Both timers were enabled and active. A manual in-window start of the `--windowed` service completed successfully (report-only, 0 eligible security upgrades). On 2026-12-13 the timer fired automatically at 08:31:00 UTC and the service completed at 08:31:11 UTC (exit 0, report-only, 0 eligible upgrades). No package versions changed. |
| Docker exposure | Read-only inventory and offline policy preview. | Separate experimental commands offer a temporary restriction or a manually recovered policy, not continuous enforcement or an external reachability check. |
| SSH Fail2Ban / site WAF | The SSH jail exists. WAF is preview-only; the strict AppSec trial supports bodyless HTTP/1 GET only and has synthetic coverage. | The current strict Caddy build does not match the approved digest. The offline bundle still lacks an independently reviewed manifest digest and complete fixtures. Formal WAF scenarios have not run. Production WAF activation remains blocked. |
| Application service | Fresh enrollment only via explicit `--enroll`; ordinary apply verifies existing LHM-managed services. The fix gives systemd `Reload` 30 seconds and stops without retrying or submitting a start if its reply is uncertain. | The operator reported **3/3** enrollment acceptance scenarios passed on separate real disposable guests: `success` (`appaccept-b2c14dd38eee.service`, script exit 0), `conflict` (`appaccept-77cb53232f6d.service`, `PASS`), and `health-failure` (`appaccept-9c355d724531.service`, script exit 0 on the expected HTTP body mismatch). The health-failure snapshot showed the unit active and was not proof of stop; the retained enrollment lock blocked re-enrollment and the pending marker blocked ordinary verification, preventing re-adoption. The script checked that fingerprints of the pending marker, receipt, unit, and drop-in were unchanged after both refusals. The first `success` attempt timed out at the old 3-second `Reload` deadline; isolated `Reload` checks then passed 4/4. A later attempt on the original guest failed on an ambiguous mount table: a controlled test confirmed that stacked binds can share an inode but have distinct mount IDs, but the root cause on that guest remains unproven. Full runtime checks passed (`CURRENT`, negative and positive cases). On 2026-12-13, after fixing parsing of Debian `procps` entries with `newconffile` and `remove-on-upgrade`, interactive CLI enrollment deployed `myapp` on a fresh isolated Debian 13 QEMU TCG guest with files-only NSS (not production). The service was active with static UID/GID `999/990`. Its private mount namespace showed a read-only root, writable state directory and an inode matching the trusted marker. `/healthz` returned HTTP 200 with the exact expected body. A second, ordinary apply made no changes and left the service running with the same PID. The original mount ambiguity did not recur. The main `lhm-test` guest's `files systemd` NSS configuration remains unsupported. |
| Journald server profile | Opt-in persistent journal with tighter storage and retention limits. | Verified apply, persistent reads and repeat apply on Debian 13 KVM (systemd 257). Limits under load, expiry and persistence across reboot were not tested. |

## Install

### Install the root-controlled CLI

This installer targets Debian 13 and requires its system `/usr/bin/python3.13`.
On another supported OS, use a separately provisioned, trusted, root-controlled
Python 3.13 CLI rather than a user checkout or user venv for root commands.

On Debian 13, use an administrator account with working sudo. If sudo is
missing on a minimal install, install it and configure access from the root
console first. Install the prerequisites:

```sh
sudo apt update
sudo apt install ca-certificates git python3.13 python3.13-venv
```

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) on your
regular user's `PATH`. Run both root-level scripts as that user, not with
`sudo`. The trusted checkout's reviewed, committed `HEAD` is authoritative;
staged, unstaged, and untracked changes are not deployed. Neither script runs
`git pull` or changes the checked-out commit. Select the reviewed commit
yourself before previewing either operation:

```sh
git clone REPOSITORY_URL dotfiles
cd dotfiles
git checkout --detach REVIEWED_COMMIT
./lhm_install.sh
./lhm_install.sh -r
/opt/lhm/bin/lhm --help
```

Without `-r`, the installer previews the plan without building, writing files,
or calling sudo. With `-r`, it uses uv to build a wheel from a `git archive`
of that commit with `--build-constraints build-constraints.txt --require-hashes`
(pinning `hatchling` and its transitive build dependencies); the unprivileged
build may download those pinned wheels if not already cached. Trust the
build tools and dependency sources as well as the checkout. The installer
verifies that `lhm/build-constraints.txt` (along with `pyproject.toml`,
sources, and templates) is present in `HEAD` as a regular `100644` file before
building. Verify the displayed commit
and wheel SHA-256 before typing `y` at the terminal. The digest binds the bytes
installed by root to the approved wheel; it is not a release signature.

The deployed venv links to Debian's `/usr/bin/python3.13` instead of copying
it, so new CLI invocations pick up APT interpreter security updates. The
installer checks that the system interpreter and its ancestors are trusted
and allows only the expected Python aliases and the venv's `lib64 -> lib`
link when present. It verifies a private copy of the wheel before offline
installation, then checks the packaged templates and runs `lhm --help` before
allowing other users to access `/opt/lhm`. The published launcher keeps the
caller's working directory but does not import from it or from the caller's
Python environment.
Use `sudo /opt/lhm/bin/lhm …` for root commands, including live `apply`
(also SSH hardening confirmation and recovery) and `rollback`; `query` and
`check` can run unprivileged. Use the actual trusted absolute path for a
separate deployment.
`lhm_install.sh` is for a first install: it refuses an existing `/opt/lhm`,
including a symlink or an interrupted installation.

The CLI install does not provision, start, or replace either independent
worker. Before live APT or SSH changes, provision the applicable worker below
from the same reviewed release.

### Update an existing CLI

`lhm_update.sh` replaces only the CLI at `/opt/lhm/bin/lhm`. Use it only for a
supported existing root-controlled Debian 13 installation at `/opt/lhm` using
the system Python 3.13. It is not a first installer, a repair command, or a
migration path for Python 3.15 or custom deployments.

From the repository root, run `./lhm_update.sh` to preview the update. Before
applying it in a maintenance window, pause LHM automation and let running LHM
commands finish. Stop automatic upgrades if the APT worker is installed
(including `apt-daily-upgrade.timer` if active), and let any running upgrade
finish. Prevent new SSH transactions and perform the
[pending-transaction check below](#provision-the-ssh-watchdog). Do not replace
the CLI or watchdog until any pending transaction is resolved.

Run `./lhm_update.sh -r` to apply. The script does not update the APT security
worker or SSH watchdog. Coordinate and verify matching CLI and worker releases
separately before resuming the affected operations; a stale worker can block
live changes. A CLI rollback restores only the previous CLI, not either
worker, system configuration, packages, or LHM state. If reverting the CLI,
verify that the workers match it before resuming. `lhm rollback FILE` does not
roll back the CLI itself.

Each update prints the saved launcher path:
`/opt/lhm/releases/RELEASE_ID/previous-lhm`. If you missed the output, inspect
the interpreter path in the active `/opt/lhm/bin/lhm` to identify its release
directory. Keep the prior venv at its original path; the saved launcher uses
that absolute path.

To restore the saved launcher, use the same maintenance window precautions
above and ensure no installer or updater is running. As root, verify the
launcher, backup, and venv paths are root-owned and not writable by group or
others. Use real launcher files and directories, not symlinks, and verify
that the backup points to the preserved venv. Substitute the actual release
ID below. The copy is staged beside the active launcher and renamed atomically
without moving either venv or consuming the backup:

```sh
(
    set -eu
    previous=/opt/lhm/releases/RELEASE_ID/previous-lhm
    candidate=$(mktemp /opt/lhm/bin/.lhm-rollback.XXXXXXXX)
    trap 'rm -f -- "$candidate"' EXIT
    install -m 0755 -- "$previous" "$candidate"
    sync -- "$candidate"
    mv --no-copy -T -- "$candidate" /opt/lhm/bin/lhm
    sync -- /opt/lhm/bin
    /opt/lhm/bin/lhm --help
)
```

If the restore reports an error, verify which launcher is active before
resuming automation. The smoke test checks only the CLI; verify the applicable
workers separately before resuming.

### Migrate an existing Python 3.15 deployment

Do not use `lhm_update.sh` for this migration. Follow the
[maintenance and transaction precautions above](#update-an-existing-cli)
before replacing the old deployment.

Preserve the old CLI and helpers for rollback in root-controlled storage.
If `/opt/lhm` or `/opt/lhm-ssh-rollback` holds the old deployment, move it
aside rather than deleting it. Move the old APT launcher
(`/usr/local/libexec/lhm-apt-security`) aside if present, but leave its private
runtime at the original path referenced by that launcher. Leave managed
configuration and state in place.

Install the new CLI and separately provision the applicable 3.13 workers from
the same reviewed commit. The new CLI rejects stale worker fingerprints at
preflight; changing Python or installing the CLI alone does not migrate
either worker. Verify the new CLI and applicable worker installs before
switching automation to `/opt/lhm/bin/lhm` or resuming automatic upgrades.
Do not use `sudo lhm` with a bare command name or run a user-installed uv
tool as root.

### Local development

`.python-version` tells uv to select Python 3.13 without pinning a patch
release; the package requires `==3.13.*`. From `lhm/`:

```sh
uv sync --locked --python 3.13
uv run --locked lhm --help
```

`--locked` checks that `uv.lock` is up to date without rewriting it. Add
`--offline` once a compatible interpreter and required packages are cached.
Use this checkout environment unprivileged; it does not provision workers.

### Provision the APT security worker

Before running live `apply updates` (including through `apply all`), use a
trusted checkout at a reviewed, committed `HEAD` containing the installer,
`scripts/_install_common.sh`, `scripts/_apt_upgrade.py` and worker inputs.
The installer checks all three scripts against `HEAD`. Protocol v3 bundles
only the Python sources and `apt-security.sources.tmpl` listed in
`core/apt_runtime.py`'s `WORKER_FILES`, plus the entry point and private
interpreter. Pair the CLI and worker from the same reviewed commit.
For a **first install**, from `lhm/` as an unprivileged user:

```sh
uv sync --locked --managed-python --python 3.13
./scripts/install-apt-security.sh --dry-run
./scripts/install-apt-security.sh
```

Verify the dry-run plan's commit, standalone CPython image and all its symlink
targets before answering `y` in the live installer. Do not modify those inputs
during installation. The first-install script probes a
private, root-controlled copy of the interpreter and worker, then publishes
`/usr/local/libexec/lhm-apt-security` without replacing an existing launcher.
It does not change APT or systemd timers. Live `apply updates` requires a
matching worker. Without a maintenance policy, it also requires an already
active, enabled `apt-daily-upgrade.timer` that triggers
`apt-daily-upgrade.service`. Apply configures the upgrade service to run
the worker and the `apt-daily` service to refresh indexes only. It
refuses conflicting local commands or managed drop-ins rather than overwriting
them. The systemd `51-lhm.conf` drop-ins are distinct from the legacy
`/etc/apt/apt.conf.d/51-lhm`; LHM no longer renders an unattended-upgrades
configuration.

**Upgrade an existing worker.** Use the same checkout and Python preparation.
Set `OLD` to the hexadecimal SHA of the reviewed commit that built the
installed worker, not a branch name. Both commits must be available locally.
Use the identical reviewed managed CPython image: the complete installed
Python tree, modes and file contents must match the staged image. A matching
version alone is insufficient. There is no bypass; if the image differs,
stop and recover the original reviewed image. Preview from `lhm/` with:

```sh
./scripts/install-apt-security.sh --dry-run --upgrade --from "$OLD"
```

Dry-run shows the plan without sudo; it does not verify the installed tree.
Before replacing either component, pause LHM automation, both `apt-daily`
and `apt-daily-upgrade` timers and any other automatic APT jobs. Prevent
reactivation across reboot and let running LHM, APT and dpkg work finish.
Keep automation paused throughout verification and any recovery.

After review, omit `--dry-run` to upgrade. The installer checks the existing
launcher and private tree against the old release without executing the old
worker. Never run even a probe on an unverified tree. Under the APT control
lock the installer rechecks the installation, probes the staged replacement,
switches only the launcher and probes it again. If the lock is busy, wait
for the holder to finish; never remove the lock. On success, keep the old
runtime and independent launcher backup. Record their paths. Before resuming, verify
the installed CLI and require both `--probe` and `--probe --windowed` on
the verified launcher to return exactly the CLI's expected protocol and
fingerprint. Neither probe runs an upgrade.

If post-switch verification fails, the installer attempts to restore the
previous launcher only if it can verify the backup and safely replace the
current launcher. If the outcome is uncertain, it retains both runtimes.
After any failure, interruption or power loss, keep automation paused and
treat the active release as unknown. Preserve all remaining trees and any
backup. Inspect the launcher,
runtime and CLI against trusted release inputs offline. If necessary,
restore the verified old launcher and runtime **and** the matching CLI;
repeat both identity checks before resuming. Do not rely on automatic
rollback or retry against an unknown installation.

### Provision the SSH watchdog

Live SSH changes require systemd as PID 1 and a working system bus
(`/run/dbus/system_bus_socket`). The independent recovery worker uses exactly
`/opt/lhm-ssh-rollback/python/bin/python3.13` (standalone CPython with its
stdlib under that prefix) and `/opt/lhm-ssh-rollback/src/lhm` (the same lhm
release as the CLI). The full trees and all ancestors must be root-owned,
not group- or world-writable, and free of symlinks. The worker runs with
`-I -S -B` and imports lhm from this dedicated root-controlled copy, not from
your checkout, venv, user site, or uv runtime.

For a **first install**, start in `lhm/` in a trusted release checkout and run
these commands as an unprivileged user:

```sh
uv sync --locked --managed-python --python 3.13
./scripts/install-ssh-watchdog.sh
```

The script verifies both itself and `scripts/_install_common.sh` against
reviewed Git `HEAD`, shows the selected CPython image and Git commit, and asks
for one exact `y` before using sudo. `--dry-run` shows that plan without sudo
or touching `/opt`; it still runs uv for discovery. The script copies the full
CPython base installation (not the venv) and only committed lhm sources from
the selected commit, computing the expected identity from those archived `HEAD`
sources rather than uncommitted working-tree files. Before confirming, verify
the release, the relocatable CPython 3.13 image, and **all** symlink targets in
that image: they are copied and used as root. The CLI source fingerprint checks
that the staged worker matches the CLI, not that Python comes from a trusted
source. Do not modify those inputs or start an SSH transaction during
installation.

The installer refuses a pending transaction or an existing destination,
including dangling symlinks. It publishes only after the isolated worker probes
successfully. Publication requires Linux `renameat2(RENAME_NOREPLACE)` support
on the `/opt` filesystem; there is no fallback that can overwrite a destination.
The installer does not change SSH configuration or start services. It is not an
upgrade command: replace the worker and root-controlled CLI only with matching
trusted releases, never while a transaction is pending. LHM rechecks the
worker's protocol (currently v5), state format (journal v1), and Python source
fingerprint against that CLI before arming. An older or mismatched worker
blocks live hardening, including permissions-only changes, before any SSH
files or modes are changed.

Before redeploying either component, prevent new SSH transactions and verify
as root that `/run/lhm-ssh-rollback/pending.json` is absent. If it exists or
cannot be inspected, stop; never overwrite or delete the marker to proceed.
Before upgrading, resolve any pending transaction using the installed
release's commands; leave the existing CLI and watchdog in place until then.
After upgrading, use the `apply ssh-hardening confirm` and
`apply ssh-hardening recover` subcommands; there are no legacy aliases.
For a failed transaction, see [Recover a failed SSH transaction](#recover-a-failed-ssh-transaction).
Preserve the previous runtime separately in a root-controlled location before
provisioning the matching replacement.

**Audit sudoers before updating.** Existing wildcard rules for
`lhm apply ssh-hardening *` or `lhm apply *` can now also authorize `confirm`
and `recover`. Narrow these rules before updating: authorize starting,
confirming, and recovering transactions separately by role. Do not grant
`recover` to a confirmation-only role.

## Usage

The synopsis uses `lhm` as shorthand for `/opt/lhm/bin/lhm`. Use `sudo` with
that absolute path for operations that require root.

```sh
lhm query system [--public-ip] [--json]
lhm query ssh|firewall|fail2ban|services|ports|sysctl|audit|updates|caddy|logging [--json]
lhm query ports --view exposure [--json]
lhm query firewall --view exposure [--json]
lhm query app-service myapp.service [--json]
lhm query all [--json]          # standard sections; no public IP lookup
lhm check                       # idempotency audit across all 11 areas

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
lhm apply ssh-hardening confirm ID  # from a new SSH key login on the target port
lhm apply ssh-hardening recover ID  # resolve a failed SSH transaction; use the console
lhm apply firewall [--allow PORT/PROTO]...
lhm --dry-run apply firewall --docker-policy FILE [--docker-exposure FILE]
lhm docker-policy install FILE --confirm-persistent
lhm docker-policy status
lhm docker-policy recover --confirm-persistent
lhm docker-policy remove --confirm-persistent
lhm apply fail2ban [--bantime 8h] [--findtime 30m] [--maxretry 3] [--caddy-maxretry 5]
                  [--caddy | --caddy-direct --caddy-protected-path PATH ... | --caddy-revoke-direct]
lhm apply caddy --site example.com --upstream 127.0.0.1:8080
lhm apply waf --policy FILE --dry-run [--json]
lhm apply cleanup-services      # interactive: pick services/ports to disable
lhm apply swap [--dry-run]       # explicit, plan-first swap provisioning
lhm apply sysctl
lhm apply sandbox [nginx|fail2ban]...
lhm apply app-service myapp.service [--user myapp] [--group myapp] [--state-directory myapp]
lhm apply app-service myapp.service --enroll [--dry-run]
lhm apply audit
lhm apply logging [--profile server]
lhm apply alert --webhook-file PATH   # private 0600 file with https:// URL (or omit to prompt on TTY)
lhm apply backup --target /var/backups/lhm
lhm apply all --webhook-file PATH --target PATH [--ssh-user NAME --key FILE] [--security-only] [--caddy]
                                # no ssh-hardening, cleanup-services, Caddy setup, app-service or swap
lhm rollback FILE               # restore LHM's newest .bak[.N] (one prompt)

# globals: --dry-run --json --verbose --color auto|always|never
```

For `apply alert` and `apply all`, pass `--webhook-file PATH` pointing to a
private `0600` regular file under a trusted parent chain (no symlinks, hard
links, or leading `//`), or omit it on an interactive terminal to enter the
URL at a hidden `getpass` prompt. Avoid `--webhook URL`: it emits a stderr
warning and can expose the URL in shell history, process listings, and audit
records.

`lhm rollback` restores `FILE.bak`, `FILE.bak.1`, … only for known
lhm-managed system paths. It refuses symlinks and user-owned
`authorized_keys` (restore those manually as the account owner). It is not a general
snapshot or restore tool: packages, services and other prior state are not
recovered. For managed Caddy and fail2ban configuration, inspect with `query`
and reapply the intended settings; `rollback` refuses those files. Rollback
requires root, prints the plan, and prompts once on a TTY unless the bypass
is set. A refused confirmation exits **3** with nothing changed.

`query` and `check` do not intentionally change persistent system settings.
APT policy verification can create temporary files in an isolated APT view,
and probe commands may leave normal system or audit log entries.

`query` reports observations, not a pass/fail audit. Unavailable probes may
need root, and exit **0** means the report was produced, not that hardening
is complete. For `check`, `needs-change` means non-compliant; ordinary drift
does not fail the check, but a confirmed logging conflict (such as an
overridden journal budget) exits **1**. `UNKNOWN` means the state could not
be verified and also exits **1** without breaking `--json`. Unreadable or
invalid UTF-8 managed files for `fail2ban`, `sysctl`, `sandbox`, `audit`,
`alert` and `backup` produce `UNKNOWN` (exit **1**) even alongside ordinary
drift, reporting both the read error and any known drift in `detail`.

For SSH, `check` uses the port configured in the trusted `99-lhm.conf` drop-in (defaulting
to `22345` when absent). `fail2ban` and `alert` require verified live SSH
listeners (process-attributed `ss -tlnp` ports plus active socket units,
without falling back to `sshd -T`), plus the trusted managed port when
available.

The read-only UFW check reports `OK` when UFW is active, defaults to deny
incoming, and shows an unrestricted inbound allow for `22345/tcp` in both
UFW status and the live rules for IPv4 (and IPv6 when locally enabled).
Scoped per-IP `DENY`/`REJECT` rules and `LIMIT` rules are not treated as an
unrestricted SSH denial.
For IPv4 only, `check` can also verify that UFW baseline behind one
unconditional `INPUT` jump before the standard UFW hooks. The jump must
target a declared, non-UFW chain used nowhere else, containing only exact
TCP or UDP single-port `REJECT` rules for individual IPv4 sources (`/32`)
with `icmp-port-unreachable`. A verified baseline is reported with the
additional IPv4 source restrictions; this is not proof of SSH reachability
from every source. A missing, denied, or ambiguous live allow behind such a
jump is `UNKNOWN`, not confirmed drift. Apply uses the original strict
ordering checks and does not accept this exception.
Inactive UFW, a known non-deny incoming default, a verified missing allow,
or a confirmed deny is `needs-change`, even if other evidence is inconclusive.
Without confirmed drift, unavailable or inconclusive evidence is `UNKNOWN`.
The check never adds or changes firewall rules.

### Manage sing-box

`lhm install sing-box` defaults to **client**: install the CLI at
`/usr/local/bin/sing-box` without a service or managed client config. **Service**
mode uses a separate binary at `/usr/local/libexec/lhm/sing-box/sing-box`:

```sh
sudo /opt/lhm/bin/lhm install sing-box --type service --config /root/sing-box-config.json
```

`--config` is accepted only for service installation and requires a normalized
absolute file path. The supplied file must be owned by `root:root` with no
group or other access (for example, mode `0600`), unless
it is the canonical file of an already verified managed service. Omit
`--config` to reuse `/etc/sing-box/config.json`; an unmanaged file at that path
must also be root-only. LHM
won't replace a different config already at that path. The unit is
`sing-box.service` and runs as the dedicated `singbox` nologin user. Before
`systemctl enable --now sing-box.service`, LHM validates the config as that
user in a temporary unit with the same filesystem sandbox.
LHM creates the dedicated **static** account automatically on supported hosts.
The usual policy is `files` only for `passwd`, `group`, `shadow` and `gshadow`
(`initgroups` absent or `files`). For sing-box service mode only, LHM can also
check the known `files systemd` combinations on supported Debian 12 and 13
builds. This is not support for `systemd` alone, additional providers, arbitrary
NSS actions, or manually created accounts. The service itself never uses
`DynamicUser=`. The Debian `files systemd` path is journal-only: omit
`log.output` entirely. Files-only installs can still use the managed file log.

On this Debian path the first plan is conditional. The operator must
interactively acknowledge that there are no external identity or group
membership sources, including offline sources, and reserve the displayed
`singbox` name, UID and GID exclusively without concurrent changes to
identities, providers or units. `LHM_CONFIRM_BYPASS=1` does not accept this
acknowledgement. After consent, LHM checks concrete unit identities and can
populate PID 1's dependency metadata and caches; this check does not start,
enable or reload units. No download, credential generation or lifecycle
journal precedes that check. LHM verifies the observed local sources, PID 1
DynamicUsers and supported disk/manager unit evidence; this is not proof about
external, currently offline or future providers, or every process that can
change credentials. Unresolved identity expansions, collisions and drift fail
closed. A fragmentless execution unit is refused unless PID 1 proves it is an
active kernel mount from `/proc/self/mountinfo` with no identity overrides and
all drop-ins verified on disk. A dry run does not load units or verify this proof.

PID 1 may still be running a deleted systemd executable after an upgrade.
This does not prove an upgrade occurred. LHM remains blocked and takes no
automatic action. First verify that the `dpkg` transaction has completed.
Never run `systemctl daemon-reexec` while packages are being unpacked.
Do not bypass trust checks. Independently verify package
integrity, upgrade history and operational readiness. Investigate any
unexplained mismatch. For a confirmed upgrade, schedule an approved
`systemctl daemon-reexec` or reboot under your maintenance policy, then
retry LHM once maintenance is complete.

Before consent, the read-only PID 1 inventory has a 30-second deadline.
After consent, each full proof has up to 70 seconds. Individual serial
`busctl` calls are capped at 5 seconds in either phase, or the remaining phase
time if shorter. Each proof permits at most 512 execution candidates,
1,600 PID 1 calls and 16 MiB of combined output (2 MiB per call); exceeding
a limit fails closed rather than returning partial evidence. Mandatory rechecks
use fresh evidence and share an operation allowance: 460 seconds for install
with a supplied or retained config (up to 7 proofs), 530 seconds with domain
flags (up to 8), 320 seconds for update or rollback (up to 5), and 180 seconds
for uninstall or configure (up to 3). These are limits on full proof work,
not end-to-end command time: confirmation and artifact downloads do not spend
them. Before creating the lifecycle lock, LHM requires enough of the allowance
to cover every remaining full recheck. A later individual proof failure during
account provisioning still leaves the existing unresolved transaction marker.
The [Debian 13.8 VM report](integration/singbox-reality/README.md#debian-138-files-systemd-vm-smoke)
records partial checks with `--config`, not a successful service lifecycle or
validation of the generated Caddy/REALITY profile path.

For the automatic Caddy HTTPS profile, supply both distinct hostnames instead
of `--config`:

```bash
sudo /opt/lhm/bin/lhm install sing-box --type service \
  --vless-domain vless.example.org --trojan-domain trojan.example.org
```

Before confirming, point both DNS A records (and any AAAA records) at this host
and make TCP 80/443 reachable for Caddy and ACME. LHM does not change DNS or
firewall rules. VLESS and Trojan each get a separate random UUIDv4 WebSocket
path, with exact hostname and path routing to `127.0.0.1:10001` and
`127.0.0.1:10002`, respectively. The paths are not authentication credentials.
LHM checks both names for collisions, refuses unmanaged Caddy configurations,
and preserves unrelated managed sites. Trusted HTTPS may still be pending ACME;
local verification does not prove public reachability.

An initial, committed profile install can offer to reveal the new credentials
on the same foreground terminal with a separate `y` confirmation. JSON,
verbose, redirected, bypassed and non-interactive runs never reveal them. Repeating the
install or updating keeps both hostnames, paths and credentials. Uninstall
removes only the profile routes before stopping sing-box and keeps its config.
Reinstall with the same two hostnames to reuse the retained profile.

To also serve direct VLESS with REALITY and Vision, use `--with-reality` on
a fresh `install sing-box --type service` with both domain flags, or add it
to an existing managed Caddy profile with:

```bash
sudo /opt/lhm/bin/lhm configure sing-box --add-reality \
  --reality-endpoint proxy.example.org:8443 \
  --reality-server-name handshake.example.net \
  --reality-handshake-target handshake.example.net:443
```

All three REALITY settings are required with either opt-in flag. `configure`
preserves the installed version and existing WebSocket credentials and routes;
it does not take a config path, replacement domains, a version, or `--rollback`.
The client endpoint is where clients connect. The handshake destination must
provide a public IPv4 address and trusted TLS 1.3 for the specified server name.
sing-box listens directly on
`0.0.0.0:8443` (IPv4 TCP only). The Caddy VLESS and Trojan WebSocket routes
stay on HTTPS `443`. Make TCP `8443` reachable and arrange IPv4 DNS if using
a hostname; LHM does not change firewall rules or DNS.

After commit and separate terminal consent, the REALITY settings are shown
separately from the WebSocket settings: endpoint, UUID, Vision flow, server
name, public key and short ID. REALITY has no WebSocket path; the private key
is never shown. Local startup checks do not establish upstream end-to-end
protocol or handshake success.

In [isolated acceptance](integration/singbox-reality/README.md#observed-results-and-remaining-systemd-acceptance),
native REALITY clients transferred data on sing-box 1.14.5 and 1.14.6.
The 1.14.6 run also verified Caddy route coexistence. Separate VLESS and
Trojan WebSocket checks through Caddy using its local CA returned four
protected echoes per version. Wrong-credential attempts made zero observed
protected upstream connections between healthy controls; this does not
prove server-side authentication rejection. Real systemd install, reboot,
update, rollback, uninstall, REALITY append, and public ACME acceptance remain
open.

The config directory and file are `root:singbox`, modes `0750` and `0640`.
LHM rejects extended POSIX ACLs on checked service files and extended or
default POSIX ACLs on their checked directories. Before changing an existing
config directory's permissions or group, LHM requires it to contain only
`config.json` (or be empty).
Service stdout/stderr go to the journal. If `log.output` selects a file,
it must be directly under `/var/log/sing-box` (`root:singbox`, `0750`).
The log file is `singbox:singbox` with mode `0640`. LHM does not rotate it.
For file logging, the sandbox allows writes to that file, not its directory.
If rotation replaces the file, create the replacement with the same ownership
and mode and promptly run `sudo timeout 35s systemctl restart sing-box.service`.
A running service can still see the old inode, and LHM refuses to proceed when
it detects that mismatch. Check the restart result before deleting the old log.

Startup verification checks a stable process and invocation with no foreign
supplementary groups. Within one deadline it verifies configured listener
sockets and, for journald mode, an invocation-scoped INFO completion line.
In file-log mode, verified listeners can substitute for the journal completion
line. A listener-free service normally needs journald logging. LHM rejects
errors observed in the invocation's journal, but never uses shared file text
as evidence of startup success or failure.
Supported proof covers HTTP, SOCKS, and mixed TCP inbounds, direct TCP/UDP
inbounds using literal IPs and unprivileged ports, and the managed loopback
WebSocket and optional IPv4 REALITY listeners. Unsupported listener types,
APIs, or ambiguous wildcard bindings fail closed. This is local startup
evidence, not a proxy protocol test or proof that upstreams are reachable.

Initial installation uses the repository-pinned bootstrap (1.14.5 for Linux
amd64 and arm64) and verifies the archive against its pinned SHA-256. The pin
does not indicate which upstream release is latest or establish live validation.
An ordinary `lhm update sing-box` discovers the latest official stable release
once and verifies the selected artifact before replacing the binary.
Initial installation and updates run download and verification tools as the
existing Debian/Ubuntu `_apt` system account (UID 1–999, `nologin` shell)
without supplementary groups. Its primary group must be `nogroup` (GID 65534)
or a dedicated `_apt` group (GID 100–999) with no other primary or supplementary
members. Missing or conflicting identities stop acquisition; LHM never retries as root.
Anonymous verification requires a GitHub CLI that supports
`gh release verify-asset --format json`. Debian 13's `gh` 2.46 lacks this
support; anonymous verification was tested successfully with `gh` 2.107.0.
The CLI inherits neither `GH_TOKEN` nor `GITHUB_TOKEN` nor any login state.
Only `XDG_CACHE_HOME` is writable in the verification workspace. Each call
gets a fresh temporary directory owned by `_apt` (mode `0700`), never reused.
`HOME` and configuration directories remain read-only. This assumes `_apt`
is not compromised: another process with the same UID can modify the cache.
If the command is unsupported or authentication is required, the update fails.
LHM never skips verification or falls back to the pinned bootstrap used for
initial installation.
`lhm update sing-box --rollback` restores the previous verified local generation
without network access. Client and service can coexist: use `--type`
on update, rollback or uninstall if both are managed;
if exactly one mode is managed, LHM infers it. With neither mode installed,
there is nothing to infer. LHM refuses to take ownership of unmanaged binaries
or units. A service update restarts only an already-active unit. Uninstall
removes the mode's managed binary, ownership receipt, and version history, so
no old high-water mark blocks a later pinned install. Service uninstall also
stops, disables, and removes the unit, but keeps the config (including
credentials), logs, and account. A failed operation exits **1**
and can leave files behind. On failure after switching binaries, update
attempts to restore the previous binary and service state. Inspect the
reported step and, for service mode, check `systemctl status sing-box.service`.
An unresolved transaction blocks changes to that mode until resolved. An
existing `/var/lib/lhm/sing-box/service.pending` is not cleared on retry.
Stop on unknown state; inspect pending markers, receipts and unit state
read-only without exposing credentials. Do not clear locks or markers to retry.

Mutating runs require root and use the usual single confirmation
(`LHM_CONFIRM_BYPASS=1` for unattended runs except on the Debian `files systemd`
service path above; no `--yes`); `--dry-run` plans
without applying. sing-box is not part of `apply all`. The managed service has
no extra Linux capabilities: configurations needing TUN devices, transparent
proxying, routing/firewall changes, or privileged binds are not supported.

### Verify an existing managed application service

Without `--enroll`, LHM only verifies an already managed service. For a fresh
deployment, see [Enroll a fresh application service](#enroll-a-fresh-application-service).
LHM does not convert a running root service or adopt a manually configured
service. For an offline cutover outside LHM, see
[Set up a custom application service manually](#set-up-a-custom-application-service-manually).

```sh
/opt/lhm/bin/lhm query app-service myapp.service --json
/opt/lhm/bin/lhm apply app-service myapp.service --dry-run
```

The unit stem (`myapp`) is the required user, group, and state directory name;
any explicit `--user`, `--group`, or `--state-directory` must match it exactly.
Neither `apply all` nor `query all` includes this target, and `apply sandbox`
still uses its fixed whitelist. Query reports local systemd properties, not
eligibility for live verification: `status` is `observed` or `unknown`,
`health` is `not_checked`, and exit 0 means a report was produced. Dry-run
does not validate the live prerequisites. Neither command contacts the app.

Only for an already committed LHM-managed service, use
`sudo /opt/lhm/bin/lhm apply app-service myapp.service` to verify the existing
configuration, running non-root process, and local health. It requires effective
root and one interactive confirmation (no bypass), and does not restart the
service or modify its identity, state, or unit configuration. The committed
drop-in, dedicated account and group, and receipt-backed state must match
LHM's records; unsafe targets or missing, incomplete, or drifted records
are refused.
The policy requires `/var/lib/myapp` at `0750` (not `0700`) and `UMask=0027`;
there is no recursive chown or `lhm rollback` path.

Verification requires files-only NSS for `passwd`, `group`, `shadow`, and
`gshadow` (`initgroups` absent or `files`), read access to the local `shadow`
and `gshadow` databases, and a filesystem and privileges that let LHM read
and verify the existing `trusted.lhm_app_state` extended attribute on the
state directory. A directory with matching ownership and mode alone is not
enough.

For enrollment and verification, the operator supplies a fixed
`/etc/lhm/app-service/myapp.probe` containing this UTF-8 JSON (replace the port,
path, and response with your application's):

```json
{"port": 8080, "path": "/healthz", "expected_body": "ok\n"}
```

Use exactly those three keys: an integer port from 1 to 65535, a literal
absolute URL path of at most 256 characters (no query or dot segments), and
a fixed body of 1–512 printable ASCII bytes (newlines allowed). No credentials.
The probe file must be a regular file of at most 4 KiB with one link;
it and its parent directories must be root-owned, not group- or world-writable,
and not symlinks.

Use a side-effect-free, unauthenticated GET on `127.0.0.1` directly served by
the service's `MainPID`, which must own both the listener and the accepted
socket. Wildcard or non-loopback TCP listeners on the selected port, or owned
by `MainPID`, block the probe. Return plain HTTP/1.0 or HTTP/1.1 status 200
with at most 8 KiB of headers and the exact uncompressed, unchunked body,
then close the connection within the 3-second probe deadline. Systemd
`active` is not application health, and this local probe does not verify
external reachability. Make the endpoint reflect the readiness and
dependencies you need verified.

### Enroll a fresh application service

Enrollment is opt-in for one new service. The unit, overrides, account, group,
state directory, and LHM enrollment record must not already exist. Block
competing activation and changes (including timers, sockets, path units, and
other administrators or automation) throughout enrollment. Do not use it to
migrate a running service, adopt a deployment, or retry a partial enrollment.
Enrollment also needs files-only NSS and the ability to set the trusted state
attribute described under verification.

Stage a trusted, compiled native Linux ELF executable at the fixed path
`/usr/local/libexec/myapp`. Do not use a script, shell, interpreter, set-ID bits,
or file capabilities. The executable and its parent paths must be root-owned,
not group- or world-writable, and not symlinks. Review the executable and
its dependencies before installing them. Also stage the fixed `.probe`
described above; LHM does not generate it or accept credentials in it.

For example, compile [the single-process C example](examples/app-service/myapp.c)
with `cc -std=c11 -O2 -Wall -Wextra -o myapp examples/app-service/myapp.c`.
Inspect and install the binary as root at `/usr/local/libexec/myapp` with mode
`0755`. It refuses UID 0, serves only a read-only `GET /healthz` on
`127.0.0.1:8080`, and matches the probe above. Do not create a service file;
LHM generates the unit and its managed drop-in.

```sh
/opt/lhm/bin/lhm apply app-service myapp.service --enroll --dry-run
sudo /opt/lhm/bin/lhm apply app-service myapp.service --enroll
```

Dry-run shows the plan only: it does not read live prerequisites, contact the
app, prompt, or change the host. Live enrollment requires effective root and
interactive approval; `LHM_CONFIRM_BYPASS` cannot grant it. Approve only after
checking that no other actor can start or change the unit during enrollment.
LHM starts the hardened service to verify the process and local health, but
does not enable it. A partial enrollment requires manual recovery. After
successful enrollment, use the ordinary
`apply app-service myapp.service` to verify it. Enrollment is never part of
`apply all`.

The root-owned enrollment receipt records the exact unit and drop-in objects
published without replacement, the root-controlled executable and probe,
the fresh dedicated identity and state, and the healthy non-root invocation
observed on the target systemd manager. It does not establish exclusive
`StartUnit` causality: systemd can merge compatible start requests. Ordinary
verification checks the recorded deployment objects and independently proves
the current invocation and health; the historical PID and invocation ID are
not evidence that the app is running now. Even a byte-identical replacement
of a recorded file is not the original deployment. Legacy verification
markers do not attest fresh enrollment. The application is never given
write access to the executable, unit files, probe, or receipt.

The receipt must carry its original random `trusted.lhm_app_receipt` xattr,
bound with its contents by a separate root-only `.lhm-app-service.applied-proof`
record. Both must be durable before LHM clears the pending marker. Missing
or unsupported proof fails closed. This detects a byte-identical replacement
even if its inode is reused. An administrator who can copy the original
trusted xattr onto a replacement receipt, or forge trusted state, is outside
this threat model.

On partial failure, keep the pending marker, dedicated identity, data, and
non-root unit files for manual inspection. LHM waits up to 30 seconds for the
manager's Reload reply. If the reply cannot be confirmed (for example, on
timeout or disconnect), Reload may still complete: LHM does not retry it or
submit a start. The app may still be running: enrollment does not cancel jobs
or stop the service by name. Do not retry enrollment or restore a privileged
unit.

### Set up a custom application service manually

This is an administrator-led offline setup for a new custom `myapp.service`,
not an LHM enrollment procedure. It creates no LHM receipts or trusted state
marker. Neither ordinary verification nor `--enroll` can adopt this deployment.

1. Before making changes, block all automatic activation paths for the
   application, including boot enablement, timers, sockets, path units, and
   starts triggered by other units.
   If replacing an old service, stop it and verify that all privileged app
   processes have exited.
2. Inventory existing executables, configuration, state, ownership, and
   permissions. Back up old state separately in a root-controlled location
   outside the new app's writable paths. Use a fresh `/var/lib/myapp`;
   move any existing directory aside while offline and import only reviewed
   data. Do not recursively chown unknown data.
3. Create a dedicated non-login `myapp` system user and private `myapp` group
   without administrative or unrelated supplementary groups. Install a
   root-controlled base unit and executable, configure writes under
   `/var/lib/myapp`, and add this root-owned drop-in at
   `/etc/systemd/system/myapp.service.d/90-myapp-local.conf`:

   ```ini
   [Service]
   User=myapp
   Group=myapp
   StateDirectory=myapp
   StateDirectoryMode=0750
   UMask=0027
   NoNewPrivileges=yes
   PrivateTmp=yes
   ProtectSystem=strict
   ProtectHome=yes
   ```

4. Reload systemd and start the service manually while activation sources
   remain disabled. Verify the actual UID/GID of `MainPID` (for example,
   `ps -o euid,egid -p PID`), confirm the intended listener is loopback-only
   (`ss -ltnp`), and exercise the application's health endpoint and required
   dependencies. Enable only the intended activation sources after these
   checks pass.
5. If validation fails, stop the new service and investigate offline. Do not
   automatically restart a previous privileged unit with code, configuration,
   or state the unprivileged app could modify. Review those inputs and recover
   from the separate trusted backup as appropriate.

### Local port and firewall exposure

`lhm query ports --view exposure` reports host listening sockets separately from
Docker's published ports. A published port can forward traffic without a host
process listening on it. Host-network containers share the host's sockets
rather than using Docker port mappings. A managed Caddy reverse proxy is
another path to an upstream, not a Docker publication; a loopback-bound
upstream can still be exposed through Caddy.

`lhm query firewall --view exposure` separates UFW rules, Docker observations
(including an unknown firewall backend when it cannot be verified), and
managed Caddy auto-ingress eligibility. An unavailable Docker probe is not
evidence of no publications. The exposure view is opt-in; the default query
schemas are unchanged. Neither exposure report tests external reachability or
changes firewall state. Docker-published traffic may bypass ordinary UFW
input rules; neither exposure report restricts that traffic.

### Preview a Docker firewall policy

`--docker-policy` is an explicit, dry-run-only preview. Start by running
`lhm query firewall --view exposure --json` on the **target host** without
`--dry-run`, with enough access to observe Docker and its firewall. Review the
actual published bindings, ingress interfaces, and network paths before
writing a policy. A missing or unknown observation is not evidence that the
target has no exposure.

Example `policy.json` (documentation addresses; replace them and the interface
with values from your target):

```json
{
  "version": 1,
  "rules": [
    {
      "ingress_iface": "eth0",
      "published_ip": "198.51.100.10",
      "published_port": 8443,
      "proto": "tcp",
      "source_cidrs": ["203.0.113.0/28"]
    }
  ]
}
```

Use exactly these keys: each rule names a literal non-loopback interface, a
concrete unicast host IP (not a wildcard), an integer port, `tcp` or `udp`,
and a nonempty list of same-family CIDRs without host bits that together do
not allow all sources. Use regular, non-linked input files. The files and
their parent directories must be owned by root or the preview user and not
writable by group or others.

Run `lhm --dry-run apply firewall --docker-policy FILE` to review the proposal.
Do not combine it with `--allow`; there is no live mode. Optionally supply
saved `lhm query firewall --view exposure --json` or `lhm query ports --view exposure --json`
output to compare published bindings offline:

```sh
lhm --dry-run apply firewall --docker-policy policy.json --docker-exposure exposure.json --json
```

`host_evidence=offline_snapshot` identifies offline match counts and diagnostics.
The snapshot is limited to 1 MiB, 32 containers and 256 ports per container.
Invalid inputs fail without falling back to ordinary firewall apply.
The preview never inspects the target or installs, persists, or reloads rules.
With or without a snapshot, every valid nonempty policy reports `blocked`.
Exit **0** means a preview was produced, not that prerequisites passed.
Neither ordinary `apply firewall` nor `apply all` opts into Docker policy.

A rule proposes restricting only **new** ingress at the exact listed
interface, published IP, port, and protocol; unlisted endpoints are unaffected
by the proposal. It needs evidence of an exact bridge publication, a local
interface/IP match, NAT-only routing, and the iptables forwarding hook for
that address family. The CLI does not trust a file to prove these prerequisites
or inventory completeness, even when a publication matches exactly.

`DOCKER-USER` does not cover host-local paths such as host-network listeners
or traffic terminated by a host proxy. Docker's native nftables backend and
IPv6 direct routing are different paths; do not infer coverage from an
iptables chain or a list of published host ports. A preview is not proof of
packet filtering or external reachability.

**Isolated test (2026-12-13):** The [standalone guest test](integration/docker-policy/README.md)
(`integration/docker-policy/run.py`) ran only inside an offline Debian 13 QEMU
guest with Docker 26.1.5 and iptables-nft. On one IPv4 TCP bridge NAT
publication, new connections from the allowed source succeeded and those
from the denied source timed out (DROP 1→2, RETURN 1). The established
connection and control port remained usable. After cleanup, normalized
filter and NAT hashes matched baseline and no LHM rules or chains remained.
This does not establish internet reachability or test the command below.

### Temporary Docker restriction (test candidate)

**Not accepted for production pending the remaining tests.** This opt-in
command in the normal installation writes live rules. `--docker-policy` remains an offline dry-run
preview; neither `apply firewall` nor `apply all` activates this restriction.

UFW bootstrap, UFW updates and `docker-restrict` share the LHM writer lock
`/run/.lhm-firewall.lhm.lock` even when `/etc/ufw` is absent. Before switching
versions, stop launching older versions and let all their active and pending
firewall writers finish: they use a different lock. Never delete or replace
the lock file while in use. Schedule external firewall writers separately;
the lock cannot coordinate them.

```sh
/opt/lhm/bin/lhm docker-restrict FILE --confirm-temporary
```

Use the trusted active installation as real and effective root at the host
recovery console, not over SSH or in a container. Keep all three standard
streams on that console. Supply the flag exactly once and confirm interactively;
there is no bypass, dry-run, JSON or verbose mode. Use a trusted root-owned
version 1 policy with one IPv4 TCP rule and one source CIDR.

The candidate targets Debian 13, Docker 26.1.5 and stock Docker iptables-nft
rules, without competing firewall managers, userland proxy or direct routing.
Only one running container on the default `docker0` NAT bridge is supported.
All publications must use the same explicit ingress IPv4 and TCP target port.
Only new forwarded connections to the selected publication are restricted,
not established sessions, other ports, host-local paths or direct access to
the container. This is not container isolation.

Stay at the console during the 60-second monitoring window and through
rollback. Detected drift, loss of the caller or a timeout triggers early
cleanup. If interrupted or rollback is not verified, rules may remain.
Manually compare live filter and NAT rules, `DOCKER-USER`, any `LHM-` chains
and Docker bindings with the original state. Recover only verified changes;
do not flush tables or retry automatically.

**Installed CLI test (2026-12-13):** Separate from the guest-only fixture,
the official installer and recovery-console TTY were used in a full offline
Debian 13 QEMU VM (Docker 26.1.5+dfsg1, iptables-nft, no UFW). Shared-lock
contention caused no rule writes. The normal run verified rollback in
60.369 seconds. The allowed source received HTTP 200; denied new connections
timed out. Existing connections and the control port remained usable.
Jump/RETURN/DROP counters were 12/4/8. Normalized filter and NAT hashes
returned to baseline with no LHM rules or chains left. This was not a
real-host deployment or proof of internet reachability or persistence.

**Installed CLI fault tests:** Two isolated Debian 13 guests without NICs
or UFW ran the final installed CLI (wheel `45d38651cf7c`, firewall
`e4e3042f2caf`). Each verified filtering (jump/RETURN/DROP 3/1/2) before
`SIGKILL` targeted one process. Killing only the caller (return code -9)
left the rules in place for 0.322 seconds. Killing only the supervisor
triggered a caller warning and exit 1; rules were removed in 0.314 seconds.
Both runs restored nft, filter and NAT state exactly. All four HTTP probes
returned 200 after cleanup, with no lock held or related processes or rules
left. Simultaneous failure was not tested. The configuration trust check
for hosts with UFW installed has only been tested offline.

### Manual Docker policy (experimental)

**Offline disposable VM only, not for production.** The [installed lifecycle checklist](integration/docker-policy/README.md#installed-docker-policy-checklist-not-run)
has not been run. Unlike `docker-restrict`, `docker-policy install` leaves
live rules in place without a timer. Only the journal persists by design.
Neither `apply`, boot nor Docker restart activates or repairs this policy.

Use `/opt/lhm/bin/lhm` from the trusted active installation for all four
commands above, including `status`. Use real and effective root on the local
host recovery console with all three streams on that TTY, no `SSH_` or
`DOCKER_` environment variables and no container. Each change requires
`--confirm-persistent` exactly once and interactive confirmation. No bypass,
dry-run, JSON or verbose mode. The same trusted policy file, platform and
network limits as `docker-restrict` apply: one IPv4 TCP publication and one
source CIDR, new forwarded connections only.

- `install` requires no saved state or existing LHM rules. It records
  `pending` before writing rules and `active` only after verification.
- `status` takes no confirmation or writer lock. Success means either no
  saved state (no live check) or `active` with exact rules at observation
  time. Read the message, not just the exit code.
- `recover` requires `active` and the same verified publication, container
  ID, IP and target port. It leaves exact rules alone or reinstalls absent
  rules via `pending`. It does not repair partial rules or adopt a new target.
- `remove` lifts the restriction only for exact owned rules. It records
  `removing` before the write and clears the journal after verified removal.
  If rules are absent, `remove` refuses `active`. For `pending` or `removing`
  only, confirmed `remove` can clear the interrupted journal without writing
  rules after verifying a clean baseline on the same target.

**Exposure gap:** a restart or reload can lose the rules. Isolate ingress
independently before maintenance and keep it isolated until live rules and
traffic are verified. Connections made before manual recovery may survive it.
Refusing an unsafe write does not block traffic. A failed write may have
committed. The CLI never replays the write or retries a failed live check.
A final sync error other than `EINTR` fails the operation even if the new
state is visible. The CLI attempts to restore the interrupted journal.
If unverified, inspect `docker-policy status`, `/var/lib/lhm/docker-policy/state.json`,
Docker bindings, `DOCKER-USER`, filter and NAT rules at the console before
confirming cleanup. Never delete state by hand to unblock a writer,
flush tables or retry blindly. Discard an uncertain guest.

Changes share the firewall lock above. Present or untrusted state blocks
LHM UFW bootstrap, UFW updates and `docker-restrict`. Before upgrading or
downgrading, isolate ingress, drain active and queued writers and verify
removal with the owning version. Older versions may ignore the journal or
use another lock. Do not switch versions with unresolved state.

### Preview a site-specific WAF policy

Use `lhm apply waf --policy FILE --dry-run` to preview the policy for one
site. This is opt-in and separate from `apply all`, `apply caddy`, UFW, and
the optional Fail2Ban Caddy jail. Omitting `--dry-run` is refused. LHM does
not install or reload Caddy or CrowdSec, open ports, or enable protection
through this command.

Use an absolute `FILE` path to a regular, single-link JSON file. The file and
its ancestor directories must be root-owned and not writable by group or
others. A version `1` policy names one DNS `site`, one literal `route` and
HTTP `method`, positive integers `limit`, `window_seconds` and
`body_max_bytes`, a pinned lowercase `artifact_sha256`, and a nonempty list of
distinct `expected_modules`. These artifact and module values describe the
intended Caddy build; they are not evidence of what is running.

The offline renderer scopes protection to the policy method and Caddy's
native `path` matcher. It matches the exact decoded path case-insensitively,
with or without a trailing slash, after cleaning dot segments and repeated
slashes. It ignores the query. Other requests keep baseline forwarding.
Operators must still verify that upstream routing agrees with Caddy.

The secret-free Caddy baseline accepts `run --config /etc/caddy/Caddyfile`
with or without `--environ` immediately after `run`. Unit environment overrides
are rejected. LHM's environment does not establish the service's environment.
Before deploying any credentials, a future activation check must reject
`--environ` in the effective unit because it logs the process environment.
The renderer references the key without reading it. Production activation
remains blocked pending secure key delivery and a qualified fail-closed build.

CrowdSec's Local API (LAPI) supplies IP decisions; its separate AppSec
listener inspects HTTP requests. LAPI availability does not prove AppSec
availability or enforcement. The proposed default uses the direct peer's
address rather than trusting client-supplied forwarding headers. The only
supported `peer_mode` is `direct`; a CDN or other reverse proxy changes which
peer Caddy sees. Stock Caddy does not include the third-party CrowdSec module.
The stock CrowdSec integration is the only WAF preview contract. The strict
AppSec handler is a separate lab trial, not a preview option. Its results
cannot qualify the stock integration for production.

An offline preview validates the policy and reports intent. No current Caddy
configuration is supplied to the renderer, so no candidate is produced or
verified. The preview does not inspect installed components or verify
protection. For a valid policy it reports `blocked` and exits 0
because a report was produced, not because the policy can be applied.
Live changes remain unavailable without verified prerequisites, a recoverable
transaction, and acceptance on a real VM. Acceptance must exercise the exact
Caddy module and services, including benign traffic, AppSec blocking, client
identity, outages and recovery. A successful preview or offline test is not
that evidence.

### System identity, network, time and resources

`lhm query system` reports local interface addresses, IPv4/IPv6 default routes,
UTC and local time, timezone and clock synchronization when available. It does
not contact an external IP service by default. `--public-ip` explicitly sends
separate IPv4 and IPv6 HTTPS requests to `api64.ipify.org` via `curl` and exposes
the corresponding egress addresses to that service. It cannot be used with
`--dry-run`. An unavailable lookup is not proof that the address family is disabled.

The same query (including its section in `query all`) reports the CPU, memory,
disks and swap currently visible to Linux, not cgroup quotas or limits. CPU
busy percentage is a short sample of CPU time, not a load average. `disk.devices`
lists visible disks and their capacity, not filesystem usage. `disk.root_fs`
shows usage for `/` only, and only when its filesystem is recognized as an
approved local type. Available space excludes reserved blocks, so used plus
available space can be less than total capacity. Root usage percentage divides
used space by used plus available space and rounds up.

In JSON these readings are under `resources`, with sizes in bytes and
unavailable values as `null`. The text table uses readable units and
distinguishes `unknown` from zero and `n/a (no swap)`. Dry-run skips the timed
CPU sample and does not execute the disk commands, but still reads local procfs
data. A skipped probe is not evidence that a resource is absent.

### Swap provisioning

Preview with `/opt/lhm/bin/lhm apply swap --dry-run`. It reads local state,
including a read-only systemd unit-file inventory, but does not prompt,
allocate, activate swap or write files. If the target is already met and the evidence is
consistent, the command reports `SKIPPED`; if it cannot establish a safe plan,
it reports `FAIL` rather than guessing. The command only supports a verified
writable ext4 root filesystem; XFS and other filesystems are rejected even
if the target is already met. To make changes, run
`sudo /opt/lhm/bin/lhm apply swap` on a terminal, review the plan, and answer
one exact `y`. Without a TTY or confirmation, a live run that needs changes
aborts (exit 3); the environment bypass is not accepted. Swap provisioning is
never part of `apply all`.

The target is based on Linux's reported total RAM:

| RAM | Target active swap |
| --- | --- |
| Up to 2 GiB | Same as RAM |
| Over 2 GiB through 8 GiB | 2 GiB |
| Over 8 GiB through 32 GiB | 4 GiB |
| Over 32 GiB | 8 GiB |

Existing active swap counts toward the target. `lhm` only allocates enough to
cover the deficit, plus page rounding and the swap header, at `/swapfile.lhm`.
It does not resize or disable existing swap. The allocation must leave at
least the greater of 2 GiB and 10% of the filesystem's total capacity
available. If there is not enough room for the full deficit and that reserve,
`lhm` refuses rather than provisioning less.

`lhm` verifies activation in `/proc/swaps` and separately checks the updated
`/etc/fstab` for persistence. Inactive or unverifiable persistent swap is a
refusal, not capacity credited toward the target. Verifying the boot
configuration is not a reboot test.

Acceptance on a disposable Ubuntu 24.04 guest with ext4: the observed dry run
exited 0 and left state unchanged. Separately, the operator reported `SKIPPED`
for `lhm apply swap` and explicitly marked guest acceptance as passed. No
post-reboot output or metrics were captured, and no host deployment was performed.

### Supported entry point

The `lhm` CLI is the only supported interface: it enforces root, confirmation
requirements, and dry-run. Python modules and helpers are trusted internal
interfaces, not a substitute for the CLI's guards. In a CLI dry-run, the command
runner and managed filesystem helpers suppress mutations even if a caller
reaches a write path; a planned command is not a successful verification.
On timeout, the runner terminates the command's process group. Processes that
start a separate group or session and work handed off to another service are
outside that guarantee.

### The six hardening goals

1. `updates` — normal apply refreshes and verifies APT before running the
   host's normal upgrade. Manual `--security-only` and the scheduled
   [worker](#provision-the-apt-security-worker) instead use `apt-get upgrade`
   with a freshly verified, isolated security-only APT view, not the
   `unattended-upgrade` program. Live apply can add `lhm-security.sources` if
   the security pocket is missing and components can be derived from a
   distro-keyring-scoped base source. The scheduled worker requires a
   configured security source and never adds one. Restore a missing archive
   keyring from trusted distro media or packages: `debian-archive-keyring`
   on Debian, `ubuntu-keyring` on Ubuntu.

   On Debian, interactive apply can migrate unscoped current-release base and
   security entries in the effective `/etc/apt/sources.list` at official archive
   or recognized Tencent mirror URLs. Already-scoped mirrors keep their URLs.
   On Debian trixie, apply can also append `non-free` to a single official (or
   being migrated to official) `trixie-security` binary entry in that file.
   This requires an effective native `trixie` base target for exact `non-free`
   from a source already scoped to the distro keyring or an eligible official
   or Tencent base being scoped in the same migration. `non-free-firmware`
   does not qualify.
   Dry-run lists this conditional step without probing APT. Apply previews line
   locations, URI/keyring changes, and any `+non-free` addition, and requires
   separate interactive confirmation that cannot be bypassed.
   LHM makes a private numbered backup before replacing the file; note its path
   for manual restoration. Files with an access ACL are not migrated. LHM
   rechecks the original immediately before replacement, but the advisory lock
   cannot exclude external writers. Coordinate with other administrators and
   pause automation that edits APT sources until apply finishes.
   APT snippets are not rewritten, and the scheduled worker never migrates sources.

   Missing bootstrap packages (including `unattended-upgrades` and common
   tools) come from a separate isolated distro base and security view.
   With `--security-only`, that bootstrap rejects any locked dpkg plan that
   would change an already installed package; it does not silently skip
   packages or fall back to a normal upgrade. LHM refuses local unattended
   package blacklists, whitelists or APT pinning rather than ignoring them.
   `query updates` and `check` inspect existing indexes and policy without
   refreshing or upgrading. They may report the private scheduled policy as
   unverified without root; package or service presence does not verify it.
   `lhm rollback` does not undo package changes.

   To configure a weekly gate **without upgrading**, run:

   ```sh
   sudo /opt/lhm/bin/lhm apply updates --maintenance-window 'Sun 03:00-04:00' --timezone UTC
   ```

   Pass `--timezone UTC` explicitly; other zones and windows spanning
   midnight are not supported. `--security-only` is an upgrade option, not
   a policy setting; it cannot be combined with window configuration.
   Restart handling is report-only. LHM reports restart information but does
   not restart units automatically; omit `--restart-service`. Package scripts
   can still restart services during the upgrade. Service-state diagnostics are
   not application health tests. LHM does not reboot the machine or coordinate
   multi-node rolling updates.

   Once configured, the gate applies to later standalone `apply updates`
   runs and the scheduled worker. The weekly timer skips missed windows
   instead of catching up on boot. Inside an open window, the worker runs the
   security upgrade first and only attempts optional `needrestart` bootstrap
   if time remains in the window. `query updates` shows the next
   window, its time zone and report-only mode.
   Insufficient access is reported as unknown, not as no policy.
2. `ssh-user` / `ssh-hardening` — create or update an account with a validated
   pubkey (`--sudo` grants sudo),
   then a drop-in (`sshd_config.d/99-lhm.conf`): `Port 22345`,
   `PermitRootLogin no`, `PasswordAuthentication no`, pubkey-only auth, and
   `AuthorizedKeysFile .ssh/authorized_keys`.
   Key-file operations inside the managed account's home run as that account,
   not as root. For `--key FILE`, use a public-key file readable by the invoking
   sudo user. For direct root runs, the source and all its directories must
   be root-owned, free of symlinks and not writable by group or others.
   On `ssh-hardening`, `--ssh-user NAME` selects one existing non-root account
   whose `.ssh` and `authorized_keys` modes can be tightened to `0700` and `0600`.
   It neither creates missing paths nor adds the account to `AllowUsers`.
   Without a verified non-root sudo invoker, a root shell must pass
   `--ssh-user NAME` even for a drop-in-only change. Symlink paths, multiply
   linked `authorized_keys`, and home or key paths writable by group or others
   are refused, not repaired.
   LHM refuses a chmod that would add any permission bit; resolve that case
   manually from the console before retrying.
   Mode changes also require a filesystem that provides durable inode identity.
   For example, `sudo /opt/lhm/bin/lhm apply ssh-hardening --allow-user ops`
   adds `ops` to the lhm-managed allowlist, retaining all existing names.
   Before applying a change, lhm revalidates keys for every retained and added
   user after confirmation. There is no removal flag. With an existing generated
   `99-lhm.conf`, omitting the flag keeps the established
   list without discovering more users. If the file is absent, lhm uses the
   explicit names or, with no flag, discovers users with valid keys under
   `/home`. lhm refuses to overwrite an unrecognized or manually edited
   `99-lhm.conf`.
   OpenSSH combines separate `AllowUsers` directives additively; lhm neither
   imports names from nor rewrites other SSH configuration files.
   `lhm query ssh` reports the managed allowlist separately from unlisted
   key holders; neither list proves that a user can log in.
   Anti-lockout: refuses to disable password auth without valid keys; disables
   socket-activated `ssh.socket`; checks that SSH owns the actual listen port.
   On a failed check or activation, it attempts to restore the original drop-in
   and listener. A live change requires `ss` to confirm the previous listener
   and the new one. An already-current configuration may report `SKIPPED` if
   the listener cannot be inspected.
   Socket-to-service migration requires a single `ssh.service` or
   `sshd.service` target. An `Accept=yes` socket that launches `ssh@.service`
   per connection (as packaged in Ubuntu 22.04) is refused, not converted.
3. `firewall` — ufw: allow the current SSH port(s) and 22345/tcp *first*, then
   `default deny incoming`, `allow outgoing`, enable. If neither SSH socket
   is active and the standalone `sshd -T` fallback succeeds but reports no
   ports, supply a verified port explicitly, for example
   `sudo /opt/lhm/bin/lhm apply firewall --allow 22/tcp`. An unknown SSH
   socket state, unverified active socket, or failed or invalid fallback
   blocks UFW even with `--allow`.
   Check systemd and the listeners from the local console before retrying.
   Only `ALLOW`/`ALLOW IN` rules count, never `ALLOW FWD`.
   No IPv6 route or global address does not mean IPv6 is disabled. Live apply
   refuses unknown IPv6 state or a mismatch with UFW's `IPV6` setting; lhm does
   not change either setting. It checks both rule families when IPv6 is enabled.
   If UFW is already active with different defaults, lhm refuses to change
   them because that would restart the firewall. For first activation, the
   startup sysctl check recognizes the stock `/etc/ufw/sysctl.conf` directives
   from Debian 13's `ufw=0.36.2-9`; this does not relax other safety checks.
   Conflicts with external firewall rules are still refused.

   For `apply firewall` (including through `apply all`), `--dry-run` shows a
   conditional installation phase without checking whether UFW is installed
   or contacting APT. On live apply, an installed package goes straight to the
   ordinary firewall checks and plan, without an install or upgrade. An unsafe
   or unknown package state (such as a partial install or residual dpkg
   configuration) stops the firewall step; inspect it from the console before
   retrying. Only explicit package absence is eligible for automatic installation.

   Automatic installation supports only the reviewed Debian 13 (trixie)
   `ufw=0.36.2-9` archive from authenticated Debian base and security sources.
   Dependencies must already be installed; this phase does not change other
   packages. Run as root in the foreground on a verified Linux console, such
   as a VT or serial console (including out-of-band access to one). A standalone
   `apply firewall` can also detect and install missing UFW from a verified
   interactive stock OpenSSH login using ordinary `sudo`:

   ```sh
   sudo /opt/lhm/bin/lhm apply firewall
   ```

   Standalone firewall changes, including retries with UFW already installed,
   require a verified recovery console or a verified SSH session. An
   unverified PTY, such as a reattached tmux pane, is not a recovery console.
   `apply all` retains the console requirement for installation. Keep an
   independent recovery console available when running over SSH.

   Live standalone `apply firewall` prints a notice and installs eligible
   missing UFW without a separate prompt or flag. Under `apply all`, package
   installation still requires its own confirmation; declining it leaves
   packages and rules unchanged by this step. Installation does not apply
   firewall rules, start the service, or activate filtering. Debian packaging
   may enable `ufw.service` for boot; that is distinct from starting it.
   Installation isolates dpkg's per-user configuration and refuses pending
   triggers or unreviewed handlers. Debian 13's standard man-db index refresh
   is allowed only when its handler and configuration can be verified.
   LHM must verify `ENABLED=no`, inactive UFW, and an inactive service before
   it probes current SSH listeners and presents a fresh network plan. Both
   commands require explicit confirmation of that plan before applying rules
   or activating UFW. If verification fails, inspect the package
   and service from the console; LHM does not proceed to rules or activation.
   Declining the network plan leaves the package installed but does not add
   rules or activate UFW. These prompts do not accept `LHM_CONFIRM_BYPASS=1`.
   If SSH disconnects, the run does not automatically continue to the next
   phase or resume on reconnect. Completed changes may remain; inspect the
   package and firewall state from the recovery console before retrying.
4. `fail2ban` — installs fail2ban + nftables (only a Recommends upstream!) and
   writes a **`jail.d/99-lhm.local` drop-in**. Both `fail2ban` and `alert`
   require verified live SSH listener ports (`ss -tlnp` process-attributed
   listeners plus active `ssh.socket`/`sshd.socket` units, never falling back
   to `sshd -T`), and refuse changes when port detection cannot confirm live
   listeners.

   Post-apply verification and `lhm check` inspect `fail2ban-client status sshd`
   (failing closed on timeouts or missing binaries), live `sshd` actions/ports,
   and `nft --numeric list chain inet f2b-table f2b-chain`. On-demand pending
   state is accepted only when `Currently banned == 0` is confirmed and `nft`
   confirms the table/chain/rules absent (never on `nft` errors or unknown ban
   counts); when active bans exist, LHM checks per-family (`ip`/`ip6`) rules,
   destination ports, and nftables set membership (`addr-set-sshd` /
   `addr6-set-sshd`) for every active banned IP family. Unreadable or non-UTF-8
   `jail.d/99-lhm.local` reports `UNKNOWN` rather than being treated as absent.

   LHM leaves `/etc/fail2ban/jail.local` untouched. Load order is
   `jail.conf` → `jail.d/*.conf` → `jail.local` → `jail.d/*.local`, so the
   drop-in wins over a hand-maintained `jail.local`, which keeps the host's own
   custom jails intact. sshd jail: `mode = aggressive`, `maxretry = 3`,
   `findtime = 30m`, `bantime = 8h` with incrementing bans
   (`bantime.increment`, `factor = 3`, `maxtime = 4w`, `rndtime = 30m`).
   Override the SSH settings with `--maxretry`, `--findtime`, and `--bantime`.
   The increment needs fail2ban's dbfile (packaging default
   `/var/lib/fail2ban/fail2ban.sqlite3`). See [Caddy and fail2ban](#caddy-and-fail2ban)
   for web jails. `cleanup-services` lists listening ports/enabled services
   (protected set—including SSH, firewall, fail2ban, `NetworkManager*`,
   `apt-daily`, and `apt-daily-upgrade`—excluded) for interactive disable.
5. `sysctl` / `sandbox` — hardened sysctl drop-in (`kptr_restrict`,
   `dmesg_restrict`, `rp_filter`, ...); systemd sandbox drop-ins for a fixed
   whitelist (`nginx`, `fail2ban`) with per-service exceptions, pending-activation
   tracking, tri-state `NeedDaemonReload` verification (failing closed on probe
   errors), and rollback of changed drop-ins if a reload or restart fails
   (pending markers for restarted services are cleared only after all services
   in the batch restart cleanly, or after recovery reload and affected service
   restarts succeed). The whitelist excludes `ssh.service`
   because systemd unit sandboxing is inherited by interactive SSH login shells
   and breaks `sudo` and writes.
   The listen queue examples are commented out. Read live limits with
   `sysctl net.core.somaxconn net.ipv4.tcp_max_syn_backlog` before and after any
   manual tuning; tune each only under measured pressure on that queue and do
   not lower values already at or above the example.
6. `audit` / `logging` / `alert` / `backup`:
   - `audit` checks `enabled 2` and compares normalized `auditctl -l` rules
     against `templates/audit-rules.tmpl`, preserving watch `arch=`/extra-filter
     distinctions and syscall `path`/`dir`/`perm` filters, rejecting duplicate
     `arch=`, and failing closed (`unverified`) if any `never` rule on
     `task`/`exclude` or any `never,exit` rule precedes a required rule.
     Changing immutable rules requires a reboot.
     `logging` configures persistent journald storage and logrotate.
   - `alert` runs a root-only `0700` script daily. On the first run (no state
     file yet), it persists the 1-hour lookback start before collecting logs or
     delivering the webhook so an initial collection or delivery failure is
     retried on the next run; symlink, unreadable, or malformed state files fail
     closed without overwriting state. Error logs are passed to Python via a
     temp file path (`LHM_ALERT_ERRS_FILE`) and tail-capped at 64 KiB / 50 lines
     / 2,000 chars so large journal bursts cannot hit environment size limits,
     with sanitized single-line error reporting on delivery failure.
   - `backup` archives `/etc` and `/home`. Use a fresh dedicated target such
     as `/var/backups/lhm` under a trusted existing parent; traversal and file
     operations guard hyphen-prefixed path components with `./` and `--`. LHM
     creates a `0700` directory and an exact `0600` `.lhm-backup-dir` marker
     (`lhm-backup-target-v1\n`, byte-verified by both Python and shell). Leave
     the marker unchanged and keep legacy archives separate.

     Rotation enumerates only LHM-managed archive names
     (`lhm-backup-YYYYMMDDTHHMMSSZ(-N)?(-warn)?.tar.gz`) via POSIX globbing
     (never word-splitting `ls` output), leaving non-managed `.tar.gz` files
     untouched with a count-only notice, protecting a verified complete archive
     during normal rotation, and rotating only managed `-warn` archives during
     `tar rc=1` warning runs. Still keep an independent off-host copy and
     periodically test restoring a complete archive without the `-warn` suffix.
   - For both timers (`lhm-alert.timer`, `lhm-backup.timer`), verification and
     `lhm check` require persistent enablement (`systemctl is-enabled` ==
     `enabled`), rejecting `enabled-runtime`.

### Server logging profile

The default logging policy keeps persistent, compressed journald storage with
a 90-day retention setting. Opt in to tighter caps (512M maximum use, 1G
kept free, and 30-day retention) with
`sudo /opt/lhm/bin/lhm apply logging --profile server`;
`apply all` does not silently reset that choice. Smaller caps can shorten the
available history. These are journald settings, not a disk quota or a cap on
Docker, Caddy access, or audit logs.

Inspect the current state and preview the change before a separate, confirmed
apply. A live change can briefly interrupt log writes on journald restart:

```sh
/opt/lhm/bin/lhm query logging
/opt/lhm/bin/lhm --dry-run apply logging --profile server
```

To troubleshoot journal usage or missing history, check disk usage, available
boots, and journald's messages for the current boot:

```sh
sudo journalctl --disk-usage
sudo journalctl --list-boots
sudo journalctl -b -u systemd-journald.service
```

### Caddy and fail2ban

1. Start the loopback backend and point the site's DNS at an IP reachable by
   clients. Deploy Caddy explicitly; both flags are required on every run.

   ```sh
   sudo /opt/lhm/bin/lhm apply caddy --site example.com --upstream 127.0.0.1:8080
   ```

   LHM validates the candidate Caddyfile, refuses unmanaged takeover, and
   checks the local HTTP-to-HTTPS redirect and backend. It does not change UFW.
   Resolve any reported failure before exposing the site; a failed backend
   check can leave Caddy active.

   LHM uses mode `0644` for ordinary Caddyfiles. For Caddyfiles containing
   secrets, it sets `root:caddy` ownership and mode `0640`, clears extended
   ACLs, and protects new backups.

   **Warning:** Existing `Caddyfile.bak*` backups may expose secrets. LHM
   does not change them retroactively. Privately audit their permissions and
   ACLs and rotate affected credentials if needed.

   Before publishing a site or sing-box routes and releasing any installation
   hold, LHM checks `/usr/bin/caddy version` as `caddy` without starting a
   server. It requires a recognized stable Caddy 2.x release at least 2.7.3.
   Debian Caddy 2.6.2 treats `|0600` as part of the socket name, and
   2.7.0–2.7.2 still use that literal suffix on reload. If the check
   fails, keep any hold in place, install a compatible build from a trusted
   signed source and retry. The version floor alone does not prove support:
   LHM still verifies the live directory and socket permissions, peer PID
   and running configuration fingerprint.
   LHM does not add APT sources or relax socket permissions.

   Before applying WAF changes on a legacy installation, run `lhm apply caddy`
   with both flags above. Live migration accepts a `0200` admin socket only
   when the Caddyfile exactly matches the old LHM template and the running
   configuration matches that file. `/var/lib/caddy/lhm-admin.sock` and its
   trusted parent must both be owned by `caddy:caddy`; the parent must be
   `0755` or `0700`. After reload, LHM requires `0700` on the directory and
   `0600` on the socket. If reload cannot migrate the socket, stop
   `caddy.service` during a maintenance window and rerun `lhm apply caddy`.
   If the old `0200` socket remains, LHM refuses to start and never removes it.
   Confirm `caddy.service` is stopped, check `ss -xlpn` for any listener at
   `/var/lib/caddy/lhm-admin.sock`, and use `stat` to verify the path is a
   `caddy:caddy` socket, not a symlink. Only if no listener exists and the
   socket is confirmed stale, manually remove that socket alone and retry
   `lhm apply caddy` with both flags. If uncertain, leave it untouched.
2. Review and confirm a separate firewall run after Caddy is up and any SSH
   hardening transaction is confirmed:

   ```sh
   sudo /opt/lhm/bin/lhm apply firewall
   ```

   A live run proposes `80/tcp` and `443/tcp` automatically only if it verifies
   live routing and listeners for the managed site. If those ports are missing
   from the plan or existing allowances, investigate before proceeding. The
   automatic Caddy plan does not open UDP or loopback upstream ports, or remove
   old rules. Verify HTTP redirection and HTTPS from an external client.

`query caddy` (also in `query all`) shows on-disk managed settings and systemd
status, not live routing, TLS or reachability. `query firewall` shows rules
reported by UFW separately from the Caddy ports eligible for automatic ingress;
the eligible list does not mean those ports are already open. Dry-run does not
probe live Caddy ingress.

The `caddy-lhm-access-*` file jail is opt-in. Use it only if clients connect
directly to Caddy, not through a CDN, reverse proxy or load balancer that
changes the socket peer. Confirm that your app already protects the listed
paths and returns `401` for failed authentication; listing a path does not
add authentication. For example, on an already deployed managed site:

```sh
sudo /opt/lhm/bin/lhm apply fail2ban --caddy-direct \
  --caddy-protected-path /admin/login --caddy-protected-path /api/private
```

Repeat `--caddy-protected-path` for each literal path, with no wildcards or
query string. The jail reads `/var/log/caddy/access.log` and counts only
actual `401` responses on those paths (ignoring the request's query string).
The filter accepts ASCII case variants, single percent-encoding, an optional
trailing slash and repeated slashes with `.` segments (at most 32 slashes
per separator). It does not resolve `..` or double encoding and is not
equivalent to Caddy or upstream path normalization.

On upgrade, an ordinary `apply fail2ban` revokes an earlier literal-only
approval rather than broadening it. To authorize these variants, review
the paths and repeat `--caddy-direct` with the full protected path list.

It uses the socket peer IP, not forwarded headers. `--caddy-maxretry` defaults
to 5 for both Caddy modes and must be at least 2 for the file jail. Check the
apply result and verify the jail and ban behavior before relying on it.
`query fail2ban` reports the configured mode and, when available, whether the
named jail is live; it does not prove ban enforcement.

The opt-in is bound to a fingerprint of the verified running Caddy config.
An unverifiable or different runtime blocks new and restored bans. A later
`apply fail2ban` disables stale file-jail configuration; a Caddy apply that
changes the config or starts an inactive service also revokes the file jail.
Before changing ingress topology, revoke the opt-in with
`sudo /opt/lhm/bin/lhm apply fail2ban --caddy-revoke-direct`. After
reconfiguration, repeat the opt-in with the full path list only if clients
still connect directly.

`apply fail2ban --caddy` (also `apply all --caddy`) still selects the legacy
journald jail for `401/403/404/429` on TCP 80/443. It requires Caddy access
logs in journald and does not use the file-jail policy. Existing legacy
jails are not migrated automatically. Do not combine `--caddy` with the
direct opt-in or revocation flags; external Caddy jails are not taken over.

### Session-lockout guards (run order matters)

`apply all` runs 1 → 6 in order and stops at the first FAIL or ABORTED module.
It can provision an SSH user but does not run `ssh-hardening`. For a live SSH
hardening change, use the standalone workflow below and finish it before
running `apply firewall` or `apply sandbox`. If a firewall is already active,
make sure it permits the target SSH port before starting.

1. **Have local or out-of-band console access.** Preview with
   `/opt/lhm/bin/lhm apply ssh-hardening --ssh-user admin --dry-run` (substitute
   your account name; add `--port` if needed). For a drop-in-only change, keep
   the existing SSH session open and run the same command without `--dry-run`
   as root. If the plan includes chmod, run the live apply from a
   Linux console in rescue or emergency mode with `multi-user.target` inactive;
   SSH sessions and PTYs do not qualify. Use the root console shell directly
   if `sudo` allocates a PTY. Quiesce all external key writers, keep the console
   available, and ensure SSH is already listening for the watchdog preflight
   and the fresh login check. Answer the single prompt with `y`; chmod plans
   do not allow the confirmation bypass.
   If you cannot isolate key writers, inspect the ownership and key contents
   from the console, adjust modes manually, and rerun `ssh-hardening --dry-run`.
   For a drop-in or permissions change, LHM arms and verifies a
   **10-minute systemd recovery timer** before writing the drop-in or changing
   modes, and prints the transaction ID. A failed or unknown timer check
   blocks the change. A permissions-only change still requires confirmation
   from a fresh key login, even though sshd is not reloaded.
2. After local verification, apply immediately prints the client command to
   stderr and waits in the original terminal. Leave it running. In a second
   terminal on your **SSH client**, use that command with the target port and
   actual transaction ID. Replace `HOST` with the address or SSH alias you use
   from that client, not a server-side address reported by `SSH_CONNECTION`
   (which may be behind NAT). For an IPv6 literal,
   use `admin@2001:db8::10` with `-p`. Use an approved administrator authorized
   to run confirmation via sudo. For example:

   ```sh
   ssh -tt -o ControlPath=none -o PreferredAuthentications=publickey -p 22345 admin@HOST 'sudo --preserve-env=SSH_CONNECTION /opt/lhm/bin/lhm apply ssh-hardening confirm ID'
   ```

    `/opt/lhm/bin/lhm` is the Debian 13 installer's path. If deployed
    differently, use the trusted, root-controlled absolute path on the server.
    The single-quoted remote command runs the authorized CLI directly through
    sudo and preserves the remote session's `SSH_CONNECTION`. Add
   `-i ~/.ssh/admin_ed25519` before the destination if you need a specific
   key, and `-v` to see which authentication method was used. Verify the
   target port and key login, then answer the single confirmation prompt with
   `y`; there is no bypass.

   If the CLI path is hard to quote inside the one-liner or sudo relies on
   `env_keep`, first open the fresh key login without a remote command. Then
   run confirmation from that new SSH shell, quoting the actual trusted path
   for that shell:

   ```sh
   ssh -tt -o ControlPath=none -o PreferredAuthentications=publickey -p 22345 admin@HOST
   # In the new server shell, with the actual trusted path and transaction ID:
   sudo --preserve-env=SSH_CONNECTION '/opt/lhm custom/bin/lhm' apply ssh-hardening confirm ID
   ```

   If the existing sudo policy already keeps `SSH_CONNECTION` with `env_keep`,
   omit `--preserve-env=SSH_CONNECTION`. Do not use `sudo env` or widen sudoers
   permissions. If the existing policy cannot preserve the variable, allow
   rollback.

3. Return to the original terminal. A changed live apply exits **0** only
   after it verifies confirmation for that transaction. A verified rollback
   or an unverified outcome exits nonzero; an unverified outcome does not
   mean rollback succeeded. Inspect recovery from the independent console
   before proceeding if confirmation could not be verified. With `--json`,
   the plan, prompt and client hint go to stderr; stdout contains the final
   step results.

Local apply checks (including PASS/CHANGED) do not prove a real key login or
acceptance of the change. Confirmation checks that the OpenSSH
connection process started after the new configuration was verified. Run it
directly in the new session, not from a detached shell or a reused connection.
`SSH_CONNECTION` supplies the reported addresses and port for the configuration
check; it does not prove the actual destination port, key or authentication
factor. Verify the target port and key from the client. If an old SSH session
is available, keep it until the original apply reports verified confirmation.
Pressing Ctrl-C while apply waits exits **130** without disarming the watchdog.
Killing the separate confirmation command during finalization is different:
the timer may already be stopped, but a durable `failed` marker was written before
disarming. If that marker remains, use the recovery procedure below. Watchdog
protection is **same-boot only**; do not reboot while confirmation is pending.
LHM records the original modes and inode identities, then journals intent
and a completion receipt for each chmod. The initial chmod only removes bits
relative to the verified starting mode; Linux has no atomic compare-and-chmod
against external writers. Recovery can roll back sshd, but
never changes file modes or widens permissions. If a chmod attempt was
journaled, recovery retains the failed marker and reports the affected paths,
identities and old modes for the console operator. Restoring sshd alone may
not restore key login; keep the independent console available.

If arming fails with `unexpected watchdog property: … WorkingDirectory`,
affected versions of `systemd-run` omit the property when given
`--working-directory=/` because `/` is the default. The fix sets
`--property=WorkingDirectory=/` explicitly and still strictly verifies the
property. Before retrying, deploy the CLI and worker from the same commit
containing the fix, following the
[safe replacement instructions](#provision-the-ssh-watchdog).

After an attempted write of the new SSH drop-in, recovery must verify that the
previous configuration is back in use, even if apply never issued a reload.
An independent restart or socket activation could have picked up the new
file. Recovery prepares OpenSSH's privilege separation directory (`/run/sshd`)
before validating the restored configuration.

LHM keeps the pending journal at `/run/lhm-ssh-rollback/pending.json` and names
the transient units `lhm-ssh-rollback-<id>.timer` and
`lhm-ssh-rollback-<id>.service`. Terminal outcome receipts are retained per
transaction ID for the current boot, so the original apply can verify its
own result even after the pending marker is cleared. The worker exits with
status **75** for transient I/O errors (such as a journal read failure),
unavailable probes, pending SSH jobs, or listeners that are not ready. A failed
recovery-time `sshd -t` (including exit 255) also defers recovery without touching
the daemon at that gate. Only status 75 is configured to restart the worker after
**5 seconds**, with no start-rate limit in the current boot. Hard failures
such as corrupt state or external edits to the managed configuration require
manual recovery; the watchdog does not overwrite those edits or clear the
journal on failure.

### Recover a failed SSH transaction

If LHM reports a failed transaction (for example, `pending (failed)`), the
outcome has not been finalized and confirmation cannot be retried. This does
not diagnose an account or SSH key problem. The service journal may be empty
if the worker never ran. Check the original apply and confirmation output,
including stderr, as well as the service journal.

Stay in the same boot and use a local or out-of-band console: recovery can drop
your SSH connection. Replace `ID` in the examples with the printed transaction
ID and inspect the per-transaction units and journal:

```sh
id=ID
sudo systemctl --system status "lhm-ssh-rollback-$id.timer" "lhm-ssh-rollback-$id.service"
sudo journalctl -b -u "lhm-ssh-rollback-$id.service"
```

An expired transient unit may no longer appear in `systemctl`; check the
journal. You may need to fix the underlying problem before retrying. Stay in the
current boot and leave `pending.json` untouched.

Recovery checks the matching failed marker for a terminal receipt. A valid
receipt lets it finish cleanup after verifying the timer is inactive, without
replaying confirmation or rollback. With no receipt it attempts the original
rollback. An invalid receipt blocks recovery; leave the marker and receipt
untouched and investigate.

If an SSH permission change was attempted, recovery requires a verified
Linux console, virtual terminal or serial console (not an SSH PTY), even for
receipt cleanup. If rollback requires restoring modes, quiesce all writers
to the account's home and key paths. Compare the reported device, inode, owner, group
and birth time against the actual nonsymlink path (for example,
`stat -c 'device=%d inode=%i uid=%u gid=%g birth=%w mode=%a' -- PATH`).
Review the file contents for untrusted keys. For each attempted inode, if its
identity matches and the recorded original mode is still safe, leave it alone
if already at that mode or restore it with the printed `chmod MODE -- PATH`
as the owning account. Do not chmod a replacement or an unattempted file.
The recovery command on the console verifies the restored modes and finishes
the original rollback without chmod. If identity or safety cannot be verified,
stop and keep the marker for manual investigation.

Using the absolute path to your trusted CLI, run:

```sh
sudo /opt/lhm/bin/lhm apply ssh-hardening recover ID
```

For permission recovery, run the same command without `sudo` from the root
console shell if `sudo` allocates a PTY.

This same-boot command requires root and a TTY, with one exact `y` and no
bypass. It cannot newly confirm a failed transaction. If recovery cannot be
verified, the pending marker is retained. If LHM refuses an unsafe drop-in or
backup, investigate from the console; do not change ownership or permissions
just to bypass the refusal.

If the installed release has no recovery command, independently deploy a
trusted, root-controlled CLI from this release at a separate path and use it
for the command. It can retry recovery from a compatible v1 marker in the same
boot, even if the marker lacks the SSH session freshness field used for
confirmation. Do not replace the installed CLI or worker, and do not edit or
delete the marker. Once recovery has cleared the marker, deploy the
matching upgraded CLI and worker before the next SSH apply, following the
[safe replacement instructions](#provision-the-ssh-watchdog).

While pending, a new SSH hardening apply and manual `lhm rollback` of the
managed SSH drop-in are refused. Old IDs cannot confirm newer changes, and
confirmation is serialized with recovery. Do not run `apply firewall` or
`apply sandbox` concurrently or edit the managed SSH config outside lhm.

## Automatic recovery limits (per module)

Recovery is deliberately narrow: lhm only undoes changes it made in that run.
An attempted recovery is not reported as verified unless the prior local state
can be confirmed. Otherwise, use the printed console guidance.

| module | automatic | manual (printed on FAIL) |
| ------ | --------- | ------------------------ |
| ssh | attempt to restore this run's prior drop-in and listener; never chmod | inspect the journal, restore attempted modes only if safe, and [retry recovery](#recover-a-failed-ssh-transaction) from the console; do not delete transaction state |
| firewall | none | inspect `ufw status verbose` and recover the intended rules from the local console; lhm never disables UFW automatically |
| audit | none | inspect `auditctl -s`; if needed, restore the managed rules file from its backup. Immutable live rules require a reboot to change |
| sandbox | drop-in rollback if `systemctl restart` fails | start the service and inspect `systemctl status` manually |

Consequences: a failed run may be **partially applied** (earlier modules stay
applied, as the exit-code section notes). Config and listener checks (`sshd -T`,
`ss -tlnp`, `ufw status`) prove the *local* configuration, not that remote
password/key authentication actually succeeds — do not read a PASS as "I can log
in". Keep the proven admin session open and test key login from a second session
before closing it.

The SSH candidate file is placed in the real include directory for OpenSSH to
check. Until it is accepted or restored, a newly started sshd may already read
it. The timer schedules a recovery attempt; it cannot guarantee restoration.

Ed25519 key validation checks the wire format, not curve membership or subgroup
membership. Use a key generated by a trusted SSH client and test a new login
with its private key; neither local key validation nor a listening port proves
that a remote administrator can authenticate.

Before reloading SSH, lhm checks the effective key-file path and that at least
one authentication chain permits a public key for each selected administrator.
An additional factor is allowed. OpenSSH's configuration dump does not preserve boundaries
between paths, so lhm refuses an ambiguous `AuthorizedKeysFile` value rather
than guessing. Use a single, unambiguous managed key-file path. A connection
probe checks only the context it reports; other source addresses, hostnames
and local addresses can match different SSH rules.

## Colored output

Color is decided by `src/lhm/core/colors.py` (the only module that knows ANSI
codes). Default is `--color=auto`: color only when stdout is a TTY. `NO_COLOR`
(any value) turns auto coloring off; an explicit `--color=always` wins over
`NO_COLOR`, so piped output can be colored on purpose (`lhm query all
--color=always | less -R`); `--color=never` disables it outright.

- `query`: values are judged against lhm's hardening target — green = meets it,
  red = does not, yellow = cannot be probed (e.g. `sshd -T` needs root).
  `services` / `ports` / `system` have no target and stay uncolored.
- `check`: the state column (OK green, needs-change red, UNKNOWN yellow).
- `apply`: each executed command echoes as `$ cmd` in cyan; file changes print as
  `+ created` (green), `~ modified` (yellow), `- deleted` (red) and
  `@ symlink` (magenta). With `--verbose`, created/deleted changes print the full
  content and modified ones a red/green unified diff — except secret-bearing files
  (the alert script), which print `(content hidden: contains a secret)`.

## Exit codes

| code | meaning |
| ---- | ------- |
| 0 | every step OK / SKIPPED / CHANGED (or a dry-run plan) |
| 1 | a step FAILed (rollback hints are printed) |
| 2 | usage error (bad flags/paths) |
| 3 | ABORTED: the confirmation was refused (no TTY or an answer other than `y`); the declined phase did not run |

Before dispatching any module, `apply all` checks the webhook, retention count,
firewall rules, Fail2Ban settings and SSH username. It also checks the backup
`--target` without writing to it (ancestors, ownership, `0700` mode and
`.lhm-backup-dir` marker). A failed preflight exits **2** with zero module
changes. The backup module checks the target again at apply time.
`apply all` stops at the first FAIL (1) or the first ABORTED
module (3, naming it); modules already applied stay applied. Declining the
firewall network plan keeps any UFW package installed earlier in the run.

```sh
/opt/lhm/bin/lhm --color=always query all | less -R
NO_COLOR=1 /opt/lhm/bin/lhm check            # plain text
/opt/lhm/bin/lhm query ssh --color=never
```

## Testing

```sh
uv run --locked pytest -q  # unit tests; host-management commands are faked
uv run --locked ruff check
# Optional local binaries: disposable Caddy loopback and synthetic logs (no Fail2Ban daemon)
LHM_TEST_CADDY=/absolute/path/to/caddy uv run --locked pytest -q tests/test_caddy_loopback.py
LHM_TEST_FAIL2BAN_REGEX=/usr/bin/fail2ban-regex uv run --locked pytest -q tests/test_fail2ban.py -k with_fail2ban_regex
cd integration && sudo ./run.sh   # privileged Docker suite: disposable VM only
```

The integration suite builds an Ubuntu 24.04 systemd image. Its scenarios
include a real sshd on port 22345 with real key login,
ufw rule ordering, fail2ban bans landing in an actual nftables table, idempotent
re-runs and rollback. See the [integration guide](integration/README.md) for scope and caveats
(auditd netlink is unreachable inside containers, so scenario 06 is skipped).
UFW install tests use isolated substitutes for host-management operations.
Neither those tests nor the Ubuntu container suite validate the Debian 13
install and activation flow end to end from a real console or SSH session.

Test actual watchdog expiry only in a disposable systemd VM with console
access. Apply a live SSH change, leave it unconfirmed for the full 10 minutes
in the same boot, then verify the original apply exits nonzero. Check the
recovery log and verify the previous configuration and listener. If chmod was
attempted, verify expiry did not widen modes, complete console recovery, and
test a fresh key login. Unit tests do not exercise real timer expiry.

## Layout

```
src/lhm/cli.py            command dispatch, exit codes
src/lhm/cli_parser.py     argparse assembly
src/lhm/cli_query.py      query dispatch
src/lhm/cli_rollback.py   rollback handling
src/lhm/checkers.py       read-only policy evaluators used by `lhm check`
src/lhm/core/             runner / confirm / backup / files / distro / checks / report
src/lhm/modules/          system, updates, ssh (+ ssh_keys, ssh_config, ssh_auth,
                           ssh_permissions, ssh_session, ssh_watchdog), firewall,
                           fail2ban, caddy, services, sysctl, sandbox, logging,
                           audit, alert, backup
scripts/                  root installers (install-cli.sh, install-apt-security.sh,
                           install-ssh-watchdog.sh) sharing _install_common.sh
templates/                sshd, sysctl, Caddy, fail2ban (jail and filters),
                           audit rules, journald, logrotate, alert + backup
                           timers/scripts
integration/              Dockerfile, run.sh, scenarios/01-09
DESIGN.md                 authoritative design (safety rules §Safety)
```

## Supported platforms

Debian 12 / Ubuntu 22.04+ (apt backend). The `DistroBackend` seam exists for
other backends; RHEL is unimplemented. The APT backend checks the distro
codename, architecture, sources and signed metadata at runtime. That support
range is not a VM test matrix: the updates scenario in the Ubuntu 24.04
container suite is a dry-run, not a live upgrade or timer test.
