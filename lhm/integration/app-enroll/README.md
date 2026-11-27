# App enrollment acceptance (disposable VM only)

Run from an independent console in a fresh, isolated, full VM with systemd
as PID 1. Do **not** run on a workstation, production host, container or
chroot. The VM must have its own ext4 root on a guest block device, no
shared folders or host sockets, and no production credentials or services.
Use a separate fresh VM (or revert to the pristine test snapshot) for each
case: the example uses a fixed TCP port, and the tests preserve the real
accounts, unit files, recovery records, and transcripts as evidence. Dispose
of the VM when finished.

Prerequisites: a reviewed checkout copied to a root-controlled path on the
guest disk, the corresponding trusted enrollment-capable CLI installed at
`/opt/lhm/bin/lhm`, a native C compiler, `attr` (`getfattr`/`setfattr`),
`iproute2` (`ss`), working guest systemd and D-Bus, root privileges to read
real app `/proc` data and use `trusted.*` xattrs, and free guest TCP port
8080. LHM requires files-only NSS for `passwd`, `group`, `shadow` and `gshadow`
(`initgroups` absent or `files`). Many stock guests do not meet this
prerequisite. Report it as not run; do not change NSS, systemd, `/proc` or
LHM's guards to make a case pass.

After independently verifying the target guest and its isolation, provision
the **durable guest sentinel** from its root console before taking the test
snapshot. The runner never creates or repairs it. Do not provision it on a
host or ship it in a shared image. Its machine-ID binding, VM/namespace and
mount checks are guardrails, not a substitute for the operator verifying
isolation.

```sh
(
  umask 077
  set -C
  printf 'lhm-app-enroll-disposable-vm-v1 %s\n' "$(cat /etc/machine-id)" \
    > /etc/lhm-app-enroll-disposable-vm
) && chmod 0400 /etc/lhm-app-enroll-disposable-vm
```

From the root guest console, run **one** case per fresh guest:

```sh
./integration/app-enroll/run.sh --disposable-guest success
./integration/app-enroll/run.sh --disposable-guest conflict
./integration/app-enroll/run.sh --disposable-guest health-failure
```

- `success`: answer one `y` at each real LHM prompt. The compiled example
  is enrolled from a fresh name with no staged unit, and ordinary apply verifies it
  without changing its process generation or committed files. The receipt binds the
  original deployment objects and an observed healthy non-root invocation, not
  exclusive causality of `StartUnit`; a merged job does not waive any independent
  check. The committed receipt's trusted generation must match a separate
  root-only proof of that generation and the receipt digest. Ordinary verification
  checks the current invocation independently. An administrator who can clone
  the original trusted attribute or forge the protected state is outside the
  threat model.
- `conflict`: the name already has state. Refusal must happen without a
  prompt, state changes, a new unit or identity, or transaction records.
- `health-failure`: answer `y` once. A fixed probe expects the wrong
  same-length body from the real native endpoint. Enrollment must fail for
  that specific mismatch and report an observed PID, invocation ID and
  status, or warn the app may still run. The runner checks that the pending
  record, identity receipt and non-root configuration remain, no committed
  record or privileged fallback is installed, and both retry and ordinary
  verification refuse without changing the transaction. A post-start
  failure can leave the application running. Enrollment does not cancel a
  job or stop the service by name; preserve the pending marker, dedicated
  identity, data and non-root unit for manual recovery. Do not retry
  enrollment or restore a privileged unit.

Exit `0` means the selected case passed, `1` means failure, and `77` means the
opt-in or a checked prerequisite was missing. Keep the evidence directory
printed by the runner to diagnose a failure. No receipts, identities, health
responses, or process metadata are synthesized by the runner.

The guard-only test (`bash integration/app-enroll/test-socket-guard.sh`) uses
temporary fixtures and does not connect to any system bus or require a VM.
