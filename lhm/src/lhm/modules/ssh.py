"""SSH module: admin user with authorized_keys, then the hardened sshd drop-in."""

import base64
import os
import re
import shlex
from collections.abc import Sequence
from dataclasses import dataclass
from ipaddress import ip_address
from os import geteuid
from pathlib import Path
from time import monotonic
from typing import TypedDict

from lhm.core import checks, userkeys
from lhm.core.confirm import confirm_once
from lhm.core.files import (
    locked_target,
    write_dropin,
)
from lhm.core.mutations import mutations_allowed
from lhm.core.report import Status, StepResult
from lhm.core.runner import CommandError, Runner
from lhm.modules import (
    ssh_accounts,
    ssh_auth,
    ssh_config,
    ssh_permissions,
    ssh_recovery,
    ssh_runtime,
    ssh_session,
    ssh_watchdog,
)
from lhm.modules.ssh_accounts import sudo_invoker as sudo_invoker
from lhm.modules.ssh_config import (
    DEFAULT_PORT as DEFAULT_PORT,
)
from lhm.modules.ssh_config import (
    TEMPLATE as TEMPLATE,
)
from lhm.modules.ssh_config import USER_RE, SshError
from lhm.modules.ssh_config import (
    desired_conf as desired_conf,
)
from lhm.modules.ssh_keys import (
    KEY_TYPES as KEY_TYPES,
)
from lhm.modules.ssh_keys import (
    is_pubkey_line as is_pubkey_line,
)
from lhm.modules.ssh_recovery import expire_watchdog as expire_watchdog
from lhm.modules.ssh_recovery import recover_failed_watchdog as recover_failed_watchdog
from lhm.modules.ssh_runtime import SSHD_DROPIN as SSHD_DROPIN
from lhm.modules.ssh_runtime import ensure_privsep_dir as ensure_privsep_dir

HOME_ROOT = Path("/home")


class HardeningWaitInterrupted(KeyboardInterrupt):
    """Carry the final apply results without changing the interrupt exit code."""

    def __init__(self, results: list[StepResult]) -> None:
        self.results = results


def users_with_keys(runner: Runner) -> list[str]:
    return [account.name for account in ssh_accounts.accounts_with_keys(runner, HOME_ROOT)]


def _managed_allow_users(snapshot: bytes) -> list[str]:
    return ssh_config.parse_managed_dropin(snapshot, dropin=SSHD_DROPIN, error_cls=SshError)[1]


def apply_user(runner: Runner, *, user: str, key_file: str, sudo: bool = False) -> list[StepResult]:
    if not USER_RE.fullmatch(user):
        return [StepResult("ssh-user", Status.FAIL, f"invalid user name: {user!r}")]
    if not key_file:
        return [StepResult("ssh-user", Status.FAIL, "--key requires a public key file")]

    create_step = f"create user {user}"
    sudo_step = f"add {user} to sudo"
    if runner.dry_run or not mutations_allowed():
        print("Plan (ssh-user): account and --key validation deferred until live apply")
        results = [
            StepResult(create_step, Status.PLANNED, "if missing"),
            StepResult("install authorized_keys", Status.PLANNED, "passwd home; modes 0700/0600"),
        ]
        if sudo:
            results.append(StepResult(sudo_step, Status.PLANNED, "after key verification"))
        return results

    try:
        key_line = ssh_accounts.import_pubkey(runner, key_file)
        prior = userkeys.lookup_account(runner, user)
    except (SshError, userkeys.UserKeysError) as exc:
        return [StepResult("ssh-user", Status.FAIL, str(exc))]

    plan = [
        "Plan (ssh-user):",
        f"  - user {user} exists (skip useradd)"
        if prior
        else f"  - create user {user} (home + /bin/bash)",
        f"  - ensure .ssh/authorized_keys in {prior.home if prior else 'the new passwd home'} "
        f"as {user} (0700/0600)",
    ]
    if sudo:
        plan.append(f"  - add {user} to the sudo group after key verification")
    if not confirm_once(plan):
        return [StepResult("ssh-user", Status.ABORTED, "aborted; no changes made")]
    try:
        with locked_target(SSHD_DROPIN):
            ssh_recovery.require_no_watchdog(runner, reject_prepared=True)
            return ssh_accounts.apply_confirmed_user(runner, user, key_line, prior, sudo=sudo)
    except (OSError, ValueError) as exc:
        return [StepResult("ssh-user", Status.FAIL, str(exc))]


def _conflict_detail(problems: list[str]) -> str:
    return ssh_config.conflict_detail(problems, dropin=SSHD_DROPIN)


def _admin_key_gate(runner: Runner, port: int, accounts: Sequence[userkeys.Account]) -> StepResult:
    step = "sshd -T admin keys"
    if not accounts:
        return StepResult(step, Status.FAIL, "no administrator with verified keys selected")
    ssh_connection = os.environ.get("SSH_CONNECTION")
    try:
        _, scope = ssh_auth.admin_connection_spec(accounts[0], port, ssh_connection)
    except ssh_auth.AdminSshConfigError as exc:
        return StepResult(step, Status.FAIL, str(exc))

    failures: list[str] = []
    for account in accounts:
        try:
            if userkeys.lookup_account(runner, account.name) != account:
                raise SshError("account disappeared or its identity changed after key validation")
            config, scope = ssh_auth.admin_effective_config(runner, account, port, ssh_connection)
        except (userkeys.UserKeysError, SshError, ssh_auth.AdminSshConfigError) as exc:
            failures.append(f"{account.name}: {exc}")
            continue
        problems = ssh_auth.admin_key_problems(config, account)
        # Check this account's admission in its own Match context, not that of other admins.
        problems.extend(ssh_config.effective_problems(config, port, (account.name,)))
        if problems:
            failures.append(f"{account.name}: {', '.join(problems)}")

    names = ", ".join(account.name for account in accounts)
    detail = "; ".join(failures) if failures else f"managed key path and settings match for {names}"
    return StepResult(step, Status.FAIL if failures else Status.OK, f"{detail}; scope: {scope}")


def _verify_hardening(
    runner: Runner,
    port: int,
    accounts: Sequence[userkeys.Account],
    *,
    require_listener: bool = False,
    local_address: str | None = None,
) -> StepResult:
    names = [account.name for account in accounts]
    config = checks.sshd_effective_config(runner)
    problems = ssh_config.effective_problems(config, port, names)
    if problems:
        return StepResult("verify", Status.FAIL, "sshd -T: " + ", ".join(problems))
    admin_gate = _admin_key_gate(runner, port, accounts)
    if admin_gate.status is Status.FAIL:
        return StepResult("verify", Status.FAIL, f"{admin_gate.name}: {admin_gate.detail}")
    if local_address is None:
        listening = checks.live_ssh_ports(runner)
    else:
        endpoints = checks.live_ssh_endpoints(runner)
        wildcard = "0.0.0.0" if ip_address(local_address).version == 4 else "::"
        listening = (
            None
            if endpoints is None
            else {port for addr, port in endpoints if addr in {local_address, "*", wildcard}}
        )
    if listening is None:
        status = Status.FAIL if require_listener else Status.SKIPPED
        return StepResult(
            "verify", status, f"ss -tlnp unavailable; listener not verified; {admin_gate.detail}"
        )
    if port not in listening:
        return StepResult(
            "verify",
            Status.FAIL,
            f"port {port} is not listening via sshd (ss -tlnp: "
            + (", ".join(str(value) for value in listening) or "no sshd listeners")
            + f"); {admin_gate.detail}",
        )
    return StepResult(
        "verify",
        Status.OK,
        f"sshd -T: port {port}, PermitRootLogin and PasswordAuthentication no; "
        f"listening on {port}/tcp; "
        f"{admin_gate.detail}",
    )


def _require_watchdog_time(pending: ssh_watchdog.Pending) -> None:
    if monotonic() >= pending.deadline:
        raise SshError("SSH watchdog deadline reached; rollback is required")


def _rollback_countdown(pending: ssh_watchdog.Pending) -> str:
    return f"{max(0, int(pending.deadline - monotonic()))}s until automatic rollback"


def _confirmation_instructions(txid: str, port: int, account: str) -> str:
    # The account and port are validated by the caller. SSH_CONNECTION gives
    # server-side addresses, not the client's destination (e.g. behind NAT).
    cli_path = "/opt/lhm/bin/lhm"
    remote = shlex.join(
        [
            "sudo",
            "--preserve-env=SSH_CONNECTION",
            cli_path,
            "apply",
            "ssh-hardening",
            "confirm",
            txid,
        ]
    )
    return (
        "Run now from a second terminal on your SSH CLIENT. Replace HOST with the server address "
        "or SSH alias reachable from your client. Use an approved account authorized to "
        "confirm via sudo. "
        f"{cli_path} is the documented example; replace it if needed with your trusted, "
        "root-controlled absolute CLI path on the server. Add -i KEY_FILE if needed "
        "and -v to see the authentication method, before the destination. Verify the target "
        "port and key login before answering y.\n"
        "ssh -tt -o ControlPath=none -o PreferredAuthentications=publickey "
        f"-p {port} {shlex.quote(f'{account}@HOST')} {shlex.quote(remote)}"
    )


def _confirmation_cutoff(data: dict[str, object]) -> tuple[str, int]:
    cutoff = data.get("freshness")
    if isinstance(cutoff, list) and len(cutoff) == 2:
        boot_id, tick = cutoff
        if (
            isinstance(boot_id, str)
            and re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", boot_id)
            and type(tick) is int
            and 0 < tick < (1 << 63)
        ):
            return boot_id, tick
    raise SshError("missing or invalid SSH transport freshness cutoff")


def confirm_watchdog(runner: Runner, txid: str) -> list[StepResult]:
    """After operator attestation, verify a new SSH session and commit under the lock."""
    step = "confirm SSH watchdog"
    if runner.dry_run or not mutations_allowed():
        detail = "SSH watchdog confirmation is not allowed in dry-run"
        return [StepResult(step, Status.FAIL, detail)]
    try:
        with locked_target(SSHD_DROPIN):
            pending = ssh_watchdog.current()
            if pending is not None and pending.id == txid and pending.phase == "failed":
                raise SshError(ssh_recovery.failed_watchdog_detail(txid))
            if pending is None or pending.id != txid or pending.phase != "awaiting-confirm":
                raise SshError("no matching SSH watchdog transaction awaiting confirmation")
            _require_watchdog_time(pending)
            data = pending.data
            state = ssh_recovery.recovery_state(data)
            boot_id, cutoff_tick = _confirmation_cutoff(data)
            action = (
                "none"
                if state.candidate == state.snapshot
                else ("restart" if state.conversion is not None else "reload")
            )
            if state.action != action or (action == "none" and not state.permission_operations):
                raise SshError("SSH watchdog activation was not completed")
            connection = ssh_auth.parse_ssh_connection(os.environ.get("SSH_CONNECTION"))
            if connection is None or connection == state.connection or connection[3] != state.port:
                detail = (
                    f"confirm from a new SSH connection on port {state.port}; "
                    "forward SSH_CONNECTION explicitly through sudo"
                )
                hint = _confirmation_instructions(pending.id, state.port, state.accounts[0].name)
                return [StepResult(step, Status.FAIL, f"{detail}\n{hint}")]
            account = sudo_invoker(runner, operation="SSH confirmation")
            if account is None or account not in state.accounts:
                raise SshError("confirmation requires an original authorized SSH administrator")
            try:
                ssh_session.require_fresh_ssh(boot_id, cutoff_tick, account=account)
            except ssh_session.SshSessionError as exc:
                hint = _confirmation_instructions(pending.id, state.port, account.name)
                return [StepResult(step, Status.FAIL, f"{exc}\n{hint}")]
            if ssh_runtime.dropin_snapshot() != state.candidate:
                raise SshError("SSH drop-in changed after activation")
            ssh_runtime.require_idle_ssh_units(runner, state.unit, state.conversion)
            ssh_recovery.verify_modes(runner, state, confirm=True)
            if state.permissions is not None and state.admin_key_digests is None:
                raise SshError("missing authorized_keys content receipts")
            for account in state.accounts:
                if not ssh_accounts.has_login_key(runner, account):
                    raise SshError(f"{account.name}: authorized SSH key no longer verified")
            verification = _verify_hardening(
                runner,
                state.port,
                state.accounts,
                require_listener=True,
                local_address=connection[2],
            )
            if verification.status is not Status.OK:
                return [verification]
            ssh_runtime.require_idle_ssh_units(runner, state.unit, state.conversion)
            if ssh_runtime.dropin_snapshot() != state.candidate:
                raise SshError("SSH drop-in changed during confirmation")
            if state.admin_key_digests is not None and (
                ssh_accounts.admin_key_digests(runner, state.accounts) != state.admin_key_digests
            ):
                raise SshError("administrator authorized_keys contents changed")
            ssh_recovery.verify_modes(runner, state, confirm=True)
            if ssh_watchdog.current() != pending:
                raise SshError("SSH watchdog transaction changed during confirmation")
            _require_watchdog_time(pending)
            ssh_watchdog.finish_confirm(runner, pending)
            return [verification, StepResult(step, Status.CHANGED, f"confirmed {txid}")]
    except (CommandError, OSError, ValueError, userkeys.UserKeysError) as exc:
        return [StepResult(step, Status.FAIL, str(exc))]


@dataclass(frozen=True)
class _AwaitingConfirmation:
    results: list[StepResult]
    ticket: ssh_watchdog.WaitTicket
    hint: str


def apply_hardening(
    runner: Runner,
    *,
    port: int = DEFAULT_PORT,
    allow_users: Sequence[str] = (),
    ssh_user: str | None = None,
) -> list[StepResult]:
    if not 1 <= port <= 65535:
        return [StepResult("ssh-hardening", Status.FAIL, f"invalid port: {port}")]
    requested = list(allow_users)
    invalid = [name for name in requested if not USER_RE.fullmatch(name)]
    if invalid:
        return [
            StepResult("ssh-hardening", Status.FAIL, "invalid user name(s): " + ", ".join(invalid))
        ]
    try:
        snapshot = ssh_runtime.dropin_snapshot(require_trusted=True)
        retained = _managed_allow_users(snapshot) if snapshot is not None else []
    except (OSError, SshError) as exc:
        return [StepResult("ssh-hardening", Status.FAIL, str(exc))]
    requested = list(dict.fromkeys([*retained, *requested]))

    dry_run = runner.dry_run or not mutations_allowed()
    try:
        target = ssh_accounts.permission_account(runner, ssh_user, dry_run=dry_run)
        with ssh_permissions.inspect(target) as permissions:
            planned = _plan_hardening(
                runner, port, requested, snapshot, permissions, ssh_user=ssh_user, dry_run=dry_run
            )
    except (CommandError, OSError, ValueError, userkeys.UserKeysError) as exc:
        return [StepResult("ssh-hardening", Status.FAIL, str(exc))]

    if not isinstance(planned, _AwaitingConfirmation):
        return planned
    # Confirmation and rollback both need the target lock; no plan FDs are needed here.
    try:
        ssh_runtime.recovery_hint(planned.hint)
        outcome = ssh_watchdog.wait_for_outcome(planned.ticket)
    except KeyboardInterrupt as exc:
        interrupted = StepResult(
            "wait for SSH watchdog",
            Status.FAIL,
            f"interrupted while waiting for {planned.ticket.txid}; "
            "this command did not disarm the watchdog",
        )
        raise HardeningWaitInterrupted([*planned.results, interrupted]) from exc
    return [*planned.results, outcome]


def _plan_hardening(
    runner: Runner,
    port: int,
    requested: list[str],
    snapshot: bytes | None,
    permissions: ssh_permissions.Plan,
    *,
    ssh_user: str | None,
    dry_run: bool,
) -> list[StepResult] | _AwaitingConfirmation:
    target = permissions.account
    mode_changes = permissions.changes
    permissions.require_narrowing()
    accounts: list[userkeys.Account] = []
    if not dry_run and requested:
        try:
            accounts = [
                ssh_accounts.require_account_key(
                    runner,
                    name,
                    expected=target if mode_changes and name == target.name else None,
                    prospective=bool(mode_changes and name == target.name),
                )
                for name in requested
            ]
        except SshError as exc:
            return [StepResult("ssh-hardening", Status.FAIL, str(exc))]
    elif not dry_run:
        accounts = ssh_accounts.accounts_with_keys(runner, HOME_ROOT, permissions=permissions)
        if not accounts:
            return [
                StepResult(
                    "ssh-hardening",
                    Status.FAIL,
                    "refusing: no authorized_keys with a valid public key under /home "
                    "(run apply ssh-user first)",
                )
            ]

    names = requested if dry_run else [account.name for account in accounts]
    if dry_run:
        candidates = " ".join(requested) if requested else "discover users with valid keys"
        users_plan = f"{candidates} (key validation deferred until live apply)"
    else:
        users_plan = " ".join(names)
    desired = desired_conf(port, names)
    needed = snapshot != desired.encode("utf-8")
    plan = [
        "Plan (ssh-hardening):",
        f"  - allowed users: {users_plan}",
        f"  - SSH permissions account: {target.name} (NSS home: {target.home})",
    ]
    mode_steps: list[StepResult] = []
    ssh_dir = target.home / ".ssh"
    for path, mode in ((ssh_dir, 0o700), (ssh_dir / "authorized_keys", 0o600)):
        entry = next((item for item in permissions.targets if item.path == path), None)
        if entry is None:
            detail = "missing; not created"
        elif entry.old_mode == mode:
            detail = f"already {mode:04o}"
        else:
            detail = f"{entry.old_mode:04o} -> {mode:04o}"
            mode_steps.append(StepResult(f"chmod {path}", Status.PLANNED, detail))
        plan.append(f"  - {path}: {detail}")
    if mode_changes:
        plan.extend(
            [
                "  - the watchdog never widens permissions; restoring old modes is manual",
                "  - answer y only in isolated maintenance: stop all external key writers and "
                "keep this independent console available to restore the old modes without SSH",
            ]
        )
    if needed:
        plan.extend(
            [
                f"  - write {SSHD_DROPIN} "
                f"(Port {port}, PermitRootLogin no, PasswordAuthentication no)",
                "  - gate: sshd -t must accept the drop-in before any reload",
                "  - gate: sshd -T effective values must match (earlier drop-ins win)",
                "  - gate: sshd -T -C checks per-admin authorized_keys and public-key auth",
                "  - if an SSH socket is active: stop it, transfer enablement, restart its service",
                "  - else reload only the confirmed active SSH service",
                "  - verify: port must actually listen (ss -tlnp), not just sshd -T",
                "  - risk: password logins stop; keep this session open and test key login first",
            ]
        )
    else:
        plan.extend(
            [
                f"  - {SSHD_DROPIN} already current (skip)",
                "  - verify: effective SSH settings, managed keys and listening port",
            ]
        )

    if needed or mode_changes:
        plan.append(
            "  - apply waits for confirmation from a new SSH session; "
            "the systemd watchdog rolls back if not confirmed"
        )

    if dry_run:
        for line in plan:
            print(line)
        if not needed:
            runner.run(["sshd", "-T"])
            runner.run(["ss", "-tlnp"])
            return [
                *mode_steps,
                StepResult(f"write {SSHD_DROPIN}", Status.SKIPPED, "already current"),
                StepResult("verify", Status.PLANNED, "effective config, managed keys and listener"),
            ]
        runner.run(["sshd", "-t"])
        # Detection is impossible in dry-run: show the worst case (socket unit).
        runner.run(["systemctl", "stop", "--job-mode=fail", ssh_runtime.SOCKET_UNITS[0]])
        runner.run(["systemctl", "disable", ssh_runtime.SOCKET_UNITS[0]])
        runner.run(["systemctl", "restart", "--job-mode=fail", ssh_runtime.SERVICE_UNITS[0]])
        runner.run(["ss", "-tlnp"])
        return [
            *mode_steps,
            StepResult(f"write {SSHD_DROPIN}", Status.PLANNED),
            StepResult("sshd -t", Status.PLANNED, "gate"),
            StepResult("sshd -T effective", Status.PLANNED, "gate"),
            StepResult("sshd -T admin keys", Status.PLANNED, "scoped gate; not a login test"),
            StepResult("socket activation", Status.PLANNED, "stop if active; transfer enablement"),
            StepResult("reload sshd", Status.PLANNED),
        ]

    try:
        if needed or mode_changes:
            if mode_changes:
                ssh_runtime.require_chmod_maintenance(runner)
            if SSHD_DROPIN.parent.exists():
                with locked_target(SSHD_DROPIN):
                    ssh_recovery.require_no_watchdog(runner)
            confirmed = (
                confirm_once(plan, allow_bypass=False) if mode_changes else confirm_once(plan)
            )
            if not confirmed:
                return [StepResult("ssh-hardening", Status.ABORTED, "aborted; no changes made")]
        if needed and not SSHD_DROPIN.parent.exists():
            # Never create the managed directory before obtaining its shared lock and
            # arming recovery. Keep the original preflight diagnostics on unsupported hosts.
            ssh_runtime.hardening_preflight(runner)
            raise SshError(f"SSH drop-in directory must already exist: {SSHD_DROPIN.parent}")
        with locked_target(SSHD_DROPIN) as lock_fd:
            locked_snapshot = ssh_runtime.dropin_snapshot(require_trusted=True)
            if locked_snapshot != snapshot:
                return [
                    StepResult(
                        "ssh-hardening",
                        Status.FAIL,
                        "SSH drop-in changed during confirmation; rerun to review the new plan",
                    )
                ]
            if ssh_accounts.permission_account(runner, ssh_user, dry_run=False) != target:
                raise SshError("SSH permissions account changed; rerun to review")
            permissions.verify_original()
            if needed or mode_changes:
                for account in accounts:
                    ssh_accounts.require_account_key(
                        runner,
                        account.name,
                        expected=account,
                        prospective=bool(mode_changes and account == target),
                    )
            ssh_recovery.require_no_watchdog(runner, clear_prepared=True)
            if needed or mode_changes:
                return _apply_confirmed_hardening(
                    runner,
                    desired,
                    port,
                    accounts,
                    locked_snapshot,
                    permissions=permissions,
                    lock_fd=lock_fd,
                )
            return [
                StepResult(f"write {SSHD_DROPIN}", Status.SKIPPED, "already current"),
                _verify_hardening(runner, port, accounts),
            ]
    except (CommandError, OSError, ValueError, userkeys.UserKeysError) as exc:
        return [StepResult("ssh-hardening", Status.FAIL, str(exc))]


def _apply_confirmed_hardening(
    runner: Runner,
    desired: str,
    port: int,
    accounts: Sequence[userkeys.Account],
    snapshot: bytes | None,
    *,
    permissions: ssh_permissions.Plan,
    lock_fd: int | None,
) -> list[StepResult] | _AwaitingConfirmation:
    results: list[StepResult] = []
    candidate = desired.encode("utf-8")
    pending: ssh_watchdog.Pending | None = None
    recover_here = True

    def record(*, phase: str | None = None, **fields: object) -> ssh_watchdog.Pending:
        nonlocal pending
        if pending is None:
            raise SshError("SSH watchdog not armed")
        _require_watchdog_time(pending)
        pending = ssh_watchdog.update(pending, phase=phase, **fields)
        return pending

    def record_backup(path: Path) -> None:
        if snapshot is None:
            # An outside writer created the target after our absent-file check.
            record(write_attempted=False)
        if (
            snapshot is None
            or ssh_runtime.dropin_snapshot(path) != snapshot
            or ssh_runtime.dropin_snapshot(require_trusted=True) != snapshot
        ):
            raise SshError("SSH drop-in changed before write; rerun to review the new plan")
        if ssh_recovery.backup_path(path.name) != path:
            raise SshError("SSH backup is not beside the drop-in")
        record(write_attempted=True, backup=path.name)

    operations: list[list[int | None]] = []

    def record_intent(index: int, before: int) -> None:
        operations.append([index, before, None])
        record(permission_operations=operations)

    def record_receipt(index: int, after: int) -> None:
        if operations[-1][0] != index or operations[-1][2] is not None:
            raise SshError("unexpected SSH chmod receipt")
        operations[-1][2] = after
        record(permission_operations=operations)

    def complete(verification: StepResult) -> list[StepResult] | _AwaitingConfirmation:
        nonlocal recover_here
        results.append(verification)
        if verification.status is not Status.OK:
            return results
        if pending is not None and permissions.changes:
            ssh_recovery.verify_modes(
                runner, ssh_recovery.recovery_state(pending.data), confirm=True
            )
        # BOOTTIME ticks identify a newer SSH transport, not the monotonic deadline.
        boot_id, cutoff_tick = ssh_session.freshness_cutoff()
        awaiting = record(phase="awaiting-confirm", freshness=[boot_id, cutoff_tick])
        account = permissions.account if permissions.account in accounts else accounts[0]
        hint = _confirmation_instructions(awaiting.id, port, account.name)
        handoff = _AwaitingConfirmation(
            results,
            ssh_watchdog.ticket_for(awaiting),
            f"SSH watchdog awaiting confirmation: {_rollback_countdown(awaiting)}; {hint}",
        )
        recover_here = False
        return handoff

    try:
        unit, service_state, conversion, previous_endpoints = ssh_runtime.hardening_preflight(
            runner
        )
        data: dict[str, object] = {
            "snapshot": None if snapshot is None else base64.b64encode(snapshot).decode("ascii"),
            "candidate": base64.b64encode(candidate).decode("ascii"),
            "backup": None,
            "unit": unit,
            "service_state": service_state,
            "socket": conversion.socket if conversion else None,
            "socket_state": conversion.socket_state if conversion else None,
            "endpoints": [list(endpoint) for endpoint in sorted(previous_endpoints)],
            "port": port,
            "accounts": [[a.name, a.uid, a.gid, str(a.home)] for a in accounts],
            "connection": os.environ.get("SSH_CONNECTION"),
            "write_attempted": False,
            "action": "none",
        }
        if permissions.changes:
            data["permissions"] = permissions.manifest()
        ssh_recovery.recovery_state(data)
        if ssh_runtime.dropin_snapshot(require_trusted=True) != snapshot:
            raise SshError("SSH drop-in changed before write; rerun to review the new plan")
        pending = ssh_watchdog.arm(runner, data)
        _require_watchdog_time(pending)
        ssh_runtime.recovery_hint(
            f"SSH watchdog armed: {_rollback_countdown(pending)}; transaction {pending.id}"
        )
        if permissions.changes:
            if lock_fd is None:
                raise SshError("missing SSH transaction lock")
            ssh_runtime.require_chmod_maintenance(runner)
            account = permissions.account
            if userkeys.lookup_account(runner, account.name) != account:
                raise SshError("SSH permissions account changed during confirmation")
            with ssh_permissions.inspect(account) as current:
                if current.manifest() != data["permissions"]:
                    raise SshError("SSH permission paths or modes changed; rerun to review")
            # The forked chmod child inherits this caller's flock until it exits.
            permissions.apply(record_intent, record_receipt, lock_fd=lock_fd)
            results.extend(
                StepResult(
                    f"chmod {entry.path}",
                    Status.CHANGED,
                    f"{entry.old_mode:04o} -> {entry.mode:04o}",
                )
                for entry in permissions.changes
            )
            for admin in accounts:
                ssh_accounts.require_account_key(runner, admin.name, expected=admin)
            record(admin_key_digests=ssh_accounts.admin_key_digests(runner, accounts))
        if snapshot == candidate:
            ssh_runtime.require_original_dropin(snapshot)
            ssh_runtime.require_idle_ssh_units(runner, unit, conversion)
            verification = _verify_hardening(runner, port, accounts, require_listener=True)
            ssh_runtime.require_idle_ssh_units(runner, unit, conversion)
            ssh_runtime.require_original_dropin(snapshot)
            results.append(StepResult(f"write {SSHD_DROPIN}", Status.SKIPPED, "already current"))
            return complete(verification)
        if not ensure_privsep_dir():
            raise SshError("could not prepare /run/sshd")
        if ssh_runtime.dropin_snapshot(require_trusted=True) != snapshot:
            raise SshError("SSH drop-in changed before write; rerun to review the new plan")
        if snapshot is None:
            record(write_attempted=True)
        outcome = write_dropin(
            SSHD_DROPIN, desired, on_backup=record_backup, require_backup=snapshot is not None
        )
        results.append(
            StepResult(
                f"write {SSHD_DROPIN}",
                Status.CHANGED if outcome == "written" else Status.SKIPPED,
            )
        )
        if outcome != "written":
            raise SshError("SSH drop-in changed during write; rerun to review the new plan")
        gate = runner.run(["sshd", "-t"], check=False)
        if not gate.ok:
            detail = f"rejected the drop-in (rc={gate.returncode}); sshd not reloaded"
            if gate.stderr.strip():
                detail += f"\n{gate.stderr.strip()}"
            results.append(StepResult("sshd -t", Status.FAIL, detail))
            return results
        results.append(StepResult("sshd -t", Status.OK, "config accepted"))

        # first-obtained-value-wins: an earlier 50-cloud-init.conf can silently
        # override the 99- drop-in, so gate on the effective config BEFORE reload.
        effective = checks.sshd_effective_config(runner)
        names = [account.name for account in accounts]
        conflicts = ssh_config.effective_problems(effective, port, names)
        if conflicts:
            results.append(
                StepResult("sshd -T effective", Status.FAIL, _conflict_detail(conflicts))
            )
            return results
        results.append(StepResult("sshd -T effective", Status.OK, "port/root/password match"))
        admin_gate = _admin_key_gate(runner, port, accounts)
        results.append(admin_gate)
        if admin_gate.status is Status.FAIL:
            return results

        # Debian 12 socket activation: ssh.socket owns the listener (Port 22), so
        # the Port drop-in only takes effect once the socket unit is stopped.
        ssh_runtime.require_idle_ssh_units(runner, unit, conversion)
        operation = "reload"
        if conversion is not None:
            socket_unit = conversion.socket
            # Some systemctl versions ignore the stop's exit status with disable --now.
            record(action="stop")
            runner.run(["systemctl", "stop", "--job-mode=fail", socket_unit])
            if ssh_runtime.unit_active(runner, socket_unit) is not False:
                raise SshError(f"{socket_unit} not confirmed inactive after stop")
            results.append(StepResult("stop ssh.socket", Status.CHANGED, f"stopped {socket_unit}"))
            if conversion.socket_enabled:
                # Disable may have removed links even if it fails or gets interrupted.
                record(action="disable")
                flags = ssh_runtime.enable_flags(conversion.socket_state)
                runner.run(["systemctl", "disable", *flags, socket_unit])
                results.append(
                    StepResult("disable ssh.socket", Status.CHANGED, f"disabled {socket_unit}")
                )
            target = conversion.service_target
            if target != conversion.service_state:
                # An unsuccessful command can still have created the enablement links.
                record(action="enable")
                runner.run(["systemctl", "enable", *ssh_runtime.enable_flags(target), unit])
                results.append(StepResult(f"enable {unit}", Status.CHANGED, target))
            if (
                target in {"enabled", "enabled-runtime"}
                and ssh_runtime.unit_enablement(runner, unit) != target
            ):
                raise SshError(f"{unit} enablement did not reach {target!r}")
            if ssh_runtime.unit_active(runner, socket_unit) is not False:
                raise SshError(f"{socket_unit} not confirmed inactive before restarting {unit}")
            ssh_runtime.require_idle_ssh_units(runner, unit, conversion)
            operation = "restart"
        # Persist the exact attempt before submitting a job, even if systemctl times out.
        record(action=operation)
        activated = runner.run(["systemctl", operation, "--job-mode=fail", unit], check=False)
        if not activated.ok:
            results.append(StepResult("reload sshd", Status.FAIL, str(CommandError(activated))))
            return results
        action = "restarted" if conversion is not None else "reloaded"
        results.append(StepResult("reload sshd", Status.CHANGED, f"{action} {unit}"))

        return complete(_verify_hardening(runner, port, accounts, require_listener=True))
    except ssh_permissions.ChmodStillRunning as exc:
        recover_here = False
        results.append(StepResult("ssh-hardening", Status.FAIL, str(exc)))
    except Exception as exc:
        results.append(StepResult("ssh-hardening", Status.FAIL, str(exc)))
    except KeyboardInterrupt:
        raise
    except BaseException:
        recover_here = False
        raise
    finally:
        if recover_here and pending is not None:
            try:
                # A failed update may have reached disk; recover from the resulting manifest.
                current = ssh_watchdog.current()
                if current is None or current.id != pending.id:
                    raise SshError("SSH watchdog manifest disappeared during apply")
                start = len(results)
                ssh_recovery.recover_watchdog(runner, current, results)
                for result in results[start:]:
                    if result.name == "restore SSH permissions" and result.status is Status.FAIL:
                        ssh_runtime.recovery_hint(result.detail)
            except Exception as exc:
                results.append(StepResult("SSH watchdog", Status.FAIL, str(exc)))
                ssh_runtime.recovery_hint(
                    "SSH recovery not verified; inspect the watchdog from the console"
                )

    return results


class _Inspection(TypedDict):
    dropin: str
    dropin_present: bool | None
    dropin_current: bool
    expected_port: int
    authorized_users: list[str] | None
    unlisted_key_holders: list[str] | None
    unverified_managed_keys: list[str] | None
    effective: dict[str, str]


def managed_port_from_dropin() -> int | None:
    """Return the validated port from the trusted managed SSH drop-in, or None."""
    try:
        snapshot = ssh_runtime.dropin_snapshot(require_trusted=True)
        if snapshot is None:
            return None
        managed_port, _ = ssh_config.parse_managed_dropin(
            snapshot, dropin=SSHD_DROPIN, error_cls=SshError
        )
        return managed_port
    except (OSError, SshError):
        return None


def effective_ports(runner: Runner | None) -> list[int] | None:
    """Resolve effective SSH ports from live listener evidence and trusted SSH drop-in.

    Combines attributed live SSH listener ports (from
    ``checks.verified_live_ssh_ports``) with the trusted managed drop-in port so
    migrations (e.g. 22 + 22345) cover all active and configured ports. Returns
    ``None`` when live listener attribution is unavailable, incomplete, or empty
    (never falling back to on-disk ``sshd -T``).
    """
    managed = managed_port_from_dropin()
    if runner is None or runner.dry_run:
        return [managed] if managed is not None else None
    live = checks.verified_live_ssh_ports(runner)
    if live is None:
        return None
    ports = set(live)
    if managed is not None:
        ports.add(managed)
    return sorted(ports) if ports else None


def inspect(runner: Runner, *, port: int | None = None) -> _Inspection:
    """Read-only state used by ``check``."""
    snapshot = None
    present: bool | None
    names: list[str] | None
    managed_port: int | None = None
    try:
        snapshot = ssh_runtime.dropin_snapshot(require_trusted=True)
        present = snapshot is not None
        if snapshot is None:
            names = []
        else:
            managed_port, raw_names = ssh_config.parse_managed_dropin(
                snapshot, dropin=SSHD_DROPIN, error_cls=SshError
            )
            names = list(dict.fromkeys(raw_names))
    except SshError:
        present, names = True, None
    except OSError:
        present, names = None, None  # An I/O error can hide the file itself.
    expected_port = port if port is not None else (managed_port or DEFAULT_PORT)
    unlisted = unverified = None
    # Unprivileged query reports the managed list without attempting a UID/GID switch.
    if names is not None and geteuid() == 0 and not runner.dry_run and mutations_allowed():
        key_holders = users_with_keys(runner)
        unlisted = [name for name in key_holders if name not in names]
        unverified = []
        for name in names:
            if name not in key_holders:
                try:
                    ssh_accounts.require_account_key(runner, name)
                except SshError:
                    unverified.append(name)
    effective = checks.sshd_effective_config(runner)
    return {
        "dropin": str(SSHD_DROPIN),
        "dropin_present": present,
        "dropin_current": bool(names)
        and snapshot == desired_conf(expected_port, names).encode("utf-8"),
        "expected_port": expected_port,
        "authorized_users": names,
        "unlisted_key_holders": unlisted,
        "unverified_managed_keys": unverified,
        "effective": {
            key: effective.get(key, "unavailable")
            for key in (
                "port",
                "permitrootlogin",
                "passwordauthentication",
                "kbdinteractiveauthentication",
                "permitemptypasswords",
                "authenticationmethods",
            )
        },
    }


class SshModule:
    name = "ssh"
    description = "Create admin user, authorized_keys, sshd drop-in on port 22345"
    implemented = True

    def apply(
        self,
        runner: Runner,
        *,
        command: str = "",
        user: str = "",
        key: str = "",
        sudo: bool = False,
        port: int = DEFAULT_PORT,
        allow_users: Sequence[str] = (),
        ssh_user: str | None = None,
    ) -> list[StepResult]:
        if command == "ssh-user":
            return apply_user(runner, user=user, key_file=key, sudo=sudo)
        if command == "ssh-hardening":
            return apply_hardening(runner, port=port, allow_users=allow_users, ssh_user=ssh_user)
        return [
            StepResult(
                "ssh",
                Status.FAIL,
                "choose 'lhm apply ssh-user NAME --key FILE' or 'lhm apply ssh-hardening'",
            )
        ]
