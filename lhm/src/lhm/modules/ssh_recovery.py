"""SSH watchdog manifest validation and transaction recovery."""

import base64
import re
from dataclasses import dataclass
from ipaddress import ip_address
from os import geteuid
from pathlib import Path
from time import monotonic

from lhm.core import checks, recovery_console, userkeys
from lhm.core.files import (
    locked_target,
)
from lhm.core.mutations import mutations_allowed
from lhm.core.report import Status, StepResult
from lhm.core.runner import CommandError, Runner
from lhm.modules import (
    ssh_auth,
    ssh_permissions,
    ssh_runtime,
    ssh_watchdog,
)
from lhm.modules.ssh_config import USER_RE, SshError


def _manifest_bytes(value: object) -> bytes:
    if not isinstance(value, str):
        raise SshError("invalid SSH watchdog byte encoding")
    try:
        raw = base64.b64decode(value, validate=True)
        raw.decode("utf-8")
    except ValueError:
        raise SshError("invalid SSH watchdog byte encoding") from None
    if base64.b64encode(raw).decode("ascii") != value:
        raise SshError("non-canonical SSH watchdog byte encoding")
    return raw


def backup_path(name: str) -> Path:
    if not re.fullmatch(rf"{re.escape(ssh_runtime.SSHD_DROPIN.name)}\.bak(?:\.[0-9]+)?", name):
        raise SshError("invalid SSH watchdog backup name")
    return ssh_runtime.SSHD_DROPIN.with_name(name)


@dataclass(frozen=True)
class _RecoveryState:
    snapshot: bytes | None
    candidate: bytes
    backup: Path | None
    unit: str
    service_state: str
    conversion: ssh_runtime.SocketConversion | None
    endpoints: set[checks.SshEndpoint]
    port: int
    accounts: list[userkeys.Account]
    connection: tuple[str, int, str, int] | None
    write_attempted: bool
    action: str
    fallback_attempted: bool
    permissions: ssh_permissions.Recovery | None
    permission_operations: tuple[ssh_permissions.Operation, ...]
    admin_key_digests: dict[str, str] | None


def recovery_state(data: dict[str, object]) -> _RecoveryState:
    def invalid() -> SshError:
        return SshError("invalid SSH watchdog recovery manifest")

    # Session freshness is only required for confirmation, never for rollback.
    optional = {
        "freshness",
        "fallback_attempted",
        "permissions",
        "permission_operations",
        "admin_key_digests",
    }
    if data.keys() - optional != {
        "snapshot",
        "candidate",
        "backup",
        "unit",
        "service_state",
        "socket",
        "socket_state",
        "endpoints",
        "port",
        "accounts",
        "connection",
        "write_attempted",
        "action",
    }:
        raise invalid()
    snapshot = None if data["snapshot"] is None else _manifest_bytes(data["snapshot"])
    candidate = _manifest_bytes(data["candidate"])
    permissions = (
        ssh_permissions.Recovery.parse(data["permissions"]) if "permissions" in data else None
    )
    permission_operations = (
        permissions.operations(data.get("permission_operations", [])) if permissions else ()
    )
    backup_name, write_attempted, action = data["backup"], data["write_attempted"], data["action"]
    unit, service_state = data["unit"], data["service_state"]
    socket, socket_state = data["socket"], data["socket_state"]
    port = data["port"]
    if (
        not candidate
        or (candidate == snapshot and (permissions is None or write_attempted))
        or ("permission_operations" in data and permissions is None)
        or (
            permissions is not None
            and write_attempted
            and tuple(op.index for op in permission_operations if op.after is not None)
            != permissions.changed_indices
        )
        or not isinstance(write_attempted, bool)
        or type(port) is not int
        or not 1 <= port <= 65535
        or not isinstance(unit, str)
        or unit not in ssh_runtime.SERVICE_UNITS
        or not isinstance(service_state, str)
        or service_state not in ssh_runtime.UNIT_STATES
        or (backup_name is not None) != (write_attempted and snapshot is not None)
    ):
        raise invalid()
    backup = None
    if backup_name is not None:
        if not isinstance(backup_name, str):
            raise invalid()
        backup = backup_path(backup_name)
    conversion = None
    actions = {"none", "reload"}
    if socket is not None:
        if (
            not isinstance(socket, str)
            or socket not in ssh_runtime.SOCKET_UNITS
            or not isinstance(socket_state, str)
            or socket_state not in ssh_runtime.UNIT_STATES
        ):
            raise invalid()
        conversion = ssh_runtime.SocketConversion(socket, unit, socket_state, service_state)
        if conversion.socket_enabled and service_state == "static":
            raise invalid()
        actions = {"none", "stop", "restart"}
        if conversion.socket_enabled:
            actions.add("disable")
        if conversion.service_target != service_state:
            actions.add("enable")
    elif socket_state is not None:
        raise invalid()
    fallback_attempted = data.get("fallback_attempted", False)
    if (
        not isinstance(action, str)
        or action not in actions
        or (action != "none" and not write_attempted)
        or not isinstance(fallback_attempted, bool)
        or (fallback_attempted and (conversion is None or action == "none"))
    ):
        raise invalid()
    endpoints: set[checks.SshEndpoint] = set()
    rows = data["endpoints"]
    if not isinstance(rows, list) or not rows:
        raise invalid()
    for row in rows:
        if not isinstance(row, list) or len(row) != 2:
            raise invalid()
        address, endpoint_port = row
        if (
            not isinstance(address, str)
            or "%" in address
            or (address != "*" and str(ip_address(address)) != address)
            or type(endpoint_port) is not int
            or not 1 <= endpoint_port <= 65535
            or (address, endpoint_port) in endpoints
        ):
            raise invalid()
        endpoints.add((address, endpoint_port))
    accounts: list[userkeys.Account] = []
    names: set[str] = set()
    rows = data["accounts"]
    if not isinstance(rows, list) or not rows:
        raise invalid()
    for row in rows:
        if not isinstance(row, list) or len(row) != 4:
            raise invalid()
        name, uid, gid, home = row
        if (
            not isinstance(name, str)
            or not USER_RE.fullmatch(name)
            or name in names
            or type(uid) is not int
            or type(gid) is not int
            or not isinstance(home, str)
            or str(Path(home)) != home
            or ".." in Path(home).parts
        ):
            raise invalid()
        accounts.append(userkeys.Account(name, uid, gid, Path(home)))
        names.add(name)
    raw_connection = data["connection"]
    digests = None
    if "admin_key_digests" in data:
        digests = data["admin_key_digests"]
        if (
            permissions is None
            or not isinstance(digests, dict)
            or digests.keys() != names
            or any(
                not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                for digest in digests.values()
            )
        ):
            raise invalid()
    if raw_connection is not None and not isinstance(raw_connection, str):
        raise invalid()
    connection = ssh_auth.parse_ssh_connection(raw_connection)
    if raw_connection is not None and connection is None:
        raise SshError("invalid SSH_CONNECTION in watchdog recovery manifest")
    return _RecoveryState(
        snapshot,
        candidate,
        backup,
        unit,
        service_state,
        conversion,
        endpoints,
        port,
        accounts,
        connection,
        write_attempted,
        action,
        fallback_attempted,
        permissions,
        permission_operations,
        digests,
    )


def verify_modes(
    runner: Runner, state: _RecoveryState, *, confirm: bool, manual: bool = False
) -> None:
    permissions = state.permissions
    operations = state.permission_operations
    if permissions is None:
        return
    if confirm and tuple(op.index for op in operations) != permissions.changed_indices:
        raise SshError("SSH permission hardening did not finish all planned changes")
    account = permissions.account
    if userkeys.lookup_account(runner, account.name, timeout=2) != account:
        raise SshError("SSH permission account identity changed; left untouched")
    with ssh_permissions.inspect(account) as plan:
        permissions.check(plan, operations, confirm=confirm, manual=manual)


def _recover_modes(
    runner: Runner,
    pending: ssh_watchdog.Pending,
    state: _RecoveryState,
    results: list[StepResult],
    *,
    manual: bool,
) -> int:
    permissions = state.permissions
    if permissions is None or not state.permission_operations:
        return 0
    try:
        verify_modes(runner, state, confirm=False, manual=manual)
    except (OSError, ValueError, userkeys.UserKeysError) as exc:
        error = exc.__cause__ if isinstance(exc, userkeys.UserKeysError) else exc
        if isinstance(error, Exception) and ssh_permissions.retryable(error):
            results.append(StepResult("restore SSH permissions", Status.FAIL, str(exc)))
            return ssh_runtime.RETRY
        _report_manual_modes(pending, state, results, str(exc))
        return 1
    results.append(StepResult("restore SSH permissions", Status.OK, "original modes verified"))
    return 0


def _report_manual_modes(
    pending: ssh_watchdog.Pending,
    state: _RecoveryState,
    results: list[StepResult],
    reason: str,
) -> None:
    if state.permissions is None or not state.permission_operations:
        return
    recovery = state.permissions.console_plan(state.permission_operations)
    detail = (
        f"{reason}; no automatic chmod. From an independent console, stop other key writers, "
        "verify each recorded inode/owner and its safe contents before restoring its "
        f"reviewed old mode (do not chmod a replacement): {recovery}. "
        "Leave /run/lhm-ssh-rollback/pending.json intact; "
        f"{_watchdog_recovery_instructions(pending.id)}"
    )
    results.append(StepResult("restore SSH permissions", Status.FAIL, detail))


def recover_watchdog(
    runner: Runner,
    pending: ssh_watchdog.Pending,
    results: list[StepResult],
    *,
    manual_permissions: bool = False,
) -> int:
    state = recovery_state(pending.data)
    if pending.phase == "prepared":
        _require_inert_prepared(state)
    else:
        pending = ssh_watchdog.update(pending, phase="failed")

    if not state.write_attempted:
        if state.permission_operations:
            try:
                ssh_runtime.require_original_dropin(state.snapshot)
            except (OSError, SshError) as exc:
                _report_manual_modes(pending, state, results, str(exc))
                return ssh_runtime.RETRY if ssh_runtime.retryable_recovery_error(exc) else 1
            modes_status = _recover_modes(
                runner, pending, state, results, manual=manual_permissions
            )
            if modes_status:
                return modes_status
            ssh_watchdog.finish_rollback(runner, pending)
        else:
            # No changes to restore, and no awaiting transaction can take this path.
            ssh_runtime.dropin_snapshot(require_trusted=True)
            ssh_watchdog.clear(runner, pending)
        return 0

    def record_fallback() -> None:
        nonlocal pending
        if not pending.data.get("fallback_attempted"):
            pending = ssh_watchdog.update(pending, fallback_attempted=True)

    disk_status = 0
    try:
        results.append(ssh_runtime.rollback_dropin(state.snapshot, state.candidate, state.backup))
    except (Exception, KeyboardInterrupt) as exc:
        detail = str(exc) or type(exc).__name__
        results.append(StepResult("restore ssh drop-in", Status.FAIL, detail))
        ssh_runtime.recovery_hint(
            f"verify {ssh_runtime.SSHD_DROPIN} from the local console: {detail}"
        )
        if isinstance(exc, KeyboardInterrupt):
            raise
        if not ssh_runtime.retryable_recovery_error(exc):
            _report_manual_modes(pending, state, results, "SSH drop-in recovery unverified")
            return 1
        disk_status = ssh_runtime.RETRY

    disk_restored = disk_status == 0
    conversion = state.conversion
    if conversion is not None:
        runtime_status = ssh_runtime.recover_socket(
            runner,
            conversion,
            state.endpoints,
            results,
            snapshot=state.snapshot,
            candidate=state.candidate,
            restart_attempted=state.action == "restart",
            socket_disable_attempted=state.action in {"disable", "enable", "restart"}
            and conversion.socket_enabled,
            service_enable_attempted=state.action in {"enable", "restart"}
            and conversion.service_target != conversion.service_state,
            disk_restored=disk_restored,
            preactivation=state.action == "none",
            fallback_attempted=state.fallback_attempted,
            record_fallback=record_fallback,
        )
    else:
        runtime_status = ssh_runtime.recover_service(
            runner,
            state.unit,
            state.service_state,
            state.endpoints,
            results,
            snapshot=state.snapshot,
            disk_restored=disk_restored,
        )
    if runtime_status or disk_status:
        _report_manual_modes(pending, state, results, "SSH recovery unverified")
        return 1 if runtime_status == 1 else ssh_runtime.RETRY
    ssh_runtime.require_original_dropin(state.snapshot)
    modes_status = _recover_modes(runner, pending, state, results, manual=manual_permissions)
    if modes_status:
        return modes_status
    ssh_watchdog.finish_rollback(runner, pending)
    return 0


def expire_watchdog(txid: str) -> int:
    """Resolve an expired transaction from the independently scheduled systemd service."""
    results: list[StepResult] = []
    try:
        with locked_target(ssh_runtime.SSHD_DROPIN):
            pending = ssh_watchdog.current()
            if pending is None or pending.id != txid or pending.phase == "confirmed":
                return 0
            if pending.phase not in {"prepared", "armed", "awaiting-confirm", "failed"}:
                raise SshError("unknown SSH watchdog phase")
            if monotonic() < pending.deadline:
                return ssh_runtime.RETRY
            runner = Runner()
            if (
                pending.phase == "failed"
                and ssh_watchdog.finish_recorded_outcome(runner, pending) is not None
            ):
                return 0
            status = recover_watchdog(runner, pending, results)
    except BlockingIOError:
        return ssh_runtime.RETRY
    except (CommandError, OSError, ValueError, userkeys.UserKeysError) as exc:
        ssh_runtime.recovery_hint(f"SSH watchdog recovery failed: {exc}")
        return ssh_runtime.RETRY if ssh_runtime.retryable_recovery_error(exc) else 1
    for result in results:
        ssh_runtime.recovery_hint(f"{result.name}: {result.status} {result.detail}")
    return status


def _watchdog_recovery_instructions(txid: str) -> str:
    return (
        f"from the local console, check `journalctl -u lhm-ssh-rollback-{txid}.service` "
        "(if no worker journal is available, check the original apply output/stderr) "
        f"and resolve any blockers before running `lhm apply ssh-hardening recover {txid}` as root"
    )


def failed_watchdog_detail(txid: str) -> str:
    return (
        f"SSH watchdog transaction {txid} failed or was interrupted; recovery is required: "
        f"{_watchdog_recovery_instructions(txid)}"
    )


def recover_failed_watchdog(runner: Runner, txid: str) -> list[StepResult]:
    """Resolve a matching failed or interrupted transaction under the shared lock."""
    step = "recover SSH watchdog"
    if not re.fullmatch(r"[0-9a-f]{32}", txid):
        return [StepResult(step, Status.FAIL, "invalid SSH watchdog transaction ID")]
    if runner.dry_run or not mutations_allowed():
        return [StepResult(step, Status.FAIL, "SSH watchdog recovery is not allowed in dry-run")]
    if geteuid() != 0:
        return [StepResult(step, Status.FAIL, "apply ssh-hardening recover requires root")]

    results: list[StepResult] = []
    try:
        with locked_target(ssh_runtime.SSHD_DROPIN):
            pending = ssh_watchdog.current()
            if pending is None or pending.id != txid or pending.phase != "failed":
                detail = "no matching failed SSH watchdog transaction"
                return [StepResult(step, Status.FAIL, detail)]
            permission_recovery = bool(recovery_state(pending.data).permission_operations)
            if permission_recovery and not recovery_console.is_local_recovery_console():
                raise SshError("SSH permission recovery requires a verified Linux console")
            outcome = ssh_watchdog.finish_recorded_outcome(runner, pending)
            if outcome is not None:
                action = "existing confirmation" if outcome == "confirmed" else "verified rollback"
                return [StepResult(step, Status.CHANGED, f"finalized {action} {txid}")]
            status = recover_watchdog(
                runner, pending, results, manual_permissions=permission_recovery
            )
    except BlockingIOError:
        detail = "SSH watchdog recovery is busy (managed target is locked)"
    except (
        SshError,
        ssh_watchdog.WatchdogError,
        CommandError,
        OSError,
        userkeys.UserKeysError,
    ) as exc:
        detail = str(exc)
    except ValueError:
        # A parser exception can include untrusted manifest values.
        detail = "invalid SSH watchdog recovery state"
    else:
        if status == 0:
            results.append(StepResult(step, Status.CHANGED, f"recovered {txid}"))
            return results
        detail = (
            "SSH watchdog recovery deferred"
            if status == ssh_runtime.RETRY
            else "SSH watchdog recovery failed"
        )
    detail = f"{detail}; {_watchdog_recovery_instructions(txid)}"
    results.append(StepResult(step, Status.FAIL, detail))
    return results


def _require_inert_prepared(state: _RecoveryState) -> None:
    if state.write_attempted or state.permission_operations:
        raise SshError("prepared SSH watchdog unexpectedly recorded an attempted write")


def require_no_watchdog(
    runner: Runner, *, clear_prepared: bool = False, reject_prepared: bool = False
) -> None:
    pending = ssh_watchdog.current()
    if pending is None:
        return
    if pending.phase == "failed":
        raise SshError(failed_watchdog_detail(pending.id))
    if pending.phase == "prepared" and not reject_prepared:
        # The lock excludes a live arming operation. A crashed arm may never
        # have scheduled a timer, and cannot have made any SSH changes yet.
        _require_inert_prepared(recovery_state(pending.data))
        if clear_prepared:
            ssh_watchdog.clear(runner, pending)
        return
    raise SshError(f"SSH watchdog transaction {pending.id} is still pending ({pending.phase})")
