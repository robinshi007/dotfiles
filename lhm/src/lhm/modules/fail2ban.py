"""fail2ban module: install, jail.d drop-in for sshd/caddy, enable and verify.

lhm writes a ``jail.d/99-lhm.local`` drop-in, never ``/etc/fail2ban/jail.local``.
"""

import secrets
from pathlib import Path
from typing import TypedDict

from lhm.core import caddy_files
from lhm.core.confirm import confirm_once
from lhm.core.distro import AptBackend, DistroError
from lhm.core.files import locked_target
from lhm.core.report import Status, StepResult
from lhm.core.runner import CommandError, Runner
from lhm.modules import fail2ban_client as client
from lhm.modules import fail2ban_policy as policy
from lhm.modules import fail2ban_recovery as recovery
from lhm.modules import firewall
from lhm.modules import ssh as ssh_module
from lhm.modules.fail2ban_client import jail_increment_active as jail_increment_active
from lhm.modules.fail2ban_client import jail_setting as jail_setting
from lhm.modules.fail2ban_policy import (
    ACCESS_FILTER_HEADER,
    CADDY_MAXRETRY,
    CADDY_PORTS,
    CADDY_UNIT,
    JAIL_HEADER,
    LEGACY_FILTER_HEADER,
    SSH_PORT,
    SSHD_BANTIME,
    SSHD_FINDTIME,
    SSHD_MAXRETRY,
    CaddyMode,
    DirectAccess,
    JailError,
    JailFiles,
    desired_conf,
)

PACKAGES = ("fail2ban", "nftables")  # nftables is only a Recommends of fail2ban
JAIL_DROPIN = Path("/etc/fail2ban/jail.d/99-lhm.local")
CADDY_FILTER = Path("/etc/fail2ban/filter.d/caddy-lhm.conf")
CADDY_ACCESS_FILTER = Path("/etc/fail2ban/filter.d/caddy-lhm-access.conf")
DBFILE = Path("/var/lib/fail2ban/fail2ban.sqlite3")

# Never written by lhm: it holds the host's own custom jails. Guards any future
# code path that might target it (the drop-in overrides it by load order).
LEGACY_JAIL_LOCAL = Path("/etc/fail2ban/jail.local")


def stop_managed_caddy_access(runner: Runner, *, revoke: bool = False) -> bool:
    """Stop the file jail while the Caddy caller holds its outer transaction lock."""
    files = JailFiles(JAIL_DROPIN, LEGACY_JAIL_LOCAL)
    current = policy.managed_text(JAIL_DROPIN, JAIL_HEADER) or ""
    mode, _ = recovery.configured_caddy(current)
    if mode != "file" and not recovery.pending_access_cleanup(current):
        return False
    with locked_target(JAIL_DROPIN.parents[1]), locked_target(firewall.UFW_LOCK_TARGET):
        current = policy.managed_text(JAIL_DROPIN, JAIL_HEADER) or ""
        mode, jail = recovery.configured_caddy(current)
        if pending := recovery.pending_access_cleanup(current):
            recovery.revoke_access_jail(files, runner, current, pending)
            return True
        if mode != "file" or jail is None:
            return False
        if not revoke:
            return recovery.stop_access_jail(files, runner, jail)
        recovery.revoke_access_jail(files, runner, current, jail)
        return True


def _apply_revoke(
    files: JailFiles, runner: Runner, current: str, jail: str | None
) -> list[StepResult]:
    name = "revoke direct Caddy policy"
    if jail is None:
        return [StepResult(name, Status.SKIPPED, "no managed Caddy file jail")]
    plan = [f"Plan: remove {jail} from {JAIL_DROPIN} and verify firewall cleanup; SSH unchanged"]
    if runner.dry_run:
        print(plan[0])
        return [StepResult(name, Status.PLANNED)]
    if not confirm_once(plan):
        return [StepResult(name, Status.ABORTED, "aborted; no changes made")]
    recovery.revoke_access_jail(files, runner, current, jail)
    return [StepResult(name, Status.CHANGED)]


def _check_caddy_precedence(
    files: JailFiles, mode: CaddyMode, filter_path: Path, content: str
) -> None:
    if mode not in {"file", "journald"}:
        return
    if external := files.external_caddy_jail():
        raise JailError(f"Caddy jail precedence changed: {external}")
    override = filter_path.with_suffix(".local")
    if override.exists() or override.is_symlink():
        raise JailError(f"Caddy filter override appeared: {override}")
    header = ACCESS_FILTER_HEADER if mode == "file" else LEGACY_FILTER_HEADER
    if policy.managed_text(filter_path, header) != content:
        raise JailError(f"Caddy filter changed: {filter_path}")


def _select_caddy(
    files: JailFiles, *, legacy: bool, current: CaddyMode, direct: DirectAccess | None
) -> tuple[CaddyMode, str]:
    external = files.external_caddy_jail()
    if external is not None:
        return "unmanaged", f"preserving unmanaged Caddy jail in {external}"
    if direct is not None:
        mode: CaddyMode = "file"
    elif legacy or current == "journald":
        mode = "journald"
    else:
        return "off", "no validated direct-client Caddy access log; no automatic bans"
    path, header = (
        (CADDY_FILTER, LEGACY_FILTER_HEADER)
        if mode == "journald"
        else (CADDY_ACCESS_FILTER, ACCESS_FILTER_HEADER)
    )
    override = path.with_suffix(".local")
    if override.exists() or override.is_symlink():
        return "unmanaged", f"preserving unmanaged Caddy filter override {override}"
    try:
        policy.managed_text(path, header)
    except JailError as exc:
        return "unmanaged", str(exc)
    return mode, ""


def apply_fail2ban(
    runner: Runner,
    *,
    bantime: str = SSHD_BANTIME,
    findtime: str = SSHD_FINDTIME,
    maxretry: str = SSHD_MAXRETRY,
    caddy: bool = False,
    caddy_maxretry: str = CADDY_MAXRETRY,
    caddy_direct: bool = False,
    caddy_protected_paths: tuple[str, ...] = (),
    caddy_revoke_direct: bool = False,
) -> list[StepResult]:
    def apply() -> list[StepResult]:
        return _apply_fail2ban_locked(
            runner,
            bantime=bantime,
            findtime=findtime,
            maxretry=maxretry,
            caddy=caddy,
            caddy_maxretry=caddy_maxretry,
            caddy_direct=caddy_direct,
            caddy_protected_paths=caddy_protected_paths,
            caddy_revoke_direct=caddy_revoke_direct,
        )

    if runner.dry_run:
        return apply()
    try:
        with (
            locked_target(caddy_files.CADDYFILE.parent),
            locked_target(JAIL_DROPIN.parents[1]),
            locked_target(firewall.UFW_LOCK_TARGET),
        ):
            return apply()
    except (CommandError, OSError, ValueError, KeyboardInterrupt) as exc:
        return [StepResult("fail2ban", Status.FAIL, str(exc))]


def _apply_fail2ban_locked(
    runner: Runner,
    *,
    bantime: str,
    findtime: str,
    maxretry: str,
    caddy: bool,
    caddy_maxretry: str,
    caddy_direct: bool,
    caddy_protected_paths: tuple[str, ...],
    caddy_revoke_direct: bool,
) -> list[StepResult]:
    files = JailFiles(JAIL_DROPIN, LEGACY_JAIL_LOCAL)
    try:
        # Validate inputs before the Caddy readiness probe.
        policy.time_value("bantime", bantime)
        policy.time_value("findtime", findtime)
        policy.retry_value("maxretry", maxretry)
        policy.retry_value("caddy_maxretry", caddy_maxretry)
        if caddy_direct != bool(caddy_protected_paths) or (caddy and caddy_direct):
            raise JailError(
                "--caddy-direct requires --caddy-protected-path and cannot be used with --caddy"
            )
        if caddy_revoke_direct and (caddy or caddy_direct):
            raise JailError("--caddy-revoke-direct cannot be used with either Caddy mode")
        if caddy_direct:
            policy.protected_path_pattern(caddy_protected_paths)
        current = policy.managed_text(JAIL_DROPIN, JAIL_HEADER)
        current_mode, previous_jail = recovery.configured_caddy(current or "")
        pending = recovery.pending_access_cleanup(current or "")
        if caddy_revoke_direct or pending is not None:
            # A pending cleanup must finish before another policy may be installed.
            revoke_jail = pending or (previous_jail if current_mode == "file" else None)
            cleaned = _apply_revoke(files, runner, current or "", revoke_jail)
            if not caddy_revoke_direct and cleaned[-1].status is not Status.ABORTED:
                cleaned.append(
                    StepResult(
                        "apply fail2ban settings",
                        Status.FAIL,
                        "settings not applied; rerun the original request after cleanup",
                    )
                )
            return cleaned
        if not runner.dry_run:
            firewall.require_no_docker_policy()
        previous_direct = (
            policy.read_direct_access(current or "") if current_mode == "file" else None
        )
        if previous_direct is not None and previous_direct.jail != previous_jail:
            previous_direct = None
        direct = None
        if not caddy and (caddy_direct or previous_direct is not None):
            if runner.dry_run:
                digest = previous_direct.digest if previous_direct else "0" * 64
            else:
                digest = policy.caddy_runtime_digest(runner)
            if digest is not None:
                if caddy_direct:
                    generation = "0" * 32 if runner.dry_run else secrets.token_hex(16)
                    direct = DirectAccess(digest, caddy_protected_paths, generation)
                elif previous_direct is not None and previous_direct.digest == digest:
                    direct = previous_direct
        caddy_mode, caddy_notice = _select_caddy(
            files, legacy=caddy, current=current_mode, direct=direct
        )
        direct_refused = caddy_direct and caddy_mode != "file"
        if direct_refused and caddy_mode in {"off", "journald"}:
            caddy_notice = f"could not verify active managed Caddy and {policy.CADDY_ACCESS_LOG}"
        if direct_refused and current_mode != "file":
            return [StepResult("caddy direct attestation", Status.FAIL, caddy_notice)]
        stale_direct = current_mode == "file" and (
            caddy_mode != "file" or previous_direct != direct
        )
        if stale_direct and caddy_mode == "off":
            caddy_notice = "Caddy direct attestation expired or configuration changed; disabling"
        detected_ssh_ports = ssh_module.effective_ports(runner)
        ssh_port_unconfirmed = not detected_ssh_ports
        if ssh_port_unconfirmed:
            if not runner.dry_run:
                return [
                    StepResult(
                        "fail2ban",
                        Status.FAIL,
                        "cannot confirm effective SSH port(s) from sshd/socket/ss; "
                        "preserving existing fail2ban configuration",
                    )
                ]
            existing_ports = policy.configured_sshd_ports(current)
            ssh_port_spec = (
                ",".join(str(p) for p in existing_ports)
                if existing_ports
                else str(ssh_module.managed_port_from_dropin() or SSH_PORT)
            )
        else:
            ssh_port_spec = ",".join(str(p) for p in detected_ssh_ports)
        desired = desired_conf(
            bantime=bantime,
            findtime=findtime,
            maxretry=maxretry,
            ssh_port=ssh_port_spec,
            caddy_maxretry=caddy_maxretry,
            caddy_mode=caddy_mode,
            direct=direct,
        )
        file_mode = caddy_mode == "file"
        use_caddy = caddy_mode in {"journald", "file"}
        caddy_jail = direct.jail if file_mode and direct else ("caddy" if use_caddy else None)
        filter_path = CADDY_ACCESS_FILTER if file_mode else CADDY_FILTER
        protected_paths = direct.protected_paths if file_mode and direct else ()
        caddy_filter = (
            policy.desired_caddy_filter(protected_paths=protected_paths) if use_caddy else ""
        )
    except (OSError, ValueError) as exc:
        return [StepResult("fail2ban", Status.FAIL, str(exc))]

    backend = AptBackend(runner)
    installed = [p for p in PACKAGES if not runner.dry_run and backend.pkg_installed(p)]
    missing = [p for p in PACKAGES if p not in installed]
    first_install = "fail2ban" in missing
    jail_needed = current != desired
    previous_filter = policy.read(filter_path) if use_caddy else None
    filter_needed = use_caddy and previous_filter != caddy_filter
    # Dry-run executes nothing (not even read-only probes), so the activation
    # branch and the caddy unit check are only known at apply time.
    was_active: bool | None = None if runner.dry_run else client.service_active(runner)
    original_active = bool(was_active)
    access_missing = bool(
        was_active
        and file_mode
        and caddy_jail
        and not jail_needed
        and not client.jail_live(runner, caddy_jail)
    )
    unit_present = (
        client.caddy_unit_present(runner)
        if caddy_mode == "journald" and not runner.dry_run
        else None
    )

    plan = ["Plan (fail2ban):"]
    if missing:
        plan.append(f"  - install {' '.join(missing)}")
        if first_install:
            plan.append("  - on failure restore service state; installed packages may remain")
    else:
        plan.append(f"  - {' '.join(PACKAGES)} already installed")
    plan.append(
        f"  - write {JAIL_DROPIN} (sshd jail: port {ssh_port_spec}, mode aggressive, "
        f"maxretry {maxretry}, findtime {findtime}, bantime {bantime}, "
        f"bantime.increment 2^n factor 3 maxtime 4w)"
        if jail_needed
        else f"  - {JAIL_DROPIN} already current (skip)"
    )
    if ssh_port_unconfirmed:
        plan.append(
            f"  - WARNING: effective SSH port unconfirmed in dry-run "
            f"(previewing port {ssh_port_spec}; apply requires confirmed SSH ports)"
        )
    if use_caddy:
        plan.append(
            f"  - write {filter_path} (caddy jail: port {CADDY_PORTS}, "
            f"maxretry {caddy_maxretry}, findtime 10m, bantime 1h)"
            if filter_needed
            else f"  - {filter_path} already current (skip)"
        )
        if file_mode:
            plan.append(
                f"  - caddy jail enabled in the drop-in (JSON file {policy.CADDY_ACCESS_LOG})"
            )
            plan.append(f"  - only 401 responses on attested paths: {', '.join(protected_paths)}")
            plan.append(
                "  - includes ASCII case variants, single percent-encoding, optional trailing "
                "slash and repeated slashes with '.' segments (up to 32 slashes per separator)"
            )
        else:
            plan.append(f"  - caddy jail enabled in the drop-in (journald unit {CADDY_UNIT})")
            plan.append("  - WARNING: legacy journald jail retains its broader status-code policy")
        if caddy_mode == "journald" and unit_present is False:
            plan.append(
                f"  - WARNING: {CADDY_UNIT} does not exist; fail2ban will fail to start "
                "until Caddy is installed (install caddy, then re-run)"
            )
        elif caddy_mode == "journald" and unit_present is None:
            plan.append(f"  - WARNING: cannot confirm {CADDY_UNIT} in dry-run")
    else:
        plan.append(f"  - {caddy_notice}")
    if runner.dry_run:
        plan.append("  - Caddy runtime and direct eligibility are checked only on apply")
    if was_active is None:
        plan.append(
            "  - reload --restart fail2ban if active (a plain reload leaves the jail "
            "with no action, see _activate), else enable --now"
        )
    elif was_active:
        plan.append(
            "  - fail2ban-client reload --restart (restarts the jails so actionstart "
            "runs; the server and its bans stay up)"
        )
    else:
        plan.append("  - systemctl enable --now fail2ban")
    plan.append(
        f"  - note: a legacy {LEGACY_JAIL_LOCAL} is preserved untouched; "
        "jail.d/*.local wins over it"
    )
    plan.append("  - risk: check your own IP is not banned before closing the session")

    if runner.dry_run:
        for line in plan:
            print(line)
        results: list[StepResult] = []
        if missing:
            backend.install(missing)
            results.append(StepResult(f"install {' '.join(missing)}", Status.PLANNED))
        else:
            results.append(StepResult(f"install {' '.join(PACKAGES)}", Status.SKIPPED, "installed"))
        results.append(
            StepResult(
                f"write {JAIL_DROPIN}",
                Status.PLANNED if jail_needed else Status.SKIPPED,
                "" if jail_needed else "already current",
            )
        )
        if use_caddy:
            results.append(
                StepResult(
                    f"write {filter_path}",
                    Status.PLANNED if filter_needed else Status.SKIPPED,
                    "" if filter_needed else "already current",
                )
            )
        runner.run(["systemctl", "enable", "--now", "fail2ban"])
        results.append(StepResult("enable --now fail2ban", Status.PLANNED))
        return results

    if not jail_needed and not filter_needed and not missing and was_active and not access_missing:
        if file_mode and direct and current is not None:
            try:
                client.verify_access_policy(runner, direct)
            except JailError as exc:
                recovery.revoke_access_jail(files, runner, current, direct.jail)
                return [StepResult("revoke mismatched Caddy policy", Status.FAIL, str(exc))]
        results = [
            StepResult(f"install {' '.join(PACKAGES)}", Status.SKIPPED, "installed"),
            StepResult(f"write {JAIL_DROPIN}", Status.SKIPPED, "already current"),
        ]
        if use_caddy:
            results.append(StepResult(f"write {filter_path}", Status.SKIPPED, "already current"))
        results.append(StepResult("reload --restart fail2ban", Status.SKIPPED, "already active"))
        results.extend(
            client.verify(
                runner,
                caddy_mode=caddy_mode,
                caddy_notice=caddy_notice,
                caddy_jail=caddy_jail,
                bantime=bantime,
                expected_ssh_ports=detected_ssh_ports,
            )
        )
        return results

    if not confirm_once(plan):
        return [StepResult("fail2ban", Status.ABORTED, "aborted; no changes made")]

    results = []
    backups: dict[Path, Path | None] = {}
    transactional = first_install or file_mode or current_mode == "file"
    attempted = False
    install_attempted = False
    before_enable = None
    prior_jail = previous_jail
    revoked_prior = None
    try:
        firewall.require_no_lhm_chains(runner)
        if (
            policy.managed_text(JAIL_DROPIN, JAIL_HEADER) != current
            or (use_caddy and policy.read(filter_path) != previous_filter)
            or (use_caddy and files.external_caddy_jail() is not None)
            or client.service_active(runner) != was_active
        ):
            raise JailError("fail2ban inputs changed during confirmation; re-run to recompute")
        if transactional:
            before_enable = client.service_enable_state(runner)
        if stale_direct and current is not None and previous_jail is not None:
            recovery.revoke_access_jail(files, runner, current, previous_jail)
            current = recovery.without_access_jail(current, previous_jail)
            prior_jail = None
            jail_needed = current != desired
            results.append(StepResult("revoke outdated Caddy jail", Status.CHANGED))
        if missing:
            install_attempted = first_install
            backend.install(missing)
            results.append(StepResult(f"install {' '.join(missing)}", Status.CHANGED))
            was_active = client.service_active(runner)
        else:
            results.append(StepResult(f"install {' '.join(PACKAGES)}", Status.SKIPPED, "installed"))
        if file_mode and direct and policy.caddy_runtime_digest(runner) != direct.digest:
            if current is not None and prior_jail is not None and current_mode == "file":
                recovery.revoke_access_jail(files, runner, current, prior_jail)
            raise JailError("Caddy direct-client eligibility changed; re-run to recompute the plan")
        if use_caddy:
            outcome = files.write_managed(
                filter_path, caddy_filter, backups=backups if transactional else None
            )
            results.append(
                StepResult(
                    f"write {filter_path}",
                    Status.CHANGED if outcome == "written" else Status.SKIPPED,
                )
            )
        if jail_needed:
            outcome = files.write_managed(
                JAIL_DROPIN, desired, backups=backups if transactional else None
            )
            results.append(
                StepResult(
                    f"write {JAIL_DROPIN}",
                    Status.CHANGED if outcome == "written" else Status.SKIPPED,
                )
            )
        else:
            results.append(StepResult(f"write {JAIL_DROPIN}", Status.SKIPPED, "already current"))
        if transactional:
            _check_caddy_precedence(files, caddy_mode, filter_path, caddy_filter)
            runner.run(["fail2ban-client", "-t"])
        else:
            test_result = runner.run(["fail2ban-client", "-t"], check=False)
            if not test_result.ok and not client.client_missing(test_result):
                raise CommandError(test_result)
        _check_caddy_precedence(files, caddy_mode, filter_path, caddy_filter)
        attempted = True
        name, status = client.activate(runner, was_active=bool(was_active))
        results.append(StepResult(name, status))
        if file_mode and direct:
            try:
                client.verify_access_policy(runner, direct)
            except JailError:
                if prior_jail == direct.jail:
                    revoked_prior = prior_jail
                    prior_jail = None
                raise
        verification = client.verify(
            runner,
            caddy_mode=caddy_mode,
            caddy_notice=caddy_notice,
            caddy_jail=caddy_jail,
            bantime=bantime,
            expected_ssh_ports=detected_ssh_ports,
        )
        results.extend(verification)
        if transactional and (
            any(result.status is Status.FAIL for result in verification)
            or not verification
            or verification[0].status is not Status.OK
        ):
            raise JailError("running fail2ban configuration failed verification")
        if file_mode and direct and policy.caddy_runtime_digest(runner) != direct.digest:
            if prior_jail is not None and prior_jail == caddy_jail:
                # This policy is no longer attested even if it was active before.
                revoked_prior = prior_jail
                prior_jail = None
            raise JailError("Caddy direct-client eligibility changed during activation")
        if direct_refused and first_install:
            raise JailError(caddy_notice)
        backups.clear()
    except (CommandError, OSError, ValueError, KeyboardInterrupt) as exc:
        if transactional and (backups or attempted):
            try:
                recovery.restore_access_transaction(
                    files,
                    runner,
                    backups,
                    attempted=attempted,
                    was_active=original_active,
                    prior_jail=prior_jail,
                    new_jail=caddy_jail if file_mode else None,
                    revoked_prior=revoked_prior,
                    prior_text=current,
                )
            except (CommandError, OSError, ValueError) as error:
                results.append(
                    StepResult("reconcile previous fail2ban state", Status.FAIL, str(error))
                )
        if install_attempted:
            try:
                client.restore_service_activity(runner, original_active)
            except (CommandError, OSError, ValueError) as error:
                results.append(
                    StepResult("restore fail2ban running state", Status.FAIL, str(error))
                )
        if (attempted or install_attempted) and before_enable is not None:
            try:
                client.restore_service_enable(runner, before_enable)
            except (CommandError, OSError, ValueError) as error:
                results.append(
                    StepResult("restore fail2ban boot enable state", Status.FAIL, str(error))
                )
        detail = str(exc) or "interrupted"
        if install_attempted:
            detail += "; installed packages may remain"
        results.append(StepResult("fail2ban", Status.FAIL, detail))
        return results

    if direct_refused:
        results.append(StepResult("caddy direct attestation", Status.FAIL, caddy_notice))
    return results


class _Inspection(TypedDict):
    package: str
    nftables_dependency: str
    installed: bool | None
    active: bool | None
    jail_dropin: str
    jail_current: bool | None
    jail_dropin_error: str | None
    ssh_ports: list[int] | None
    sshd_jail_ports: list[int] | None
    sshd_action_ports: list[int] | None
    sshd_nft_state: client.NftRuleState | None
    sshd_nft_ports: list[int] | None
    sshd_nft_detail: str | None
    sshd_currently_banned: int | None
    caddy_filter: str
    caddy_filter_present: bool | None
    caddy_enabled: bool | None
    caddy_mode: str
    caddy_jail: str | None
    caddy_jail_live: bool | None
    legacy_jail_local: str
    legacy_jail_local_present: bool | None
    dbfile: str
    dbfile_present: bool | None


def inspect(runner: Runner, *, probe_package: bool = True) -> _Inspection:
    try:
        installed = AptBackend(runner).pkg_installed("fail2ban") if probe_package else None
    except DistroError:
        installed = None
    try:
        active = client.service_active(runner)
    except JailError:
        active = None
    files = JailFiles(JAIL_DROPIN, LEGACY_JAIL_LOCAL)
    current, jail_error = policy.read_state(JAIL_DROPIN)
    detected_ssh_ports = ssh_module.effective_ports(runner)
    sshd_jail_ports = policy.configured_sshd_ports(current)
    if detected_ssh_ports:
        ssh_port_spec = ",".join(str(p) for p in detected_ssh_ports)
    elif sshd_jail_ports:
        ssh_port_spec = ",".join(str(p) for p in sshd_jail_ports)
    else:
        ssh_port_spec = str(ssh_module.managed_port_from_dropin() or SSH_PORT)
    if active:
        ban_state = client.jail_ban_state(runner, "sshd")
        currently_banned = ban_state.currently_banned if ban_state is not None else None
        probe = client.probe_sshd_action(runner, ban_state=ban_state)
        action_ports = probe.daemon_ports
        nft_state: client.NftRuleState | None = probe.nft_state
        nft_ports = probe.nft_ports
        nft_detail = probe.nft_detail
    else:
        currently_banned = None
        action_ports = None
        nft_state = None
        nft_ports = None
        nft_detail = None
    caddy_mode, caddy_jail = recovery.configured_caddy(current or "")
    try:
        caddy_live = client.jail_live(runner, caddy_jail) if caddy_jail is not None else None
    except JailError:
        caddy_live = None
    direct = policy.read_direct_access(current or "") if caddy_mode == "file" else None
    caddy_enabled = (
        caddy_mode != "off"
        if current and ("\n[caddy]\n" in current or caddy_mode == "file")
        else None
    )
    filter_path = CADDY_ACCESS_FILTER if caddy_mode == "file" else CADDY_FILTER
    expected_mode: CaddyMode = caddy_mode if caddy_enabled is not None else "unmanaged"
    reported_mode = caddy_mode
    if current is not None and caddy_enabled is None:
        try:
            if files.external_caddy_jail() is not None:
                reported_mode = "unmanaged"
        except OSError:
            pass
    dbfile, dbfile_present = client.dbfile_path(runner, DBFILE)
    jail_current: bool | None
    if jail_error is not None:
        jail_current = None
    elif expected_mode == "file" and direct is None:
        jail_current = False
    else:
        jail_current = current == desired_conf(
            ssh_port=ssh_port_spec, caddy_mode=expected_mode, direct=direct
        )
    return {
        "package": "fail2ban",
        "nftables_dependency": "explicitly installed by lhm",
        "installed": installed,
        "active": active,
        "jail_dropin": str(JAIL_DROPIN),
        "jail_current": jail_current,
        "jail_dropin_error": jail_error,
        "ssh_ports": detected_ssh_ports,
        "sshd_jail_ports": sshd_jail_ports,
        "sshd_action_ports": sorted(action_ports) if action_ports is not None else None,
        "sshd_nft_state": nft_state,
        "sshd_nft_ports": sorted(nft_ports) if nft_ports is not None else None,
        "sshd_nft_detail": nft_detail,
        "sshd_currently_banned": currently_banned,
        "caddy_filter": str(filter_path),
        "caddy_filter_present": client.query_presence(filter_path, regular=True),
        "caddy_enabled": caddy_enabled,
        "caddy_mode": reported_mode,
        "caddy_jail": caddy_jail,
        "caddy_jail_live": caddy_live,
        "legacy_jail_local": str(LEGACY_JAIL_LOCAL),
        "legacy_jail_local_present": client.query_presence(LEGACY_JAIL_LOCAL, regular=True),
        "dbfile": str(dbfile),
        "dbfile_present": dbfile_present,
    }


class Fail2banModule:
    name = "fail2ban"
    description = "Install fail2ban and write the jail.d drop-in for sshd (+caddy)"
    implemented = True

    def apply(
        self,
        runner: Runner,
        *,
        bantime: str = SSHD_BANTIME,
        findtime: str = SSHD_FINDTIME,
        maxretry: str = SSHD_MAXRETRY,
        caddy: bool = False,
        caddy_maxretry: str = CADDY_MAXRETRY,
        caddy_direct: bool = False,
        caddy_protected_paths: tuple[str, ...] = (),
        caddy_revoke_direct: bool = False,
    ) -> list[StepResult]:
        return apply_fail2ban(
            runner,
            bantime=bantime,
            findtime=findtime,
            maxretry=maxretry,
            caddy=caddy,
            caddy_maxretry=caddy_maxretry,
            caddy_direct=caddy_direct,
            caddy_protected_paths=caddy_protected_paths,
            caddy_revoke_direct=caddy_revoke_direct,
        )
