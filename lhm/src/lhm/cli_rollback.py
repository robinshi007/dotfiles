"""Managed file rollback."""

import argparse
import sys
from pathlib import Path

from lhm.cli_parser import EXIT_ABORT, EXIT_FAIL, EXIT_OK, EXIT_USAGE
from lhm.core.backup import backup_file, newest_backup, rollback_file
from lhm.core.confirm import confirm_once, is_root
from lhm.core.files import locked_target
from lhm.core.runner import Runner
from lhm.modules import alert as alert_module
from lhm.modules import audit as audit_module
from lhm.modules import backup as backup_module
from lhm.modules import fail2ban as fail2ban_module
from lhm.modules import logging as logging_module
from lhm.modules import sandbox as sandbox_module
from lhm.modules import ssh as ssh_module
from lhm.modules import ssh_watchdog
from lhm.modules import sysctl as sysctl_module
from lhm.modules import updates as updates_module


def _managed_rollback_path(value: str) -> Path:
    from lhm.core import caddy_files

    path = Path(value)
    if path in {caddy_files.CADDYFILE, caddy_files.INSTALL_HOLD}:
        raise ValueError(
            "managed Caddy files require lifecycle recovery; "
            "use lhm query caddy and lhm apply caddy --site HOSTNAME --upstream ADDRESS"
        )
    if path in {
        fail2ban_module.JAIL_DROPIN,
        fail2ban_module.CADDY_FILTER,
        fail2ban_module.CADDY_ACCESS_FILTER,
    }:
        raise ValueError(
            "managed Fail2ban files require lifecycle recovery; "
            "inspect with lhm query fail2ban, then rerun lhm apply fail2ban "
            "with the original settings. Use --caddy-revoke-direct only to intentionally "
            "remove the direct file jail."
        )
    managed = {
        alert_module.SCRIPT,
        alert_module.SERVICE_UNIT,
        alert_module.TIMER_UNIT,
        audit_module.RULES_DROPIN,
        backup_module.SCRIPT,
        backup_module.SERVICE_UNIT,
        backup_module.TIMER_UNIT,
        logging_module.JOURNALD_DROPIN,
        logging_module.LOGROTATE_CONF,
        ssh_module.SSHD_DROPIN,
        sysctl_module.SYSCTL_DROPIN,
        updates_module.APT_CONF,
        *(sandbox_module.dropin_path(name) for name in sandbox_module.WHITELIST),
    }
    if path not in managed or value != str(path):
        raise ValueError("rollback accepts only exact lhm-managed system paths")
    if path.resolve(strict=False) != path or any(
        part.is_symlink() for part in (path, *path.parents)
    ):
        raise ValueError(f"refusing a symlink in rollback path: {path}")
    return path


def handle_rollback(args: argparse.Namespace, runner: Runner) -> int:
    try:
        path = _managed_rollback_path(args.file)
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"lhm: rollback usage error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if runner.dry_run:
        print(f"would restore newest backup of {path}")
        return EXIT_OK
    if not is_root():
        print("lhm: rollback requires root (refusing)", file=sys.stderr)
        return EXIT_FAIL
    try:
        backup = newest_backup(path)
    except ValueError as exc:
        print(f"lhm: rollback usage error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if backup is None:
        print(f"lhm: rollback failed: no backup found for {path}", file=sys.stderr)
        return EXIT_FAIL
    plan = [
        f"Plan (rollback): restore {path} from {backup}",
        f"  - back up the current {path} first (so this rollback can itself be undone)",
        "  - risk: unsaved/target state is overwritten",
    ]
    # Restoring a file is not idempotent: require confirmation as for apply.
    if not confirm_once(plan):
        return EXIT_ABORT
    try:
        _managed_rollback_path(args.file)
        with locked_target(path):
            if path == ssh_module.SSHD_DROPIN:
                try:
                    pending = ssh_watchdog.current()
                except (ssh_watchdog.WatchdogError, OSError) as exc:
                    print(
                        f"lhm: rollback failed: unreadable SSH watchdog state: {exc}",
                        file=sys.stderr,
                    )
                    return EXIT_FAIL
                if pending is not None:
                    print(
                        "lhm: rollback refused: an SSH watchdog transaction exists",
                        file=sys.stderr,
                    )
                    return EXIT_FAIL
            elif path == logging_module.JOURNALD_DROPIN:
                try:
                    logging_module.guard_rollback_locked(path)
                except OSError as exc:
                    print(
                        f"lhm: rollback refused: {exc}; inspect with lhm query logging",
                        file=sys.stderr,
                    )
                    return EXIT_FAIL
            if newest_backup(path) != backup:
                print("lhm: rollback backup changed; re-run to review it", file=sys.stderr)
                return EXIT_FAIL
            if path.exists() or path.is_symlink():
                backup_file(path)
            used = rollback_file(path, backup=backup)
    except ValueError as exc:
        print(f"lhm: rollback usage error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except (FileNotFoundError, OSError) as exc:
        print(f"lhm: rollback failed: {exc}", file=sys.stderr)
        return EXIT_FAIL
    print(f"restored {path} from {used} (previous content backed up)")
    return EXIT_OK
