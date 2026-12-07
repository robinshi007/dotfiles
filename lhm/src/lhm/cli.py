"""argparse assembly and exit codes for the ``lhm`` CLI."""

import argparse
import json
import logging
import sys
from contextlib import nullcontext, redirect_stdout
from pathlib import Path
from typing import Any, Callable, Literal

from lhm.core import checks, colors, waf_policy
from lhm.core.backup import backup_file, newest_backup, rollback_file
from lhm.core.colors import Color
from lhm.core.confirm import confirm_once, is_root
from lhm.core.distro import DistroError
from lhm.core.files import locked_target
from lhm.core.mutations import mutation_mode, mutations_allowed
from lhm.core.report import RowColor, Status, StepResult, print_json, print_steps, print_table
from lhm.core.runner import CommandError, Runner
from lhm.core.singbox_reality import RealitySettings
from lhm.modules import APPLY_ALL_ORDER, MODULES, docker_policy, exposure, resolve, ssh_watchdog
from lhm.modules import alert as alert_module
from lhm.modules import app_enroll as app_enroll_module
from lhm.modules import app_service as app_service_module
from lhm.modules import audit as audit_module
from lhm.modules import backup as backup_module
from lhm.modules import fail2ban as fail2ban_module
from lhm.modules import firewall as firewall_module
from lhm.modules import logging as logging_module
from lhm.modules import sandbox as sandbox_module
from lhm.modules import services as services_module
from lhm.modules import singbox as singbox_module
from lhm.modules import ssh as ssh_module
from lhm.modules import sysctl as sysctl_module
from lhm.modules import updates as updates_module
from lhm.modules import waf as waf_module

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2
# Nothing was applied because the user (or a non-TTY stdin) refused the
# confirmation. Distinct from 0 (automation must not read "hardened") and from
# 1 (nothing failed; there is nothing to roll back).
EXIT_ABORT = 3

_SSH_CONFIRM_HINT = "Run only after an independent, non-multiplexed SSH key login."
_SSH_RECOVER_HINT = "Run from the console: your SSH connection may drop."
_SINGBOX_ACTIONS = ("install", "configure", "update", "uninstall")

QueryTable = tuple[list[str], list[list[str]], dict[str, Any], list[RowColor]]

QUERY_TARGETS = (
    "system",
    "ssh",
    "firewall",
    "fail2ban",
    "services",
    "ports",
    "sysctl",
    "logging",
    "audit",
    "updates",
    "caddy",
    "all",
)


def _add_global_flags(parser: argparse.ArgumentParser, *, suppress: bool = False) -> None:
    default = argparse.SUPPRESS if suppress else False
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=default,
        help="plan only, no writes or mutating commands",
    )
    parser.add_argument(
        "--json", action="store_true", default=default, help="machine-readable output"
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        default=default,
        help="log every command and show full change content",
    )
    parser.add_argument(
        "--color",
        choices=colors.MODES,
        default=argparse.SUPPRESS if suppress else "auto",
        help="colorize output: auto (TTY only), always, never (NO_COLOR=1 disables auto)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lhm", description="Linux hardening and management", allow_abbrev=False
    )
    _add_global_flags(parser)
    commands = parser.add_subparsers(dest="command", required=True)

    query = commands.add_parser("query", help="inspect current system state (unprivileged)")
    query_targets = query.add_subparsers(dest="target", required=True)
    for target in QUERY_TARGETS:
        leaf = query_targets.add_parser(target)
        _add_global_flags(leaf, suppress=True)
        if target == "system":
            leaf.add_argument(
                "--public-ip",
                action="store_true",
                help="contact an external service to look up the public IP (not with --dry-run)",
            )
        elif target in {"ports", "firewall"}:
            leaf.add_argument(
                "--view",
                choices=("exposure",),
                help="exposure: show expanded local evidence; changes the JSON schema",
            )
    app_query = query_targets.add_parser("app-service", help="inspect one application service")
    _add_global_flags(app_query, suppress=True)
    app_query.add_argument("unit", metavar="UNIT.service", help="systemd system service unit")

    check_parser = commands.add_parser(
        "check", help="idempotency audit: OK / needs-change / UNKNOWN"
    )
    _add_global_flags(check_parser, suppress=True)

    rollback = commands.add_parser(
        "rollback", help="restore a backup of an lhm-managed system file"
    )
    rollback.add_argument("file")
    _add_global_flags(rollback, suppress=True)

    for action in _SINGBOX_ACTIONS:
        lifecycle = commands.add_parser(
            action, help=f"{action} managed software", allow_abbrev=False
        )
        targets = lifecycle.add_subparsers(dest="software", required=True)
        leaf = targets.add_parser("sing-box", help=f"{action} sing-box", allow_abbrev=False)
        _add_global_flags(leaf, suppress=True)
        if action != "configure":
            mode_help = (
                "default: client" if action == "install" else "default: infer the installed mode"
            )
            leaf.add_argument("--type", dest="mode", choices=("client", "service"), help=mode_help)
        if action == "install":
            leaf.add_argument("--config", type=Path, metavar="FILE", help="service config file")
            leaf.add_argument(
                "--vless-domain",
                metavar="FQDN",
                help="Caddy HTTPS hostname for VLESS (requires --trojan-domain; not with --config)",
            )
            leaf.add_argument(
                "--trojan-domain",
                metavar="FQDN",
                help="Caddy HTTPS hostname for Trojan (requires --vless-domain; not with --config)",
            )
            leaf.add_argument(
                "--with-reality", action="store_true", help="add REALITY to a fresh Caddy profile"
            )
        elif action == "configure":
            leaf.set_defaults(mode="service")
            leaf.add_argument(
                "--add-reality",
                action="store_true",
                required=True,
                help="add REALITY to the installed managed Caddy profile",
            )
        elif action == "update":
            leaf.add_argument(
                "--rollback", action="store_true", help="restore the prior release offline"
            )
        if action in {"install", "configure"}:
            required = action == "configure"
            leaf.add_argument(
                "--reality-endpoint",
                metavar="HOST:8443",
                required=required,
                help="IPv4 address or hostname clients connect to on TCP 8443",
            )
            leaf.add_argument(
                "--reality-server-name",
                metavar="FQDN",
                required=required,
                help="TLS server name for the REALITY handshake",
            )
            leaf.add_argument(
                "--reality-handshake-target",
                metavar="FQDN:443",
                required=required,
                help="TLS handshake destination on TCP 443",
            )

    apply_parser = commands.add_parser("apply", help="apply one module or all of them")
    apply_targets = apply_parser.add_subparsers(dest="module", required=True)
    for module in MODULES:
        if module.name == "ssh":
            user_leaf = apply_targets.add_parser(
                "ssh-user", help="create admin user and install its authorized key"
            )
            _add_global_flags(user_leaf, suppress=True)
            user_leaf.add_argument("user", help="account name to create or update")
            user_leaf.add_argument("--key", required=True, help="public key file to install")
            user_leaf.add_argument(
                "--sudo", action="store_true", help="add the user to the sudo group"
            )
            hardening_leaf = apply_targets.add_parser(
                "ssh-hardening",
                help="write the sshd drop-in and reload sshd, or resolve its watchdog transaction",
                epilog="Use --port, --allow-user and --ssh-user only without a transaction action.",
            )
            _add_global_flags(hardening_leaf, suppress=True)
            # Remember explicit use, even if a supplied value equals the usual default.
            hardening_leaf.add_argument(
                "--port", type=int, default=argparse.SUPPRESS, help="SSH port (default 22345)"
            )
            hardening_leaf.add_argument(
                "--allow-user",
                action="append",
                default=argparse.SUPPRESS,
                help="add a user to the lhm-managed SSH allowlist (repeatable)",
            )
            hardening_leaf.add_argument(
                "--ssh-user",
                metavar="NAME",
                default=argparse.SUPPRESS,
                help="account whose SSH key permissions to tighten",
            )
            ssh_actions = hardening_leaf.add_subparsers(
                dest="ssh_action",
                title="transaction actions (omit to apply hardening)",
                metavar="[confirm|recover]",
            )
            ssh_confirm = ssh_actions.add_parser(
                "confirm",
                help="confirm an SSH watchdog transaction (root only)",
                description=_SSH_CONFIRM_HINT,
            )
            ssh_confirm.add_argument("txid", metavar="ID", help="SSH watchdog transaction ID")
            _add_global_flags(ssh_confirm, suppress=True)

            ssh_recover = ssh_actions.add_parser(
                "recover",
                help="recover a failed or interrupted SSH watchdog transaction (root only)",
                description=_SSH_RECOVER_HINT,
            )
            ssh_recover.add_argument(
                "txid", metavar="ID", help="failed or interrupted transaction ID"
            )
            _add_global_flags(ssh_recover, suppress=True)
            continue
        apply_name = "cleanup-services" if module.name == "services" else module.name
        leaf = apply_targets.add_parser(apply_name, help=module.description)
        _add_global_flags(leaf, suppress=True)
        if module.name == "updates":
            update_mode = leaf.add_mutually_exclusive_group()
            update_mode.add_argument(
                "--security-only",
                action="store_true",
                help="apply security upgrades only",
            )
            update_mode.add_argument(
                "--maintenance-window",
                metavar="WINDOW",
                help="configure a weekly maintenance window, e.g. 'Sun 03:00-04:00'; no upgrade",
            )
            leaf.add_argument(
                "--timezone",
                metavar="ZONE",
                help="maintenance time zone: UTC only (required with --maintenance-window)",
            )
            leaf.add_argument(
                "--restart-service",
                nargs="?",
                const="",
                help=argparse.SUPPRESS,
            )
        elif module.name == "firewall":
            firewall_mode = leaf.add_mutually_exclusive_group()
            firewall_mode.add_argument(
                "--allow",
                action="append",
                default=[],
                metavar="PORT/PROTO",
                help="extra inbound rule (repeatable); 22345/tcp is always allowed first",
            )
            firewall_mode.add_argument(
                "--docker-policy",
                metavar="FILE",
                type=Path,
                help="preview a Docker firewall policy (requires --dry-run; never applies rules)",
            )
        elif module.name == "fail2ban":
            leaf.add_argument("--bantime", default=fail2ban_module.SSHD_BANTIME)
            leaf.add_argument("--findtime", default="30m")
            leaf.add_argument("--maxretry", default="3")
            caddy_modes = leaf.add_mutually_exclusive_group()
            caddy_modes.add_argument(
                "--caddy",
                action="store_true",
                help="also enable the caddy jail and install the caddy-lhm filter",
            )
            caddy_modes.add_argument(
                "--caddy-direct",
                action="store_true",
                help="attest direct Caddy ingress and enable the access-log jail",
            )
            caddy_modes.add_argument(
                "--caddy-revoke-direct",
                action="store_true",
                help="revoke the direct-ingress attestation and disable the access-log jail",
            )
            leaf.add_argument(
                "--caddy-protected-path",
                action="append",
                default=[],
                metavar="PATH",
                help="literal authentication-protected path for --caddy-direct (repeatable)",
            )
            leaf.add_argument(
                "--caddy-maxretry",
                default=fail2ban_module.CADDY_MAXRETRY,
                help="caddy jail maxretry (default 5)",
            )
        elif module.name == "sandbox":
            leaf.add_argument(
                "services",
                nargs="*",
                metavar="SERVICE",
                help="whitelist subset (ssh, nginx, fail2ban); default: all of them",
            )
        elif module.name == "logging":
            leaf.add_argument(
                "--profile",
                choices=("server",),
                help="set journald storage limits; default: preserve an existing managed budget",
            )
        elif module.name == "alert":
            leaf.add_argument(
                "--webhook",
                required=True,
                metavar="URL",
                help="https:// webhook that receives alerts",
            )
        elif module.name == "backup":
            leaf.add_argument(
                "--target", required=True, metavar="PATH", help="absolute backup directory"
            )
            leaf.add_argument(
                "--keep", type=int, default=backup_module.DEFAULT_KEEP, help="archives to keep"
            )
    waf = apply_targets.add_parser("waf", help="preview a site-specific WAF policy (dry-run only)")
    _add_global_flags(waf, suppress=True)
    waf.add_argument("--policy", required=True, type=Path, metavar="FILE", help="site policy file")
    caddy = apply_targets.add_parser("caddy", help="configure a Caddy reverse proxy")
    _add_global_flags(caddy, suppress=True)
    caddy.add_argument("--site", required=True, metavar="HOSTNAME", help="public site hostname")
    caddy.add_argument(
        "--upstream", required=True, metavar="ADDRESS", help="reverse proxy upstream"
    )
    app_help = "verify an already-managed application service"
    app_apply = apply_targets.add_parser(
        "app-service", help=app_help, description=app_help, allow_abbrev=False
    )
    _add_global_flags(app_apply, suppress=True)
    app_apply.add_argument("unit", metavar="UNIT.service", help="systemd system service unit")
    app_apply.add_argument(
        "--enroll", action="store_true", help="enroll a fresh, inactive application service"
    )
    app_apply.add_argument(
        "--user", metavar="NAME", help="expected service user (must match unit stem)"
    )
    app_apply.add_argument(
        "--group", metavar="NAME", help="expected service group (must match unit stem)"
    )
    app_apply.add_argument(
        "--state-directory",
        metavar="NAME",
        help="expected state directory name (must match unit stem)",
    )
    swap = apply_targets.add_parser("swap", help="add swap if below the host target")
    _add_global_flags(swap, suppress=True)
    all_parser = apply_targets.add_parser(
        "all",
        help=(
            "apply every non-interactive module in DESIGN.md order "
            "(updates, ssh, firewall, fail2ban, sysctl, sandbox, logging, audit, "
            "alert, backup); cleanup-services is excluded because it is interactive; "
            "ssh is skipped unless --ssh-user and --key are given; "
            "Caddy setup, app-service, and swap require explicit commands"
        ),
    )
    _add_global_flags(all_parser, suppress=True)
    all_parser.add_argument("--ssh-user", default="", metavar="NAME", help="admin account")
    all_parser.add_argument("--key", default="", metavar="FILE", help="public key file")
    all_parser.add_argument("--sudo", action="store_true", help="add the SSH user to sudo")
    all_parser.add_argument(
        "--security-only", action="store_true", help="apply security upgrades only"
    )
    all_parser.add_argument(
        "--allow", action="append", default=[], metavar="PORT/PROTO", help="extra ufw rule"
    )
    all_parser.add_argument("--bantime", default=fail2ban_module.SSHD_BANTIME)
    all_parser.add_argument("--findtime", default="30m")
    all_parser.add_argument("--maxretry", default="3")
    all_parser.add_argument(
        "--caddy",
        action="store_true",
        help="also enable the caddy jail and install the caddy-lhm filter",
    )
    all_parser.add_argument("--caddy-maxretry", default=fail2ban_module.CADDY_MAXRETRY)
    all_parser.add_argument(
        "--webhook",
        default="",
        metavar="URL",
        help="https:// URL for the alert timer (required for apply all)",
    )
    all_parser.add_argument(
        "--target",
        default="",
        metavar="PATH",
        help="backup directory (required for apply all)",
    )
    all_parser.add_argument(
        "--keep", type=int, default=backup_module.DEFAULT_KEEP, help="backup archives to keep"
    )
    return parser


def _flag(value: bool | None) -> str:
    return "unknown" if value is None else ("yes" if value else "no")


def _judge(ok: bool | None) -> Color:
    """Green when the target is met, red when it is not, yellow when unprobeable."""
    if ok is None:
        return Color.YELLOW
    return Color.GREEN if ok else Color.RED


# sshd setting -> callable deciding whether the effective value meets the target.
SSHD_TARGETS: dict[str, Callable[[str], bool | None]] = {
    "port": lambda value: value == "22345",
    "permitrootlogin": lambda value: value == "no",
    "passwordauthentication": lambda value: value == "no",
    "kbdinteractiveauthentication": lambda value: value == "no",
    "pubkeyauthentication": lambda value: value == "yes",
    "x11forwarding": lambda value: value == "no",
    "maxauthtries": lambda value: value.isdigit() and int(value) <= 3,
}

# Judged sysctl keys and their targets: every key the module's template sets.
def _sysctl_targets() -> dict[str, str]:
    targets: dict[str, str] = {}
    for line in sysctl_module.desired_conf().splitlines():
        key, sep, value = line.partition("=")
        if sep and not key.lstrip().startswith("#"):
            targets[key.strip()] = value.strip()
    return targets


SYSCTL_TARGETS = _sysctl_targets()


def _query_system(runner: Runner, *, public_ip: bool) -> QueryTable:
    from lhm.modules.system import query

    return query(runner, public_ip=public_ip)


def _query_caddy(runner: Runner) -> QueryTable:
    from lhm.modules.caddy import inspect

    state = inspect(runner)
    rows = [
        [key, str(value) if value is not None else "unavailable"] for key, value in state.items()
    ]
    return ["key", "value"], rows, state, []


def _query_ssh(runner: Runner) -> QueryTable:
    state = ssh_module.inspect(runner)
    config = checks.sshd_effective_config(runner)
    keys = (
        "port",
        "permitrootlogin",
        "passwordauthentication",
        "kbdinteractiveauthentication",
        "pubkeyauthentication",
        "x11forwarding",
        "maxauthtries",
    )
    dropin_color: RowColor = [
        None,
        Color.GREEN if state["dropin_current"] else Color.RED,
    ]
    names, unlisted = state["authorized_users"], state["unlisted_key_holders"]
    user_fields = {"authorized_users": names, "unlisted_key_holders": unlisted}
    if names is None:
        dropin_status, names_text, unlisted_text = "unknown", "unknown", "unknown"
    else:
        dropin_status = "current" if state["dropin_current"] else "differs"
        if not state["dropin_present"]:
            dropin_status = "missing"
        names_text = " ".join(names) or "-"
        unlisted_text = "not probed" if unlisted is None else " ".join(unlisted) or "-"
    user_rows = [
        ["lhm-managed authorized users", names_text],
        ["unlisted key holders", unlisted_text],
    ]
    if not config:
        # sshd -T reads every included file and fails without root when any of
        # them is root-only (e.g. 50-cloud-init.conf). Distinguish "cannot
        # probe" from "not configured" instead of silently printing unavailable.
        payload: dict[str, Any] = {
            "available": False,
            "note": "sshd -T failed (try: sudo lhm query ssh)",
            **user_fields,
        }
        rows = [[key, "unavailable (needs root)"] for key in keys]
        row_colors: list[RowColor] = [[None, Color.YELLOW] for _ in keys]
        rows.append(["99-lhm drop-in", dropin_status])
        row_colors.append(dropin_color)
        rows.extend(user_rows)
        row_colors.extend([None, None])
        rows.append(["hint", "run: sudo lhm query ssh"])
        row_colors.append(None)
        return ["setting", "effective value"], rows, payload, row_colors
    payload = {key: config.get(key, "unavailable") for key in keys}
    payload["dropin"] = state["dropin"]
    payload["dropin_current"] = state["dropin_current"]
    payload.update(user_fields)
    rows = [[key, payload[key]] for key in keys]
    row_colors = []
    for key in keys:
        value = payload[key]
        ok = None if value == "unavailable" else SSHD_TARGETS[key](value)
        row_colors.append([None, _judge(ok)])
    rows.append(["99-lhm drop-in", dropin_status])
    row_colors.append(dropin_color)
    rows.extend(user_rows)
    row_colors.extend([None, None])
    return ["setting", "effective value"], rows, payload, row_colors


_CADDY_INGRESS_RETENTION = "existing rules remain if Caddy is removed"


def _query_ufw(runner: Runner) -> QueryTable:
    status = checks.ufw_status(runner)
    if status is None:
        return (
            ["key", "value"],
            [["status", "unavailable"]],
            {"available": False},
            [[None, Color.YELLOW]],
        )
    payload = {
        "available": True,
        "active": status.active,
        "default_incoming": status.default_incoming,
        "default_outgoing": status.default_outgoing,
        "rules": [[rule.to, rule.action, rule.source] for rule in status.rules],
    }
    rows = [
        ["active (reported by UFW)", str(status.active)],
        ["configured default incoming", status.default_incoming or "-"],
        ["configured default outgoing", status.default_outgoing or "-"],
    ]
    row_colors: list[RowColor] = [None, None, None]
    for rule in status.rules:
        rows.append([f"saved rule {rule.to}", f"{rule.action} from {rule.source or 'anywhere'}"])
        row_colors.append(None)
    return ["key", "value"], rows, payload, row_colors


def _query_firewall(runner: Runner) -> QueryTable:
    headers, rows, payload, row_colors = _query_ufw(runner)
    ingress = list(firewall_module.caddy_ingress(runner))
    if not payload["available"]:
        payload["note"] = "not configured by lhm"
    payload["caddy_ingress"] = ingress
    payload["caddy_ingress_retention"] = _CADDY_INGRESS_RETENTION
    rows.extend([
        ["managed Caddy ingress", ", ".join(ingress) or "not verified; no automatic rules"],
        ["ingress retention", _CADDY_INGRESS_RETENTION],
    ])
    row_colors.extend([None, None])
    return headers, rows, payload, row_colors


def _query_fail2ban(runner: Runner) -> QueryTable:
    state = fail2ban_module.inspect(runner)
    installed = state["installed"]
    caddy_enabled = state["caddy_enabled"]
    caddy_mode = state["caddy_mode"]
    caddy_jail = state["caddy_jail"]
    caddy_live = state["caddy_jail_live"]
    dbfile_present = state["dbfile_present"]
    dbfile_ok = None if dbfile_present is None else bool(dbfile_present)
    payload: dict[str, Any] = {
        "installed": installed,
        "active": state["active"],
        "jail_dropin": state["jail_dropin"],
        "jail_current": state["jail_current"],
        "caddy_filter": state["caddy_filter"],
        "caddy_filter_present": state["caddy_filter_present"],
        "caddy_enabled": caddy_enabled,
        "caddy_mode": caddy_mode,
        "caddy_jail": caddy_jail,
        "caddy_jail_live": caddy_live,
        "legacy_jail_local": state["legacy_jail_local"],
        "legacy_jail_local_present": state["legacy_jail_local_present"],
        "dbfile": state["dbfile"],
        "dbfile_present": state["dbfile_present"],
    }
    rows: list[list[str]] = [
        ["package installed", _flag(installed)],
        ["service active", _flag(bool(state["active"]))],
        [
            "99-lhm.local drop-in",
            "current" if state["jail_current"] else "missing or differs",
        ],
        ["dbfile present", "unverifiable" if dbfile_ok is None else _flag(dbfile_ok)],
    ]
    row_colors: list[RowColor] = [
        [None, _judge(None if installed is None else bool(installed))],
        [None, _judge(bool(state["active"]))],
        [None, Color.GREEN if state["jail_current"] else Color.RED],
        # bantime.increment silently does nothing without a dbfile.
        [None, _judge(dbfile_ok)],
    ]

    sshd_targets = (
        ("bantime", "14400"),
        ("maxretry", "3"),
        ("findtime", "1800"),
    )
    for key, want in sshd_targets:
        value = fail2ban_module.jail_setting(runner, "sshd", key)
        rows.append([f"sshd {key}", value if value is not None else "unavailable"])
        row_colors.append([None, _judge(None if value is None else value == want)])
        payload[f"sshd_{key}"] = value

    increment = fail2ban_module.jail_increment_active(runner, "sshd")
    rows.append(["sshd bantime.increment", _flag(increment)])
    row_colors.append([None, _judge(increment)])
    payload["sshd_bantime_increment"] = increment

    if isinstance(caddy_mode, str):
        rows.append(["caddy mode", caddy_mode])
        row_colors.append(None)
    if caddy_enabled is None:
        rows.append(["caddy jail", "not configured by lhm"])
        row_colors.append(None)
    else:
        rows.append(["caddy jail enabled", _flag(caddy_enabled)])
        row_colors.append([None, Color.GREEN if caddy_enabled else None])
    filter_present = state["caddy_filter_present"]
    filter_ok = None if filter_present is None else bool(filter_present)
    if caddy_enabled or filter_ok is None:
        filter_status = (
            "unverifiable" if filter_ok is None else ("present" if filter_ok else "missing")
        )
        rows.append(["caddy filter", filter_status])
        row_colors.append([None, _judge(filter_ok)])
    if caddy_enabled:
        if isinstance(caddy_jail, str):
            rows.append(["caddy jail", caddy_jail])
            row_colors.append(None)
        live = caddy_live if isinstance(caddy_live, bool) else None
        rows.append(["caddy jail live", _flag(live)])
        row_colors.append([None, _judge(live)])
    if state["legacy_jail_local_present"] is None:
        rows.append(["legacy jail.local", "unverifiable"])
        row_colors.append([None, _judge(None)])
    elif state["legacy_jail_local_present"]:
        rows.append(["legacy jail.local", "present (preserved, overridden by the drop-in)"])
        row_colors.append(None)
    return ["key", "value"], rows, payload, row_colors


def _query_services(
    runner: Runner,
) -> QueryTable:
    states = [checks.probe_service(runner, name) for name in checks.SERVICES]
    listing = services_module.inspect(runner)
    essential = [
        {"name": s.name, "active": s.active, "enabled": s.enabled, "installed": s.installed}
        for s in states
    ]
    rows = [
        [s.name, _flag(s.active), _flag(s.enabled), "yes" if s.installed else "no"]
        for s in states
    ]
    for item in listing["candidates"]:
        rows.append([item["unit"], "review", "-", item["package"]])
    payload: dict[str, Any] = {
        "essential": essential,
        "cleanup_candidates": listing["candidates"],
    }
    return ["service", "active", "enabled", "present"], rows, payload, []


def _query_ports(runner: Runner) -> QueryTable:
    records = checks.listening_ports(runner)
    payload = [
        {
            "proto": r.proto,
            "address": r.address,
            "port": r.port,
            "state": r.state,
            "process": r.process,
        }
        for r in records
    ]
    rows = [[r.proto, r.address, str(r.port or ""), r.state, r.process or "-"] for r in records]
    return ["proto", "address", "port", "state", "process"], rows, payload, []


def _binding_label(binding: exposure.Binding) -> str:
    address = binding["address"]
    if binding["family"] == "ipv6" and ":" in address and not address.startswith("["):
        address = f"[{address}]"
    return f"{address}:{binding['port']}/{binding['proto']} ({binding['scope']})"


def _query_exposure(runner: Runner, *, firewall: bool, as_json: bool) -> int:
    evidence = exposure.inventory(runner)
    proxy = evidence["caddy"]
    payload: dict[str, object] = {**evidence}
    ingress: list[str] = []
    if firewall:
        headers, rows, ufw, row_colors = _query_ufw(runner)
        ingress = list(firewall_module.caddy_ingress(runner))
        payload["ufw"] = ufw
        payload["caddy"] = {
            **proxy,
            "auto_ingress": ingress,
            "ingress_retention": _CADDY_INGRESS_RETENTION,
        }
        if not as_json:
            print("== UFW configured rules ==")
            print_table(headers, rows, row_colors=row_colors)
            print()
    if as_json:
        print_json(payload)
        return EXIT_OK

    print("== Host listeners ==")
    rows = [["status", evidence["listeners_status"]]]
    for listener in evidence["listeners"]:
        process = listener["process"] or "process unknown"
        rows.append([_binding_label(listener), f"{listener['state']}; {process}"])
    print_table(["listener", "observation"], rows)

    print("\n== Docker publications ==")
    docker = evidence["docker"]
    rows = [
        ["Docker status", docker["status"]],
        ["firewall backend", docker["firewall_backend"]],
        ["routing", docker["routing"]],
    ]
    for container in docker["containers"]:
        name = container["name"] or "unknown container"
        rows.append([name, f"networking: {container['networking']}"])
        for port in container["ports"]:
            host = port["host"]
            detail = f"{_binding_label(host)} -> " if host is not None else ""
            detail += f"{port['container_port']}/{port['proto']} ({port['kind']})"
            rows.append([name, detail])
    if firewall:
        for probe, families in evidence["firewall"].items():
            rows.extend([f"{probe} ({family})", status] for family, status in families.items())
    print_table(["source", "observation"], rows)

    print("\n== Managed reverse proxy (Caddy) ==")
    rows = []
    for field in ("managed", "active", "site", "upstream"):
        value = proxy.get(field)
        detail = _flag(value) if isinstance(value, bool) or value is None else str(value)
        rows.append([field, detail])
    if firewall:
        rows.append(["auto-ingress", ", ".join(ingress) or "not verified; no automatic rules"])
        rows.append(["ingress retention", _CADDY_INGRESS_RETENTION])
    print_table(["source", "observation"], rows)
    print(f"\nInternet reachability: {evidence['internet_reachability']} (not tested)")
    return EXIT_OK


def _query_sysctl() -> QueryTable:
    payload = {key: checks.sysctl_value(key) for key in checks.SYSCTL_KEYS}
    rows = [[key, value if value is not None else "unavailable"] for key, value in payload.items()]
    row_colors: list[RowColor] = []
    for key, value in payload.items():
        want = SYSCTL_TARGETS.get(key)
        if want is None:
            row_colors.append(None)
            continue
        row_colors.append([None, _judge(None if value is None else value == want)])
    spot = sysctl_module.inspect()
    rows.append(["99-lhm drop-in", "current" if spot["dropin_current"] else "differs"])
    row_colors.append([None, Color.GREEN if spot["dropin_current"] else Color.RED])
    payload["dropin_current"] = spot["dropin_current"]
    return ["key", "value"], rows, payload, row_colors


def _query_audit(runner: Runner) -> QueryTable:
    state = audit_module.inspect(runner)
    payload = {
        "auditd_active": state["active"],
        "installed": state["installed"],
        "lhm_rules": state["rules_current"],
        "immutable": state["immutable"],
        "auditctl_status": state["auditctl_status"],
    }
    rows = [
        ["auditd active", _flag(bool(state["active"]))],
        ["auditd installed", _flag(state["installed"])],
        ["99-lhm rules current", "yes" if state["rules_current"] else "no"],
        ["rules immutable (-e 2)", _flag(bool(state["immutable"]))],
    ]
    row_colors: list[RowColor] = [
        [None, _judge(None if state["active"] is None else bool(state["active"]))],
        [None, _judge(None if state["installed"] is None else bool(state["installed"]))],
        [None, _judge(bool(state["rules_current"]))],
        None,
    ]
    for line in str(state["auditctl_status"]).splitlines():
        key, _, value = line.partition(" ")
        rows.append([f"auditctl {key}", value.strip() or "-"])
        row_colors.append(None)
    if not state["auditctl_status"]:
        rows.append(["auditctl -s", "unavailable"])
        row_colors.append([None, Color.YELLOW])
    return ["key", "value"], rows, payload, row_colors


def _query_updates(
    runner: Runner,
) -> QueryTable:
    try:
        payload = updates_module.inspect(runner)
    except DistroError as exc:
        payload = {"package": updates_module.PACKAGE, "installed": None, "error": str(exc)}
        return (
            ["key", "value"],
            [["status", "unavailable"], ["reason", str(exc)]],
            payload,
            [[None, Color.YELLOW], None],
        )
    active = checks.probe_service(runner, updates_module.PACKAGE).active
    installed_state = payload["installed"]
    installed = None if installed_state is None else bool(installed_state)
    current = payload["apt_conf_current"]
    conf_current = current if isinstance(current, bool) else None
    rows = [
        ["unattended-upgrades installed", _flag(installed)],
        ["unattended-upgrades active", _flag(active)],
        ["effective security policy verified", _flag(conf_current)],
        ["51-lhm path", str(payload["apt_conf"])],
    ]
    row_colors: list[RowColor] = [
        [None, _judge(installed)],
        [None, _judge(active)],
        [None, _judge(conf_current)],
        None,
    ]
    if conf_current is None and "apt_policy_error" in payload:
        rows.append(["reason", str(payload["apt_policy_error"])])
        row_colors.append(None)
    policy = payload.get("maintenance_policy")
    if isinstance(policy, dict):
        status = policy.get("status", "unknown")
        rows.append(["maintenance policy", str(status)])
        row_colors.append([None, Color.YELLOW] if status == "unknown" else None)
        if status == "configured":
            policy = {**policy, "restart_mode": "report-only"}
            policy.pop("restart_services", None)
            payload["maintenance_policy"] = policy
            rows.extend(
                [
                    ["maintenance window", str(policy["window"])],
                    ["maintenance time zone", str(policy["timezone"])],
                    ["next window starts", str(policy["next_window_start"])],
                    ["next window ends", str(policy["next_window_end"])],
                    ["restart policy", "report-only"],
                ]
            )
            row_colors.extend([None] * 5)
        if "error" in policy:
            rows.append(["maintenance policy reason", str(policy["error"])])
            row_colors.append(None)
    return ["key", "value"], rows, payload, row_colors


def _handle_query(args: argparse.Namespace, runner: Runner, as_json: bool) -> int:
    if args.target == "app-service":
        payload = app_service_module.query(runner, args.unit)
        rows = [[key, str(value)] for key, value in payload.items()]
        print_table(["key", "value"], rows, as_json=as_json, payload=payload)
        return EXIT_OK
    if getattr(args, "view", None) == "exposure":
        return _query_exposure(runner, firewall=args.target == "firewall", as_json=as_json)
    builders: dict[
        str, Callable[[], QueryTable]
    ] = {
        "system": lambda: _query_system(runner, public_ip=getattr(args, "public_ip", False)),
        "ssh": lambda: _query_ssh(runner),
        "firewall": lambda: _query_firewall(runner),
        "fail2ban": lambda: _query_fail2ban(runner),
        "services": lambda: _query_services(runner),
        "ports": lambda: _query_ports(runner),
        "sysctl": _query_sysctl,
        "logging": lambda: logging_module.query(runner),
        "audit": lambda: _query_audit(runner),
        "updates": lambda: _query_updates(runner),
        "caddy": lambda: _query_caddy(runner),
    }
    if args.target == "all":
        return _query_all(runner, builders, as_json)
    headers, rows, payload, row_colors = builders[args.target]()
    print_table(headers, rows, as_json=as_json, payload=payload, row_colors=row_colors)
    return EXIT_OK


def _query_all(
    runner: Runner,
    builders: dict[
        str, Callable[[], QueryTable]
    ],
    as_json: bool,
) -> int:
    """Print every query section in order, separated by == name == headers."""
    sections: dict[str, object] = {}
    if as_json:
        for name, build in builders.items():
            _headers, _rows, payload, _row_colors = build()
            sections[name] = payload
        print(json.dumps(sections, indent=2, sort_keys=True))
        return EXIT_OK
    first = True
    for name, build in builders.items():
        if not first:
            print()
        first = False
        print(f"== {name} ==")
        headers, rows, payload, row_colors = build()
        print_table(headers, rows, as_json=False, row_colors=row_colors)
    return EXIT_OK


def _check_updates(runner: Runner) -> tuple[bool | None, str]:
    try:
        state = updates_module.inspect(runner)
    except DistroError as exc:
        return None, f"cannot probe: {exc}"
    problems: list[str] = []
    unknown: list[str] = []
    if state["installed"] is False:
        problems.append("package missing")
    elif state["installed"] is None:
        unknown.append("package status unverified")
    if state["apt_conf_current"] is None:
        unknown.append(str(state.get("apt_policy_error", "security policy unverified")))
    elif state["apt_conf_current"] is False:
        problems.append(str(state.get("apt_policy_error", "effective security policy differs")))
    if problems:
        return False, ", ".join(problems)
    if unknown:
        return None, ", ".join(unknown)
    return True, "security-only unattended upgrades"


def _check_ssh(runner: Runner) -> tuple[bool, str]:
    state = ssh_module.inspect(runner)
    problems = []
    names = state["authorized_users"]
    unverified = state["unverified_managed_keys"]
    if names is None:
        problems.append("99-lhm drop-in unreadable or unrecognized")
    else:
        if not names:
            problems.append("no lhm-managed authorized users")
        elif unverified is None:
            problems.append("managed SSH keys not probed")
        elif unverified:
            problems.append("unverified managed SSH keys: " + ", ".join(unverified))
        if not state["dropin_present"]:
            problems.append("99-lhm drop-in missing")
        elif not state["dropin_current"]:
            problems.append("99-lhm drop-in differs")
    effective = state["effective"]
    if effective["port"] != str(ssh_module.DEFAULT_PORT):
        problems.append(f"effective port {effective['port']}")
    if effective["permitrootlogin"] != "no":
        problems.append(f"permitrootlogin {effective['permitrootlogin']}")
    if effective["passwordauthentication"] != "no":
        problems.append(f"passwordauthentication {effective['passwordauthentication']}")
    return not problems, ", ".join(problems) if problems else "key-only ssh on port 22345"


def _check_firewall(runner: Runner) -> tuple[bool | None, str]:
    state = firewall_module.inspect(runner)
    if not state["available"]:
        return None, "ufw status unavailable"
    if not state["active"]:
        return False, "ufw inactive"
    problems = []
    incoming = state["default_incoming"]
    if incoming != "deny":
        problems.append(f"default incoming {incoming or 'unknown'}")
    ssh_allowed = state["ssh_allowed"]
    if ssh_allowed is not True:
        problems.append(str(state["ssh_detail"]))
    if ssh_allowed is False or (incoming and incoming != "deny"):
        return False, ", ".join(problems)
    if ssh_allowed is None or not incoming:
        return None, ", ".join(problems)
    return True, f"active, deny incoming, {state['ssh_detail'] or 'ssh allowed'}"


def _check_fail2ban(runner: Runner) -> tuple[bool, str]:
    state = fail2ban_module.inspect(runner)
    problems = []
    if not state["installed"]:
        problems.append("package missing")
    if not state["jail_current"]:
        problems.append("jail.d/99-lhm.local missing or differs")
    if state["caddy_enabled"] and not state["caddy_filter_present"]:
        if state["caddy_filter_present"] is None:
            problems.append(f"caddy jail enabled but {state['caddy_filter']} unverifiable")
        else:
            problems.append("caddy jail enabled but filter.d/caddy-lhm.conf missing")
    if state["installed"] and not state["dbfile_present"]:
        if state["dbfile_present"] is None:
            problems.append(f"dbfile at {state['dbfile']} unverifiable")
        else:
            # bantime.increment is silently inert without a dbfile.
            problems.append(f"no dbfile at {state['dbfile']} (bantime.increment inert)")
    if not state["active"]:
        problems.append("fail2ban not active")
    return not problems, ", ".join(problems) if problems else "sshd jail configured and active"


def _check_sysctl() -> tuple[bool, str]:
    state = sysctl_module.inspect()
    problems = []
    if not state["dropin_current"]:
        problems.append("99-lhm.conf missing or differs")
    for key, spec in state["spot_checks"].items():
        if spec["current"] != spec["want"]:
            problems.append(f"{key}={spec['current'] or 'unavailable'}")
    return not problems, ", ".join(problems) if problems else "drop-in current, spot checks match"


def _check_sandbox() -> tuple[bool, str]:
    state = sandbox_module.inspect()
    problems = [service for service, spec in state.items() if not spec["current"]]
    if len(problems) == len(state):
        return False, "no sandbox drop-ins present"
    return not problems, (
        "sandbox drop-ins current"
        if not problems
        else "differs: " + ", ".join(problems)
    )


def _check_logging(runner: Runner) -> tuple[bool | Literal["conflict"] | None, str]:
    state = logging_module.inspect(runner)
    problems: list[str] = []
    unknown: list[str] = []
    for current, unverified, problem in (
        (
            state["journald_current"],
            "journald drop-in unreadable or malformed",
            "journald drop-in missing or differs",
        ),
        (
            state["merged_current"],
            "merged on-disk journald policy unverified",
            "merged on-disk journald policy differs",
        ),
        (
            state["journal_persistent"],
            "active persistent journal unverified",
            "active journal is not persistent",
        ),
        (
            state["logrotate_current"],
            "logrotate config unreadable or malformed",
            "logrotate config missing or differs",
        ),
    ):
        if current is None:
            unknown.append(unverified)
        elif current is False:
            problems.append(problem)
    pending = state["activation_pending"]
    if pending is None:
        unknown.append("journald activation marker unreadable or malformed")
    elif pending:
        problems.append("journald activation pending")
    if state["merged_current"] is False or state["journal_persistent"] is False:
        return "conflict", ", ".join(problems + unknown)
    if None in (state["journald_current"], state["logrotate_current"], pending):
        return None, ", ".join(unknown + problems)
    if problems:
        return False, ", ".join(problems + unknown)
    if unknown:
        return None, ", ".join(unknown)
    return True, "merged on-disk policy matches, active persistent journal observed, logrotate set"


def _check_audit(runner: Runner) -> tuple[bool, str]:
    state = audit_module.inspect(runner)
    problems = []
    if not state["installed"]:
        problems.append("package missing")
    if not state["active"]:
        problems.append("auditd not active")
    if not state["rules_current"]:
        problems.append("99-lhm.rules missing or differs")
    return not problems, ", ".join(problems) if problems else "auditd active, rules current"


def _check_alert(runner: Runner) -> tuple[bool, str]:
    state = alert_module.inspect(runner)
    problems = []
    if not state["script_present"]:
        problems.append("alert script missing")
    if not (state["timer_present"] and state["service_present"]):
        problems.append("systemd units missing")
    if not state["active"]:
        problems.append("timer not active")
    return not problems, ", ".join(problems) if problems else "alert timer active"


def _check_backup(runner: Runner) -> tuple[bool, str]:
    state = backup_module.inspect(runner)
    problems = []
    if not state["script_present"]:
        problems.append("backup script missing")
    if not (state["timer_present"] and state["service_present"]):
        problems.append("systemd units missing")
    if not state["active"]:
        problems.append("timer not active")
    return not problems, ", ".join(problems) if problems else "backup timer active"


CHECKERS = {
    "updates": _check_updates,
    "ssh": _check_ssh,
    "firewall": _check_firewall,
    "fail2ban": _check_fail2ban,
    "sysctl": lambda _runner: _check_sysctl(),
    "sandbox": lambda _runner: _check_sandbox(),
    "logging": _check_logging,
    "audit": _check_audit,
    "alert": _check_alert,
    "backup": _check_backup,
}


def _handle_check(args: argparse.Namespace, runner: Runner, as_json: bool) -> int:
    rows = []
    row_colors: list[RowColor] = []
    conflict = False
    for module in MODULES:
        checker = CHECKERS.get(module.name)
        if checker is None:
            if module.name == "services":
                rows.append([module.name, "manual", "interactive: apply cleanup-services"])
                row_colors.append(None)
            else:
                rows.append([module.name, "UNKNOWN", "not implemented"])
                row_colors.append([None, Color.YELLOW])
            continue
        ok, detail = checker(runner)
        if ok == "conflict":
            conflict = True
            ok = False
        state = "UNKNOWN" if ok is None else "OK" if ok else "needs-change"
        rows.append([module.name, state, detail])
        row_colors.append([None, _judge(ok)])
    if as_json:
        print_json([{"area": a, "state": s, "detail": d} for a, s, d in rows])
    else:
        print_table(["area", "state", "detail"], rows, row_colors=row_colors)
    return EXIT_FAIL if conflict or any(state == "UNKNOWN" for _, state, _ in rows) else EXIT_OK


def _managed_rollback_path(value: str) -> Path:
    from lhm.modules import caddy

    path = Path(value)
    if path in {caddy.CADDYFILE, caddy.INSTALL_HOLD}:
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


def _handle_rollback(args: argparse.Namespace, runner: Runner) -> int:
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


def _handle_ssh_watchdog(args: argparse.Namespace, runner: Runner, as_json: bool) -> int:
    # Keep report step names stable; the command path is for operator instructions.
    name = f"ssh-{args.ssh_action}"
    command = f"apply ssh-hardening {args.ssh_action}"
    recovering = args.ssh_action == "recover"
    if recovering:
        action = (
            f"resolve failed or interrupted SSH watchdog transaction {args.txid!r}; "
            "finalize a verified outcome, or restore pre-change SSH configuration and listeners"
        )
        hint = _SSH_RECOVER_HINT
        operation = ssh_module.recover_failed_watchdog
    else:
        action = f"disarm SSH watchdog transaction {args.txid!r}"
        hint = _SSH_CONFIRM_HINT
        operation = ssh_module.confirm_watchdog
    if runner.dry_run:
        results = [StepResult(name, Status.PLANNED, f"Would {action}. {hint}")]
    elif not is_root():
        results = [StepResult(name, Status.FAIL, f"{command} requires root")]
    else:
        plan = [f"Plan ({command}): {action}", f"  - {hint}"]
        try:
            with redirect_stdout(sys.stderr) if as_json else nullcontext():
                confirmed = confirm_once(plan, allow_bypass=False)
        except KeyboardInterrupt:
            if not recovering:
                raise
            confirmed = False
        if not confirmed:
            results = [StepResult(name, Status.ABORTED, "confirmation not granted")]
        else:
            try:
                results = operation(runner, args.txid)
            except (ssh_watchdog.WatchdogError, ssh_module.SshError, CommandError, OSError) as exc:
                results = [StepResult(name, Status.FAIL, str(exc))]
    print_steps(results, as_json=as_json)
    if any(result.status is Status.ABORTED for result in results):
        return EXIT_ABORT
    return EXIT_FAIL if any(result.status is Status.FAIL for result in results) else EXIT_OK


def _run_module(
    name: str, runner: Runner, as_json: bool, *, enroll: bool = False, **options: Any
) -> int:
    module = resolve(name)
    if module is None:
        print(f"lhm: unknown module: {name}", file=sys.stderr)
        return EXIT_USAGE
    if not module.implemented:
        print(f"lhm: module '{name}' not yet implemented", file=sys.stderr)
        return EXIT_USAGE
    if not runner.dry_run and not is_root():
        print("lhm: apply requires root (refusing; use --dry-run to plan)", file=sys.stderr)
        return EXIT_FAIL
    # Keep progress separate from the terminal hardening results.
    hardening = name == "ssh" and options.get("command") == "ssh-hardening"
    redirect_progress = (hardening and (as_json or not runner.dry_run)) or (
        name in {"app-service", "swap"} and as_json
    )
    try:
        with redirect_stdout(sys.stderr) if redirect_progress else nullcontext():
            if runner.dry_run:
                print("dry-run: no changes will be made")
            apply = app_enroll_module.enroll if enroll else module.apply
            results = apply(runner, **options)
    except ssh_module.HardeningWaitInterrupted as exc:
        print_steps(exc.results, as_json=as_json)
        return 130
    print_steps(results, as_json=as_json)
    if any(r.status is Status.ABORTED for r in results):
        return EXIT_ABORT
    return EXIT_FAIL if any(r.status is Status.FAIL for r in results) else EXIT_OK


def _apply_all_options(args: argparse.Namespace) -> dict[str, dict[str, Any]]:
    """Per-module options for ``apply all`` (DESIGN.md order, ssh conditional)."""
    options: dict[str, dict[str, Any]] = {
        "updates": {"security_only": bool(args.security_only)},
        "firewall": {"allow": list(args.allow)},
        "fail2ban": {
            "bantime": args.bantime,
            "findtime": args.findtime,
            "maxretry": args.maxretry,
            "caddy": bool(args.caddy),
            "caddy_maxretry": args.caddy_maxretry,
        },
        "alert": {"webhook": args.webhook},
        "backup": {"target": args.target, "keep": args.keep},
    }
    if args.ssh_user:
        options["ssh"] = {
            "command": "ssh-user",
            "user": args.ssh_user,
            "key": args.key,
            "sudo": bool(args.sudo),
        }
    return options


def _handle_apply_all(args: argparse.Namespace, runner: Runner, as_json: bool) -> int:
    if not args.webhook or not args.target:
        print(
            "lhm: apply all needs --webhook URL and --target PATH "
            "(refusing to skip the alert/backup gates)",
            file=sys.stderr,
        )
        return EXIT_USAGE
    if bool(args.ssh_user) != bool(args.key):
        print(
            "lhm: --ssh-user and --key must be passed together (apply all)",
            file=sys.stderr,
        )
        return EXIT_USAGE
    options = _apply_all_options(args)
    if not runner.dry_run and not is_root():
        print("lhm: apply requires root (refusing; use --dry-run to plan)", file=sys.stderr)
        return EXIT_FAIL
    if runner.dry_run:
        print("dry-run: no changes will be made")
    if "ssh" not in options:
        print(
            "lhm: ssh skipped: pass --ssh-user NAME --key FILE to include it "
            "(ssh-hardening is never run without a key)",
            file=sys.stderr,
        )
    for name in APPLY_ALL_ORDER:
        module = resolve(name)
        if module is None:
            print(f"lhm: unknown module: {name}", file=sys.stderr)
            return EXIT_USAGE
        if name == "ssh" and name not in options:
            continue
        print(f"== {name} ==", flush=True)
        results = module.apply(runner, **options.get(name, {}))
        print_steps(results, as_json=as_json)
        if any(result.status is Status.ABORTED for result in results):
            print(
                f"lhm: apply all aborted at '{name}'; earlier steps may already have changed "
                "the system; exit 3",
                file=sys.stderr,
            )
            return EXIT_ABORT
        if any(result.status is Status.FAIL for result in results):
            print(
                f"lhm: apply all stopped at '{name}' (FAIL); "
                "inspect the failed step and use 'lhm rollback FILE' where a path is named",
                file=sys.stderr,
            )
            return EXIT_FAIL
    return EXIT_OK


def _handle_apply(args: argparse.Namespace, runner: Runner, as_json: bool) -> int:
    if args.module == "all":
        return _handle_apply_all(args, runner, as_json)
    options: dict[str, Any] = {}
    name = args.module
    if name == "ssh-user":
        options["command"] = "ssh-user"
        options["user"] = args.user
        options["key"] = args.key
        options["sudo"] = args.sudo
        name = "ssh"
    elif name == "ssh-hardening":
        if args.ssh_action in ("confirm", "recover"):
            return _handle_ssh_watchdog(args, runner, as_json)
        options["command"] = "ssh-hardening"
        options["port"] = getattr(args, "port", ssh_module.DEFAULT_PORT)
        options["allow_users"] = list(getattr(args, "allow_user", ()))
        if hasattr(args, "ssh_user"):
            options["ssh_user"] = args.ssh_user
        name = "ssh"
    elif name == "cleanup-services":
        options["select"] = getattr(args, "select", "")
        name = "services"
    elif name == "updates":
        if args.maintenance_window is None:
            options["security_only"] = args.security_only
        else:
            options.update(
                maintenance_window=args.maintenance_window,
                timezone=args.timezone,
            )
    elif name == "firewall":
        options["allow"] = list(args.allow)
        options["standalone"] = True
    elif name == "fail2ban":
        options["bantime"] = args.bantime
        options["findtime"] = args.findtime
        options["maxretry"] = args.maxretry
        options["caddy"] = bool(args.caddy)
        options["caddy_maxretry"] = args.caddy_maxretry
        options["caddy_direct"] = args.caddy_direct
        options["caddy_protected_paths"] = tuple(args.caddy_protected_path)
        options["caddy_revoke_direct"] = args.caddy_revoke_direct
    elif name == "sandbox":
        options["services"] = list(args.services)
    elif name == "logging" and args.profile is not None:
        options["profile"] = args.profile
    elif name == "alert":
        options["webhook"] = args.webhook
    elif name == "backup":
        options["target"] = args.target
        options["keep"] = args.keep
    elif name == "caddy":
        options["site"] = args.site
        options["upstream"] = args.upstream
    elif name == "app-service":
        return _run_module(
            name,
            runner,
            as_json,
            enroll=args.enroll,
            unit=args.unit,
            user=args.user,
            group=args.group,
            state_directory=args.state_directory,
        )
    return _run_module(name, runner, as_json, **options)


def _handle_docker_policy(path: Path, as_json: bool) -> int:
    preview = {"applied": False, "host_evidence": "not_collected"}
    try:
        policy = docker_policy.load_policy(path)
    except docker_policy.PolicyError as exc:
        if as_json:
            print_json(
                {
                    **preview,
                    "status": "invalid_policy",
                    "dry_run": True,
                    "enforcement_verified": False,
                    "error": str(exc),
                }
            )
        else:
            print(f"lhm: Docker policy: {exc}", file=sys.stderr)
        return EXIT_FAIL

    plan = docker_policy.plan(policy)
    if as_json:
        print_json({**plan, **preview})
        return EXIT_OK

    print(f"Docker firewall policy preview (dry-run only): {plan['status']}")
    print("No host evidence collected; no rules applied; protection not verified.")
    print(plan["scope"])
    print(plan["intended_effect"])
    for rule, report in zip(policy, plan["rules"], strict=True):
        print(
            f"{rule.ingress_iface} {rule.published_ip} {rule.published_port}/{rule.proto}: "
            f"{report['status']}"
        )
        print(f"  Source CIDRs: {', '.join(rule.source_cidrs)}")
        if report["blockers"]:
            print(f"  Blockers: {', '.join(report['blockers'])}")
    print(f"Internet reachability: {plan['internet_reachability']} (not tested)")
    print(plan["recommendation"])
    return EXIT_OK


def _handle_waf_preview(path: Path, as_json: bool) -> int:
    preview = {
        "dry_run": True,
        "applied": False,
        "candidate_verified": False,
        "host_evidence": "not_collected",
        "enforcement_verified": False,
    }
    try:
        policy = waf_policy.read_policy(path)
        if policy is None:
            raise waf_policy.PolicyError("WAF policy file is missing")
    except waf_policy.PolicyError as exc:
        if as_json:
            print_json({**preview, "status": "invalid_policy", "error": str(exc)})
        else:
            print(f"lhm: WAF policy: {exc}", file=sys.stderr)
        return EXIT_FAIL

    reason = "No qualified live deployment transaction or real VM acceptance."
    try:
        waf_module.render_candidate(current=None, policy=policy, opted_in=True)
    except waf_module.WafError as exc:
        reason = f"{exc}. {reason}"
    if as_json:
        print_json(
            {
                **preview,
                "status": "blocked",
                "site": policy.site,
                "route": policy.route,
                "method": policy.method,
                "peer_mode": policy.peer_mode,
                "limit": policy.limit,
                "window_seconds": policy.window_seconds,
                "body_max_bytes": policy.body_max_bytes,
                "artifact_sha256": policy.artifact_sha256,
                "expected_modules": policy.expected_modules,
                "reason": reason,
            }
        )
    else:
        print(f"WAF policy preview (dry-run only): blocked for {policy.site}")
        print(f"  {policy.method} {policy.route} ({policy.peer_mode} peer)")
        print(
            f"  Limit: {policy.limit} per {policy.window_seconds}s; "
            f"body cap: {policy.body_max_bytes} bytes"
        )
        print("No host evidence collected; nothing applied; protection not verified.")
        print(reason)
    return EXIT_OK


def _handle_singbox(args: argparse.Namespace, runner: Runner, as_json: bool) -> int:
    if not runner.dry_run and not is_root():
        print(
            f"lhm: {args.command} requires root (refusing; use --dry-run to plan)", file=sys.stderr
        )
        return EXIT_FAIL
    with redirect_stdout(sys.stderr) if as_json else nullcontext():
        if runner.dry_run:
            print("dry-run: no changes will be made")
        if getattr(args, "rollback", False):
            results = singbox_module.lifecycle(
                runner, action="update", mode=args.mode, rollback=True
            )
        else:
            domains = getattr(args, "domains", None)
            reality = getattr(args, "reality", None)
            display = (
                (domains is not None or reality is not None)
                and not as_json
                and not runner.dry_run
                and not runner.verbose
                and all(
                    stream is not None and stream.isatty()
                    for stream in (sys.stdin, sys.stdout, sys.stderr)
                )
            )
            results = singbox_module.lifecycle(
                runner,
                action=args.command,
                mode=args.mode,
                config=getattr(args, "config", None),
                domains=domains,
                display_credentials=display,
                **({"reality": reality} if reality is not None else {}),
            )
    print_steps(results, as_json=as_json)
    if any(result.status is Status.ABORTED for result in results):
        return EXIT_ABORT
    return EXIT_FAIL if any(result.status is Status.FAIL for result in results) else EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "apply" and args.module == "ssh-hardening" and args.ssh_action:
        for flag in ("--port", "--allow-user", "--ssh-user"):
            if hasattr(args, flag[2:].replace("-", "_")):
                parser.error(f"{flag} cannot be used with apply ssh-hardening {args.ssh_action}")
    if args.command == "install":
        vless, trojan = args.vless_domain, args.trojan_domain
        if (vless is None) != (trojan is None):
            parser.error("--vless-domain and --trojan-domain must be supplied together")
        if args.config is not None and args.mode != "service":
            parser.error("--config requires --type service")
        if vless is not None and trojan is not None:
            if args.mode != "service" or args.config is not None:
                parser.error("domain flags require --type service and cannot be used with --config")
            try:
                args.domains = singbox_module.validate_domains((vless, trojan))
            except singbox_module.SingboxError as exc:
                parser.error(str(exc))
        if args.with_reality and vless is None:
            parser.error("--with-reality requires --type service and both domain flags")
    if args.command in {"install", "configure"}:
        endpoint, name, target = (
            args.reality_endpoint,
            args.reality_server_name,
            args.reality_handshake_target,
        )
        if args.command == "configure" or args.with_reality:
            if endpoint is None or name is None or target is None:
                parser.error(
                    "REALITY requires --reality-endpoint, --reality-server-name "
                    "and --reality-handshake-target"
                )
            try:
                args.reality = RealitySettings(endpoint, name, target)
            except ValueError as exc:
                parser.error(str(exc))
        elif any(value is not None for value in (endpoint, name, target)):
            parser.error("REALITY settings require --with-reality on install")
    waf_preview = args.command == "apply" and args.module == "waf"
    if waf_preview and not args.dry_run:
        parser.error("apply waf requires --dry-run; live WAF changes are unavailable")
    if getattr(args, "public_ip", False) and args.dry_run:
        parser.error("--public-ip cannot be used with --dry-run")
    docker_policy_file = getattr(args, "docker_policy", None)
    if docker_policy_file is not None and not args.dry_run:
        parser.error("--docker-policy requires --dry-run (preview only)")
    if args.command == "apply" and args.module == "updates":
        if args.restart_service is not None:
            parser.error("--restart-service: automatic restart not supported; omit for report-only")
        if args.maintenance_window is None and args.timezone is not None:
            parser.error("--timezone requires --maintenance-window")
        if args.maintenance_window is not None and args.timezone is None:
            parser.error("--maintenance-window requires --timezone")
    if (
        args.command == "apply"
        and args.module == "fail2ban"
        and args.caddy_direct != bool(args.caddy_protected_path)
    ):
        parser.error("--caddy-direct and --caddy-protected-path must be used together")
    if args.command == "apply" and args.module == "app-service":
        stem = args.unit.removesuffix(".service")
        for flag, value in (
            ("--user", args.user),
            ("--group", args.group),
            ("--state-directory", args.state_directory),
        ):
            if value is not None and value != stem:
                parser.error(f"{flag} must match the application service unit stem")
    as_json = bool(args.json)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    # --json stays machine-readable: no command echo or change lines mixed in.
    colors.configure(
        getattr(args, "color", "auto"), verbose=bool(args.verbose), quiet=as_json
    )
    try:
        with mutation_mode(dry_run=bool(args.dry_run)):
            if waf_preview:
                return _handle_waf_preview(args.policy, as_json)
            if docker_policy_file is not None:
                return _handle_docker_policy(docker_policy_file, as_json)
            runner = Runner(dry_run=not mutations_allowed(), verbose=bool(args.verbose))
            if args.command == "query":
                return _handle_query(args, runner, as_json)
            if args.command == "check":
                return _handle_check(args, runner, as_json)
            if args.command == "rollback":
                return _handle_rollback(args, runner)
            if args.command in _SINGBOX_ACTIONS:
                return _handle_singbox(args, runner, as_json)
            return _handle_apply(args, runner, as_json)
    except NotImplementedError as exc:
        print(f"lhm: module '{exc}' not yet implemented", file=sys.stderr)
        return EXIT_USAGE
    except CommandError as exc:
        print(f"lhm: {exc}", file=sys.stderr)
        return EXIT_FAIL
    except DistroError as exc:
        print(f"lhm: {exc}", file=sys.stderr)
        return EXIT_FAIL
    except KeyboardInterrupt:
        print("lhm: interrupted", file=sys.stderr)
        return 130
