"""argparse assembly and exit codes for the ``lhm`` CLI."""

import argparse
from pathlib import Path

from lhm.core import colors
from lhm.modules import MODULES
from lhm.modules import backup as backup_module
from lhm.modules import fail2ban as fail2ban_module

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2
# Nothing was applied because the user (or a non-TTY stdin) refused the
# confirmation. Distinct from 0 (automation must not read "hardened") and from
# 1 (nothing failed; there is nothing to roll back).
EXIT_ABORT = 3

SSH_CONFIRM_HINT = "Run only after an independent, non-multiplexed SSH key login."
SSH_RECOVER_HINT = "Run from the console: your SSH connection may drop."
SINGBOX_ACTIONS = ("install", "configure", "update", "uninstall")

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

    restrict = commands.add_parser(
        "docker-restrict", allow_abbrev=False, help="temporary Docker restriction (local console)"
    )
    restrict.add_argument("policy", metavar="FILE", type=Path)
    restrict.add_argument("--confirm-temporary", action="count", required=True)

    persistent = commands.add_parser(
        "docker-policy", allow_abbrev=False, help="experimental manual Docker policy lifecycle"
    )
    actions = persistent.add_subparsers(dest="action", required=True)
    for action in ("install", "status", "recover", "remove"):
        leaf = actions.add_parser(action, allow_abbrev=False)
        if action == "install":
            leaf.add_argument("policy", metavar="FILE", type=Path)
        if action != "status":
            leaf.add_argument("--confirm-persistent", action="count", required=True)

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

    for action in SINGBOX_ACTIONS:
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
                description=SSH_CONFIRM_HINT,
            )
            ssh_confirm.add_argument("txid", metavar="ID", help="SSH watchdog transaction ID")
            _add_global_flags(ssh_confirm, suppress=True)

            ssh_recover = ssh_actions.add_parser(
                "recover",
                help="recover a failed or interrupted SSH watchdog transaction (root only)",
                description=SSH_RECOVER_HINT,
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
                action="append",
                metavar="FILE",
                type=Path,
                help="preview a Docker firewall policy (requires --dry-run; never applies rules)",
            )
            leaf.add_argument(
                "--docker-exposure",
                action="append",
                metavar="FILE",
                type=Path,
                help="match offline exposure query JSON (requires --dry-run and --docker-policy)",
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
            webhook_src = leaf.add_mutually_exclusive_group()
            webhook_src.add_argument(
                "--webhook-file",
                default="",
                metavar="PATH",
                help="private file (0600) containing the https:// webhook URL (recommended)",
            )
            webhook_src.add_argument(
                "--webhook",
                default="",
                metavar="URL",
                help=(
                    "https:// webhook URL (exposes secret in argv; "
                    "prefer --webhook-file or prompt)"
                ),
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
    webhook_src = all_parser.add_mutually_exclusive_group()
    webhook_src.add_argument(
        "--webhook-file",
        default="",
        metavar="PATH",
        help="private file (0600) containing the https:// alert webhook URL (recommended)",
    )
    webhook_src.add_argument(
        "--webhook",
        default="",
        metavar="URL",
        help="https:// URL for the alert timer (exposes secret in argv; prefer --webhook-file)",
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
