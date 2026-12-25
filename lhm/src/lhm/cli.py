"""Global guards and command dispatch for the ``lhm`` CLI."""

import argparse
import getpass
import logging
import sys
from contextlib import nullcontext, redirect_stdout
from pathlib import Path
from typing import Any

from lhm import checkers, cli_query, cli_rollback
from lhm.cli_parser import (
    EXIT_ABORT,
    EXIT_FAIL,
    EXIT_OK,
    EXIT_USAGE,
    SINGBOX_ACTIONS,
    SSH_CONFIRM_HINT,
    SSH_RECOVER_HINT,
    build_parser,
)
from lhm.core import colors, waf_policy
from lhm.core.colors import Color
from lhm.core.confirm import confirm_once, is_root
from lhm.core.distro import DistroError
from lhm.core.mutations import mutation_mode, mutations_allowed
from lhm.core.report import RowColor, Status, StepResult, print_json, print_steps, print_table
from lhm.core.runner import CommandError, Runner
from lhm.core.singbox_reality import RealitySettings
from lhm.modules import (
    APPLY_ALL_ORDER,
    MODULES,
    docker_policy,
    fail2ban_policy,
    resolve,
    ssh_config,
    ssh_watchdog,
)
from lhm.modules import alert as alert_module
from lhm.modules import app_enroll as app_enroll_module
from lhm.modules import backup as backup_module
from lhm.modules import firewall as firewall_module
from lhm.modules import singbox as singbox_module
from lhm.modules import ssh as ssh_module
from lhm.modules import waf as waf_module


def _handle_check(args: argparse.Namespace, runner: Runner, as_json: bool) -> int:
    rows = []
    row_colors: list[RowColor] = []
    conflict = False
    for module in MODULES:
        checker = checkers.CHECKERS.get(module.name)
        if checker is None:
            if module.name == "services":
                rows.append([module.name, "manual", "interactive: apply cleanup-services"])
                row_colors.append(None)
            else:
                rows.append([module.name, "UNKNOWN", "not implemented"])
                row_colors.append([None, Color.YELLOW])
            continue
        try:
            ok, detail = checker(runner)
        except UnicodeDecodeError:
            ok, detail = None, "config file is not valid UTF-8"
        except OSError as exc:
            ok, detail = None, f"unreadable state: {exc.strerror or type(exc).__name__}"
        if ok == "conflict":
            conflict = True
            ok = False
        state = "UNKNOWN" if ok is None else "OK" if ok else "needs-change"
        rows.append([module.name, state, detail])
        row_colors.append([None, cli_query.verdict_color(ok)])
    if as_json:
        print_json([{"area": a, "state": s, "detail": d} for a, s, d in rows])
    else:
        print_table(["area", "state", "detail"], rows, row_colors=row_colors)
    return EXIT_FAIL if conflict or any(state == "UNKNOWN" for _, state, _ in rows) else EXIT_OK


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
        hint = SSH_RECOVER_HINT
        operation = ssh_module.recover_failed_watchdog
    else:
        action = f"disarm SSH watchdog transaction {args.txid!r}"
        hint = SSH_CONFIRM_HINT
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
    # Keep progress separate from the terminal hardening results and JSON output.
    hardening = name == "ssh" and options.get("command") == "ssh-hardening"
    redirect_progress = as_json or (hardening and not runner.dry_run)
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


def _stdin_is_tty() -> bool:
    return sys.stdin is not None and sys.stdin.isatty()


def _resolve_webhook(args: argparse.Namespace) -> tuple[str | None, str | None]:
    """Resolve webhook URL from --webhook-file, --webhook (with warning), or TTY prompt."""
    webhook_file = getattr(args, "webhook_file", "")
    webhook = getattr(args, "webhook", "")
    if webhook_file:
        try:
            return alert_module.read_webhook_file(webhook_file), None
        except alert_module.WebhookError as exc:
            return None, str(exc)
    if webhook:
        print(
            "lhm: warning: --webhook on the command line exposes secrets in process listings; "
            "prefer --webhook-file or interactive prompt",
            file=sys.stderr,
        )
        return webhook, None
    if _stdin_is_tty():
        try:
            entered = getpass.getpass("Webhook URL (https://): ").strip()
        except EOFError:
            return None, "no webhook URL provided"
        if not entered:
            return None, "no webhook URL provided"
        return entered, None
    return None, None


def _validate_apply_all_args(args: argparse.Namespace, webhook: str) -> str | None:
    """Validate all ``apply all`` parameters upfront before any module runs."""
    try:
        alert_module.validate_webhook(webhook)
        target_dir = backup_module.validate_target(args.target)
        backup_module.preflight_target(target_dir)
        if args.keep < 1:
            return f"invalid --keep {args.keep}: must be >= 1"
        fail2ban_policy.time_value("bantime", args.bantime)
        fail2ban_policy.time_value("findtime", args.findtime)
        fail2ban_policy.retry_value("maxretry", args.maxretry)
        fail2ban_policy.retry_value("caddy_maxretry", args.caddy_maxretry)
        for rule in args.allow:
            firewall_module.parse_allow(rule)
        if args.ssh_user and not ssh_config.USER_RE.fullmatch(args.ssh_user):
            return f"invalid --ssh-user {args.ssh_user!r}"
    except (
        alert_module.WebhookError,
        backup_module.TargetError,
        fail2ban_policy.JailError,
        firewall_module.RuleError,
    ) as exc:
        return str(exc)
    return None


def _apply_all_options(args: argparse.Namespace, *, webhook: str) -> dict[str, dict[str, Any]]:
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
        "alert": {"webhook": webhook},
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
    if not args.target or (
        not args.webhook_file and not args.webhook and not _stdin_is_tty()
    ):
        print(
            "lhm: apply all needs --webhook-file PATH (or --webhook URL) and --target PATH "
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
    webhook, webhook_err = _resolve_webhook(args)
    if webhook_err is not None:
        print(f"lhm: {webhook_err}", file=sys.stderr)
        return EXIT_USAGE
    if webhook is None:
        print(
            "lhm: apply all needs --webhook-file PATH (or --webhook URL) and --target PATH "
            "(refusing to skip the alert/backup gates)",
            file=sys.stderr,
        )
        return EXIT_USAGE
    arg_err = _validate_apply_all_args(args, webhook)
    if arg_err is not None:
        print(f"lhm: {arg_err}", file=sys.stderr)
        return EXIT_USAGE
    options = _apply_all_options(args, webhook=webhook)
    if not runner.dry_run and not is_root():
        print("lhm: apply requires root (refusing; use --dry-run to plan)", file=sys.stderr)
        return EXIT_FAIL
    progress_stream = sys.stderr if as_json else sys.stdout
    if runner.dry_run:
        print("dry-run: no changes will be made", file=progress_stream)
    if "ssh" not in options:
        print(
            "lhm: ssh skipped: pass --ssh-user NAME --key FILE to include it "
            "(ssh-hardening is never run without a key)",
            file=sys.stderr,
        )
    all_results: list[StepResult] = []
    for name in APPLY_ALL_ORDER:
        module = resolve(name)
        if module is None:
            if as_json and all_results:
                print_steps(all_results, as_json=True)
            print(f"lhm: unknown module: {name}", file=sys.stderr)
            return EXIT_USAGE
        if name == "ssh" and name not in options:
            continue
        print(f"== {name} ==", file=progress_stream, flush=True)
        with redirect_stdout(sys.stderr) if as_json else nullcontext():
            results = module.apply(runner, **options.get(name, {}))
        if as_json:
            all_results.extend(results)
        else:
            print_steps(results, as_json=False)
        if any(result.status is Status.ABORTED for result in results):
            if as_json:
                print_steps(all_results, as_json=True)
            print(
                f"lhm: apply all aborted at '{name}'; earlier steps may already have changed "
                "the system; exit 3",
                file=sys.stderr,
            )
            return EXIT_ABORT
        if any(result.status is Status.FAIL for result in results):
            if as_json:
                print_steps(all_results, as_json=True)
            print(
                f"lhm: apply all stopped at '{name}' (FAIL); "
                "inspect the failed step and use 'lhm rollback FILE' where a path is named",
                file=sys.stderr,
            )
            return EXIT_FAIL
    if as_json:
        print_steps(all_results, as_json=True)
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
        webhook, webhook_err = _resolve_webhook(args)
        if webhook_err is not None:
            print_steps([StepResult("validate webhook", Status.FAIL, webhook_err)], as_json=as_json)
            return EXIT_FAIL
        if webhook is None:
            print(
                "lhm: apply alert requires --webhook-file PATH (recommended), --webhook URL, "
                "or an interactive terminal",
                file=sys.stderr,
            )
            return EXIT_USAGE
        options["webhook"] = webhook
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


def _handle_docker_policy(path: Path, as_json: bool, exposure: Path | None = None) -> int:
    preview = {"applied": False, "host_evidence": "not_collected"}
    source = "policy"
    inventory = None
    try:
        policy = docker_policy.load_policy(path)
        if exposure is not None:
            source = "exposure"
            inventory = docker_policy.load_exposure(exposure)
            preview["host_evidence"] = "offline_snapshot"
    except docker_policy.PolicyError as exc:
        if as_json:
            print_json(
                {
                    **preview,
                    "status": f"invalid_{source}",
                    "dry_run": True,
                    "enforcement_verified": False,
                    "error": str(exc),
                }
            )
        else:
            print(f"lhm: Docker {source}: {exc}", file=sys.stderr)
        return EXIT_FAIL

    plan = docker_policy.plan(policy, inventory)
    if as_json:
        print_json({**plan, **preview})
        return EXIT_OK

    print(f"Docker firewall policy preview (dry-run only): {plan['status']}")
    if inventory is None:
        print("No host evidence collected; no rules applied; protection not verified.")
    else:
        print("host_evidence=offline_snapshot; no rules applied; protection not verified.")
    print(plan["scope"])
    print(plan["intended_effect"])
    for rule, report in zip(policy, plan["rules"], strict=True):
        print(
            f"{rule.ingress_iface} {rule.published_ip} {rule.published_port}/{rule.proto}: "
            f"{report['status']}"
        )
        print(f"  Source CIDRs: {', '.join(rule.source_cidrs)}")
        if inventory is not None:
            print(f"  Matched publications: {report['matched_publications']}")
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
    if args.command == "docker-policy":
        if args.action != "status" and args.confirm_persistent != 1:
            parser.error("--confirm-persistent must be specified exactly once")
        if args.dry_run or args.json or args.verbose or not mutations_allowed():
            parser.error("docker-policy does not support dry-run, JSON or verbose mode")
        from lhm.modules import docker_persistent

        return docker_persistent.run(Runner(), args.action, getattr(args, "policy", None))
    if args.command == "docker-restrict":
        if args.confirm_temporary != 1:
            parser.error("--confirm-temporary must be specified exactly once")
        if args.dry_run or args.json or args.verbose or not mutations_allowed():
            parser.error("docker-restrict does not support dry-run, JSON or verbose mode")
        from lhm.modules import docker_restrict

        return docker_restrict.run(Runner(), args.policy)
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
    policies = getattr(args, "docker_policy", None) or []
    snapshots = getattr(args, "docker_exposure", None) or []
    if len(policies) > 1 or len(snapshots) > 1:
        parser.error("--docker-policy and --docker-exposure may each be specified only once")
    if snapshots and not policies:
        parser.error("--docker-exposure requires --docker-policy and --dry-run")
    if policies and not args.dry_run:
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
    if (
        args.command == "apply"
        and args.module == "alert"
        and not args.webhook_file
        and not args.webhook
        and not _stdin_is_tty()
    ):
        parser.error(
            "apply alert requires --webhook-file PATH (recommended), --webhook URL, "
            "or an interactive terminal"
        )
    as_json = bool(args.json)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    # --json stays machine-readable: no command echo or change lines mixed in.
    colors.configure(getattr(args, "color", "auto"), verbose=bool(args.verbose), quiet=as_json)
    try:
        with mutation_mode(dry_run=bool(args.dry_run)):
            if waf_preview:
                return _handle_waf_preview(args.policy, as_json)
            if policies:
                return _handle_docker_policy(
                    policies[0], as_json, snapshots[0] if snapshots else None
                )
            runner = Runner(dry_run=not mutations_allowed(), verbose=bool(args.verbose))
            if args.command == "query":
                return cli_query.handle_query(args, runner, as_json)
            if args.command == "check":
                return _handle_check(args, runner, as_json)
            if args.command == "rollback":
                return cli_rollback.handle_rollback(args, runner)
            if args.command in SINGBOX_ACTIONS:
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
    except UnicodeDecodeError:
        print("lhm: unreadable non-UTF-8 file encountered", file=sys.stderr)
        return EXIT_FAIL
    except KeyboardInterrupt:
        print("lhm: interrupted", file=sys.stderr)
        return 130
