"""Query aggregation and reporting."""

import argparse
import json
from collections.abc import Mapping, Sequence
from typing import Any, Callable

from lhm.cli_parser import EXIT_OK
from lhm.core import checks
from lhm.core.colors import Color
from lhm.core.distro import DistroError
from lhm.core.report import RowColor, print_json, print_table
from lhm.core.runner import Runner
from lhm.modules import app_service as app_service_module
from lhm.modules import audit as audit_module
from lhm.modules import exposure
from lhm.modules import fail2ban as fail2ban_module
from lhm.modules import firewall as firewall_module
from lhm.modules import logging as logging_module
from lhm.modules import services as services_module
from lhm.modules import ssh as ssh_module
from lhm.modules import sysctl as sysctl_module
from lhm.modules import updates as updates_module

type _Payload = Mapping[str, object] | Sequence[Mapping[str, object]]
type QueryTable[T = Mapping[str, object]] = tuple[list[str], list[list[str]], T, list[RowColor]]


def _flag(value: bool | None) -> str:
    return "unknown" if value is None else ("yes" if value else "no")


def verdict_color(ok: bool | None) -> Color:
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
    expected_port = str(state.get("expected_port", ssh_module.DEFAULT_PORT))
    row_colors = []
    for key in keys:
        value = payload[key]
        if value == "unavailable":
            ok = None
        elif key == "port":
            ok = value == expected_port
        else:
            ok = SSHD_TARGETS[key](value)
        row_colors.append([None, verdict_color(ok)])
    rows.append(["99-lhm drop-in", dropin_status])
    row_colors.append(dropin_color)
    rows.extend(user_rows)
    row_colors.extend([None, None])
    return ["setting", "effective value"], rows, payload, row_colors


_CADDY_INGRESS_RETENTION = "existing rules remain if Caddy is removed"


def _query_ufw(runner: Runner) -> QueryTable[dict[str, object]]:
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
    rows.extend(
        [
            ["managed Caddy ingress", ", ".join(ingress) or "not verified; no automatic rules"],
            ["ingress retention", _CADDY_INGRESS_RETENTION],
        ]
    )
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
            "unverifiable"
            if state["jail_current"] is None
            else ("current" if state["jail_current"] else "missing or differs"),
        ],
        ["dbfile present", "unverifiable" if dbfile_ok is None else _flag(dbfile_ok)],
    ]
    row_colors: list[RowColor] = [
        [None, verdict_color(None if installed is None else bool(installed))],
        [None, verdict_color(bool(state["active"]))],
        [None, verdict_color(state["jail_current"])],
        # bantime.increment silently does nothing without a dbfile.
        [None, verdict_color(dbfile_ok)],
    ]

    sshd_targets = (
        ("bantime", "28800"),
        ("maxretry", "3"),
        ("findtime", "1800"),
    )
    for key, want in sshd_targets:
        value = fail2ban_module.jail_setting(runner, "sshd", key)
        rows.append([f"sshd {key}", value if value is not None else "unavailable"])
        row_colors.append([None, verdict_color(None if value is None else value == want)])
        payload[f"sshd_{key}"] = value

    increment = fail2ban_module.jail_increment_active(runner, "sshd")
    rows.append(["sshd bantime.increment", _flag(increment)])
    row_colors.append([None, verdict_color(increment)])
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
        row_colors.append([None, verdict_color(filter_ok)])
    if caddy_enabled:
        if isinstance(caddy_jail, str):
            rows.append(["caddy jail", caddy_jail])
            row_colors.append(None)
        live = caddy_live if isinstance(caddy_live, bool) else None
        rows.append(["caddy jail live", _flag(live)])
        row_colors.append([None, verdict_color(live)])
    if state["legacy_jail_local_present"] is None:
        rows.append(["legacy jail.local", "unverifiable"])
        row_colors.append([None, verdict_color(None)])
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
        [s.name, _flag(s.active), _flag(s.enabled), "yes" if s.installed else "no"] for s in states
    ]
    for item in listing["candidates"]:
        rows.append([item["unit"], "review", "-", item["package"]])
    payload: dict[str, Any] = {
        "essential": essential,
        "cleanup_candidates": listing["candidates"],
    }
    return ["service", "active", "enabled", "present"], rows, payload, []


def _query_ports(runner: Runner) -> QueryTable[Sequence[Mapping[str, object]]]:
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
    payload: dict[str, str | bool | None] = {
        key: checks.sysctl_value(key) for key in checks.SYSCTL_KEYS
    }
    rows = [[key, value if value is not None else "unavailable"] for key, value in payload.items()]
    row_colors: list[RowColor] = []
    for key, value in payload.items():
        want = SYSCTL_TARGETS.get(key)
        if want is None:
            row_colors.append(None)
            continue
        row_colors.append([None, verdict_color(None if value is None else value == want)])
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
        [None, verdict_color(None if state["active"] is None else bool(state["active"]))],
        [None, verdict_color(None if state["installed"] is None else bool(state["installed"]))],
        [None, verdict_color(bool(state["rules_current"]))],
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
    ]
    row_colors: list[RowColor] = [
        [None, verdict_color(installed)],
        [None, verdict_color(active)],
        [None, verdict_color(conf_current)],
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


def handle_query(args: argparse.Namespace, runner: Runner, as_json: bool) -> int:
    if args.target == "app-service":
        payload = app_service_module.query(runner, args.unit)
        rows = [[key, str(value)] for key, value in payload.items()]
        print_table(["key", "value"], rows, as_json=as_json, payload=payload)
        return EXIT_OK
    if getattr(args, "view", None) == "exposure":
        return _query_exposure(runner, firewall=args.target == "firewall", as_json=as_json)
    builders: dict[str, Callable[[], QueryTable[_Payload]]] = {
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
    builders: dict[str, Callable[[], QueryTable[_Payload]]],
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
