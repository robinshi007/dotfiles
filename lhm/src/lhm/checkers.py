"""Module policy evaluators used by ``lhm check``."""

from collections.abc import Callable
from typing import Literal

from lhm.core.distro import DistroError
from lhm.core.runner import Runner
from lhm.modules import (
    alert as alert_module,
)
from lhm.modules import (
    audit as audit_module,
)
from lhm.modules import (
    backup as backup_module,
)
from lhm.modules import (
    fail2ban as fail2ban_module,
)
from lhm.modules import (
    firewall as firewall_module,
)
from lhm.modules import (
    logging as logging_module,
)
from lhm.modules import (
    sandbox as sandbox_module,
)
from lhm.modules import (
    ssh as ssh_module,
)
from lhm.modules import ssh_config
from lhm.modules import (
    sysctl as sysctl_module,
)
from lhm.modules import (
    updates as updates_module,
)

CheckVerdict = bool | Literal["conflict"] | None


def check_updates(runner: Runner) -> tuple[bool | None, str]:
    try:
        state = updates_module.inspect(runner)
    except DistroError as exc:
        return None, f"cannot probe: {exc}"
    problems: list[str] = []
    unknown: list[str] = []
    policy = state.get("maintenance_policy")
    windowed = isinstance(policy, dict) and policy.get("status") == "configured"
    if not windowed:
        if state["installed"] is False:
            problems.append("package missing")
        elif state["installed"] is None:
            unknown.append("package status unverified")
    if state.get("security_index_verified") is False:
        problems.append(str(state.get("security_source_error", "security index unverified")))
    elif state.get("security_source_error"):
        unknown.append(str(state["security_source_error"]))
    if state["apt_conf_current"] is None:
        unknown.append(str(state.get("apt_policy_error", "security policy unverified")))
    elif state["apt_conf_current"] is False:
        problems.append(str(state.get("apt_policy_error", "effective security policy differs")))
    if problems:
        return False, ", ".join(problems)
    if unknown:
        return None, ", ".join(unknown)
    return True, (
        "windowed security-only updates" if windowed else "security-only unattended upgrades"
    )


def check_ssh(runner: Runner) -> tuple[bool | None, str]:
    state = ssh_module.inspect(runner)
    problems: list[str] = []
    unknown: list[str] = []
    names = state["authorized_users"]
    unverified = state["unverified_managed_keys"]
    expected_port = state.get("expected_port", ssh_module.DEFAULT_PORT)
    if names is None:
        if state["dropin_present"] is None:
            unknown.append("99-lhm drop-in unreadable or unrecognized")
        else:
            problems.append("99-lhm drop-in unreadable or unrecognized")
    else:
        if not names:
            problems.append("no lhm-managed authorized users")
        elif unverified is None:
            unknown.append("managed SSH keys not probed")
        elif unverified:
            problems.append("unverified managed SSH keys: " + ", ".join(unverified))
        if not state["dropin_present"]:
            problems.append("99-lhm drop-in missing")
        elif not state["dropin_current"]:
            problems.append("99-lhm drop-in differs")
    effective = state["effective"]
    if effective["port"] == "unavailable":
        unknown.append("effective port unavailable")
    elif effective["port"] != str(expected_port):
        problems.append(f"effective port {effective['port']}")
    if effective["permitrootlogin"] == "unavailable":
        unknown.append("permitrootlogin unavailable")
    elif effective["permitrootlogin"] != "no":
        problems.append(f"permitrootlogin {effective['permitrootlogin']}")
    if effective["passwordauthentication"] == "unavailable":
        unknown.append("passwordauthentication unavailable")
    elif effective["passwordauthentication"] != "no":
        problems.append(f"passwordauthentication {effective['passwordauthentication']}")
    if effective.get("kbdinteractiveauthentication") == "yes" and not (
        ssh_config.requires_publickey_everywhere(effective)
    ):
        problems.append(f"kbdinteractiveauthentication {effective['kbdinteractiveauthentication']}")
    if effective.get("permitemptypasswords") == "yes":
        problems.append(f"permitemptypasswords {effective['permitemptypasswords']}")
    if problems:
        return False, ", ".join(problems + unknown)
    if unknown:
        return None, ", ".join(unknown)
    return True, f"key-only ssh on port {expected_port}"


def check_firewall(runner: Runner) -> tuple[bool | None, str]:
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


def check_fail2ban(runner: Runner) -> tuple[bool | None, str]:
    state = fail2ban_module.inspect(runner)
    problems: list[str] = []
    unknown: list[str] = []
    if state["installed"] is None:
        unknown.append("package status unverifiable")
    elif not state["installed"]:
        problems.append("package missing")
    config_unreadable = state["jail_current"] is None
    if config_unreadable:
        unknown.append(
            state.get("jail_dropin_error") or "jail.d/99-lhm.local unreadable or invalid UTF-8"
        )
    elif not state["jail_current"]:
        problems.append("jail.d/99-lhm.local missing or differs")
    ssh_ports = state.get("ssh_ports")
    jail_ports = state.get("sshd_jail_ports")
    action_ports = state.get("sshd_action_ports")
    nft_state = state.get("sshd_nft_state")
    nft_ports = state.get("sshd_nft_ports")
    nft_detail = state.get("sshd_nft_detail")
    if ssh_ports is None:
        unknown.append("effective SSH ports unverifiable")
    else:
        want_ports = set(ssh_ports)
        want_str = ",".join(str(p) for p in ssh_ports)
        if jail_ports is not None and not want_ports.issubset(jail_ports):
            have_str = ",".join(str(p) for p in jail_ports)
            problems.append(f"sshd jail port(s) {have_str} do not cover SSH port(s) {want_str}")
    if state["active"] is True:
        if action_ports is None:
            unknown.append("live sshd ban action port unverifiable")
        elif not action_ports:
            problems.append("live sshd jail has no ban actions loaded")
        elif ssh_ports is not None and not set(ssh_ports).issubset(action_ports):
            live_str = ",".join(str(p) for p in action_ports)
            want_str = ",".join(str(p) for p in ssh_ports)
            problems.append(
                f"live sshd ban action port(s) {live_str} do not cover SSH port(s) {want_str}"
            )
        if nft_state == "mismatch":
            problems.append(
                nft_detail
                or "sshd has active ban(s) but no nftables rule in inet f2b-table f2b-chain"
            )
        elif nft_state == "unverified":
            unknown.append(nft_detail or "nftables f2b-table/f2b-chain state unverifiable")
        elif nft_state == "verified" and ssh_ports is not None:
            if not set(ssh_ports).issubset(nft_ports or ()):
                nft_str = ",".join(str(p) for p in (nft_ports or ())) or "none"
                want_str = ",".join(str(p) for p in ssh_ports)
                problems.append(
                    f"nftables sshd rule port(s) {nft_str} do not cover SSH port(s) {want_str}"
                )
    if state["caddy_enabled"] and not state["caddy_filter_present"]:
        if state["caddy_filter_present"] is None:
            unknown.append(f"caddy jail enabled but {state['caddy_filter']} unverifiable")
        else:
            problems.append("caddy jail enabled but filter.d/caddy-lhm.conf missing")
    if state["caddy_enabled"] and state.get("caddy_jail_live") is False:
        problems.append("caddy jail not live")
    if state["installed"] and not state["dbfile_present"]:
        if state["dbfile_present"] is None:
            unknown.append(f"dbfile at {state['dbfile']} unverifiable")
        else:
            # bantime.increment is silently inert without a dbfile.
            problems.append(f"no dbfile at {state['dbfile']} (bantime.increment inert)")
    if state["active"] is None:
        unknown.append("fail2ban status unverifiable")
    elif not state["active"]:
        problems.append("fail2ban not active")
    if config_unreadable:
        return None, ", ".join(unknown + problems)
    if problems:
        return False, ", ".join(problems + unknown)
    if unknown:
        return None, ", ".join(unknown)
    return True, "sshd jail configured and active"


def check_sysctl() -> tuple[bool | None, str]:
    state = sysctl_module.inspect()
    problems: list[str] = []
    unknown: list[str] = []
    config_unreadable = state["dropin_current"] is None
    if config_unreadable:
        unknown.append("99-lhm.conf unreadable or invalid UTF-8")
    elif not state["dropin_current"]:
        problems.append("99-lhm.conf missing or differs")
    for key, spec in state["spot_checks"].items():
        if not spec["current"]:
            unknown.append(f"{key}=unavailable")
        elif spec["current"] != spec["want"]:
            problems.append(f"{key}={spec['current']}")
    if config_unreadable:
        return None, ", ".join(unknown + problems)
    if problems:
        return False, ", ".join(problems + unknown)
    if unknown:
        return None, ", ".join(unknown)
    return True, "drop-in current, spot checks match"


def check_sandbox(runner: Runner) -> tuple[bool | None, str]:
    state = sandbox_module.inspect(runner)
    problems: list[str] = []
    unknown: list[str] = []
    installed_services: list[str] = []
    config_unreadable = False
    for service, spec in state.items():
        inst = spec.get("installed")
        if inst is None:
            unknown.append(f"{service} unit state unverifiable")
            continue
        if inst is False:
            continue
        installed_services.append(service)
        if spec["current"] is None:
            config_unreadable = True
            unknown.append(f"{service} drop-in unreadable")
        elif not spec["current"]:
            problems.append(f"{service} drop-in missing or differs")
        pending = spec.get("activation_pending")
        if pending is None:
            config_unreadable = True
            unknown.append(f"{service} activation state unverifiable")
        elif pending:
            problems.append(f"{service} activation pending")
    if config_unreadable:
        return None, ", ".join(unknown + problems)
    if problems:
        return False, ", ".join(problems + unknown)
    if unknown:
        return None, ", ".join(unknown)
    if not installed_services:
        return True, "no sandboxable services installed"
    return True, "sandbox drop-ins current"


def check_logging(runner: Runner) -> tuple[bool | Literal["conflict"] | None, str]:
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


def check_audit(runner: Runner) -> tuple[bool | None, str]:
    state = audit_module.inspect(runner)
    problems: list[str] = []
    unknown: list[str] = []
    config_unreadable = state["rules_current"] is None
    if state["installed"] is None:
        unknown.append("package status unverifiable")
    elif not state["installed"]:
        problems.append("package missing")
    if state["active"] is None:
        unknown.append("auditd status unverifiable")
    elif not state["active"]:
        problems.append("auditd not active")
    if config_unreadable:
        unknown.append("99-lhm.rules unreadable")
    elif not state["rules_current"]:
        problems.append("99-lhm.rules missing or differs")
    if state.get("immutable") is None:
        unknown.append("audit immutability unverifiable")
    elif not state["immutable"]:
        problems.append("audit rules not immutable (-e 2)")
    if state.get("live_rules_match") is None:
        unknown.append("live kernel audit rules unverifiable")
    elif not state["live_rules_match"]:
        problems.append("live kernel audit rules missing or differ")
    if config_unreadable:
        return None, ", ".join(unknown + problems)
    if problems:
        return False, ", ".join(problems + unknown)
    if unknown:
        return None, ", ".join(unknown)
    return True, "auditd active, live rules match and immutable (-e 2)"


def _check_timer_module(
    state: dict[str, object], *, label: str
) -> tuple[list[str], list[str], bool]:
    problems: list[str] = []
    unknown: list[str] = []
    config_unreadable = False
    if state["script_present"] is None:
        config_unreadable = True
        unknown.append(f"{label} script unreadable")
    elif not state["script_present"]:
        problems.append(f"{label} script missing")
    elif state.get("script_metadata_ok") is False:
        problems.append(f"{label} script mode/owner differs")
    if state["timer_present"] is None or state["service_present"] is None:
        config_unreadable = True
        unknown.append("systemd units unreadable")
    elif not (state["timer_present"] and state["service_present"]):
        problems.append("systemd units missing")
    elif (
        state.get("timer_metadata_ok") is False or state.get("service_metadata_ok") is False
    ):
        problems.append("systemd unit mode/owner differs")
    if state["active"] is None:
        unknown.append("timer active state unverifiable")
    elif not state["active"]:
        problems.append("timer not active")
    if state.get("enabled") is None:
        unknown.append("timer enabled state unverifiable")
    elif not state["enabled"]:
        problems.append("timer not enabled")
    return problems, unknown, config_unreadable


def check_alert(runner: Runner) -> tuple[bool | None, str]:
    state = alert_module.inspect(runner)
    problems, unknown, config_unreadable = _check_timer_module(state, label="alert")
    if state["script_present"] is True:
        ssh_ports = state.get("ssh_ports")
        script_port = state.get("script_ssh_port")
        if ssh_ports is None:
            unknown.append("effective SSH ports unverifiable")
        elif isinstance(ssh_ports, list):
            want = ",".join(str(p) for p in ssh_ports)
            if script_port != want:
                problems.append(f"alert SSH port {script_port or 'missing'} differs from {want}")
    if config_unreadable:
        return None, ", ".join(unknown + problems)
    if problems:
        return False, ", ".join(problems + unknown)
    if unknown:
        return None, ", ".join(unknown)
    return True, "alert timer enabled and active"


def check_backup(runner: Runner) -> tuple[bool | None, str]:
    state = backup_module.inspect(runner)
    problems, unknown, config_unreadable = _check_timer_module(state, label="backup")
    if config_unreadable:
        return None, ", ".join(unknown + problems)
    if problems:
        return False, ", ".join(problems + unknown)
    if unknown:
        return None, ", ".join(unknown)
    return True, "backup timer enabled and active"


CHECKERS: dict[str, Callable[[Runner], tuple[CheckVerdict, str]]] = {
    "updates": check_updates,
    "ssh": check_ssh,
    "firewall": check_firewall,
    "fail2ban": check_fail2ban,
    "sysctl": lambda _runner: check_sysctl(),
    "sandbox": check_sandbox,
    "logging": check_logging,
    "audit": check_audit,
    "alert": check_alert,
    "backup": check_backup,
}
