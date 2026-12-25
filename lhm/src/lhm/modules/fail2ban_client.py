"""Fail2ban client queries, service control and live policy verification."""

import ast
import re
import stat
from configparser import ConfigParser
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from lhm.core.report import Status, StepResult
from lhm.core.runner import Runner
from lhm.modules import fail2ban_policy as policy
from lhm.modules.fail2ban_policy import CADDY_UNIT, SSHD_BANTIME, CaddyMode, DirectAccess, JailError

NftRuleState = Literal["verified", "on_demand", "mismatch", "unverified"]


@dataclass(frozen=True)
class SshdActionProbe:
    """Live Fail2Ban daemon action ports and kernel nftables rule state for sshd."""

    daemon_ports: set[int] | None
    nft_state: NftRuleState
    nft_ports: set[int] | None
    currently_banned: int | None


def query_presence(path: Path, *, regular: bool = False) -> bool | None:
    """Distinguish an absent path from a failed read-only probe."""
    try:
        info = path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return None
    return not regular or stat.S_ISREG(info.st_mode)


def dbfile_path(runner: Runner, default: Path) -> tuple[Path, bool | None]:
    """Effective dbfile and presence, or None if presence is unverifiable.

    ``bantime.increment`` is silently inert without a dbfile, so the path the
    daemon actually uses matters. Fall back to the Debian packaging default.
    """
    path = default
    result = runner.run(["fail2ban-client", "-d"], check=False)
    if result.ok:
        match = re.search(r"\['set', 'dbfile', '([^']+)'\]", result.stdout)
        if match:
            path = Path(match.group(1))
    return path, query_presence(path)


def caddy_unit_present(runner: Runner) -> bool | None:
    """Whether ``caddy.service`` exists; None when it cannot be probed."""
    result = runner.run(["systemctl", "list-unit-files", CADDY_UNIT], check=False)
    if not result.ok:
        return None
    return any(
        line.split() and line.split()[0] == CADDY_UNIT for line in result.stdout.splitlines()
    )


def jail_setting(runner: Runner, jail: str, key: str) -> str | None:
    """Effective value from the running daemon, or None when unprobeable."""
    result = runner.run(["fail2ban-client", "get", jail, key], check=False)
    if not result.ok:
        return None
    return result.stdout.strip()


def jail_increment_active(runner: Runner, jail: str) -> bool | None:
    """Whether ``bantime.increment`` is effective, read from ``fail2ban-client -d``."""
    result = runner.run(["fail2ban-client", "-d"], check=False)
    if not result.ok:
        return None
    pattern = re.compile(rf"\['set', '{re.escape(jail)}', 'bantime\.increment', True\]")
    return pattern.search(result.stdout) is not None


def _parse_action_ports(raw: str) -> set[int] | None:
    ports: set[int] = set()
    for token in raw.split(","):
        item = token.strip().strip('"').strip("'").lower()
        if not item:
            return None
        if item == "ssh":
            ports.add(22)
        elif re.fullmatch(r"[0-9]{1,5}", item) and 1 <= int(item) <= 65535:
            ports.add(int(item))
        else:
            return None
    return ports if ports else None


_NFT_DPORT_RE = re.compile(
    r"\b(?:tcp|th)\s+dport\s+(?:\\*\{\s*([^}\\]+?)\s*\\*\}|([A-Za-z0-9_-]+))"
)
_IPTABLES_DPORT_RE = re.compile(r"--dports?\s+([0-9A-Za-z,]+)")


def extract_dport_ports(text: str) -> set[int] | None:
    """Extract TCP destination ports from an nftables/iptables command or rule line."""
    ports: set[int] = set()
    matches = list(_NFT_DPORT_RE.finditer(text))
    if matches:
        for match in matches:
            raw = match.group(1) if match.group(1) is not None else match.group(2)
            parsed = _parse_action_ports(raw)
            if parsed is None:
                return None
            ports.update(parsed)
        return ports or None
    ipt_matches = list(_IPTABLES_DPORT_RE.finditer(text))
    if ipt_matches:
        for match in ipt_matches:
            parsed = _parse_action_ports(match.group(1))
            if parsed is None:
                return None
            ports.update(parsed)
        return ports or None
    return None


def parse_dump_action_ports(dump: str, jail: str) -> set[int] | None:
    """Parse configured action ports for ``jail`` from ``fail2ban-client -d`` output.

    Handles both Fail2Ban 1.1.0 ``['multi-set', jail, 'action', act, [[k, v], ...]]``
    and legacy ``['set', jail, 'action', act, key, value]`` forms.
    """
    action_props: dict[str, dict[str, str]] = {}
    for line in dump.splitlines():
        stripped = line.strip()
        if not stripped.startswith("["):
            continue
        try:
            item = ast.literal_eval(stripped)
        except (SyntaxError, ValueError):
            continue
        if not isinstance(item, list) or len(item) < 5:
            continue
        op, item_jail, section, action_name = item[0], item[1], item[2], item[3]
        if item_jail != jail or section != "action" or not isinstance(action_name, str):
            continue
        props = action_props.setdefault(action_name, {})
        if op == "set" and len(item) >= 6 and isinstance(item[4], str) and isinstance(item[5], str):
            props[item[4]] = item[5]
        elif op == "multi-set" and isinstance(item[4], list):
            for pair in item[4]:
                if (
                    isinstance(pair, (list, tuple))
                    and len(pair) >= 2
                    and isinstance(pair[0], str)
                    and isinstance(pair[1], str)
                ):
                    props[pair[0]] = pair[1]
    if not action_props:
        return None
    ports: set[int] = set()
    for props in action_props.values():
        extracted: set[int] | None = None
        if "actionstart" in props:
            extracted = extract_dport_ports(props["actionstart"])
        if extracted is None and "port" in props:
            extracted = _parse_action_ports(props["port"])
        if extracted is None:
            return None
        ports.update(extracted)
    return ports or None


def _parse_actions_list(raw: str) -> list[str] | None:
    text = raw.strip()
    if not text:
        return None
    if text.lower().startswith("no actions"):
        return []
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return None
    last = lines[-1]
    if last.lower().startswith("no actions"):
        return []
    if last.lower().startswith("the jail ") and last.endswith(":"):
        return []
    names = [part.strip() for part in last.split(",") if part.strip()]
    return names if names else None


def jail_currently_banned(runner: Runner, jail: str) -> int | None:
    """Return ``Currently banned`` count for ``jail`` from the running daemon."""
    status = runner.run(["fail2ban-client", "status", jail], check=False)
    if not status.ok or f"Status for the jail: {jail}" not in status.stdout:
        return None
    match = re.search(r"Currently banned:\s*(\d+)", status.stdout)
    return int(match.group(1)) if match else None


def live_daemon_action_ports(runner: Runner, jail: str) -> set[int] | None:
    """Query the running Fail2Ban daemon for ``jail``'s live ban action ports.

    Returns ``set()`` when the daemon confirms the jail has no actions loaded,
    a non-empty ``set[int]`` when every action's TCP port(s) are parsed, or
    ``None`` when the running daemon cannot be queried or parsed.
    """
    raw_actions = jail_setting(runner, jail, "actions")
    if raw_actions is None:
        return None
    actions = _parse_actions_list(raw_actions)
    if actions is None:
        return None
    if not actions:
        return set()
    ports: set[int] = set()
    for action in actions:
        start_res = runner.run(
            ["fail2ban-client", "get", jail, "action", action, "actionstart"], check=False
        )
        extracted = extract_dport_ports(start_res.stdout) if start_res.ok else None
        if extracted is None:
            port_res = runner.run(
                ["fail2ban-client", "get", jail, "action", action, "port"], check=False
            )
            if port_res.ok and port_res.stdout.strip():
                extracted = _parse_action_ports(port_res.stdout.strip())
        if extracted is None:
            return None
        ports.update(extracted)
    return ports


_SSHD_NFT_RULE_RE = re.compile(r"\bsaddr\s+@addr6?-set-sshd\b.*\b(?:reject|drop)\b")


def probe_sshd_nftables(
    runner: Runner, *, currently_banned: int | None = None
) -> tuple[NftRuleState, set[int] | None]:
    """Inspect the live kernel ``inet f2b-table f2b-chain`` rules for ``sshd``."""
    chain = runner.run(
        ["nft", "--numeric", "list", "chain", "inet", "f2b-table", "f2b-chain"], check=False
    )
    if not chain.ok:
        err = (chain.stderr + "\n" + chain.stdout).lower()
        if "no such file or directory" in err or "does not exist" in err:
            if currently_banned is not None and currently_banned > 0:
                return "mismatch", set()
            return "on_demand", None
        return "unverified", None
    if "type filter hook input" not in chain.stdout:
        return "unverified", None
    rule_lines = [line for line in chain.stdout.splitlines() if _SSHD_NFT_RULE_RE.search(line)]
    if not rule_lines:
        if currently_banned is not None and currently_banned > 0:
            return "mismatch", set()
        return "on_demand", None
    common_ports: set[int] | None = None
    for line in rule_lines:
        parsed = extract_dport_ports(line)
        if parsed is None:
            return "unverified", None
        common_ports = parsed if common_ports is None else (common_ports & parsed)
    return "verified", common_ports if common_ports is not None else set()


def probe_sshd_action(
    runner: Runner, *, currently_banned: int | None = None
) -> SshdActionProbe:
    """Probe both the running Fail2Ban daemon action and live nftables rules for sshd."""
    daemon_ports = live_daemon_action_ports(runner, "sshd")
    nft_state, nft_ports = probe_sshd_nftables(runner, currently_banned=currently_banned)
    return SshdActionProbe(
        daemon_ports=daemon_ports,
        nft_state=nft_state,
        nft_ports=nft_ports,
        currently_banned=currently_banned,
    )


def jail_action_ports(runner: Runner, jail: str) -> set[int] | None:
    """Return effective TCP port(s) configured on ``jail`` ban actions, or None."""
    live = live_daemon_action_ports(runner, jail)
    if live is not None:
        return live
    result = runner.run(["fail2ban-client", "-d"], check=False)
    if not result.ok:
        return None
    return parse_dump_action_ports(result.stdout, jail)


def client_missing(result: object) -> bool:
    """True when the probe failed because fail2ban-client itself is unavailable."""
    return getattr(result, "returncode", 0) in {126, 127, 124}


def verify_access_action(runner: Runner, jail: str) -> StepResult:
    name = "verify caddy nftables action"
    actions = jail_setting(runner, jail, "actions")
    if not actions or set(actions.splitlines()[-1].split(", ")) != set(policy.ACCESS_ACTIONS):
        return StepResult(name, Status.FAIL, "expected live Caddy TCP and QUIC nftables actions")
    chain = runner.run(
        ["nft", "--numeric", "list", "chain", "inet", "f2b-table", "f2b-chain"], check=False
    )
    if not chain.ok or "type filter hook input" not in chain.stdout:
        return StepResult(name, Status.FAIL, "fail2ban nftables input chain unavailable")
    for family, prefix in (("ip", "addr-set"), ("ip6", "addr6-set")):
        for match, suffix in (
            (r"tcp dport \{ 80, 443 \}", ""),
            (r"udp dport (?:443|\{ 443 \})", "-quic"),
        ):
            rule = rf"{match} {family} saddr @{prefix}-{jail}{suffix} (?:reject|drop)\b"
            if not re.search(rf"(?m)^\s*{rule}", chain.stdout):
                return StepResult(name, Status.FAIL, f"Caddy {family}/{suffix} rule missing")
    return StepResult(name, Status.OK, "Caddy IPv4/IPv6 TCP and QUIC input rules active")


def verify_access_policy(runner: Runner, direct: DirectAccess) -> None:
    parser = ConfigParser()
    parser.read_string(policy.desired_caddy_filter(protected_paths=direct.protected_paths))
    # Keep each ASCII argument below Linux's per-string exec limit.
    regex = parser["Definition"]["failregex"]
    size = 64 * 1024
    chunks = [regex[i : i + size] for i in range(0, len(regex), size)]
    expected = runner.run(
        [
            "/usr/bin/python3",
            "-I",
            "-c",
            "import sys; from fail2ban.server.failregex import FailRegex; "
            "print(FailRegex(''.join(sys.argv[1:]), useDns='no').getRegex())",
            *chunks,
        ],
        check=False,
        redact=frozenset(range(4, 4 + len(chunks))),
    )
    current = jail_setting(runner, direct.jail, "failregex")
    lines = current.splitlines() if current else []
    expected_lines = [
        "The following regular expression are defined:",
        f"`- [0]: {expected.stdout.strip()}",
    ]
    if not expected.ok or not expected.stdout.strip() or lines != expected_lines:
        raise JailError("live Caddy failregex does not match the attested policy")
    guard = jail_setting(runner, direct.jail, "ignorecommand")
    if guard != policy.access_guard(direct).replace("%%", "%"):
        raise JailError("live Caddy guard does not match the attested policy")


def _verify_sshd_ban_port(
    runner: Runner, expected_ssh_ports: list[int], currently_banned: int | None
) -> StepResult:
    name = "verify sshd ban port"
    probe = probe_sshd_action(runner, currently_banned=currently_banned)
    want_ports = set(expected_ssh_ports)
    want_str = ",".join(str(p) for p in sorted(want_ports))
    if probe.daemon_ports is None:
        return StepResult(
            name,
            Status.FAIL,
            "live sshd ban action unverifiable from running fail2ban daemon",
        )
    if not probe.daemon_ports:
        return StepResult(
            name,
            Status.FAIL,
            "running fail2ban daemon has no ban actions loaded for sshd",
        )
    daemon_str = ",".join(str(p) for p in sorted(probe.daemon_ports))
    if not (want_ports <= probe.daemon_ports):
        return StepResult(
            name,
            Status.FAIL,
            f"live sshd daemon ban port(s) {daemon_str} do not cover SSH port(s) {want_str}",
        )
    if probe.nft_state == "verified":
        if probe.nft_ports is not None and want_ports <= probe.nft_ports:
            nft_str = ",".join(str(p) for p in sorted(probe.nft_ports))
            return StepResult(
                name,
                Status.OK,
                f"daemon action port(s) {daemon_str}; nftables rule verified for port(s) {nft_str}",
            )
        nft_str = ",".join(str(p) for p in sorted(probe.nft_ports or ()))
        return StepResult(
            name,
            Status.FAIL,
            f"nftables sshd rule port(s) {nft_str or 'none'} do not cover SSH port(s) {want_str}",
        )
    if probe.nft_state == "on_demand":
        return StepResult(
            name,
            Status.OK,
            f"daemon action port(s) {daemon_str}; "
            "nftables sshd rule pending on-demand (0 active bans)",
        )
    if probe.nft_state == "mismatch":
        return StepResult(
            name,
            Status.FAIL,
            f"sshd has {currently_banned} active ban(s) but no nftables sshd rule in "
            "inet f2b-table f2b-chain",
        )
    return StepResult(
        name,
        Status.FAIL,
        f"daemon action port(s) {daemon_str}, "
        "but nftables f2b-table/f2b-chain state is unverifiable",
    )


def verify(
    runner: Runner,
    *,
    caddy_mode: CaddyMode,
    caddy_notice: str,
    caddy_jail: str | None,
    bantime: str = SSHD_BANTIME,
    expected_ssh_ports: list[int] | None = None,
) -> list[StepResult]:
    results: list[StepResult] = []
    status = runner.run(["fail2ban-client", "status", "sshd"], check=False)
    if client_missing(status):
        return [
            StepResult(
                "verify sshd jail",
                Status.SKIPPED,
                f"fail2ban-client unavailable (rc={status.returncode})",
            )
        ]
    if not status.ok or "Status for the jail: sshd" not in status.stdout:
        detail = f"fail2ban-client status sshd rc={status.returncode}"
        if status.stderr.strip():
            detail += f": {status.stderr.strip()}"
        results.append(StepResult("verify sshd jail", Status.FAIL, detail))
        return results
    match = re.search(r"Currently banned:\s*(\d+)", status.stdout)
    banned = match.group(1) if match else "?"
    banned_count = int(match.group(1)) if match else None
    results.append(StepResult("verify sshd jail", Status.OK, f"active, currently banned: {banned}"))

    effective = jail_setting(runner, "sshd", "bantime")
    want = policy.seconds(bantime)
    if effective is None:
        results.append(
            StepResult(
                "verify bantime", Status.SKIPPED, "fail2ban-client get unavailable (needs root?)"
            )
        )
    elif effective.isdigit() and policy.seconds(effective) == want:
        results.append(StepResult("verify bantime", Status.OK, f"{bantime} effective"))
    else:
        results.append(
            StepResult("verify bantime", Status.FAIL, f"effective {effective}s, want {want}s")
        )

    increment = jail_increment_active(runner, "sshd")
    if increment is None:
        results.append(
            StepResult("verify bantime.increment", Status.SKIPPED, "fail2ban-client -d unavailable")
        )
    elif increment:
        results.append(
            StepResult("verify bantime.increment", Status.OK, "incrementing bans active")
        )
    else:
        results.append(
            StepResult(
                "verify bantime.increment", Status.FAIL, "bantime.increment not set for sshd"
            )
        )

    if expected_ssh_ports is not None:
        results.append(_verify_sshd_ban_port(runner, expected_ssh_ports, banned_count))

    if caddy_jail is None:
        results.append(StepResult("verify caddy jail", Status.SKIPPED, caddy_notice))
        return results
    file_mode = caddy_mode == "file"
    jail = caddy_jail
    caddy_status = runner.run(["fail2ban-client", "status", jail], check=False)
    if caddy_status.ok and f"Status for the jail: {jail}" in caddy_status.stdout.splitlines():
        results.append(StepResult("verify caddy jail", Status.OK, "caddy jail active"))
        if file_mode:
            logpath = jail_setting(runner, jail, "logpath") or ""
            expected = f"`- {policy.CADDY_ACCESS_LOG}"
            results.append(
                StepResult(
                    "verify caddy log path",
                    Status.OK if logpath.splitlines()[1:] == [expected] else Status.FAIL,
                    f"expected only {policy.CADDY_ACCESS_LOG}",
                )
            )
            results.append(verify_access_action(runner, jail))
    else:
        detail = f"fail2ban-client status {jail} rc={caddy_status.returncode}"
        if caddy_status.stderr.strip():
            detail += f": {caddy_status.stderr.strip().splitlines()[-1]}"
        results.append(StepResult("verify caddy jail", Status.FAIL, detail))
    return results


def service_active(runner: Runner) -> bool:
    result = runner.run(["systemctl", "is-active", "fail2ban"], check=False)
    state = result.stdout.strip()
    if result.ok and state == "active":
        return True
    if result.returncode == 3 and state in {"inactive", "failed"}:
        return False
    if result.returncode == 4:
        load = runner.run(
            ["systemctl", "show", "--property=LoadState", "--value", "fail2ban"], check=False
        )
        if load.ok and load.stdout.strip() == "not-found":
            return False
    raise JailError("cannot determine stable fail2ban service state")


def jail_live(runner: Runner, jail: str) -> bool:
    status = runner.run(["fail2ban-client", "status", jail], check=False)
    if status.ok and f"Status for the jail: {jail}" in status.stdout.splitlines():
        return True
    if status.returncode == 1 and f"jail '{jail}' does not exist" in status.stderr + status.stdout:
        return False
    raise JailError(f"cannot determine live state of fail2ban jail {jail}")


def service_enable_state(runner: Runner) -> str:
    result = runner.run(["systemctl", "is-enabled", "fail2ban"], check=False)
    state = result.stdout.strip()
    if result.ok and state in {"enabled", "enabled-runtime"}:
        return state
    if result.returncode == 1 and state == "disabled":
        return state
    if not result.ok:
        load = runner.run(
            ["systemctl", "show", "--property=LoadState", "--value", "fail2ban"], check=False
        )
        if load.ok and load.stdout.strip() == "not-found":
            return "not-found"
    raise JailError("cannot determine fail2ban boot enable state")


def restore_service_enable(runner: Runner, expected: str) -> None:
    current = service_enable_state(runner)
    if expected == "not-found" and current != "not-found":
        # The failed install may have left a usable package; do not uninstall it.
        expected = "disabled"
    if current == expected:
        return
    if current != "disabled":
        runtime = ["--runtime"] if current == "enabled-runtime" else []
        runner.run(["systemctl", "disable", *runtime, "fail2ban"])
    if expected != "disabled":
        runtime = ["--runtime"] if expected == "enabled-runtime" else []
        runner.run(["systemctl", "enable", *runtime, "fail2ban"])
    if service_enable_state(runner) != expected:
        raise JailError("could not restore fail2ban boot enable state")


def restore_service_activity(runner: Runner, expected: bool) -> None:
    if service_active(runner) != expected:
        runner.run(["systemctl", "start" if expected else "stop", "fail2ban"])
        if service_active(runner) != expected:
            raise JailError("could not restore fail2ban running state")


def activate(runner: Runner, *, was_active: bool) -> tuple[str, Status]:
    """Restart the jails when the daemon runs, enable --now when it does not.

    A plain ``systemctl reload`` (SIGHUP -> ``fail2ban-client reload``) breaks
    the banaction: fail2ban 1.0.2's reload never runs the action's
    ``actionstart``, and when ``banaction`` resolves to a new action name the
    reload deletes both the old and the freshly added action, leaving the jail
    with none (``fail2ban-client get sshd actions`` -> "No actions for jail
    sshd"). Bans then only reach the DB: ``set <jail> banip`` reports OK while
    the nftables table is never created and nothing is blocked.
    ``reload --restart`` stops and restarts the affected jails, so
    ``actionstart`` runs and recreates the table, while the server (and its
    socket) stays up; existing bans are kept (no ``--unban``).
    """
    if was_active:
        runner.run(["fail2ban-client", "reload", "--restart"])
        return "reload --restart fail2ban", Status.CHANGED
    runner.run(["systemctl", "enable", "--now", "fail2ban"])
    return "enable --now fail2ban", Status.CHANGED
