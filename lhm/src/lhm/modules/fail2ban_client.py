"""Fail2ban client queries, service control and live policy verification."""

import re
import stat
from configparser import ConfigParser
from pathlib import Path

from lhm.core.report import Status, StepResult
from lhm.core.runner import Runner
from lhm.modules import fail2ban_policy as policy
from lhm.modules.fail2ban_policy import CADDY_UNIT, SSHD_BANTIME, CaddyMode, DirectAccess, JailError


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
        if item == "ssh":
            ports.add(22)
        elif re.fullmatch(r"[0-9]{1,5}", item) and 1 <= int(item) <= 65535:
            ports.add(int(item))
        else:
            return None
    return ports if ports else None


def jail_action_ports(runner: Runner, jail: str) -> set[int] | None:
    """Return effective TCP port(s) configured on ``jail`` ban actions, or None."""
    result = runner.run(["fail2ban-client", "-d"], check=False)
    if not result.ok:
        return None
    matches = re.findall(
        rf"\['set', '{re.escape(jail)}', 'action', '[^']+', 'port', '([^']+)'\]",
        result.stdout,
    )
    if not matches:
        return None
    ports: set[int] = set()
    for raw in matches:
        parsed = _parse_action_ports(raw)
        if parsed is None:
            return None
        ports.update(parsed)
    return ports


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
        live_ports = jail_action_ports(runner, "sshd")
        want_ports = set(expected_ssh_ports)
        if live_ports is None:
            results.append(
                StepResult(
                    "verify sshd ban port",
                    Status.SKIPPED,
                    "live sshd ban action port unverifiable from fail2ban-client -d",
                )
            )
        elif want_ports <= live_ports:
            results.append(
                StepResult(
                    "verify sshd ban port",
                    Status.OK,
                    f"port(s) {','.join(str(p) for p in sorted(live_ports))} active",
                )
            )
        else:
            results.append(
                StepResult(
                    "verify sshd ban port",
                    Status.FAIL,
                    f"live sshd ban port(s) {','.join(str(p) for p in sorted(live_ports))} "
                    f"do not cover SSH port(s) {','.join(str(p) for p in expected_ssh_ports)}",
                )
            )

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
