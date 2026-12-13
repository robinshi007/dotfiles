"""Pure sshd drop-in rendering, parsing, and effective-config policy checks."""

import re
from collections.abc import Sequence
from pathlib import Path

from lhm.core.files import render_template

TEMPLATE = "ssh-hardening.conf.tmpl"
DEFAULT_PORT = 22345
USER_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}")


class SshError(ValueError):
    """Raised when the user name or public key is not acceptable."""


# First shipped layout, before the explicit authentication and key-path settings.
_LEGACY_TEMPLATE = """# ===== lhm ssh hardening drop-in =====
# Managed by lhm. Remove this file to revert. sshd_config.d drop-ins take
# precedence over the main sshd_config (first obtained value wins).
Port {port}
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
MaxAuthTries 3
MaxSessions 4
ClientAliveInterval 300
ClientAliveCountMax 2
LoginGraceTime 30
AllowUsers {allow_users}
"""
# Shipped layout before the deprecated keyboard-interactive alias was removed.
_LEGACY_ALIAS_TEMPLATE = """# ===== lhm ssh hardening drop-in =====
# Managed by lhm. Remove this file to revert. sshd_config.d drop-ins take
# precedence over the main sshd_config (first obtained value wins).
# Supported OpenSSH versions only use SSHv2; this legacy directive is ignored.
Protocol 2
Port {port}
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PubkeyAuthentication yes
# Use one explicit path so the effective-config probe can verify it unambiguously.
AuthorizedKeysFile .ssh/authorized_keys
AuthenticationMethods publickey
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
MaxAuthTries 3
MaxStartups 3:50:10
MaxSessions 4
ClientAliveInterval 300
ClientAliveCountMax 2
LoginGraceTime 30
AllowUsers {allow_users}
"""


def desired_conf(port: int = DEFAULT_PORT, allow_users: Sequence[str] = ()) -> str:
    return render_template(TEMPLATE, port=str(port), allow_users=" ".join(allow_users))


def parse_managed_dropin(
    snapshot: bytes,
    *,
    dropin: Path,
    error_cls: type[ValueError] = ValueError,
) -> tuple[int, list[str]]:
    """Return ``(port, allow_users)`` from an exact lhm-managed drop-in snapshot."""
    try:
        text = snapshot.decode("utf-8")
    except UnicodeDecodeError:
        raise error_cls(f"refusing SSH drop-in with invalid UTF-8: {dropin}") from None
    port_line = re.search(r"^Port ([0-9]{1,5})$", text, re.MULTILINE)
    users_line = re.search(r"^AllowUsers (.+)$", text, re.MULTILINE)
    if port_line and users_line:
        port = int(port_line[1])
        names = users_line[1].split(" ")
        if 1 <= port <= 65535 and all(USER_RE.fullmatch(name) for name in names):
            # A full comparison rejects extra directives, Match blocks and hand edits.
            if text in (
                desired_conf(port, names),
                _LEGACY_TEMPLATE.format(port=port, allow_users=" ".join(names)),
                _LEGACY_ALIAS_TEMPLATE.format(port=port, allow_users=" ".join(names)),
            ):
                return port, names
    raise error_cls(f"refusing to overwrite unrecognized SSH drop-in: {dropin}")


def conflict_hint(keyword: str, expected: str, *, dropin: Path) -> str:
    """Name earlier sshd_config.d drop-ins that set ``keyword`` to something else."""
    names: list[str] = []
    try:
        siblings = sorted(dropin.parent.glob("*.conf"))
    except OSError:
        return ""
    for path in siblings:
        if path == dropin:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            parts = stripped.split()
            if len(parts) >= 2 and parts[0].lower() == keyword and parts[1].lower() != expected:
                names.append(f"{path} ({stripped})")
                break
    if not names:
        return ""
    return (
        "conflicting earlier drop-in(s) "
        + ", ".join(names)
        + " (sshd takes the first obtained value): remove or fix them"
    )


def requires_publickey_everywhere(config: dict[str, str]) -> bool:
    """True only when AuthenticationMethods explicitly requires publickey on every path."""
    value = config.get("authenticationmethods", "").strip()
    if not value or value == "any":
        return False
    alternatives = [alt.split(",") for alt in value.split()]
    return bool(alternatives) and all("publickey" in sequence for sequence in alternatives)


def effective_problems(
    config: dict[str, str], port: int, required_users: Sequence[str] = ()
) -> list[str]:
    problems: list[str] = []
    if config.get("port") != str(port):
        problems.append(f"port {config.get('port', 'unknown')}")
    if config.get("permitrootlogin") != "no":
        problems.append(f"permitrootlogin {config.get('permitrootlogin', 'unknown')}")
    if config.get("passwordauthentication") != "no":
        problems.append(f"passwordauthentication {config.get('passwordauthentication', 'unknown')}")
    if config.get("kbdinteractiveauthentication") == "yes" and not requires_publickey_everywhere(
        config
    ):
        problems.append("kbdinteractiveauthentication yes")
    if config.get("permitemptypasswords") == "yes":
        problems.append("permitemptypasswords yes")
    # The template writes AllowUsers, but an earlier drop-in wins first-match. An
    # empty effective AllowUsers means "everyone may log in" (no problem).
    allowed = set(config.get("allowusers", "").split())
    missing = [name for name in required_users if name not in allowed]
    if allowed and missing:
        effective = " ".join(sorted(allowed))
        problems.append(f"allowusers missing {', '.join(missing)} (effective: {effective})")
    return problems


def conflict_detail(problems: list[str], *, dropin: Path) -> str:
    hints = []
    expected = {
        "permitrootlogin": "no",
        "passwordauthentication": "no",
    }
    for problem in problems:
        keyword, _, value = problem.partition(" ")
        if keyword in expected and value != expected[keyword]:
            hint = conflict_hint(keyword, expected[keyword], dropin=dropin)
            if hint:
                hints.append(hint)
    detail = "sshd -T effective config conflicts with the 99-lhm drop-in: " + ", ".join(problems)
    if hints:
        detail += "; " + "; ".join(dict.fromkeys(hints))
    else:
        detail += (
            "; an earlier sshd_config.d/*.conf or sshd_config line wins"
            " (first obtained value): remove or fix it"
        )
    detail += "; sshd not reloaded"
    return detail
