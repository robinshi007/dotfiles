"""Durable Caddy jail revocation and Fail2ban transaction recovery."""

import json
import re
from pathlib import Path

from lhm.core.backup import rollback_file
from lhm.core.files import fsync_dir, remove_file
from lhm.core.report import Status
from lhm.core.runner import CommandError, Runner
from lhm.modules import fail2ban_client as client
from lhm.modules import fail2ban_policy as policy
from lhm.modules.fail2ban_policy import (
    ACCESS_JAIL,
    ACCESS_JAIL_RE,
    JAIL_HEADER,
    CaddyMode,
    JailError,
    JailFiles,
)

_PENDING_REVOKE = "# lhm caddy-cleanup-pending: "


def configured_caddy(text: str) -> tuple[CaddyMode, str | None]:
    for match in re.finditer(rf"(?m)^\[(caddy|{ACCESS_JAIL_RE})\]\n", text):
        jail = match[1]
        body = text[match.end() :].split("\n[", 1)[0]
        if re.search(r"(?mi)^[ \t]*enabled[ \t]*=[ \t]*true[ \t]*$", body):
            return ("journald" if jail == "caddy" else "file"), jail
    return "off", None


def _verify_access_removed(runner: Runner, jail: str) -> None:
    names = {
        f"{prefix}-{stem}{suffix}"
        for stem in ({jail, "caddy-lhm"} if jail == ACCESS_JAIL else {jail})
        for prefix in ("addr-set", "addr6-set")
        for suffix in ("", "-quic")
    }
    result = runner.run(["nft", "--json", "list", "ruleset"], check=False)
    try:
        ruleset = json.loads(result.stdout)
        entries = ruleset.get("nftables") if isinstance(ruleset, dict) else None
        if (
            not result.ok
            or not isinstance(entries, list)
            or not all(isinstance(entry, dict) for entry in entries)
        ):
            raise ValueError("invalid nftables listing")
    except ValueError:
        raise JailError(f"cannot verify nftables cleanup for {jail}") from None

    def contains_name(node: object) -> bool:
        if isinstance(node, str):
            return node.removeprefix("@") in names
        if isinstance(node, dict):
            return any(contains_name(value) for value in node.values())
        if isinstance(node, list):
            return any(contains_name(value) for value in node)
        return False

    if any(
        contains_name(entry.get("set")) or contains_name(entry.get("rule")) for entry in entries
    ):
        raise JailError(
            f"old nftables sets or rules remain for {jail}; "
            "resolve cleanup and rerun lhm apply fail2ban --caddy-revoke-direct"
        )


def stop_access_jail(files: JailFiles, runner: Runner, jail: str) -> bool:
    if external := files.external_caddy_jail(jail):
        raise JailError(f"refusing to stop {jail}: also configured by {external}")
    stopped = client.service_active(runner) and client.jail_live(runner, jail)
    if stopped:
        runner.run(["fail2ban-client", "stop", jail])
        if client.jail_live(runner, jail):
            raise JailError(f"outdated fail2ban jail {jail} is still active")
    _verify_access_removed(runner, jail)
    return stopped


def without_access_jail(text: str, jail: str) -> str:
    section = f"[{jail}]\n"
    start = text.index(f"\n{section}") + 1
    body = start + len(section)
    rest = re.search(r"(?m)^\[", text[body:])
    before = start - 1 if text[start - 2 : start] == "\n\n" else start
    return text[:before] + ("" if rest is None else text[body + rest.start() :])


def pending_access_cleanup(text: str) -> str | None:
    match = re.search(rf"(?m)^{re.escape(_PENDING_REVOKE)}({ACCESS_JAIL_RE})$", text)
    return match[1] if match else None


def record_access_revocation(files: JailFiles, current: str, jail: str) -> str:
    # Revocation is irreversible: next boot must not reload this policy even
    # if stop, cleanup verification, or a later configuration test fails.
    if external := files.external_caddy_jail(jail):
        raise JailError(f"refusing to revoke {jail}: also configured by {external}")
    if policy.managed_text(files.dropin, JAIL_HEADER) != current:
        raise JailError("fail2ban drop-in changed before Caddy revocation")
    safe = without_access_jail(current, jail)
    pending = f"{JAIL_HEADER}{_PENDING_REVOKE}{jail}\n{safe.removeprefix(JAIL_HEADER)}"
    files.write_managed(files.dropin, pending)
    fsync_dir(files.dropin.parent)
    return pending


def revoke_access_jail(files: JailFiles, runner: Runner, current: str, jail: str) -> None:
    if pending_access_cleanup(current) == jail:
        pending = current
        fsync_dir(files.dropin.parent)
    else:
        pending = record_access_revocation(files, current, jail)
    stop_access_jail(files, runner, jail)
    if policy.managed_text(files.dropin, JAIL_HEADER) != pending:
        raise JailError("fail2ban drop-in changed during Caddy revocation")
    safe = pending.removeprefix(f"{JAIL_HEADER}{_PENDING_REVOKE}{jail}\n")
    files.write_managed(files.dropin, JAIL_HEADER + safe)
    fsync_dir(files.dropin.parent)


def restore_access_transaction(
    files: JailFiles,
    runner: Runner,
    backups: dict[Path, Path | None],
    *,
    attempted: bool,
    was_active: bool,
    prior_jail: str | None,
    new_jail: str | None,
    revoked_prior: str | None,
    prior_text: str | None,
) -> None:
    # Disarm the failed policy persistently before restoring unrelated settings.
    cleanup_jail = revoked_prior
    if attempted and new_jail is not None and new_jail != prior_jail:
        cleanup_jail = cleanup_jail or new_jail
    cleanup_error: Exception | None = None
    if cleanup_jail is not None:
        try:
            current = policy.managed_text(files.dropin, JAIL_HEADER) or ""
            revoke_access_jail(files, runner, current, cleanup_jail)
        except (OSError, ValueError, CommandError) as exc:
            cleanup_error = exc
    pending_jail = cleanup_jail if cleanup_error is not None else None
    for path, backup in reversed(backups.items()):
        if path == files.dropin and (pending_jail is not None or revoked_prior is not None):
            safe = prior_text or JAIL_HEADER
            if revoked_prior is not None:
                safe = without_access_jail(safe, revoked_prior)
            if pending_jail is not None:
                body = safe.removeprefix(JAIL_HEADER)
                safe = f"{JAIL_HEADER}{_PENDING_REVOKE}{pending_jail}\n{body}"
            files.write_managed(files.dropin, safe)
            fsync_dir(files.dropin.parent)
        elif backup is None:
            remove_file(path, missing_ok=True)
        else:
            rollback_file(path, backup=backup)
    if pending_jail is not None:
        # Keep the cleanup identity across retries without enabling the jail.
        current = policy.managed_text(files.dropin, JAIL_HEADER) or JAIL_HEADER
        if pending_access_cleanup(current) != pending_jail:
            pending = (
                f"{JAIL_HEADER}{_PENDING_REVOKE}{pending_jail}\n{current.removeprefix(JAIL_HEADER)}"
            )
            files.write_managed(files.dropin, pending)
            fsync_dir(files.dropin.parent)
    if attempted:
        active = client.service_active(runner)
        if was_active:
            runner.run(["fail2ban-client", "-t"])
            if active:
                runner.run(["fail2ban-client", "reload", "--restart"])
            else:
                runner.run(["systemctl", "start", "fail2ban"])
            if not client.jail_live(runner, "sshd") or (
                prior_jail is not None and not client.jail_live(runner, prior_jail)
            ):
                raise JailError("previous fail2ban jails did not recover")
            if prior_jail and re.fullmatch(ACCESS_JAIL_RE, prior_jail):
                prior = policy.read_direct_access(prior_text or "")
                if prior is None or prior.jail != prior_jail:
                    raise JailError("cannot verify prior Caddy policy")
                try:
                    client.verify_access_policy(runner, prior)
                except JailError:
                    restored = policy.managed_text(files.dropin, JAIL_HEADER)
                    if restored is not None:
                        revoke_access_jail(files, runner, restored, prior_jail)
                    raise
                result = client.verify_access_action(runner, prior_jail)
                if result.status is Status.FAIL:
                    raise JailError(result.detail)
        elif active:
            client.restore_service_activity(runner, False)
    if cleanup_error:
        raise cleanup_error
