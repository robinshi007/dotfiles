"""SSH account selection, key validation and confirmed user mutations."""

import errno
import hashlib
import os
import pwd
import re
import stat
from collections.abc import Sequence
from os import geteuid
from pathlib import Path

from lhm.core import fs_trust, userkeys
from lhm.core.report import Status, StepResult
from lhm.core.runner import Runner
from lhm.modules import ssh_keys, ssh_permissions
from lhm.modules.ssh_config import USER_RE, SshError

_MAX_SOURCE_BYTES = 1024 * 1024


def sudo_invoker(
    runner: Runner, *, operation: str, dry_run: bool = False
) -> userkeys.Account | None:
    name = os.environ.get("SUDO_USER")
    uid = os.environ.get("SUDO_UID")
    gid = os.environ.get("SUDO_GID")
    if (name, uid, gid) in {(None, None, None), ("root", "0", "0")}:
        return None
    if (
        not name
        or not uid
        or not gid
        or not all(re.fullmatch(r"[0-9]{1,10}", value) for value in (uid, gid))
    ):
        raise SshError(f"refusing {operation}: incomplete or invalid sudo invoker identity")
    account = _lookup_permission_account(runner, name, dry_run=dry_run)
    if account is None or (account.uid, account.gid) != (int(uid), int(gid)):
        raise SshError(f"refusing {operation}: sudo invoker does not match its passwd record")
    return account


def _lookup_permission_account(
    runner: Runner, name: str, *, dry_run: bool
) -> userkeys.Account | None:
    if not dry_run:
        return userkeys.lookup_account(runner, name)
    # Runner does not execute even read-only commands in dry-run. Read NSS
    # directly without enabling any Runner or filesystem mutation.
    try:
        record = pwd.getpwnam(name)
    except KeyError:
        return None
    if record.pw_name != name:
        raise SshError("NSS account identity mismatch")
    return userkeys.Account(name, record.pw_uid, record.pw_gid, Path(record.pw_dir))


def permission_account(runner: Runner, name: str | None, *, dry_run: bool) -> userkeys.Account:
    if name is not None:
        if name == "root" or not USER_RE.fullmatch(name):
            raise SshError("--ssh-user must name a valid non-root account")
        account = _lookup_permission_account(runner, name, dry_run=dry_run)
    elif geteuid() == 0:
        account = sudo_invoker(runner, operation="ssh-hardening", dry_run=dry_run)
        if account is None:
            raise SshError("ambiguous root invocation; specify --ssh-user NAME")
    else:
        uid = os.getuid()
        try:
            name = pwd.getpwuid(uid).pw_name
        except KeyError:
            raise SshError("invoking UID has no NSS account; specify --ssh-user NAME") from None
        account = _lookup_permission_account(runner, name, dry_run=dry_run)
        if account is None or account.uid != uid:
            raise SshError("invoking UID does not match its NSS record")
    if account is None:
        raise SshError(f"--ssh-user account not found: {name}")
    if account.name == "root" or account.home.is_relative_to("/root"):
        raise SshError("refusing to target root or its home")
    return account


def _read_key(fd: int) -> str:
    if os.fstat(fd).st_size > _MAX_SOURCE_BYTES:
        raise SshError("refusing --key: source exceeds the size limit")
    with os.fdopen(fd, "rb", closefd=False) as source:
        data = source.read(_MAX_SOURCE_BYTES + 1)
    if len(data) > _MAX_SOURCE_BYTES:
        raise SshError("refusing --key: source exceeds the size limit")
    return data.decode("utf-8")


def _read_key_leaf(path: str) -> str:
    before = os.stat(path, follow_symlinks=False)
    if not stat.S_ISREG(before.st_mode):
        raise SshError("refusing --key: source must be a regular nonsymlink file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
            raise SshError("refusing --key: source changed while opening")
        return _read_key(fd)
    finally:
        os.close(fd)


def _read_root_key_source(path: Path) -> str:
    parts = path.absolute().parts[1:]
    if not parts or ".." in parts:
        raise SshError("refusing --key as root: use a file path without '..'")

    def check_dir(_depth: int, info: os.stat_result) -> None:
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise SshError(
                "refusing --key as root: source directories must be root-owned "
                "and not writable by others"
            )

    def check_file(info: os.stat_result) -> None:
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise SshError(
                "refusing --key as root: source must be root-owned and not writable by others"
            )

    root = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with (
            fs_trust.open_dir(root, parts[:-1], check=check_dir) as (parent, _),
            fs_trust.open_regular(parent, parts[-1], check=check_file) as (fd, _),
        ):
            return _read_key(fd)
    except fs_trust.UnsafeEntryError as exc:
        if exc.errno == errno.EINVAL:
            raise SshError("refusing --key: source must be a regular nonsymlink file") from exc
        raise SshError("refusing --key: source changed while opening") from exc
    finally:
        os.close(root)


def import_pubkey(runner: Runner, path: str) -> str:
    try:
        if geteuid() != 0:
            text = _read_key_leaf(path)
        elif (invoker := sudo_invoker(runner, operation="--key")) is not None:
            text = userkeys.read_public_key_source(runner, invoker, path)
        else:
            text = _read_root_key_source(Path(path))
    except userkeys.UserKeysError as exc:
        raise SshError(f"refusing --key: {exc}") from None
    except SshError:
        raise
    except (OSError, ValueError):
        raise SshError("cannot read --key: use a safe, nonsymlink UTF-8 public key file") from None
    return ssh_keys.parse_pubkey(text, error_cls=SshError)


def has_login_key(runner: Runner, account: userkeys.Account, *, prospective: bool = False) -> bool:
    state = userkeys.probe_keys(runner, account)
    return (
        state.keys_mode is not None
        and (
            prospective
            or (state.ssh_ready and state.keys_mode & 0o400 != 0 and state.keys_mode & 0o022 == 0)
        )
        and any(ssh_keys.is_pubkey_line(line) for line in (state.content or "").split("\n"))
    )


def admin_key_digests(runner: Runner, accounts: Sequence[userkeys.Account]) -> dict[str, str]:
    digests = {}
    for account in accounts:
        state = userkeys.probe_keys(runner, account)
        text = state.content or ""
        if (
            not state.ssh_ready
            or state.keys_mode is None
            or state.keys_mode & 0o422 != 0o400
            or not any(ssh_keys.is_pubkey_line(line) for line in text.split("\n"))
        ):
            raise SshError(f"refusing {account.name}: no valid authorized_keys after chmod")
        digests[account.name] = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return digests


def require_account_key(
    runner: Runner,
    name: str,
    *,
    expected: userkeys.Account | None = None,
    prospective: bool = False,
) -> userkeys.Account:
    try:
        account = userkeys.lookup_account(runner, name)
        if expected is not None and account != expected:
            raise SshError("account identity changed")
        if account is None:
            raise SshError("account not found")
        if not has_login_key(runner, account, prospective=prospective):
            raise SshError("no valid authorized_keys in a private .ssh directory")
    except (SshError, userkeys.UserKeysError) as exc:
        raise SshError(f"refusing {name}: {exc} (run apply ssh-user first)") from exc
    return account


def accounts_with_keys(
    runner: Runner, home_root: Path, *, permissions: ssh_permissions.Plan | None = None
) -> list[userkeys.Account]:
    """Discover passwd accounts at nonsymlink direct children of home_root."""
    try:
        with os.scandir(home_root) as entries:
            candidates = sorted(
                entry.name
                for entry in entries
                if USER_RE.fullmatch(entry.name) and entry.is_dir(follow_symlinks=False)
            )
    except OSError:
        return []
    accounts: list[userkeys.Account] = []
    for name in candidates:
        try:
            account = userkeys.lookup_account(runner, name)
            planned = bool(permissions and permissions.changes and account == permissions.account)
            if (
                account
                and account.home == home_root / name
                and has_login_key(runner, account, prospective=planned)
            ):
                accounts.append(account)
        except userkeys.UserKeysError:
            continue
    return accounts


def _account_command(runner: Runner, argv: list[str], action: str) -> str:
    try:
        result = runner.run(argv, check=False)
    except (OSError, ValueError):
        raise SshError(f"{action} could not execute") from None
    if not result.ok:
        raise SshError(f"{action} failed (rc={result.returncode})")
    return result.stdout


def _verify_installed_key(runner: Runner, account: userkeys.Account, key_line: str) -> None:
    state = userkeys.probe_keys(runner, account)
    if not state.ssh_ready or state.keys_mode != 0o600:
        raise SshError("could not verify .ssh and authorized_keys modes (0700/0600)")
    installed = (state.content or "").split("\n")
    if not any(ssh_keys.strip_key_line(line) == key_line for line in installed):
        raise SshError("key not in authorized_keys after installation")
    if userkeys.lookup_account(runner, account.name) != account:
        raise SshError("account identity changed during key installation")


def apply_confirmed_user(
    runner: Runner, user: str, key_line: str, prior: userkeys.Account | None, *, sudo: bool
) -> list[StepResult]:
    results: list[StepResult] = []
    create_step = f"create user {user}"
    step = create_step
    try:
        if prior is None:
            _account_command(
                runner, ["useradd", "--create-home", "--shell", "/bin/bash", user], step
            )
            results.append(StepResult(step, Status.CHANGED))
        step = "verify account"
        account = userkeys.lookup_account(runner, user)
        if account is None:
            detail = "account missing after useradd" if prior is None else "account disappeared"
            raise SshError(detail)
        if prior is not None:
            if account != prior:
                raise SshError("account identity changed during confirmation; rerun to review it")
            results.append(StepResult(create_step, Status.SKIPPED, "exists"))
        step = f"install {account.home / '.ssh' / 'authorized_keys'}"
        changed = userkeys.ensure_key(runner, account, key_line)
        results.append(
            StepResult(step, Status.CHANGED if changed else Status.SKIPPED, "modes 0700/0600")
        )
        step = "verify"
        _verify_installed_key(runner, account, key_line)
        if sudo:
            step = f"add {user} to sudo"
            query = ["id", "-nG", user]
            groups = _account_command(runner, query, "sudo membership check").split()
            if "sudo" in groups:
                results.append(StepResult(step, Status.SKIPPED, "already member"))
            else:
                _account_command(runner, ["usermod", "-aG", "sudo", user], step)
                if "sudo" not in _account_command(runner, query, "sudo membership check").split():
                    raise SshError("sudo membership not verified")
                results.append(StepResult(step, Status.CHANGED))
    except (SshError, userkeys.UserKeysError) as exc:
        results.append(StepResult(step, Status.FAIL, str(exc)))
        return results

    results.append(StepResult("verify", Status.OK, f"verified authorized_keys for {user}"))
    return results
