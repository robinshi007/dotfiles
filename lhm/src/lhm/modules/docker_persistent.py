"""Manual Docker policy journal. No boot hook or automatic replay."""

import errno
import json
import os
import re
import secrets
import stat
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import asdict, dataclass, replace
from ipaddress import IPv4Address
from pathlib import Path

from lhm.cli_parser import EXIT_ABORT, EXIT_FAIL, EXIT_OK
from lhm.core import fs_trust
from lhm.core.files import locked_target
from lhm.core.mutations import mutations_allowed
from lhm.core.runner import Runner
from lhm.modules import docker_live, docker_policy, docker_restrict, firewall
from lhm.modules import docker_transaction as tx

_ROOT = "/"
_PARTS = ("var", "lib", "lhm", "docker-policy")
_FILE = "state.json"
_LIMIT = 4096
_OWNER = 0


@dataclass(frozen=True)
class State:
    phase: str
    rule: docker_policy.Rule
    container_id: str
    container_ip: str
    container_port: int
    chain: str
    version: int = 1

    def encode(self) -> bytes:
        return json.dumps(asdict(self), sort_keys=True).encode()


def _decode(data: bytes) -> State:
    obj = docker_policy._object(docker_policy._decode(data, _LIMIT))
    policy = {"version": obj.get("version"), "rules": [obj.get("rule")]}
    (rule,) = docker_policy.parse_policy(json.dumps(policy).encode())
    address, port = obj.get("container_ip"), obj.get("container_port")
    phase, ident, chain = obj.get("phase"), obj.get("container_id"), obj.get("chain")
    if (
        obj.keys() != State.__dataclass_fields__.keys()
        or not isinstance(phase, str)
        or phase not in ("pending", "active", "removing")
        or rule.proto != "tcp"
        or ":" in rule.published_ip
        or len(rule.source_cidrs) != 1
        or not isinstance(address, str)
        or not docker_policy._unicast(IPv4Address(address))
        or not docker_policy._port(port)
        or not isinstance(ident, str)
        or not re.fullmatch("[0-9a-f]{64}", ident)
        or not isinstance(chain, str)
        or not re.fullmatch("LHM-[0-9a-f]{16}", chain)
    ):
        raise ValueError("invalid Docker policy state")
    state = State(phase, rule, ident, address, port, chain)
    if json.loads(state.encode()) != obj:
        raise ValueError("noncanonical Docker policy")
    return state


def _directory(depth: int, info: os.stat_result) -> None:
    if info.st_uid != _OWNER or info.st_mode & 0o022:
        raise PermissionError
    if depth == len(_PARTS) and stat.S_IMODE(info.st_mode) != 0o700:
        raise PermissionError


def _regular(info: os.stat_result) -> None:
    if (
        info.st_uid != _OWNER
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_nlink != 1
        or not 0 < info.st_size <= _LIMIT
    ):
        raise PermissionError


@contextmanager
def _store(*, create: bool) -> Iterator[int]:
    with ExitStack() as stack:
        root = os.open(_ROOT, os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, root)
        fd, _ = stack.enter_context(
            fs_trust.open_dir(
                root,
                _PARTS,
                check=_directory,
                mkdir=(lambda depth: 0o700 if depth >= 3 else None) if create else None,
            )
        )
        yield fd


def read_state() -> State | None:
    with ExitStack() as stack:
        try:
            parent = stack.enter_context(_store(create=False))
            os.stat(_FILE, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return None
        with fs_trust.open_regular(parent, _FILE, check=_regular) as (fd, info):
            data = os.read(fd, _LIMIT + 1)
            if len(data) != info.st_size:
                raise OSError("incomplete Docker policy state")
            return _decode(data)


def _sync(fd: int) -> None:
    while True:
        try:
            os.fsync(fd)
            return
        except OSError as exc:
            if exc.errno != errno.EINTR:
                raise


def _save(state: State | None) -> None:
    with _store(create=state is not None) as parent:
        if state is None:
            os.unlink(_FILE, dir_fd=parent)
        else:
            data = state.encode()
            _decode(data)
            name = ".state-" + secrets.token_hex(16)
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent)
            try:
                with os.fdopen(fd, "wb") as output:
                    output.write(data)
                    output.flush()
                    _regular(os.fstat(fd))
                    _sync(fd)
                os.replace(name, _FILE, src_dir_fd=parent, dst_dir_fd=parent)
            finally:
                with suppress(FileNotFoundError):
                    os.unlink(name, dir_fd=parent)
        _sync(parent)


def _bound(state: State, live: docker_live.Snapshot) -> bool:
    return (
        live.endpoint[0] == state.container_id
        and live.container_ip == state.container_ip
        and live.container_port == state.container_port
    )


def _finish(journal: State, desired: State | None) -> None:
    """A visible rename or unlink does not prove durability after a failed sync."""
    if read_state() != journal:
        raise RuntimeError
    try:
        _save(desired)
    except (OSError, KeyboardInterrupt):
        try:
            current = read_state()
            if current == desired:
                _save(journal)
            elif current != journal:
                raise RuntimeError
        except (Exception, KeyboardInterrupt):
            print(
                f"Docker policy: cannot restore durable {journal.phase} marker; "
                "manual intervention required. Inspect state.json and DOCKER-USER.",
                file=sys.stderr,
            )
            raise
        raise


def _apply(
    runner: Runner,
    action: str,
    previous: State | None,
    state: State,
    live: docker_live.Snapshot,
    locks: tuple[int, int],
) -> None:
    rules = tx._render(state.chain, live)
    remove = action == "remove"
    owned = any("LHM-" in line for line in live.filter_rules)
    if owned:
        baseline = rules.baseline(live.filter_rules)
        if action == "recover":
            return
        if not remove:
            raise RuntimeError
    elif remove:
        # Explicit removal can retire an interrupted journal, never an absent active policy.
        if state.phase not in ("pending", "removing") or not docker_restrict._local_console():
            raise RuntimeError
        _finish(state, None)
        return
    else:
        baseline = live.filter_rules

    script = rules.script(remove)
    tx._restore(runner, script, test=True)
    if docker_live.observe(runner, state.rule) != live or read_state() != previous:
        raise RuntimeError
    journal = replace(state, phase="removing" if remove else "pending")
    try:
        _save(journal)
        if (
            read_state() != journal
            or docker_live.observe(runner, state.rule) != live
            or not docker_restrict._local_console()
        ):
            raise RuntimeError
    except (Exception, KeyboardInterrupt):
        # No writer has been started. Never overwrite a changed journal.
        if previous != journal and read_state() == journal:
            _save(previous)
        raise

    try:
        tx._restore(runner, script, test=False, pass_fds=locks)
    except (Exception, KeyboardInterrupt):
        # A failed writer can have committed. Never reconcile with a surviving child.
        tx._dedicated()
        print("Restore interrupted; checking actual rules without replay.", file=sys.stderr)
    # A failed observation can indicate identity drift, even if the next probe would pass.
    after = docker_live.observe(runner, state.rule)
    if after == live:
        if previous != journal and read_state() == journal:
            _save(previous)
        raise RuntimeError
    stripped = after.filter_rules if remove else rules.baseline(after.filter_rules)
    if stripped != baseline or replace(after, filter_rules=live.filter_rules) != live:
        raise RuntimeError
    _finish(journal, None if remove else replace(state, phase="active"))


def run(runner: Runner, action: str, path: Path | None) -> int:
    failure = "requires trusted installed root runtime and local host recovery console"
    try:
        if (
            runner.dry_run
            or not mutations_allowed()
            or os.getuid()
            or os.geteuid()
            or not docker_restrict._local_console()
            or not docker_restrict._trusted_runtime()
            or not docker_restrict._host(runner)
        ):
            raise RuntimeError
        failure = "invalid or conflicting Docker policy state or input"
        previous = read_state()
        if action == "install" and previous is None and path is not None:
            rule = docker_restrict._rule(path)
        elif action in ("status", "remove", "recover") and path is None:
            if previous is None:
                if action == "status":
                    print("Docker policy: no saved state")
                    return EXIT_OK
                raise RuntimeError
            if action == "recover" and previous.phase != "active":
                raise RuntimeError
            rule = previous.rule
            print(f"Docker policy: {previous.phase}, {previous.chain}")
        else:
            raise RuntimeError
        failure = "Docker publication, target, ownership or firewall path unverified"
        live = docker_live.observe(runner, rule)
        state = previous or State(
            "pending",
            rule,
            live.endpoint[0],
            live.container_ip,
            live.container_port,
            "LHM-" + secrets.token_hex(8),
        )
        if not _bound(state, live):
            raise RuntimeError
        owned = any("LHM-" in line for line in live.filter_rules)
        if owned:
            tx._render(state.chain, live).baseline(live.filter_rules)
        if action == "status":
            if read_state() != previous:
                raise RuntimeError
            print("Exact rules present" if owned else "Rules absent; no automatic recovery")
            return EXIT_OK if owned and state.phase == "active" else EXIT_FAIL
        if action == "install" and owned:
            raise RuntimeError
        if action == "remove" and not owned:
            if state.phase == "active":
                raise RuntimeError
            print("Clean same-target baseline: discard interrupted journal only; no rule writes.")
        print(
            f"Experimental Docker policy {action}: {rule.ingress_iface} TCP "
            f"{rule.published_ip}:{rule.published_port} -> {state.container_ip}:"
            f"{state.container_port}, source {rule.source_cidrs[0]}",
            f"Container {state.container_id}",
            "New connections only. Removal lifts the restriction. No automatic recovery.",
            sep="\n",
        )
        if not docker_restrict._local_console() or not docker_restrict.authorize():
            return EXIT_ABORT
        failure = (
            "interrupted or unverified; inspect docker-policy status and DOCKER-USER. "
            "Do not retry blindly. For pending/removing use confirmed remove only after "
            "verifying exact ownership or a clean same-target baseline."
        )
        with (
            docker_restrict._active_install() as install_fd,
            locked_target(firewall.UFW_LOCK_TARGET) as firewall_fd,
        ):
            if (
                firewall_fd is None
                or not docker_restrict._local_console()
                or read_state() != previous
                or (path is not None and docker_restrict._rule(path) != rule)
                or docker_live.observe(runner, rule) != live
            ):
                raise RuntimeError
            _apply(runner, action, previous, state, live, (install_fd, firewall_fd))
        print(f"Docker policy {action} verified")
        return EXIT_OK
    except (Exception, KeyboardInterrupt):
        print(f"Docker policy: {failure}", file=sys.stderr)
        return EXIT_FAIL
