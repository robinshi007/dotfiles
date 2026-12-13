"""One non-persistent Docker restriction, owned by a detached Linux supervisor."""

import ctypes
import os
import secrets
import select
import signal
import socket
import stat
from collections.abc import Callable
from contextlib import ExitStack, suppress
from dataclasses import dataclass, replace
from pathlib import Path
from time import monotonic, sleep
from types import FrameType

from lhm.core.files import locked_target
from lhm.core.mutations import mutations_allowed
from lhm.core.runner import Runner
from lhm.modules import docker_live, firewall
from lhm.modules.docker_policy import Rule

_WINDOW = 60.0
_GRACE = 1.0
_CHILDREN = Path("/proc/thread-self/children")
_SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM, signal.SIGQUIT)
_RESTORE = Path("/usr/sbin/iptables-restore")


class DockerTransactionError(RuntimeError):
    """The temporary restriction or its verified removal failed."""


class DockerNotApplied(DockerTransactionError):
    """The caller never attempted to authorize a firewall write."""


@dataclass(frozen=True)
class _Rules:
    chain: str
    jump: str
    allow: str
    drop: str

    def script(self, remove: bool) -> bytes:
        if remove:
            lines = [f"-D {rule}" for rule in (self.jump, self.allow, self.drop)]
            lines.append(f"-X {self.chain}")
        else:
            lines = [f"-N {self.chain}", f"-A {self.allow}", f"-A {self.drop}", f"-I {self.jump}"]
        return "\n".join(["*filter", *lines, "COMMIT", ""]).encode("ascii")

    def baseline(self, current: tuple[str, ...]) -> tuple[str, ...]:
        owned = [line for line in current if self.chain in line]
        jump = f"-A {self.jump}"
        if (
            owned != [f":{self.chain} - [0:0]", jump, f"-A {self.allow}", f"-A {self.drop}"]
            or not all(s.startswith(":") for s in current[: current.index(owned[0])])
            or current.index(owned[3]) != current.index(owned[2]) + 1
            or next((s for s in current if s.startswith("-A DOCKER-USER ")), None) != jump
        ):
            raise DockerTransactionError("owned rules changed")
        return tuple(line for line in current if self.chain not in line)


def _render(chain: str, state: docker_live.Snapshot) -> _Rules:
    return _Rules(
        chain,
        f"DOCKER-USER -d {state.container_ip}/32 -i {state.ingress_iface} -o docker0 -p tcp "
        f"-m tcp --dport {state.container_port} -m conntrack --ctstate NEW "
        f"--ctorigdst {state.published_ip} --ctorigdstport {state.published_port} "
        f"--ctdir ORIGINAL -j {chain}",
        f"{chain} -s {state.source_cidr} -j RETURN",
        f"{chain} -j DROP",
    )


def _check_backend() -> None:
    target = _RESTORE.resolve(strict=True)
    if target != Path("/usr/sbin/xtables-nft-multi"):
        raise DockerTransactionError("unknown iptables-restore backend")
    for path in (*target.parents, Path("/etc"), Path("/etc/alternatives"), target):
        info = path.lstat()
        kind = stat.S_ISREG if path == target else stat.S_ISDIR
        if not kind(info.st_mode) or info.st_uid or info.st_mode & 0o022:
            raise DockerTransactionError("untrusted iptables-restore backend")


def _restore(runner: Runner, script: bytes, *, test: bool, pass_fds: tuple[int, ...] = ()) -> None:
    _check_backend()
    flags = ["--test"] if test else []
    result = runner.stream(
        [str(_RESTORE), "--wait", "2", "--noflush", *flags],
        stdin=script,
        pass_fds=pass_fds,
        timeout=5,
        env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"},
        cwd=Path("/"),
    )
    if not result.ok:
        raise DockerTransactionError("iptables-restore did not run")


@dataclass(frozen=True)
class _Transaction:
    runner: Runner
    rule: Rule
    before: docker_live.Snapshot
    rules: _Rules

    def worker(self, channel: socket.socket) -> None:
        script = self.rules.script(False)
        _restore(self.runner, script, test=True)
        if docker_live.observe(self.runner, self.rule) != self.before:
            raise DockerTransactionError("pre-commit drift")
        channel.sendall(b"R")
        ack = channel.recv(64)
        if not ack.startswith(b"A"):
            return
        deadline = float.fromhex(ack[1:].decode())
        if (
            docker_live.read_filter(self.runner) != self.before.filter_rules
            or monotonic() >= deadline
        ):
            raise DockerTransactionError("stale authorization")
        _restore(self.runner, script, test=False)
        installed = None
        while True:
            live = docker_live.observe(self.runner, self.rule)
            baseline = self.rules.baseline(live.filter_rules)
            if replace(live, filter_rules=baseline) != self.before or installed not in (None, live):
                raise DockerTransactionError("active drift")
            installed = live
            channel.sendall(b"V")
            sleep(1)

    def rollback(self, verified: bool) -> bool:
        script = self.rules.script(True)
        for attempt in range(2):
            current = docker_live.read_filter(self.runner)
            if not verified and not any(self.rules.chain in line for line in current):
                return False  # Failed writer or already removed by the other guard.
            baseline = self.rules.baseline(current)
            _restore(self.runner, script, test=True)
            checked = docker_live.read_filter(self.runner)
            if self.rules.baseline(checked) != baseline or checked != current:
                continue  # Repeat ownership proof and --test against the new baseline.
            failed = False
            try:
                _restore(self.runner, script, test=False)
            except Exception:
                failed = True  # A timeout or nonzero exit can still mean COMMIT.
            if not _quiesce():
                failed = True
            if docker_live.read_filter(self.runner) != baseline:
                raise DockerTransactionError("exact removal not verified")
            return not failed and not attempt and baseline == self.before.filter_rules
        raise DockerTransactionError("unstable rollback baseline")


def _subreaper() -> int:
    value = ctypes.c_int()
    if ctypes.CDLL(None).prctl(37, ctypes.byref(value), 0, 0, 0):  # PR_GET_CHILD_SUBREAPER
        raise DockerTransactionError("cannot verify subreaper")
    return value.value


def _set_subreaper(value: int) -> None:
    if ctypes.CDLL(None).prctl(36, value, 0, 0, 0) or _subreaper() != value:
        raise DockerTransactionError("cannot set subreaper")


def _dedicated() -> None:
    if (
        signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL
        or len(list(Path("/proc/self/task").iterdir())) != 1
        or _CHILDREN.read_text().strip()
    ):
        raise DockerTransactionError("not applied: dedicated caller with default SIGCHLD required")
    try:
        os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        return
    raise DockerTransactionError("not applied: unrelated children")


def _quiesce() -> bool:
    # Runner commands start new sessions. Reap the worker and every adopted
    # descendant, not just its process group. Only this process reaps these PIDs.
    clean = True
    while True:
        try:
            child, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return clean
        clean = False
        if child:
            continue
        try:
            for item in _CHILDREN.read_text().split():
                pid = int(item)
                if (
                    pid > 0
                    and os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None
                ):
                    os.kill(pid, signal.SIGKILL)
        except (OSError, ValueError):
            pass  # Recheck to ECHILD; never signal an unverified PID.
        sleep(0.01)


def _supervise(owner: socket.socket, tx: _Transaction) -> str:
    _dedicated()
    _set_subreaper(1)  # The caller's subreaper flag is not inherited.
    authorized = verified = complete = False
    reason = "preflight failed or snapshot changed"
    watch, writer = socket.socketpair(type=socket.SOCK_SEQPACKET)
    with watch, writer:
        if os.fork() == 0:
            try:
                watch.close()
                owner.close()
                tx.worker(writer)
            finally:
                os._exit(1)
        try:
            writer.close()
            deadline = monotonic() + 30
            heartbeat = deadline
            while True:
                cutoff = min(deadline, heartbeat)
                ready, _, _ = select.select([owner, watch], [], [], max(0, cutoff - monotonic()))
                if owner in ready:
                    reason = "caller disconnected or interrupted"
                    break
                if not ready or monotonic() >= cutoff:
                    complete = verified and deadline <= heartbeat
                    reason = "observation or writer timeout"
                    break
                message = watch.recv(1)
                now = monotonic()
                if now >= cutoff:
                    reason = "observation or writer timeout"
                    break
                if message == b"R" and not authorized:
                    owner.sendall(b"R")
                    if not select.select([owner], [], [], max(0, cutoff - monotonic()))[0]:
                        break
                    ack = owner.recv(64)
                    if not ack.startswith(b"A") or monotonic() >= cutoff:
                        break
                    deadline = float.fromhex(ack[1:].decode())
                    now = monotonic()
                    if now >= min(cutoff, deadline):
                        break
                    authorized = True
                    reason = "writer failed or active snapshot changed"
                    watch.sendall(ack)
                elif message == b"V" and authorized:
                    verified = True
                else:
                    break
                heartbeat = now + 10
        except Exception:
            reason = "supervision failed"
        finally:
            _quiesce()
        if not authorized:
            return f"not applied: {reason}"
        with suppress(OSError):
            owner.sendall(b"C")  # No writer remains. Start the separate cleanup budget.
        clean = tx.rollback(verified)
        if not complete:
            return f"restriction absent: {reason}; recheck live policy"
        if clean:
            try:
                if docker_live.observe(tx.runner, tx.rule) == tx.before:
                    return ""
            except Exception:
                pass
        return "restriction removed but rollback or snapshot changed; recheck live policy"


def _guard(tx: _Transaction, cancelled: Callable[[], bool]) -> None:
    try:
        parent, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
    except OSError as exc:
        raise DockerNotApplied("not applied: cannot create supervisor channel") from exc
    with parent, child:
        cutoff = monotonic() + 30
        possible = cleaning = interrupted = False
        report = ""
        try:
            pid = os.fork()
        except OSError as exc:
            raise DockerNotApplied("not applied: cannot start supervisor") from exc
        if pid == 0:
            try:
                parent.close()
                os.setsid()
                for sig in _SIGNALS:
                    signal.signal(sig, signal.SIG_IGN)
                result = _supervise(child, tx)
                child.sendall((result or "OK").encode())
            except BaseException:
                os._exit(1)
            os._exit(0)
        try:
            child.close()
            while monotonic() < cutoff:
                if cancelled() and not interrupted:
                    interrupted = True
                    parent.shutdown(socket.SHUT_WR)
                    if not cleaning:
                        cutoff = min(cutoff, monotonic() + _GRACE)
                timeout = max(0, min(0.1, cutoff - monotonic()))
                if not select.select([parent], [], [], timeout)[0]:
                    continue
                message = parent.recv(1024)
                now = monotonic()
                if now >= cutoff or not message:
                    break
                if message == b"R":
                    if possible or interrupted or cancelled() or monotonic() >= cutoff:
                        break
                    # The ACK may reach the supervisor even if sendall raises.
                    possible = True
                    deadline = now + _WINDOW
                    cutoff = deadline + _GRACE
                    parent.sendall(b"A" + deadline.hex().encode())
                elif message == b"C" and possible and not cleaning:
                    cleaning = True
                    cutoff = now + 45
                else:
                    candidate = message.decode()
                    cutoff = min(cutoff, now + _GRACE)
                    while monotonic() < cutoff:
                        reaped, status = os.waitpid(pid, os.WNOHANG)
                        if reaped:
                            if status == 0 and monotonic() < cutoff:
                                report = candidate
                            break
                        sleep(0.01)
                    break
        except Exception:
            report = ""
        finally:
            if not _quiesce():
                report = ""
        if report == "OK" and cleaning and not interrupted and not cancelled():
            return
        if possible:
            # Only after ECHILD: the supervisor may itself have died mid-inverse.
            # Prevent deferred spawn interrupts until run_temporary restores handlers.
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            try:
                tx.rollback(False)
            except Exception as exc:
                raise DockerTransactionError(
                    f"rollback uncertain: manual intervention required; inspect DOCKER-USER "
                    f"and {tx.rules.chain}"
                ) from exc
            finally:
                _quiesce()
            if not report or report == "OK":
                report = "restriction absent: supervisor failed or interrupted; recheck live policy"
            raise DockerTransactionError(report)
        raise DockerNotApplied(report or "not applied: supervisor failed or interrupted")


def run_temporary(runner: Runner, rule: Rule, snapshot: docker_live.Snapshot) -> None:
    """Return only after the 60-second guard has verified the original snapshot."""
    if runner.dry_run or not mutations_allowed():
        raise DockerNotApplied("not applied: dry-run")
    if any("LHM-" in line for line in snapshot.filter_rules):
        raise DockerNotApplied("not applied: inspect existing LHM- chain before retrying")
    chain = "LHM-" + secrets.token_hex(8)
    uncertain = f"rollback uncertain: manual intervention required; inspect DOCKER-USER and {chain}"
    interrupted = False
    started = False

    def cancel(signum: int, frame: FrameType | None) -> None:
        nonlocal interrupted
        interrupted = True

    try:
        with ExitStack() as stack:
            for sig in (*_SIGNALS, signal.SIGCHLD):
                previous = signal.signal(sig, signal.SIG_DFL if sig == signal.SIGCHLD else cancel)
                stack.callback(signal.signal, sig, previous)
            _dedicated()
            stack.callback(_set_subreaper, _subreaper())
            _set_subreaper(1)
            try:
                # locked_target closes (never LOCK_UN) the shared open file description.
                stack.enter_context(locked_target(firewall.UFW_LOCK_TARGET))
            except OSError as exc:
                raise DockerNotApplied("not applied: UFW lock unavailable") from exc
            try:
                firewall.require_no_docker_policy()
            except PermissionError as exc:
                raise DockerNotApplied(f"not applied: {exc}") from exc
            tty = select.poll()
            for fd in (0, 1, 2):
                if os.isatty(fd):
                    tty.register(fd, 0)
            tx = _Transaction(runner, rule, snapshot, _render(chain, snapshot))
            started = True
            _guard(tx, lambda: interrupted or bool(tty.poll(0)))
    except DockerNotApplied:
        raise
    except Exception as exc:
        if not started:
            detail = str(exc) if isinstance(exc, DockerTransactionError) else "setup failed"
            raise DockerNotApplied(detail) from exc
        if isinstance(exc, DockerTransactionError):
            raise
        raise DockerTransactionError(uncertain) from exc
