"""Alert module: systemd timer + script posting journal errors and bans to a webhook."""

import os
import re
import socket
import stat
from pathlib import Path
from urllib.parse import urlsplit

from lhm.core.checks import probe_service
from lhm.core.confirm import confirm_once
from lhm.core.files import (
    ensure_dir,
    render_shell_template,
    render_template,
    write_dropin,
)
from lhm.core.fs_trust import UnsafeEntryError, open_dir, open_regular
from lhm.core.report import Status, StepResult
from lhm.core.runner import CommandError, Runner
from lhm.modules import ssh as ssh_module

SCRIPT_TEMPLATE = "lhm-alert.sh.tmpl"
TIMER_TEMPLATE = "lhm-alert.timer.tmpl"
SERVICE_TEMPLATE = "lhm-alert.service.tmpl"
SCRIPT = Path("/usr/local/lib/lhm/lhm-alert.sh")
UNIT_DIR = Path("/etc/systemd/system")
TIMER_UNIT = UNIT_DIR / "lhm-alert.timer"
SERVICE_UNIT = UNIT_DIR / "lhm-alert.service"
SSH_PORT = 22345
UNIT = "lhm-alert.timer"
_MAX_WEBHOOK_BYTES = 4096
_PORT_LIST_RE = re.compile(r"[0-9]{1,5}(?:,[0-9]{1,5})*")
_ALERT_PORT_RE = re.compile(r"LHM_ALERT_PORT='([0-9,]+)'")


class WebhookError(ValueError):
    """Raised when the webhook URL is not an https:// URL or its file is untrusted."""


def _expected_owner() -> tuple[int, int]:
    return os.geteuid(), os.getegid()


def _host(url: str) -> str:
    """URL host (and optional port) with credentials, path, query and fragment removed."""
    value = url.strip()
    candidate = value if "://" in value else f"https://{value}"
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return ""
    host = parsed.hostname or ""
    if not host:
        return ""
    formatted = f"[{host}]" if ":" in host else host
    try:
        port = parsed.port
    except ValueError:
        return formatted
    return f"{formatted}:{port}" if port is not None else formatted


def _redacted(url: str) -> str:
    """Scheme + host only: a webhook URL's path/query (and credentials) is the secret."""
    value = url.strip()
    prefix = "https://" if value.startswith("https://") else ""
    host = _host(value)
    if not host:
        return "(no host)"
    return f"{prefix}{host}/..." if prefix else f"{host}/..."


def validate_webhook(url: str) -> str:
    """Refuse anything but https:// (no plaintext webhook credentials)."""
    value = url.strip()
    if not value.startswith("https://"):
        raise WebhookError(
            f"refusing webhook {_redacted(url)}: only https:// URLs are accepted "
            "(plaintext credentials are not allowed)"
        )
    if "'" in value:
        raise WebhookError(f"refusing webhook {_redacted(url)}: contains a single quote")
    if any(character <= " " or character == "\x7f" for character in value):
        raise WebhookError(
            f"refusing webhook {_redacted(url)}: contains whitespace/control characters"
        )
    try:
        parsed = urlsplit(value)
        _ = parsed.port
    except ValueError as exc:
        raise WebhookError(f"refusing webhook {_redacted(url)}: invalid URL") from exc
    if parsed.scheme != "https" or not parsed.hostname:
        raise WebhookError(f"refusing webhook {_redacted(url)}: missing host")
    return value


def read_webhook_file(path: str | Path) -> str:
    """Read and validate a webhook URL from a private, trusted regular file."""
    raw_path = os.fspath(path)
    if not raw_path or raw_path.startswith("//"):
        raise WebhookError(
            f"refusing webhook file {path}: path must be a canonical absolute path"
        )
    target = Path(raw_path)
    if not target.is_absolute():
        target = Path.cwd() / target
    if ".." in target.parts:
        raise WebhookError(f"refusing webhook file {path}: contains '..'")
    uid, _ = _expected_owner()
    allowed_uids = {0, uid}
    try:
        parts = target.relative_to(Path("/")).parts
    except ValueError as exc:
        raise WebhookError(f"refusing webhook file {path}: invalid path") from exc
    if not parts:
        raise WebhookError(f"refusing webhook file {path}: invalid path")

    def check_dir(_depth: int, info: os.stat_result) -> None:
        if info.st_uid not in allowed_uids:
            raise WebhookError(
                f"refusing webhook file {path}: untrusted parent owner uid {info.st_uid}"
            )
        if (info.st_mode & 0o022) and not (info.st_mode & stat.S_ISVTX):
            raise WebhookError(
                f"refusing webhook file {path}: writable parent directory without sticky bit"
            )

    def check_file(info: os.stat_result) -> None:
        if info.st_uid not in allowed_uids:
            raise WebhookError(
                f"refusing webhook file {path}: owned by uid {info.st_uid} (must be private)"
            )
        if info.st_mode & 0o077:
            raise WebhookError(
                f"refusing webhook file {path}: mode {stat.S_IMODE(info.st_mode):04o} "
                "(must not be group/world accessible; use chmod 600)"
            )
        if info.st_nlink != 1:
            raise WebhookError(f"refusing webhook file {path}: hard-linked file")
        if info.st_size > _MAX_WEBHOOK_BYTES:
            raise WebhookError(f"refusing webhook file {path}: file too large")

    root_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        with (
            open_dir(root_fd, parts[:-1], check=check_dir) as (parent_fd, _),
            open_regular(parent_fd, parts[-1], check=check_file) as (fd, _),
        ):
            raw = os.read(fd, _MAX_WEBHOOK_BYTES + 1)
    except WebhookError:
        raise
    except (FileNotFoundError, NotADirectoryError, UnsafeEntryError) as exc:
        raise WebhookError(f"cannot read webhook file {path}: {exc}") from exc
    except ValueError as exc:
        raise WebhookError(f"refusing webhook file {path}: {exc}") from exc
    except OSError as exc:
        raise WebhookError(f"cannot read webhook file {path}: {exc.strerror or exc}") from exc
    finally:
        os.close(root_fd)

    if len(raw) > _MAX_WEBHOOK_BYTES:
        raise WebhookError(f"refusing webhook file {path}: file too large")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise WebhookError(f"refusing webhook file {path}: file is not valid UTF-8") from exc
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) != 1:
        raise WebhookError(f"refusing webhook file {path}: expected a single https:// URL line")
    return validate_webhook(lines[0])


def _port_spec(value: str | int) -> str:
    raw = str(value).strip()
    if not _PORT_LIST_RE.fullmatch(raw):
        raise ValueError(f"invalid ssh_port {value!r}")
    ports: list[int] = []
    for token in raw.split(","):
        port = int(token)
        if not 1 <= port <= 65535:
            raise ValueError(f"invalid ssh_port {value!r}")
        if port not in ports:
            ports.append(port)
    return ",".join(str(p) for p in ports)


def desired_script(webhook_url: str, *, ssh_port: str | int = SSH_PORT) -> str:
    return render_shell_template(
        SCRIPT_TEMPLATE,
        webhook_url=webhook_url,
        ssh_port=_port_spec(ssh_port),
        hostname=socket.gethostname(),
    )


def desired_timer() -> str:
    return render_template(TIMER_TEMPLATE)


def desired_service() -> str:
    return render_template(SERVICE_TEMPLATE)


def _read_state(path: Path) -> tuple[str | None, str | None]:
    """Return ``(content, error)``; absent returns ``(None, None)``."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, f"{path} unreadable: {exc.strerror or exc}"
    if not stat.S_ISREG(info.st_mode):
        return None, f"{path} is not a regular file"
    try:
        return path.read_text(encoding="utf-8"), None
    except UnicodeDecodeError:
        return None, f"{path} is not valid UTF-8"
    except OSError as exc:
        return None, f"{path} unreadable: {exc.strerror or exc}"


def _file_current(
    path: Path, expected: str, *, mode: int, owner: tuple[int, int]
) -> tuple[bool, str | None]:
    content, err = _read_state(path)
    if err is not None:
        return False, err
    if content != expected:
        return False, None
    try:
        info = path.lstat()
    except OSError as exc:
        return False, f"{path} unreadable: {exc.strerror or exc}"
    if not stat.S_ISREG(info.st_mode):
        return False, f"{path} is not a regular file"
    if stat.S_IMODE(info.st_mode) != mode or (info.st_uid, info.st_gid) != owner:
        return False, None
    return True, None


def _existing_script_port(content: str | None) -> str | None:
    if content is None:
        return None
    match = _ALERT_PORT_RE.search(content)
    return match.group(1) if match is not None else None


def _resolve_ssh_port(runner: Runner, existing_script: str | None) -> tuple[str | None, bool]:
    detected = ssh_module.effective_ports(runner)
    if detected:
        return ",".join(str(p) for p in detected), True
    if runner.dry_run:
        return _existing_script_port(existing_script) or str(SSH_PORT), False
    return None, False


def apply_alert(runner: Runner, *, webhook: str = "") -> list[StepResult]:
    try:
        url = validate_webhook(webhook)
    except WebhookError as exc:
        return [StepResult("alert", Status.FAIL, str(exc))]

    existing_script, script_read_err = _read_state(SCRIPT)
    if script_read_err is not None:
        return [StepResult("alert", Status.FAIL, script_read_err)]
    _, timer_read_err = _read_state(TIMER_UNIT)
    if timer_read_err is not None:
        return [StepResult("alert", Status.FAIL, timer_read_err)]
    _, service_read_err = _read_state(SERVICE_UNIT)
    if service_read_err is not None:
        return [StepResult("alert", Status.FAIL, service_read_err)]

    ssh_port_spec, ssh_port_confirmed = _resolve_ssh_port(runner, existing_script)
    if ssh_port_spec is None:
        return [
            StepResult(
                "alert",
                Status.FAIL,
                "cannot confirm effective SSH port(s); existing alert configuration preserved",
            )
        ]

    owner = _expected_owner()
    script = desired_script(url, ssh_port=ssh_port_spec)
    timer = desired_timer()
    service = desired_service()
    script_ok, script_err = _file_current(SCRIPT, script, mode=0o700, owner=owner)
    timer_ok, timer_err = _file_current(TIMER_UNIT, timer, mode=0o644, owner=owner)
    service_ok, service_err = _file_current(SERVICE_UNIT, service, mode=0o644, owner=owner)
    for err in (script_err, timer_err, service_err):
        if err is not None:
            return [StepResult("alert", Status.FAIL, err)]
    script_needed = not script_ok
    timer_needed = not timer_ok
    service_needed = not service_ok

    plan = ["Plan (alert):"]
    plan.append(
        f"  - install {SCRIPT} (0700 root:root, ssh port {ssh_port_spec}, "
        f"webhook host {_host(url)})"
        if script_needed
        else f"  - {SCRIPT} already current (skip)"
    )
    if not ssh_port_confirmed:
        plan.append(
            "  - WARNING: SSH port unconfirmed in dry-run; "
            "live SSH listeners will be probed on apply"
        )
    plan.append(f"  - write {TIMER_UNIT}" if timer_needed else f"  - {TIMER_UNIT} current (skip)")
    plan.append(
        f"  - write {SERVICE_UNIT}" if service_needed else f"  - {SERVICE_UNIT} current (skip)"
    )
    plan.append("  - systemctl daemon-reload")
    plan.append(f"  - systemctl enable --now {UNIT} (daily 09:00, random delay 30m)")

    if runner.dry_run:
        for line in plan:
            print(line)
        runner.run(["systemctl", "daemon-reload"])
        runner.run(["systemctl", "enable", "--now", UNIT])
        return [
            StepResult(
                f"install {SCRIPT}",
                Status.PLANNED if script_needed else Status.SKIPPED,
                "" if script_needed else "already current",
            ),
            StepResult(
                f"write {TIMER_UNIT}",
                Status.PLANNED if timer_needed else Status.SKIPPED,
                "" if timer_needed else "already current",
            ),
            StepResult(
                f"write {SERVICE_UNIT}",
                Status.PLANNED if service_needed else Status.SKIPPED,
                "" if service_needed else "already current",
            ),
            StepResult("daemon-reload", Status.PLANNED),
            StepResult(f"enable --now {UNIT}", Status.PLANNED),
        ]

    if not script_needed and not timer_needed and not service_needed:
        timer_state = probe_service(runner, UNIT, require_persistent_enable=True)
        if timer_state.active is True and timer_state.enabled is True:
            return [
                StepResult(f"install {SCRIPT}", Status.SKIPPED, "already current"),
                StepResult(f"write {TIMER_UNIT}", Status.SKIPPED, "already current"),
                StepResult(f"write {SERVICE_UNIT}", Status.SKIPPED, "already current"),
                StepResult("daemon-reload", Status.SKIPPED, "no unit changed"),
                StepResult(f"enable --now {UNIT}", Status.SKIPPED, "already enabled and active"),
                _verify(runner),
            ]

    if not confirm_once(plan):
        return [StepResult("alert", Status.ABORTED, "aborted; no changes made")]

    results: list[StepResult] = []
    try:
        if script_needed:
            ensure_dir(SCRIPT.parent)
            # 0700 (and root:root): the script embeds the webhook URL, and its
            # .bak copy gets the same mode. ``secret`` keeps --verbose from
            # echoing the URL (content and diff are suppressed).
            write_dropin(SCRIPT, script, mode=0o700, owner=owner, secret=True)
            results.append(StepResult(f"install {SCRIPT}", Status.CHANGED, "0700 root:root"))
        else:
            results.append(StepResult(f"install {SCRIPT}", Status.SKIPPED, "already current"))
        if timer_needed:
            write_dropin(TIMER_UNIT, timer, mode=0o644, owner=owner)
            results.append(StepResult(f"write {TIMER_UNIT}", Status.CHANGED))
        else:
            results.append(StepResult(f"write {TIMER_UNIT}", Status.SKIPPED, "already current"))
        if service_needed:
            write_dropin(SERVICE_UNIT, service, mode=0o644, owner=owner)
            results.append(StepResult(f"write {SERVICE_UNIT}", Status.CHANGED))
        else:
            results.append(StepResult(f"write {SERVICE_UNIT}", Status.SKIPPED, "already current"))
        runner.run(["systemctl", "daemon-reload"])
        results.append(StepResult("daemon-reload", Status.CHANGED))
        runner.run(["systemctl", "enable", "--now", UNIT])
        results.append(StepResult(f"enable --now {UNIT}", Status.CHANGED))
    except (CommandError, OSError) as exc:
        results.append(StepResult("alert", Status.FAIL, str(exc)))
        print(f"lhm: rollback hint: lhm rollback {SCRIPT}", flush=True)
        return results

    results.append(_verify(runner))
    return results


def _verify(runner: Runner) -> StepResult:
    state = probe_service(runner, UNIT, require_persistent_enable=True)
    if state.active is not True:
        return StepResult("verify", Status.FAIL, f"{UNIT} is not active")
    if state.enabled is not True:
        return StepResult(
            "verify", Status.FAIL, f"{UNIT} is not enabled (persistent enable required)"
        )
    return StepResult("verify", Status.OK, f"{UNIT} enabled and active")


def _probe_regular(
    path: Path, *, mode: int | None = None
) -> tuple[bool | None, bool | None, str | None]:
    """Return ``(present, metadata_ok, text)`` without leaking secrets."""
    text, err = _read_state(path)
    if err is not None:
        return None, None, None
    if text is None:
        return False, False, None
    try:
        info = path.lstat()
    except OSError:
        return None, None, None
    owner = _expected_owner()
    meta_ok = (
        stat.S_ISREG(info.st_mode)
        and (mode is None or stat.S_IMODE(info.st_mode) == mode)
        and (info.st_uid, info.st_gid) in {(0, 0), owner}
    )
    return True, meta_ok, text


def inspect(runner: Runner) -> dict[str, object]:
    """Read-only state used by ``check`` (no webhook secret is printed)."""
    state = probe_service(runner, UNIT, require_persistent_enable=True)
    script_present, script_meta, script_text = _probe_regular(SCRIPT, mode=0o700)
    timer_present, timer_meta, _ = _probe_regular(TIMER_UNIT, mode=0o644)
    service_present, service_meta, _ = _probe_regular(SERVICE_UNIT, mode=0o644)
    script_ssh_port = _existing_script_port(script_text)
    ssh_ports = ssh_module.effective_ports(runner) if script_present else None
    return {
        "script": str(SCRIPT),
        "script_present": script_present,
        "script_metadata_ok": script_meta,
        "script_ssh_port": script_ssh_port,
        "ssh_ports": ssh_ports,
        "timer": str(TIMER_UNIT),
        "timer_present": timer_present,
        "timer_metadata_ok": timer_meta,
        "service": str(SERVICE_UNIT),
        "service_present": service_present,
        "service_metadata_ok": service_meta,
        "active": state.active,
        "enabled": state.enabled,
    }


class AlertModule:
    name = "alert"
    description = "systemd timer + script alerting on errors and bans"
    implemented = True

    def apply(self, runner: Runner, *, webhook: str = "") -> list[StepResult]:
        return apply_alert(runner, webhook=webhook)
