"""Inspect sing-box installation, service runtime and managed domain inputs."""

import hashlib
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TypedDict

from lhm.core import singbox_profile
from lhm.core import singbox_service as service
from lhm.core.runner import Runner
from lhm.modules import singbox_caddy
from lhm.modules import singbox_store as store
from lhm.modules.caddy import render_config
from lhm.modules.singbox_store import SingboxError

SYSTEMCTL = (
    "/usr/bin/env",
    "-i",
    "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL=C",
    "/usr/bin/systemctl",
    "--system",
    "--no-ask-password",
    "--no-pager",
)
_UNIT_FIELDS = (
    "Id",
    "Names",
    "FragmentPath",
    "LoadState",
    "DropInPaths",
    "Transient",
    "NeedDaemonReload",
    "ActiveState",
    "SubState",
    "UnitFileState",
    "MainPID",
    "ControlPID",
    "InvocationID",
    "Job",
)


@dataclass(frozen=True)
class DomainState:
    domains: tuple[str, str]
    receipt: store.ProfileReceipt | None
    caddy: singbox_caddy.CaddySnapshot
    present: bool
    paths: tuple[str, str] | None


def systemctl(runner: Runner, *args: str) -> None:
    job_mode = ("--job-mode=fail",) if args[0] in {"enable", "stop", "try-restart"} else ()
    result = runner.run((*SYSTEMCTL, *job_mode, *args), timeout=30, check=False)
    if not result.ok:
        raise SingboxError(f"systemctl {args[0]} failed (status {result.returncode})")


def read_runtime(runner: Runner, *, owned: bool) -> store.Runtime | None:
    result = runner.run(
        (*SYSTEMCTL, "show", "--all", f"--property={','.join(_UNIT_FIELDS)}", "--", service.UNIT),
        timeout=5,
        check=False,
    )
    props: dict[str, str] = {}
    for line in result.stdout.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in _UNIT_FIELDS or key in props:
            raise SingboxError("ambiguous sing-box systemd runtime state")
        props[key] = value
    if (
        props.keys() != set(_UNIT_FIELDS)
        or props["Id"] != service.UNIT
        or props["Names"] != service.UNIT
        or props["DropInPaths"]
        or props["Transient"] != "no"
        or props["NeedDaemonReload"] != "no"
        or props["Job"] not in {"", "0"}
        or props["ControlPID"] != "0"
    ):
        raise SingboxError("could not verify an unambiguous sing-box systemd unit")
    if not owned:
        if (
            result.returncode not in (0, 1)
            or props["LoadState"] != "not-found"
            or props["FragmentPath"]
            or props["ActiveState"] != "inactive"
            or props["UnitFileState"]
            or props["MainPID"] != "0"
        ):
            raise SingboxError("refusing to adopt an unmanaged sing-box systemd unit")
        return None
    active, enabled, invocation = (
        props["ActiveState"],
        props["UnitFileState"],
        props["InvocationID"],
    )
    if (
        not result.ok
        or props["LoadState"] != "loaded"
        or props["FragmentPath"] != str(service.UNIT_PATH)
        or enabled not in {"enabled", "disabled"}
        or active not in {"active", "inactive", "failed"}
        or (
            props["SubState"] != "running"
            or not re.fullmatch(r"[1-9][0-9]*", props["MainPID"])
            or not re.fullmatch(r"[0-9a-f]{32}", invocation)
            or invocation == "0" * 32
            if active == "active"
            else props["MainPID"] != "0"
        )
    ):
        raise SingboxError("could not verify the owned sing-box systemd unit")
    return store.Runtime(active, enabled, invocation, props["MainPID"])


def verify_runtime(
    runner: Runner, *, active: str, enabled: str | None = None, changed_from: str | None = None
) -> store.Runtime:
    observed = read_runtime(runner, owned=True)
    if (
        observed is None
        or observed.active != active
        or (enabled is not None and observed.enabled != enabled)
        or (changed_from is not None and observed.invocation == changed_from)
    ):
        raise SingboxError(f"could not verify sing-box runtime state {active}/{enabled or 'any'}")
    return observed


def same_runtime(runner: Runner, expected: store.Runtime) -> None:
    if read_runtime(runner, owned=True) != expected:
        raise SingboxError("service runtime changed outside the lifecycle transaction")


class _RealityContext(TypedDict, total=False):
    allow_reality: bool


def reality_context(allowed: bool) -> _RealityContext:
    return {"allow_reality": True} if allowed else {}


def verify_ready(
    runner: Runner,
    expected: store.Runtime,
    checkpoint: service.StartupCheckpoint | None,
    *,
    allow_reality: bool = False,
) -> None:
    service.verify_ready(
        runner,
        invocation_id=expected.invocation,
        checkpoint=checkpoint,
        root=store.FS_ROOT,
        **reality_context(allow_reality),
    )
    same_runtime(runner, expected)


def preflight(
    runner: Runner,
    action: str,
    mode: str,
    config: Path | None,
    *,
    generate: bool = False,
    allow_reality: bool = False,
) -> store.Installed:
    store.guard(mode)
    if mode == "client":
        try:
            store.check_directory(store.CLIENT_BINARY.parent, public=True)
        except FileNotFoundError:
            pass
    receipt = store.read_receipt(mode)
    if receipt is not None:
        store.assert_owned(mode, receipt)
        if action != "update":
            store.stored_versions(mode, receipt)
    elif store.present(store.versions_path(mode)):
        raise SingboxError(f"orphaned {mode} sing-box version history; inspect before retrying")
    elif store.present(store.binary(mode)) or (
        mode == "service" and store.present(store.UNIT_FILE)
    ):
        raise SingboxError(f"refusing to adopt an unmanaged {mode} binary or unit")

    runtime, plan = None, None
    if mode == "service":
        service.require_identity_policy(root=store.FS_ROOT)
        runtime = read_runtime(runner, owned=receipt is not None)
        if generate:
            if receipt is not None or store.present(store.canonical_config()):
                raise SingboxError("refusing to adopt an unmanaged service or canonical config")
            service.preflight_generated_config(runner, root=store.FS_ROOT)
        elif action == "uninstall" and receipt is not None:
            service.verify_uninstall(runner, root=store.FS_ROOT)
        elif action == "install" or (action in {"update", "configure"} and receipt is not None):
            plan = service.preflight(
                runner, config=config, root=store.FS_ROOT, **reality_context(allow_reality)
            )
            if plan.create_unit != (receipt is None) or (
                receipt is not None and (plan.create_account or plan.create_config)
            ):
                raise SingboxError("service provisioning differs from its ownership receipt")
    if action == "update" and receipt is None:
        raise SingboxError(f"LHM sing-box {mode} is not installed; use install")
    if action == "configure" and receipt is None:
        raise SingboxError("configure requires an installed LHM-managed dual-domain service")
    return store.Installed(receipt, runtime, plan)


def extract_profile_paths(data: bytes) -> tuple[str, str]:
    try:
        return singbox_profile.extract_paths(data)
    except ValueError as exc:
        raise SingboxError("invalid managed sing-box WebSocket configuration") from exc


def check_profile_config(
    runner: Runner, receipt: store.ProfileReceipt, plan: service.ServicePlan | None = None
) -> tuple[str, str]:
    paths = _check_profile_paths(receipt)
    if plan is None:
        plan = service.preflight(
            runner, root=store.FS_ROOT, **reality_context(receipt.reality is not None)
        )
    if plan.create_config or plan.config_digest != receipt.config_digest:
        raise SingboxError("canonical config does not match the sing-box profile receipt")
    return paths


def _check_profile_paths(receipt: store.ProfileReceipt) -> tuple[str, str]:
    data = _profile_content(receipt)
    paths = extract_profile_paths(data)
    if paths != receipt.paths:
        raise SingboxError("canonical WebSocket paths do not match the sing-box profile receipt")
    try:
        reality = singbox_profile.extract_reality(
            data, public_key=receipt.reality.public_key if receipt.reality is not None else None
        )
    except ValueError:
        raise SingboxError("invalid managed sing-box REALITY configuration") from None
    if (reality is None) != (receipt.reality is None) or (
        reality is not None
        and receipt.reality is not None
        and (reality.server_name, reality.handshake_ip)
        != (receipt.reality.settings.server_name, receipt.reality.handshake_address)
    ):
        raise SingboxError("canonical REALITY settings do not match the sing-box profile receipt")
    return paths


def _profile_content(receipt: store.ProfileReceipt) -> bytes:
    data = service.read_config(store.FS_ROOT, service.CONFIG)
    if data is None or hashlib.sha256(data).hexdigest() != receipt.config_digest:
        raise SingboxError("config does not match the sing-box profile digest")
    return data


def operation(
    runner: Runner, action: str, mode: str, config: Path | None, domains: tuple[str, str] | None
) -> tuple[store.Installed, DomainState | None]:
    store.guard(mode)
    if mode == "service":
        service.require_identity_policy(root=store.FS_ROOT)
    if mode == "service" and store.present(store.profile_stage()):
        raise SingboxError("unresolved service profile staging; inspect it before retrying")
    profile = store.read_profile() if mode == "service" else None
    backend = store.read_receipt(mode) if mode == "service" else None
    profile_digest = profile.digest() if profile is not None else None
    if backend is not None and backend.profile != profile_digest:
        raise SingboxError("service receipt does not match sing-box profile ownership")
    if action == "configure" and (profile is None or backend is None):
        raise SingboxError("configure requires an installed LHM-managed dual-domain service")
    if profile is None and domains is None:
        return preflight(runner, action, mode, config), None
    if profile is not None:
        if config is not None or (domains is not None and domains != profile.domains):
            raise SingboxError("refusing to replace the managed sing-box domains or config")
        if action == "install" and domains is None and backend is None:
            vless, trojan = profile.domains
            raise SingboxError(
                "reinstall the retained profile with "
                f"--vless-domain {vless} --trojan-domain {trojan}"
            )
        domains = profile.domains
    assert domains is not None
    allow_reality = profile is not None and profile.reality is not None
    if allow_reality and backend is not None:
        store.assert_owned(mode, backend)
        store.stored_versions(mode, backend)
    paths = _check_profile_paths(profile) if profile is not None else None
    present = backend is not None
    snapshot = singbox_caddy.inspect_singbox_route(
        runner, domains, present=present, paths=paths if present else None
    )
    if action not in {"install", "uninstall"} or (action == "uninstall" and not present):
        snapshot.require_current()
    if present and action != "uninstall" and snapshot.fingerprint is None:
        raise SingboxError("managed Caddy route is not active; refusing to assume it is ready")
    if present and action == "install" and snapshot.service.enable != "enabled":
        raise SingboxError("Caddy is not enabled at boot; restore Caddy enablement and retry")
    installed = preflight(
        runner, action, mode, config, generate=profile is None, allow_reality=allow_reality
    )
    if installed.receipt != backend:
        raise SingboxError("service receipt changed during profile inspection")
    if profile is not None:
        check_profile_config(runner, profile, installed.plan)
    return installed, DomainState(domains, profile, snapshot, present, paths)


def check_domain(
    runner: Runner,
    state: DomainState,
    profile: store.ProfileReceipt,
    *,
    present: bool,
    require_enabled: bool = False,
    repaired: bool = False,
) -> None:
    if profile.paths != state.paths:
        raise SingboxError("managed WebSocket paths changed during the sing-box transaction")
    if store.read_profile() != state.receipt:
        raise SingboxError("sing-box profile receipt changed outside the lifecycle transaction")
    caddy = singbox_caddy.inspect_singbox_route(
        runner, state.domains, present=present, paths=profile.paths if present else None
    )
    if present != state.present:
        singbox_caddy.verify_singbox_transition(state.caddy, caddy)
    elif repaired:
        expected = replace(state.caddy, permissions_ok=True)
        if expected.config is not None and expected.text != render_config(expected.config):
            expected = replace(
                expected, text=render_config(expected.config), fingerprint=caddy.fingerprint
            )
        if caddy != expected:
            raise SingboxError("Caddy changed outside the confirmed Caddyfile repair")
    elif caddy != state.caddy:
        raise SingboxError("Caddy changed outside the sing-box lifecycle transaction")
    caddy.require_current()
    if present and caddy.fingerprint is None:
        raise SingboxError("could not verify the active Caddy route")
    if require_enabled and caddy.service.enable != "enabled":
        raise SingboxError("could not verify Caddy enablement at boot")
    check_profile_config(runner, profile)
