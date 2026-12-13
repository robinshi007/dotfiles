"""Explicit, ownership-checked sing-box lifecycle transactions."""

import hashlib
import logging
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import replace
from pathlib import Path

from lhm.core import singbox_artifact as artifact
from lhm.core import singbox_display, singbox_profile
from lhm.core import singbox_reality as reality_config
from lhm.core import singbox_reality_target as reality_target
from lhm.core import singbox_service as service
from lhm.core import singbox_versions as versions
from lhm.core.confirm import bypass_requested, confirm_once, is_root
from lhm.core.distro import DistroError
from lhm.core.files import fsync_dir, locked_target
from lhm.core.mutations import mutations_allowed
from lhm.core.report import Status, StepResult
from lhm.core.runner import CommandError, Runner
from lhm.modules import singbox_caddy
from lhm.modules import singbox_checks as checks
from lhm.modules import singbox_store as store
from lhm.modules import singbox_switch as switch
from lhm.modules.caddy import CaddyError
from lhm.modules.singbox_store import SingboxError, validate_domains

_MODES = ("client", "service")


def _enable(
    runner: Runner,
    previous: store.Runtime,
    *,
    validated: service.ServicePlan | None = None,
    receipt: store.Receipt | None = None,
    allow_reality: bool = False,
    domain: checks.DomainState | None = None,
) -> None:
    needs_start = previous.active != "active"
    context = checks.reality_context(allow_reality)
    checkpoint = (
        service.readiness_checkpoint(runner, root=store.FS_ROOT, **context) if needs_start else None
    )
    if (
        validated is not None
        and service.preflight(runner, config=None, root=store.FS_ROOT, **context) != validated
    ):
        raise SingboxError("installed service inputs changed after candidate validation")
    if domain is not None:
        if receipt is None or domain.receipt is None or receipt.profile != domain.receipt.digest():
            raise SingboxError("missing owned profile binding before enablement")
        if needs_start:
            service.check_reality_port(root=store.FS_ROOT)
        checks.check_domain(runner, domain, domain.receipt, present=True, require_enabled=True)
        store.assert_owned("service", receipt)
    checks.same_runtime(runner, previous)
    if receipt is not None:
        if store.read_receipt("service") != receipt:
            raise SingboxError("service receipt changed before enablement")
        store.stored_versions("service", receipt)
    checks.systemctl(runner, "enable", "--now", "--", service.UNIT)
    active = checks.verify_runtime(runner, active="active", enabled="enabled")
    if needs_start:
        checks.verify_ready(runner, active, checkpoint, allow_reality=allow_reality)
    elif (active.invocation, active.pid) != (previous.invocation, previous.pid):
        raise SingboxError("the running service changed during enablement")


def _satisfied(
    action: str, installed: store.Installed, latest: artifact.SingBoxRelease | None = None
) -> str | None:
    if action == "uninstall" and installed.receipt is None:
        return "not installed"
    if action == "install" and installed.receipt is not None:
        if installed.runtime is None:
            return "client already installed"
        if installed.runtime.active == "active" and installed.runtime.enabled == "enabled":
            return "service already installed, enabled and active"
    if latest is not None and installed.receipt is not None:
        if (installed.receipt.version, installed.receipt.archive) == (
            latest.version,
            latest.archive_sha256,
        ):
            return f"already at the latest stable release {latest.version}"
    return None


_ERRORS = (
    SingboxError,
    artifact.SingBoxArtifactError,
    service.ServiceError,
    versions.VersionError,
    CaddyError,
    CommandError,
    DistroError,
    reality_target.TargetError,
    OSError,
)


@contextmanager
def _staged_profile_config(content: bytes) -> Iterator[Path]:
    stage = store.profile_stage()
    stage.mkdir(mode=0o700)
    config = stage / "config.json"
    try:
        fsync_dir(stage.parent)
        store.atomic(config, content, 0o600, replace=False)
        yield Path("/") / config.relative_to(store.FS_ROOT)
    finally:
        if store.present(config):
            store.remove(config)
        stage.rmdir()
        fsync_dir(stage.parent)


def _https_detail(ready: bool) -> str:
    if ready:
        return "verified trusted HTTPS and both WebSocket upgrades through loopback"
    return "route active locally; trusted HTTPS and WebSocket verification pending ACME"


def _activate_domain(
    runner: Runner, state: checks.DomainState, profile: store.ProfileReceipt
) -> str:
    runtime = checks.verify_runtime(runner, active="active", enabled="enabled")
    checks.verify_ready(runner, runtime, None, allow_reality=profile.reality is not None)
    paths = checks.check_profile_config(runner, profile)
    if paths != state.paths:
        raise SingboxError("managed WebSocket paths changed before Caddy activation")
    repair = state.present and not state.caddy.current
    if state.present and not repair:
        ready = singbox_caddy.verify_singbox_https(runner, state.domains, paths=paths)
    else:
        proof = singbox_caddy.apply_singbox_route(
            runner, state.domains, present=True, prior=state.caddy, paths=paths
        )
        ready = proof.https_ready
    checks.check_domain(runner, state, profile, present=True, require_enabled=True, repaired=repair)
    checks.same_runtime(runner, runtime)
    if state.receipt is None:
        store.atomic(store.profile_path(), store.encode_json(profile.data()), 0o600, replace=False)
    return f"Caddy for {' and '.join(state.domains)}: {_https_detail(ready)}"


def _offer_fresh_profile(
    runner: Runner, expected: store.ProfileReceipt, *, reality_only: bool = False
) -> None:
    def still_committed() -> bool:
        if (
            runner.verbose
            or bypass_requested()
            or logging.getLogger("lhm.runner").isEnabledFor(logging.INFO)
        ):
            return False
        try:
            if store.present(store.pending("service")) or store.read_profile() != expected:
                return False
            receipt = store.read_receipt("service")
            if receipt is None or receipt.profile != expected.digest():
                return False
            store.assert_owned("service", receipt)
            store.stored_versions("service", receipt)
        except _ERRORS:
            return False
        return True

    if still_committed():
        singbox_display.offer_profile(
            domains=expected.domains,
            paths=expected.paths,
            config_digest=expected.config_digest,
            root=store.FS_ROOT,
            still_committed=still_committed,
            **(
                {
                    "reality": expected.reality.settings,
                    "public_key": expected.reality.public_key,
                    "reality_only": reality_only,
                }
                if expected.reality is not None
                else {}
            ),
        )


def _install(
    runner: Runner,
    mode: str,
    installed: store.Installed,
    config: Path | None,
    domain: checks.DomainState | None,
) -> str:
    receipt = installed.receipt
    plan = installed.plan
    profile = None
    if domain is not None:
        if plan is None or domain.paths is None:
            raise SingboxError("missing provisioning plan for the sing-box profile")
        profile = domain.receipt or store.ProfileReceipt(
            domain.domains, domain.paths, plan.config_digest
        )
        if profile.reality is not None and (
            installed.runtime is None or installed.runtime.active != "active"
        ):
            service.check_reality_port(root=store.FS_ROOT)
    allow_reality = profile is not None and profile.reality is not None
    if receipt is not None:
        service.verify(runner, root=store.FS_ROOT, **checks.reality_context(allow_reality))
        current = (
            checks.operation(runner, "install", mode, config, None)
            if allow_reality
            else (checks.preflight(runner, "install", mode, config), domain)
        )
        if current != (installed, domain):
            raise SingboxError("service state changed during config verification")
        if allow_reality and domain is not None and not domain.caddy.current:
            raise SingboxError(
                "before re-enabling REALITY, restore the managed Caddyfile to root:caddy "
                "0640 without extended ACLs and migrate any legacy admin socket to the "
                "current |0600 template in both disk and running Caddy config; then retry"
            )
        store.guard(mode)
        service.recheck_identity(runner, root=store.FS_ROOT)
        store.begin("install", mode, installed, receipt, profile=profile)
        if installed.runtime is None:
            raise SingboxError("missing prior service runtime")
        _enable(
            runner,
            installed.runtime,
            validated=plan if allow_reality else None,
            receipt=receipt,
            allow_reality=allow_reality,
            domain=domain if allow_reality else None,
        )
        store.assert_owned(mode, receipt)
        result = "service enabled and started"
        if domain is not None and profile is not None:
            result += f"; {_activate_domain(runner, domain, profile)}"
            store.assert_owned(mode, receipt)
        store.remove(store.pending(mode))
        return result

    payload, receipt = switch.acquire(runner)
    if checks.preflight(runner, "install", mode, config, allow_reality=allow_reality) != installed:
        raise SingboxError("installation state changed during artifact staging")
    if profile is not None and plan is not None:
        receipt = _profile_candidate(receipt, profile, log=plan.log)
    store.guard(mode)
    service.recheck_identity(runner, root=store.FS_ROOT)
    store.begin("install", mode, installed, receipt, profile=profile)
    result = _publish_install(runner, mode, plan, payload, receipt, domain, profile)
    store.remove(store.pending(mode))
    return result


def _profile_candidate(
    receipt: store.Receipt, profile: store.ProfileReceipt, *, log: str | None
) -> store.Receipt:
    return replace(
        receipt, unit=hashlib.sha256(service.render_unit(log)).hexdigest(), profile=profile.digest()
    )


def _publish_install(
    runner: Runner,
    mode: str,
    plan: service.ServicePlan | None,
    payload: bytes,
    receipt: store.Receipt,
    domain: checks.DomainState | None,
    profile: store.ProfileReceipt | None,
) -> str:
    if plan is None:
        store.atomic(store.binary(mode), payload, 0o755, replace=False)
    else:
        with switch.staged_service_binary(payload, receipt.binary) as binary:
            validated = service.provision(
                runner, plan, confirmed=True, binary=binary, root=store.FS_ROOT
            )
        unit = store.digest(store.UNIT_FILE, 0o644)
        if unit is None or (receipt.unit is not None and unit != receipt.unit):
            raise SingboxError("provisioning did not create the planned service unit")
        receipt = replace(receipt, unit=unit)
        store.atomic(store.binary(mode), payload, 0o755, replace=False)
        checks.systemctl(runner, "daemon-reload")
        runtime = checks.verify_runtime(runner, active="inactive", enabled="disabled")
        store.assert_owned(mode, receipt)
        _enable(runner, runtime, validated=validated, allow_reality=plan.allow_reality)
    store.assert_owned(mode, receipt)
    store.atomic(store.receipt_path(mode), receipt.encode(mode), 0o600, replace=False)
    result = f"installed {mode} {receipt.version}"
    if domain is not None and profile is not None:
        result += f"; {_activate_domain(runner, domain, profile)}"
        store.assert_owned(mode, receipt)
    return result


def _install_fresh_profile(
    runner: Runner,
    name: str,
    installed: store.Installed,
    state: checks.DomainState,
    *,
    display_credentials: bool,
    reality: reality_config.RealitySettings | None = None,
) -> StepResult:
    mode = "service"
    address = None
    if reality is not None:
        service.check_reality_port(root=store.FS_ROOT)
        address = switch.reality_address(runner, reality, state.domains)
    payload, candidate = switch.acquire(runner)
    if checks.operation(runner, "install", mode, None, state.domains) != (installed, state):
        raise SingboxError("installation state changed during artifact staging")
    store.guard(mode)
    service.recheck_identity(runner, root=store.FS_ROOT)
    content = singbox_profile.generate_config()
    reality_receipt = None
    if reality is not None and address is not None:
        with switch.staged_service_binary(payload, candidate.binary) as binary:
            content, reality_receipt = switch.add_reality_config(
                runner,
                content,
                reality,
                address,
                store.FS_ROOT / binary.relative_to("/"),
                candidate.binary,
            )
        if checks.operation(runner, "install", mode, None, state.domains) != (installed, state):
            raise SingboxError("installation state changed during REALITY key generation")
        service.check_reality_port(root=store.FS_ROOT)
    profile = store.ProfileReceipt(
        state.domains,
        checks.extract_profile_paths(content),
        hashlib.sha256(content).hexdigest(),
        reality_receipt,
    )
    candidate = _profile_candidate(candidate, profile, log=None)
    staged = replace(state, paths=profile.paths)
    store.guard(mode)
    service.recheck_identity(runner, root=store.FS_ROOT)
    try:
        store.begin("install", mode, installed, candidate, profile=profile, stage_profile=True)
        with _staged_profile_config(content) as source:
            plan = service.preflight(
                runner,
                config=source,
                root=store.FS_ROOT,
                **checks.reality_context(reality_receipt is not None),
            )
            if (
                not plan.create_config
                or not plan.create_unit
                or plan.config_digest != profile.config_digest
                or plan.log is not None
            ):
                raise SingboxError("service inputs changed before profile provisioning")
            detail = _publish_install(runner, mode, plan, payload, candidate, staged, profile)
        if store.read_receipt(mode) != candidate:
            raise SingboxError("service receipt changed before profile commit")
        store.assert_owned(mode, candidate)
        checks.check_domain(
            runner, replace(staged, receipt=profile), profile, present=True, require_enabled=True
        )
        store.remove(store.pending(mode))
    except _ERRORS as exc:
        if store.present(store.pending(mode)):
            raise store.unresolved(mode, exc) from exc
        raise
    if display_credentials:
        _offer_fresh_profile(runner, profile)
    return StepResult(name, Status.CHANGED, detail)


def _uninstall(
    runner: Runner, mode: str, installed: store.Installed, domain: checks.DomainState | None
) -> str:
    receipt = installed.receipt
    if receipt is None:
        raise SingboxError("cannot uninstall a mode without a receipt")
    history = store.stored_versions(mode, receipt)

    def check_receipt() -> None:
        if store.read_receipt(mode) != receipt:
            raise SingboxError("sing-box ownership receipt changed during uninstall")

    def check_metadata() -> None:
        check_receipt()
        if store.stored_versions(mode, receipt) != history:
            raise SingboxError("sing-box version history changed during uninstall")

    profile = domain.receipt if domain is not None else None
    store.begin("uninstall", mode, installed, profile=profile)
    if domain is not None and profile is not None:
        if installed.runtime is None:
            raise SingboxError("missing prior service runtime")
        checks.same_runtime(runner, installed.runtime)
        check_metadata()
        singbox_caddy.apply_singbox_route(
            runner, domain.domains, present=False, prior=domain.caddy, paths=None
        )
        checks.check_domain(runner, domain, profile, present=False)
    if installed.runtime is not None:
        checks.same_runtime(runner, installed.runtime)
        check_metadata()
        checks.systemctl(runner, "stop", "--", service.UNIT)
        checks.verify_runtime(runner, active="inactive", enabled=installed.runtime.enabled)
        check_receipt()
        checks.systemctl(runner, "disable", "--", service.UNIT)
        service.verify_uninstall(runner, root=store.FS_ROOT)
        checks.verify_runtime(runner, active="inactive", enabled="disabled")
        store.assert_owned(mode, receipt)
        check_metadata()
        store.remove(store.UNIT_FILE)
        checks.systemctl(runner, "daemon-reload")
        checks.read_runtime(runner, owned=False)
    if store.digest(store.binary(mode), 0o755) != receipt.binary:
        raise SingboxError("refusing to remove a binary that no longer matches the receipt")
    check_metadata()
    store.remove(store.binary(mode))
    if history is not None:
        check_metadata()
        store.remove(store.versions_path(mode))
    check_receipt()
    store.remove(store.receipt_path(mode))
    if domain is not None and profile is not None:
        checks.check_domain(runner, domain, profile, present=False)
    store.remove(store.pending(mode))
    return (
        "uninstalled service; retained config, logs and account"
        if mode == "service"
        else ("uninstalled client")
    )


def _apply(
    runner: Runner,
    name: str,
    action: str,
    mode: str,
    installed: store.Installed,
    config: Path | None,
    domain: checks.DomainState | None,
    version_plan: switch.VersionPlan | None,
) -> StepResult:
    try:
        if action == "install":
            detail = _install(runner, mode, installed, config, domain)
        elif action == "update":
            if version_plan is None:
                raise SingboxError("missing sing-box version plan")
            detail = switch.update(runner, mode, installed, domain, version_plan)
        else:
            detail = _uninstall(runner, mode, installed, domain)
    except _ERRORS as exc:
        if store.present(store.pending(mode)):
            raise store.unresolved(mode, exc) from exc
        raise
    return StepResult(name, Status.CHANGED, detail)


def _select(mode: str | None) -> str:
    if mode is not None:
        return mode
    for candidate in _MODES:
        if store.present(store.pending(candidate)):
            raise SingboxError("unresolved sing-box lifecycle; select an explicit --type")
    installed = [candidate for candidate in _MODES if store.read_receipt(candidate) is not None]
    if len(installed) != 1:
        raise SingboxError("select --type client or --type service; exactly one mode was not found")
    return installed[0]


def _plan(
    action: str,
    mode: str | None,
    config: Path | None,
    domains: tuple[str, str] | None,
    *,
    rollback: bool = False,
    version_plan: switch.VersionPlan | None = None,
    reality: reality_config.RealitySettings | None = None,
) -> str:
    verb = "roll back" if rollback else action
    if mode is None:
        details = f"{verb} the only installed LHM sing-box mode (otherwise require --type)"
    else:
        details = f"{verb} LHM sing-box {mode} at {store.binary(mode)}"
    if action == "update":
        if version_plan is not None:
            details += f" from {version_plan.history.current.version} to {version_plan.target}"
        if rollback:
            details += "; use only the locally verified previous release"
        else:
            details += "; use the official latest stable release and verify its artifact"
    if mode == "service":
        if action == "install" and domains is not None:
            details += "; repair managed Caddyfile permissions and migrate its template if needed"
        match action:
            case "install":
                details += "; validate config, enable --now and verify sing-box.service"
                if config is not None:
                    details += f" using config from {str(config)!r}"
                if domains is not None:
                    vless, trojan = domains
                    details += (
                        "; activate Caddy HTTPS and automatic ACME for "
                        f"VLESS {vless} (127.0.0.1:10001) and Trojan {trojan} "
                        "(127.0.0.1:10002), each with one generated or retained WebSocket path. "
                        "Point both public DNS A (and AAAA if used) records at this host and make "
                        "TCP 80/443 reachable first. No DNS or firewall changes."
                    )
            case "update":
                details += "; validate config and restart only if already active"
                if domains is not None:
                    details += f"; preserve credentials and routes for {' and '.join(domains)}"
            case "configure":
                details += (
                    "; preserve installed version, WebSocket credentials and Caddy routes; "
                    "validate the candidate and restart only if already active"
                )
            case "uninstall":
                if domains is not None:
                    details += f"; first remove only the Caddy routes for {' and '.join(domains)}"
                details += "; stop, disable and remove the unit; retain config, log and account"
    if reality is not None:
        details += (
            f"; add a public IPv4 TCP listener on 0.0.0.0:8443 for {reality.endpoint} "
            f"and verify TLS 1.3 to {reality.handshake_target} with SNI {reality.server_name}. "
            "No DNS or firewall changes."
        )
    return details


def lifecycle(
    runner: Runner,
    *,
    action: str,
    mode: str | None = None,
    config: Path | None = None,
    domains: tuple[str, str] | None = None,
    display_credentials: bool = False,
    rollback: bool = False,
    reality: reality_config.RealitySettings | None = None,
) -> list[StepResult]:
    """Install, configure, update, or uninstall exactly one LHM-owned mode."""
    name = f"sing-box {action}"
    scope = ExitStack()
    try:
        if action not in ("install", "configure", "update", "uninstall"):
            raise SingboxError("expected install, configure, update, or uninstall")
        if rollback and action != "update":
            raise SingboxError("--rollback is only valid for update")
        if mode is not None and mode not in _MODES:
            raise SingboxError("expected --type client or --type service")
        if action == "install" and mode is None:
            mode = "client"
        if action == "configure":
            if mode not in (None, "service") or reality is None:
                raise SingboxError(
                    "configure requires --add-reality for the managed system service"
                )
            mode = "service"
        if reality is not None and not (
            action == "configure" or (action == "install" and mode == "service" and domains)
        ):
            raise SingboxError("--with-reality requires fresh service install with both domains")
        if config is not None and (action != "install" or mode != "service"):
            raise SingboxError("--config is only valid for service install")
        if domains is not None:
            if action != "install" or mode != "service" or config is not None:
                raise SingboxError("domain flags require service install without --config")
            domains = validate_domains(domains)
        if runner.dry_run or not mutations_allowed():
            detail = _plan(action, mode, config, domains, rollback=rollback, reality=reality)
            if mode != "client":
                detail += "; conditional: systemd NSS identity evidence is not verified in dry-run"
            return [StepResult(name, Status.PLANNED, detail)]
        if not is_root():
            raise SingboxError("root is required; use --dry-run to preview the plan")

        selected = _select(mode)
        identity = None
        if selected == "service":
            # Defer checks.operation: systemctl show of a named unit can implicitly load it.
            store.guard(selected)
            backend = store.read_receipt(selected)
            prior_profile = store.read_profile()
            identity = service.prepare_identity(
                runner,
                root=store.FS_ROOT,
                owned_digest=backend.unit if backend else None,
                config=config,
                require_config=action == "install" and domains is None,
                allow_reality=bool(prior_profile and prior_profile.reality),
                ownership_only=action == "uninstall"
                and backend is not None
                and prior_profile is None,
                bind_config=action == "install",
            )
            if identity is not None:
                if backend is not None:
                    store.assert_owned(selected, backend)
                if not confirm_once(
                    [
                        _plan(
                            action,
                            selected,
                            config,
                            domains or (prior_profile.domains if prior_profile else None),
                            rollback=rollback,
                            reality=reality,
                        ),
                        "Conditional plan: acknowledge that no external identity or membership "
                        "source is in use, even if it is currently offline.",
                        f"Reserve {service.USER}, UID {identity.uid} and GID {identity.gid} "
                        "exclusively for this unit; ensure there are no concurrent identity, "
                        "provider or unit changes, or other uses of this name or these IDs.",
                        "The identity check can load unit definitions and update PID 1 dependency "
                        "metadata and caches. The check does not start, enable or reload units. "
                        "If the check succeeds, apply the plan above.",
                    ],
                    allow_bypass=False,
                ):
                    return [StepResult(name, Status.ABORTED, "confirmation declined")]
                store.guard(selected)
                # Initial proof + guards through lifecycle commit, including up to
                # three provisioning proofs and one extra generated-profile proof.
                max_proofs = {"install": 8 if domains else 7, "update": 5}.get(action, 3)
                scope.enter_context(
                    service.authorize_identity(
                        runner, store.FS_ROOT, identity, confirmed=True, max_proofs=max_proofs
                    )
                )
        prior, profile = checks.operation(runner, action, selected, config, domains)
        if (
            reality is not None
            and action == "install"
            and (profile is None or profile.receipt is not None or prior.receipt is not None)
        ):
            raise SingboxError(
                "--with-reality requires a fresh install; use configure --add-reality"
            )
        if action == "configure" and profile is not None and profile.receipt is not None:
            existing = profile.receipt.reality
            if existing is not None:
                if existing.settings != reality:
                    raise SingboxError("refusing to replace the managed REALITY settings")
                service.verify(runner, root=store.FS_ROOT, allow_reality=True)
                if prior.runtime is None:
                    raise SingboxError("missing verified service runtime")
                if prior.runtime.active == "active":
                    checks.verify_ready(runner, prior.runtime, None, allow_reality=True)
                else:
                    service.check_reality_port(root=store.FS_ROOT)
                if checks.operation(runner, action, selected, config, domains) != (prior, profile):
                    raise SingboxError("installed state changed during REALITY verification")
                return [StepResult(name, Status.SKIPPED, "REALITY already configured")]
        version_plan = None
        if action == "update":
            if prior.receipt is None:
                raise SingboxError("missing installed sing-box ownership receipt")
            service.recheck_identity(runner, root=store.FS_ROOT)
            version_plan = switch.plan_version(runner, selected, prior.receipt, rollback=rollback)
        satisfied = _satisfied(action, prior, version_plan.latest if version_plan else None)
        repair_only = bool(
            satisfied and action == "install" and profile is not None and not profile.caddy.current
        )
        if satisfied and not repair_only:
            detail = satisfied
            if prior.runtime is not None:
                allow_reality = bool(profile and profile.receipt and profile.receipt.reality)
                service.verify(runner, root=store.FS_ROOT, **checks.reality_context(allow_reality))
                if profile is not None and prior.runtime.active == "active":
                    checks.verify_ready(runner, prior.runtime, None, allow_reality=allow_reality)
                    if profile.paths is None:
                        raise SingboxError("missing managed WebSocket paths")
                    ready = singbox_caddy.verify_singbox_https(
                        runner, profile.domains, paths=profile.paths
                    )
                    detail += f"; {_https_detail(ready)}"
            if checks.operation(runner, action, selected, config, domains) != (prior, profile):
                raise SingboxError("installed state changed during verification")
            if version_plan is not None and (
                prior.receipt is None
                or store.stored_versions(selected, prior.receipt) != version_plan.stored
            ):
                raise SingboxError("version history changed during verification")
            return [StepResult(name, Status.SKIPPED, detail)]
        if identity is None and not confirm_once(
            [
                _plan(
                    action,
                    selected,
                    config,
                    profile.domains if profile else None,
                    rollback=rollback,
                    version_plan=version_plan,
                    reality=reality,
                )
            ]
        ):
            return [StepResult(name, Status.ABORTED, "confirmation declined")]

        if action == "install" and selected == "service":
            if checks.operation(runner, action, selected, config, domains) != (prior, profile):
                raise SingboxError("installed state changed; rerun to review the new plan")

        service.recheck_identity(runner, root=store.FS_ROOT)
        if identity is not None:
            # Keep a full window for each proof after we create the lifecycle lock.
            remaining = 1  # Under the lifecycle lock.
            if action in ("install", "update"):
                remaining += 1  # After staging, before the transaction.
            if action == "install" and prior.receipt is None:
                remaining += 3 if identity.proof is None else 1  # Account provisioning.
                if profile is not None and profile.receipt is None:
                    remaining += 1  # After generating profile credentials.
            service.require_identity_recheck_budget(remaining)
        store.check_directory(store.STATE_DIR, create=True)
        # Use the same lock for inference and both modes; no mutation before consent.
        with (
            locked_target(store.STATE_DIR / "lifecycle"),
            singbox_caddy.singbox_lock() if profile is not None else nullcontext(),
        ):
            if _select(mode) != selected:
                raise SingboxError("installed modes changed; rerun to review the new plan")
            store.guard(selected)
            service.recheck_identity(runner, root=store.FS_ROOT)
            current, checked_profile = checks.operation(runner, action, selected, config, domains)
            if (current, checked_profile) != (prior, profile):
                raise SingboxError("installed state changed; rerun to review the new plan")
            if version_plan is not None and (
                current.receipt is None
                or store.stored_versions(selected, current.receipt) != version_plan.stored
            ):
                raise SingboxError("version history changed; rerun to review the new plan")
            if repair_only:
                if checked_profile is None or checked_profile.receipt is None:
                    raise SingboxError("missing managed profile for Caddyfile repair")
                receipt = checked_profile.receipt
                service.verify(
                    runner,
                    root=store.FS_ROOT,
                    **checks.reality_context(receipt.reality is not None),
                )
                detail = _activate_domain(runner, checked_profile, receipt)
                return [StepResult(name, Status.CHANGED, detail)]
            if action == "configure":
                if reality is None or checked_profile is None:
                    raise SingboxError("missing managed profile or REALITY settings")
                try:
                    detail, committed = switch.configure_reality(
                        runner, current, checked_profile, reality
                    )
                except _ERRORS as exc:
                    if store.present(store.pending(selected)):
                        raise store.unresolved(selected, exc) from exc
                    raise
                if display_credentials:
                    _offer_fresh_profile(runner, committed, reality_only=True)
                return [StepResult(name, Status.CHANGED, detail)]
            if profile is None or profile.receipt is not None:
                return [
                    _apply(runner, name, action, selected, current, config, profile, version_plan)
                ]
            return [
                _install_fresh_profile(
                    runner,
                    name,
                    current,
                    profile,
                    display_credentials=display_credentials,
                    reality=reality,
                )
            ]
    except _ERRORS as exc:
        return [StepResult(name, Status.FAIL, str(exc))]
    finally:
        scope.close()
