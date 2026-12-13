"""Stage sing-box candidates and switch or recover binaries and REALITY configs."""

import hashlib
import json
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path

from lhm.core import singbox_artifact as artifact
from lhm.core import singbox_profile
from lhm.core import singbox_reality as reality_config
from lhm.core import singbox_reality_target as reality_target
from lhm.core import singbox_service as service
from lhm.core import singbox_versions as versions
from lhm.core.runner import Runner
from lhm.modules import singbox_checks as checks
from lhm.modules import singbox_store as store
from lhm.modules.singbox_store import SingboxError


def _try_restart(
    runner: Runner,
    previous: store.Runtime,
    checkpoint: service.StartupCheckpoint | None,
    *,
    allow_reality: bool = False,
) -> store.Runtime:
    checks.same_runtime(runner, previous)
    checks.systemctl(runner, "try-restart", "--", service.UNIT)
    observed = checks.verify_runtime(
        runner, active="active", enabled=previous.enabled, changed_from=previous.invocation
    )
    checks.verify_ready(runner, observed, checkpoint, allow_reality=allow_reality)
    return observed


def acquire(
    runner: Runner, release: artifact.SingBoxRelease | None = None
) -> tuple[bytes, store.Receipt]:
    with artifact.acquire_singbox(release, runner=runner) as staged:
        manifest = staged.manifest
        if release is not None and (manifest.version, manifest.archive_sha256) != (
            release.version,
            release.archive_sha256,
        ):
            raise SingboxError("staged sing-box artifact differs from the selected release")
        payload = store.read_verified(staged.binary_path, 0o500, manifest.binary_sha256)
        return payload, store.Receipt(
            manifest.version, manifest.archive_sha256, manifest.binary_sha256, None
        )


@contextmanager
def staged_service_binary(payload: bytes, digest: str) -> Iterator[Path]:
    parent = store.SERVICE_BINARY.parent
    store.check_directory(parent, create=True, public=True)
    with tempfile.TemporaryDirectory(prefix=".lhm-sing-box-check-", dir=parent) as tmp:
        directory = Path(tmp)
        directory.chmod(0o755)
        candidate = directory / "sing-box"
        store.atomic(candidate, payload, 0o755, replace=False)
        if store.digest(candidate, 0o755) != digest:
            raise SingboxError("staged service candidate failed verification")
        yield Path("/") / candidate.relative_to(store.FS_ROOT)
        if store.digest(candidate, 0o755) != digest:
            raise SingboxError("staged service candidate changed during validation")


def reality_address(
    runner: Runner, settings: reality_config.RealitySettings, domains: tuple[str, str]
) -> str:
    return reality_target.preflight(
        runner,
        settings.handshake_target,
        endpoint=settings.endpoint.rpartition(":")[0],
        server_name=settings.server_name,
        domains=domains,
    )


def add_reality_config(
    runner: Runner,
    content: bytes,
    settings: reality_config.RealitySettings,
    address: str,
    binary: Path,
    binary_digest: str,
) -> tuple[bytes, store.RealityReceipt]:
    try:
        with store.open_verified(binary, 0o755) as fd:
            if fd is None:
                raise SingboxError("verified sing-box executable is missing")
            service.no_acl(fd)
            keypair = reality_config.generate_keypair(fd, binary_digest, runner=runner)
        candidate = singbox_profile.add_reality(content, settings, address, keypair)
    except ValueError:
        raise SingboxError("could not generate the managed REALITY configuration") from None
    return candidate, store.RealityReceipt(settings, address, keypair.public_key)


@dataclass(frozen=True)
class VersionPlan:
    stored: versions.History | None
    history: versions.History
    latest: artifact.SingBoxRelease | None
    target: str


def plan_version(runner: Runner, mode: str, old: store.Receipt, *, rollback: bool) -> VersionPlan:
    stored = store.stored_versions(mode, old)
    history = (
        stored if stored is not None else versions.History.initial(store.release_from_receipt(old))
    )
    if rollback:
        if history.previous is None:
            raise SingboxError("no verified previous sing-box release is available for rollback")
        return VersionPlan(stored, history, None, history.previous.release.version)
    latest = artifact.discover_latest_stable(runner=runner)
    history.check_update(latest.version, latest.archive_sha256)
    return VersionPlan(stored, history, latest, latest.version)


def _switch_inputs(
    runner: Runner,
    mode: str,
    receipt: store.Receipt,
    installed: store.Installed,
    domain: checks.DomainState | None,
    runtime: store.Runtime | None,
) -> None:
    store.assert_owned(mode, receipt)
    if runtime is not None:
        if domain is not None and domain.receipt is not None:
            checks.check_domain(runner, domain, domain.receipt, present=True)
        context = checks.reality_context(bool(domain and domain.receipt and domain.receipt.reality))
        if service.preflight(runner, config=None, root=store.FS_ROOT, **context) != installed.plan:
            raise SingboxError("service inputs changed during the version switch")
        checks.same_runtime(runner, runtime)


class _CandidateFailed(SingboxError):
    def __init__(self, detail: str, runtime: store.Runtime) -> None:
        super().__init__(detail)
        self.runtime = runtime


def _startup_rejected(exc: service.ServiceError) -> bool:
    # The readiness probe emits this only for an invocation-scoped journal error.
    return exc.args == ("sing-box emitted an error during startup",)


def _restart_candidate(
    runner: Runner,
    previous: store.Runtime,
    checkpoint: service.StartupCheckpoint | None,
    *,
    allow_reality: bool = False,
) -> store.Runtime:
    checks.same_runtime(runner, previous)
    result = runner.run(
        (*checks.SYSTEMCTL, "--job-mode=fail", "try-restart", "--", service.UNIT),
        timeout=30,
        check=False,
    )
    if not result.ok:
        raise SingboxError(
            f"systemctl try-restart outcome is uncertain (status {result.returncode})"
        )
    observed = checks.verify_runtime(
        runner, active="active", enabled=previous.enabled, changed_from=previous.invocation
    )
    try:
        checks.verify_ready(runner, observed, checkpoint, allow_reality=allow_reality)
    except service.ServiceError as exc:
        if _startup_rejected(exc):
            raise _CandidateFailed(str(exc), observed) from exc
        raise
    return observed


def configure_reality(
    runner: Runner,
    installed: store.Installed,
    state: checks.DomainState,
    settings: reality_config.RealitySettings,
) -> tuple[str, store.ProfileReceipt]:
    mode = "service"
    old, profile, runtime = installed.receipt, state.receipt, installed.runtime
    initial_plan = installed.plan
    if old is None or profile is None or runtime is None or initial_plan is None:
        raise SingboxError("missing verified inputs for the REALITY change")
    history = store.stored_versions(mode, old)
    old_snapshot = service.config_snapshot(runner, root=store.FS_ROOT)
    old_config = old_snapshot.data
    if hashlib.sha256(old_config).hexdigest() != profile.config_digest:
        raise SingboxError("canonical config changed before the REALITY transaction")

    def check(
        config: store.ProfileReceipt,
        observed: store.Runtime,
        metadata: store.Receipt = old,
        domain: checks.DomainState = state,
    ) -> None:
        store.assert_owned(mode, metadata)
        if store.read_receipt(mode) != metadata or store.stored_versions(mode, metadata) != history:
            raise SingboxError("sing-box ownership or version history changed")
        checks.check_domain(runner, domain, config, present=True)
        authorized = config.reality is not None
        if service.preflight(
            runner, root=store.FS_ROOT, **checks.reality_context(authorized)
        ) != replace(initial_plan, config_digest=config.config_digest, allow_reality=authorized):
            raise SingboxError("sing-box service inputs changed during the REALITY transaction")
        checks.same_runtime(runner, observed)

    service.verify(runner, root=store.FS_ROOT)
    if runtime.active == "active":
        checks.verify_ready(runner, runtime, None)
    check(profile, runtime)
    service.check_reality_port(root=store.FS_ROOT)
    address = reality_address(runner, settings, state.domains)
    check(profile, runtime)
    content, reality_receipt = add_reality_config(
        runner, old_config, settings, address, store.SERVICE_BINARY, old.binary
    )
    candidate_profile = replace(
        profile,
        config_digest=hashlib.sha256(content).hexdigest(),
        reality=reality_receipt,
    )
    candidate = replace(old, profile=candidate_profile.digest())
    check(profile, runtime)
    service.check_reality_port(root=store.FS_ROOT)
    checkpoint = (
        service.readiness_checkpoint(runner, root=store.FS_ROOT)
        if runtime.active == "active"
        else None
    )
    store.begin(
        "configure",
        mode,
        installed,
        candidate,
        config_evidence={
            "backup": store.config_backup().name,
            "old_config_sha256": profile.config_digest,
            "new_config_sha256": candidate_profile.config_digest,
            "old_profile_sha256": old.profile,
            "new_profile_sha256": candidate.profile,
            "versions_sha256": old.versions_digest,
            "caddy_fingerprint": state.caddy.fingerprint,
            "reality": reality_receipt.data(),
        },
    )
    store.publish_config_backup(old_config, profile.config_digest)

    def finish() -> None:
        store.read_verified(store.config_backup(), 0o600, profile.config_digest)
        store.remove(store.config_backup())
        store.remove(store.pending(mode))

    def restore(
        observed: store.Runtime, published: service.ConfigSnapshot, *, restarted: bool = True
    ) -> None:
        check(candidate_profile, observed)
        checkpoint = (
            service.readiness_checkpoint(runner, root=store.FS_ROOT, allow_reality=True)
            if restarted and observed.active == "active"
            else None
        )
        saved = store.read_verified(store.config_backup(), 0o600, profile.config_digest)
        restored = service.replace_config(
            runner, published, saved, confirmed=True, allow_reality=True, root=store.FS_ROOT
        )
        check(profile, observed)
        if observed.active == "active":
            if restarted:
                observed = _try_restart(runner, observed, checkpoint)
            else:
                checks.verify_ready(runner, observed, None)
        check(profile, observed)
        if service.config_snapshot(runner, root=store.FS_ROOT) != restored:
            raise SingboxError("could not verify the restored config after startup")
        finish()

    check(profile, runtime)
    try:
        published = service.replace_config(
            runner, old_snapshot, content, confirmed=True, allow_reality=True, root=store.FS_ROOT
        )
    except service.ServiceError as exc:
        if exc.args != ("sandboxed sing-box configuration check failed",):
            raise
        check(profile, runtime)
        if service.config_snapshot(runner, root=store.FS_ROOT) != old_snapshot:
            raise SingboxError(
                "canonical config changed during native candidate validation"
            ) from exc
        finish()
        raise SingboxError("REALITY candidate rejected; previous configuration unchanged") from exc
    check(candidate_profile, runtime)
    try:
        service.check_reality_port(root=store.FS_ROOT)
    except service.ServiceError as exc:
        if exc.args != ("TCP port 8443 already has a socket",):
            raise
        restore(runtime, published, restarted=False)
        raise SingboxError("REALITY port became occupied; previous config restored") from exc
    try:
        if runtime.active == "active":
            runtime = _restart_candidate(runner, runtime, checkpoint, allow_reality=True)
    except _CandidateFailed as exc:
        restore(exc.runtime, published)
        raise SingboxError(
            "REALITY startup rejected; previous config and runtime restored"
        ) from exc
    check(candidate_profile, runtime)
    try:
        store.atomic(store.profile_path(), store.encode_json(candidate_profile.data()), 0o600)
    except OSError as exc:
        if store.read_profile() != profile or store.read_receipt(mode) != old:
            raise
        restore(runtime, published)
        raise SingboxError("REALITY commit failed; previous config and runtime restored") from exc
    store.atomic(store.receipt_path(mode), candidate.encode(mode), 0o600)
    check(candidate_profile, runtime, candidate, replace(state, receipt=candidate_profile))
    if service.config_snapshot(runner, root=store.FS_ROOT, allow_reality=True) != published:
        raise SingboxError("could not verify the committed REALITY configuration")
    finish()
    return (
        "added REALITY; preserved the WebSocket routes, installed version and service enablement",
        candidate_profile,
    )


def _restore_version(
    runner: Runner,
    mode: str,
    installed: store.Installed,
    domain: checks.DomainState | None,
    old: store.Receipt,
    candidate: store.Receipt,
    history: versions.History | None,
    observed: store.Runtime | None,
) -> None:
    if store.read_receipt(mode) != old or store.stored_versions(mode, old) != history:
        raise SingboxError("sing-box metadata changed; refusing automatic rollback")
    restore_active = installed.runtime is not None and installed.runtime.active == "active"
    if restore_active and (observed is None or observed.active != "active"):
        raise SingboxError("cannot automatically restore an unverified running invocation")
    _switch_inputs(runner, mode, candidate, installed, domain, observed)
    if candidate.binary != old.binary:
        allow_reality = bool(domain and domain.receipt and domain.receipt.reality)
        checkpoint = (
            service.readiness_checkpoint(
                runner, root=store.FS_ROOT, **checks.reality_context(allow_reality)
            )
            if restore_active
            else None
        )
        _, candidate_backup = store.version_backups(mode)
        store.atomic(
            candidate_backup,
            store.read_verified(store.binary(mode), 0o755, candidate.binary),
            0o600,
            replace=False,
        )
        _switch_inputs(runner, mode, candidate, installed, domain, observed)
        store.atomic(
            store.binary(mode), store.read_verified(store.backup(mode), 0o600, old.binary), 0o755
        )
        store.assert_owned(mode, old)
        if observed is not None and restore_active:
            observed = _try_restart(runner, observed, checkpoint, allow_reality=allow_reality)
    _switch_inputs(runner, mode, old, installed, domain, observed)
    if store.read_receipt(mode) != old or store.stored_versions(mode, old) != history:
        raise SingboxError("could not verify restored sing-box metadata")
    _finish_version_switch(mode)


def _finish_version_switch(mode: str) -> None:
    for path in (store.backup(mode), *store.version_backups(mode)):
        if store.present(path):
            store.remove(path)
    store.remove(store.pending(mode))


def update(
    runner: Runner,
    mode: str,
    installed: store.Installed,
    domain: checks.DomainState | None,
    plan: VersionPlan,
) -> str:
    old = installed.receipt
    if old is None:
        raise SingboxError("cannot update a mode without a receipt")
    rollback = plan.latest is None
    action = "rollback" if rollback else "update"
    if plan.latest is not None:
        payload, acquired = acquire(runner, plan.latest)
        target = store.release_from_receipt(acquired)
    elif plan.history.previous is not None:
        payload, target = plan.history.previous.payload, plan.history.previous.release
    else:
        raise SingboxError("missing verified rollback target")
    binary = store.binary(mode)
    previous = versions.Generation(
        store.release_from_receipt(old), old.unit, store.read_verified(binary, 0o755, old.binary)
    )
    next_history = plan.history.switched(previous, target, rollback=rollback)
    new_history = versions.encode(next_history, mode)
    candidate = replace(
        old,
        version=target.version,
        archive=target.archive,
        binary=target.binary,
        versions_digest=hashlib.sha256(new_history).hexdigest(),
    )
    runtime = installed.runtime
    allow_reality = bool(domain and domain.receipt and domain.receipt.reality)
    context = checks.reality_context(allow_reality)
    if runtime is not None:
        if allow_reality:
            _switch_inputs(runner, mode, old, installed, domain, runtime)
        with staged_service_binary(payload, candidate.binary) as staged:
            service.verify_candidate(runner, staged, root=store.FS_ROOT, **context)
    if (
        checks.operation(runner, "update", mode, None, None) != (installed, domain)
        or store.stored_versions(mode, old) != plan.stored
    ):
        raise SingboxError("installation state changed during candidate validation")
    switching = candidate.binary != old.binary
    checkpoint = (
        service.readiness_checkpoint(runner, root=store.FS_ROOT, **context)
        if switching and runtime is not None and runtime.active == "active"
        else None
    )
    old_history = versions.encode(plan.stored, mode) if plan.stored is not None else None
    service.recheck_identity(runner, root=store.FS_ROOT)
    store.begin(
        action,
        mode,
        installed,
        candidate,
        profile=domain.receipt if domain is not None else None,
        version_evidence={
            "old_receipt": json.loads(old.encode(mode)),
            "new_receipt": json.loads(candidate.encode(mode)),
            "old_history_sha256": hashlib.sha256(old_history).hexdigest() if old_history else None,
            "new_history_sha256": candidate.versions_digest,
        },
    )
    if old_history is not None:
        history_backup, _ = store.version_backups(mode)
        store.atomic(history_backup, old_history, 0o600, replace=False)
    store.atomic(store.backup(mode), previous.payload, 0o600, replace=False)
    _switch_inputs(runner, mode, old, installed, domain, runtime)
    if store.read_receipt(mode) != old or store.stored_versions(mode, old) != plan.stored:
        raise SingboxError("sing-box metadata changed before switching the binary")
    if switching:
        store.atomic(binary, payload, 0o755)
    _switch_inputs(runner, mode, candidate, installed, domain, runtime)
    try:
        if switching and runtime is not None and runtime.active == "active":
            runtime = _restart_candidate(runner, runtime, checkpoint, allow_reality=allow_reality)
    except _CandidateFailed as exc:
        _restore_version(runner, mode, installed, domain, old, candidate, plan.stored, exc.runtime)
        raise SingboxError(f"{action} failed; previous binary and runtime restored: {exc}") from exc
    _switch_inputs(runner, mode, candidate, installed, domain, runtime)
    if store.read_receipt(mode) != old or store.stored_versions(mode, old) != plan.stored:
        raise SingboxError("sing-box metadata changed during the version transaction")
    try:
        store.atomic(store.receipt_path(mode), candidate.encode(mode), 0o600)
    except OSError as exc:
        if store.read_receipt(mode) != old or store.stored_versions(mode, old) != plan.stored:
            raise
        _restore_version(runner, mode, installed, domain, old, candidate, plan.stored, runtime)
        raise SingboxError(f"{action} failed; previous binary and runtime restored: {exc}") from exc
    store.atomic(store.versions_path(mode), new_history, 0o600, replace=old_history is not None)
    _switch_inputs(runner, mode, candidate, installed, domain, runtime)
    if (
        store.read_receipt(mode) != candidate
        or store.stored_versions(mode, candidate) != next_history
    ):
        raise SingboxError("could not verify the committed sing-box receipt and version history")
    _finish_version_switch(mode)
    return f"{'rolled back' if rollback else 'updated'} {mode} to {candidate.version}"
