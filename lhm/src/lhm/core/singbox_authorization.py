"""Sing-box identity receipt locking, conditional NSS authorization and proof budget."""

import fcntl
import hashlib
import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath

from lhm.core import (
    app_identity,
    singbox_nss_sources,
    singbox_unit_disk,
    singbox_unit_manager,
    unit_paths,
)
from lhm.core import singbox_service_host as host
from lhm.core.mutations import mutations_allowed
from lhm.core.runner import Runner
from lhm.core.singbox_service_host import CONFIG, UNIT, UNIT_PATH, USER, ServiceError

_EXEC_UNIT_SUFFIXES = {".service", ".socket", ".mount", ".swap"}


@dataclass(frozen=True)
class IdentityEvidence:
    """Conditional systemd NSS evidence, not permission to load units or write."""

    sources: singbox_nss_sources.SourceProof
    local: app_identity.Inventory
    proof: app_identity.Proof | None
    uid: int
    gid: int
    manager: singbox_unit_manager.ManagerInventory
    disk: singbox_unit_disk.DiskInventory
    owned_digest: str | None
    config_input: tuple[Path, str] | None = field(default=None, compare=False, repr=False)


@dataclass
class _AuthorizedIdentity:
    root: Path
    evidence: IdentityEvidence
    reservation: app_identity.Proof | None
    units: tuple[singbox_unit_manager.UnitIdentity, ...]
    budget: singbox_unit_manager.ProofBudget


_AUTHORIZATION: ContextVar[_AuthorizedIdentity | None] = ContextVar(
    "singbox_identity_authorization", default=None
)


@contextmanager
def identity_host(
    root: Path, *, apply: bool = False, exclusive: bool = False
) -> Iterator[tuple[int, int | None]]:
    if (permit := _AUTHORIZATION.get()) is not None and permit.root != root:
        raise ServiceError("sing-box identity authorization is for a different root")
    with (
        host.directory(root, Path("/etc")) as etc,
        host.directory(root, Path("/etc/lhm/app-identities"), create=apply) as receipts,
    ):
        if etc is None:
            raise ServiceError("service identity requires a trusted /etc")
        if receipts is not None:
            lock = fcntl.LOCK_EX if apply or exclusive else fcntl.LOCK_SH
            fcntl.flock(receipts, lock | fcntl.LOCK_NB)
        try:
            yield etc, receipts
        except singbox_nss_sources.StalePID1Error:
            raise ServiceError(singbox_nss_sources.STALE_PID1_MESSAGE) from None
        except app_identity.UnsupportedNSSError:
            raise ServiceError(
                "unsupported host for sing-box service: files-only NSS is required for "
                "passwd, group, shadow and gshadow (initgroups absent or files); "
                "or use a verified Debian systemd NSS host with interactive acknowledgement"
            ) from None
        except (
            singbox_unit_disk.DiskInspectionError,
            singbox_unit_manager.ManagerEvidenceError,
        ) as exc:
            raise ServiceError(str(exc)) from None


def _source_inventory(
    root: Path, etc: int
) -> tuple[app_identity.Inventory, singbox_nss_sources.SourceProof]:
    observed: singbox_nss_sources.SourceProof | None = None

    def check(fd: int) -> None:
        nonlocal observed
        observed = singbox_nss_sources.inspect_sources(fd, root=root)
        if observed.systemd_version is None:
            raise ServiceError("sing-box identity source policy changed")

    inventory = app_identity.read_inventory(etc, check_nss=check)
    assert observed is not None
    return inventory, observed


def _supported_inventory(etc: int) -> app_identity.Inventory:
    permit = _AUTHORIZATION.get()
    if permit is None:
        return app_identity.read_inventory(etc)
    inventory, sources = _source_inventory(permit.root, etc)
    if sources != permit.evidence.sources:
        raise ServiceError("sing-box NSS source evidence changed")
    return inventory


def _service_proof(proofs: dict[str, app_identity.Proof]) -> app_identity.Proof | None:
    proof = proofs.get(UNIT)
    if proof is not None and proof.stage == "ready":
        raise ServiceError("service identity receipt belongs to a generic application")
    return proof


def _candidate(
    inventory: app_identity.Inventory,
    proofs: dict[str, app_identity.Proof],
    proof: app_identity.Proof | None,
) -> tuple[int, int]:
    return (proof.uid, proof.gid) if proof is not None else inventory.available_ids(proofs)


def _verify_source_candidate(source: singbox_nss_sources.SourceProof, uid: int, gid: int) -> None:
    if USER in source.dynamic_names or {uid, gid}.intersection(source.dynamic_ids):
        raise ServiceError("PID 1 already claims the sing-box name, UID or GID")


def _verified_fragment(
    root: Path, proof: app_identity.Proof | None, owned_digest: str | None
) -> None:
    with (
        host.directory(root, UNIT_PATH.parent) as parent,
        host.regular_file(parent, UNIT) as opened,
    ):
        if opened is None:
            if owned_digest is not None:
                raise ServiceError("sing-box ownership unit disappeared")
            return
        if parent is None or proof is None or proof.stage != "account" or owned_digest is None:
            raise ServiceError("refusing an unproven sing-box unit")
        data = host.read_file(parent, UNIT, *opened, 4096)
        if (
            opened[1].st_gid != host.ROOT_GID
            or stat.S_IMODE(opened[1].st_mode) != 0o644
            or hashlib.sha256(data).hexdigest() != owned_digest
            or data != host.render_unit(None)
        ):
            raise ServiceError("sing-box ownership unit is changed or not journal-only")


def _disk_inventory(
    root: Path,
    manager: singbox_unit_manager.ManagerInventory,
    uid: int,
    gid: int,
    owned_digest: str | None,
) -> singbox_unit_disk.DiskInventory:
    paths = tuple(dict.fromkeys((*manager.unit_paths, *unit_paths.VENDOR_DIRS)))
    return singbox_unit_disk.inspect_disk(
        root,
        paths,
        USER,
        uid,
        gid,
        owned_fragment_sha256=owned_digest,
        loaded_units=tuple(row.name for row in manager.units if row.load_state == "loaded"),
        deadline=singbox_unit_manager.active_proof_deadline(),
    )


def _same_disk(
    first: singbox_unit_disk.DiskInventory, second: singbox_unit_disk.DiskInventory
) -> bool:
    def entries(disk: singbox_unit_disk.DiskInventory) -> tuple[singbox_unit_disk.DiskEntry, ...]:
        # Staging may create an ancestor of an absent lookup directory. Absence
        # of the directory itself, with the same symlink evidence, is unchanged.
        return tuple(
            replace(entry, resolved=entry.path) if entry.kind == "missing" else entry
            for entry in disk.entries
        )

    return (
        first.unit_paths == second.unit_paths
        and first.configured_instances == second.configured_instances
        and entries(first) == entries(second)
    )


def _observe_identity(
    runner: Runner,
    root: Path,
    etc: int,
    receipts: int | None,
    owned_digest: str | None,
    *,
    creating: bool = False,
) -> IdentityEvidence:
    local, sources = _source_inventory(root, etc)
    proofs = app_identity.read_receipts(receipts)
    proof = _service_proof(proofs)
    app_identity.check_identity(etc, USER, proof, local, creating=creating)
    uid, gid = _candidate(local, proofs, proof)
    _verify_source_candidate(sources, uid, gid)
    _verified_fragment(root, proof, owned_digest)
    manager = singbox_unit_manager.read_inventory(runner)
    disk = _disk_inventory(root, manager, uid, gid, owned_digest)
    return IdentityEvidence(sources, local, proof, uid, gid, manager, disk, owned_digest)


def prepare_identity(
    runner: Runner,
    *,
    root: Path,
    owned_digest: str | None,
    config: Path | None,
    require_config: bool,
    allow_reality: bool,
    ownership_only: bool = False,
    bind_config: bool = False,
) -> IdentityEvidence | None:
    """Read only; do not address unit D-Bus objects or implicitly load any units."""
    try:
        with identity_host(root) as (etc, receipts):
            try:
                app_identity.check_nss(etc)
            except app_identity.UnsupportedNSSError:
                evidence = _observe_identity(runner, root, etc, receipts, owned_digest)
                if ownership_only:
                    if evidence.owned_digest is None or evidence.proof is None:
                        raise ServiceError("sing-box ownership evidence is incomplete")
                    return evidence
                source = host.config_source(config) or CONFIG
                data = host.read_config(
                    root, source, root_only=source != CONFIG or evidence.proof is None
                )
                if data is not None:
                    host.parse_configuration(data, allow_reality=allow_reality, journal_only=True)
                elif require_config:
                    raise ServiceError("supply a root-trusted sing-box configuration")
                with host.config_dir(root) as parent:
                    host.require_no_config_stage(parent)
                if data is not None and (config is not None or bind_config):
                    return replace(
                        evidence, config_input=(source, hashlib.sha256(data).hexdigest())
                    )
                return evidence
            return None
    except (app_identity.IdentityError, OSError, UnicodeError):
        raise ServiceError("could not verify sing-box local identity evidence") from None


def _check_config_input(root: Path, evidence: IdentityEvidence) -> None:
    if evidence.config_input is None:
        return
    source, digest = evidence.config_input
    data = host.read_config(root, source, root_only=source != CONFIG or evidence.proof is None)
    if data is None or hashlib.sha256(data).hexdigest() != digest:
        raise ServiceError("sing-box configuration changed since the conditional plan")


def _primary_group(
    user: singbox_unit_manager.Credential | None, evidence: IdentityEvidence
) -> int | None:
    if user is None:
        return None
    # files is authoritative first; a numeric User= is a UID, not a GID.
    records = [entry for entry in evidence.local.users if user in (entry.name, entry.uid)]
    if len(records) == 1:
        return records[0].gid
    if not records:
        realized = [uid for name, uid in evidence.sources.dynamic_users if user in (name, uid)]
        if len(realized) == 1:
            return realized[0]
    raise ServiceError("cannot establish a PID 1 execution unit's implicit primary group")


def _unit_evidence(
    runner: Runner, evidence: IdentityEvidence
) -> tuple[singbox_unit_manager.UnitIdentity, ...]:
    available = {entry.path for entry in evidence.disk.entries if entry.kind == "file"}
    available.update(entry.resolved for entry in evidence.disk.entries if entry.kind == "file")
    drop_ins = {
        path
        for entry in evidence.disk.entries
        if entry.kind == "file" and PurePosixPath(entry.path).suffix == ".conf"
        for path in (entry.path, entry.resolved)
    }
    masked = {
        f.name for f in evidence.manager.unit_files if f.state in {"masked", "masked-runtime"}
    }
    concrete = {
        path.name
        for entry in evidence.disk.entries
        if entry.kind in {"file", "dangling"}
        and (path := PurePosixPath(entry.path)).suffix in _EXEC_UNIT_SUFFIXES
        and not path.stem.endswith("@")
        and path.name not in masked
    } | (set(evidence.disk.configured_instances) - masked)
    identities = singbox_unit_manager.inspect_identities(
        runner, evidence.manager, confirmed=True, concrete_units=concrete
    )
    for unit in identities:
        if unit.fragment_path is None:
            # Only PID 1's proven active kernel mount tuple is independent of a unit fragment.
            if (
                unit.kernel_mount is not None
                and unit.name.endswith(".mount")
                and unit.names == {unit.name}
                and unit.source_path == PurePosixPath("/proc/self/mountinfo")
                and set(map(str, unit.drop_in_paths)) <= drop_ins
                and not unit.transient
                and not unit.dynamic_user
                and unit.user is None
                and unit.group is None
                and unit.socket_user is None
                and unit.socket_group is None
                and not unit.supplementary_groups
                and unit.runtime_uid in (None, 0)
                and unit.runtime_gid in (None, 0)
            ):
                continue
            raise ServiceError("PID 1 execution unit lacks a disk fragment; source is unproven")
        if not {str(unit.fragment_path), *map(str, unit.drop_in_paths)} <= available:
            raise ServiceError("PID 1 contains execution units outside verified disk evidence")
        if (
            evidence.owned_digest is not None
            and unit.name == UNIT
            and unit.names == {UNIT}
            and unit.fragment_path == UNIT_PATH
            and unit.source_path is None
            and not unit.drop_in_paths
            and not unit.transient
            and not unit.dynamic_user
            and unit.user == unit.group == USER
            and not unit.supplementary_groups
            and unit.runtime_uid in (None, evidence.uid)
            and unit.runtime_gid in (None, evidence.gid)
        ):
            continue
        if (
            UNIT in unit.names
            or unit.user in (USER, evidence.uid)
            or unit.socket_user in (USER, evidence.uid)
            or unit.runtime_uid == evidence.uid
            or unit.runtime_gid == evidence.gid
            or any(
                group in (USER, evidence.gid)
                for group in (unit.group, unit.socket_group, *unit.supplementary_groups)
            )
            or _primary_group(unit.implicit_group_user, evidence) == evidence.gid
            or _primary_group(unit.implicit_socket_group_user, evidence) == evidence.gid
        ):
            raise ServiceError("another PID 1 execution unit claims the sing-box identity")
    return identities


def _complete_identity(
    runner: Runner,
    root: Path,
    etc: int,
    receipts: int | None,
    current: IdentityEvidence,
    *,
    creating: bool = False,
) -> tuple[IdentityEvidence, tuple[singbox_unit_manager.UnitIdentity, ...]]:
    units = _unit_evidence(runner, current)
    audited = {unit.name for unit in units}
    last = _observe_identity(runner, root, etc, receipts, current.owned_digest, creating=creating)
    baseline = {unit.name: unit for unit in current.manager.units}
    observed = {unit.name: unit for unit in last.manager.units}
    if (
        replace(last, manager=current.manager) != current
        or replace(last.manager, units=current.manager.units) != current.manager
        or any(observed.get(name) != row for name, row in baseline.items())
        or any(
            row.name not in audited
            or row.load_state != "loaded"
            or row.active_state != "inactive"
            or row.job
            for name, row in observed.items()
            if name not in baseline
        )
    ):
        raise ServiceError("sing-box identity evidence changed during the unit proof")
    return last, units


@contextmanager
def authorize_identity(
    runner: Runner, root: Path, planned: IdentityEvidence, *, confirmed: bool, max_proofs: int
) -> Iterator[None]:
    if (
        confirmed is not True
        or runner.dry_run
        or not mutations_allowed()
        or os.geteuid() != host.ROOT_UID
    ):
        raise ServiceError("systemd NSS changes require informed interactive root confirmation")
    budget = singbox_unit_manager.ProofBudget(max_proofs)
    try:
        with identity_host(root) as (etc, receipts), budget.proof():
            _check_config_input(root, planned)
            current = _observe_identity(runner, root, etc, receipts, planned.owned_digest)
            if current != planned:
                raise ServiceError("sing-box identity plan changed before it could be authorized")
            current, units = _complete_identity(runner, root, etc, receipts, current)
            _check_config_input(root, planned)
    except app_identity.IdentityError as exc:
        raise ServiceError(str(exc)) from None
    current = replace(current, config_input=planned.config_input)
    token = _AUTHORIZATION.set(_AuthorizedIdentity(root, current, current.proof, units, budget))
    try:
        yield
    finally:
        _AUTHORIZATION.reset(token)


def _recheck_identity_locked(
    runner: Runner, etc: int, receipts: int | None, *, creating: bool = False
) -> None:
    permit = _AUTHORIZATION.get()
    if permit is not None:
        with permit.budget.proof():
            _compare_identity(runner, etc, receipts, permit, creating=creating)


def _compare_identity(
    runner: Runner, etc: int, receipts: int | None, permit: _AuthorizedIdentity, *, creating: bool
) -> None:
    original = permit.evidence
    current = _observe_identity(
        runner, permit.root, etc, receipts, original.owned_digest, creating=creating
    )
    current = replace(current, config_input=original.config_input)
    _check_config_input(permit.root, current)
    baseline_local, local = original.local, current.local
    before = {row.name: row for row in original.manager.units}
    after = {row.name: row for row in current.manager.units}
    stable = {row.name for row in before.values() if row.active_state != "inactive" or row.job}
    if (
        (current.uid, current.gid) != (original.uid, original.gid)
        or current.sources != original.sources
        or replace(current.manager, units=original.manager.units) != original.manager
        or not _same_disk(current.disk, original.disk)
        or current.proof != permit.reservation
        or any(after.get(name) != before[name] for name in stable)
        or tuple(user for user in local.users if user.name != USER)
        != tuple(user for user in baseline_local.users if user.name != USER)
        or tuple(group for group in local.groups if group.name != USER)
        != tuple(group for group in baseline_local.groups if group.name != USER)
    ):
        raise ServiceError("sing-box identity evidence drifted from the authorized plan")
    _, units = _complete_identity(runner, permit.root, etc, receipts, current, creating=creating)
    _check_config_input(permit.root, current)
    if units != permit.units:
        raise ServiceError("effective PID 1 execution identities changed")


def recheck_identity(runner: Runner, *, root: Path) -> None:
    if _AUTHORIZATION.get() is not None:
        try:
            with identity_host(root) as (etc, receipts):
                _recheck_identity_locked(runner, etc, receipts)
        except app_identity.IdentityError as exc:
            raise ServiceError(str(exc)) from None


def require_identity_recheck_budget(proofs: int) -> None:
    """Make sure later mandatory proofs have time before any persistent writes."""
    if (permit := _AUTHORIZATION.get()) is not None:
        try:
            permit.budget.require(proofs)
        except singbox_unit_manager.ManagerEvidenceError as exc:
            raise ServiceError(str(exc)) from None


def require_identity_policy(*, root: Path) -> None:
    """Refuse unacknowledged NSS drift before commands that can load a unit."""
    with identity_host(root) as (etc, _):
        if (permit := _AUTHORIZATION.get()) is None:
            app_identity.check_nss(etc)
        elif permit.root != root or singbox_nss_sources.inspect_sources(etc, root=root) != (
            permit.evidence.sources
        ):
            raise ServiceError("sing-box NSS source evidence changed")


def identity(
    etc: int, receipts: int | None, *, check_allocation: bool = False
) -> app_identity.Proof | None:
    # Use the real unit key in the shared UID/GID allocator. The generic app
    # identity API instead assumes User= is the unit stem and manages app state.
    proofs = app_identity.read_receipts(receipts)
    proof = _service_proof(proofs)
    inventory = _supported_inventory(etc)
    app_identity.check_identity(etc, USER, proof, inventory)
    if check_allocation and proof is None:
        inventory.available_ids(proofs)
    if permit := _AUTHORIZATION.get():
        if _candidate(inventory, proofs, proof) != (permit.evidence.uid, permit.evidence.gid):
            raise ServiceError("sing-box UID or GID differs from the authorized allocation")
    return proof


def provision_identity(
    runner: Runner, etc: int, receipts: int, proof: app_identity.Proof | None
) -> app_identity.Proof:
    _recheck_identity_locked(runner, etc, receipts)
    if proof is None:
        proof = _supported_inventory(etc).reserve(app_identity.read_receipts(receipts))
        if (permit := _AUTHORIZATION.get()) and (proof.uid, proof.gid) != (
            permit.evidence.uid,
            permit.evidence.gid,
        ):
            raise ServiceError("sing-box allocation changed under its reservation lock")
        app_identity.write_receipt(receipts, UNIT, proof)
        if permit is not None:
            permit.reservation = proof
        app_identity.provision(
            runner,
            "/usr/sbin/groupadd",
            "--system",
            "--gid",
            str(proof.gid),
            "--password",
            app_identity.group_lock(proof),
            "--",
            USER,
        )
        app_identity.check_identity(etc, USER, proof, _supported_inventory(etc), creating=True)
        _recheck_identity_locked(runner, etc, receipts, creating=True)
        app_identity.provision(
            runner,
            "/usr/sbin/useradd",
            "--system",
            "--uid",
            str(proof.uid),
            "--gid",
            str(proof.gid),
            "--no-user-group",
            "--no-create-home",
            "--home-dir",
            "/nonexistent",
            "--shell",
            "/usr/sbin/nologin",
            "--password",
            "!",
            "--comment",
            f"lhm-{proof.token}",
            "--",
            USER,
        )
        app_identity.check_identity(etc, USER, proof, _supported_inventory(etc))
        _recheck_identity_locked(runner, etc, receipts)
    if proof.stage == "reserved":
        app_identity.write_receipt(receipts, UNIT, replace(proof, stage="account"))
    observed = identity(etc, receipts)
    if observed is None or (observed.uid, observed.gid, observed.token) != (
        proof.uid,
        proof.gid,
        proof.token,
    ):
        raise ServiceError("service identity changed during provisioning")
    if permit := _AUTHORIZATION.get():
        permit.reservation = observed
    return observed


def configuration(
    data: bytes, *, allow_reality: bool = False
) -> tuple[str | None, frozenset[host.Listener]]:
    return host.parse_configuration(
        data, allow_reality=allow_reality, journal_only=_AUTHORIZATION.get() is not None
    )


def check_config_digest(digest: str) -> None:
    if (
        (permit := _AUTHORIZATION.get()) is not None
        and (approved := permit.evidence.config_input) is not None
        and digest != approved[1]
    ):
        raise ServiceError("sing-box configuration changed since the conditional plan")
