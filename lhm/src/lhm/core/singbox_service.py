"""Provision the fixed sing-box host service without starting or enabling it."""

import os
import re
from dataclasses import replace
from pathlib import Path

from lhm.core import (
    app_identity,
    unit_paths,
)
from lhm.core import singbox_authorization as auth
from lhm.core import singbox_service_config as managed
from lhm.core import singbox_service_host as host
from lhm.core.mutations import mutations_allowed
from lhm.core.runner import Runner
from lhm.core.singbox_authorization import IdentityEvidence as IdentityEvidence
from lhm.core.singbox_authorization import authorize_identity as authorize_identity
from lhm.core.singbox_authorization import prepare_identity as prepare_identity
from lhm.core.singbox_authorization import recheck_identity as recheck_identity
from lhm.core.singbox_authorization import require_identity_policy as require_identity_policy
from lhm.core.singbox_authorization import (
    require_identity_recheck_budget as require_identity_recheck_budget,
)
from lhm.core.singbox_service_config import ConfigSnapshot as ConfigSnapshot
from lhm.core.singbox_service_config import ServicePlan as ServicePlan
from lhm.core.singbox_service_config import config_snapshot as config_snapshot
from lhm.core.singbox_service_config import replace_config as replace_config
from lhm.core.singbox_service_host import BINARY as BINARY
from lhm.core.singbox_service_host import CONFIG as CONFIG
from lhm.core.singbox_service_host import LOG_DIR as LOG_DIR
from lhm.core.singbox_service_host import PROC_SUPER_MAGIC as PROC_SUPER_MAGIC
from lhm.core.singbox_service_host import UNIT as UNIT
from lhm.core.singbox_service_host import UNIT_PATH as UNIT_PATH
from lhm.core.singbox_service_host import USER as USER
from lhm.core.singbox_service_host import ServiceError as ServiceError
from lhm.core.singbox_service_host import filesystem_type as filesystem_type
from lhm.core.singbox_service_host import no_acl as no_acl
from lhm.core.singbox_service_host import read_config as read_config
from lhm.core.singbox_service_host import render_unit as render_unit
from lhm.core.singbox_startup import StartupCheckpoint as StartupCheckpoint
from lhm.core.singbox_startup import check_reality_port as check_reality_port
from lhm.core.singbox_startup import readiness_checkpoint as readiness_checkpoint
from lhm.core.singbox_startup import verify_ready as verify_ready


def preflight_generated_config(runner: Runner, *, root: Path) -> None:
    """Verify identity, destination, and unit prerequisites before config generation."""
    try:
        with auth.identity_host(root) as (etc, receipts):
            proof = auth.identity(etc, receipts, check_allocation=True)
            with host.config_dir(root) as parent:
                host.require_no_config_stage(parent)
            managed.unit_and_adoption(runner, root, proof, None, require_absent=True)
    except (app_identity.IdentityError, unit_paths.AppUnitError, OSError, UnicodeError):
        raise ServiceError("could not verify service account, files or unit") from None


def preflight(
    runner: Runner,
    *,
    config: str | Path | None = None,
    allow_reality: bool = False,
    root: Path = Path("/"),
) -> ServicePlan:
    """Read-only plan. A new deployment's binary need not have been installed yet."""
    try:
        with auth.identity_host(root) as (etc, receipts):
            plan, _ = managed.inspect_service(
                runner,
                root,
                host.config_source(config),
                auth.identity(etc, receipts, check_allocation=True),
                allow_reality=allow_reality,
            )
            return plan
    except (app_identity.IdentityError, unit_paths.AppUnitError, OSError, UnicodeError):
        raise ServiceError("could not verify service account, files or unit") from None


def provision(
    runner: Runner,
    plan: ServicePlan,
    *,
    confirmed: bool,
    binary: Path = BINARY,
    root: Path = Path("/"),
) -> ServicePlan:
    """Provision the service and return the installed inputs validated by the sandbox."""
    if (
        confirmed is not True
        or runner.dry_run
        or not mutations_allowed()
        or os.geteuid() != host.ROOT_UID
    ):
        raise ServiceError("service provisioning requires a confirmed root, non-dry-run apply")
    if (
        preflight(runner, config=plan.config_source, allow_reality=plan.allow_reality, root=root)
        != plan
    ):
        raise ServiceError("service inputs changed after preflight")
    try:
        # Do not provision anything against a missing or untrusted executable.
        host.check_executable(root, binary)
        with auth.identity_host(root, apply=True) as (etc, receipts):
            if receipts is None:
                raise ServiceError("missing service identity receipt directory")
            proof = auth.identity(etc, receipts)
            current, data = managed.inspect_service(
                runner, root, plan.config_source, proof, allow_reality=plan.allow_reality
            )
            if current != plan:
                raise ServiceError("service inputs changed after preflight")
            proof = auth.provision_identity(runner, etc, receipts, proof)
            host.ensure_dir(root, CONFIG.parent, proof.gid, adopt=True)
            managed.canonical(root, proof, data, apply=True)
            host.log_file(root, plan.log, proof, apply=True)
            host.check_config(runner, root, proof, plan.log, binary=binary)
            managed.canonical(root, proof, data)
            if plan.create_unit:
                with host.directory(root, UNIT_PATH.parent) as parent:
                    if parent is None:
                        raise ServiceError("local systemd unit directory is missing")
                    host.publish(
                        parent,
                        UNIT,
                        host.render_unit(plan.log),
                        host.ROOT_UID,
                        host.ROOT_GID,
                        0o644,
                    )
            return replace(
                plan,
                create_account=False,
                create_config=False,
                create_unit=False,
                config_source=None,
                _identity=proof,
            )
    except (app_identity.IdentityError, unit_paths.AppUnitError, OSError, UnicodeError):
        raise ServiceError("could not safely provision sing-box service") from None


def verify(
    runner: Runner,
    *,
    binary: Path = BINARY,
    allow_reality: bool = False,
    root: Path = Path("/"),
) -> None:
    """Verify installed inputs using a bounded transient service, not the managed unit."""
    if runner.dry_run or not mutations_allowed():
        raise ServiceError("native configuration verification is unavailable in dry-run")
    try:
        with auth.identity_host(root) as (etc, receipts):
            proof = auth.identity(etc, receipts)
            plan, data = managed.inspect_service(
                runner, root, None, proof, allow_reality=allow_reality
            )
            if proof is None or proof.stage != "account" or plan.create_unit:
                raise ServiceError("sing-box service provisioning is incomplete")
            host.check_config(runner, root, proof, plan.log, binary=binary)
            managed.canonical(root, proof, data)
    except (app_identity.IdentityError, unit_paths.AppUnitError, OSError, UnicodeError):
        raise ServiceError("could not verify installed sing-box service") from None


def verify_candidate(
    runner: Runner, binary: Path, *, allow_reality: bool = False, root: Path = Path("/")
) -> None:
    """Verify an update candidate in place without switching the installed binary."""
    verify(runner, binary=binary, allow_reality=allow_reality, root=root)


def verify_uninstall(runner: Runner, *, root: Path = Path("/")) -> None:
    """Verify ownership and absence of overrides without needing a usable config."""
    try:
        with (
            auth.identity_host(root) as (etc, receipts),
            host.directory(root, UNIT_PATH.parent) as parent,
            host.regular_file(parent, UNIT) as opened,
        ):
            proof = auth.identity(etc, receipts)
            if proof is None or parent is None or opened is None:
                raise ServiceError("sing-box ownership evidence is incomplete")
            unit = host.read_file(parent, UNIT, *opened, 4096)
            targets = re.findall(rb"^ReadWritePaths=(.*)$", unit, re.MULTILINE)
            if len(targets) > 1 or (
                targets and not host.LOCAL_LOG.fullmatch(targets[0].decode("ascii"))
            ):
                raise ServiceError("unrecognized sing-box unit log write path")
            target = targets[0].decode("ascii") if targets else None
            if not host.unit_present(
                runner, root, target, owned_identity=True, check_log_mount=False
            ):
                raise ServiceError("sing-box unit disappeared during verification")
    except (app_identity.IdentityError, unit_paths.AppUnitError, OSError, UnicodeError):
        raise ServiceError("could not verify sing-box service for uninstall") from None
