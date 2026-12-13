"""Exercise sing-box lifecycle ordering and failure gates on a fake host."""

import errno
import hashlib
import json
import os
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from lhm.core import app_identity, singbox_service_host, singbox_startup
from lhm.core import singbox_artifact as artifact
from lhm.core import singbox_service as service
from lhm.core import singbox_versions as versions
from lhm.core.mutations import mutation_mode
from lhm.core.report import Status
from lhm.core.runner import Runner
from lhm.core.singbox_artifact import SingBoxArtifact, SingBoxManifest, SingBoxRelease
from lhm.core.singbox_service import ServiceError, ServicePlan, StartupCheckpoint
from lhm.modules import singbox
from lhm.modules import singbox_checks as checks
from lhm.modules import singbox_store as store


def _no_command(cmd: list[str], _timeout: float | None) -> subprocess.CompletedProcess[str]:
    pytest.fail(f"unexpected command: {cmd}")


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(store, "FS_ROOT", tmp_path)
    monkeypatch.setattr(store, "ROOT_UID", os.geteuid())
    monkeypatch.setattr(store, "ROOT_GID", os.getegid())
    monkeypatch.setattr(store, "CLIENT_BINARY", tmp_path / "usr/local/bin/sing-box")
    monkeypatch.setattr(
        store, "SERVICE_BINARY", tmp_path / "usr/local/libexec/lhm/sing-box/sing-box"
    )
    monkeypatch.setattr(store, "UNIT_FILE", tmp_path / "etc/systemd/system/sing-box.service")
    monkeypatch.setattr(store, "STATE_DIR", tmp_path / "var/lib/lhm/sing-box")
    monkeypatch.setattr(singbox, "is_root", lambda: True)
    monkeypatch.setattr(singbox, "confirm_once", lambda _plan: True)
    return tmp_path


@pytest.mark.parametrize(
    ("action", "mode", "rollback"),
    [
        ("install", None, False),
        ("install", "service", False),
        ("update", None, False),
        ("update", None, True),
        ("uninstall", "service", False),
    ],
)
@pytest.mark.parametrize("runner_dry", [True, False])
def test_dry_run_does_not_inspect_host(
    action: str,
    mode: str | None,
    rollback: bool,
    runner_dry: bool,
    host: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def no_effect(*_args: object, **_kwargs: object) -> None:
        pytest.fail("dry-run touched the host")

    for name in ("is_root", "confirm_once", "_select"):
        monkeypatch.setattr(singbox, name, no_effect)
    monkeypatch.setattr(store, "check_directory", no_effect)
    monkeypatch.setattr(artifact, "discover_latest_stable", no_effect)
    monkeypatch.setattr(artifact, "acquire_singbox", no_effect)
    with mutation_mode(dry_run=not runner_dry):
        (result,) = singbox.lifecycle(
            Runner(dry_run=runner_dry, exec_fn=_no_command),
            action=action,
            mode=mode,
            rollback=rollback,
        )
    assert result.status is Status.PLANNED
    assert list(host.iterdir()) == []


def test_declined_client_install_does_not_create_lock_or_state(
    host: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(singbox, "confirm_once", lambda _plan: False)
    (result,) = singbox.lifecycle(Runner(exec_fn=_no_command), action="install")
    assert result.status is Status.ABORTED
    assert list(host.iterdir()) == []


def test_foreign_client_is_not_adopted(host: Path) -> None:
    path = store.CLIENT_BINARY
    store.check_directory(path.parent, create=True)
    path.write_bytes(b"foreign executable")
    path.chmod(0o755)
    for action in ("install", "update", "uninstall"):
        (result,) = singbox.lifecycle(Runner(exec_fn=_no_command), action=action, mode="client")
        assert result.status is Status.FAIL
        assert "unmanaged" in result.detail
        assert not store.STATE_DIR.exists()
        assert path.read_bytes() == b"foreign executable"


def test_client_rejects_group_writable_ancestor(host: Path) -> None:
    store.check_directory(store.CLIENT_BINARY.parent, create=True)
    (host / "usr").chmod(0o775)
    (result,) = singbox.lifecycle(Runner(exec_fn=_no_command), action="install")
    assert result.status is Status.FAIL and "unsafe directory" in result.detail
    assert not store.STATE_DIR.exists()


def test_state_creation_refuses_symlink_ancestor(host: Path) -> None:
    target = host / "other"
    target.mkdir()
    (host / "var").symlink_to(target, target_is_directory=True)
    with pytest.raises(singbox.SingboxError, match="unsafe directory"):
        store.check_directory(store.STATE_DIR, create=True)
    assert not list(target.iterdir())


class Releases:
    version = "1.1.0"
    latest: str | None = None
    downloads = 0
    discoveries = 0

    def pin(self) -> SingBoxRelease:
        return SingBoxRelease(self.version, "amd64", 42, self.digest(self.version.encode()))

    def discover(self, *, runner: Runner) -> SingBoxRelease:
        self.discoveries += 1
        version = self.latest or self.version
        return SingBoxRelease(version, "amd64", 42, self.digest(version.encode()), 12, 34)

    @staticmethod
    def digest(content: bytes) -> str:
        return hashlib.sha256(content).hexdigest()

    @contextmanager
    def acquire(
        self, release: SingBoxRelease | None, *, runner: Runner
    ) -> Iterator[SingBoxArtifact]:
        path = store.FS_ROOT / "verified-artifact"
        pin = release or self.pin()
        binary = pin.version.encode()
        path.write_bytes(binary)
        path.chmod(0o500)
        self.downloads += 1
        try:
            yield SingBoxArtifact(
                path,
                SingBoxManifest(
                    pin.version,
                    pin.arch,
                    pin.metadata_url,
                    pin.asset_url,
                    pin.archive_size,
                    pin.archive_sha256,
                    self.digest(binary),
                    pin.release_id,
                    pin.asset_id,
                    "github-immutable-release" if release is not None else "pinned-sha256",
                ),
            )
        finally:
            path.unlink()


@pytest.fixture
def releases(host: Path, monkeypatch: pytest.MonkeyPatch) -> Releases:
    fake = Releases()
    monkeypatch.setattr(artifact, "stable_release", fake.pin)
    monkeypatch.setattr(artifact, "discover_latest_stable", fake.discover)
    monkeypatch.setattr(artifact, "acquire_singbox", fake.acquire)
    return fake


def test_client_lifecycle_uses_inference_no_service_and_one_download_per_pin(
    releases: Releases,
) -> None:
    runner = Runner(exec_fn=_no_command)
    (result,) = singbox.lifecycle(runner, action="update")
    assert result.status is Status.FAIL and "--type" in result.detail

    (result,) = singbox.lifecycle(runner, action="install")
    assert result.status is Status.CHANGED
    assert store.CLIENT_BINARY.read_bytes() == b"1.1.0"
    assert store.CLIENT_BINARY.stat().st_mode & 0o777 == 0o755
    assert not store.SERVICE_BINARY.exists()
    assert not store.UNIT_FILE.exists()
    assert not (store.FS_ROOT / "etc").exists()

    for action in ("install", "update"):
        (result,) = singbox.lifecycle(runner, action=action)
        assert result.status is Status.SKIPPED
    assert releases.downloads == 1

    releases.version = "1.2.0"
    (result,) = singbox.lifecycle(runner, action="update")
    assert result.status is Status.CHANGED
    assert store.CLIENT_BINARY.read_bytes() == b"1.2.0"
    assert releases.downloads == 2

    (result,) = singbox.lifecycle(runner, action="uninstall")
    assert result.status is Status.CHANGED
    assert not store.CLIENT_BINARY.exists()
    assert not store.receipt_path("client").exists()
    assert not store.pending("client").exists()


def test_client_binary_drift_is_never_replaced(releases: Releases) -> None:
    runner = Runner(exec_fn=_no_command)
    (result,) = singbox.lifecycle(runner, action="install")
    assert result.status is Status.CHANGED
    store.CLIENT_BINARY.write_bytes(b"changed externally")
    releases.version = "1.2.0"
    for action in ("install", "update", "uninstall"):
        (result,) = singbox.lifecycle(runner, action=action, mode="client")
        assert result.status is Status.FAIL and "ownership receipt" in result.detail
    assert store.CLIENT_BINARY.read_bytes() == b"changed externally"
    assert releases.downloads == 1


def test_update_resolves_latest_once_and_rollback_is_offline(
    releases: Releases, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = Runner(exec_fn=_no_command)
    releases.latest = "1.10.0"
    assert singbox.lifecycle(runner, action="install")[0].status is Status.CHANGED
    assert store.CLIENT_BINARY.read_bytes() == b"1.1.0"
    assert singbox.lifecycle(runner, action="update", rollback=True)[0].status is Status.FAIL
    assert releases.discoveries == 0

    def confirm(plan: list[str]) -> bool:
        assert "1.1.0" in plan[0] and "1.10.0" in plan[0] and releases.discoveries == 1
        releases.latest = "1.11.0"
        return True

    monkeypatch.setattr(singbox, "confirm_once", confirm)
    assert singbox.lifecycle(runner, action="update")[0].status is Status.CHANGED
    assert store.CLIENT_BINARY.read_bytes() == b"1.10.0"
    assert releases.downloads == 2 and releases.discoveries == 1

    releases.latest = "1.10.0"
    assert singbox.lifecycle(runner, action="update")[0].status is Status.SKIPPED
    assert releases.downloads == 2 and releases.discoveries == 2

    monkeypatch.setattr(singbox, "confirm_once", lambda _plan: True)
    assert singbox.lifecycle(runner, action="update", rollback=True)[0].status is Status.CHANGED
    assert store.CLIENT_BINARY.read_bytes() == b"1.1.0"
    assert releases.downloads == 2 and releases.discoveries == 2
    releases.latest = "1.9.0"
    assert singbox.lifecycle(runner, action="update")[0].status is Status.FAIL
    assert releases.downloads == 2
    releases.latest = "1.10.0"
    assert singbox.lifecycle(runner, action="update")[0].status is Status.CHANGED


def test_rejected_artifact_never_begins_update(
    releases: Releases, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = Runner(exec_fn=_no_command)
    assert singbox.lifecycle(runner, action="install")[0].status is Status.CHANGED
    receipt = store.receipt_path("client").read_bytes()
    releases.latest = "1.2.0"

    def reject_proof(release: SingBoxRelease, *, runner: Runner) -> None:
        assert runner.exec_fn is _no_command
        assert release.version == "1.2.0"
        raise artifact.SingBoxArtifactError("invalid release asset proof")

    monkeypatch.setattr(artifact, "acquire_singbox", reject_proof)
    (result,) = singbox.lifecycle(runner, action="update")
    assert result.status is Status.FAIL and "invalid release asset proof" in result.detail
    assert store.receipt_path("client").read_bytes() == receipt
    assert store.CLIENT_BINARY.read_bytes() == b"1.1.0"
    assert not store.pending("client").exists()
    assert not store.versions_path("client").exists()


@pytest.mark.parametrize("fault", ["payload", "symlink", "wrong-mode"])
def test_untrusted_history_blocks_switch_without_download(releases: Releases, fault: str) -> None:
    runner = Runner(exec_fn=_no_command)
    assert singbox.lifecycle(runner, action="install")[0].status is Status.CHANGED
    releases.latest = "1.2.0"
    assert singbox.lifecycle(runner, action="update")[0].status is Status.CHANGED
    history_path = store.versions_path("client")
    if fault == "payload":
        history_path.write_bytes(history_path.read_bytes()[:-1] + b"x")
    elif fault == "wrong-mode":
        history_path.chmod(0o640)
    else:
        real = history_path.with_suffix(".real")
        history_path.rename(real)
        history_path.symlink_to(real)
    releases.latest = "1.3.0"
    for rollback in (False, True):
        assert (
            singbox.lifecycle(runner, action="update", rollback=rollback)[0].status is Status.FAIL
        )
    assert store.CLIENT_BINARY.read_bytes() == b"1.2.0"
    assert not store.pending("client").exists()
    assert releases.discoveries == 1 and releases.downloads == 2


def test_orphan_history_blocks_install_without_reusing_previous(releases: Releases) -> None:
    runner = Runner(exec_fn=_no_command)
    store.atomic(store.versions_path("client"), b"orphan", 0o600)
    (result,) = singbox.lifecycle(runner, action="install")
    assert result.status is Status.FAIL and "orphaned" in result.detail
    assert releases.downloads == 0 and not store.CLIENT_BINARY.exists()


def test_uninstall_clears_history_and_reinstall_uses_fresh_pin(releases: Releases) -> None:
    runner = Runner(exec_fn=_no_command)
    assert singbox.lifecycle(runner, action="install")[0].status is Status.CHANGED
    releases.latest = "1.2.0"
    assert singbox.lifecycle(runner, action="update")[0].status is Status.CHANGED
    assert store.versions_path("client").exists()
    assert singbox.lifecycle(runner, action="uninstall")[0].status is Status.CHANGED
    assert not store.versions_path("client").exists()
    assert singbox.lifecycle(runner, action="install")[0].status is Status.CHANGED
    assert store.CLIENT_BINARY.read_bytes() == b"1.1.0"
    assert singbox.lifecycle(runner, action="update", rollback=True)[0].status is Status.FAIL


@pytest.mark.parametrize("fault", ["missing", "substituted", "unbound"])
def test_history_binding_cannot_be_dropped_or_substituted_after_rollback(
    releases: Releases, fault: str
) -> None:
    runner = Runner(exec_fn=_no_command)
    assert singbox.lifecycle(runner, action="install")[0].status is Status.CHANGED
    releases.latest = "1.10.0"
    assert singbox.lifecycle(runner, action="update")[0].status is Status.CHANGED
    assert singbox.lifecycle(runner, action="update", rollback=True)[0].status is Status.CHANGED
    history_path = store.versions_path("client")
    receipt_path = store.receipt_path("client")
    receipt = json.loads(receipt_path.read_bytes())
    assert receipt["versions_sha256"] == Releases.digest(history_path.read_bytes())
    if fault == "missing":
        history_path.unlink()
    elif fault == "substituted":
        current = versions.Release(
            receipt["version"], receipt["archive_sha256"], receipt["binary_sha256"]
        )
        history_path.write_bytes(versions.encode(versions.History.initial(current), "client"))
    else:
        del receipt["versions_sha256"]
        receipt_path.write_text(json.dumps(receipt))
    releases.latest = "1.9.0"
    for action, rollback in (
        ("install", False),
        ("update", False),
        ("update", True),
        ("uninstall", False),
    ):
        (result,) = singbox.lifecycle(runner, action=action, mode="client", rollback=rollback)
        assert result.status is Status.FAIL and "version history" in result.detail
    assert releases.discoveries == 1 and releases.downloads == 2
    assert store.CLIENT_BINARY.read_bytes() == b"1.1.0"
    assert not store.pending("client").exists()


def test_history_binding_is_checked_on_commit_readback(
    releases: Releases, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = Runner(exec_fn=_no_command)
    assert singbox.lifecycle(runner, action="install")[0].status is Status.CHANGED
    atomic = store.atomic
    history_path = store.versions_path("client")

    def alter_history(path: Path, content: bytes, mode: int, *, replace: bool = True) -> None:
        atomic(path, b" " + content if path == history_path else content, mode, replace=replace)

    monkeypatch.setattr(store, "atomic", alter_history)
    releases.latest = "1.2.0"
    (result,) = singbox.lifecycle(runner, action="update")
    assert result.status is Status.FAIL and "unresolved" in result.detail
    assert store.pending("client").exists()
    assert store.backup("client").read_bytes() == b"1.1.0"


def test_failed_history_write_retains_journal_and_old_generation(
    releases: Releases, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = Runner(exec_fn=_no_command)
    assert singbox.lifecycle(runner, action="install")[0].status is Status.CHANGED
    releases.latest = "1.2.0"
    assert singbox.lifecycle(runner, action="update")[0].status is Status.CHANGED
    history_path = store.versions_path("client")
    old_history = history_path.read_bytes()
    old_receipt = json.loads(store.receipt_path("client").read_bytes())
    atomic = store.atomic

    def fail_history(path: Path, content: bytes, mode: int, *, replace: bool = True) -> None:
        if path == history_path:
            raise OSError(errno.ENOSPC, "history write failed")
        atomic(path, content, mode, replace=replace)

    monkeypatch.setattr(store, "atomic", fail_history)
    releases.latest = "1.3.0"
    (result,) = singbox.lifecycle(runner, action="update")
    assert result.status is Status.FAIL and "unresolved" in result.detail
    journal = json.loads(store.pending("client").read_bytes())["versions"]
    assert journal["old_receipt"] == old_receipt
    assert journal["new_receipt"]["version"] == "1.3.0"
    assert journal["old_history_sha256"] == Releases.digest(old_history)
    assert store.version_backups("client")[0].read_bytes() == old_history
    assert store.backup("client").read_bytes() == b"1.2.0"
    assert store.CLIENT_BINARY.read_bytes() == b"1.3.0"
    assert singbox.lifecycle(runner, action="uninstall", mode="client")[0].status is Status.FAIL


@pytest.mark.parametrize("fault", ["capability", "xattr_error", "changed"])
def test_client_verifies_capability_and_metadata_on_pinned_fd(
    releases: Releases, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    runner = Runner(exec_fn=_no_command)
    assert singbox.lifecycle(runner, action="install")[0].status is Status.CHANGED
    client = store.CLIENT_BINARY
    original = client.stat()
    getxattr = os.getxattr
    calls = 0

    def observe(path: str | Path | int, name: str) -> bytes:
        nonlocal calls
        if isinstance(path, int) and os.path.samestat(os.fstat(path), original):
            assert name == "security.capability"
            calls += 1
            if fault == "capability":
                return b"unexpected capability"
            if fault == "xattr_error":
                raise OSError(errno.EOPNOTSUPP, "unsupported")
            if calls == 2:
                os.utime(client, ns=(original.st_atime_ns, original.st_mtime_ns + 10**9))
        return getxattr(path, name)

    monkeypatch.setattr(os, "getxattr", observe)
    (result,) = singbox.lifecycle(runner, action="uninstall")
    assert result.status is Status.FAIL
    assert "capabilities" in result.detail if fault != "changed" else "changed" in result.detail
    assert calls == (2 if fault == "changed" else 1)
    assert client.exists() and not store.pending("client").exists()


def test_existing_pending_state_blocks_only_its_mode(releases: Releases) -> None:
    runner = Runner(exec_fn=_no_command)
    store.atomic(store.pending("service"), b"pending", 0o600)
    (result,) = singbox.lifecycle(runner, action="install", mode="service")
    assert result.status is Status.FAIL and "unresolved" in result.detail
    (result,) = singbox.lifecycle(runner, action="install")
    assert result.status is Status.CHANGED
    (result,) = singbox.lifecycle(runner, action="uninstall")
    assert result.status is Status.FAIL and "--type" in result.detail
    (result,) = singbox.lifecycle(runner, action="uninstall", mode="client")
    assert result.status is Status.CHANGED


class ServiceHost:
    active = "inactive"
    enabled = "disabled"
    invocation = 0
    fail_check = False
    fail_readiness = False
    startup_error = False
    uninstall_conflict = False
    update_fault: str | None = None
    job = ""
    ineffective_start = False
    ineffective_stop = False
    ineffective_disable = False
    foreign_unit = False

    def __init__(self, root: Path) -> None:
        self.events: list[str] = []
        self.installed: bytes | None = None
        self.retained = [
            root / "etc/sing-box/config.json",
            root / "var/log/sing-box/sing-box.log",
            root / "etc/singbox-account",
        ]

    def preflight(self, _runner: Runner, *, config: Path | None, root: Path) -> ServicePlan:
        assert root == store.FS_ROOT
        present = store.UNIT_FILE.exists()
        return ServicePlan(not present, not present, not present, config, "digest", None, None)

    def provision(
        self, _runner: Runner, plan: ServicePlan, *, confirmed: bool, binary: Path, root: Path
    ) -> ServicePlan:
        assert confirmed and plan.create_unit and root == store.FS_ROOT
        assert store.pending("service").exists()
        assert not store.SERVICE_BINARY.exists()
        assert self.staged(root, binary) == b"1.1.0"
        self.events.append("provision")
        store.atomic(store.UNIT_FILE, b"[Unit]\nDescription=fake sing-box unit\n", 0o644)
        for path in self.retained:
            store.atomic(path, b"retained", 0o600)
        return ServicePlan(False, False, False, None, "digest", None, None)

    def staged(self, root: Path, binary: Path) -> bytes:
        candidate = root / binary.relative_to("/")
        assert candidate.parent.parent == store.SERVICE_BINARY.parent
        assert candidate.parent.stat().st_mode & 0o777 == 0o755
        assert candidate.stat().st_mode & 0o777 == 0o755
        return candidate.read_bytes()

    def verify(self, _runner: Runner, *, root: Path, binary: Path = service.BINARY) -> None:
        assert root == store.FS_ROOT
        self.events.append("check")
        if binary != service.BINARY:
            installed = store.SERVICE_BINARY.read_bytes()
            assert self.staged(root, binary) == {b"1.1.0": b"1.2.0", b"1.2.0": b"1.1.0"}[installed]
            assert not store.pending("service").exists()
        if self.fail_check:
            raise ServiceError("config check failed")

    def verify_uninstall(self, _runner: Runner, *, root: Path) -> None:
        assert root == store.FS_ROOT
        if self.uninstall_conflict:
            raise ServiceError("vendor unit conflict")

    def verify_candidate(self, runner: Runner, binary: Path, *, root: Path) -> None:
        self.verify(runner, root=root, binary=binary)

    def readiness_checkpoint(self, _runner: Runner, *, root: Path) -> StartupCheckpoint:
        assert root == store.FS_ROOT
        return StartupCheckpoint((1, 2), 0)

    def verify_ready(
        self, _runner: Runner, *, root: Path, invocation_id: str, checkpoint: StartupCheckpoint
    ) -> str:
        assert root == store.FS_ROOT
        assert self.active == "active" and invocation_id == f"{self.invocation:032x}"
        assert checkpoint == StartupCheckpoint((1, 2), 0)
        assert store.pending("service").exists()
        if self.installed == b"1.2.0":
            assert store.backup("service").exists()
        self.events.append("ready")
        if self.startup_error and self.installed == b"1.2.0":
            raise ServiceError("sing-box emitted an error during startup")
        if self.fail_readiness:
            raise ServiceError("readiness uncertain")
        return invocation_id

    def run(self, cmd: list[str], _timeout: float | None) -> subprocess.CompletedProcess[str]:
        assert cmd[: len(checks.SYSTEMCTL)] == list(checks.SYSTEMCTL)
        args = cmd[len(checks.SYSTEMCTL) :]
        job_mode = args[:1] == ["--job-mode=fail"]
        if job_mode:
            args = args[1:]
        action = args[0]
        assert job_mode == (action in {"enable", "stop", "try-restart"})
        present = store.UNIT_FILE.exists() or self.foreign_unit
        binary = store.SERVICE_BINARY
        if action == "show":
            fragment = str(service.UNIT_PATH) if present else ""
            if self.foreign_unit:
                fragment = "/usr/lib/systemd/system/sing-box.service"
            props = {
                "Id": "sing-box.service",
                "Names": "sing-box.service",
                "FragmentPath": fragment,
                "LoadState": "loaded" if present else "not-found",
                "DropInPaths": "",
                "Transient": "no",
                "NeedDaemonReload": "no",
                "ActiveState": self.active,
                "SubState": "running" if self.active == "active" else "dead",
                "UnitFileState": self.enabled if present else "",
                "MainPID": "42" if self.active == "active" else "0",
                "ControlPID": "0",
                "InvocationID": f"{self.invocation:032x}" if self.invocation else "",
                "Job": self.job,
            }
            rows = "".join(f"{key}={value}\n" for key, value in props.items())
            return subprocess.CompletedProcess(cmd, 0 if present else 1, rows, "")

        self.events.append(action)
        assert store.pending("service").exists()
        assert binary.exists()
        if action == "enable":
            assert args[1:] == ["--now", "--", "sing-box.service"] and present
            if self.events.count("enable") == 1:
                assert not store.receipt_path("service").exists()
            self.enabled = "enabled"
            if not self.ineffective_start:
                self.active = "active"
                self.invocation += 1
                self.installed = binary.read_bytes()
        elif action == "try-restart":
            assert self.active == "active"
            self.installed = binary.read_bytes()
            if self.update_fault in {"failed", "failed-fresh"}:
                if self.update_fault == "failed-fresh":
                    self.invocation += 1
                self.active = "failed"
                return subprocess.CompletedProcess(cmd, 1, "", "")
            if self.update_fault == "timeout":
                return subprocess.CompletedProcess(cmd, 124, "", "")
            self.invocation += 1
            if self.update_fault == "stopped":
                self.active = "inactive"
            if self.update_fault == "disabled":
                self.enabled = "disabled"
            if self.update_fault == "job":
                self.job = "42"
        elif action == "stop":
            assert present
            if not self.ineffective_stop:
                self.active = "inactive"
        elif action == "disable":
            assert self.active == "inactive" and present
            if not self.ineffective_disable:
                self.enabled = "disabled"
        else:
            assert action == "daemon-reload"
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def lifecycle(self, action: str, *, mode: str | None = "service") -> Status:
        (result,) = singbox.lifecycle(Runner(exec_fn=self.run), action=action, mode=mode)
        return result.status


@pytest.fixture
def service_host(host: Path, releases: Releases, monkeypatch: pytest.MonkeyPatch) -> ServiceHost:
    fake = ServiceHost(host)
    (host / "etc").mkdir(mode=0o755)
    (host / "etc/nsswitch.conf").write_text(
        "passwd: files\ngroup: files\nshadow: files\ngshadow: files\n"
    )
    (host / "etc/nsswitch.conf").chmod(0o600)
    monkeypatch.setattr(singbox_service_host, "ROOT_UID", os.geteuid())
    monkeypatch.setattr(app_identity, "_ROOT_UID", os.geteuid())
    monkeypatch.setattr(service, "preflight", fake.preflight)
    monkeypatch.setattr(service, "provision", fake.provision)
    monkeypatch.setattr(service, "verify", fake.verify)
    monkeypatch.setattr(service, "verify_candidate", fake.verify_candidate)
    monkeypatch.setattr(service, "verify_uninstall", fake.verify_uninstall)
    monkeypatch.setattr(service, "readiness_checkpoint", fake.readiness_checkpoint)
    monkeypatch.setattr(service, "verify_ready", fake.verify_ready)
    return fake


def test_service_install_reinstall_and_uninstall_order(service_host: ServiceHost) -> None:
    fake = service_host
    (result,) = singbox.lifecycle(Runner(exec_fn=fake.run), action="install", mode="service")
    assert result.status is Status.CHANGED, result.detail
    assert fake.events == ["provision", "daemon-reload", "enable", "ready"]
    assert fake.active == "active" and fake.enabled == "enabled"
    assert not store.CLIENT_BINARY.exists()
    assert fake.lifecycle("install") is Status.SKIPPED
    assert fake.events[-1] == "check"
    assert fake.lifecycle("uninstall", mode=None) is Status.CHANGED
    assert fake.events[-3:] == ["stop", "disable", "daemon-reload"]
    assert not store.UNIT_FILE.exists()
    assert not store.SERVICE_BINARY.exists()
    assert all(path.read_bytes() == b"retained" for path in fake.retained)


def test_dual_mode_inference_requires_explicit_type(service_host: ServiceHost) -> None:
    fake = service_host
    assert fake.lifecycle("install", mode=None) is Status.CHANGED
    assert fake.lifecycle("install") is Status.CHANGED
    assert fake.lifecycle("update", mode=None) is Status.FAIL
    assert fake.lifecycle("uninstall", mode=None) is Status.FAIL
    assert fake.lifecycle("uninstall", mode="client") is Status.CHANGED
    assert store.SERVICE_BINARY.exists() and fake.active == "active"


def test_service_install_refuses_foreign_systemd_unit(service_host: ServiceHost) -> None:
    fake = service_host
    fake.foreign_unit = True
    assert fake.lifecycle("install") is Status.FAIL
    assert fake.events == []
    assert not store.STATE_DIR.exists()


def test_reinstall_reenables_stopped_service_without_redownload(
    service_host: ServiceHost, releases: Releases
) -> None:
    fake = service_host
    assert fake.lifecycle("install") is Status.CHANGED
    fake.active, fake.enabled = "inactive", "disabled"
    assert fake.lifecycle("install") is Status.CHANGED
    assert fake.active == "active" and fake.enabled == "enabled"
    assert fake.events[4:] == ["check", "enable", "ready"]
    assert releases.downloads == 1


@pytest.mark.parametrize("active", ["active", "inactive"])
def test_repeat_service_install_refuses_missing_bound_history(
    service_host: ServiceHost, releases: Releases, active: str
) -> None:
    fake = service_host
    assert fake.lifecycle("install") is Status.CHANGED
    releases.latest = "1.2.0"
    assert fake.lifecycle("update") is Status.CHANGED
    store.versions_path("service").unlink()
    fake.active = active
    fake.events.clear()
    assert fake.lifecycle("install") is Status.FAIL
    assert fake.events == [] and fake.active == active
    assert not store.pending("service").exists()


def test_service_install_verifies_active_state_before_receipt(service_host: ServiceHost) -> None:
    fake = service_host
    fake.ineffective_start = True
    assert fake.lifecycle("install") is Status.FAIL
    assert fake.events[-1] == "enable"
    assert store.pending("service").exists()
    assert not store.receipt_path("service").exists()
    assert fake.lifecycle("install") is Status.FAIL


def test_uninstall_requires_verified_stop_before_disable(service_host: ServiceHost) -> None:
    fake = service_host
    assert fake.lifecycle("install") is Status.CHANGED
    fake.ineffective_stop = True
    assert fake.lifecycle("uninstall") is Status.FAIL
    assert fake.events[-1] == "stop"
    assert store.pending("service").exists()
    assert store.UNIT_FILE.exists() and store.SERVICE_BINARY.exists()


def test_uninstall_requires_verified_disable_before_removing_unit(
    service_host: ServiceHost,
) -> None:
    fake = service_host
    assert fake.lifecycle("install") is Status.CHANGED
    fake.ineffective_disable = True
    assert fake.lifecycle("uninstall") is Status.FAIL
    assert fake.events[-2:] == ["stop", "disable"]
    assert store.pending("service").exists()
    assert store.UNIT_FILE.exists() and store.SERVICE_BINARY.exists()


@pytest.mark.parametrize("when", ["pending", "stop", "daemon-reload"])
def test_uninstall_refuses_replaced_receipt_before_further_destruction(
    service_host: ServiceHost, monkeypatch: pytest.MonkeyPatch, when: str
) -> None:
    fake = service_host
    assert fake.lifecycle("install") is Status.CHANGED
    fake.events.clear()
    path = store.receipt_path("service")
    data = json.loads(path.read_bytes())
    data["version"] = "1.2.0"
    changed = json.dumps(data).encode()
    begin = store.begin

    def change_at_begin(
        action: str,
        mode: str,
        old: store.Installed,
        *,
        profile: store.ProfileReceipt | None,
    ) -> None:
        begin(action, mode, old, profile=profile)
        if when == "pending":
            path.write_bytes(changed)

    def run(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        result = fake.run(cmd, timeout)
        if when in {"stop", "daemon-reload"} and when in cmd:
            path.write_bytes(changed)
        return result

    monkeypatch.setattr(store, "begin", change_at_begin)
    (result,) = singbox.lifecycle(Runner(exec_fn=run), action="uninstall")
    assert result.status is Status.FAIL and "receipt changed" in result.detail
    expected = {
        "pending": [],
        "stop": ["stop"],
        "daemon-reload": ["stop", "disable", "daemon-reload"],
    }
    assert fake.events == expected[when]
    assert path.read_bytes() == changed and store.SERVICE_BINARY.exists()
    assert store.UNIT_FILE.exists() == (when != "daemon-reload")
    assert store.pending("service").exists()


@pytest.mark.parametrize("active", ["active", "inactive", "failed"])
def test_service_update_keeps_runtime_policy(
    service_host: ServiceHost, releases: Releases, active: str
) -> None:
    fake = service_host
    assert fake.lifecycle("install") is Status.CHANGED
    fake.active = active
    fake.enabled = "disabled"
    releases.version = "1.2.0"
    assert fake.lifecycle("update") is Status.CHANGED
    expected = ["check", "try-restart", "ready"] if active == "active" else ["check"]
    assert fake.events[4:] == expected
    assert fake.active == active and fake.enabled == "disabled"
    assert store.SERVICE_BINARY.read_bytes() == b"1.2.0"
    fake.events.clear()
    (result,) = singbox.lifecycle(Runner(exec_fn=fake.run), action="update", rollback=True)
    assert result.status is Status.CHANGED
    assert fake.events == expected
    assert fake.active == active and fake.enabled == "disabled"
    assert store.SERVICE_BINARY.read_bytes() == b"1.1.0"


def test_update_restores_on_attributed_candidate_startup_error(
    service_host: ServiceHost, releases: Releases
) -> None:
    fake = service_host
    assert fake.lifecycle("install") is Status.CHANGED
    fake.startup_error = True
    releases.latest = "1.2.0"
    (result,) = singbox.lifecycle(Runner(exec_fn=fake.run), action="update")
    assert result.status is Status.FAIL and "restored" in result.detail
    assert fake.events[4:] == ["check", "try-restart", "ready", "try-restart", "ready"]
    assert fake.active == "active" and fake.enabled == "enabled"
    assert store.SERVICE_BINARY.read_bytes() == b"1.1.0"
    assert not store.pending("service").exists()
    assert not store.versions_path("service").exists()


def test_nonzero_restart_with_new_failed_invocation_and_error_is_not_attributable(
    service_host: ServiceHost, releases: Releases, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = service_host
    assert fake.lifecycle("install") is Status.CHANGED
    fake.update_fault = "failed-fresh"
    releases.latest = "1.2.0"

    def foreign_error(_runner: Runner, invocation: str, _deadline: float) -> bool:
        assert invocation == f"{fake.invocation:032x}"
        raise ServiceError("sing-box emitted an error during startup")

    monkeypatch.setattr(singbox_startup, "_startup_journal", foreign_error)
    (result,) = singbox.lifecycle(Runner(exec_fn=fake.run), action="update")
    assert result.status is Status.FAIL and "unresolved" in result.detail
    assert fake.events[4:] == ["check", "try-restart"]
    assert fake.active == "failed" and fake.invocation == 2
    assert store.SERVICE_BINARY.read_bytes() == b"1.2.0"
    assert store.backup("service").read_bytes() == b"1.1.0"
    assert store.pending("service").exists()


@pytest.mark.parametrize("fault", ["failed", "timeout", "stopped", "disabled", "job"])
def test_uncertain_update_preserves_backup_and_never_restarts_again(
    service_host: ServiceHost, releases: Releases, fault: str
) -> None:
    fake = service_host
    assert fake.lifecycle("install") is Status.CHANGED
    old_receipt = store.receipt_path("service").read_bytes()
    fake.update_fault = fault
    releases.version = "1.2.0"
    (result,) = singbox.lifecycle(Runner(exec_fn=fake.run), action="update")
    assert result.status is Status.FAIL
    assert fake.events[4:] == ["check", "try-restart"]
    assert store.receipt_path("service").read_bytes() == old_receipt
    assert store.pending("service").exists()
    assert store.backup("service").read_bytes() == b"1.1.0"
    assert "unresolved" in result.detail and fake.lifecycle("uninstall") is Status.FAIL
    if fault == "stopped":
        assert fake.active == "inactive"
    if fault == "disabled":
        assert fake.enabled == "disabled"


def test_invalid_update_config_never_restarts_service(
    service_host: ServiceHost, releases: Releases
) -> None:
    fake = service_host
    assert fake.lifecycle("install") is Status.CHANGED
    fake.fail_check = True
    releases.version = "1.2.0"
    assert fake.lifecycle("update") is Status.FAIL
    assert fake.events[4:] == ["check"]
    assert store.SERVICE_BINARY.read_bytes() == b"1.1.0"
    assert not store.pending("service").exists()


@pytest.mark.parametrize("action", ["install", "update"])
def test_service_noop_still_checks_the_current_config(
    service_host: ServiceHost, releases: Releases, action: str
) -> None:
    fake = service_host
    assert fake.lifecycle("install") is Status.CHANGED
    fake.fail_check = True
    assert fake.lifecycle(action) is Status.FAIL
    assert fake.events[4:] == ["check"]
    assert releases.downloads == 1
    assert not store.pending("service").exists()


def test_uninstall_preflight_prevents_actions_on_unit_path_conflict(
    service_host: ServiceHost,
) -> None:
    fake = service_host
    assert fake.lifecycle("install") is Status.CHANGED
    fake.uninstall_conflict = True
    assert fake.lifecycle("uninstall") is Status.FAIL
    assert fake.events[4:] == []
    assert fake.active == "active" and store.UNIT_FILE.exists()
    assert not store.pending("service").exists()


def test_update_needs_stable_readiness_to_clear_backup(
    service_host: ServiceHost,
    releases: Releases,
) -> None:
    fake = service_host
    assert fake.lifecycle("install") is Status.CHANGED
    fake.fail_readiness = True
    releases.version = "1.2.0"
    assert fake.lifecycle("update") is Status.FAIL
    assert fake.events[4:] == ["check", "try-restart", "ready"]
    assert store.pending("service").exists()
    assert store.backup("service").read_bytes() == b"1.1.0"


def test_update_safely_restores_previous_active_runtime_on_receipt_write_failure(
    service_host: ServiceHost,
    releases: Releases,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = service_host
    assert fake.lifecycle("install") is Status.CHANGED
    releases.version = "1.2.0"
    atomic = store.atomic
    old_receipt = store.receipt_path("service").read_bytes()

    def fail_new_receipt(path: Path, content: bytes, mode: int, *, replace: bool = True) -> None:
        if path == store.receipt_path("service") and content != old_receipt:
            raise OSError(errno.ENOSPC, "receipt commit failed")
        atomic(path, content, mode, replace=replace)

    monkeypatch.setattr(store, "atomic", fail_new_receipt)
    (result,) = singbox.lifecycle(Runner(exec_fn=fake.run), action="update", mode="service")
    assert result.status is Status.FAIL and "restored" in result.detail
    assert fake.events[4:] == ["check", "try-restart", "ready", "try-restart", "ready"]
    assert fake.active == "active" and fake.installed == b"1.1.0"
    assert store.SERVICE_BINARY.read_bytes() == b"1.1.0"
    assert not store.pending("service").exists()
    assert not store.backup("service").exists()
