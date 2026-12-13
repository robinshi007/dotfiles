import ast
import hashlib
import os
import runpy
import shutil
import subprocess
import sys
from importlib.util import resolve_name
from pathlib import Path

import pytest

from lhm.core import apt_runtime, apt_timer
from lhm.core.apt_runtime import WORKER_FILES, runtime_identity
from lhm.core.distro import DistroError
from lhm.core.runner import Runner

PROJECT = Path(__file__).resolve().parents[1]


def test_plain_probe_rejects_required_windowed(monkeypatch: pytest.MonkeyPatch) -> None:
    from lhm.modules import updates

    def requires_windowed(*, windowed: bool) -> int:
        pytest.fail("probe must not run the worker")

    monkeypatch.setattr(updates, "automatic_main", requires_windowed)
    with pytest.raises(SystemExit, match="missing automatic worker"):
        apt_runtime.worker_main(["--probe"])
    assert apt_runtime.worker_main(["--probe", "--windowed"]) == 0


def test_worker_manifest_matches_transitive_imports_and_templates() -> None:
    """Include deferred imports even when neither probe executes that branch."""
    sources = PROJECT / "src"
    pending = [Path("lhm/core/apt_runtime.py")]
    found: set[str] = set()
    while pending:
        path = pending.pop()
        name = f"src/{path}"
        if name in found:
            continue
        found.add(name)
        pending.extend(parent / "__init__.py" for parent in path.parents if parent.parts)
        tree = ast.parse((sources / path).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if node.value.endswith(".tmpl") and not node.value.startswith("templates/"):
                    found.add(f"templates/{node.value}")
            if isinstance(node, ast.Import):
                imports = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                module = resolve_name(
                    "." * node.level + (node.module or ""), ".".join(path.parent.parts)
                )
                imports = [module, *(f"{module}.{alias.name}" for alias in node.names)]
            else:
                continue
            for module in imports:
                if not module.startswith("lhm."):
                    continue
                if name == "src/lhm/modules/__init__.py" and module == "lhm.modules._registry":
                    continue
                target = Path(*module.split("."))
                if (sources / target).is_dir():
                    pending.append(target / "__init__.py")
                elif (sources / target.with_suffix(".py")).is_file():
                    pending.append(target.with_suffix(".py"))
    assert WORKER_FILES == tuple(sorted(found))


@pytest.fixture
def runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / ".lhm-apt-security.ABCDEF12"
    for name in WORKER_FILES:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(PROJECT / name, root / name)
    (root / "entry.py").write_text(apt_runtime.ENTRYPOINT, encoding="ascii")
    (root / "python/bin").mkdir(parents=True)
    (root / "python/bin/python3.13").touch(mode=0o755)
    for path in (root, *root.rglob("*")):
        path.chmod(path.stat().st_mode & 0o755)
    monkeypatch.setattr(apt_runtime, "_ROOT_UID", os.geteuid())
    monkeypatch.setattr(apt_timer, "_ROOT_UID", os.geteuid())
    monkeypatch.setattr(apt_timer, "_TRUST_ROOT", tmp_path)
    return root


def test_archived_checkout_and_isolated_probes_agree(runtime: Path) -> None:
    assert apt_runtime.verify_runtime_tree(runtime) == runtime_identity()
    archived = runpy.run_path(str(runtime / "src/lhm/core/apt_runtime.py"))
    assert archived["WORKER_FILES"] == WORKER_FILES
    digest = hashlib.sha256()
    for name in sorted(WORKER_FILES):
        digest.update(name.encode("ascii") + b"\0")
        digest.update(hashlib.sha256((runtime / name).read_bytes()).digest())
    expected = f"lhm-apt-security-v3 {digest.hexdigest()}"
    assert archived["runtime_identity"](runtime) == runtime_identity() == expected
    for mode in ([], ["--windowed"]):
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                "import sys; sys.path.insert(0, sys.argv[1]); "
                "from lhm.core.apt_runtime import worker_main; "
                "raise SystemExit(worker_main(sys.argv[2:]))",
                str(runtime / "src"),
                "--probe",
                *mode,
            ],
            check=True,
            capture_output=True,
            timeout=15,
        )
        assert result.stdout == f"{expected}\n".encode("ascii")


def test_identity_depends_only_on_worker_files(runtime: Path) -> None:
    expected = runtime_identity()
    for name in ("src/lhm/modules/_registry.py", "src/lhm/cli.py", "templates/Caddyfile.tmpl"):
        (runtime / name).write_bytes(b"unrelated")
    assert runtime_identity(runtime) == expected
    for name in WORKER_FILES:
        path = runtime / name
        data = path.read_bytes()
        path.write_bytes(data + b"\n")
        assert runtime_identity(runtime) != expected, name
        path.write_bytes(data)


@pytest.mark.parametrize(
    "change",
    ["module", "template", "directory", "missing", "writable", "modified", "symlink", "no-exec"],
)
def test_invalid_tree_never_probed(
    runtime: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    helper = runtime.parent / "helper"
    helper.write_text(apt_runtime.LAUNCHER.format(runtime=runtime), encoding="ascii")
    helper.chmod(0o755)
    monkeypatch.setattr(apt_timer, "HELPER", helper)
    worker = runtime / "src/lhm/modules/updates.py"
    if change == "module":
        worker.with_name("extra.py").touch()
    elif change == "template":
        (runtime / "templates/extra.tmpl").touch()
    elif change == "directory":
        (runtime / "src/lhm/extra").mkdir()
    elif change == "missing":
        worker.unlink()
    elif change == "writable":
        worker.chmod(0o666)
    elif change == "modified":
        worker.write_bytes(b"old")
    elif change == "no-exec":
        (runtime / "python/bin/python3.13").chmod(0o055)
    else:
        worker.unlink()
        worker.symlink_to(PROJECT / "src/lhm/modules/updates.py")

    def unexpected(cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        pytest.fail(f"executed invalid worker: {cmd}")

    with pytest.raises(DistroError, match="install-apt-security.sh --upgrade --from"):
        apt_timer._verify_helper(Runner(exec_fn=unexpected))
