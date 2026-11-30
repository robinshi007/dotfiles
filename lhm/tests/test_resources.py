"""Exercise resource observations without using the host's procfs or commands."""

from pathlib import Path
from subprocess import CompletedProcess

import pytest

from lhm.core import resources
from lhm.core.resource_disk import DiskState
from lhm.core.runner import Runner

BEFORE = "100 10 20 300 40 5 5 5 30 2"
AFTER = "120 10 30 350 50 5 10 10 45 2"


def _no_exec(argv: list[str], timeout: float | None) -> CompletedProcess[str]:
    pytest.fail(f"unexpected command: {argv}")


@pytest.fixture
def proc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    def no_disk(runner: Runner, proc_root: Path) -> DiskState:
        return {"devices": None, "root_fs": None}

    monkeypatch.setattr(resources, "PROC_ROOT", tmp_path)
    monkeypatch.setattr(resources, "inspect_disk", no_disk)
    return tmp_path


def _stat(aggregate: str, **cores: str) -> str:
    lines = [f"cpu {aggregate}", *(f"{key} {value}" for key, value in cores.items())]
    return "\n".join(lines) + "\n"


def test_inspect_reads_proc_and_delegates_disk(proc: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = Runner(exec_fn=_no_exec)
    (proc / "cpuinfo").write_text("processor : 0\nmodel name : Example CPU\n", encoding="utf-8")
    (proc / "stat").write_text(_stat(BEFORE, cpu0=BEFORE), encoding="utf-8")
    (proc / "meminfo").write_text(
        "MemTotal: 4000 kB\nMemFree: 100 kB\nMemAvailable: 1500 kB\n"
        "SwapTotal: 2000 kB\nSwapFree: 1500 kB\n",
        encoding="utf-8",
    )

    def sleep(seconds: float) -> None:
        assert seconds == 0.1
        (proc / "stat").write_text(_stat(AFTER, cpu0=AFTER), encoding="utf-8")

    disk: DiskState = {"devices": [], "root_fs": None}

    def inspect_disk(actual: Runner, root: Path) -> DiskState:
        assert actual is runner
        assert root == proc
        return disk

    monkeypatch.setattr(resources, "sleep", sleep)
    monkeypatch.setattr(resources, "inspect_disk", inspect_disk)
    state = resources.inspect(runner)
    assert state["cpu"] == {"model": "Example CPU", "logical_cpus": 1, "busy_pct": 40.0}
    assert state["memory"] == {
        "total_bytes": 4000 * 1024,
        "available_bytes": 1500 * 1024,
        "used_bytes": 2500 * 1024,
        "used_pct": 62.5,
    }
    assert state["swap"] == {
        "total_bytes": 2000 * 1024,
        "free_bytes": 1500 * 1024,
        "used_bytes": 500 * 1024,
        "used_pct": 25.0,
    }
    assert state["disk"] is disk


@pytest.mark.parametrize(
    "after",
    [
        _stat(BEFORE, cpu0=BEFORE),  # zero delta
        _stat(AFTER, cpu1=AFTER),  # changed CPU set with the same size
        _stat("99 10 30 350 50 5 10 10 45 2", cpu0=AFTER),
        _stat(AFTER, cpu0="120 10 30 350 39 5 10 10 45 2"),  # per-CPU iowait rollback
        _stat(AFTER, cpu0="120 10 30 350 50 5 10 10 29 2"),  # guest rollback
        _stat(AFTER, cpu0="120 10 30 nope 50 5 10 10 45 2"),
        _stat(AFTER, cpu0="1" * 5000 + " 10 30 350 50 5 10 10 45 2"),
        "",
    ],
)
def test_invalid_cpu_sample(proc: Path, monkeypatch: pytest.MonkeyPatch, after: str) -> None:
    (proc / "stat").write_text(_stat(BEFORE, cpu0=BEFORE), encoding="utf-8")

    def sleep(seconds: float) -> None:
        (proc / "stat").write_text(after, encoding="utf-8")

    monkeypatch.setattr(resources, "sleep", sleep)
    assert resources.inspect(Runner(exec_fn=_no_exec))["cpu"]["busy_pct"] is None


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ("MemFree: 12 kB\n", None),
        ("MemAvailable: 12 MB\n", None),
        ("MemAvailable: -1 kB\n", None),
        ("MemAvailable: 21 kB\n", None),
        ("MemAvailable: 1 kB\nMemAvailable: 2 kB\n", None),
        ("MemAvailable: 0 kB\n", 0),
    ],
)
def test_mem_available(proc: Path, entry: str, expected: int | None) -> None:
    (proc / "meminfo").write_text(f"MemTotal: 20 kB\n{entry}", encoding="utf-8")
    memory = resources.inspect(Runner(exec_fn=_no_exec))["memory"]
    assert memory["total_bytes"] == 20 * 1024
    assert memory["available_bytes"] == expected
    assert memory["used_bytes"] == (20 * 1024 if expected == 0 else None)
    assert memory["used_pct"] == (100.0 if expected == 0 else None)


def test_dry_run_keeps_static_observations(proc: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (proc / "stat").write_text(_stat(BEFORE, cpu0=BEFORE, cpu3=BEFORE), encoding="utf-8")
    (proc / "meminfo").write_text("SwapTotal: 0 kB\nSwapFree: 0 kB\n", encoding="utf-8")

    def no_sleep(seconds: float) -> None:
        pytest.fail("dry-run must not sleep")

    runner = Runner(dry_run=True, exec_fn=_no_exec)
    monkeypatch.setattr(resources, "sleep", no_sleep)
    state = resources.inspect(runner)
    assert state["cpu"] == {"model": None, "logical_cpus": 2, "busy_pct": None}
    assert state["swap"] == {"total_bytes": 0, "free_bytes": 0, "used_bytes": 0, "used_pct": None}
    assert runner.planned == runner.history == []


def test_proc_reads_reject_unsafe_files(proc: Path) -> None:
    (proc / "mock").write_text("model name: Would follow symlink\n", encoding="utf-8")
    (proc / "cpuinfo").symlink_to(proc / "mock")
    (proc / "stat").mkdir()
    (proc / "meminfo").write_bytes(b"MemTotal: 20 kB\n" + b" " * (64 * 1024))
    state = resources.inspect(Runner(dry_run=True, exec_fn=_no_exec))
    assert state["cpu"] == {"model": None, "logical_cpus": None, "busy_pct": None}
    assert state["memory"] == dict.fromkeys(
        ("total_bytes", "available_bytes", "used_bytes", "used_pct")
    )


@pytest.mark.parametrize("free", ["1 kB", "0 KB", f"{1 << 64} kB"])
def test_swap_free_must_be_valid_and_not_exceed_total(proc: Path, free: str) -> None:
    (proc / "meminfo").write_text(f"SwapTotal: 0 kB\nSwapFree: {free}\n", encoding="utf-8")
    assert resources.inspect(Runner(exec_fn=_no_exec))["swap"] == {
        "total_bytes": 0,
        "free_bytes": None,
        "used_bytes": None,
        "used_pct": None,
    }
