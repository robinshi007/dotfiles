"""Read-only observations of Linux host resources."""

import os
import re
import stat
from pathlib import Path
from time import sleep
from typing import TypedDict

from lhm.core.mutations import mutations_allowed
from lhm.core.runner import Runner

from .resource_disk import DiskState, inspect_disk

PROC_ROOT = Path("/proc")
_MAX_CPU_BYTES = 4 * 1024 * 1024
_MAX_MEMINFO_BYTES = 64 * 1024
_MAX_U64 = (1 << 64) - 1
_CPU_ROW = re.compile(r"cpu(?:[0-9]+)?")


class CpuState(TypedDict):
    model: str | None
    logical_cpus: int | None
    busy_pct: float | None


class MemoryState(TypedDict):
    total_bytes: int | None
    available_bytes: int | None
    used_bytes: int | None
    used_pct: float | None


class SwapState(TypedDict):
    total_bytes: int | None
    free_bytes: int | None
    used_bytes: int | None
    used_pct: float | None


class ResourceState(TypedDict):
    cpu: CpuState
    memory: MemoryState
    disk: DiskState
    swap: SwapState


def _read_proc(path: Path, limit: int) -> str:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return ""
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(limit + 1)
        finally:
            os.close(fd)
        return data.decode("utf-8") if len(data) <= limit else ""
    except (OSError, UnicodeError):
        return ""


def _unsigned(field: str) -> int | None:
    if len(field) > 20 or not field.isascii() or not field.isdecimal():
        return None
    value = int(field)
    return value if value <= _MAX_U64 else None


def _cpu_model(proc_root: Path) -> str | None:
    for line in _read_proc(proc_root / "cpuinfo", _MAX_CPU_BYTES).splitlines():
        key, _, value = line.partition(":")
        value = value.strip()
        if key.strip() == "model name" and value.isprintable():
            return value
    return None


type _CpuSnapshot = dict[str, tuple[int, ...]]


def _cpu_snapshot(proc_root: Path) -> _CpuSnapshot:
    rows: _CpuSnapshot = {}
    for line in _read_proc(proc_root / "stat", _MAX_CPU_BYTES).splitlines():
        if not line.startswith("cpu"):
            continue
        row, *fields = line.split(maxsplit=11)
        if not _CPU_ROW.fullmatch(row) or row in rows or not 4 <= len(fields) <= 10:
            return {}
        counters: list[int] = []
        for field in fields:
            value = _unsigned(field)
            if value is None:
                return {}
            counters.append(value)
        rows[row] = tuple(counters)
    return rows if "cpu" in rows else {}


def _cpu_busy_pct(before: _CpuSnapshot, after: _CpuSnapshot) -> float | None:
    if before.keys() != after.keys():
        return None
    for row, old in before.items():
        new = after[row]
        if len(old) != len(new) or any(a < b for a, b in zip(new, old, strict=True)):
            return None

    deltas = [new - old for new, old in zip(after["cpu"], before["cpu"], strict=True)]
    total = sum(deltas[:8])  # Guest and guest_nice are already counted in user and nice.
    idle = sum(deltas[3:5])  # Both idle and iowait are excluded from busy time.
    return (total - idle) * 100 / total if total else None


def _inspect_cpu(proc_root: Path, *, dry_run: bool) -> CpuState:
    model = _cpu_model(proc_root)
    before = _cpu_snapshot(proc_root)
    busy_pct = None
    if before and not dry_run:
        sleep(0.1)
        busy_pct = _cpu_busy_pct(before, _cpu_snapshot(proc_root))
    return {"model": model, "logical_cpus": max(0, len(before) - 1) or None, "busy_pct": busy_pct}


def _meminfo(proc_root: Path) -> dict[str, int | None]:
    keys = {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree"}
    values: dict[str, int | None] = {}
    for line in _read_proc(proc_root / "meminfo", _MAX_MEMINFO_BYTES).splitlines():
        key, sep, value = line.partition(":")
        if not sep or key not in keys:
            continue
        parts = value.split(maxsplit=2)
        kb = (
            _unsigned(parts[0])
            if key not in values and len(parts) == 2 and parts[1] == "kB"
            else None
        )
        values[key] = kb * 1024 if kb is not None and kb <= _MAX_U64 // 1024 else None
    return values


def _usage(total: int | None, unused: int | None) -> tuple[int | None, float | None]:
    if total is None or unused is None:
        return None, None
    used = total - unused
    return used, used * 100 / total if total else None


def _inspect_memory(proc_root: Path) -> tuple[MemoryState, SwapState]:
    values = _meminfo(proc_root)
    mem_total = values.get("MemTotal") or None
    mem_available = values.get("MemAvailable")
    if mem_total is not None and mem_available is not None and mem_available > mem_total:
        mem_available = None
    mem_used, mem_pct = _usage(mem_total, mem_available)

    swap_total, swap_free = values.get("SwapTotal"), values.get("SwapFree")
    if swap_total is not None and swap_free is not None and swap_free > swap_total:
        swap_free = None
    swap_used, swap_pct = _usage(swap_total, swap_free)
    return (
        {
            "total_bytes": mem_total,
            "available_bytes": mem_available,
            "used_bytes": mem_used,
            "used_pct": mem_pct,
        },
        {
            "total_bytes": swap_total,
            "free_bytes": swap_free,
            "used_bytes": swap_used,
            "used_pct": swap_pct,
        },
    )


def inspect(runner: Runner) -> ResourceState:
    proc_root = PROC_ROOT
    cpu = _inspect_cpu(proc_root, dry_run=runner.dry_run or not mutations_allowed())
    memory, swap = _inspect_memory(proc_root)
    return {"cpu": cpu, "memory": memory, "disk": inspect_disk(runner, proc_root), "swap": swap}
