"""Read-only Linux disk inventory and local root filesystem usage."""

import json
import re
from pathlib import Path
from subprocess import TimeoutExpired
from typing import TypedDict

from lhm.core.runner import Runner

_TIMEOUT = 2.0
# A positive list keeps stat away from network, automount, and stacked filesystems.
_LOCAL_FS = frozenset(
    {"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "jfs", "nilfs2", "reiserfs", "bcachefs", "zfs"}
)
_U64_MAX = (1 << 64) - 1


class DiskDevice(TypedDict):
    name: str
    model: str | None
    size_bytes: int


class RootFS(TypedDict):
    mountpoint: str
    fs_type: str
    total_bytes: int
    used_bytes: int
    available_bytes: int
    used_pct: int


class DiskState(TypedDict):
    devices: list[DiskDevice] | None
    root_fs: RootFS | None


def _uint(value: object) -> int | None:
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,20}", value):
        value = int(value)
    if type(value) is int and 0 <= value <= _U64_MAX:
        return value
    return None


def _stdout(runner: Runner, *argv: str) -> str | None:
    try:
        result = runner.run(argv, timeout=_TIMEOUT, check=False)
    except (OSError, TimeoutExpired, UnicodeError):
        return None
    return result.stdout if result.ok else None


def _devices(runner: Runner) -> list[DiskDevice] | None:
    output = _stdout(runner, "lsblk", "-b", "-d", "-J", "-o", "NAME,TYPE,SIZE,MODEL")
    if output is None:
        return None
    try:
        payload: object = json.loads(output)
    except (ValueError, RecursionError):
        return None
    records = payload.get("blockdevices") if isinstance(payload, dict) else None
    if not isinstance(records, list):
        return None
    disks: list[DiskDevice] = []
    for record in records:
        if not isinstance(record, dict):
            return None
        kind = record.get("type")
        if not isinstance(kind, str) or not kind:
            return None
        if kind != "disk":
            continue
        name, model, size = record.get("name"), record.get("model"), _uint(record.get("size"))
        if not isinstance(name, str) or not name.strip() or size is None or "model" not in record:
            return None
        if model is not None and not isinstance(model, str):
            return None
        model = model.strip() if model is not None else ""
        disks.append({"name": name, "model": model or None, "size_bytes": size})
    return disks


def _root_type(proc_root: Path) -> str | None:
    try:
        mountinfo = (proc_root / "self" / "mountinfo").read_bytes()
    except OSError:
        return None
    root: list[bytes] | None = None
    for line in mountinfo.split(b"\n"):
        if not line:
            continue
        fields = line.split(b" ")
        if len(fields) < 6 or not fields[4].startswith(b"/"):
            return None
        if fields[4] == b"/":
            if root is not None:
                return None
            root = fields
    if root is None or b"-" not in root[6:]:
        return None
    separator = root.index(b"-", 6)
    if (
        len(root) != separator + 4
        or b"" in root
        or not re.fullmatch(rb"[1-9][0-9]* [0-9]+ [0-9]+:[0-9]+", b" ".join(root[:3]))
        or not root[3].startswith(b"/")
    ):
        return None
    fs_type = root[separator + 1].decode("ascii", errors="replace")
    return fs_type if fs_type in _LOCAL_FS else None


def _root_fs(runner: Runner, proc_root: Path) -> RootFS | None:
    fs_type = _root_type(proc_root)
    if fs_type is None:
        return None
    output = _stdout(runner, "stat", "-f", "-c", "%S %b %f %a", "--", "/")
    fields = output.split() if output is not None else []
    if len(fields) != 4:
        return None
    unit, total, free, available = map(_uint, fields)
    if unit is None or total is None or free is None or available is None:
        return None
    if unit == 0 or not available <= free <= total:
        return None
    used = total - free
    usable = used + available
    if usable == 0:
        return None
    return {
        "mountpoint": "/",
        "fs_type": fs_type,
        "total_bytes": total * unit,
        "used_bytes": used * unit,
        "available_bytes": available * unit,
        # GNU df rounds the percentage up, excluding reserved blocks.
        "used_pct": (used * 100 + usable - 1) // usable,
    }


def inspect_disk(runner: Runner, proc_root: Path) -> DiskState:
    """Collect independent observations without walking mounted filesystems."""
    return {"devices": _devices(runner), "root_fs": _root_fs(runner, proc_root)}
