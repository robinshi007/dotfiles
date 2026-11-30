import json
from pathlib import Path
from subprocess import CompletedProcess, TimeoutExpired

import pytest
from conftest import FakeExec

from lhm.core.resource_disk import inspect_disk
from lhm.core.runner import Runner

_LSBLK = ["lsblk", "-b", "-d", "-J", "-o", "NAME,TYPE,SIZE,MODEL"]
_STAT = ["stat", "-f", "-c", "%S %b %f %a", "--", "/"]
_ROOT = "25 1 8:1 / / rw shared:1 - ext4 /dev/root rw\n"


def _mountinfo(proc: Path, text: str) -> None:
    (proc / "self").mkdir()
    (proc / "self" / "mountinfo").write_text(text, encoding="utf-8")


@pytest.fixture
def proc_root(tmp_path: Path) -> Path:
    _mountinfo(tmp_path, _ROOT)
    return tmp_path


def test_disk_inventory_and_reserved_root_blocks(
    runner: Runner, fake_exec: FakeExec, tmp_path: Path
) -> None:
    _mountinfo(
        tmp_path,
        "25 1 0:32 /@ / rw shared:1 - btrfs /dev/root rw\n"
        r"26 25 0:33 / /remote\040mount rw - nfs host:/share rw"
        "\n",
    )
    records = [
        {"name": "nvme0n1", "type": "disk", "size": 1_000_000, "model": "SSD   "},
        {"name": "vdb", "type": "disk", "size": "2000000", "model": None},
        {"name": "loop0", "type": "loop", "size": 7000, "model": None},
    ]
    fake_exec.responses.extend(
        [
            ("lsblk", 0, json.dumps({"blockdevices": records}), ""),
            ("stat", 0, "4096 1000 400 250\n", ""),
        ]
    )

    assert inspect_disk(runner, tmp_path) == {
        "devices": [
            {"name": "nvme0n1", "model": "SSD", "size_bytes": 1_000_000},
            {"name": "vdb", "model": None, "size_bytes": 2_000_000},
        ],
        "root_fs": {
            "mountpoint": "/",
            "fs_type": "btrfs",
            "total_bytes": 4_096_000,
            "used_bytes": 2_457_600,
            "available_bytes": 1_024_000,
            "used_pct": 71,
        },
    }
    assert fake_exec.calls == [_LSBLK, _STAT]
    assert fake_exec.timeouts == [2, 2]


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ('{"blockdevices":[]}', []),
        ('{"blockdevices":[{"name":"sr0","type":"rom","size":0,"model":null}]}', []),
        ("not JSON", None),
        ("[]", None),
        ('{"blockdevices":null}', None),
        ('{"blockdevices":[{}]}', None),
        ('{"blockdevices":[{"name":"sda","type":"disk","size":true,"model":null}]}', None),
        ('{"blockdevices":[{"name":"sda","type":"disk","size":-1,"model":null}]}', None),
        ('{"blockdevices":[{"name":"sda","type":"disk","size":2,"model":42}]}', None),
    ],
)
def test_empty_disk_inventory_is_distinct_from_malformed(
    runner: Runner, fake_exec: FakeExec, tmp_path: Path, output: str, expected: list[object] | None
) -> None:
    fake_exec.responses.append(("lsblk", 0, output, ""))
    assert inspect_disk(runner, tmp_path) == {"devices": expected, "root_fs": None}
    assert fake_exec.calls == [_LSBLK]


@pytest.mark.parametrize(
    "mountinfo",
    [
        "",
        _ROOT.replace(" / rw ", " /elsewhere rw "),
        _ROOT.replace("ext4", "nfs4"),
        _ROOT.replace("ext4", "autofs"),
        _ROOT.replace("ext4", "fuse.sshfs"),
        _ROOT.replace("ext4", "overlay"),
        _ROOT + _ROOT.replace("25 ", "26 ").replace("ext4", "nfs"),
        _ROOT + "26 25 0:48 / / rw shared:1\n",
        _ROOT.replace(" - ext4", " ext4"),
    ],
)
def test_unverified_root_never_invokes_stat(
    runner: Runner, fake_exec: FakeExec, tmp_path: Path, mountinfo: str
) -> None:
    _mountinfo(tmp_path, mountinfo)
    fake_exec.responses.append(("lsblk", 0, '{"blockdevices":[]}', ""))
    assert inspect_disk(runner, tmp_path) == {"devices": [], "root_fs": None}
    assert fake_exec.calls == [_LSBLK]


@pytest.mark.parametrize(
    "output",
    [
        "4096 10 5",
        "4096 10 5 3 extra",
        "4096 10 5 -1",
        "4096 10 11 3",
        "4096 10 5 6",
        "4096 10 10 0",
        "0 10 5 3",
        "4096 18446744073709551616 5 3",
    ],
)
def test_invalid_stat_counters_are_unknown(
    runner: Runner, fake_exec: FakeExec, proc_root: Path, output: str
) -> None:
    fake_exec.responses.extend([("lsblk", 0, '{"blockdevices":[]}', ""), ("stat", 0, output, "")])
    assert inspect_disk(runner, proc_root) == {"devices": [], "root_fs": None}


@pytest.mark.parametrize("failure", [124, 127, FileNotFoundError(), TimeoutExpired("probe", 2)])
@pytest.mark.parametrize("command", ["lsblk", "stat"])
def test_command_failures_are_isolated(
    proc_root: Path, command: str, failure: int | Exception
) -> None:
    def execute(argv: list[str], timeout: float | None) -> CompletedProcess[str]:
        assert timeout == 2
        if argv[0] == command:
            if isinstance(failure, Exception):
                raise failure
            return CompletedProcess(argv, failure, "", "")
        output = '{"blockdevices":[]}' if argv[0] == "lsblk" else "4096 100 20 10"
        return CompletedProcess(argv, 0, output, "")

    result = inspect_disk(Runner(exec_fn=execute), proc_root)
    if command == "lsblk":
        assert result["devices"] is None
        assert result["root_fs"] is not None
    else:
        assert result == {"devices": [], "root_fs": None}


def test_dry_run_never_executes(fake_exec: FakeExec, proc_root: Path) -> None:
    runner = Runner(dry_run=True, exec_fn=fake_exec)
    assert inspect_disk(runner, proc_root) == {"devices": None, "root_fs": None}
    assert fake_exec.calls == []
