"""Swap transactions use a fake command executor and only touch temporary files."""

import builtins
import os
import stat
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace

import pytest

from lhm import cli
from lhm.core.confirm import BYPASS_ENV
from lhm.core.mutations import mutation_mode
from lhm.core.report import Status
from lhm.core.runner import Runner, StreamRequest
from lhm.modules import swap

_GIB = 1 << 30
_PAGE = 4096
_MIN_SIZE = 10 * _PAGE
_ORIGINAL = b"# keep surrounding bytes\r\nUUID=example / ext4 defaults 0 1"
_ACTIVE = b"/dev/zram0 partition 56 0 -2\n"
_HEADER = b"Filename\tType\tSize\tUsed\tPriority\n"


@dataclass
class Host:
    root: Path
    proc: Path
    fstab: Path
    target: Path
    commands: list[str] = field(default_factory=list)
    units: str = ""
    unit_stderr: str = ""
    total: int = 32 * _GIB
    available: int = 16 * _GIB
    before: Callable[[str], None] = lambda _: None
    after: Callable[[str], None] = lambda _: None
    failure: dict[str, int] = field(default_factory=dict)
    allocate: str = "full"
    expected_size: int = _MIN_SIZE
    activate: bool = True

    def active(self, entries: bytes) -> None:
        (self.proc / "swaps").write_bytes(_HEADER + entries)

    def filesystem(self, kind: str, *, vfs: str = "rw", superblock: str = "rw") -> None:
        dev = self.root.stat().st_dev
        mount = f"30 1 {os.major(dev)}:{os.minor(dev)} / / {vfs} - {kind} /dev/vda1 {superblock}\n"
        (self.proc / "self" / "mountinfo").write_text(mount)

    def fstab_mount(self) -> None:
        dev = self.fstab.stat().st_dev
        mount = f"41 30 {os.major(dev)}:{os.minor(dev)} /same-fs"
        with (self.proc / "self" / "mountinfo").open("ab") as info:
            target = os.fsencode(self.fstab).replace(b" ", b"\\040")
            info.write(mount.encode() + b" " + target + b" rw - ext4 /dev/vda1 rw\n")

    def exec(self, cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        if cmd[0] == "/usr/bin/systemctl":
            assert cmd[1:] == [
                f"--root={self.root}",
                "--no-pager",
                "--no-legend",
                "--full",
                "list-unit-files",
            ]
            program = "systemctl"
        else:
            program = Path(cmd[4]).name
        self.commands.append(program)
        assert timeout == {"systemctl": 20.0, "dd": 180.0}.get(program, 5.0)
        self.before(program)
        stdout = ""
        stderr = ""
        if program == "systemctl":
            stdout = self.units
            stderr = self.unit_stderr
        elif program == "dd":
            size = int(next(arg for arg in cmd if arg.startswith("count=")).split("=")[1])
            assert size == self.expected_size
            file = Path(next(arg for arg in cmd if arg.startswith("of=")).split("=")[1])
            assert os.path.samefile(file, self.target)
            assert stat.S_IMODE(self.target.stat().st_mode) == 0o600
            with file.open("r+b") as handle:
                if self.allocate == "sparse":
                    handle.truncate(size)
                else:
                    handle.write(bytes(size if self.allocate == "full" else _PAGE))
        elif program == "mkswap":
            assert os.path.samefile(cmd[-1], self.target)
        elif program == "findmnt":
            assert cmd[5:7] == ["--verify", "--tab-file"]
            assert (
                Path(cmd[-1])
                .read_bytes()
                .endswith(os.fsencode(self.target) + b" none swap sw 0 0\n")
            )
        elif program == "swapon":
            assert os.path.samefile(cmd[-1], self.target)
            assert self.fstab.read_bytes() == _ORIGINAL
            assert self.fstab.with_name("fstab.bak").exists()
            if self.activate:
                entries = (self.proc / "swaps").read_bytes().removeprefix(_HEADER)
                usable_kib = (self.expected_size - _PAGE) // 1024
                self.active(
                    entries + os.fsencode(self.target) + f" file {usable_kib} 0 -3\n".encode()
                )
        else:
            pytest.fail(f"unexpected command: {cmd}")
        self.after(program)
        return subprocess.CompletedProcess(cmd, self.failure.get(program, 0), stdout, stderr)

    def probe(self, request: StreamRequest) -> subprocess.CompletedProcess[bytes]:
        result = self.exec(request.cmd, request.timeout)
        return subprocess.CompletedProcess(
            request.cmd, result.returncode, result.stdout.encode(), result.stderr.encode()
        )

    def run(self, *, dry_run: bool = False) -> list[swap.StepResult]:
        return swap.apply(Runner(exec_fn=self.exec, stream_fn=self.probe, dry_run=dry_run))


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Host:
    root = tmp_path / "root"
    etc = root / "etc"
    root.mkdir(mode=0o700)
    etc.mkdir(mode=0o700)
    proc = tmp_path / "proc"
    (proc / "self").mkdir(parents=True)
    result = Host(root, proc, etc / "fstab", root / "swapfile.lhm")
    result.fstab.write_bytes(_ORIGINAL)
    result.fstab.chmod(0o644)
    (proc / "meminfo").write_text("MemTotal:        64 kB\n")
    result.active(_ACTIVE)
    result.filesystem("ext4")
    monkeypatch.setattr(swap, "_OWNER", (os.geteuid(), os.getegid()))
    monkeypatch.setattr(swap, "_SWAP", result.target)
    monkeypatch.setattr(swap, "_PROC", result.proc)
    monkeypatch.setattr(swap, "_FSTAB", result.fstab)
    monkeypatch.setattr(swap, "is_root", lambda: True)
    monkeypatch.setattr(swap.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(builtins, "input", lambda _: "y")
    monkeypatch.setattr(
        swap.os,
        "fstatvfs",
        lambda _: SimpleNamespace(
            f_flag=0, f_frsize=1, f_blocks=result.total, f_bavail=result.available
        ),
    )
    return result


@pytest.mark.parametrize(
    ("ram", "expected"),
    [
        (1, 1),
        (2 * _GIB, 2 * _GIB),
        (2 * _GIB + 1, 2 * _GIB),
        (8 * _GIB, 2 * _GIB),
        (8 * _GIB + 1, 4 * _GIB),
        (32 * _GIB, 4 * _GIB),
        (32 * _GIB + 1, 8 * _GIB),
    ],
)
def test_sizing(ram: int, expected: int) -> None:
    assert swap._target(ram) == expected


def test_read_only_plan_sums_all_active_swap(
    host: Host, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def unexpected(*_: object, **__: object) -> None:
        pytest.fail("dry-run must not prompt or lock")

    monkeypatch.setattr(swap, "locked_target", unexpected)
    monkeypatch.setattr(swap, "confirm_once", unexpected)
    monkeypatch.setattr(swap, "is_root", unexpected)
    host.active(b"/dev/zram0 partition 24 1 100\n/swapfile file 32 0 -2\n")
    for dry_run in (True, False):
        with mutation_mode(dry_run=not dry_run):
            assert host.run(dry_run=dry_run)[0].status is Status.PLANNED
    output = capsys.readouterr().out
    assert "Plan: apply swap" in output
    assert "active swap: 57344 B" in output
    assert "Add 36864 B usable swap" in output
    assert "allocate 40960 B including header" in output
    assert host.commands == ["systemctl", "systemctl"]
    assert list(host.fstab.parent.iterdir()) == [host.fstab]
    assert not host.target.exists()


@pytest.mark.parametrize("answer", ["Y", "yes", " y", "y ", ""])
def test_real_requires_exact_y_and_ignores_bypass(
    host: Host, monkeypatch: pytest.MonkeyPatch, answer: str
) -> None:
    monkeypatch.setenv(BYPASS_ENV, "1")
    monkeypatch.setattr(builtins, "input", lambda _: answer)
    assert host.run()[0].status is Status.ABORTED
    assert list(host.fstab.parent.iterdir()) == [host.fstab]
    assert host.commands == ["systemctl"]


def test_non_tty_and_non_root(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(BYPASS_ENV, "1")
    monkeypatch.setattr(swap.sys.stdin, "isatty", lambda: False)
    assert host.run()[0].status is Status.ABORTED
    monkeypatch.setattr(swap, "is_root", lambda: False)
    assert host.run()[0].status is Status.FAIL
    assert host.commands == ["systemctl"]
    assert not host.target.exists()


def test_active_sufficient_preserves_existing_configuration(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    host.active(b"/var/swap\\040file file 32 0 -1\n/dev/zram0 partition 32 0 -2\n")
    host.fstab.write_bytes(b"/var/swap\\040file none swap sw 0 0\n")
    monkeypatch.setattr(
        swap, "confirm_once", lambda *_args, **_kwargs: pytest.fail("unexpected prompt")
    )
    assert host.run()[0].status is Status.SKIPPED
    assert host.commands == ["systemctl"]


@pytest.mark.parametrize("options", [b"sw,noauto", b"noauto,nofail"])
def test_active_fstab_noauto_is_not_boot_persistence(host: Host, options: bytes) -> None:
    host.active(b"/dev/zram0 partition 64 0 -2\n")
    host.fstab.write_bytes(b"/dev/zram0 none swap " + options + b" 0 0\n")
    result = host.run()[0]
    assert result.status is Status.FAIL
    assert "noauto" in result.detail and "boot" in result.detail
    assert host.commands == []
    assert list(host.fstab.parent.iterdir()) == [host.fstab]
    assert not host.target.exists()


@pytest.mark.parametrize(
    ("fstab", "unit"),
    [
        (b"/var/inactive none swap noauto 0 0\n", ""),
        (_ORIGINAL, "var-inactive.swap disabled enabled\n"),
        (_ORIGINAL, "var-inactive.swap masked enabled\n"),
    ],
)
def test_inactive_persistent_swap_blocks_even_when_active_capacity_suffices(
    host: Host, fstab: bytes, unit: str
) -> None:
    host.fstab.write_bytes(fstab)
    host.units = unit
    host.active(b"/dev/zram0 partition 64 0 -2\n")
    assert host.run(dry_run=True)[0].status is Status.FAIL
    assert not host.target.exists()


def test_active_systemd_and_fstab_aliases(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        swap,
        "_block_device",
        lambda source: 42 if source in {b"/dev/zram0", b"UUID=abc"} else None,
    )
    host.fstab.write_bytes(b"UUID=abc none swap sw 0 0\n")
    host.units = "fixture.service static -\ndev-zram0.swap generated -\n"
    assert host.run(dry_run=True)[0].status is Status.PLANNED


@pytest.mark.parametrize(
    ("options", "status", "detail"),
    [
        (None, Status.FAIL, "boot persistence is not proven"),
        (b"sw,noauto", Status.FAIL, "noauto"),
        (b"sw", Status.SKIPPED, "active swap meets the target"),
    ],
)
def test_canonical_runtime_unit_requires_independent_boot_configuration(
    host: Host, options: bytes | None, status: Status, detail: str
) -> None:
    host.active(b"/dev/zram-0 partition 64 0 -2\n")
    host.units = r"dev-zram\x2d0.swap enabled-runtime -" + "\n"
    if options is not None:
        host.fstab.write_bytes(b"/dev/zram-0 none swap " + options + b" 0 0\n")
    result = host.run()[0]
    assert result.status is status
    assert detail in result.detail
    assert host.commands == ([] if options == b"sw,noauto" else ["systemctl"])
    assert list(host.fstab.parent.iterdir()) == [host.fstab]
    assert not host.target.exists()


@pytest.mark.parametrize("state", ["static", "disabled", "transient", "enabled"])
def test_unit_state_alone_does_not_prove_boot_persistence(host: Host, state: str) -> None:
    host.active(b"/dev/zram0 partition 64 0 -2\n")
    host.units = f"dev-zram0.swap {state} -\n"
    result = host.run()[0]
    assert result.status is Status.FAIL
    assert "boot persistence is not proven" in result.detail
    assert host.commands == ["systemctl"]


@pytest.mark.parametrize("name", [r"dev\x2fzram0", r"dev-\x7aram0", "dev--zram0", "dev-..-zram0"])
def test_noncanonical_swap_unit_is_rejected_even_with_matching_fstab(host: Host, name: str) -> None:
    host.active(b"/dev/zram0 partition 64 0 -2\n")
    host.fstab.write_bytes(b"/dev/zram0 none swap sw 0 0\n")
    host.units = f"{name}.swap enabled -\n"
    result = host.run()[0]
    assert result.status is Status.FAIL
    assert "noncanonical" in result.detail
    assert host.commands == ["systemctl"]
    assert list(host.fstab.parent.iterdir()) == [host.fstab]
    assert not host.target.exists()


@pytest.mark.skipif(not Path("/usr/bin/systemctl").is_file(), reason="systemctl is unavailable")
def test_real_offline_inventory_with_ordinary_unit_and_swap_conflict(host: Host) -> None:
    units = host.root / "etc/systemd/system"
    units.mkdir(parents=True)
    (units / "fixture.service").write_text("[Service]\nExecStart=/bin/true\n")

    assert swap._SWAP.parent == host.root != Path("/")
    runner = Runner(dry_run=True)
    assert swap.apply(runner)[0].status is Status.PLANNED
    (units / "absent.swap").write_text("[Swap]\nWhat=/absent\n")
    result = swap.apply(runner)[0]
    assert result.status is Status.FAIL
    assert "inactive or unverifiable persistent swap" in result.detail
    assert not host.target.exists()


@pytest.mark.parametrize(
    ("out", "err", "message"),
    [
        (b"fixture.service \xff -\n", b"", "invalid"),
        (b"fixture.service static -\r", b"", "incomplete"),
        (b"x" * (swap._UNITS_LIMIT + 1), b"", "byte limit"),
        (b"", b"x" * (swap._UNITS_LIMIT + 1), "byte limit"),
        (b"", b"\xff", "cannot establish"),
    ],
)
def test_raw_inventory_is_fail_closed(host: Host, out: bytes, err: bytes, message: str) -> None:
    def probe(request: StreamRequest) -> subprocess.CompletedProcess[bytes]:
        assert request.cmd[1] == f"--root={host.root}"
        assert request.env == {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
        return subprocess.CompletedProcess(request.cmd, 0, out, err)

    with mutation_mode(dry_run=True):
        result = swap.apply(Runner(stream_fn=probe, exec_fn=host.exec))[0]
    assert result.status is Status.FAIL and message in result.detail
    assert not host.commands and not host.target.exists()


@pytest.mark.parametrize(
    ("stdout", "stderr", "code", "message"),
    [
        ("", "", 1, "cannot establish"),
        ("fixture.service static -\n", "warning\n", 0, "cannot establish"),
        ("dev-zram0.swap invented enabled\n", "", 0, "unverifiable"),
        ("dev-zram0.swap masked enabled\n", "", 0, "unverifiable"),
        ("dev-zram0.swap enabled unknown\n", "", 0, "unverifiable"),
        ("dev-zram0@.swap enabled -\n", "", 0, "unrecognized"),
        ("dev-zram0.swap enabled -", "", 0, "incomplete"),
        ("dev-zram0.swap\n", "", 0, "invalid"),
    ],
)
def test_unit_inventory_failure_is_not_an_absence_of_swaps(
    host: Host, stdout: str, stderr: str, code: int, message: str
) -> None:
    host.units = stdout
    host.unit_stderr = stderr
    host.failure["systemctl"] = code
    result = host.run()[0]
    assert result.status is Status.FAIL
    assert message in result.detail
    assert host.commands == ["systemctl"]
    assert not host.target.exists()
    assert list(host.fstab.parent.iterdir()) == [host.fstab]


def test_unit_inventory_timeout_stops_before_mutation(host: Host) -> None:
    def timeout(program: str) -> None:
        assert program == "systemctl"
        raise subprocess.TimeoutExpired(program, 20.0)

    host.before = timeout
    result = host.run()[0]
    assert result.status is Status.FAIL
    assert "timed out after 20" in result.detail
    assert host.commands == ["systemctl"]
    assert not host.target.exists()
    assert list(host.fstab.parent.iterdir()) == [host.fstab]


def test_slow_unit_inventory_can_finish_within_its_own_budget(host: Host) -> None:
    host.units = "fixture.service static -\n"
    budgets: list[float | None] = []

    def slow(request: StreamRequest) -> subprocess.CompletedProcess[bytes]:
        budgets.append(request.timeout)
        if request.timeout <= 6.345:
            return subprocess.CompletedProcess(request.cmd, 124, b"", b"")
        return host.probe(request)

    assert swap.apply(Runner(dry_run=True, stream_fn=slow))[0].status is Status.PLANNED
    assert budgets == [20.0]


def test_unit_inventory_exit_124_rejects_partial_output_before_confirmation(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unexpected(*_: object, **__: object) -> None:
        pytest.fail("timed-out unit inventory must not prompt or lock")

    monkeypatch.setattr(swap, "confirm_once", unexpected)
    monkeypatch.setattr(swap, "locked_target", unexpected)
    host.units = "fixture.service static -\n"  # Valid prefix of an incomplete inventory.
    host.failure["systemctl"] = 124
    result = host.run()[0]
    assert result.status is Status.FAIL
    assert "timed out after 20" in result.detail
    assert host.commands == ["systemctl"]
    assert host.fstab.read_bytes() == _ORIGINAL
    assert list(host.fstab.parent.iterdir()) == [host.fstab]
    assert not host.target.exists()


def test_unit_inventory_timeout_before_activation_is_not_retried(host: Host) -> None:
    def timeout_before_activation(program: str) -> None:
        if program == "systemctl" and host.commands.count("systemctl") == 3:
            host.failure[program] = 124

    host.before = timeout_before_activation
    result = host.run()[-1]
    assert result.status is Status.FAIL
    assert host.commands.count("systemctl") == 3
    assert "swapon" not in host.commands
    assert host.fstab.read_bytes() == _ORIGINAL
    assert host.target.exists()


@pytest.mark.parametrize("kind", ["xfs", "btrfs", "zfs", "nfs4", "tmpfs", "overlay"])
def test_reject_unsupported_filesystems(host: Host, kind: str) -> None:
    host.filesystem(kind)
    result = host.run(dry_run=True)[0]
    assert result.status is Status.FAIL
    assert "requires a verified writable local ext4 filesystem" in result.detail


@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize("active_kib", [56, 64])
@pytest.mark.parametrize(
    ("vfs", "superblock"),
    [
        ("ro", "rw"),
        ("rw", "ro,errors=remount-ro"),
        ("rw,ro", "rw"),
        ("rw", "rw,ro"),
        ("rw,rw", "rw"),
        ("rw", "rw,rw"),
        ("relatime", "rw"),
        ("rw", "errors=remount-ro"),
        ("", "rw"),
        ("rw", ""),
    ],
)
def test_ext4_requires_explicit_rw_on_both_mount_layers(
    host: Host,
    monkeypatch: pytest.MonkeyPatch,
    dry_run: bool,
    active_kib: int,
    vfs: str,
    superblock: str,
) -> None:
    host.filesystem("ext4", vfs=vfs, superblock=superblock)
    host.active(f"/dev/zram0 partition {active_kib} 0 -2\n".encode())

    def unexpected(*_: object, **__: object) -> None:
        pytest.fail("an unverified mount must not prompt or lock")

    monkeypatch.setattr(swap, "confirm_once", unexpected)
    monkeypatch.setattr(swap, "locked_target", unexpected)
    assert host.run(dry_run=dry_run)[0].status is Status.FAIL
    assert host.commands == []
    assert not host.target.exists()
    assert host.fstab.read_bytes() == _ORIGINAL
    assert list(host.fstab.parent.iterdir()) == [host.fstab]


def test_ext4_mount_options_rechecked_before_allocation(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    def confirm(_: str) -> str:
        host.filesystem("ext4", superblock="ro")
        return "y"

    monkeypatch.setattr(builtins, "input", confirm)
    assert host.run()[0].status is Status.FAIL
    assert host.commands == ["systemctl"]
    assert not host.target.exists()
    assert host.fstab.read_bytes() == _ORIGINAL


def test_ext4_mount_options_rechecked_before_activation(host: Host) -> None:
    host.after = lambda program: (
        host.filesystem("ext4", superblock="ro") if program == "dd" else None
    )
    assert host.run()[-1].status is Status.FAIL
    assert "swapon" not in host.commands
    assert host.fstab.read_bytes() == _ORIGINAL


@pytest.mark.parametrize(("active_kib", "status"), [(56, Status.PLANNED), (64, Status.SKIPPED)])
def test_trusted_ext4_has_rw_on_both_mount_layers(
    host: Host, active_kib: int, status: Status
) -> None:
    host.filesystem("ext4", vfs="rw,relatime", superblock="rw,errors=remount-ro")
    host.active(f"/dev/zram0 partition {active_kib} 0 -2\n".encode())
    assert host.run(dry_run=True)[0].status is status


@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize("active_kib", [56, 64])
def test_cli_rejects_xfs_before_plan_skip_or_mutation(
    host: Host,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    dry_run: bool,
    active_kib: int,
) -> None:
    host.filesystem("xfs")
    entries = f"/dev/zram0 partition {active_kib} 0 -2\n".encode()
    host.active(entries)

    def unexpected(*_: object, **__: object) -> None:
        pytest.fail("unsupported filesystem must not prompt or lock")

    monkeypatch.setattr(swap, "locked_target", unexpected)
    monkeypatch.setattr(swap, "confirm_once", unexpected)
    monkeypatch.setattr(cli, "is_root", lambda: True)
    monkeypatch.setattr(
        cli, "Runner", lambda **kwargs: Runner(exec_fn=host.exec, stream_fn=host.probe, **kwargs)
    )
    flags = ["--dry-run"] if dry_run else []

    assert cli.main(["apply", "swap", "--json", *flags]) == cli.EXIT_FAIL
    captured = capsys.readouterr()
    assert "requires a verified writable local ext4 filesystem" in captured.out
    assert "Plan: apply swap" not in captured.err
    assert host.commands == []
    assert (host.proc / "swaps").read_bytes() == _HEADER + entries
    assert host.fstab.read_bytes() == _ORIGINAL
    assert list(host.fstab.parent.iterdir()) == [host.fstab]
    assert list(host.root.iterdir()) == [host.fstab.parent]


@pytest.mark.parametrize("kind", ["file", "symlink", "hardlink", "fifo"])
def test_occupied_path_is_not_adopted(host: Host, kind: str) -> None:
    if kind == "file":
        host.target.write_bytes(b"foreign")
    elif kind == "symlink":
        host.target.symlink_to(host.fstab)
    elif kind == "hardlink":
        other = host.root / "foreign"
        other.write_bytes(b"foreign")
        os.link(other, host.target)
    else:
        os.mkfifo(host.target)
    before = host.target.lstat()
    assert host.run()[0].status is Status.FAIL
    assert host.target.lstat() == before
    assert host.commands == []


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "writable", "fifo"])
def test_untrusted_fstab_is_never_edited(host: Host, kind: str) -> None:
    source = host.root / "foreign-fstab"
    host.fstab.rename(source)
    if kind == "symlink":
        host.fstab.symlink_to(source)
    elif kind == "hardlink":
        os.link(source, host.fstab)
    elif kind == "writable":
        source.rename(host.fstab)
        host.fstab.chmod(0o666)
        source = host.fstab
    else:
        os.mkfifo(host.fstab)
    assert host.run()[0].status is Status.FAIL
    assert source.read_bytes() == _ORIGINAL
    assert host.commands == []


def test_same_device_fstab_bind_mount_is_rejected_before_plan(host: Host) -> None:
    assert host.fstab.stat().st_dev == host.fstab.parent.stat().st_dev
    host.fstab_mount()
    result = host.run()[0]
    assert result.status is Status.FAIL
    assert "fstab is a mountpoint" in result.detail
    assert host.commands == []
    assert list(host.fstab.parent.iterdir()) == [host.fstab]
    assert not host.target.exists()


def test_fstab_mount_is_rechecked_before_activation(host: Host) -> None:
    host.after = lambda program: host.fstab_mount() if program == "findmnt" else None
    result = host.run()[-1]
    assert result.status is Status.FAIL
    assert "fstab is a mountpoint" in result.detail
    assert "swapon" not in host.commands
    assert host.fstab.read_bytes() == _ORIGINAL


@pytest.mark.parametrize(("total", "reserve"), [(10 * _GIB, 2 * _GIB), (100 * _GIB, 10 * _GIB)])
def test_free_space_counts_header_and_required_reserve(
    host: Host, total: int, reserve: int
) -> None:
    host.total = total
    host.active(b"/dev/zram0 partition 63 0 -2\n")
    host.available = reserve + _MIN_SIZE - 1
    assert host.run(dry_run=True)[0].status is Status.FAIL
    assert host.commands == []
    host.available += 1
    assert host.run(dry_run=True)[0].status is Status.PLANNED
    assert not host.target.exists()


@pytest.mark.parametrize(("active_kib", "pages"), [(63, 10), (27, 11)])
def test_tiny_minimum_and_page_rounded_allocations(host: Host, active_kib: int, pages: int) -> None:
    host.active(f"/dev/zram0 partition {active_kib} 0 -2\n".encode())
    host.expected_size = pages * _PAGE
    assert [step.status for step in host.run()] == [Status.CHANGED, Status.CHANGED]
    assert swap._active()[os.fsencode(host.target)] == (pages - 1) * _PAGE
    assert sum(swap._active().values()) >= 64 * 1024
    assert host.fstab.read_bytes().endswith(os.fsencode(host.target) + b" none swap sw 0 0\n")
    assert host.run()[0].status is Status.SKIPPED


def test_fstab_append_size_is_checked_before_mutations(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = _ORIGINAL + b"\n" + os.fsencode(host.target) + b" none swap sw 0 0\n"
    monkeypatch.setattr(swap, "_FSTAB_LIMIT", len(output) - 1)
    result = host.run()[0]
    assert result.status is Status.FAIL
    assert "appended fstab" in result.detail
    assert not host.target.exists()
    assert list(host.fstab.parent.iterdir()) == [host.fstab]
    assert host.fstab.read_bytes() == _ORIGINAL
    assert host.commands == []
    monkeypatch.setattr(swap, "_FSTAB_LIMIT", len(output))
    assert host.run()[-1].status is Status.CHANGED
    assert host.fstab.read_bytes() == output


@pytest.mark.parametrize(
    ("inventory", "setting"),
    [
        ("meminfo", "_MEMINFO_LIMIT"),
        ("swaps", "_SWAPS_LIMIT"),
        ("self/mountinfo", "_MOUNTINFO_LIMIT"),
        ("fstab", "_FSTAB_LIMIT"),
        ("units", "_UNITS_LIMIT"),
    ],
)
def test_oversize_inventory_fails_before_mutations(
    host: Host, monkeypatch: pytest.MonkeyPatch, inventory: str, setting: str
) -> None:
    def unexpected(*_: object, **__: object) -> None:
        pytest.fail("oversize inventory must fail before prompting or locking")

    monkeypatch.setattr(swap, "locked_target", unexpected)
    monkeypatch.setattr(swap, "confirm_once", unexpected)
    if inventory == "units":
        prefix = "dev-zram0.swap generated -\n"
        monkeypatch.setattr(swap, setting, len(prefix))
        host.units = prefix + "\n"
    else:
        path = host.fstab if inventory == "fstab" else host.proc / inventory
        prefix_bytes = path.read_bytes()
        monkeypatch.setattr(swap, setting, len(prefix_bytes))
        path.write_bytes(prefix_bytes + b"\n")
    result = host.run()[0]
    assert result.status is Status.FAIL
    assert "byte limit" in result.detail or "too large" in result.detail
    assert set(host.commands) <= {"systemctl"}
    assert not host.target.exists()
    assert list(host.fstab.parent.iterdir()) == [host.fstab]


def test_apply_preserves_fstab_metadata_bytes_backup_and_other_swap(host: Host) -> None:
    host.fstab.chmod(0o640)
    os.setxattr(host.fstab, "user.lhm-test", b"value")
    foreign = host.fstab.with_name("fstab.bak")
    foreign.write_bytes(b"old backup")
    original = host.fstab.stat()
    results = host.run()
    assert [(step.name, step.status) for step in results] == [
        ("activate swap", Status.CHANGED),
        ("persist swap", Status.CHANGED),
    ]
    assert host.commands == [
        "systemctl",
        "systemctl",
        "dd",
        "mkswap",
        "findmnt",
        "systemctl",
        "swapon",
        "systemctl",
    ]
    assert foreign.read_bytes() == b"old backup"
    backup = host.fstab.with_name("fstab.bak.1")
    assert backup.read_bytes() == _ORIGINAL
    assert host.fstab.read_bytes() == _ORIGINAL + b"\n" + os.fsencode(host.target) + (
        b" none swap sw 0 0\n"
    )
    for path in (backup, host.fstab):
        current = path.stat()
        assert (current.st_uid, current.st_gid) == (original.st_uid, original.st_gid)
        assert current.st_mode == original.st_mode
        assert current.st_mtime_ns == original.st_mtime_ns
        assert os.getxattr(path, "user.lhm-test") == b"value"
    assert list(swap._active().values()) == [56 * 1024, 36 * 1024]
    assert host.run()[0].status is Status.SKIPPED
    assert host.commands.count("swapon") == 1


def test_rechecks_after_confirmation(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    def confirm(_: str) -> str:
        host.active(b"/dev/zram0 partition 60 0 -2\n")
        return "y"

    monkeypatch.setattr(builtins, "input", confirm)
    result = host.run()[0]
    assert result.status is Status.FAIL
    assert "plan changed" in result.detail
    assert host.commands == ["systemctl", "systemctl"]
    assert not host.target.exists()


def test_allocating_path_is_exclusive(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    original = swap._provision

    def raced(runner: Runner, root: int, etc: int, state: swap._State) -> list[swap.StepResult]:
        host.target.write_bytes(b"foreign")
        return original(runner, root, etc, state)

    monkeypatch.setattr(swap, "_provision", raced)
    assert host.run()[0].status is Status.FAIL
    assert host.target.read_bytes() == b"foreign"
    assert "dd" not in host.commands


@pytest.mark.parametrize(
    ("program", "code", "allocate"),
    [
        ("dd", 124, "partial"),
        ("dd", 1, "partial"),
        ("dd", 0, "partial"),
        ("dd", 0, "sparse"),
        ("mkswap", 1, "full"),
        ("findmnt", 1, "full"),
    ],
)
def test_pre_activation_failures_do_not_publish_or_leave_known_inactive_file(
    host: Host, program: str, code: int, allocate: str
) -> None:
    host.failure[program] = code
    host.allocate = allocate
    assert host.run()[-1].status is Status.FAIL
    assert "swapon" not in host.commands
    assert not host.target.exists()
    assert host.fstab.read_bytes() == _ORIGINAL


def test_space_falling_after_allocation_is_not_ignored(host: Host) -> None:
    def fill(program: str) -> None:
        if program == "dd":
            host.available = 1 * _GIB

    host.after = fill
    assert host.run()[-1].status is Status.FAIL
    assert "swapon" not in host.commands
    assert not host.target.exists()


@pytest.mark.parametrize(("code", "activate"), [(124, True), (0, False), (1, True)])
def test_uncertain_swapon_never_disables_or_unlinks_swap(
    host: Host, code: int, activate: bool
) -> None:
    host.failure["swapon"] = code
    host.activate = activate
    result = host.run()[-1]
    assert result.status is Status.FAIL
    assert "no swap was disabled" in result.detail
    assert host.target.exists()
    assert host.fstab.read_bytes() == _ORIGINAL
    assert host.fstab.with_name("fstab.bak").read_bytes() == _ORIGINAL
    assert host.run()[0].status is Status.FAIL
    assert host.commands.count("swapon") == 1


def test_fstab_change_during_activation_is_not_overwritten(host: Host) -> None:
    edited = b"# externally edited fstab\n"

    def change(program: str) -> None:
        if program == "swapon":
            host.fstab.write_bytes(edited)

    host.after = change
    active, persistent = host.run()
    assert active.status is Status.CHANGED and persistent.status is Status.FAIL
    assert "not overwriting" in persistent.detail
    assert host.fstab.read_bytes() == edited
    assert host.fstab.with_name("fstab.bak").read_bytes() == _ORIGINAL
    assert os.fsencode(host.target) in swap._active()


def test_persistence_replace_failure_retains_active_swap_and_backup(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_replace(*_: object, **__: object) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(swap.os, "replace", no_replace)
    active, persistent = host.run()
    assert active.status is Status.CHANGED and persistent.status is Status.FAIL
    assert host.fstab.read_bytes() == _ORIGINAL
    assert host.fstab.with_name("fstab.bak").read_bytes() == _ORIGINAL
    assert os.fsencode(host.target) in swap._active()
    assert host.target.exists()
