import hashlib
import os
from collections.abc import Iterator
from contextlib import contextmanager
from io import FileIO
from pathlib import Path
from typing import Literal

import pytest

from lhm.core import singbox_unit_disk as disk

_ETC = "/etc/systemd/system"
_RUN = "/run/systemd/generator.early"
_VENDOR = "/usr/lib/systemd/system"
_OWNED = f"{_ETC}/sing-box.service"


@pytest.fixture(autouse=True)
def fixture_owner(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(disk, "_ROOT_UID", os.getuid())
    previous = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(previous)


def _put(root: Path, path: str, data: str) -> Path:
    dest = root / path.removeprefix("/")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data.encode())
    return dest


def _link(root: Path, path: str, target: str) -> Path:
    dest = root / path.removeprefix("/")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.symlink_to(target)
    return dest


def _inspect(
    root: Path, *, paths: tuple[str, ...] = (_RUN, _ETC, _VENDOR), user: str = "singbox"
) -> disk.DiskInventory:
    return disk.inspect_disk(root, paths, user, 987, 986)


def test_expired_disk_scan_never_opens_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    open_path = os.open

    def opened(
        path: str | bytes | Path, flags: int, mode: int = 0o777, *, dir_fd: int | None = None
    ) -> int:
        assert path != tmp_path, "started a disk scan after the deadline"
        return open_path(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(disk, "monotonic", lambda: 10.0, raising=False)
    monkeypatch.setattr(disk.os, "open", opened)
    with pytest.raises(disk.DiskInspectionError, match="deadline"):
        disk.inspect_disk(tmp_path, (_ETC,), "singbox", 987, 986, deadline=10.0)


def test_deadline_expiring_during_file_read_stops_before_next_unit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("a.service", "b.service"):
        _put(tmp_path, f"{_ETC}/{name}", "[Service]\nUser=daemon\n")
    now = 0.0
    opens = 0
    fdopen = os.fdopen

    @contextmanager
    def timed_read(fd: int, mode: Literal["rb"], *, buffering: Literal[0]) -> Iterator[FileIO]:
        nonlocal opens
        opens += 1
        assert opens == 1
        with fdopen(fd, mode, buffering=buffering) as stream:
            read_bytes = stream.read

            def read(size: int) -> bytes | None:
                nonlocal now
                assert now == 0, "continued reading after the deadline"
                data = read_bytes(size)
                now = 10.0
                return data

            monkeypatch.setattr(stream, "read", read)
            yield stream

    monkeypatch.setattr(disk, "monotonic", lambda: now, raising=False)
    monkeypatch.setattr(disk.os, "fdopen", timed_read)
    with pytest.raises(disk.DiskInspectionError, match=r"a\.service: .*deadline"):
        disk.inspect_disk(tmp_path, (_ETC,), "singbox", 987, 986, deadline=10.0)
    assert opens == 1


def test_deadline_expiring_during_directory_read_stops_iteration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("a.service", "b.service"):
        _put(tmp_path, f"{_ETC}/{name}", "[Service]\nUser=daemon\n")
    now = 0.0
    scandir = os.scandir

    @contextmanager
    def timed_scan(fd: int) -> Iterator[Iterator[os.DirEntry[str]]]:
        def timed_entries(entries: Iterator[os.DirEntry[str]]) -> Iterator[os.DirEntry[str]]:
            nonlocal now
            for entry in entries:
                assert now == 0, "continued enumerating after the deadline"
                now = 10.0
                yield entry

        with scandir(fd) as entries:
            yield timed_entries(entries)

    monkeypatch.setattr(disk, "monotonic", lambda: now)
    monkeypatch.setattr(disk.os, "scandir", timed_scan)
    with pytest.raises(disk.DiskInspectionError, match="deadline"):
        disk.inspect_disk(tmp_path, (_ETC,), "singbox", 987, 986, deadline=10.0)


def test_inventory_hashes_all_priorities_and_preserved_mtime(tmp_path: Path) -> None:
    _put(tmp_path, f"{_ETC}/demo.service", "[Service]\nUser=daemon\n")
    path = f"{_VENDOR}/demo.service"
    vendor = _put(tmp_path, path, "[Service]\nUser=nobody\n")
    first = _inspect(tmp_path)
    assert first == _inspect(tmp_path)
    assert first.unit_paths == (_RUN, _ETC, _VENDOR)
    assert [(entry.path, entry.kind) for entry in first.entries] == [
        (_RUN, "missing"),
        (_ETC, "directory"),
        (f"{_ETC}/demo.service", "file"),
        (_VENDOR, "directory"),
        (f"{_VENDOR}/demo.service", "file"),
    ]
    assert first.digest != _inspect(tmp_path, paths=(_VENDOR, _ETC, _RUN)).digest

    original = vendor.stat()
    vendor.write_text("[Service]\nUser=backup\n")
    os.utime(vendor, ns=(original.st_atime_ns, original.st_mtime_ns))
    assert vendor.stat().st_mtime_ns == original.st_mtime_ns
    assert vendor.stat().st_size == original.st_size
    assert first.digest != _inspect(tmp_path).digest

    vendor.write_text("[Service]\nUser=singbox\n")
    os.utime(vendor, ns=(original.st_atime_ns, original.st_mtime_ns))
    with pytest.raises(disk.DiskInspectionError) as error:
        _inspect(tmp_path)
    assert (error.value.kind, error.value.path) == (disk.DiskFailure.CONFLICT, path)


def test_new_global_dropin_changes_evidence_and_checks_identity(tmp_path: Path) -> None:
    _put(tmp_path, f"{_ETC}/demo.service", "[Service]\nUser=daemon\n")
    first = _inspect(tmp_path)
    directory = tmp_path / _ETC[1:]
    stamp = directory.stat()
    path = f"{_ETC}/service.d/10-account.conf"
    _put(tmp_path, path, "[Service]\nGroup=daemon\n")
    os.utime(directory, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    assert first.digest != _inspect(tmp_path).digest
    _put(tmp_path, path, "[Service]\nGroup=singbox\n")
    with pytest.raises(disk.DiskInspectionError, match="Group claims") as error:
        _inspect(tmp_path)
    assert error.value.path == path


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("worker.service", "[Service]\nUser=987\n"),
        ("worker.socket", "[Socket]\nSocketUser=987\n"),
        ("worker.socket", "[Socket]\nSocketGroup=986\n"),
        ("worker.mount", "[Mount]\nGroup=singbox\n"),
        ("worker.swap", "[Swap]\nSupplementaryGroups=daemon 986\n"),
        ("worker.service", "[Service]\nUser=singbox\nUser=daemon\n"),
        ("worker.service", "[Service]\nSupplementaryGroups=daemon \\\n# ignored\n  singbox\n"),
        ("worker@.service.d/02-owner.conf", "[Service]\nGroup=singbox\n"),
        ("worker-.service.d/02-owner.conf", "[Service]\nGroup=singbox\n"),
    ],
)
def test_literal_candidates_are_checked_independently(
    tmp_path: Path, name: str, content: str
) -> None:
    _put(tmp_path, f"{_RUN}/{name}", content)
    with pytest.raises(disk.DiskInspectionError) as error:
        _inspect(tmp_path)
    assert (error.value.kind, error.value.path) == (disk.DiskFailure.CONFLICT, f"{_RUN}/{name}")


@pytest.mark.parametrize(
    "directive",
    [
        "User=%i",
        'User="daemon"',
        "User=0987",
        "Group=+986",
        "SupplementaryGroups=daemon\u00a0singbox",
        "Group=\\x73ingbox",
        "DynamicUser=maybe",
        "Description=fake\\  \nUser=singbox",
        "Description=fake\\\n\nUser=singbox",
    ],
)
def test_uncertain_syntax_fails_closed(tmp_path: Path, directive: str) -> None:
    _put(tmp_path, f"{_ETC}/worker.service", f"[Service]\n{directive}\n")
    with pytest.raises(disk.DiskInspectionError) as error:
        _inspect(tmp_path)
    assert error.value.kind == disk.DiskFailure.UNSUPPORTED


def test_symlinked_load_path_fragment_and_dropin(tmp_path: Path) -> None:
    _link(tmp_path, "/lib", "usr/lib")
    _put(tmp_path, "/opt/units/worker", "[Service]\nUser=daemon\n")
    _link(tmp_path, f"{_VENDOR}/worker.service", "/opt/units/worker")
    _put(tmp_path, "/opt/dropins/20-local.conf", "[Service]\nGroup=daemon\n")
    _link(tmp_path, f"{_VENDOR}/worker.service.d", "/opt/dropins")
    paths = ("/lib/systemd/system",)
    result = _inspect(tmp_path, paths=paths)
    fragment = result.entries[1]
    assert fragment.resolved == "/opt/units/worker"
    assert fragment.links == (
        ("/lib", "usr/lib"),
        (f"{_VENDOR}/worker.service", "/opt/units/worker"),
    )
    assert result.entries[-1].resolved == "/opt/dropins/20-local.conf"
    _put(tmp_path, "/opt/dropins/20-local.conf", "[Service]\nGroup=singbox\n")
    with pytest.raises(disk.DiskInspectionError, match="Group claims"):
        _inspect(tmp_path, paths=paths)


def test_mask_and_dangling_alias_do_not_hide_other_priorities(tmp_path: Path) -> None:
    _link(tmp_path, f"{_ETC}/worker.service", "/dev/null")
    _link(tmp_path, f"{_ETC}/alias.service", "missing.service")
    _put(tmp_path, f"{_ETC}/empty.service", "")
    evidence = _inspect(tmp_path)
    assert [(entry.path, entry.kind) for entry in evidence.entries if entry.links] == [
        (f"{_ETC}/alias.service", "dangling"),
        (f"{_ETC}/worker.service", "dangling"),
    ]
    empty = next(entry for entry in evidence.entries if entry.path.endswith("empty.service"))
    assert empty.kind == "mask"
    _put(tmp_path, f"{_VENDOR}/worker.service", "[Service]\nDynamicUser=yes\nUser=singbox\n")
    with pytest.raises(disk.DiskInspectionError, match="User claims"):
        _inspect(tmp_path)


@pytest.mark.parametrize(
    ("name", "dynamic_scope", "candidate"),
    [
        ("singbox.service", None, "singbox"),
        ("singbox@.service", None, "singbox"),
        ("singbox@db.service", "singbox@.service.d", "singbox"),
        ("singbox-agent.service", "singbox-.service.d", "singbox-agent"),
        ("singbox-@.service", None, "singbox-agent"),
        ("singbox.service", "service.d", "singbox"),
    ],
)
def test_implicit_dynamic_candidate(
    tmp_path: Path, name: str, dynamic_scope: str | None, candidate: str
) -> None:
    path = f"{_VENDOR}/{name}"
    if dynamic_scope:
        _put(tmp_path, path, "[Service]\nExecStart=/bin/true\n")
        path = f"{_RUN}/{dynamic_scope}/00-runtime.conf"
    _put(tmp_path, path, "[Service]\nDynamicUser=yes\n")
    with pytest.raises(disk.DiskInspectionError, match="DynamicUser may derive") as error:
        _inspect(tmp_path, user=candidate)
    assert error.value.path == path


def test_alias_chain_with_dangling_template_target_and_prefix_dropin(tmp_path: Path) -> None:
    _put(tmp_path, f"{_VENDOR}/real-worker@.service", "[Service]\nExecStart=/bin/true\n")
    _link(tmp_path, f"{_ETC}/singbox@.service", "intermediate@.service")
    _link(tmp_path, f"{_ETC}/intermediate@.service", "real-worker@.service")
    assert _inspect(tmp_path)
    _put(tmp_path, f"{_RUN}/real-.service.d/02-runtime.conf", "[Service]\nDynamicUser=on\n")
    with pytest.raises(disk.DiskInspectionError, match="DynamicUser may derive"):
        _inspect(tmp_path)


def test_owned_exemption_requires_exact_digest_and_does_not_cover_alias(tmp_path: Path) -> None:
    owned = _put(tmp_path, _OWNED, "[Service]\nUser=singbox\nGroup=singbox\n")
    digest = hashlib.sha256(owned.read_bytes()).hexdigest()
    assert disk.inspect_disk(tmp_path, (_ETC,), "singbox", 987, 986, owned_fragment_sha256=digest)
    with pytest.raises(disk.DiskInspectionError, match="User claims"):
        disk.inspect_disk(tmp_path, (_ETC,), "singbox", 987, 986, owned_fragment_sha256="0" * 64)
    _link(tmp_path, f"{_ETC}/alias.service", "sing-box.service")
    with pytest.raises(disk.DiskInspectionError, match="User claims") as error:
        disk.inspect_disk(tmp_path, (_ETC,), "singbox", 987, 986, owned_fragment_sha256=digest)
    assert error.value.path == f"{_ETC}/alias.service"


@pytest.mark.parametrize("kind", ["directory", "file", "hardlink", "escape", "fifo"])
def test_rejects_untrusted_tree(tmp_path: Path, kind: str) -> None:
    service = f"{_ETC}/worker.service"
    if kind == "escape":
        _link(tmp_path, service, "../../../../somewhere/worker.service")
    else:
        unit = _put(tmp_path, service, "[Service]\nUser=daemon\n")
        if kind == "file":
            unit.chmod(0o662)
        elif kind == "directory":
            unit.parent.chmod(0o775)
        elif kind == "hardlink":
            (tmp_path / "hardlink").hardlink_to(unit)
        elif kind == "fifo":
            unit.unlink()
            os.mkfifo(unit)
    with pytest.raises(disk.DiskInspectionError) as error:
        _inspect(tmp_path)
    assert error.value.kind == disk.DiskFailure.UNTRUSTED


@pytest.mark.parametrize(
    ("setting", "value"),
    [("_MAX_ENTRIES", 1), ("_MAX_FILE", 32), ("_MAX_BYTES", 50), ("_MAX_METADATA", 50)],
)
def test_entry_and_content_bounds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, setting: str, value: int
) -> None:
    for name in ("one", "two"):
        _put(tmp_path, f"{_ETC}/{name}.service", "[Service]\nDescription=out of bounds\n")
    monkeypatch.setattr(disk, setting, value)
    with pytest.raises(disk.DiskInspectionError) as error:
        _inspect(tmp_path)
    assert error.value.kind == disk.DiskFailure.LIMIT


def test_path_and_link_bounds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(disk, "_MAX_PATHS", 2)
    with pytest.raises(disk.DiskInspectionError) as error:
        _inspect(tmp_path)
    assert error.value.kind == disk.DiskFailure.LIMIT

    _link(tmp_path, f"{_ETC}/loop.service", "loop.service")
    with pytest.raises(disk.DiskInspectionError, match="too many symlinks") as error:
        _inspect(tmp_path, paths=(_ETC,))
    assert error.value.kind == disk.DiskFailure.LIMIT


_DEBIAN_USER = """\
[Unit]
Description=User Manager for UID %i
Documentation=man:user@.service(5)
BindsTo=user-runtime-dir@%i.service
After=systemd-logind.service user-runtime-dir@%i.service dbus.service systemd-oomd.service
IgnoreOnIsolate=yes

[Service]
User=%i
PAMName=systemd-user
Type=notify-reload
ExecStart=/usr/lib/systemd/systemd --user
Slice=user-%i.slice
"""
_DEBIAN_RUNTIME = """\
[Unit]
Description=User Runtime Directory /run/user/%i
After=systemd-logind.service dbus.service

[Service]
ExecStart=/usr/lib/systemd/systemd-user-runtime-dir start %i
ExecStop=/usr/lib/systemd/systemd-user-runtime-dir stop %i
Type=oneshot
RemainAfterExit=yes
"""


@pytest.fixture
def debian(tmp_path: Path) -> Path:
    _link(tmp_path, "/lib", "usr/lib")
    _put(tmp_path, f"{_VENDOR}/user@.service", _DEBIAN_USER)
    _put(tmp_path, f"{_VENDOR}/user-runtime-dir@.service", _DEBIAN_RUNTIME)
    return tmp_path


def test_debian_generic_user_template_and_merged_usr_budgets(
    debian: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = ("/lib/systemd/system", _VENDOR)
    monkeypatch.setattr(disk, "_MAX_ENTRIES", 2)
    monkeypatch.setattr(disk, "_MAX_BYTES", len(_DEBIAN_USER) + len(_DEBIAN_RUNTIME))
    cold = _inspect(debian, paths=paths)
    assert cold.configured_instances == ()
    assert cold.unit_paths == paths
    assert [entry.path for entry in cold.entries if entry.path.endswith("/user@.service")] == [
        f"{path}/user@.service" for path in paths
    ]
    warm = disk.inspect_disk(debian, paths, "singbox", 987, 986, loaded_units={"user@1000.service"})
    assert warm.configured_instances == ("user-runtime-dir@1000.service", "user@1000.service")
    assert warm.digest == cold.digest


@pytest.mark.parametrize(
    "configuration",
    ["loaded", "fragment", "dropin", "wants", "requires-alias", "directive", "transitive"],
)
def test_debian_template_collision_from_concrete_configuration(
    debian: Path, configuration: str
) -> None:
    loaded = set()
    if configuration == "loaded":
        loaded.add("user@987.service")
    elif configuration == "fragment":
        _link(debian, f"{_ETC}/user@987.service", "/lib/systemd/system/user@.service")
    elif configuration == "dropin":
        _put(debian, f"{_ETC}/user@987.service.d/10-local.conf", "[Service]\nType=notify\n")
    elif configuration == "wants":
        _link(
            debian,
            f"{_ETC}/multi-user.target.wants/user@987.service",
            "/lib/systemd/system/user@.service",
        )
    elif configuration == "requires-alias":
        _link(debian, f"{_ETC}/manager@.service", "/lib/systemd/system/user@.service")
        _link(
            debian,
            f"{_RUN}/multi-user.target.requires/manager@987.service",
            f"{_ETC}/manager@.service",
        )
    elif configuration == "directive":
        _put(debian, f"{_RUN}/custom.target.d/20-user.conf", "[Unit]\nUpholds=user@987.service\n")
    elif configuration == "transitive":
        _put(debian, f"{_ETC}/bootstrap@.service", "[Unit]\nWants=user@%i.service\n")
        _put(debian, f"{_RUN}/timed.timer", "[Timer]\nUnit=bootstrap@987.service\n")
    with pytest.raises(disk.DiskInspectionError, match="User claims") as error:
        disk.inspect_disk(debian, (_RUN, _ETC, _VENDOR), "singbox", 987, 986, loaded_units=loaded)
    assert error.value.kind == disk.DiskFailure.CONFLICT


def test_template_dependency_link_propagates_source_instance(debian: Path) -> None:
    _put(debian, f"{_ETC}/bootstrap@.service", "[Service]\nExecStart=/bin/true\n")
    _link(
        debian,
        f"{_ETC}/bootstrap@.service.wants/user@.service",
        f"{_VENDOR}/user@.service",
    )
    assert _inspect(debian).configured_instances == ()
    _put(debian, f"{_RUN}/boot.target", "[Unit]\nWants=bootstrap@singbox.service\n")
    with pytest.raises(disk.DiskInspectionError, match="User claims"):
        _inspect(debian)


@pytest.mark.parametrize("instance", ["0987", r"si\x6egbox"])
def test_debian_template_does_not_waive_uncertain_expansion(debian: Path, instance: str) -> None:
    with pytest.raises(disk.DiskInspectionError, match="non-literal") as error:
        disk.inspect_disk(
            debian, (_VENDOR,), "singbox", 987, 986, loaded_units={f"user@{instance}.service"}
        )
    assert error.value.kind == disk.DiskFailure.UNSUPPORTED


def test_uninstantiated_template_still_checks_literal_identity(debian: Path) -> None:
    _put(debian, f"{_VENDOR}/user@.service.d/account.conf", "[Service]\nGroup=singbox\n")
    with pytest.raises(disk.DiskInspectionError, match="Group claims"):
        _inspect(debian)


def test_additional_at_is_part_of_concrete_instance(tmp_path: Path) -> None:
    _put(tmp_path, f"{_VENDOR}/launch@.service", "[Service]\nUser=daemon\n")
    result = disk.inspect_disk(
        tmp_path, (_VENDOR,), "singbox", 987, 986, loaded_units={"launch@edge@.service"}
    )
    assert result.configured_instances == ("launch@edge@.service",)


@pytest.mark.parametrize("unit_type", ["timer", "path", "socket"])
def test_configured_instance_default_activation_is_checked(debian: Path, unit_type: str) -> None:
    _put(debian, f"{_VENDOR}/user@.{unit_type}", "[Unit]\nDescription=Trigger user service\n")
    assert _inspect(debian).configured_instances == ()
    _link(
        debian,
        f"{_ETC}/multi-user.target.wants/user@987.{unit_type}",
        f"{_VENDOR}/user@.{unit_type}",
    )
    with pytest.raises(disk.DiskInspectionError, match="User claims"):
        _inspect(debian)
