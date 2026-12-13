"""Test the NSS source gate without using host NSS, D-Bus or systemd."""

from __future__ import annotations

import ctypes as c
import hashlib
import os
import socket
import struct
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING
from unittest.mock import Mock

import pytest

from lhm.core import singbox_nss_sources as nss
from lhm.core.singbox_nss_sources import _pid1

if TYPE_CHECKING:
    from _ctypes import _CArgObject

FILES = b"passwd: files\ngroup: files\nshadow: files\ngshadow: files\n"
DEBIAN = (
    b"# Debian default\n" + FILES.replace(b": files", b":\tfiles systemd") + b"hosts: files dns\n"
)
VERSION = "257.9-1~deb13u1"
NSS_PATH = "usr/lib/x86_64-linux-gnu/libnss_systemd.so.2"


def loader_cache(*entries: tuple[bytes, bytes]) -> bytes:
    start = nss._CACHE_HEADER.size + nss._CACHE_ENTRY.size * len(entries)
    strings = bytearray()
    table = bytearray()
    for soname, path in entries:
        key = start + len(strings)
        strings.extend(soname + b"\0")
        value = start + len(strings)
        strings.extend(path + b"\0")
        table.extend(nss._CACHE_ENTRY.pack(0x303, key, value, 0, 0))
    return (
        nss._CACHE_HEADER.pack(b"glibc-ld.so.cache", b"1.1", len(entries), len(strings), 2, 0)
        + table
        + strings
    )


class Host:
    def __init__(self, root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.root = root
        self.monkeypatch = monkeypatch
        self.calls: list[str] = []
        self.rows: tuple[tuple[str, int], ...] = (("worker", 61234),)
        monkeypatch.setattr(nss, "_ROOT_UID", os.geteuid())
        monkeypatch.setattr(nss.os, "uname", lambda: SimpleNamespace(machine="x86_64"))
        monkeypatch.setattr(nss, "_pid1", self.pid1)
        monkeypatch.setattr(nss, "_connect", self.connect)
        monkeypatch.setattr(nss, "_dynamic_users", self.query)
        monkeypatch.setattr(nss, "_loader_environment", lambda: None)
        monkeypatch.setattr(nss, "_resident_nss", self.resident)
        monkeypatch.setattr(nss, "_lookup_root", lambda _: None)
        monkeypatch.setattr(nss, "_proc_bytes", lambda *_: b"")
        self.put("etc/nsswitch.conf", DEBIAN)
        self.put("etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n")
        self.put("usr/lib/os-release", b'ID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n')
        self.path("etc/os-release").symlink_to("../usr/lib/os-release")
        self.path("lib").symlink_to("usr/lib")
        packages = (("systemd", VERSION), ("libnss-systemd", VERSION), ("libc6", "2.41-12"))
        self.put(
            "var/lib/dpkg/status",
            "".join(
                f"Package: {package}\nStatus: install ok installed\n"
                f"Architecture: amd64\nVersion: {version}\n\n"
                for package, version in packages
            ).encode(),
        )
        for package, path in (
            ("systemd", "lib/systemd/systemd"),
            ("libnss-systemd:amd64", NSS_PATH),
            ("libc6:amd64", "lib/x86_64-linux-gnu/libc.so.6"),
        ):
            binary = package.encode("ascii")
            self.put(f"usr/{path}" if path.startswith("lib/") else path, binary)
            checksum = hashlib.md5(binary, usedforsecurity=False).hexdigest()
            self.put(f"var/lib/dpkg/info/{package}.md5sums", f"{checksum}  {path}\n".encode())
        self.put(
            "etc/ld.so.cache",
            loader_cache((nss._NSS_SONAME, os.fsencode("/" + NSS_PATH.removeprefix("usr/")))),
        )
        self.sock("run/systemd/private")
        self.sock("run/systemd/userdb/io.systemd.DynamicUser")

    def path(self, path: str) -> Path:
        return self.root / path.lstrip("/")

    def put(self, path: str, value: bytes) -> None:
        target = self.path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(value)

    def sock(self, path: str) -> None:
        target = self.path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            parent = os.open(target.parent, os.O_DIRECTORY)
            try:
                listener.bind(f"/proc/self/fd/{parent}/{target.name}")
            finally:
                os.close(parent)

    def pid1(self, _root: int, binary: nss._Source) -> None:
        assert binary[0] == "/usr/lib/systemd/systemd"
        self.calls.append("pid1")

    def resident(self) -> tuple[int, int]:
        info = self.path(NSS_PATH).stat()
        return info.st_dev, info.st_ino

    @contextmanager
    def connect(
        self, parent: int, name: str, expected: nss._FileID, _deadline: float
    ) -> Iterator[socket.socket]:
        assert nss._endpoint(parent, name) == expected
        self.calls.append(name)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
            yield stream

    def query(self, _stream: socket.socket, _deadline: float) -> tuple[tuple[str, int], ...]:
        self.calls.append("GetDynamicUsers")
        return self.rows

    def inspect(self) -> nss.SourceProof:
        etc = os.open(self.path("/etc"), os.O_DIRECTORY)
        try:
            return nss.inspect_sources(etc, root=self.root)
        finally:
            os.close(etc)


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Host]:
    previous = os.umask(0o022)
    try:
        yield Host(tmp_path, monkeypatch)
    finally:
        os.umask(previous)


@pytest.mark.parametrize(
    "case",
    [
        "normal",
        "deleted",
        "wrong-path",
        "linked",
        "ctime-only",
        "root",
        "ns/mnt",
        "ns/user",
        "normal-wrong-root",
        "stat-error",
        "readlink-error",
        "changed-link",
        "changed-exe",
        "changed-namespace",
        "changed-disk",
    ],
)
def test_pid1_build_and_possible_systemd_upgrade(
    host: Host, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    path = host.path("/usr/lib/systemd/systemd")
    path.write_bytes(b"old systemd")
    path.chmod(0o755)
    with path.open("rb") as running:
        if case == "linked":
            host.path("retained").hardlink_to(path)
        path.unlink()
        path.write_bytes(b"systemd")
        path.chmod(0o755)
        old = os.fstat(running.fileno())
        new = path.stat()
        assert old.st_nlink == int(case == "linked") and old.st_ino != new.st_ino
        root = os.open(host.root, os.O_DIRECTORY)
        try:
            binary = nss._package_file(root, "systemd", "/usr/lib", "systemd/systemd")
            proc = {"/proc/1/root": os.fstat(root)}
            for namespace in ("mnt", "user"):
                marker = host.path(namespace)
                marker.touch()
                proc[f"/proc/1/ns/{namespace}"] = proc[f"/proc/self/ns/{namespace}"] = marker.stat()
            if case in {"root", "ns/mnt", "ns/user"}:
                proc[f"/proc/1/{case}"] = new
            if case == "ctime-only":
                binary = (binary[0], (old.st_dev, old.st_ino, old.st_ctime_ns - 1))
            if case == "normal-wrong-root":
                proc["/proc/1/root"] = new
            first = new if case in {"normal", "normal-wrong-root"} else old
            executables = iter([first, new if case == "changed-exe" else old])
            deleted = binary[0] + " (deleted)"
            links = iter(
                [
                    "/other (deleted)" if case == "wrong-path" else deleted,
                    binary[0] if case == "changed-link" else deleted,
                ]
            )

            def readlink(name: str) -> str:
                assert name == "/proc/1/exe"
                if case == "readlink-error":
                    raise PermissionError
                link = next(links)
                if case == "changed-namespace":
                    proc["/proc/1/ns/mnt"] = new
                return link

            def stat(
                name: str, *, dir_fd: int | None = None, follow_symlinks: bool = True
            ) -> os.stat_result:
                if dir_fd is not None:
                    assert dir_fd == root and name == binary[0][1:] and not follow_symlinks
                    return old if case == "changed-disk" else new
                if name == "/proc/1/exe":
                    if case == "stat-error":
                        raise FileNotFoundError
                    return next(executables)
                return proc[name]

            monkeypatch.setattr(
                nss,
                "os",
                SimpleNamespace(stat=stat, readlink=readlink, fstat=os.fstat, path=os.path),
            )
            if case == "normal":
                _pid1(root, binary)
                return
            with pytest.raises(nss.SourceError) as error:
                _pid1(root, binary)
        finally:
            os.close(root)
    if case != "deleted":
        assert type(error.value) is nss.SourceError
        return
    assert isinstance(error.value, nss.StalePID1Error)
    assert str(error.value) == nss.STALE_PID1_MESSAGE
    message = str(error.value).lower()
    assert "possible" in message and "systemd" in message and "upgrade" in message
    assert "reexec" in message and "reboot" in message


def test_pid1_becoming_stale_during_observation_is_generic(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    check = Mock(side_effect=[None, nss.StalePID1Error()])
    monkeypatch.setattr(nss, "_pid1", check)
    with pytest.raises(nss.SourceError, match="changed during observation") as error:
        host.inspect()
    assert type(error.value) is nss.SourceError
    assert check.call_count == 2


def test_files_only_keeps_its_independent_path(host: Host) -> None:
    host.put("etc/nsswitch.conf", FILES + b"initgroups: files\n")
    host.path("usr/lib/os-release").unlink()
    host.put("run/host/userdb/anything", b"")
    proof = host.inspect()
    assert proof.systemd_version is None and not proof.dynamic_users
    assert host.calls == []


@pytest.mark.parametrize(
    "change",
    [
        b"passwd: systemd files\n",
        b"passwd: files systemd [NOTFOUND=return]\n",
        b"passwd: files systemd ldap\n",
        b"passwd: files [SUCCESS=continue] systemd\n",
        b"passwd: files\x00 systemd\n",
        b"passwd: files \x0bsystemd\n",
        b"passwd: files\npasswd: files systemd\n",
        b"passwd: files\n",
    ],
)
def test_noncanonical_passwd_is_rejected(host: Host, change: bytes) -> None:
    host.put("etc/nsswitch.conf", DEBIAN.replace(b"passwd:\tfiles systemd\n", change))
    with pytest.raises(nss.SourceError):
        host.inspect()
    assert host.calls == []


@pytest.mark.parametrize(
    ("rules", "valid"),
    [
        (b"", True),
        (b"initgroups: files\n", True),
        (b"initgroups: files systemd\n", True),
        (b"initgroups: systemd files\n", False),
        (b"initgroups: files systemd sss\n", False),
        (b"initgroups:\n", False),
        (b"initgroups: files\ninitgroups: files\n", False),
    ],
)
def test_initgroups_requires_exact_files_first(host: Host, rules: bytes, valid: bool) -> None:
    host.put("etc/nsswitch.conf", DEBIAN + rules)
    if valid:
        assert host.inspect().systemd_version == VERSION
    else:
        with pytest.raises(nss.SourceError):
            host.inspect()


def test_debian_static_shadow_subset_and_immutable_dynamic_evidence(host: Host) -> None:
    host.put(
        "etc/nsswitch.conf",
        DEBIAN.replace(b"shadow:\tfiles systemd", b"shadow: files"),
    )
    proof = host.inspect()
    assert proof.systemd_version == VERSION
    assert proof.dynamic_users == (("worker", 61234),)
    assert proof.dynamic_names == {"worker"} and proof.dynamic_ids == {61234}
    assert host.calls == ["pid1", "io.systemd.DynamicUser", "private", "GetDynamicUsers", "pid1"]
    with pytest.raises(FrozenInstanceError):
        setattr(proof, "dynamic_users", ())
    host.rows = ()
    empty = host.inspect()
    assert empty != proof and empty.dynamic_names == set()


def test_bookworm_debian_stable_build_is_supported(host: Host) -> None:
    status = host.path("var/lib/dpkg/status").read_bytes()
    host.put("usr/lib/os-release", b'ID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n')
    status = status.replace(VERSION.encode(), b"252.38-1~deb12u1")
    host.put(
        "var/lib/dpkg/status",
        status.replace(b"2.41-12", b"2.36-9+deb12u10"),
    )
    assert host.inspect().systemd_version == "252.38-1~deb12u1"


def test_held_installed_packages_are_supported(host: Host) -> None:
    status = host.path("var/lib/dpkg/status").read_bytes()
    host.put("var/lib/dpkg/status", status.replace(b"install ok installed", b"hold ok installed"))
    assert host.inspect().systemd_version == VERSION


@pytest.mark.parametrize("state", [b"hold reinstreq installed", b"hold ok half-configured"])
def test_held_packages_with_failed_states_are_unsupported(host: Host, state: bytes) -> None:
    status = host.path("var/lib/dpkg/status").read_bytes()
    host.put("var/lib/dpkg/status", status.replace(b"install ok installed", state, 1))
    with pytest.raises(nss.SourceError, match="unavailable or ambiguous"):
        host.inspect()


def test_cache_accepts_multiple_entries_only_for_the_same_distro_file(host: Host) -> None:
    host.put(
        "etc/ld.so.cache",
        loader_cache(
            (nss._NSS_SONAME, os.fsencode("/" + NSS_PATH)),
            (b"libc.so.6", b"/lib/x86_64-linux-gnu/libc.so.6"),
            (nss._NSS_SONAME, os.fsencode("/" + NSS_PATH.removeprefix("usr/"))),
        ),
    )
    assert "/etc/ld.so.cache" in dict(host.inspect().sources)


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"ld.so-1.7.0" + bytes(64),
        loader_cache((b"libc.so.6", b"/lib/x86_64-linux-gnu/libc.so.6")),
        loader_cache((nss._NSS_SONAME, os.fsencode("/" + NSS_PATH)))[:-1],
        loader_cache(
            (nss._NSS_SONAME, os.fsencode("/" + NSS_PATH)),
            (nss._NSS_SONAME, b"/usr/local/lib/libnss_systemd.so.2"),
        ),
    ],
)
def test_absent_unknown_or_alternate_cache_resolution_refused(host: Host, data: bytes) -> None:
    host.put("etc/ld.so.cache", data)
    with pytest.raises(nss.SourceError, match="loader cache"):
        host.inspect()
    assert "GetDynamicUsers" not in host.calls


def test_preload_file_is_not_ignored(host: Host) -> None:
    host.put("etc/ld.so.preload", b"/some/libnss_systemd.so.2\n")
    with pytest.raises(nss.SourceError, match="system-wide loader preloads"):
        host.inspect()


def test_cache_matching_disk_does_not_override_already_loaded_nss(host: Host) -> None:
    dev, ino = host.resident()
    host.monkeypatch.setattr(nss, "_resident_nss", lambda: (dev, ino + 1))
    with pytest.raises(nss.SourceError, match="glibc loaded a different systemd NSS module"):
        host.inspect()


@pytest.fixture
def cold(host: Host) -> tuple[Host, Mock]:
    host.monkeypatch.setattr(
        nss, "_libc_search_paths", lambda _: ("/lib/x86_64-linux-gnu/", "/usr/lib/")
    )
    lookup = Mock(return_value=None)
    host.monkeypatch.setattr(nss.app_identity, "effective_user", lookup)
    return host, lookup


def test_cold_lookup_uses_a_valid_name_missing_from_files_and_verifies_the_mapping(
    cold: tuple[Host, Mock],
) -> None:
    host, lookup = cold
    host.put("etc/passwd", b"lhm-nss-probe-0:x:200:200::/nonexistent:/bin/false\n")
    host.monkeypatch.setattr(nss, "_resident_nss", Mock(side_effect=[None, host.resident()]))
    lookup.side_effect = lambda _: host.calls.append("NSS lookup")
    assert host.inspect().systemd_version == VERSION
    lookup.assert_called_once_with("lhm-nss-probe-1")
    assert host.calls == [
        "pid1",
        "io.systemd.DynamicUser",
        "private",
        "GetDynamicUsers",
        "NSS lookup",
        "pid1",
    ]


def test_glibc_serinfo_uses_the_trusted_libc_link_map(monkeypatch: pytest.MonkeyPatch) -> None:
    path = b"/lib/x86_64-linux-gnu/\0"
    size = c.sizeof(nss._SearchInfo) + c.sizeof(nss._SearchPath) + len(path)

    def dlinfo(handle: int, request: int, output: _CArgObject | c.Array[c.c_char]) -> int:
        assert handle == 7
        header = c.cast(output, c.POINTER(nss._SearchInfo)).contents
        if request == nss._RTLD_DI_SERINFOSIZE:
            header.count, header.size = 1, size
        else:
            assert request == nss._RTLD_DI_SERINFO
            assert (header.count, header.size) == (1, size)
            assert isinstance(output, c.Array)
            entries = (nss._SearchPath * 1).from_buffer(output, nss._SearchInfo.paths.offset)
            entries[0].name = c.addressof(output) + size - len(path)
            c.memmove(entries[0].name, path, len(path))
        return 0

    @contextmanager
    def no_load(soname: bytes | None) -> Iterator[tuple[SimpleNamespace, int]]:
        assert soname in (b"libc.so.6", None)
        yield SimpleNamespace(dlinfo=dlinfo), 7

    monkeypatch.setattr(nss, "_no_load", no_load)
    monkeypatch.setattr(nss, "_loaded_file", lambda *_: (1, 2))
    assert nss._libc_search_paths((1, 2, 3)) == (os.fsdecode(path[:-1]),)
    with pytest.raises(nss.SourceError, match="trusted Debian glibc"):
        nss._libc_search_paths((1, 9, 3))


@pytest.mark.parametrize("result", ["unmapped", "wrong_inode", "found", "lookup_error"])
def test_cold_lookup_failure_is_closed(cold: tuple[Host, Mock], result: str) -> None:
    host, lookup = cold
    dev, ino = host.resident()
    mapping = {"unmapped": None, "wrong_inode": (dev, ino + 1)}.get(result, (dev, ino))
    host.monkeypatch.setattr(nss, "_resident_nss", Mock(side_effect=[None, mapping]))
    if result == "found":
        lookup.return_value = object()
    elif result == "lookup_error":
        lookup.side_effect = nss.app_identity.IdentityError("NSS error")
    with pytest.raises(nss.SourceError):
        host.inspect()
    lookup.assert_called_once_with("lhm-nss-probe-0")


@pytest.mark.parametrize(
    "override",
    [
        "cache",
        "preload",
        "provider",
        "search_path",
        "capability_path",
        "stale_cache",
        "nscd",
    ],
)
def test_cold_lookup_never_executes_nss_before_policy_checks(
    cold: tuple[Host, Mock], override: str
) -> None:
    host, lookup = cold
    host.monkeypatch.setattr(nss, "_resident_nss", lambda: None)
    if override == "cache":
        host.put("etc/ld.so.cache", loader_cache((nss._NSS_SONAME, b"/custom/libnss_systemd.so.2")))
    elif override == "preload":
        host.put("etc/ld.so.preload", b"/custom/libnss_systemd.so.2\n")
    elif override == "provider":
        host.sock("run/systemd/userdb/foreign")
    elif override == "search_path":
        host.put("usr/lib/libnss_systemd.so.2", b"alternate module")
    elif override == "capability_path":
        host.put("usr/lib/glibc-hwcaps/x86-64-v3/libnss_systemd.so.2", b"alternate module")
    elif override == "stale_cache":
        host.monkeypatch.setattr(
            nss, "_proc_bytes", lambda *_: b"100-200 r--p 00 00:00 1 /etc/ld.so.cache (deleted)\n"
        )
    else:
        host.sock("var/run/nscd/socket")
    with pytest.raises(nss.SourceError):
        host.inspect()
    lookup.assert_not_called()


@pytest.mark.parametrize("endpoint", ["run/nscd/socket", "var/run/nscd/socket", None])
def test_warm_nss_module_does_not_bypass_nscd_rejection(host: Host, endpoint: str | None) -> None:
    assert host.inspect().systemd_version == VERSION
    host.calls.clear()
    if endpoint is not None:
        host.sock(endpoint)
    else:
        host.monkeypatch.setattr(
            nss,
            "_proc_bytes",
            lambda *_: b"100-200 r--s 00 00:00 1 /var/cache/nscd/passwd (deleted)\n",
        )
    with pytest.raises(nss.SourceError, match="nscd"):
        host.inspect()
    assert "GetDynamicUsers" not in host.calls


def test_cache_usr_merge_alias_must_resolve_to_the_same_inode(host: Host) -> None:
    def replace_alias() -> None:
        host.path("lib").unlink()
        host.put(NSS_PATH.removeprefix("usr/"), b"not the packaged inode")

    host.monkeypatch.setattr(nss, "_loader_environment", replace_alias)
    with pytest.raises(nss.SourceError, match="cache resolves a different systemd NSS module"):
        host.inspect()
    assert "GetDynamicUsers" not in host.calls


@pytest.mark.parametrize(
    ("context", "option"),
    [
        ("effective", b"LD_LIBRARY_PATH"),
        ("/proc/self/environ", b"LD_PRELOAD"),
        ("/proc/self/environ", b"LD_AUDIT"),
        ("/proc/1/environ", b"GLIBC_TUNABLES"),
        ("/proc/self/environ", b"SYSTEMD_ONLY_USERDB"),
    ],
)
def test_startup_and_effective_loader_overrides_are_refused(
    monkeypatch: pytest.MonkeyPatch, context: str, option: bytes
) -> None:
    monkeypatch.setattr(nss.os, "environb", {option: b"override"} if context == "effective" else {})
    monkeypatch.setattr(
        nss, "_proc_bytes", lambda path, _: option + b"=override\0" if path == context else b""
    )
    with pytest.raises(nss.SourceError, match="environment overrides"):
        nss._loader_environment()


@pytest.mark.parametrize("loaded", [True, False])
def test_noload_uses_mapped_inode_not_the_link_map_path(
    monkeypatch: pytest.MonkeyPatch, loaded: bool
) -> None:
    link = nss._LinkMap(0x1000, None, 0x2800)

    def dlinfo(_handle: int, request: int, out: _CArgObject) -> int:
        assert request == 2
        c.cast(out, c.POINTER(c.POINTER(nss._LinkMap)))[0] = c.pointer(link)
        return 0

    libc = SimpleNamespace(
        dlopen=Mock(return_value=1 if loaded else None),
        dlinfo=Mock(side_effect=dlinfo),
        dlclose=Mock(return_value=0),
    )
    monkeypatch.setattr(nss.c, "CDLL", lambda name: libc)
    monkeypatch.setattr(
        nss,
        "_proc_bytes",
        lambda path, _: (
            b"1000-2000 r-xp 00000000 08:01 23 /name-can-be-replaced/libnss_systemd.so.2\n"
            b"2000-3000 rw-p 00001000 08:02 24 /other.so (deleted)\n"
        ),
    )
    if loaded:
        assert nss._resident_nss() == (os.makedev(8, 2), 24)
        libc.dlclose.assert_called_once_with(1)
    else:
        assert nss._resident_nss() is None
        libc.dlinfo.assert_not_called()
    libc.dlopen.assert_called_once_with(nss._NSS_SONAME, os.RTLD_NOLOAD | os.RTLD_LAZY)


@pytest.mark.parametrize("unsafe", ["ancestor", "hardlink", "writable"])
def test_untrusted_nss_source_rejected_before_pid1(host: Host, unsafe: str) -> None:
    source = host.path("usr/lib/os-release")
    if unsafe == "ancestor":
        host.path("usr").chmod(0o777)
    elif unsafe == "hardlink":
        host.path("duplicate").hardlink_to(source)
    else:
        source.chmod(0o666)
    with pytest.raises(nss.SourceError):
        host.inspect()
    assert not host.calls


@pytest.mark.parametrize("directory", nss._DROP_INS)
def test_dropin_membership_records_are_refused_everywhere(host: Host, directory: str) -> None:
    host.put(f"{directory}/worker:group.membership", b"")
    with pytest.raises(nss.SourceError, match="memberships present"):
        host.inspect()
    assert host.calls == []


def test_unmerged_lib_checked_independently(host: Host) -> None:
    host.path("lib").unlink()
    host.path("lib").mkdir()
    host.path("usr/lib/systemd").rename(host.path("lib/systemd"))
    host.path("lib/x86_64-linux-gnu").mkdir()
    host.path("usr/lib/x86_64-linux-gnu/libc.so.6").rename(
        host.path("lib/x86_64-linux-gnu/libc.so.6")
    )
    host.put("lib/userdb/another.user", b"")
    with pytest.raises(nss.SourceError, match="/lib/userdb"):
        host.inspect()


@pytest.mark.parametrize("kind", ["symlink", "dangling", "writable", "file"])
def test_untrusted_dropin_paths_do_not_count_as_absent(host: Host, kind: str) -> None:
    path = host.path("etc/userdb")
    if kind in {"symlink", "dangling"}:
        if kind == "symlink":
            host.path("empty").mkdir()
        path.symlink_to(host.path("empty"))
    elif kind == "file":
        path.touch()
    else:
        path.mkdir()
        path.chmod(0o777)
    with pytest.raises(nss.SourceError):
        host.inspect()


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("usr/lib/os-release", b'ID=ubuntu\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n'),
        ("usr/lib/os-release", b'ID=debian\nVERSION_ID="14"\nVERSION_CODENAME=forky\n'),
        ("usr/lib/os-release", b'ID=debian\nVERSION_ID="13"\nVERSION_CODENAME=bookworm\n'),
        ("usr/lib/systemd/systemd", b"replaced binary"),
        ("usr/lib/x86_64-linux-gnu/libnss_systemd.so.2", b"replaced provider"),
    ],
)
def test_unknown_release_or_build_refused(host: Host, path: str, value: bytes) -> None:
    host.put(path, value)
    with pytest.raises(nss.SourceError):
        host.inspect()
    assert host.calls == []


@pytest.mark.parametrize("package_versions", ["mismatch", "backport", "partial", "libc"])
def test_unreviewed_package_versions_refused(host: Host, package_versions: str) -> None:
    status = host.path("var/lib/dpkg/status").read_bytes()
    before, after = {
        "mismatch": (VERSION.encode(), b"257.10-1"),
        "backport": (VERSION.encode(), b"258.1-1~bpo13+1"),
        "partial": (b"install ok installed", b"install ok unpacked"),
        "libc": (b"2.41-12", b"2.42-1"),
    }[package_versions]
    host.put("var/lib/dpkg/status", status.replace(before, after, 1))
    with pytest.raises(nss.SourceError):
        host.inspect()


@pytest.mark.parametrize("kind", ["extra", "wrong", "absent", "symlink", "non_socket"])
def test_dynamic_provider_socket_must_be_the_only_endpoint(host: Host, kind: str) -> None:
    provider = host.path("run/systemd/userdb/io.systemd.DynamicUser")
    unknown = provider.with_name("io.systemd.Multiplexer")
    if kind in {"absent", "symlink", "non_socket"}:
        provider.unlink()
        if kind == "symlink":
            provider.symlink_to("../private")
        elif kind == "non_socket":
            provider.touch()
    elif kind == "wrong":
        provider.rename(unknown)
    else:
        host.sock(str(unknown.relative_to(host.root)))
    with pytest.raises(nss.SourceError):
        host.inspect()
    assert "GetDynamicUsers" not in host.calls


@pytest.mark.parametrize("changed", ["etc/nsswitch.conf", "run/host/userdb/new.membership"])
def test_sources_must_survive_the_manager_observation(host: Host, changed: str) -> None:
    def query(_stream: socket.socket, _deadline: float) -> tuple[tuple[str, int], ...]:
        host.put(changed, FILES)
        return ()

    host.monkeypatch.setattr(nss, "_dynamic_users", query)
    with pytest.raises(nss.SourceError):
        host.inspect()


@pytest.mark.parametrize("credentials", [(1, 0, 0), (2, 0, 0), (1, 1000, 0), (1, 0, 1000)])
def test_the_connected_stream_must_authenticate_as_pid1(
    monkeypatch: pytest.MonkeyPatch, credentials: tuple[int, int, int]
) -> None:
    stream = Mock(spec=socket.socket)
    stream.__enter__ = Mock(return_value=stream)
    stream.__exit__ = Mock(return_value=False)
    stream.getsockopt.return_value = struct.pack("3i", *credentials)
    monkeypatch.setattr(nss.socket, "socket", Mock(return_value=stream))
    monkeypatch.setattr(nss, "_endpoint", lambda *_: (1, 2, 3))
    if credentials == (1, 0, 0):
        with nss._connect(7, "private", (1, 2, 3), nss.monotonic() + 3) as connected:
            assert connected is stream
    else:
        with pytest.raises(nss.SourceError, match="not served by root PID 1"):
            with nss._connect(7, "private", (1, 2, 3), nss.monotonic() + 3):
                pytest.fail("untrusted connection")
    stream.connect.assert_called_once_with("/proc/self/fd/7/private")
    assert 0 < stream.settimeout.call_args.args[0] <= 3


type _BusCallback = Callable[[int, int | None, int | None], int]


class Bus:
    def __init__(self, rows: list[tuple[int, bytes]], signature: bytes = b"a(us)") -> None:
        self.rows = iter(rows)
        self.current = (0, b"")
        self.signature = signature
        self.fd = -1
        self.callback: _BusCallback | None = None
        self.sd_bus_process = Mock(side_effect=self.process)
        self.sd_bus_wait = Mock()
        self.sd_bus_close_unref = Mock(side_effect=self.close_unref)
        for method in (
            "new",
            "set_fd",
            "start",
            "message_new_method_call",
            "call_async",
            "message_ref",
            "message_enter_container",
            "message_exit_container",
            "message_at_end",
            "message_has_signature",
            "message_read_basic",
            "message_unref",
        ):
            setattr(self, f"sd_bus_{method}", Mock(side_effect=getattr(self, method, None)))

    def new(self, bus: _CArgObject) -> int:
        c.cast(bus, c.POINTER(c.c_void_p))[0] = 1
        return 0

    def set_fd(self, _bus: object, fd: int, outgoing: int) -> int:
        assert fd == outgoing
        self.fd = fd
        return 0

    def start(self, _bus: object) -> int:
        return 0

    def message_new_method_call(
        self,
        _bus: object,
        request: _CArgObject,
        dest: bytes,
        path: bytes,
        iface: bytes,
        member: bytes,
    ) -> int:
        assert dest == b"org.freedesktop.systemd1"
        assert path == b"/org/freedesktop/systemd1"
        assert iface == b"org.freedesktop.systemd1.Manager" and member == b"GetDynamicUsers"
        c.cast(request, c.POINTER(c.c_void_p))[0] = 2
        return 0

    def call_async(
        self,
        _bus: object,
        _slot: None,
        _msg: object,
        callback: _BusCallback,
        _userdata: None,
        timeout: int,
    ) -> int:
        assert 0 < timeout <= 3_000_000
        self.callback = callback
        return 1

    def process(self, _bus: object, _message: None) -> int:
        assert self.callback is not None
        return self.callback(3, None, None)

    def message_ref(self, message: int) -> int:
        return message

    def message_has_signature(self, _reply: object, signature: bytes) -> int:
        return int(signature == self.signature)

    def message_enter_container(self, _reply: object, kind: bytes, contents: bytes) -> int:
        if kind == b"a":
            assert contents == b"(us)"
            return 1
        assert (kind, contents) == (b"r", b"us")
        row = next(self.rows, None)
        if row is None:
            return 0
        self.current = row
        return 1

    def message_read_basic(self, _reply: object, kind: bytes, field: _CArgObject) -> int:
        if kind == b"u":
            c.cast(field, c.POINTER(c.c_uint32))[0] = self.current[0]
        else:
            assert kind == b"s"
            c.cast(field, c.POINTER(c.c_char_p))[0] = self.current[1]
        return 1

    def message_exit_container(self, _reply: object) -> int:
        return 1

    def message_at_end(self, _reply: object, complete: int) -> int:
        return complete

    def close_unref(self, _bus: object) -> None:
        os.close(self.fd)


@pytest.mark.parametrize(
    ("rows", "signature", "valid"),
    [
        ([(61235, b"z"), (61234, b"a")], b"a(us)", (("a", 61234), ("z", 61235))),
        ([], b"a(us)", ()),
        ([], b"a(su)", None),
        ([(61234, b"a"), (61234, b"b")], b"a(us)", None),
        ([(61234, b"a"), (61235, b"a")], b"a(us)", None),
        ([(61234, b":bad")], b"a(us)", None),
        ([(2**32 - 1, b"a")], b"a(us)", None),
    ],
)
def test_manager_reply_parsing(
    monkeypatch: pytest.MonkeyPatch,
    rows: list[tuple[int, bytes]],
    signature: bytes,
    valid: tuple[tuple[str, int], ...] | None,
) -> None:
    lib = Bus(rows, signature)
    monkeypatch.setattr(nss.app_start, "_library", lambda: lib)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        if valid is None:
            with pytest.raises(nss.SourceError):
                nss._dynamic_users(stream, nss.monotonic() + 3)
        else:
            assert nss._dynamic_users(stream, nss.monotonic() + 3) == valid
    lib.sd_bus_close_unref.assert_called_once()


def test_manager_authentication_and_reply_share_a_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    lib = Bus([])
    now = [1.0]

    def wait(_bus: object, timeout: int) -> int:
        assert timeout == 3_000_000
        now[0] = 4.0
        return 0

    lib.sd_bus_wait.side_effect = wait
    lib.sd_bus_process.side_effect = None
    lib.sd_bus_process.return_value = 0
    monkeypatch.setattr(nss, "monotonic", lambda: now[0])
    monkeypatch.setattr(nss.app_start, "_library", lambda: lib)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        with pytest.raises(nss.SourceError, match="timed out"):
            nss._dynamic_users(stream, 4.0)
    lib.sd_bus_close_unref.assert_called_once()
