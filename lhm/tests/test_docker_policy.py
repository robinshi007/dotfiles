import ctypes
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Literal

import pytest

from lhm.modules import docker_policy as policy
from lhm.modules.exposure import DockerPort, Inventory


def _rule(**changes: object) -> dict[str, object]:
    return {
        "ingress_iface": "eth0",
        "published_ip": "192.0.2.10",
        "published_port": 8443,
        "proto": "tcp",
        "source_cidrs": ["198.51.100.0/24"],
        **changes,
    }


def _payload(*rules: dict[str, object], version: object = 1) -> bytes:
    return json.dumps({"version": version, "rules": rules}).encode()


def _publication(
    ip: str = "192.0.2.10", port: int = 8443, proto: Literal["tcp", "udp"] = "tcp"
) -> DockerPort:
    return {
        "container_port": 443,
        "proto": proto,
        "kind": "published",
        "host": {
            "address": ip,
            "port": port,
            "proto": proto,
            "family": "ipv6" if ":" in ip else "ipv4",
            "scope": "wildcard" if ip in ("*", "0.0.0.0", "::", "[::]") else "non_loopback",
        },
    }


def _inventory() -> Inventory:
    return {
        "listeners_status": "unknown",
        "listeners": [],
        "caddy": {},
        "internet_reachability": "unknown",
        "docker": {
            "status": "observed",
            "firewall_backend": "iptables",
            "routing": "nat_only",
            "containers": [{"name": None, "networking": "bridge", "ports": [_publication()]}],
        },
        "firewall": {
            "docker_user": {"ipv4": "observed", "ipv6": "absent"},
            "docker_user_forward_hook": {"ipv4": "observed"},
            "nft_docker_bridges": {"ipv4": "absent", "ipv6": "absent"},
        },
        "local_interfaces": {"status": "observed", "addresses": {"eth0": ["192.0.2.10"]}},
    }


@pytest.mark.parametrize(
    "data",
    [
        b'{"version":1,"version":1,"rules":[]}',
        b'{"version":1,"rules":[{"proto":"tcp","pr\\u006fto":"udp"}]}',
        b'{"version":1,"rules":[],"command":"ignored"}',
        b'{"version":1}',
        b'{"version":1,"rules":NaN}',
        b"\xff",
        b" " * 65_537,
        b"[" * 2000 + b"]" * 2000,
    ],
)
def test_rejects_invalid_document(data: bytes) -> None:
    with pytest.raises(policy.PolicyError):
        policy.parse_policy(data)


@pytest.mark.parametrize("version", [True, "1", 1.0, 2])
def test_version_is_exact_integer_one(version: object) -> None:
    with pytest.raises(policy.PolicyError, match="version 1"):
        policy.parse_policy(_payload(_rule(), version=version))


@pytest.mark.parametrize(
    "changes",
    [
        {"published_port": True},
        {"published_port": 1.0},
        {"published_port": "8443"},
        {"published_port": 65536},
        {"published_port": 0},
        {"published_ip": "*"},
        {"published_ip": "0.0.0.0"},
        {"published_ip": "::"},
        {"published_ip": "::ffff:192.0.2.10"},
        {"published_ip": "224.0.0.1"},
        {"published_ip": "127.0.0.1"},
        {"published_ip": "fe80::1%eth0"},
        {"published_ip": "example.org"},
        {"ingress_iface": "-eth0"},
        {"ingress_iface": "eth0;echo"},
        {"ingress_iface": "eth0\n"},
        {"ingress_iface": "a" * 16},
        {"proto": "sctp"},
        {"source_cidrs": []},
        {"source_cidrs": ["2001:db8::/32"]},
        {"source_cidrs": ["198.51.100.2/24"]},
        {"source_cidrs": ["198.51.100.0/255.255.255.0"]},
        {"source_cidrs": ["0.0.0.0/0"]},
        {"source_cidrs": ["0.0.0.0/1", "128.0.0.0/1"]},
        {"source_cidrs": ["198.51.100.0/24", "198.51.100.0/24"]},
        {"source_cidrs": ["198.51.100.0/24"] * 33},
        {"action": "accept"},
    ],
)
def test_rejects_unsafe_or_invalid_rules(changes: dict[str, object]) -> None:
    with pytest.raises(policy.PolicyError):
        policy.parse_policy(_payload(_rule(**changes)))


def test_rejects_duplicate_canonical_selector_and_rule_limit() -> None:
    first = _rule(published_ip="2001:DB8:0::10", source_cidrs=["2001:db8:1::/48"])
    second = _rule(published_ip="2001:db8::10", source_cidrs=["2001:db8:2::/48"])
    with pytest.raises(policy.PolicyError, match="duplicate ingress rule"):
        policy.parse_policy(_payload(first, second))
    with pytest.raises(policy.PolicyError, match="bounded rules"):
        policy.parse_policy(_payload(*(_rule(published_port=p) for p in range(1, 66))))


@pytest.fixture
def trusted_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(policy, "_filesystem_type", lambda _fd: 0xEF53)
    root = tmp_path.resolve()
    ancestors = {(info.st_dev, info.st_ino) for info in (p.stat() for p in root.parents)}
    trusted = policy._trusted
    # Override trust only above the scratch root, not for the root or any child.
    monkeypatch.setattr(
        policy, "_trusted", lambda info: (info.st_dev, info.st_ino) in ancestors or trusted(info)
    )

    def reopen(fd: int, _flags: int) -> int:
        pinned = os.fstat(fd)
        for path in root.rglob("*"):
            if os.path.samestat(pinned, path.lstat()):
                return os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        pytest.fail("fixture could not reopen the pinned scratch inode")

    monkeypatch.setattr(policy, "_reopen_pinned", reopen)
    return root


@pytest.mark.parametrize(
    ("ports", "count", "diagnostic"),
    [
        ([_publication()], 1, "bridge_publication_unverified"),
        ([_publication(port=443)], 0, "no_exact_publication"),
        ([_publication("0.0.0.0")], 0, "wildcard_publication"),
        ([_publication(), _publication()], 2, "ambiguous_publication"),
    ],
)
def test_offline_claims_never_prove_prerequisites(
    trusted_dir: Path, ports: list[DockerPort], count: int, diagnostic: str
) -> None:
    report = _inventory()
    report["docker"]["containers"] = [
        {"name": str(i), "networking": "bridge", "ports": [port]} for i, port in enumerate(ports)
    ]
    path = trusted_dir / "report.json"
    path.write_text(json.dumps(report))
    path.chmod(0o600)
    preview = policy.plan(policy.parse_policy(_payload(_rule())), policy.load_exposure(path))
    assert preview["status"] == "blocked"
    assert preview["enforcement_verified"] is False
    assert preview["internet_reachability"] == "unknown"
    [rule] = preview["rules"]
    assert rule["matched_publications"] == count
    assert {
        diagnostic,
        "docker_inventory_unverified",
        "local_interface_ip_unverified",
        "nat_only_routing_unverified",
        "forward_hook_unverified",
        "firewall_backend_unverified",
    } <= set(rule["blockers"])


@pytest.mark.parametrize("status", ["absent", "missing"])
def test_offline_unavailable_docker_requires_empty_containers(
    trusted_dir: Path, status: Literal["absent", "missing"]
) -> None:
    report = _inventory()
    report["docker"]["status"] = status
    path = trusted_dir / "snapshot.json"
    path.touch(mode=0o600)
    path.write_text(json.dumps(report))
    with pytest.raises(policy.PolicyError):
        policy.load_exposure(path)
    report["docker"]["containers"] = []
    path.write_text(json.dumps(report))
    assert not policy.load_exposure(path)["docker"]["containers"]


def test_offline_partial_inventory(trusted_dir: Path) -> None:
    report = _inventory()
    report["docker"]["containers"][0]["networking"] = "unknown"
    path = trusted_dir / "snapshot.json"
    path.touch(mode=0o600)
    path.write_text(json.dumps(report))
    with pytest.raises(policy.PolicyError):
        policy.load_exposure(path)
    for status in ("unknown", "permission_denied"):
        report["docker"]["status"] = status
        path.write_text(json.dumps(report))
        snapshot = policy.load_exposure(path)
        assert snapshot["docker"]["status"] == "unknown"
        assert snapshot["docker"]["containers"][0]["ports"] == [_publication()]


def test_offline_binding_identity(trusted_dir: Path) -> None:
    report = _inventory()
    container = report["docker"]["containers"][0]
    path = trusted_dir / "snapshot.json"
    path.touch(mode=0o600)
    exposed = DockerPort(container_port=443, proto="tcp", kind="exposed_only", host=None)
    v6 = _publication("2001:db8::1")
    other_target = _publication("2001:db8::1")
    other_target["container_port"] = 444
    for ports in (
        [exposed, v6],
        [v6, exposed],
        [v6, _publication("[2001:0DB8:0:0:0:0:0:1]")],
        [v6, other_target],
    ):
        container["ports"] = ports
        path.write_text(json.dumps(report))
        with pytest.raises(policy.PolicyError):
            policy.load_exposure(path)
    container["ports"] = [
        v6,
        _publication("2001:db8::2"),
        _publication("2001:db8::1", port=8444),
        _publication("2001:db8::1", proto="udp"),
        DockerPort(container_port=443, proto="tcp", kind="routing_unknown", host=None),
        DockerPort(container_port=444, proto="tcp", kind="exposed_only", host=None),
    ]
    path.write_text(json.dumps(report))
    assert policy.load_exposure(path)["docker"]["containers"][0]["ports"] == container["ports"]
    container["ports"] = [exposed, _publication(proto="udp")]
    path.write_text(json.dumps(report))
    assert policy.load_exposure(path)["docker"]["containers"][0]["ports"] == container["ports"]


def test_invalid_offline_reports(trusted_dir: Path) -> None:
    path = trusted_dir / "report.json"
    path.touch(mode=0o600)
    report = _inventory()
    docker = report["docker"]
    [container] = docker["containers"]
    [port] = container["ports"]
    host = port["host"]
    assert host is not None
    for bad in (
        b"\xff",
        b'{"docker":null,' + json.dumps(report).encode()[1:],
        b" " * 1_048_576 + json.dumps(report).encode(),
        json.dumps({**report, "version": 2}).encode(),
        json.dumps({**report, "docker": {**docker, "containers": [container] * 33}}).encode(),
    ):
        path.write_bytes(bad)
        with pytest.raises(policy.PolicyError):
            policy.load_exposure(path)
    for ports in (
        None,
        [port] * 257,
        [port, port],
        [{**port, "kind": "unsupported"}],
        [{**port, "container_port": True}],
        [{**port, "host": None}],
        [{**port, "kind": "exposed_only"}],
        *[
            [{**port, "host": {**host, key: value}}]
            for key, value in (
                ("address", "bad"),
                ("port", False),
                ("family", "ipv6"),
                ("scope", "wildcard"),
                ("proto", "udp"),
                ("extra", 0),
            )
        ],
    ):
        bad_container = {**container, "ports": ports}
        path.write_text(json.dumps({**report, "docker": {**docker, "containers": [bad_container]}}))
        with pytest.raises(policy.PolicyError):
            policy.load_exposure(path)


def test_file_loader_requires_trusted_regular_file(trusted_dir: Path) -> None:
    conf = trusted_dir / "policy.json"
    conf.write_bytes(_payload(_rule()))
    conf.chmod(0o600)
    assert policy.load_policy(conf) == policy.parse_policy(conf.read_bytes())
    link = trusted_dir / "link.json"
    link.symlink_to(conf)
    hardlink = trusted_dir / "hardlink.json"
    hardlink.hardlink_to(conf)
    fifo = trusted_dir / "fifo"
    os.mkfifo(fifo)
    for unsafe_path in (link, hardlink, conf, fifo, trusted_dir / "absent", trusted_dir):
        with pytest.raises(policy.PolicyError):
            policy.load_policy(unsafe_path)
    hardlink.unlink()
    conf.chmod(0o622)
    with pytest.raises(policy.PolicyError, match="untrusted"):
        policy.load_policy(conf)
    conf.chmod(0o600)
    conf.write_bytes(b" " * 65_537)
    with pytest.raises(policy.PolicyError, match="too large"):
        policy.load_policy(conf)


@pytest.mark.skipif(os.geteuid() == 0, reason="root bypasses directory read permissions")
def test_file_loader_traverses_search_only_ancestor(
    trusted_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ancestor = trusted_dir / "search-only"
    ancestor.mkdir()
    path = ancestor / "policy.json"
    path.write_bytes(_payload(_rule()))
    path.chmod(0o600)
    # The fixture's rglob needs directory read access; reopen the pin without listing.
    monkeypatch.setattr(
        policy, "_reopen_pinned", lambda fd, _: os.open(f"/proc/self/fd/{fd}", os.O_RDONLY)
    )
    ancestor.chmod(0o711)
    expected = policy.parse_policy(path.read_bytes())
    assert policy.load_policy(path) == expected
    # As the scratch owner, remove our own read bit to exercise a 0711 non-owner's access.
    ancestor.chmod(0o111)
    try:
        with pytest.raises(PermissionError):
            os.listdir(ancestor)
        assert policy.load_policy(path) == expected
    finally:
        ancestor.chmod(0o700)


def test_file_loader_rejects_symlinked_ancestor(trusted_dir: Path) -> None:
    subdir = trusted_dir / "subdir"
    subdir.mkdir(mode=0o700)
    conf = subdir / "policy.json"
    conf.write_bytes(_payload(_rule()))
    alias = trusted_dir / "alias"
    alias.symlink_to(subdir, target_is_directory=True)
    with pytest.raises(policy.PolicyError):
        policy.load_policy(alias / conf.name)


def test_file_loader_rejects_directory_swap_before_open(
    trusted_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = trusted_dir / "policy-parent"
    replacement = trusted_dir / "replacement"
    for directory in (parent, replacement):
        directory.mkdir(mode=0o700)
        (directory / "policy.json").write_bytes(_payload(_rule()))
    actual_open = os.open

    def swap(name: Path | str, flags: int, *, dir_fd: int | None = None) -> int:
        if name == parent.name:
            parent.rename(trusted_dir / "old")
            replacement.rename(parent)
        assert name != "policy.json", "a replaced ancestor must block the leaf open"
        return actual_open(name, flags, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", swap)
    with pytest.raises(policy.PolicyError, match="cannot safely read"):
        policy.load_policy(parent / "policy.json")
    assert (trusted_dir / "old").is_dir()


def test_file_loader_rejects_public_ancestor_above_private_child(trusted_dir: Path) -> None:
    public = trusted_dir / "public"
    public.mkdir()
    private = public / "private"
    private.mkdir(mode=0o700)
    conf = private / "policy.json"
    conf.write_bytes(_payload(_rule()))
    conf.chmod(0o600)
    public.chmod(0o777)
    with pytest.raises(policy.PolicyError, match="untrusted"):
        policy.load_policy(conf)


def test_file_loader_rejects_special_filesystem_path(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbid_open(*args: object, **kwargs: object) -> int:
        pytest.fail("a special filesystem path must be rejected before opening anything")

    monkeypatch.setattr(policy.os, "open", forbid_open)
    with pytest.raises(policy.PolicyError, match="special filesystem"):
        policy.load_policy("/proc/kmsg")


@pytest.mark.parametrize("magic", [0x9FA0, 0x62656572, 0x74726163, 0xDEADBEEF, None])
def test_file_loader_checks_open_fd_filesystem_before_read(
    trusted_dir: Path, monkeypatch: pytest.MonkeyPatch, magic: int | None
) -> None:
    path = trusted_dir / "ordinary-name.json"
    path.write_bytes(_payload(_rule()))
    path.chmod(0o600)
    checked: list[int] = []
    actual_open = os.open

    def path_only_open(path: Path | str, flags: int, *, dir_fd: int | None = None) -> int:
        assert flags & os.O_PATH, "restricted filesystem must not get a read-capable handle"
        return actual_open(path, flags, dir_fd=dir_fd)

    def filesystem_type(fd: int) -> int:
        assert os.path.samestat(os.fstat(fd), path.stat())
        checked.append(fd)
        if magic is None:
            raise policy.PolicyError("cannot verify JSON input filesystem type")
        return magic

    def forbid_reader(*args: object, **kwargs: object) -> None:
        pytest.fail("filesystem must be verified before the file can be read")

    monkeypatch.setattr(policy.os, "open", path_only_open)
    monkeypatch.setattr(policy, "_filesystem_type", filesystem_type)
    monkeypatch.setattr(policy.os, "fdopen", forbid_reader)
    with pytest.raises(policy.PolicyError, match="filesystem type"):
        policy.load_policy(path)
    assert len(checked) == 1
    with pytest.raises(OSError):
        os.fstat(checked[-1])


def test_file_loader_fails_closed_without_o_path(
    trusted_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbid_open(*args: object, **kwargs: object) -> None:
        pytest.fail("missing O_PATH must be rejected before opening anything")

    monkeypatch.delattr(policy.os, "O_PATH")
    monkeypatch.setattr(policy.os, "open", forbid_open)
    with pytest.raises(policy.PolicyError, match="without Linux O_PATH"):
        policy.load_policy(trusted_dir / "config.json")


def test_file_loader_reads_pinned_inode_after_path_replacement(
    trusted_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_parent = trusted_dir / "original"
    original_parent.mkdir(mode=0o700)
    path = original_parent / "config.json"
    original = _payload(_rule())
    path.write_bytes(original)
    path.chmod(0o600)
    moved = trusted_dir / "moved"
    actual_open = os.open

    def path_only_open(name: Path | str, flags: int, *, dir_fd: int | None = None) -> int:
        assert flags & os.O_PATH, "must not reopen the original pathname for reading"
        return actual_open(name, flags, dir_fd=dir_fd)

    def reopen(fd: int, _flags: int) -> int:
        original_parent.rename(moved)
        original_parent.mkdir(mode=0o700)
        path.write_bytes(_payload(_rule(published_port=9999)))
        path.chmod(0o600)
        pinned = os.fstat(fd)
        assert not os.path.samestat(pinned, path.stat())
        read_fd = actual_open(moved / path.name, os.O_RDONLY)
        assert os.path.samestat(pinned, os.fstat(read_fd))
        return read_fd

    monkeypatch.setattr(policy.os, "open", path_only_open)
    monkeypatch.setattr(policy, "_reopen_pinned", reopen)
    assert policy.load_policy(path) == policy.parse_policy(original)


def test_file_loader_rejects_different_reopened_inode_before_read(
    trusted_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = trusted_dir / "policy.json"
    other = trusted_dir / "other.json"
    for item in (path, other):
        item.write_bytes(_payload(_rule()))
        item.chmod(0o600)

    def forbid_reader(*args: object, **kwargs: object) -> None:
        pytest.fail("a nonmatching reopened inode must not be read")

    monkeypatch.setattr(policy, "_reopen_pinned", lambda *_: os.open(other, os.O_RDONLY))
    monkeypatch.setattr(policy.os, "fdopen", forbid_reader)
    with pytest.raises(policy.PolicyError, match="changed during reopen"):
        policy.load_policy(path)


@pytest.mark.parametrize(("proc_type", "mount"), [(0x9FA0, 7), (0x9FA0, 8), (0xEF53, 7)])
def test_reopen_uses_only_the_pinned_procfs_link(
    monkeypatch: pytest.MonkeyPatch, proc_type: int, mount: int
) -> None:
    proc, proc_fds, readable = 101, 102, 103
    calls: list[tuple[str, int, int | None]] = []
    closed: list[int] = []

    def fake_open(path: str, flags: int, *, dir_fd: int | None = None) -> int:
        calls.append((path, flags, dir_fd))
        return {"/proc": proc, "self/fd": proc_fds, "321": readable}[path]

    def fake_fstat(fd: int) -> SimpleNamespace:
        assert fd in (proc, proc_fds)
        return SimpleNamespace(st_uid=0, st_mode=0o40700)

    monkeypatch.setattr(
        policy,
        "os",
        SimpleNamespace(open=fake_open, fstat=fake_fstat, close=closed.append, geteuid=lambda: 0),
    )
    monkeypatch.setattr(policy, "_filesystem_type", lambda fd: {proc: proc_type}[fd])
    monkeypatch.setattr(policy, "_mount_id", lambda fd: {proc: 7, proc_fds: mount}[fd])
    dir_flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    expected: list[tuple[str, int, int | None]] = [("/proc", dir_flags, None)]
    if proc_type != 0x9FA0:
        with pytest.raises(policy.PolicyError, match="untrusted proc filesystem"):
            policy._reopen_pinned(321, dir_flags)
        assert closed == [proc]
    else:
        expected.append(("self/fd", dir_flags, proc))
        if mount == 7:
            assert policy._reopen_pinned(321, dir_flags) == readable
            expected.append(("321", os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK, proc_fds))
        else:
            with pytest.raises(policy.PolicyError, match="untrusted proc descriptor directory"):
                policy._reopen_pinned(321, dir_flags)
        assert closed == [proc_fds, proc]
    assert calls == expected


@pytest.mark.parametrize(("status", "mask"), [(0, 0x1000), (0, 0), (-1, 0x1000)])
def test_mount_id_requires_statx_evidence(
    monkeypatch: pytest.MonkeyPatch, status: int, mask: int
) -> None:
    def statx(fd: int, path: bytes, flags: int, request: int, buffer: ctypes.c_void_p) -> int:
        assert (fd, path, flags, request) == (321, b"", 0x1000, 0x1000)
        address = ctypes.cast(buffer, ctypes.c_void_p).value
        assert address is not None
        ctypes.c_uint32.from_address(address).value = mask
        ctypes.c_uint64.from_address(address + 144).value = 77
        return status

    monkeypatch.setattr(policy.ctypes, "CDLL", lambda *_a, **_kw: SimpleNamespace(statx=statx))
    if status == 0 and mask:
        assert policy._mount_id(321) == 77
    else:
        with pytest.raises(policy.PolicyError, match="cannot verify proc descriptor mount"):
            policy._mount_id(321)


@pytest.mark.parametrize("result", [0, -1])
def test_linux_filesystem_probe_uses_fstatfs_on_given_fd(
    monkeypatch: pytest.MonkeyPatch, result: int
) -> None:
    def fstatfs(fd: int, buffer: ctypes.c_void_p) -> int:
        assert fd == 321
        ctypes.cast(buffer, ctypes.POINTER(ctypes.c_long))[0] = 0x9FA0
        return result

    monkeypatch.setattr(
        policy.ctypes, "CDLL", lambda *_args, **_kwargs: SimpleNamespace(fstatfs=fstatfs)
    )
    if result == 0:
        assert policy._filesystem_type(321) == 0x9FA0
    else:
        with pytest.raises(policy.PolicyError, match="cannot verify"):
            policy._filesystem_type(321)


@pytest.mark.parametrize(
    "invalid",
    [
        None,
        {"kind": "exposed_only"},
        {**_publication(), "container_port": True},
        _publication("192.0.2.10%eth0"),
        _publication(port=True),
        {
            **_publication(),
            "proto": "unknown",
            "host": {**(_publication()["host"] or {}), "proto": "unknown"},
        },
    ],
)
def test_malformed_sibling_blocks_valid_publication(invalid: object) -> None:
    # Deliberately corrupt decoded external JSON, not a typed DockerPort.
    inventory = json.loads(json.dumps(_inventory()))
    inventory["docker"]["containers"][0]["ports"].append(invalid)
    report = policy.plan(policy.parse_policy(_payload(_rule())), inventory)
    assert report["rules"][0]["matched_publications"] == 1
    assert report["rules"][0]["blockers"] == ["docker_inventory_unverified"]


def test_exact_match_is_scoped_intent_only() -> None:
    inventory = _inventory()
    inventory["docker"]["containers"][0]["ports"] += [
        _publication(ip="0.0.0.0", port=8080),
        _publication(ip="192.0.2.10", port=8443, proto="udp"),
        _publication(ip="192.0.2.11", port=8443),
    ]
    rules = policy.parse_policy(_payload(_rule(), _rule(published_port=9999)))
    report = policy.plan(rules, inventory)
    assert report["status"] == "blocked"
    assert report["rules"][0] == {
        "rule": _rule(),
        "matched_publications": 1,
        "status": "intended_restriction",
        "blockers": [],
    }
    assert report["rules"][1]["blockers"] == ["no_exact_publication"]
    assert report["dry_run"] and not report["enforcement_verified"]
    assert report["internet_reachability"] == "unknown"
    assert "Only new ingress" in report["scope"]
    assert "not blanket default-deny" in report["intended_effect"]
    assert report["unrelated_endpoints"] == "Unaffected by this plan."
    assert "loopback" in report["recommendation"] and "private" in report["recommendation"]
    assert policy.plan(rules[:1], inventory)["status"] == "planned"
    assert policy.plan(policy.parse_policy(_payload()))["status"] == "no_rules"
    json.dumps(report)


def test_interface_addresses_parsed_once_per_plan(monkeypatch: pytest.MonkeyPatch) -> None:
    rules = policy.parse_policy(_payload(_rule(), _rule(published_port=9443)))
    inventory = _inventory()
    inventory["docker"]["containers"][0]["ports"].append(_publication(port=9443))
    parsed: list[object] = []
    original = policy._ip

    def track(value: object) -> policy._IP | None:
        parsed.append(value)
        return original(value)

    monkeypatch.setattr(policy, "_ip", track)
    assert policy.plan(rules, inventory)["status"] == "planned"
    assert parsed == ["192.0.2.10"]
    assert "local_interfaces" in inventory
    inventory["local_interfaces"]["addresses"]["eth0"] = ["192.0.2.11"]
    assert policy.plan(rules, inventory)["status"] == "blocked"
    assert parsed == ["192.0.2.10", "192.0.2.11"]


@pytest.mark.parametrize("mapped", ["::ffff:192.0.2.10", "[::ffff:0.0.0.0]", "::ffff:0:0"])
def test_mapped_publication_blocks_both_families_only_on_same_port_and_proto(mapped: str) -> None:
    inventory = _inventory()
    inventory["docker"]["containers"][0]["ports"] += [
        _publication(mapped),
        _publication("2001:db8::10"),
        _publication(port=9443),
        _publication(proto="udp"),
    ]
    assert "local_interfaces" in inventory
    inventory["local_interfaces"]["addresses"]["eth0"].append("2001:db8::10")
    inventory["firewall"]["docker_user"]["ipv6"] = "observed"
    inventory["firewall"]["docker_user_forward_hook"]["ipv6"] = "observed"
    rules = policy.parse_policy(
        _payload(
            _rule(),
            _rule(published_ip="2001:db8::10", source_cidrs=["2001:db8:1::/48"]),
            _rule(published_port=9443),
            _rule(proto="udp"),
        )
    )
    report = policy.plan(rules, inventory)
    assert report["status"] == "blocked"
    assert [rule["blockers"] for rule in report["rules"]] == [
        ["ambiguous_publication"],
        ["ambiguous_publication"],
        [],
        [],
    ]


def test_ipv6_match_requires_its_own_hook_evidence() -> None:
    ip = "2001:db8::10"
    inventory = _inventory()
    inventory["docker"]["containers"][0]["ports"] = [_publication(ip)]
    assert "local_interfaces" in inventory
    inventory["local_interfaces"]["addresses"]["eth0"] = ["2001:0db8:0:0::10"]
    rules = policy.parse_policy(_payload(_rule(published_ip=ip, source_cidrs=["2001:db8:1::/48"])))
    assert policy.plan(rules, inventory)["rules"][0]["blockers"] == ["forward_hook_unverified"]
    inventory["firewall"]["docker_user"]["ipv6"] = "observed"
    inventory["firewall"]["docker_user_forward_hook"]["ipv6"] = "observed"
    assert policy.plan(rules, inventory)["status"] == "planned"


@pytest.mark.parametrize(
    ("location", "value", "blocker"),
    [
        (("local_interfaces", "status"), "unknown", "local_interface_ip_unverified"),
        (
            ("local_interfaces", "addresses"),
            {"eth0": ["192.0.2.10", None]},
            "local_interface_ip_unverified",
        ),
        (
            ("local_interfaces", "addresses"),
            {"eth1": ["192.0.2.10"]},
            "local_interface_ip_unverified",
        ),
        (("docker", "status"), "permission_denied", "docker_inventory_unverified"),
        (("docker", "routing"), "unknown", "nat_only_routing_unverified"),
        (("docker", "routing"), "routed", "non_nat_routing"),
        (("docker", "routing"), "mixed", "non_nat_routing"),
        (("docker", "firewall_backend"), "unknown", "firewall_backend_unverified"),
        (("docker", "firewall_backend"), "nftables", "native_nftables_unsupported"),
        (("docker", "firewall_backend"), "mixed", "mixed_firewall_backend"),
        (("firewall", "nft_docker_bridges"), {"ipv6": "observed"}, "mixed_firewall_backend"),
        (("firewall", "nft_docker_bridges"), {}, "exclusive_iptables_backend_unverified"),
        (("firewall", "docker_user_forward_hook"), {}, "forward_hook_unverified"),
    ],
)
def test_missing_or_unsupported_evidence_blocks_plan(
    location: tuple[str, str], value: object, blocker: str
) -> None:
    inventory = json.loads(json.dumps(_inventory()))
    group, field = location
    inventory[group][field] = value
    report = policy.plan(policy.parse_policy(_payload(_rule())), inventory)
    assert report["status"] == "blocked"
    assert report["rules"][0]["matched_publications"] == 1
    assert blocker in report["rules"][0]["blockers"]


def test_unmatched_and_ambiguous_publication_paths_are_not_treated_as_exact() -> None:
    inventory = _inventory()
    containers = inventory["docker"]["containers"]
    containers[0]["ports"] += [
        _publication(),
        _publication("0.0.0.0"),
        {"container_port": 443, "proto": "tcp", "kind": "routing_unknown", "host": None},
    ]
    containers += [{"name": None, "networking": "host", "ports": []}]
    report = policy.plan(policy.parse_policy(_payload(_rule())), inventory)
    assert report["status"] == "blocked"
    assert report["rules"][0]["matched_publications"] == 2
    assert report["rules"][0]["blockers"] == [
        "ambiguous_publication",
        "host_network_observed",
        "routed_or_unknown_publication",
        "wildcard_publication",
    ]


def test_absent_or_exposure_only_snapshot_never_implies_unrestricted_hook() -> None:
    rules = policy.parse_policy(_payload(_rule()))
    assert policy.plan(rules)["status"] == "blocked"
    inventory = _inventory()
    inventory.pop("local_interfaces")
    inventory["firewall"].pop("docker_user_forward_hook")
    inventory["docker"]["routing"] = "unknown"
    inventory["docker"]["containers"][0]["networking"] = "other"
    report = policy.plan(rules, inventory)
    assert report["rules"][0]["blockers"] == [
        "bridge_publication_unverified",
        "forward_hook_unverified",
        "local_interface_ip_unverified",
        "nat_only_routing_unverified",
    ]


def test_inconsistent_inventory_does_not_supply_an_exact_publication() -> None:
    rules = policy.parse_policy(_payload(_rule()))
    inventory = _inventory()
    record = inventory["docker"]["containers"][0]["ports"][0]
    assert record["host"] is not None
    record["host"]["proto"] = "udp"
    record["host"]["address"] = "host; ignored"
    report = policy.plan(rules, inventory)
    assert report["rules"][0]["matched_publications"] == 0
    assert report["rules"][0]["blockers"] == ["docker_inventory_unverified", "no_exact_publication"]
    assert "host; ignored" not in json.dumps(report)


@pytest.mark.parametrize(
    "metadata",
    [
        {"family": "ipv6"},
        {"family": "unknown"},
        {"family": None},
        {"family": ["ipv4"]},
        {"scope": "loopback"},
        {"scope": "link_local"},
        {"scope": "wildcard"},
        {"scope": None},
        {"scope": {"value": "non_loopback"}},
    ],
)
def test_concrete_publication_requires_consistent_family_and_scope(
    metadata: dict[str, object],
) -> None:
    inventory = json.loads(json.dumps(_inventory()))
    host = inventory["docker"]["containers"][0]["ports"][0]["host"]
    host.update(metadata)
    report = policy.plan(policy.parse_policy(_payload(_rule())), inventory)
    assert report["status"] == "blocked"
    assert report["rules"][0]["matched_publications"] == 0
    assert "no_exact_publication" in report["rules"][0]["blockers"]


@pytest.mark.parametrize(
    ("address", "family", "scope", "blocked_families"),
    [
        ("0.0.0.0", "ipv4", "wildcard", {"ipv4"}),
        ("::", "ipv6", "wildcard", {"ipv6"}),
        ("[::]", "ipv6", "wildcard", {"ipv6"}),
        ("*", "ipv4", "wildcard", {"ipv4"}),
        ("*", "ipv6", "wildcard", {"ipv6"}),
        ("::", "dual", "wildcard", {"ipv4", "ipv6"}),
        ("*", "unknown", "wildcard", {"ipv4", "ipv6"}),
        ("::", None, "wildcard", {"ipv4", "ipv6"}),
        ("::", "ipv4", "wildcard", {"ipv4", "ipv6"}),
        ("0.0.0.0", "ipv4", "non_loopback", {"ipv4", "ipv6"}),
        ("bad-address", "ipv4", "wildcard", {"ipv4", "ipv6"}),
    ],
)
def test_wildcard_collides_only_with_relevant_endpoint_families(
    address: str, family: str | None, scope: str, blocked_families: set[str]
) -> None:
    inventory = json.loads(json.dumps(_inventory()))
    wildcard = json.loads(json.dumps(_publication(address)))
    wildcard["host"].update(family=family, scope=scope)
    inventory["docker"]["containers"][0]["ports"] += [_publication("2001:db8::10"), wildcard]
    inventory["local_interfaces"]["addresses"]["eth0"].append("2001:db8::10")
    inventory["firewall"]["docker_user"]["ipv6"] = "observed"
    inventory["firewall"]["docker_user_forward_hook"]["ipv6"] = "observed"
    rules = policy.parse_policy(
        _payload(_rule(), _rule(published_ip="2001:db8::10", source_cidrs=["2001:db8:1::/48"]))
    )
    report = policy.plan(rules, inventory)
    for candidate_family, candidate in zip(("ipv4", "ipv6"), report["rules"], strict=True):
        assert candidate["status"] == (
            "blocked" if candidate_family in blocked_families else "intended_restriction"
        )
        assert candidate["blockers"] == (
            ["wildcard_publication"] if candidate_family in blocked_families else []
        )
