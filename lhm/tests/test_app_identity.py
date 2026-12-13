"""Offline app identity tests; account commands use fixture records exclusively."""

import errno
import os
import stat
import subprocess
from pathlib import Path

import pytest
from app_state_fixture import state_chown

from lhm.core import app_identity as identity
from lhm.core.app_identity import IdentityError, IdentityPlan, ensure_identity, inspect_identity
from lhm.core.mutations import mutation_mode
from lhm.core.runner import Runner

_APP = "web-api"
_UNIT = f"{_APP}.service"


class Host:
    def __init__(self, root: Path, uid: int, gid: int) -> None:
        self.root = root
        self.uid = uid
        self.gid = gid
        self.etc = root / "etc"
        self.etc.mkdir(mode=0o755)
        self.state = root / "var/lib" / _APP
        self.state.parent.parent.mkdir(mode=0o755)
        self.state.parent.mkdir(mode=0o755)
        self.receipt = self.etc / "lhm/app-identities" / _UNIT
        self.db("nsswitch.conf", "passwd: files", "group: files", "shadow: files", "gshadow: files")
        self.db("passwd", "root:x:0:0:root:/root:/bin/bash")
        self.db("group", "root:x:0:", "sudo:x:27:", "docker:x:995:")
        self.db("shadow", "root:!:1:0:99999:7:::")
        self.db("gshadow", "root:!::", "sudo:!::", "docker:!::")
        self.calls: list[list[str]] = []
        self.fail: str | None = None
        self.after_mutation = False
        self.nss_users: dict[str | int, identity._User | None] = {}
        self.nss_groups: dict[str | int, identity._Group | None] = {}
        self.nss_extra_gids: tuple[int, ...] = ()

    def db(self, name: str, *lines: str, append: bool = False) -> None:
        path = self.etc / name
        with path.open("a" if append else "w", encoding="ascii") as handle:
            handle.writelines(line + "\n" for line in lines)
        path.chmod(0o644)

    def effective_user(self, key: str | int) -> identity._User | None:
        if key in self.nss_users:
            return self.nss_users[key]
        entries = identity._users((self.etc / "passwd").read_text().splitlines())
        return next((user for user in entries if key in (user.name, user.uid)), None)

    def effective_group(self, key: str | int) -> identity._Group | None:
        if key in self.nss_groups:
            return self.nss_groups[key]
        entries = identity._groups((self.etc / "group").read_text().splitlines())
        return next((group for group in entries if key in (group.name, group.gid)), None)

    def effective_gids(self, name: str, primary: int) -> tuple[int, ...]:
        groups = identity._groups((self.etc / "group").read_text().splitlines())
        return (
            primary,
            *(group.gid for group in groups if name in group.members),
            *self.nss_extra_gids,
        )

    def command(self, argv: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        assert timeout is not None
        assert argv[:4] == ["/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"]
        cmd, options = argv[4], argv[5:]
        self.calls.append(argv[4:])
        name = options[-1]
        # Reservations are durable before either mutating command is attempted.
        record = self.receipt.with_name(f"{name}.service").read_text(encoding="ascii")
        version, stage, uid, gid, token = record.split()
        assert (version, stage) == ("lhm-app-v3", "reserved")
        if name == _APP:
            assert (uid, gid) == (str(self.uid), str(self.gid))
        fails = self.fail == cmd
        if fails and not self.after_mutation:
            return subprocess.CompletedProcess(argv, 1, "", "fixture command error")
        if cmd == "/usr/sbin/groupadd":
            assert options == ["--system", "--gid", gid, "--password", f"!lhm-{token}", "--", name]
            self.db("group", f"{name}:x:{gid}:", append=True)
            self.db("gshadow", f"{name}:!lhm-{token}::", append=True)
        else:
            assert cmd == "/usr/sbin/useradd"
            assert options[:-4] == [
                "--system",
                "--uid",
                uid,
                "--gid",
                gid,
                "--no-user-group",
                "--no-create-home",
                "--home-dir",
                "/nonexistent",
                "--shell",
                "/usr/sbin/nologin",
                "--password",
                "!",
            ]
            comment = options[-3]
            assert options[-4:] == ["--comment", f"lhm-{token}", "--", name]
            self.db(
                "passwd",
                f"{name}:x:{uid}:{gid}:{comment}:/nonexistent:/usr/sbin/nologin",
                append=True,
            )
            self.db("shadow", f"{name}:!:1:0:99999:7:::", append=True)
        return subprocess.CompletedProcess(argv, int(fails), "", "")

    def apply(
        self, *, name: str = _APP, confirmed: bool = True, dry_run: bool = False
    ) -> IdentityPlan:
        return ensure_identity(
            name,
            unit=f"{name}.service",
            runner=Runner(dry_run=dry_run, exec_fn=self.command),
            confirmed=confirmed,
        )


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Host:
    effective_uid, effective_gid = os.geteuid(), os.getegid()
    uid, gid = (effective_uid, effective_gid) if effective_uid else (998, 998)
    host = Host(tmp_path, uid, gid)
    ids = tuple(sorted({uid, gid}))
    if uid != gid:
        host.db("passwd", f"fixture:x:{gid}:42::/:/bin/false", append=True)
        host.db("group", f"fixture:x:{uid}:", append=True)
    monkeypatch.setattr(identity, "_ROOT_UID", effective_uid)
    monkeypatch.setattr(identity, "_SYSTEM_IDS", ids)
    monkeypatch.setattr(identity, "_open_root", lambda: os.open(tmp_path, identity._DIR))
    monkeypatch.setattr(identity, "_effective_user", host.effective_user)
    monkeypatch.setattr(identity, "_effective_group", host.effective_group)
    monkeypatch.setattr(identity, "_effective_gids", host.effective_gids)
    getxattr, setxattr = os.getxattr, os.setxattr
    chown = state_chown(monkeypatch)

    def chown_staged_state(fd: int, requested_uid: int, requested_gid: int) -> None:
        assert (requested_uid, requested_gid) == (host.uid, host.gid)
        opened = os.fstat(fd)
        assert any(
            os.path.samestat(opened, path.lstat())
            for path in host.state.parent.glob(".lhm-app-*/state")
        )
        chown(fd, requested_uid, requested_gid)

    def fake_getxattr(fd: int, key: str) -> bytes:
        assert key == "trusted.lhm_app_state"
        return getxattr(fd, "user.lhm_app_test")

    def fake_setxattr(fd: int, key: str, value: bytes, flags: int) -> None:
        assert key == "trusted.lhm_app_state" and flags == os.XATTR_CREATE
        # This test-only adapter needs no CAP_SYS_ADMIN. Kernel xattrs remain
        # bound to the actual staged directory through the exclusive rename.
        setxattr(fd, "user.lhm_app_test", value, flags)

    monkeypatch.setattr(identity.os, "getxattr", fake_getxattr)
    monkeypatch.setattr(identity.os, "setxattr", fake_setxattr)
    monkeypatch.setattr(identity.os, "fchown", chown_staged_state)
    return host


def test_inspect_and_confirmation_write_nothing(host: Host) -> None:
    plan = IdentityPlan(Path("/var/lib/web-api"), True, True, True)
    assert inspect_identity(_APP, unit=_UNIT) == plan
    with pytest.raises(IdentityError, match="confirmed"):
        host.apply(confirmed=False)
    with pytest.raises(IdentityError, match="non-dry-run"):
        host.apply(dry_run=True)
    with mutation_mode(dry_run=True), pytest.raises(IdentityError, match="non-dry-run"):
        host.apply()
    assert not host.calls
    assert not host.receipt.parent.exists()
    assert not host.state.exists()


@pytest.mark.parametrize(
    ("name", "unit"),
    [
        ("../web-api", _UNIT),
        (_APP, "other.service"),
        ("-o", "-o.service"),
        ("web@worker", "web@worker.service"),
        ("lhm", "lhm.service"),
    ],
)
def test_refuses_unmatched_or_unsafe_names(host: Host, name: str, unit: str) -> None:
    with pytest.raises(IdentityError, match="same explicit"):
        inspect_identity(name, unit=unit)
    assert not host.calls


def test_apply_verifies_identity_and_only_creates_state_root(host: Host) -> None:
    ready = IdentityPlan(Path("/var/lib/web-api"), False, False, False, host.uid, host.gid)
    assert host.apply() == ready
    info = host.state.stat()
    assert (stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid) == (0o750, host.uid, host.gid)
    assert stat.S_IMODE(host.receipt.stat().st_mode) == 0o600
    assert [cmd[0] for cmd in host.calls] == ["/usr/sbin/groupadd", "/usr/sbin/useradd"]
    arbitrary_target = host.root / "unrelated-data"
    arbitrary_target.write_text("keep this", encoding="ascii")
    (host.state / "data").hardlink_to(arbitrary_target)
    (host.state / "link").symlink_to(arbitrary_target)
    before = arbitrary_target.stat()
    assert host.apply() == ready
    assert inspect_identity(_APP, unit=_UNIT) == ready
    assert arbitrary_target.stat() == before
    assert len(host.calls) == 2


def test_fresh_identity_refuses_a_competing_proof_created_after_preflight(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    def competing_enrollment(name: str, *, unit: str) -> IdentityPlan:
        absent = inspect_identity(name, unit=unit)
        assert absent.create_account
        with monkeypatch.context() as isolated:
            isolated.setattr(identity, "inspect_identity", inspect_identity)
            host.apply()
        return absent

    monkeypatch.setattr(identity, "inspect_identity", competing_enrollment)
    with pytest.raises(IdentityError, match="fresh enrollment refuses an existing identity proof"):
        ensure_identity(
            _APP,
            unit=_UNIT,
            runner=Runner(exec_fn=host.command),
            confirmed=True,
            require_fresh=True,
        )
    assert len(host.calls) == 2
    assert host.state.exists()


def test_group_only_interruption_requires_manual_cleanup(host: Host) -> None:
    host.fail = "/usr/sbin/useradd"
    with pytest.raises(IdentityError, match="manual inspection"):
        host.apply()
    with pytest.raises(IdentityError, match="no provable account"):
        inspect_identity(_APP, unit=_UNIT)
    host.fail = None
    with pytest.raises(IdentityError, match="manual inspection"):
        host.apply()
    assert [cmd[0] for cmd in host.calls] == [
        "/usr/sbin/groupadd",
        "/usr/sbin/useradd",
    ]


def test_retry_after_created_account_is_proven(host: Host) -> None:
    host.fail = "/usr/sbin/useradd"
    host.after_mutation = True
    with pytest.raises(IdentityError):
        host.apply()
    assert not host.state.exists()
    assert not inspect_identity(_APP, unit=_UNIT).create_account
    assert not host.apply().create_state_dir
    assert len(host.calls) == 2


def test_interrupted_group_creation_requires_manual_cleanup(host: Host) -> None:
    host.fail = "/usr/sbin/groupadd"
    host.after_mutation = True
    with pytest.raises(IdentityError, match="manual inspection"):
        host.apply()
    assert host.receipt.read_text().startswith("lhm-app-v3 reserved ")
    with pytest.raises(IdentityError, match="no provable account"):
        host.apply()
    assert len(host.calls) == 1
    assert not host.state.exists()


@pytest.mark.parametrize("conflict", ["local-user", "local-group"])
def test_unknown_existing_names_are_not_adopted(host: Host, conflict: str) -> None:
    if conflict == "local-user":
        host.db("passwd", f"{_APP}:x:201:201::/nonexistent:/usr/sbin/nologin", append=True)
    else:
        host.db("group", f"{_APP}:x:201:", append=True)
    with pytest.raises(IdentityError, match="manual inspection"):
        host.apply()
    assert not host.calls


@pytest.mark.parametrize("db", ["passwd", "group"])
def test_never_submits_a_colliding_local_id(host: Host, db: str) -> None:
    for ident in identity._SYSTEM_IDS:
        line = f"alias{ident}:x:{ident}:"
        if db == "passwd":
            line += "42::/:/bin/false"
        host.db(db, line, append=True)
    with pytest.raises(IdentityError, match="no unused local system ID"):
        host.apply()
    assert not host.calls


@pytest.mark.parametrize(
    "conflict", ["uid", "gid", "primary", "sudo", "docker", "gshadow-admin", "gshadow-member"]
)
def test_managed_identity_rejects_sharing_and_supplementary_groups(
    host: Host, conflict: str
) -> None:
    host.apply()
    if conflict == "uid":
        host.db("passwd", f"alias:x:{host.uid}:42::/:/bin/false", append=True)
    elif conflict == "gid":
        host.db("group", f"alias:x:{host.gid}:", append=True)
    elif conflict == "primary":
        host.db("passwd", f"alias:x:42:{host.gid}::/:/bin/false", append=True)
    elif conflict == "sudo":
        host.db("group", f"sudo:x:27:{_APP}", append=True)
    elif conflict == "docker":
        host.db("group", f"docker:x:995:{_APP}", append=True)
    elif conflict == "gshadow-admin":
        host.db("gshadow", f"other:!:{_APP}:", append=True)
    else:
        host.db("gshadow", f"other:!::{_APP}", append=True)
    with pytest.raises(IdentityError, match="manual inspection"):
        host.apply()
    assert len(host.calls) == 2


def test_shadow_hash_is_never_reported(host: Host) -> None:
    host.apply()
    secret = "$6$fake$not-for-output"
    host.db("shadow", f"{_APP}:{secret}:1:0:99999:7:::")
    with pytest.raises(IdentityError, match="unlocked local shadow") as exc:
        inspect_identity(_APP, unit=_UNIT)
    assert secret not in str(exc.value)


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "foreign-directory", "regular"])
def test_refuses_unknown_state_path_without_modifying_it(host: Host, kind: str) -> None:
    target = host.root / "target"
    if kind == "symlink":
        target.mkdir()
        host.state.symlink_to(target)
    elif kind == "hardlink":
        target.touch()
        host.state.hardlink_to(target)
    elif kind == "foreign-directory":
        host.state.mkdir(mode=0o750)
        (host.state / "keep").touch()
    else:
        host.state.touch()
    before = host.state.lstat()
    with pytest.raises(IdentityError, match="existing state path"):
        host.apply()
    assert host.state.lstat() == before
    assert not host.calls


def test_managed_state_mode_drift_is_not_silently_repaired(host: Host) -> None:
    host.apply()
    host.state.chmod(0o755)
    with pytest.raises(IdentityError, match="existing state path"):
        host.apply()
    assert stat.S_IMODE(host.state.stat().st_mode) == 0o755
    assert len(host.calls) == 2


def _override_state_inode(
    path: Path, monkeypatch: pytest.MonkeyPatch, *, dev: int, ino: int
) -> None:
    real_stat, real_fstat = os.stat, os.fstat
    original = real_stat(path)

    def remap(info: os.stat_result) -> os.stat_result:
        if not os.path.samestat(original, info):
            return info
        fields = list(info)
        fields[stat.ST_DEV], fields[stat.ST_INO] = dev, ino
        return os.stat_result(fields)

    def fake_stat(
        path: str | bytes | os.PathLike[str] | os.PathLike[bytes] | int,
        *,
        dir_fd: int | None = None,
        follow_symlinks: bool = True,
    ) -> os.stat_result:
        return remap(real_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks))

    monkeypatch.setattr(identity.os, "stat", fake_stat)
    monkeypatch.setattr(identity.os, "fstat", lambda fd: remap(real_fstat(fd)))


def test_trusted_marker_survives_device_number_change(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    ready = host.apply()
    original = host.state.stat()
    _override_state_inode(host.state, monkeypatch, dev=original.st_dev + 1, ino=original.st_ino)
    assert inspect_identity(_APP, unit=_UNIT) == ready
    assert host.apply() == ready
    assert len(host.calls) == 2


def test_replacement_reusing_inode_and_attrs_lacks_trusted_marker(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    host.apply()
    original = host.state.stat()
    host.state.rename(host.state.with_name("old-state"))
    host.state.mkdir(mode=0o750)
    os.chown(host.state, host.uid, host.gid)
    _override_state_inode(host.state, monkeypatch, dev=original.st_dev, ino=original.st_ino)
    before = host.state.stat()
    with pytest.raises(IdentityError, match="existing state path"):
        host.apply()
    assert host.state.stat() == before
    assert len(host.calls) == 2


@pytest.mark.parametrize("code", [errno.ENOTSUP, errno.EPERM])
def test_marker_cannot_be_omitted_or_replaced_by_untrusted_namespace(
    host: Host, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    def cannot_mark(fd: int, key: str, value: bytes, flags: int) -> None:
        assert key == "trusted.lhm_app_state"
        raise OSError(code, "unavailable trusted namespace")

    monkeypatch.setattr(identity.os, "setxattr", cannot_mark)
    with pytest.raises(IdentityError, match="cannot create trusted state xattr"):
        host.apply()
    assert not host.state.exists()
    assert host.receipt.read_text().startswith("lhm-app-v3 account ")
    assert not list(host.state.parent.iterdir())


def test_legacy_receipt_cannot_authorize_state_even_if_metadata_matches(host: Host) -> None:
    host.apply()
    _, stage, uid, gid, token, _ = host.receipt.read_text().split()
    info = host.state.stat()
    host.receipt.write_text(
        f"lhm-app-v2 {stage} {uid} {gid} {token} {info.st_dev} {info.st_ino} 1 1\n"
    )
    with pytest.raises(IdentityError, match="invalid per-unit identity proof"):
        host.apply()
    assert host.state.stat() == info and len(host.calls) == 2


def test_completed_proof_does_not_recreate_missing_state(host: Host) -> None:
    host.apply()
    host.state.rmdir()
    with pytest.raises(IdentityError, match="committed app state directory is missing"):
        host.apply()
    assert not host.state.exists()


def test_same_gid_replacement_does_not_match_private_group_proof(host: Host) -> None:
    host.apply()
    host.db("gshadow", "root:!::", f"{_APP}:!::")
    with pytest.raises(IdentityError, match="gshadow group does not match"):
        host.apply()
    assert len(host.calls) == 2


def test_completed_proof_does_not_recreate_missing_account(host: Host) -> None:
    host.apply()
    host.db("passwd", "root:x:0:0:root:/root:/bin/bash")
    host.db("shadow", "root:!:1:0:99999:7:::")
    with pytest.raises(IdentityError, match="committed local account is missing"):
        host.apply()
    assert len(host.calls) == 2


def test_failed_a_reserves_both_ids_against_b_and_refuses_ambiguous_retry(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(identity, "_SYSTEM_IDS", tuple(sorted({101, *identity._SYSTEM_IDS})))
    host.fail = "/usr/sbin/groupadd"
    with pytest.raises(IdentityError, match="provisioning command"):
        host.apply()
    with pytest.raises(IdentityError, match="provisioning command"):
        host.apply(name="second-app")
    # Both allocations failed before modifying group/passwd; only receipts reserve their IDs.
    reservations = [
        path.read_text().split()[2:4]
        for path in (host.receipt, host.receipt.with_name("second-app.service"))
    ]
    assert reservations == [[str(host.uid), str(host.gid)], ["101", "101"]]
    with pytest.raises(IdentityError, match="no provable account"):
        host.apply()
    assert len(host.calls) == 2


def test_concurrent_state_publish_neither_replaces_nor_chowns_foreign_dir(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    rename = identity._rename_noreplace
    before: os.stat_result | None = None

    def raced_publish(src: int, name: str, dst: int, target: str) -> None:
        nonlocal before
        if target == _APP:
            host.state.mkdir(mode=0o750)
            os.chown(host.state, host.uid, host.gid)
            before = host.state.stat()
        rename(src, name, dst, target)

    monkeypatch.setattr(identity, "_rename_noreplace", raced_publish)
    with pytest.raises(IdentityError, match="appeared during exclusive publication"):
        host.apply()
    assert before is not None and host.state.stat() == before
    assert host.receipt.read_text().startswith("lhm-app-v3 account ")
    with pytest.raises(IdentityError, match="existing state path"):
        host.apply()
    assert list(host.state.parent.iterdir()) == [host.state]


@pytest.mark.parametrize(
    "kind", ["symlink-parent", "writable-parent", "linked-proof", "symlink-proof"]
)
def test_no_untrusted_parent_or_linked_proof_is_accepted(host: Host, kind: str) -> None:
    if kind == "symlink-parent":
        host.state.parent.rename(host.root / "elsewhere")
        host.state.parent.symlink_to(host.root / "elsewhere")
    elif kind == "writable-parent":
        host.state.parent.chmod(0o775)
    else:
        host.apply()
        other = host.root / "proof-alias"
        if kind == "linked-proof":
            other.hardlink_to(host.receipt)
        else:
            host.receipt.rename(other)
            host.receipt.symlink_to(other)
    with pytest.raises(IdentityError, match="cannot safely inspect|untrusted"):
        inspect_identity(_APP, unit=_UNIT)


def test_receipt_must_remain_private(host: Host) -> None:
    host.apply()
    host.receipt.chmod(0o640)
    with pytest.raises(IdentityError, match="untrusted app identity input"):
        inspect_identity(_APP, unit=_UNIT)


def test_inspection_preserves_untrusted_passwd_diagnostic(host: Host) -> None:
    (host.etc / "passwd").chmod(0o664)
    with pytest.raises(IdentityError, match="untrusted app identity input"):
        inspect_identity(_APP, unit=_UNIT)


@pytest.mark.parametrize(
    ("db", "source"),
    [
        ("passwd", "files systemd"),
        ("group", "files sss"),
        ("shadow", "files ldap"),
        ("gshadow", "compat"),
        ("initgroups", "files sss"),
    ],
)
def test_remote_or_unverifiable_nss_fails_closed(host: Host, db: str, source: str) -> None:
    config: dict[str, str] = dict.fromkeys(("passwd", "group", "shadow", "gshadow"), "files")
    config[db] = source
    host.db("nsswitch.conf", *(f"{key}: {value}" for key, value in config.items()))
    with pytest.raises(IdentityError, match="other providers cannot prove identity absence"):
        host.apply()
    assert not host.calls


@pytest.mark.parametrize("key", ["app-name", "unused-uid", "unused-gid", "initgroups"])
def test_cached_positive_lookup_blocks_fresh_provisioning(host: Host, key: str) -> None:
    if key == "app-name":
        host.nss_users[_APP] = identity._User(_APP, host.uid, host.gid, "", "/", "", True)
    elif key == "unused-uid":
        host.nss_users[host.uid] = identity._User("cached", host.uid, 42, "", "/", "", True)
    elif key == "unused-gid":
        host.nss_groups[host.gid] = identity._Group("cached", host.gid, (), True)
    else:
        host.nss_extra_gids = (27,)
    with pytest.raises(IdentityError, match="effective NSS"):
        host.apply()
    assert not host.calls and not host.receipt.exists()


def test_stale_negative_effective_group_blocks_useradd_after_groupadd(host: Host) -> None:
    host.nss_groups[_APP] = None
    with pytest.raises(IdentityError, match="effective NSS disagrees"):
        host.apply()
    assert [command[0] for command in host.calls] == ["/usr/sbin/groupadd"]
    assert not host.state.exists()


@pytest.mark.parametrize("key", ["reverse-uid", "reverse-gid", "initgroups"])
def test_managed_identity_rejects_effective_nss_disagreement(host: Host, key: str) -> None:
    host.apply()
    if key == "reverse-uid":
        host.nss_users[host.uid] = None
    elif key == "reverse-gid":
        host.nss_groups[host.gid] = identity._Group(_APP, host.gid, ("other",), True)
    else:
        host.nss_extra_gids = (995,)
    with pytest.raises(IdentityError, match="effective NSS"):
        inspect_identity(_APP, unit=_UNIT)
    assert len(host.calls) == 2


@pytest.mark.parametrize("status", [0, errno.EIO, errno.ERANGE])
def test_libc_nss_distinguishes_null_result_from_error(
    monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    class Lookup:
        def __call__(self, *_args: object) -> int:
            return status

    class Libc:
        getpwnam_r = Lookup()

    monkeypatch.setattr(identity.ctypes, "CDLL", lambda *args, **kwargs: Libc())
    if status == 0:
        assert identity._effective_user(_APP) is None
    else:
        with pytest.raises(IdentityError, match="lookup failed"):
            identity._effective_user(_APP)
