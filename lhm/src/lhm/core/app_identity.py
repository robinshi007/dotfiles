"""Provision only dedicated local identities for explicitly named app services."""

import ctypes
import errno
import fcntl
import hashlib
import os
import re
import stat
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import BinaryIO, Literal
from uuid import uuid4

from lhm.core.mutations import mutations_allowed
from lhm.core.runner import Runner

_ROOT_UID = 0
_SYSTEM_IDS = range(101, 1000)  # Debian/Ubuntu dynamic system IDs, excluding 100.
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_ENV = ("/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C")
_NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_RECEIPT = re.compile(
    rb"lhm-app-v3 (reserved|account|ready) ([0-9]{1,10}) ([0-9]{1,10}) ([0-9a-f]{32})"
    rb"(?: ([0-9a-f]{32}))?\n"
)
_TEMP = re.compile(r"\.lhm-app-[a-f0-9]{32}\.tmp")
_HOME = "/nonexistent"
_SHELL = "/usr/sbin/nologin"
_STATE_XATTR = "trusted.lhm_app_state"
_NO_PRIMARY_GID = 2**32 - 1


class IdentityError(ValueError):
    """The dedicated identity could not be safely verified or provisioned."""


class UnsupportedNSSError(IdentityError):
    """NSS configuration does not establish files-only identity resolution."""


@dataclass(frozen=True)
class IdentityPlan:
    state_dir: Path
    create_group: bool
    create_account: bool
    create_state_dir: bool
    uid: int | None = None
    gid: int | None = None
    evidence: str = field(default="", compare=False, repr=False)


@dataclass(frozen=True)
class _Proof:
    uid: int
    gid: int
    token: str
    stage: Literal["reserved", "account", "ready"] = "reserved"
    state_token: str | None = None
    file_id: tuple[int, int, int] | None = field(default=None, compare=False, repr=False)


@dataclass(frozen=True)
class _User:
    name: str
    uid: int
    gid: int
    comment: str
    home: str
    shell: str
    shadowed: bool


@dataclass(frozen=True)
class _Group:
    name: str
    gid: int
    members: tuple[str, ...]
    shadowed: bool


def _validate(name: str, unit: str) -> None:
    if (
        not isinstance(name, str)
        or not _NAME.fullmatch(name)
        or name == "lhm"
        or unit != f"{name}.service"
    ):
        raise IdentityError("expected the same explicit app basename and static .service unit")


def _manual(reason: str) -> IdentityError:
    return IdentityError(f"{reason}; manual inspection and cleanup required (nothing adopted)")


def _open_root() -> int:
    return os.open("/", _DIR)


@contextmanager
def _trusted_dir(*parts: str, create: bool = False) -> Iterator[int | None]:
    fd = _open_root()
    try:
        for index in range(len(parts) + 1):
            info = os.fstat(fd)
            if info.st_uid != _ROOT_UID or info.st_mode & 0o022:
                raise IdentityError("untrusted parent for app identity or state")
            if index == len(parts):
                yield fd
                return
            part = parts[index]
            try:
                child = os.open(part, _DIR, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    yield None
                    return
                try:
                    os.mkdir(part, 0o755, dir_fd=fd)
                except FileExistsError:
                    pass
                else:
                    os.fsync(fd)
                child = os.open(part, _DIR, dir_fd=fd)
            os.close(fd)
            fd = child
    finally:
        os.close(fd)


@contextmanager
def _trusted_file(parent: int, name: str, *, mode: int | None = None) -> Iterator[BinaryIO]:
    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode):
        raise _manual("untrusted app identity input")
    with os.fdopen(os.open(name, _FILE, dir_fd=parent), "rb") as handle:
        current = os.fstat(handle.fileno())
        if (
            current.st_uid != _ROOT_UID
            or current.st_mode & 0o022
            or (mode is not None and stat.S_IMODE(current.st_mode) != mode)
            or current.st_nlink != 1
            or (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)
        ):
            raise _manual("untrusted app identity input")
        yield handle


def _read_receipt(parent: int, unit: str) -> _Proof:
    with _trusted_file(parent, unit, mode=0o600) as handle:
        opened = os.fstat(handle.fileno())
        match = _RECEIPT.fullmatch(handle.read(129))
        named = os.stat(unit, dir_fd=parent, follow_symlinks=False)
        if not os.path.samestat(opened, named) or opened.st_ctime_ns != named.st_ctime_ns:
            raise _manual("app identity proof changed during inspection")
    if match is None:
        raise _manual("invalid per-unit identity proof")
    stage, uid, gid, token, state_token = match.groups()
    if int(uid) not in _SYSTEM_IDS or int(gid) not in _SYSTEM_IDS:
        raise _manual("identity proof contains non-system IDs")
    proof = _Proof(
        int(uid),
        int(gid),
        token.decode("ascii"),
        file_id=(opened.st_dev, opened.st_ino, opened.st_ctime_ns),
    )
    if state_token is not None:
        if stage != b"ready":
            raise _manual("invalid state identity proof stage")
        return replace(proof, stage="ready", state_token=state_token.decode("ascii"))
    if stage == b"account":
        return replace(proof, stage="account")
    if stage == b"reserved":
        return proof
    raise _manual("completed identity proof is missing its state directory identity")


def _receipts(parent: int | None) -> dict[str, _Proof]:
    proofs: dict[str, _Proof] = {}
    uids: set[int] = set()
    gids: set[int] = set()
    if parent is None:
        return proofs
    for unit in os.listdir(parent):
        if _TEMP.fullmatch(unit):
            continue  # An unpublished atomic write cannot authorize an identity.
        if not unit.endswith(".service") or not _NAME.fullmatch(unit.removesuffix(".service")):
            raise _manual("unexpected entry in the app identity proof directory")
        proof = _read_receipt(parent, unit)
        if proof.uid in uids or proof.gid in gids:
            raise _manual("app identity proofs reserve conflicting IDs")
        uids.add(proof.uid)
        gids.add(proof.gid)
        proofs[unit] = proof
    return proofs


def _rename_noreplace(src: int, name: str, dst: int, target: str) -> None:
    try:
        renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError:
        raise IdentityError("atomic no-replace publication is unavailable") from None
    renameat2.argtypes = (
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    )
    renameat2.restype = ctypes.c_int
    # RENAME_NOREPLACE; do not fall back to a check-then-rename.
    if renameat2(src, os.fsencode(name), dst, os.fsencode(target), 1) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def _write_receipt(parent: int, unit: str, proof: _Proof) -> None:
    name = f".lhm-app-{uuid4().hex}.tmp"
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            fields = ["lhm-app-v3", proof.stage, str(proof.uid), str(proof.gid), proof.token]
            if proof.state_token is not None:
                fields.append(proof.state_token)
            handle.write((" ".join(fields) + "\n").encode("ascii"))
            handle.flush()
            os.fsync(handle.fileno())
        if proof.stage == "reserved":
            _rename_noreplace(parent, name, parent, unit)
        else:
            # Stages of an existing proof are changed only under the allocation lock.
            os.replace(name, unit, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
    finally:
        try:
            os.unlink(name, dir_fd=parent)
        except FileNotFoundError:
            pass


def _id(value: str) -> int:
    if not re.fullmatch(r"[0-9]{1,10}", value) or int(value) >= 2**32 - 1:
        raise ValueError("invalid numeric identity")
    return int(value)


def _users(lines: list[str]) -> tuple[_User, ...]:
    return tuple(
        _User(name, _id(uid), _id(gid), comment, home, shell, entry == "x")
        for name, entry, uid, gid, comment, home, shell in (line.split(":") for line in lines)
    )


def _groups(lines: list[str]) -> tuple[_Group, ...]:
    return tuple(
        _Group(name, _id(gid), tuple(filter(None, members.split(","))), entry == "x")
        for name, entry, gid, members in (line.split(":") for line in lines)
    )


def _lines(parent: int, file: str) -> list[str]:
    with _trusted_file(parent, file) as handle:
        return handle.read().decode("utf-8").splitlines()


def _check_nss(etc: int) -> None:
    databases = {"passwd", "group", "shadow", "gshadow"}
    config: dict[str, tuple[str, ...]] = {}
    for raw in _lines(etc, "nsswitch.conf"):
        db, sep, rule = raw.partition("#")[0].partition(":")
        db = db.strip()
        if sep and (db in databases or db == "initgroups"):
            if db in config:
                raise UnsupportedNSSError("duplicate NSS identity configuration")
            config[db] = tuple(rule.split())
    # A missing getent record cannot distinguish absence from an offline provider.
    if any(config.get(db) != ("files",) for db in databases) or config.get(
        "initgroups", ("files",)
    ) != ("files",):
        raise UnsupportedNSSError(
            "unsupported NSS configuration: passwd/group/shadow/gshadow must use only files "
            "(initgroups absent or files); other providers cannot prove identity absence"
        )


class _NSSUser(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char_p),
        ("passwd", ctypes.c_char_p),
        ("uid", ctypes.c_uint),
        ("gid", ctypes.c_uint),
        ("comment", ctypes.c_char_p),
        ("home", ctypes.c_char_p),
        ("shell", ctypes.c_char_p),
    ]


class _NSSGroup(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char_p),
        ("passwd", ctypes.c_char_p),
        ("gid", ctypes.c_uint),
        ("members", ctypes.POINTER(ctypes.c_char_p)),
    ]


@contextmanager
def _nss_entry[T: ctypes.Structure](symbol: str, key: str | int, record: T) -> Iterator[T | None]:
    # The reentrant libc API separates a resolvable absence (zero/null) from
    # errors (nonzero). Keep its buffer alive while consuming the record.
    lookup = getattr(ctypes.CDLL(None, use_errno=True), symbol)
    lookup.argtypes = (
        ctypes.c_char_p if isinstance(key, str) else ctypes.c_uint,
        ctypes.POINTER(type(record)),
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    )
    lookup.restype = ctypes.c_int
    buffer = ctypes.create_string_buffer(65_536)
    found = ctypes.c_void_p()
    status = lookup(
        key.encode("ascii") if isinstance(key, str) else key,
        ctypes.byref(record),
        buffer,
        len(buffer),
        ctypes.byref(found),
    )
    if status != 0:
        raise IdentityError("effective NSS lookup failed; cannot prove identity absence")
    yield record if found.value else None


def _nss_text(value: bytes | None) -> str:
    if value is None:
        raise IdentityError("malformed effective NSS record")
    return value.decode("utf-8")


def _effective_user(key: str | int) -> _User | None:
    symbol = "getpwnam_r" if isinstance(key, str) else "getpwuid_r"
    with _nss_entry(symbol, key, _NSSUser()) as row:
        if row is None:
            return None
        return _User(
            _nss_text(row.name),
            row.uid,
            row.gid,
            _nss_text(row.comment),
            _nss_text(row.home),
            _nss_text(row.shell),
            row.passwd == b"x",
        )


def _effective_group(key: str | int) -> _Group | None:
    symbol = "getgrnam_r" if isinstance(key, str) else "getgrgid_r"
    with _nss_entry(symbol, key, _NSSGroup()) as row:
        if row is None:
            return None
        members: list[str] = []
        if not row.members:
            raise IdentityError("malformed effective NSS group")
        while (member := row.members[len(members)]) is not None:
            members.append(_nss_text(member))
        return _Group(_nss_text(row.name), row.gid, tuple(members), row.passwd == b"x")


def _effective_gids(name: str, primary: int) -> tuple[int, ...]:
    lookup = ctypes.CDLL(None, use_errno=True).getgrouplist
    lookup.argtypes = (
        ctypes.c_char_p,
        ctypes.c_uint,
        ctypes.POINTER(ctypes.c_uint),
        ctypes.POINTER(ctypes.c_int),
    )
    lookup.restype = ctypes.c_int
    # Only the supplied primary GID is allowed; a larger result or any
    # unresolved lookup is a refusal, so no unbounded retry is necessary.
    ids = (ctypes.c_uint * 2)()
    count = ctypes.c_int(len(ids))
    status = lookup(name.encode("ascii"), primary, ids, ctypes.byref(count))
    if not 1 <= status == count.value <= len(ids):
        raise IdentityError("effective NSS initgroups failed or returned supplementary groups")
    return tuple(ids[:status])


def _check_effective(
    name: str, user: _User | None, group: _Group | None, proof: _Proof | None
) -> None:
    if (
        _effective_user(name) != user
        or _effective_group(name) != group
        or (
            proof is not None
            and (_effective_user(proof.uid) != user or _effective_group(proof.gid) != group)
        )
    ):
        raise _manual("effective NSS disagrees with authoritative local identity files")
    primary = user.gid if user is not None else _NO_PRIMARY_GID
    if _effective_gids(name, primary) != (primary,):
        raise _manual("effective NSS initgroups disagrees with authoritative local identity files")


@dataclass(frozen=True)
class _Inventory:
    users: tuple[_User, ...]
    groups: tuple[_Group, ...]

    def available_ids(self, proofs: dict[str, _Proof]) -> tuple[int, int]:
        uids = {user.uid for user in self.users} | {proof.uid for proof in proofs.values()}
        gids = (
            {group.gid for group in self.groups}
            | {user.gid for user in self.users}
            | {proof.gid for proof in proofs.values()}
        )
        uid, gid = self._free_id(uids), self._free_id(gids)
        if _effective_user(uid) is not None or _effective_group(gid) is not None:
            raise _manual("effective NSS still maps a locally unused UID or GID")
        return uid, gid

    def reserve(self, proofs: dict[str, _Proof]) -> _Proof:
        uid, gid = self.available_ids(proofs)
        return _Proof(uid, gid, uuid4().hex)

    @staticmethod
    def _free_id(used: set[int]) -> int:
        for candidate in reversed(_SYSTEM_IDS):
            if candidate not in used:
                return candidate
        raise IdentityError("no unused local system ID is available")


def _inventory(etc: int, *, check_nss: Callable[[int], None] | None = None) -> _Inventory:
    (check_nss if check_nss is not None else _check_nss)(etc)
    try:
        users, groups = _users(_lines(etc, "passwd")), _groups(_lines(etc, "group"))
    except IdentityError:
        raise
    except ValueError:
        raise IdentityError("malformed local passwd or group database") from None
    # Verify a known positive answer too; two null keyed results alone are
    # not evidence that effective NSS can see the authoritative database.
    root_users = [user for user in users if user.uid == 0]
    root_groups = [group for group in groups if group.gid == 0]
    if (
        len(root_users) != 1
        or len(root_groups) != 1
        or _effective_user(0) != root_users[0]
        or _effective_group(0) != root_groups[0]
    ):
        raise IdentityError("cannot verify effective NSS against local UID/GID 0")
    return _Inventory(users, groups)


def _check_shadow(etc: int, name: str, *, exists: bool) -> None:
    count = 0
    try:
        with _trusted_file(etc, "shadow") as handle:
            for line in handle:
                fields = line.rstrip(b"\n").split(b":")
                if fields[0] != name.encode("ascii"):
                    continue
                count += 1
                if not exists or len(fields) != 9 or not fields[1].startswith((b"!", b"*")):
                    raise _manual("conflicting or unlocked local shadow entry")
    except PermissionError:
        raise IdentityError("app identity inspection requires access to local shadow") from None
    if exists and count != 1:
        raise _manual("missing or duplicate locked local shadow entry")


def _group_lock(proof: _Proof) -> str:
    # An invalid, locked password marker, not a password hash. Ties the private
    # group to this reservation even if another group later reuses its name/GID.
    return f"!lhm-{proof.token}"


def _check_gshadow(etc: int, name: str, proof: _Proof | None) -> None:
    app = name.encode("ascii")
    count = 0
    try:
        with _trusted_file(etc, "gshadow") as handle:
            for line in handle:
                fields = line.rstrip(b"\n").split(b":")
                if len(fields) != 4:
                    raise _manual("invalid local gshadow entry")
                group, locked, admins, members = fields
                if app in admins.split(b",") or app in members.split(b","):
                    raise _manual("app account has additional gshadow group privileges")
                if group != app:
                    continue
                count += 1
                if (
                    proof is None
                    or admins
                    or members
                    or locked != _group_lock(proof).encode("ascii")
                ):
                    raise _manual("local gshadow group does not match its per-unit proof")
    except PermissionError:
        raise IdentityError("app identity inspection requires access to local gshadow") from None
    if proof is not None and count != 1:
        raise _manual("missing or duplicate private gshadow group entry")


def _check_identity(
    etc: int, name: str, proof: _Proof | None, inventory: _Inventory, *, creating: bool = False
) -> None:
    users = [user for user in inventory.users if user.name == name]
    groups = [group for group in inventory.groups if group.name == name]
    if any(name in group.members for group in inventory.groups):
        raise _manual("app name is listed in a supplementary group")
    if proof is None:
        if users or groups:
            raise _manual("existing account or group lacks per-unit identity proof")
        _check_shadow(etc, name, exists=False)
        _check_gshadow(etc, name, None)
        _check_effective(name, None, None, None)
        return
    if not users and not creating:
        if proof.stage == "reserved":
            raise _manual("interrupted identity reservation has no provable account")
        raise _manual("committed local account is missing")
    if (
        len(groups) != 1
        or groups[0] != _Group(name, proof.gid, (), True)
        or sum(group.gid == proof.gid for group in inventory.groups) != 1
        or any(user.gid == proof.gid and user.name != name for user in inventory.users)
    ):
        raise _manual("app group is missing or shared")
    if any(user.uid == proof.uid and user.name != name for user in inventory.users):
        raise _manual("app account has a conflicting UID")
    if creating and users:
        raise _manual("account appeared while provisioning its group")
    if not creating and users != [
        _User(name, proof.uid, proof.gid, f"lhm-{proof.token}", _HOME, _SHELL, True)
    ]:
        raise _manual("local account does not match its per-unit identity proof")
    _check_shadow(etc, name, exists=not creating)
    _check_gshadow(etc, name, proof)
    _check_effective(name, users[0] if users else None, groups[0], proof)


def _state_marker_matches(fd: int, token: str) -> bool:
    try:
        return os.getxattr(fd, _STATE_XATTR) == bytes.fromhex(token)
    except OSError as exc:
        if exc.errno == errno.ENODATA:
            return False
        raise _manual("cannot verify trusted state xattr (filesystem or capability)") from None


def _mark_state(fd: int, token: str) -> None:
    try:
        os.setxattr(fd, _STATE_XATTR, bytes.fromhex(token), os.XATTR_CREATE)
    except OSError:
        raise _manual("cannot create trusted state xattr (filesystem or capability)") from None
    if not _state_marker_matches(fd, token):
        raise _manual("could not verify the new trusted state xattr")


def _state_mode(info: os.stat_result, proof: _Proof) -> bool:
    return stat.S_ISDIR(info.st_mode) and (
        info.st_uid,
        info.st_gid,
        stat.S_IMODE(info.st_mode),
    ) == (proof.uid, proof.gid, 0o750)


def _state_identity(parent: int, name: str, proof: _Proof | None) -> tuple[int, int] | None:
    try:
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        if proof is not None and proof.stage == "ready":
            raise _manual("committed app state directory is missing")
        return None
    reason = "existing state path is not the proven app-owned 0750 directory"
    if proof is None or proof.state_token is None or not _state_mode(info, proof):
        raise _manual(reason)
    fd = os.open(name, _DIR, dir_fd=parent)
    try:
        opened = os.fstat(fd)
        if (
            not os.path.samestat(opened, info)
            or not _state_mode(opened, proof)
            or not _state_marker_matches(fd, proof.state_token)
            or not os.path.samestat(opened, os.stat(name, dir_fd=parent, follow_symlinks=False))
        ):
            raise _manual(reason)
    finally:
        os.close(fd)
    return opened.st_dev, opened.st_ino


def _inspect(
    name: str, etc: int, state: int, proof: _Proof | None, inventory: _Inventory
) -> IdentityPlan:
    _check_identity(etc, name, proof, inventory)
    state_identity = _state_identity(state, name, proof)
    return IdentityPlan(
        state_dir=Path("/var/lib") / name,
        create_group=proof is None,
        create_account=proof is None,
        create_state_dir=state_identity is None,
        uid=proof.uid if proof is not None else None,
        gid=proof.gid if proof is not None else None,
        evidence=(
            hashlib.sha256(repr((proof, proof.file_id, state_identity)).encode()).hexdigest()
            if proof is not None and proof.stage == "ready" and state_identity is not None
            else ""
        ),
    )


@contextmanager
def _open_host(*, create_receipts: bool = False) -> Iterator[tuple[int, int, int | None]]:
    with (
        _trusted_dir("etc") as etc,
        _trusted_dir("var", "lib") as state,
        _trusted_dir("etc", "lhm", "app-identities", create=create_receipts) as receipts,
    ):
        if etc is None or state is None:
            raise IdentityError("required /etc or /var/lib directory is missing")
        yield etc, state, receipts


def inspect_identity(name: str, *, unit: str) -> IdentityPlan:
    """Read-only preflight requiring files-only NSS and read access to shadow/gshadow."""
    _validate(name, unit)
    try:
        with _open_host() as (etc, state, receipts):
            if receipts is not None:
                fcntl.flock(receipts, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return _inspect(name, etc, state, _receipts(receipts).get(unit), _inventory(etc))
    except IdentityError:
        raise
    except (OSError, ValueError):
        raise IdentityError("cannot safely inspect app identity or state paths") from None


def _provision(runner: Runner, *args: str) -> None:
    result = runner.run((*_ENV, *args), check=False)
    if not result.ok:
        raise _manual("account provisioning command did not complete successfully")


def _open_private_dir(parent: int, name: str) -> int:
    named = os.stat(name, dir_fd=parent, follow_symlinks=False)
    fd = os.open(name, _DIR, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if (
            info.st_uid != _ROOT_UID
            or stat.S_IMODE(info.st_mode) != 0o700
            or not os.path.samestat(info, named)
        ):
            raise _manual("untrusted app state staging directory")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _create_state(parent: int, name: str, proof: _Proof) -> str:
    # The app cannot reach the prepared directory until the exclusive rename.
    staging = f".lhm-app-{uuid4().hex}"
    os.mkdir(staging, 0o700, dir_fd=parent)
    workspace = _open_private_dir(parent, staging)
    try:
        os.mkdir("state", 0o700, dir_fd=workspace)
        fd = _open_private_dir(workspace, "state")
        try:
            os.fchown(fd, proof.uid, proof.gid)
            os.fchmod(fd, 0o750)
            info = os.fstat(fd)
            if not _state_mode(info, proof) or not os.path.samestat(
                info, os.stat("state", dir_fd=workspace, follow_symlinks=False)
            ):
                raise _manual("app state staging directory changed before publication")
            state_token = uuid4().hex
            _mark_state(fd, state_token)
            os.fsync(fd)
            try:
                _rename_noreplace(workspace, "state", parent, name)
            except FileExistsError:
                raise _manual("state path appeared during exclusive publication") from None
            os.fsync(workspace)
            os.fsync(parent)
            return state_token
        finally:
            os.close(fd)
            try:
                os.rmdir("state", dir_fd=workspace)
            except FileNotFoundError:
                pass
    finally:
        os.close(workspace)
        os.rmdir(staging, dir_fd=parent)


def ensure_identity(
    name: str, *, unit: str, runner: Runner, confirmed: bool, require_fresh: bool = False
) -> IdentityPlan:
    """Ensure and re-verify the identity after confirmation, before any systemd operation."""
    _validate(name, unit)
    if confirmed is not True or runner.dry_run or not mutations_allowed():
        raise IdentityError("app identity provisioning requires a confirmed, non-dry-run apply")
    if os.geteuid() != _ROOT_UID:
        raise IdentityError("app identity provisioning requires root")
    inspect_identity(name, unit=unit)
    try:
        with _open_host(create_receipts=True) as (etc, state, receipts):
            if receipts is None:
                raise IdentityError("missing app identity proof directory")
            fcntl.flock(receipts, fcntl.LOCK_EX | fcntl.LOCK_NB)
            proofs = _receipts(receipts)
            proof = proofs.get(unit)
            if require_fresh and proof is not None:
                raise _manual("fresh enrollment refuses an existing identity proof")
            inventory = _inventory(etc)
            plan = _inspect(name, etc, state, proof, inventory)
            if proof is None:
                proof = inventory.reserve(proofs)
                _write_receipt(receipts, unit, proof)
                _provision(
                    runner,
                    "/usr/sbin/groupadd",
                    "--system",
                    "--gid",
                    str(proof.gid),
                    "--password",
                    _group_lock(proof),
                    "--",
                    name,
                )
                _check_identity(etc, name, proof, _inventory(etc), creating=True)
                _provision(
                    runner,
                    "/usr/sbin/useradd",
                    "--system",
                    "--uid",
                    str(proof.uid),
                    "--gid",
                    str(proof.gid),
                    "--no-user-group",
                    "--no-create-home",
                    "--home-dir",
                    _HOME,
                    "--shell",
                    _SHELL,
                    "--password",
                    "!",
                    "--comment",
                    f"lhm-{proof.token}",
                    "--",
                    name,
                )
                plan = _inspect(name, etc, state, proof, _inventory(etc))
            if proof.stage == "reserved":
                proof = replace(proof, stage="account")
                _write_receipt(receipts, unit, proof)
            if plan.create_state_dir:
                proof = replace(proof, stage="ready", state_token=_create_state(state, name, proof))
                _write_receipt(receipts, unit, proof)
            ready = _inspect(name, etc, state, _receipts(receipts).get(unit), _inventory(etc))
            if (
                ready.create_group
                or ready.create_account
                or ready.create_state_dir
                or (ready.uid, ready.gid) != (proof.uid, proof.gid)
            ):
                raise _manual("app identity or state changed while provisioning")
            return ready
    except IdentityError:
        raise
    except (OSError, ValueError):
        raise _manual("cannot safely finish app identity provisioning") from None
