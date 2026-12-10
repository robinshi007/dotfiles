# shellcheck shell=bash
# Shared helpers for lhm/scripts/install-*.sh.
# Callers must verify both themselves and this file against committed Git HEAD
# before sourcing it.

lhm_root_helpers() {
    local label=$1
    printf "die() { printf '%s: %%s\\n' \"\$*\" >&2; exit 1; }\n" "$label"
    cat <<'HELPERS'
trusted_dir() {
    local found
    found=$(find -P "$1" -maxdepth 0 -type d -uid 0 ! -perm /022 -printf x) \
        || die "cannot inspect $1"
    [[ $found == x ]] || die "untrusted directory: $1"
}

# Enumerate an inspected parent: unlike test -e, this sees dangling links and
# distinguishes an absent entry from a failed inspection.
entry() {
    find -P "$1" -mindepth 1 -maxdepth 1 -name "$2" -printf x -quit \
        || die "cannot inspect $1"
}
HELPERS
}

lhm_extract_tar_py() {
    local label=$1 mode=$2
    cat <<PY
import shutil
import sys
import tarfile
from pathlib import Path

archive_path = Path(sys.argv[1])
root = Path(sys.argv[2])
max_bytes = int(sys.argv[3])
label = ${label@Q}
mode = ${mode@Q}
allowed_roots = {"python", "src"} if mode == "watchdog" else {"python", "src", "templates", "entry.py"}
size = 0
with tarfile.open(archive_path, "r:") as archive:
    for count, member in enumerate(archive, start=1):
        parts = member.name.split("/")
        size += member.size
        if (
            count > 32768
            or not 0 <= size <= max_bytes
            or parts[0] not in allowed_roots
            or any(part in {"", ".", ".."} for part in parts)
            or member.type not in {tarfile.DIRTYPE, tarfile.REGTYPE}
            or member.sparse is not None
            or not 0 <= member.size <= max_bytes
            or (parts[0] == "entry.py" and (len(parts) != 1 or not member.isfile()))
            or (parts[0] == "src" and len(parts) > 1 and parts[1] != "lhm")
            or (parts[0] == "src" and member.isfile() and not member.name.endswith(".py"))
            or (parts[0] == "templates" and member.isfile() and not member.name.endswith(".tmpl"))
        ):
            raise SystemExit(f"{label}: unsafe artifact entry")
        out = root.joinpath(*parts)
        if member.isdir():
            out.mkdir(mode=0o700, exist_ok=(mode == "watchdog"))
        else:
            if mode == "watchdog":
                out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with archive.extractfile(member) as source, out.open("xb") as dest:
                shutil.copyfileobj(source, dest)
            if member.mode & 0o100:
                out.chmod(0o700)
PY
}

lhm_rename_noreplace_py() {
    local label=$1 error_prefix=$2 fsync_src=$3
    cat <<PY
import ctypes
import os
import sys

try:
    renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
except AttributeError:
    raise SystemExit("${label}: atomic no-replace rename is unavailable")

renameat2.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
renameat2.restype = ctypes.c_int
AT_FDCWD, RENAME_NOREPLACE = -100, 1
src, dest = map(os.fsencode, sys.argv[1:])
if ${fsync_src}:
    fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
if renameat2(AT_FDCWD, src, AT_FDCWD, dest, RENAME_NOREPLACE) != 0:
    error = os.strerror(ctypes.get_errno())
    raise SystemExit(f"${label}: ${error_prefix}: {error}")
dir_fd = os.open(os.path.dirname(dest), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
try:
    os.fsync(dir_fd)
finally:
    os.close(dir_fd)
PY
}
