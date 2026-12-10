#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf 'Usage: %s [--help | --dry-run]\n' "${0##*/}"
    printf '%s\n' 'Install the independent SSH rollback runtime (first install only).' \
        'Run unprivileged after uv sync. --dry-run shows the plan without sudo.'
}

die() { printf 'install-ssh-watchdog: %s\n' "$*" >&2; exit 1; }

dry_run=false
case "$#:${1-}" in
    0:) ;;
    1:--help) usage; exit 0 ;;
    1:--dry-run) dry_run=true ;;
    *) usage >&2; exit 2 ;;
esac
(( EUID != 0 )) || die 'run as an unprivileged user, not with sudo'

project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
repo=$(cd -- "$project/.." && pwd -P)
common=$(dirname -- "${BASH_SOURCE[0]}")/_install_common.sh
commit=$(git -C "$repo" rev-parse --verify 'HEAD^{commit}')
git -C "$repo" show "$commit:lhm/scripts/install-ssh-watchdog.sh" |
    cmp -s -- "${BASH_SOURCE[0]}" - || die 'run the installer from reviewed Git HEAD'
git -C "$repo" show "$commit:lhm/scripts/_install_common.sh" |
    cmp -s -- "$common" - || die 'run the installer from reviewed Git HEAD'
# shellcheck source=lhm/scripts/_install_common.sh
source "$common"

# Git archives preserve symlinks. Refuse them (and anything but Python sources)
# before extracting or sending any archive to the privileged process.
git -C "$repo" ls-tree -rz --full-tree "$commit" -- lhm/src/lhm |
    while IFS= read -r -d '' entry; do
        case "${entry%%$'\t'*}" in
            '100644 blob '*|'100755 blob '*) ;;
            *) die 'committed lhm package contains a non-regular file' ;;
        esac
        [[ ${entry#*$'\t'} == *.py ]] || die 'committed lhm package contains non-Python files'
    done

bundle=$(mktemp -d)
trap 'rm -rf -- "$bundle"' EXIT
trap 'exit 1' HUP INT TERM
mkdir -m 0700 -- "$bundle/src"
git -C "$repo" archive --format=tar "$commit:lhm/src" lhm |
    tar -xf - -C "$bundle/src" --no-same-permissions

discovery=$(cd -- "$project" && uv run --locked --no-sync --no-python-downloads \
    --managed-python python -I -B -c '
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from lhm.modules.ssh_watchdog import _runtime_identity

if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 13):
    raise SystemExit("run uv sync with managed CPython 3.13 first")
if sys.prefix == sys.base_prefix:
    raise SystemExit("run uv sync in the lhm project first")
print(Path(sys.base_prefix).resolve(strict=True))
print(_runtime_identity())
' "$bundle/src") || die 'cannot discover the lhm CLI runtime; check uv sync'
python_prefix=${discovery%%$'\n'*}
identity=${discovery#*$'\n'}
[[ $discovery == *$'\n'* && $identity != *$'\n'* && -n $identity ]] \
    || die 'invalid CLI runtime discovery output'
case "$python_prefix" in
    ''|/|/usr|/usr/local|/opt|[!/]*) die 'expected a standalone CPython installation prefix' ;;
esac
[[ -x "$python_prefix/bin/python3.13" &&
    -f "$python_prefix/lib/python3.13/encodings/__init__.py" ]] \
    || die 'CPython prefix is missing the interpreter or its standard library'

printf 'First install at /opt/lhm-ssh-rollback (no SSH or service changes).\n'
printf '  Copy full CPython image: %q\n  Archive lhm sources from commit: %s\n' \
    "$python_prefix" "$commit"
printf '  Probe for exact CLI identity: %s\n' "$identity"
printf '%s\n' 'The administrator must trust the release, CPython image, and all its symlink targets.' \
    'Do not proceed with an active SSH transaction or concurrent changes to these inputs.'
if "$dry_run"; then
    exit 0
fi

printf 'Proceed with sudo? Type y: '
if [[ ! -t 0 ]] || ! IFS= read -r answer || [[ $answer != y ]]; then
    printf '\nAborted.\n' >&2
    exit 3
fi

# Assemble and dereference inputs as the unprivileged caller so root never
# traverses or copies paths from the user's checkout or home directory.
bad=$(find -L "$python_prefix" ! -type d ! -type f -print -quit) \
    || die 'cannot inspect CPython image'
[[ -z $bad ]] || die 'CPython image contains a special file or a dangling link'
tar --dereference --hard-dereference --transform='s,^\.,python,' \
    -cf "$bundle/artifact.tar" -C "$python_prefix" .
tar -rf "$bundle/artifact.tar" -C "$bundle" src
digest=$(sha256sum < "$bundle/artifact.tar")
digest=${digest%% *}

# Keep the archive on stdin and the script in fixed code; root never opens an
# archive or CPython tree by a path in the user checkout or temp directory.
rename_py=$(lhm_rename_noreplace_py 'install-ssh-watchdog' 'cannot atomically publish runtime' 'False')
root_script=$(
    cat <<'ROOT'
set -euo pipefail
umask 077
cd /
identity=$1
digest=$2
opt=/opt
run=/run
dest=$opt/lhm-ssh-rollback
state=$run/lhm-ssh-rollback

ROOT
    lhm_root_helpers 'install-ssh-watchdog'
    cat <<'ROOT'

check_available() {
    local found
    trusted_dir /
    trusted_dir "$opt"
    trusted_dir "$run"
    found=$(entry "$run" lhm-ssh-rollback)
    if [[ -n $found ]]; then
        trusted_dir "$state"
        found=$(entry "$state" pending.json)
        [[ -z $found ]] || die 'an SSH rollback transaction is pending'
    fi
    found=$(entry "$opt" lhm-ssh-rollback)
    [[ -z $found ]] || die "destination already exists: $dest"
}

check_available
stage=$(mktemp -d -- "$opt/.lhm-ssh-rollback.XXXXXXXX")
chmod 00700 -- "$stage"
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
max_bytes=$((256 * 1024 * 1024))
head -c "$((max_bytes + 1))" > "$stage/source.tar"
(( $(stat -c %s -- "$stage/source.tar") <= max_bytes )) || die 'source archive is too large'
actual=$(sha256sum < "$stage/source.tar")
[[ ${actual%% *} == "$digest" ]] || die 'source archive digest mismatch'

runtime=$stage/runtime
mkdir -m 0700 -- "$runtime"
/usr/bin/python3 -I -S -B - "$stage/source.tar" "$runtime" "$max_bytes" <<'PY'
ROOT
    lhm_extract_tar_py 'install-ssh-watchdog' 'watchdog'
    cat <<'ROOT'
PY
rm -- "$stage/source.tar"
chmod -R go-w,a-s,a-t -- "$runtime"

bad=$(find -P "$runtime" \( ! -uid 0 -o -perm /7022 \
    -o \( ! -type d ! -type f \) -o \( -type f -links +1 \) \) -print -quit)
[[ -z $bad ]] || die 'staged runtime contains an untrusted path'
bad=$(find -P "$runtime/src" -type f ! -name '*.py' -print -quit)
[[ -z $bad && -f "$runtime/src/lhm/__init__.py" &&
    -f "$runtime/src/lhm/modules/ssh_watchdog.py" ]] || die 'invalid staged worker sources'

# Match the launcher's isolated prefix checks and probe the real worker.
"$runtime/python/bin/python3.13" -I -S -B -c '
import sys
src, op, txid = sys.argv[1:]
prefix = sys.executable.rsplit("/", 2)[0]
if (
    sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 13)
    or (sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix) != (prefix,) * 4
    or not all(p.startswith(prefix + "/") for p in sys.path)
):
    raise SystemExit("invalid SSH rollback interpreter prefix")
sys.path.append(src)
from lhm.modules.ssh_watchdog import main
raise SystemExit(main(op, txid))
' "$runtime/src" probe 00000000000000000000000000000000 > "$stage/probe"
printf '%s\n' "$identity" | cmp -s -- "$stage/probe" - \
    || die 'worker protocol/schema or source fingerprint mismatch'

check_available
# Never fall back to a separate existence check and rename.
"$runtime/python/bin/python3.13" -I -S -B -c '
ROOT
    printf '%s\n' "$rename_py"
    cat <<'ROOT'
' "$runtime" "$dest"
found=$(entry "$stage" runtime)
[[ -z $found ]] || die "destination was not published: $dest"
printf 'Installed %s\n' "$dest"
ROOT
)
sudo -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
    /bin/bash -c "$root_script" bash "$identity" "$digest" < "$bundle/artifact.tar"
