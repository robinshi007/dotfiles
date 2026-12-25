#!/bin/bash
set -euo pipefail

usage() {
    printf 'Usage: %s [--help | [--update] [--dry-run]]\n' "${0##*/}"
    printf '%s\n' 'Install or update the LHM CLI at /opt/lhm/bin/lhm (default: first install).' \
        'Run unprivileged from a reviewed Git HEAD. --dry-run does not build or use sudo.'
}

die() { printf 'install-cli: %s\n' "$*" >&2; exit 1; }

dry_run=false
mode=install
case "$#:${1-}:${2-}" in
    0::) ;;
    1:--help:) usage; exit 0 ;;
    1:--dry-run:) dry_run=true ;;
    1:--update:) mode=update ;;
    2:--update:--dry-run) mode=update; dry_run=true ;;
    *) usage >&2; exit 2 ;;
esac
(( EUID != 0 )) || die 'run as an unprivileged user, not with sudo'
umask 077

repo=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
common=$(dirname -- "${BASH_SOURCE[0]}")/_install_common.sh
commit=$(git -C "$repo" rev-parse --verify 'HEAD^{commit}')
git -C "$repo" show "$commit:lhm/scripts/install-cli.sh" |
    cmp -s -- "${BASH_SOURCE[0]}" - || die 'run the installer from reviewed Git HEAD'
git -C "$repo" show "$commit:lhm/scripts/_install_common.sh" |
    cmp -s -- "$common" - || die 'run the installer from reviewed Git HEAD'
# shellcheck source=lhm/scripts/_install_common.sh
source "$common"

python=/usr/bin/python3.13
"$python" -I -S -B -c '
import ensurepip
import sys
import venv

if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 13):
    raise SystemExit(1)
' || die 'need Debian 13 system Python: sudo apt install python3.13 python3.13-venv'

git -C "$repo" show "$commit:lhm/pyproject.toml" |
    "$python" -I -S -B -c '
import sys
import tomllib

project = tomllib.loads(sys.stdin.read())["project"]
if project["requires-python"] != "==3.13.*":
    raise SystemExit(1)
' || die 'review and commit the Python 3.13 migration before installing'

have_pyproject=false
have_constraints=false
have_py=false
have_tmpl=false
while IFS= read -r -d '' entry; do
    case "${entry%% *}:${entry#*$'\t'}" in
        100644:lhm/pyproject.toml) have_pyproject=true ;;
        100644:lhm/build-constraints.txt) have_constraints=true ;;
        100644:lhm/src/lhm/*.py|100755:lhm/src/lhm/*.py) have_py=true ;;
        100644:lhm/templates/*.tmpl|100755:lhm/templates/*.tmpl) have_tmpl=true ;;
        *) die 'committed build inputs contain an unexpected file' ;;
    esac
done < <(
    git -C "$repo" ls-tree -rz --full-tree "$commit" -- \
        lhm/pyproject.toml lhm/build-constraints.txt lhm/src/lhm lhm/templates
)
wait "$!"
"$have_pyproject" && "$have_constraints" && "$have_py" && "$have_tmpl" \
    || die 'committed build inputs are missing required files'

command -v uv >/dev/null || die 'install uv to build the wheel as an unprivileged user'
if [[ $mode == update ]]; then
    confirmation='Update with this wheel'
    printf 'Update /opt/lhm/bin/lhm (no helper or system configuration changes).\n'
    printf '%s\n' \
        '  Pause LHM automation and prevent new SSH transactions before applying.' \
        '  Refuse an untrusted install or pending SSH transaction; retain the prior launcher and venv.'
else
    confirmation='Install this wheel'
    printf 'First install at /opt/lhm/bin/lhm (no helper or system configuration changes).\n'
fi
printf '  Build a wheel unprivileged from reviewed Git HEAD: %s\n' "$commit"
printf '  Install offline into a venv from %s after confirming the wheel digest.\n' "$python"
if "$dry_run"; then
    exit 0
fi
if [[ ! -t 0 || ! -t 2 ]]; then
    printf 'Aborted: confirmation requires a terminal.\n' >&2
    exit 3
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
mkdir -- "$work/src" "$work/dist"
git -C "$repo" archive --format=tar "$commit" -- lhm/pyproject.toml lhm/build-constraints.txt lhm/src/lhm lhm/templates |
    tar -xf - -C "$work/src" --strip-components=1 --no-same-permissions
manifest=$("$python" -I -S -B -c '
import hashlib
import json
import sys
from pathlib import Path

templates = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
             for p in Path(sys.argv[1]).glob("*.tmpl")}
if not templates:
    raise SystemExit("no committed templates to verify")
print(json.dumps(templates))
' "$work/src/templates")

uv --no-config build --wheel --no-sources --no-managed-python --no-python-downloads \
    --build-constraints "$work/src/build-constraints.txt" --require-hashes \
    --python "$python" --out-dir "$work/dist" "$work/src"
shopt -s nullglob
wheels=("$work/dist/"*.whl)
(( ${#wheels[@]} == 1 )) || die 'expected exactly one wheel'
wheel=${wheels[0]}
name=${wheel##*/}
[[ -f $wheel && ! -L $wheel && $name =~ ^lhm-[0-9][a-zA-Z0-9_.]*-py3-none-any\.whl$ ]] \
    || die 'expected a regular, pure-Python LHM wheel'
digest=$(sha256sum < "$wheel")
digest=${digest%% *}

printf '%s from reviewed commit %s?\n  %s (SHA-256: %s)\nType y: ' \
    "$confirmation" "$commit" "$name" "$digest" >&2
if ! IFS= read -r answer || [[ $answer != y ]]; then
    printf '\nAborted.\n' >&2
    exit 3
fi

root_script=$(
    cat <<'ROOT'
set -euo pipefail
umask 022
cd /
opt=/opt
run=/run
etc=/etc
dest=$opt/lhm
name=$1 digest=$2 manifest=$3 mode=$4 commit=$5

ROOT
    lhm_root_helpers 'install-cli'
    cat <<'ROOT'

take_lock() {
    local path=$1 found fd
    if [[ ! -e $path && ! -L $path ]]; then
        # Concurrent creators must open the same inode; never truncate or remove it.
        (umask 077; set -C; : > "$path") 2>/dev/null || :
    fi
    found=$(find -P "$path" -maxdepth 0 -type f -uid 0 -links 1 -perm 0600 -printf x) \
        || die "cannot inspect lock: $path"
    [[ $found == x ]] || die "untrusted lock: $path"
    exec {fd}< "$path"
    flock -n -x "$fd" || die "$2"
}

check_no_pending_ssh() {
    local state=$run/lhm-ssh-rollback found
    found=$(entry "$run" lhm-ssh-rollback) || exit 1
    if [[ -n $found ]]; then
        trusted_dir "$state"
        [[ $(stat -c %a -- "$state") == 700 ]] || die "untrusted SSH state directory: $state"
        found=$(entry "$state" pending.json) || exit 1
        [[ -z $found ]] || die 'an SSH rollback transaction is pending'
    fi
}

lock_ssh() {
    # Cooperate with lhm.core.files.locked_target(SSHD_DROPIN) without loading LHM.
    # Hosts without sshd may have no drop-in directory to lock.
    local dir=$etc found part
    trusted_dir "$dir"
    for part in ssh sshd_config.d; do
        found=$(entry "$dir" "$part") || exit 1
        [[ -n $found ]] || return 0
        dir=$dir/$part
        trusted_dir "$dir"
    done
    take_lock "$dir/.99-lhm.conf.lhm.lock" 'an SSH operation is active; retry after it finishes'
}

launcher_text() {
    cat <<'LAUNCH'
#!/bin/sh
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
LAUNCH
    printf 'exec "%s" -I -B -c '\''from lhm.cli import main; raise SystemExit(main())'\'' "$@"\n' "$1"
}

expect_link() {
    local found
    found=$(find -P "$1" -maxdepth 0 -type l -lname "$2" -printf x) \
        || die "cannot inspect venv link: $1"
    [[ $found == x ]] || die "unexpected venv link: $1"
}

verify_tree() {
    local venv=$1 tree=$2 bad python=$1/bin/python3.13 lib64=$1/lib64
    trusted_dir "$venv"
    trusted_dir "$venv/bin"
    expect_link "$python" "$system_python"
    expect_link "$venv/bin/python3" python3.13
    expect_link "$venv/bin/python" python3.13
    if [[ -e $lib64 || -L $lib64 ]]; then
        expect_link "$lib64" lib
        trusted_dir "$venv/lib"
    fi
    bad=$(find -P "$tree" \( ! -uid 0 -o \
        \( ! -type l -perm /7022 \) -o \( -type f -links +1 \) -o \
        \( ! -type d ! -type f ! \( -type l \
            \( -path "$python" -o -path "$venv/bin/python3" -o \
               -path "$venv/bin/python" -o -path "$lib64" \) \) \) \) -printf x -quit) \
        || die "cannot inspect venv tree: $tree"
    [[ -z $bad ]] || die 'untrusted installed path'
}

check_active_launcher() {
    local found line target id
    found=$(find -P "$launcher" -maxdepth 0 -type f -uid 0 -links 1 -perm 0755 -printf x) \
        || die "cannot inspect active launcher: $launcher"
    [[ $found == x ]] || die "untrusted active launcher: $launcher"
    line=$(sed -n '4p' -- "$launcher")
    target=${line#'exec "'}
    target=${target%%'"'*}
    case "$target" in
        "$dest/venv/bin/python3.13") ;;
        "$releases/"*/venv/bin/python3.13)
            id=${target#"$releases/"}
            id=${id%/venv/bin/python3.13}
            [[ $id =~ ^([0-9a-f]{40}|[0-9a-f]{64})\.[a-zA-Z0-9]{8}$ ]] \
                || die 'unrecognized active release'
            trusted_dir "$releases"
            trusted_dir "$releases/$id"
            ;;
        *) die 'unrecognized active launcher' ;;
    esac
    launcher_text "$target" | cmp -s -- "$launcher" - || die 'unrecognized active launcher'
    local old_venv=${target%/bin/python3.13}
    verify_tree "$old_venv" "$old_venv"
    [[ -f $old_venv/pyvenv.cfg && -f $old_venv/lib/python3.13/site-packages/lhm/cli.py ]] \
        || die 'active venv is incomplete'
}

trusted_dir /
trusted_dir "$opt"
trusted_dir /usr
trusted_dir /usr/bin
system_python=/usr/bin/python3.13
found=$(find -P "$system_python" -maxdepth 0 -type f -uid 0 -perm -0100 ! -perm /7022 -printf x)
[[ $found == x ]] || die "untrusted system interpreter: $system_python"
[[ $name =~ ^lhm-[0-9][a-zA-Z0-9_.]*-py3-none-any\.whl$ && $digest =~ ^[0-9a-f]{64}$ ]] \
    || die 'invalid wheel name or digest'
launcher=$dest/bin/lhm
stage= release= switching=false
cleanup() {
    if [[ $mode == update ]]; then
        # os.replace consumes the candidate only if it publishes. Never remove
        # the active release, even if a signal arrives just after the switch.
        if [[ -n $release ]] && { ! "$switching" || [[ -e $candidate ]]; }; then
            rm -rf -- "$release"
        fi
        if [[ -n $stage ]]; then
            rm -rf -- "$stage"
        fi
    elif [[ $(stat -c '%d:%i:%a' -- "$dest") == "$private_inode:700" ]]; then
        rm -rf -- "$dest"
    fi
}

if [[ $mode == update ]]; then
    [[ $commit =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] || die 'invalid release commit'
    trusted_dir "$run"
    take_lock "$run/lhm-cli-update.lock" 'another CLI update is active'
    check_no_pending_ssh
    found=$(entry "$opt" lhm) || exit 1
    [[ -n $found ]] || die "no existing CLI install: $dest"
    trusted_dir "$dest"
    [[ $(stat -c %a -- "$dest") == 755 ]] || die "not a published CLI install: $dest"
    trusted_dir "$dest/bin"
    releases=$dest/releases
    check_active_launcher
    found=$(entry "$dest" releases) || exit 1
    if [[ -z $found ]]; then
        mkdir -m 00755 -- "$releases"
    fi
    trusted_dir "$releases"
    [[ $(stat -c %a -- "$releases") == 755 ]] || die "releases directory must be mode 0755: $releases"
    trap cleanup EXIT
    trap 'exit 1' HUP INT TERM
    stage=$(mktemp -d -- "$dest/bin/.lhm-update.XXXXXXXX")
    candidate=$stage/lhm
    release=$(mktemp -d -- "$releases/$commit.XXXXXXXX")
    chmod 00700 -- "$release"
    venv=$release/venv
    tree=$release
else
    # The extra leading zero tells GNU mkdir not to retain inherited setgid.
    mkdir -m 00700 -- "$dest" || die "cannot create $dest (existing destinations are not replaced)"
    private_inode=$(stat -c '%d:%i' -- "$dest")
    # Mode 0755 publishes a first install; do not clean it up after that.
    trap cleanup EXIT
    trap 'exit 1' HUP INT TERM
    stage=$dest/.install
    mkdir -m 0700 -- "$stage"
    candidate=$launcher
    venv=$dest/venv
    tree=$dest
fi
export HOME=$stage TMPDIR=$stage PIP_CONFIG_FILE=/dev/null
max_bytes=$((32 * 1024 * 1024))
timeout -k 5s 60s head -c "$((max_bytes + 1))" > "$stage/$name"
(( $(stat -c %s -- "$stage/$name") <= max_bytes )) || die 'wheel is too large'
actual=$(sha256sum < "$stage/$name")
[[ ${actual%% *} == "$digest" ]] || die 'wheel digest mismatch'

python=$venv/bin/python3.13
"$system_python" -I -S -B -m venv --symlinks --without-pip "$venv" \
    || die 'cannot create venv; on Debian 13: sudo apt install python3.13 python3.13-venv'
verify_tree "$venv" "$tree"
"$python" -I -B -m ensurepip --default-pip \
    || die 'cannot bootstrap pip; on Debian 13: sudo apt install python3.13 python3.13-venv'
"$python" -I -B -m pip --isolated --disable-pip-version-check --no-cache-dir install \
    --no-index --no-deps --only-binary=:all: --no-compile --no-input "$stage/$name"

if [[ $mode == install ]]; then
    mkdir -- "$dest/bin"
fi
launcher_text "$python" > "$candidate"
chmod 0755 -- "$candidate"

verify_tree "$venv" "$tree"
timeout -k 5s 30s "$python" -I -B - "$manifest" <<'PY'
import hashlib
import json
import sys
import sysconfig
from pathlib import Path

from lhm.core.files import TEMPLATES_DIR

expected_dir = Path(sysconfig.get_path("purelib")) / "lhm/templates"
if TEMPLATES_DIR != expected_dir:
    raise SystemExit("install-cli: template directory is not in the installed package")
templates = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
             for p in expected_dir.glob("*.tmpl")}
if not templates or templates != json.loads(sys.argv[1]):
    raise SystemExit("install-cli: installed templates do not match the committed templates")
PY
timeout -k 5s 30s "$candidate" --help >/dev/null || die 'installed CLI probe failed'
if [[ $mode == update ]]; then
    lock_ssh
    check_no_pending_ssh
    cp --preserve=mode -- "$launcher" "$release/previous-lhm"
    chmod 0755 -- "$release"
    switching=true
    "$system_python" -I -S -B - "$release" "$candidate" "$launcher" <<'PY'
import os
import sys

release, candidate, launcher = sys.argv[1:]
releases = os.path.dirname(release)
stage = os.path.dirname(candidate)
bin_dir = os.path.dirname(launcher)

def sync(path, *, directory=False):
    flags = os.O_RDONLY | os.O_NOFOLLOW
    fd = os.open(path, flags | (os.O_DIRECTORY if directory else 0))
    try:
        os.fsync(fd)
    except OSError as exc:
        raise OSError(exc.errno, exc.strerror, path) from exc
    finally:
        os.close(fd)

def sync_tree(path):
    with os.scandir(path) as entries:
        for entry in entries:
            if entry.is_dir(follow_symlinks=False):
                sync_tree(entry.path)
            elif not entry.is_symlink():
                sync(entry.path)
    sync(path, directory=True)

try:
    # Persist the venv and rollback copy, then their directory entries, including
    # a newly created releases/ in the install root. Sync each filesystem involved.
    sync_tree(release)
    sync(releases, directory=True)
    sync(os.path.dirname(releases), directory=True)
    sync(candidate)
    sync(stage, directory=True)
    sync(bin_dir, directory=True)
except OSError as exc:
    sys.exit(f"install-cli: cannot persist update before switch: {exc}")

try:
    # Stage is inside bin/; never fall back to copying, even if rename fails (e.g. EXDEV).
    os.replace(candidate, launcher)
except OSError as exc:
    sys.exit(f"install-cli: cannot atomically switch launcher: {exc}")

try:
    sync(bin_dir, directory=True)
    sync(stage, directory=True)
except OSError as exc:
    sys.exit(f"install-cli: launcher switched but persistence could not be confirmed: {exc}\n"
             f"Prior launcher for manual rollback: {release}/previous-lhm")
PY
    printf 'Updated %s\nPrior launcher for manual rollback: %s\n' "$launcher" "$release/previous-lhm"
else
    rm -rf -- "$stage"
    chmod 0755 -- "$dest"
    printf 'Installed %s\n' "$launcher"
fi
ROOT
)
/usr/bin/sudo -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
    /usr/bin/bash -c "$root_script" bash "$name" "$digest" "$manifest" "$mode" "$commit" < "$wheel"
