#!/bin/bash
set -euo pipefail

usage() {
    printf 'Usage: %s [--help | --dry-run]\n' "${0##*/}"
    printf '%s\n' 'First install of the LHM CLI at /opt/lhm/bin/lhm.' \
        'Run unprivileged from a reviewed Git HEAD. --dry-run does not build or use sudo.'
}

die() { printf 'install-cli: %s\n' "$*" >&2; exit 1; }

dry_run=false
case "$#:${1-}" in
    0:) ;;
    1:--help) usage; exit 0 ;;
    1:--dry-run) dry_run=true ;;
    *) usage >&2; exit 2 ;;
esac
(( EUID != 0 )) || die 'run as an unprivileged user, not with sudo'
umask 077

repo=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
commit=$(git -C "$repo" rev-parse --verify 'HEAD^{commit}')
git -C "$repo" show "$commit:lhm/scripts/install-cli.sh" |
    cmp -s -- "${BASH_SOURCE[0]}" - || die 'run the installer from reviewed Git HEAD'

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

git -C "$repo" ls-tree -rz --full-tree "$commit" -- \
    lhm/pyproject.toml lhm/src/lhm lhm/templates |
    while IFS= read -r -d '' entry; do
        case "${entry%% *}:${entry#*$'\t'}" in
            100644:lhm/pyproject.toml|100644:lhm/src/lhm/*.py|100755:lhm/src/lhm/*.py|\
            100644:lhm/templates/*.tmpl|100755:lhm/templates/*.tmpl) ;;
            *) die 'committed build inputs contain an unexpected file' ;;
        esac
    done

command -v uv >/dev/null || die 'install uv to build the wheel as an unprivileged user'
printf 'First install at /opt/lhm/bin/lhm (no helper or system configuration changes).\n'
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
git -C "$repo" archive --format=tar "$commit" -- lhm/pyproject.toml lhm/src/lhm lhm/templates |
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

printf 'Install this wheel from reviewed commit %s?\n  %s (SHA-256: %s)\nType y: ' \
    "$commit" "$name" "$digest" >&2
if ! IFS= read -r answer || [[ $answer != y ]]; then
    printf '\nAborted.\n' >&2
    exit 3
fi

root_script=$(cat <<'ROOT'
set -euo pipefail
umask 022
cd /
opt=/opt
dest=$opt/lhm
name=$1 digest=$2 manifest=$3

die() { printf 'install-cli: %s\n' "$*" >&2; exit 1; }
trusted_dir() {
    local found
    found=$(find -P "$1" -maxdepth 0 -type d -uid 0 ! -perm /022 -printf x) \
        || die "cannot inspect $1"
    [[ $found == x ]] || die "untrusted directory: $1"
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
# The extra leading zero tells GNU mkdir not to retain inherited setgid.
mkdir -m 00700 -- "$dest" || die "cannot create $dest (existing destinations are not replaced)"
private_inode=$(stat -c '%d:%i' -- "$dest")
# Only the process that created the directory can clean it up. Mode 0755 is
# the publication point; a signal after that must not remove the install.
cleanup() {
    if [[ $(stat -c '%d:%i:%a' -- "$dest") == "$private_inode:700" ]]; then
        rm -rf -- "$dest"
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

stage=$dest/.install
mkdir -m 0700 -- "$stage"
export HOME=$stage TMPDIR=$stage PIP_CONFIG_FILE=/dev/null
max_bytes=$((32 * 1024 * 1024))
timeout -k 5s 60s head -c "$((max_bytes + 1))" > "$stage/$name"
(( $(stat -c %s -- "$stage/$name") <= max_bytes )) || die 'wheel is too large'
actual=$(sha256sum < "$stage/$name")
[[ ${actual%% *} == "$digest" ]] || die 'wheel digest mismatch'

venv=$dest/venv
python=$venv/bin/python3.13
expect_link() {
    local found
    found=$(find -P "$1" -maxdepth 0 -type l -lname "$2" -printf x) \
        || die "cannot inspect venv link: $1"
    [[ $found == x ]] || die "unexpected venv link: $1"
}
verify_tree() {
    local bad lib64=$venv/lib64
    expect_link "$python" "$system_python"
    expect_link "$venv/bin/python3" python3.13
    expect_link "$venv/bin/python" python3.13
    if [[ -e $lib64 || -L $lib64 ]]; then
        expect_link "$lib64" lib
        [[ -d $venv/lib && ! -L $venv/lib ]] || die 'unexpected venv library directory'
    fi
    bad=$(find -P "$dest" \( ! -uid 0 -o \
        \( ! -type l -perm /7022 \) -o \
        \( ! -type d ! -type f ! \( -type l \
            \( -path "$python" -o -path "$venv/bin/python3" -o \
               -path "$venv/bin/python" -o -path "$lib64" \) \) \) \) -printf x -quit)
    [[ -z $bad ]] || die 'untrusted installed path'
}

"$system_python" -I -S -B -m venv --symlinks --without-pip "$venv" \
    || die 'cannot create venv; on Debian 13: sudo apt install python3.13 python3.13-venv'
verify_tree
"$python" -I -B -m ensurepip --default-pip \
    || die 'cannot bootstrap pip; on Debian 13: sudo apt install python3.13 python3.13-venv'
"$python" -I -B -m pip --isolated --disable-pip-version-check --no-cache-dir install \
    --no-index --no-deps --only-binary=:all: --no-compile --no-input "$stage/$name"

mkdir -- "$dest/bin"
{
    cat <<'LAUNCH'
#!/bin/sh
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
LAUNCH
    printf 'exec "%s" -I -B -c '\''from lhm.cli import main; raise SystemExit(main())'\'' "$@"\n' \
        "$python"
} > "$dest/bin/lhm"
chmod 0755 -- "$dest/bin/lhm"

verify_tree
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
timeout -k 5s 30s "$dest/bin/lhm" --help >/dev/null || die 'installed CLI probe failed'
rm -rf -- "$stage"
chmod 0755 -- "$dest"
printf 'Installed %s\n' "$dest/bin/lhm"
ROOT
)
/usr/bin/sudo -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
    /usr/bin/bash -c "$root_script" bash "$name" "$digest" "$manifest" < "$wheel"
