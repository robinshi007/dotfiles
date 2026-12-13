#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf 'Usage: %s [--dry-run] [--upgrade --from <reviewed-old-commit>]\n' "${0##*/}"
    printf '%s\n' 'Install or upgrade the independent APT security worker.' \
        'Run unprivileged after uv sync. --dry-run shows the plan without sudo.'
}

die() { printf 'install-apt-security: %s\n' "$*" >&2; exit 1; }

dry_run=false
upgrade=false
old=
while (($#)); do
    case "$1" in
        --help) usage; exit 0 ;;
        --dry-run) dry_run=true ;;
        --upgrade) upgrade=true ;;
        --from)
            [[ -z $old && ${2-} =~ ^[0-9a-fA-F]{7,64}$ ]] || { usage >&2; exit 2; }
            old=$2
            shift ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done
if [[ $upgrade == true && -z $old || $upgrade == false && -n $old ]]; then
    usage >&2
    exit 2
fi
(( EUID != 0 )) || die 'run as an unprivileged user, not with sudo'
umask 077

project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
repo=$(cd -- "$project/.." && pwd -P)
common=$(dirname -- "${BASH_SOURCE[0]}")/_install_common.sh
helper=$(dirname -- "${BASH_SOURCE[0]}")/_apt_upgrade.py
commit=$(git -C "$repo" rev-parse --verify 'HEAD^{commit}')
if "$upgrade"; then
    old=$(git -C "$repo" rev-parse --verify "$old^{commit}")
fi
helper_source=$(git -C "$repo" show "$commit:lhm/scripts/_apt_upgrade.py")
printf '%s\n' "$helper_source" |
    cmp -s -- "$helper" - || die 'run the installer from reviewed Git HEAD'
git -C "$repo" show "$commit:lhm/scripts/install-apt-security.sh" |
    cmp -s -- "${BASH_SOURCE[0]}" - || die 'run the installer from reviewed Git HEAD'
common_source=$(git -C "$repo" show "$commit:lhm/scripts/_install_common.sh" && printf .)
common_source=${common_source%.}
printf '%s' "$common_source" |
    cmp -s -- "$common" - || die 'run the installer from reviewed Git HEAD'
# shellcheck source=lhm/scripts/_install_common.sh
source <(printf '%s' "$common_source")

python=$(cd -- "$project" && uv python find --system --managed-python \
    --no-python-downloads --resolve-links cpython@3.13) \
    || die 'cannot discover the lhm Python image; check uv sync'
[[ $python == /* && $python != *$'\n'* && -x $python ]] \
    || die 'uv did not return a standalone CPython interpreter'

python_prefix=$("$python" -I -S -B -c '
import sys
from pathlib import Path

prefix = str(Path(sys.argv[1]).parent.parent)
if (
    sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 13)
    or sys.executable != sys.argv[1] or sys.executable != prefix + "/bin/python3.13"
    or (sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix) != (prefix,) * 4
    or not all(path.startswith(prefix + "/") for path in sys.path)
):
    raise SystemExit("expected a standalone managed CPython 3.13 interpreter")
print(prefix)
' "$python") || die 'cannot validate the lhm Python image'
case "$python_prefix" in
    ''|/|/usr|/usr/local|/opt|[!/]*) die 'expected a standalone CPython installation prefix' ;;
esac
[[ $python_prefix != *$'\n'* && -x "$python_prefix/bin/python3.13" &&
    -f "$python_prefix/lib/python3.13/encodings/__init__.py" ]] \
    || die 'CPython prefix is missing the interpreter or its standard library'

for release in "$commit" ${old:+"$old"}; do
    git -C "$repo" ls-tree -rz --full-tree "$release" -- lhm/src/lhm lhm/templates |
    while IFS= read -r -d '' entry; do
        case "${entry%%$'\t'*}:${entry#*$'\t'}" in
            '100644 blob '*:lhm/src/lhm/*.py|'100755 blob '*:lhm/src/lhm/*.py|\
            '100644 blob '*:lhm/templates/*.tmpl|'100755 blob '*:lhm/templates/*.tmpl) ;;
            *) die 'committed worker tree contains an unexpected file' ;;
        esac
    done
done

if "$upgrade"; then
    printf 'Upgrade /usr/local/libexec/lhm-apt-security from reviewed commit %s\n' "$old"
    printf '%s\n' 'Verify under the APT control lock; replace only the launcher and retain the old runtime.'
    printf '%s\n' 'Upgrade requires an exact match to the same reviewed managed CPython image.'
else
    printf 'First install at /usr/local/libexec/lhm-apt-security (no APT or timer changes).\n'
fi
printf '  Bundle managed CPython image: %q\n  Archive sources and templates from HEAD: %s\n' \
    "$python_prefix" "$commit"
printf '%s\n' 'Deploy only from a reviewed commit containing both installer and worker.' \
    'Verify the CPython image and all its symlink targets; do not modify them during installation.'
if "$dry_run"; then
    exit 0
fi

printf 'Proceed with sudo? Type y: '
if [[ ! -t 0 ]] || ! IFS= read -r answer || [[ $answer != y ]]; then
    printf '\nAborted.\n' >&2
    exit 3
fi

# Assemble and dereference inputs as the caller, never by following an
# unprivileged path from the privileged process.
bundle=$(mktemp -d)
trap 'rm -rf -- "$bundle"' EXIT
trap 'exit 1' HUP INT TERM
archive_release() {
    git -C "$repo" archive --format=tar "$1" lhm/src/lhm lhm/templates |
        tar -xf - -C "$2" --strip-components=1 --no-same-permissions || return 1
    /usr/bin/python3 -I -S -B -c "$helper_source" manifest "$2"
}
manifest=$(archive_release "$commit" "$bundle") || die 'cannot identify the committed worker release'
previous=
if "$upgrade"; then
    mkdir "$bundle/old"
    previous=$(archive_release "$old" "$bundle/old") || die 'cannot identify reviewed old release'
fi
bad=$(find -L "$python_prefix" ! -type d ! -type f -print -quit) \
    || die 'cannot inspect CPython image'
[[ -z $bad ]] || die 'CPython image contains a special file or a dangling link'
tar --dereference --hard-dereference --transform='s,^\.,python,' \
    -cf "$bundle/artifact.tar" -C "$python_prefix" .
tar -rf "$bundle/artifact.tar" -C "$bundle/release" src templates entry.py
digest=$(sha256sum < "$bundle/artifact.tar")

root_script=$(
    cat <<'ROOT'
set -euo pipefail
umask 077
cd /
libexec=/usr/local/libexec
dest=$libexec/lhm-apt-security

ROOT
    lhm_root_helpers 'install-apt-security'
    cat <<'ROOT'

trusted_dir /
trusted_dir /usr
trusted_dir /usr/local
if [[ ! -e $libexec && ! -L $libexec ]]; then
    if mkdir -m 0755 -- "$libexec"; then
        chmod 00755 -- "$libexec"
    else
        [[ -d $libexec ]]
    fi
fi
trusted_dir "$libexec"
found=$(entry "$libexec" lhm-apt-security)
if [[ -n $3 ]]; then
    [[ -n $found ]] || die "missing upgrade destination: $dest"
else
    [[ -z $found ]] || die "destination already exists: $dest"
fi

# The private runtime stays in place; rename the sole launcher inode into
# position as the publication point.
stage=$(mktemp -d -- "$libexec/.lhm-apt-security.XXXXXXXX")
chmod 00700 -- "$stage"
publishing=false
cleanup() {
    if ! "$publishing" || [[ -e "$stage/launcher" ]]; then
        rm -rf -- "$stage"
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

max_bytes=$((256 * 1024 * 1024))
timeout -k 5s 120s head -c "$((max_bytes + 1))" > "$stage/artifact.tar"
(( $(stat -c %s -- "$stage/artifact.tar") <= max_bytes )) || die 'artifact is too large'
actual=$(sha256sum < "$stage/artifact.tar")
[[ ${actual%% *} == "$1" ]] || die 'artifact digest mismatch'

# Extract only ordinary paths into the private stage, applying our own modes
# and ownership. Do not process links, special files or compressed input.
timeout -k 5s 120s /usr/bin/python3 -I -S -B - "$stage/artifact.tar" "$stage" "$max_bytes" <<'PY'
ROOT
    lhm_extract_tar_py 'install-apt-security' 'apt'
    cat <<'ROOT'
PY
rm -- "$stage/artifact.tar"

{
    cat <<'LAUNCH'
#!/bin/sh
set -eu
umask 022
cd /
LAUNCH
    printf 'runtime="%s"\n' "$stage"
    cat <<'LAUNCH'
exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C HOME=/root \
    "$runtime/python/bin/python3.13" -I -S -B "$runtime/entry.py" "$@"
LAUNCH
} > "$stage/launcher"
chmod 0755 -- "$stage/launcher"
bad=$(find -P "$stage" \( ! -uid 0 -o -perm /7022 -o \
    \( ! -type d ! -type f \) -o \( -type f -links +1 \) \) -printf x -quit) \
    || die 'cannot inspect staged worker tree'
[[ -z $bad ]] || die 'staged worker tree contains an untrusted path'
# Upgrade takes over cleanup and holds the control lock through rollback.
invoke=()
if [[ -n $3 ]]; then
    invoke=(exec)
fi
"${invoke[@]}" /usr/bin/python3 -I -S -B - verify "$stage" "$dest" "$2" "$3" <<'PY'
ROOT
    printf '%s\n' "$helper_source"
    cat <<'ROOT'
PY

publishing=true
/usr/bin/python3 -I -S -B - "$stage/launcher" "$dest" <<'PY'
ROOT
    lhm_rename_noreplace_py 'install-apt-security' 'cannot publish launcher without replacing' 'True'
    cat <<'ROOT'
PY
printf 'Installed %s (runtime: %s)\n' "$dest" "$stage"
ROOT
)
sudo -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
    /bin/bash -c "$root_script" bash "${digest%% *}" "$manifest" "$previous" < "$bundle/artifact.tar"
