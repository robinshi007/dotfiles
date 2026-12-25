#!/usr/bin/env bash
# Isolated dotfile sync checks; does not use the caller's HOME or Git.
set -euo pipefail
shopt -s nullglob
trap 'printf "FAIL: line %s\n" "$LINENO" >&2' ERR

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
base=$(mktemp -d)
trap 'rm -r -- "$base"' EXIT
repo=$base/$'.repo fixture\n'
home=$base/$'home fixture\n'
tree=$repo/dotfiles
mkdir -- "$repo"
cp -- "$here"/dot_{setup,collect,sync}.sh "$repo/"

fresh() {
    rm -rf -- "$tree" "$home"
    mkdir -- "$tree" "$home"
}

run() {
    local script=$1
    shift
    (cd -- "$base" && HOME=$home "$repo/dot_$script.sh" "$@") >"$base/out" 2>&1
}

reject() {
    local message=$1
    shift
    if run "$@"; then
        printf 'FAIL: expected rejection: %s\n' "$message" >&2
        return 1
    fi
    grep -Fq -- "$message" "$base/out"
}

assert_no_paths() {
    local found
    found=$(find "$@")
    [[ -z $found ]]
}

assert_missing() {
    local path
    for path; do
        [[ ! -e $path && ! -L $path ]] || return 1
    done
}

check_acl() {
    # Linux access ACL with a named user, without depending on getfacl/setfacl.
    python3 - "$@" <<'PY'
import os
import struct
import sys

path, action = sys.argv[1:]
uid = 65534 if os.getuid() != 65534 else 65533
undefined = 0xFFFFFFFF
entries = [(1, 4, undefined), (2, 4, uid), (4, 0, undefined),
           (16, 4, undefined), (32, 0, undefined)]
acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)
if action == "set":
    os.setxattr(path, "system.posix_acl_access", acl)
elif os.getxattr(path, "system.posix_acl_access") != acl:
    raise SystemExit("Access ACL was not preserved")
PY
}

fresh
printf repo >"$tree/rc"
printf home >"$home/.rc"
mkdir -- "$base/platform-bin"
cat >"$base/platform-bin/uname" <<'EOF'
#!/bin/sh
printf 'Darwin\n'
EOF
chmod +x -- "$base/platform-bin/uname"
for mode in setup collect; do
    PATH=$base/platform-bin:$PATH reject 'Linux is required; macOS is unsupported' "$mode" -r
    [[ $(<"$tree/rc") == repo && $(<"$home/.rc") == home ]]
    assert_missing "$home/.dotfiles-backup"
done

# Bash's version variables are read-only; simulate 5.1 only in the fixture copy.
sed 's/BASH_VERSINFO\[0\]/5/g; s/BASH_VERSINFO\[1\]/1/g; s/\$BASH_VERSION/5.1/g' \
    "$here/dot_sync.sh" >"$repo/dot_sync.sh"
for mode in setup collect; do
    reject 'Bash 5.2 or newer is required (running 5.1)' "$mode" -r
    [[ $(<"$tree/rc") == repo && $(<"$home/.rc") == home ]]
    assert_missing "$home/.dotfiles-backup"
done
cp -- "$here/dot_sync.sh" "$repo/"

fresh
odd=$'--odd [x] $(false) tab\t\n'
mkdir -p -- "$tree/config" "$tree/new/deep" "$home/.config"
printf 'new\0nested' >"$tree/config/$odd"
printf old >"$home/.config/$odd"
printf new >"$tree/rc"
printf old >"$home/.rc"
printf same >"$tree/.same"
cp -- "$tree/.same" "$home/.same"
inode=$(stat -c '%i' -- "$home/.same")
printf '#!/bin/sh\n' >"$tree/new/deep/tool"
chmod +x -- "$tree/new/deep/tool"
chmod 0400 -- "$home/.rc"
if command -v python3 >/dev/null; then check_acl "$home/.rc" set; fi
metadata=$(stat -c '%u:%g:%a' -- "$home/.rc")
ln -s -- absent "$home/.unrelated"

run setup
[[ $(<"$home/.rc") == old && $(<"$home/.config/$odd") == old ]]
assert_missing "$home/.new" "$home/.dotfiles-backup"
reject 'Usage:' setup -r extra
[[ $(<"$home/.rc") == old ]]
assert_missing "$home/.new"
run setup -r
cmp -- "$tree/config/$odd" "$home/.config/$odd"
cmp -- "$tree/rc" "$home/.rc"
[[ $(stat -c '%u:%g:%a' -- "$home/.rc") == "$metadata" ]]
if command -v python3 >/dev/null; then check_acl "$home/.rc" verify; fi
[[ -x $home/.new/deep/tool && $(stat -c '%i' -- "$home/.same") == "$inode" ]]
batches=("$home/.dotfiles-backup/"*)
[[ ${#batches[@]} == 1 && $(stat -c '%a' -- "${batches[0]}") == 700 ]]
[[ $(<"${batches[0]}/.rc") == old && $(<"${batches[0]}/.config/$odd") == old ]]
assert_missing "${batches[0]}/.new" "${batches[0]}/.same"
run setup -r
[[ $(stat -c '%i' -- "$home/.same") == "$inode" ]]
again=("$home/.dotfiles-backup/"*)
[[ ${#again[@]} == 1 ]]
printf next >"$tree/rc"
run setup -r
batches=("$home/.dotfiles-backup/"*)
[[ ${#batches[@]} == 2 && $(<"$home/.rc") == next ]]

cp -- "$tree/config/$odd" "$base/collect-before"
printf 'home\0edit' >"$home/.config/$odd"
chmod 0400 -- "$tree/config/$odd"
if command -v python3 >/dev/null; then check_acl "$tree/config/$odd" set; fi
metadata=$(stat -c '%u:%g:%a' -- "$tree/config/$odd")
printf unrelated >"$home/.not-in-repo"
rm -- "$home/.new/deep/tool"
run collect
grep -Fq 'WARN: Missing:' "$base/out"
cmp -- "$base/collect-before" "$tree/config/$odd"
run collect -r
cmp -- "$tree/config/$odd" "$home/.config/$odd"
[[ $(stat -c '%u:%g:%a' -- "$tree/config/$odd") == "$metadata" ]]
if command -v python3 >/dev/null; then check_acl "$tree/config/$odd" verify; fi
[[ -f $tree/new/deep/tool ]]
assert_missing "$tree/not-in-repo" "$tree/.not-in-repo"
again=("$home/.dotfiles-backup/"*)
[[ ${#again[@]} == 2 ]]
assert_no_paths "$tree" "$home" -name '.dot-sync.*' -print

fresh
mkdir -p -- "$tree/.dot-sync.left" "$tree/config/.dot-sync.left"
touch -- "$tree/.dot-sync.left/file" "$tree/config/.dot-sync.left/file" "$tree/config/valid"
run setup -r
[[ -f $home/.config/valid ]]
assert_missing "$home/.dot-sync.left" "$home/.config/.dot-sync.left"
run collect -r
output=$(<"$base/out")
[[ $output != *'WARN: Missing:'* ]]

fresh
mkdir -p -- "$tree/git" "$repo/.git"
printf input >"$tree/git/config"
printf sentinel >"$repo/.git/config"
(home=$repo; reject 'HOME target is inside repository:' setup -r)
(home=/$repo; reject 'HOME target is inside repository:' setup -r)
(home=$repo; repo=/$repo; reject 'HOME target is inside repository:' setup -r)
[[ $(<"$repo/.git/config") == sentinel ]]
rm -r -- "$tree/git"
mkdir -- "$tree/${repo##*/}"
printf input >"$tree/${repo##*/}/dot_setup.sh"
(home=$base; reject 'HOME target is inside repository:' setup -r)
(home=$base; reject 'HOME target is inside repository:' collect -r)
cmp -- "$repo/dot_setup.sh" "$here/dot_setup.sh"
[[ $(<"$tree/${repo##*/}/dot_setup.sh") == input ]]

fresh
touch -- "$tree/valid" "$tree/conflict" "$tree/.conflict"
reject 'Mapping collision:' setup -r
reject 'Mapping collision:' collect -r
assert_missing "$home/.valid"
rm -- "$tree/.conflict"
mkdir -- "$tree/.conflict"
touch -- "$tree/.conflict/child"
reject 'File/ancestor mapping collision:' setup -r
assert_missing "$home/.valid"

fresh
mkdir -- "$tree/config"
touch -- "$tree/config/child" "$tree/valid"
ln -s -- absent "$tree/.dot-sync.link"
reject 'Symlink:' setup -r
rm -- "$tree/.dot-sync.link"
mkfifo -- "$tree/link"
reject 'Expected regular file or directory:' collect -r
rm -- "$tree/link"
ln -s -- absent "$home/.config"
reject 'Symlink:' setup -r
rm -- "$home/.config"
touch -- "$home/.config"
reject 'Expected searchable directory:' collect -r
rm -- "$home/.config"
ln -s -- absent "$home/.valid"
reject 'Symlink:' collect -r
rm -- "$home/.valid"
mkfifo -- "$home/.valid"
reject 'Expected regular file:' setup -r
assert_missing "$home/.config"

fresh
mkdir -- "$tree/dotfiles-backup"
touch -- "$tree/dotfiles-backup/child"
reject 'Reserved backup path:' setup -r
reject 'Reserved backup path:' collect -r
assert_missing "$home/.dotfiles-backup"
rm -r -- "$tree/dotfiles-backup"
printf repo >"$tree/fail"
printf home >"$home/.fail"
ln -s -- absent "$home/.dotfiles-backup"
reject 'Symlink:' setup -r
rm -- "$home/.dotfiles-backup"

mkdir -- "$base/bin"
cat >"$base/bin/cp" <<'EOF'
#!/usr/bin/env bash
fail_copy() {
    printf partial >"${@: -1}"
    printf 'Injected copy failure\n' >&2
    exit 1
}
case $FAULT in
    copy) if [[ $1 == -- && ( $2 == */fail || $2 == */.fail ) ]]; then fail_copy "$@"; fi ;;
    backup) if [[ $1 == -p ]]; then fail_copy "$@"; fi ;;
    metadata) if [[ $1 == --attributes-only ]]; then exit 0; fi ;;
    drift)
        if [[ $1 == -- && ( $2 == */fail || $2 == */.fail ) ]]; then
            sleep 0.02
            printf race >"$DRIFT_TARGET"
            touch -r "$DRIFT_REFERENCE" -- "$DRIFT_TARGET"
        fi
        ;;
esac
exec "$REAL_CP" "$@"
EOF
chmod +x -- "$base/bin/cp"
real_cp=$(command -v cp)
printf first >"$tree/other"
printf second >"$home/.other"
for mode in setup collect; do
    FAULT=copy REAL_CP=$real_cp PATH=$base/bin:$PATH reject 'Injected copy failure' "$mode" -r
    [[ $(<"$tree/fail") == repo && $(<"$home/.fail") == home ]]
    [[ $(<"$tree/other") == first && $(<"$home/.other") == second ]]
    assert_missing "$home/.dotfiles-backup"
    assert_no_paths "$tree" "$home" -name '.dot-sync.*' -print
done
FAULT=backup REAL_CP=$real_cp PATH=$base/bin:$PATH reject 'Injected copy failure' setup -r
[[ $(<"$home/.fail") == home && $(<"$home/.other") == second ]]
assert_no_paths "$home/.dotfiles-backup" -mindepth 1 -print
assert_no_paths "$tree" "$home" -name '.dot-sync.*' -print

fresh
printf repo >"$tree/fail"
printf home >"$home/.fail"
chmod 0400 -- "$home/.fail"
FAULT=metadata REAL_CP=$real_cp PATH=$base/bin:$PATH reject 'Cannot preserve destination' setup -r
[[ $(<"$home/.fail") == home ]]
assert_missing "$home/.dotfiles-backup"
chmod u+w -- "$home/.fail"
for mode in setup collect; do
    if [[ $mode == setup ]]; then target=$home/.fail; else target=$tree/fail; fi
    cp -p -- "$target" "$base/drift-reference"
    FAULT=drift REAL_CP=$real_cp PATH=$base/bin:$PATH DRIFT_TARGET=$target DRIFT_REFERENCE=$base/drift-reference \
        reject 'Destination changed after planning:' "$mode" -r
    [[ $(<"$target") == race ]]
    cp -- "$base/drift-reference" "$target"
    assert_no_paths "$tree" "$home" -name '.dot-sync.*' -print
done
rm -- "$base/bin/cp"

# Publish-time failure must clean up empty parent directories created during staging.
fresh
mkdir -p -- "$tree/freshdir/nested"
printf payload >"$tree/freshdir/nested/item"
cat >"$base/bin/ln" <<'EOF'
#!/usr/bin/env bash
printf 'Injected publish failure\n' >&2
exit 1
EOF
chmod +x -- "$base/bin/ln"
PATH=$base/bin:$PATH reject 'Injected publish failure' setup -r
assert_missing "$home/.freshdir"
assert_no_paths "$tree" "$home" -name '.dot-sync.*' -print

# Collecting an owner-only file onto a wider-mode repo target warns in preview and apply.
fresh
printf old >"$tree/secret"
chmod 0644 -- "$tree/secret"
printf private >"$home/.secret"
chmod 0600 -- "$home/.secret"
run collect
grep -Fq 'WARN: Permissions widen (owner-only source exposed to group/other; mode bits only, ACLs not evaluated): 0600 -> 0644' "$base/out"
[[ $(<"$tree/secret") == old ]]
run collect -r
grep -Fq 'WARN: Permissions widen (owner-only source exposed to group/other; mode bits only, ACLs not evaluated): 0600 -> 0644' "$base/out"
[[ $(<"$tree/secret") == private && $(stat -c '%a' -- "$tree/secret") == 644 ]]

printf 'PASS: isolated dotfile sync\n'
