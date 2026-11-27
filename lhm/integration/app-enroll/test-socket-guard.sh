#!/bin/bash
# Test the guard with temp socket inodes and fake ownership/mount metadata.
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
source "$here/socket-guard.sh"

fixture=$(mktemp -d)
trap 'rm -r -- "$fixture"' EXIT
socket="$fixture/bus"
python3 - "$socket" <<'PY'
import os
import socket
import sys

with socket.socket(socket.AF_UNIX) as sock:
    sock.bind(sys.argv[1])
    os.chmod(sys.argv[1], 0o666)
PY
ln -s -- "$socket" "$fixture/link"
touch "$fixture/regular"

stat() {
    [[ "$#" == 4 && "$1" == -c && "$2" == %u && "$3" == -- && "$4" == "$fixture/"* ]] &&
        printf '%s\n' "$fixture_uid"
}
trusted_dir() { [[ "$1" == "$fixture" && "$parent_trusted" == yes ]]; }
mount_info() {
    [[ "$1" == ID ]] || return 1
    case "$2" in
        /run) printf '42\n' ;;
        "$fixture") printf '%s\n' "$fixture_parent_id" ;;
        "$fixture/"*) printf '%s\n' "$fixture_socket_id" ;;
        *) return 1 ;;
    esac
}
reject() {
    local case_name="$1" path="${2:-$socket}"
    if trusted_guest_socket "$path"; then
        printf 'FAIL: accepted %s\n' "$case_name" >&2
        exit 1
    fi
}

fixture_uid=0 parent_trusted=yes fixture_parent_id=42 fixture_socket_id=42
[[ "$(command stat -c '%a' -- "$socket")" == 666 ]]
trusted_guest_socket "$socket" || { printf 'FAIL: refused the guest 0666 socket\n' >&2; exit 1; }
reject symlink "$fixture/link"
reject regular-file "$fixture/regular"
fixture_uid=1000 reject foreign-owner
parent_trusted=no reject untrusted-parent
fixture_socket_id=43 reject bind-mounted-socket
fixture_parent_id=43 fixture_socket_id=43 reject bind-mounted-directory
fixture_socket_id= reject missing-mount-evidence
printf 'PASS: guest socket guard (no system bus connection)\n'
