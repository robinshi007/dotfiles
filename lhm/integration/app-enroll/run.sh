#!/bin/bash
# Destructive acceptance cases for a disposable, unshared systemd VM only.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077

skip() { printf 'NOT RUN: %s\n' "$*" >&2; exit 77; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
absent() { [[ ! -e "$1" && ! -L "$1" ]]; }
owned() {
    local uid mode
    [[ ! -L "$1" ]] && read -r uid mode < <(stat -c '%u %a' -- "$1") &&
        [[ "$uid" == 0 && "$mode" =~ ^[0-7]+$ ]] && (( (8#$mode & 0022) == 0 ))
}
trusted_dir() {
    local path="$1"
    while [[ "$path" != / ]]; do
        [[ -d "$path" ]] && owned "$path" || return 1
        path="${path%/*}"
        path="${path:-/}"
    done
    owned /
}
trusted_file() {
    [[ -f "$1" ]] && owned "$1" && [[ "$(stat -c '%h' -- "$1")" == 1 ]]
}
clean() { /usr/bin/env -i PATH="$PATH" LC_ALL=C "$@"; }
ctl() { clean /usr/bin/timeout 20 /usr/bin/systemctl --system --no-ask-password "$@"; }
bus() {
    clean /usr/bin/timeout 10 /usr/bin/busctl \
        --address=unix:path=/run/dbus/system_bus_socket "$@"
}

[[ $# == 2 && "$1" == --disposable-guest ]] ||
    skip "usage: $0 --disposable-guest {success|conflict|health-failure}"
case "$2" in
    success|conflict|health-failure) scenario="$2" ;;
    *) skip "unknown case: $2" ;;
esac
[[ "$EUID" == 0 ]] || skip "run as root only inside the disposable VM"

# This sentinel is deliberately created by the operator, never by this suite.
sentinel=/etc/lhm-app-enroll-disposable-vm
trusted_dir /etc && trusted_file "$sentinel" &&
    [[ "$(stat -c '%a' "$sentinel")" == 400 ]] &&
    trusted_file /etc/machine-id || skip "independent, root-only guest sentinel is missing or unsafe"
machine_id=$(cat /etc/machine-id)
[[ "$machine_id" =~ ^[0-9a-f]{32}$ && "$machine_id" != 00000000000000000000000000000000 ]] &&
    [[ "$(cat "$sentinel")" == "lhm-app-enroll-disposable-vm-v1 $machine_id" ]] ||
    skip "guest sentinel does not match this VM's machine ID"
[[ -t 0 && -t 1 ]] || skip "an interactive guest console TTY is required"

for cmd in awk busctl cc findmnt getent getfattr setfattr ss systemctl systemd-detect-virt timeout; do
    command -v "$cmd" >/dev/null || skip "missing guest prerequisite: $cmd"
done
case "$(uname -m)" in
    x86_64|aarch64) ;;
    *) skip "requires an architecture supported by the native enrollment guard" ;;
esac
for path in /usr/sbin/groupadd /usr/sbin/useradd /usr/sbin/nologin; do
    [[ -x "$path" ]] || skip "missing guest prerequisite: $path"
done
clean /usr/bin/systemd-detect-virt --vm --quiet &&
    ! clean /usr/bin/systemd-detect-virt --container --quiet &&
    [[ "$(cat /proc/1/comm)" == systemd ]] || skip "requires a VM with systemd PID 1, not a container"
for ns in mnt net pid user; do
    [[ /proc/self/ns/$ns -ef /proc/1/ns/$ns ]] ||
        skip "caller and PID 1 do not share the guest $ns namespace"
done
[[ / -ef /proc/1/root ]] || skip "caller and PID 1 do not share the guest root"

mount_info() { findmnt --kernel --raw --noheadings -o "$1" -T "$2"; }
root_mount=$(mount_info ID /)
root_device=$(mount_info SOURCE /)
[[ -n "$root_mount" && -b "$root_device" &&
    "$(mount_info FSTYPE,FSROOT /)" == 'ext4 /' ]] ||
    skip "requires a dedicated ext4 guest root block device"
on_guest_root() { [[ "$(mount_info ID "$1")" == "$root_mount" ]]; }

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
source_dir=$(cd -- "$here/../../examples/app-service" && pwd -P) ||
    skip "native example directory missing"
example="$source_dir/myapp.c"
lhm=/opt/lhm/bin/lhm
trusted_file "$example" && trusted_file "$lhm" && [[ -x "$lhm" ]] ||
    skip "requires the trusted native example source and installed /opt/lhm/bin/lhm"
for dir in /etc /etc/systemd/system /usr/local /var/lib /opt/lhm/bin "$here" "$source_dir"; do
    trusted_dir "$dir" && on_guest_root "$dir" || skip "unsafe or shared guest path: $dir"
done
for path in "$sentinel" /etc/machine-id "$example" "$lhm"; do
    on_guest_root "$path" || skip "guest input is separately mounted: $path"
done
for dir in /etc/lhm /etc/lhm/app-service /etc/lhm/app-identities /usr/local/libexec; do
    if ! absent "$dir"; then
        trusted_dir "$dir" && on_guest_root "$dir" || skip "unsafe or shared guest path: $dir"
    fi
done

[[ "$(mount_info ID /proc/1)" == "$(mount_info ID /proc)" &&
    "$(mount_info TARGET,FSTYPE,FSROOT /proc)" == '/proc proc /' ]] ||
    skip "requires live guest procfs"
[[ "$(mount_info TARGET,FSTYPE,FSROOT /run)" == '/run tmpfs /' ]] ||
    skip "requires guest-owned /run tmpfs"
trusted_file "$here/socket-guard.sh" && on_guest_root "$here/socket-guard.sh" ||
    skip "requires the trusted guest socket guard"
source "$here/socket-guard.sh"
for path in /run/dbus/system_bus_socket /run/systemd/private; do
    trusted_guest_socket "$path" ||
        skip "guest PID 1 socket is missing, unsafe, or separately mounted: $path"
done
owner=$(bus call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus \
    GetConnectionUnixProcessID s org.freedesktop.systemd1) || skip "guest system bus is not ready"
[[ "$owner" == 'u 1' ]] || skip "systemd bus owner is not guest PID 1"
version=$(bus get-property org.freedesktop.systemd1 /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager Version) || skip "cannot verify guest systemd version"
version_pattern='^s "(249|252|255|257|258|259)([ .(+~-]|")'
[[ "$version" =~ $version_pattern ]] ||
    skip "unrecognized systemd version for the application guard: $version"

for db in nsswitch.conf passwd group shadow gshadow; do
    trusted_file "/etc/$db" && on_guest_root "/etc/$db" && [[ -r "/etc/$db" ]] ||
        skip "requires a trusted, readable local /etc/$db"
done
awk '
    { sub(/#.*/, "") }
    /^[[:space:]]*(passwd|group|shadow|gshadow|initgroups)[[:space:]]*:/ {
        split($0, a, ":")
        gsub(/[[:space:]]/, "", a[1])
        sub(/^[[:space:]]*/, "", a[2]); sub(/[[:space:]]*$/, "", a[2])
        if (++seen[a[1]] != 1 || a[2] != "files" || length(a) != 2) bad = 1
    }
    END { exit (bad || !seen["passwd"] || !seen["group"] || !seen["shadow"] || !seen["gshadow"]) }
' /etc/nsswitch.conf || skip "NSS is not files-only for passwd/group/shadow/gshadow (initgroups absent or files)"
caps=$(awk '$1 == "CapEff:" { print $2 }' /proc/self/status)
[[ "$caps" =~ ^[0-9a-f]+$ ]] && (( (16#$caps & (1 << 19)) != 0 )) ||
    skip "CAP_SYS_PTRACE is required for real application /proc evidence"
connections=$(clean /usr/bin/ss -H -tan 'sport = :8080') || skip "cannot verify TCP port 8080"
[[ -z "$connections" ]] || skip "native example needs an unused guest TCP port 8080"
help=$(clean /usr/bin/timeout 20 "$lhm" apply app-service --help) ||
    skip "trusted CLI cannot run (check the Python runtime)"
[[ "$help" == *--enroll* ]] || skip "installed CLI does not support app-service --enroll"

work=$(mktemp -d /var/lib/.lhm-app-enroll-test.XXXXXXXX)
printf 'Guest evidence directory: %s\n' "$work"
trap 'rc=$?; if (( rc != 0 )); then printf "Guest evidence retained at %s\n" "$work" >&2; fi' EXIT
# Exercise the real filesystem/capabilities without fabricating an LHM marker.
attr=trusted.lhm_app_enroll_preflight
setfattr -n "$attr" -v test "$work" &&
    [[ "$(getfattr --absolute-names --only-values -n "$attr" "$work")" == test ]] &&
    setfattr -x "$attr" "$work" || skip "guest state filesystem cannot round-trip a trusted xattr"

read -r uuid </proc/sys/kernel/random/uuid
[[ "$uuid" =~ ^[a-f0-9-]{36}$ ]] || fail "could not get a fresh guest name"
stem="appaccept-${uuid:0:8}${uuid:9:4}"
unit="$stem.service"
fragment="/etc/systemd/system/$unit"
dropdir="$fragment.d"
dropin="$dropdir/99-lhm-app-sandbox.conf"
pending="$dropdir/.lhm-app-service.pending"
applied="$dropdir/.lhm-app-service.applied"
applied_proof="$dropdir/.lhm-app-service.applied-proof"
receipt="/etc/lhm/app-identities/$unit"
lock="/etc/systemd/system/.$unit.d.lhm.lock"
exe="/usr/local/libexec/$stem"
probe="/etc/lhm/app-service/$stem.probe"
state="/var/lib/$stem"

no_identity() {
    local db rc
    for db in passwd group; do
        rc=0
        getent "$db" "$stem" >/dev/null || rc=$?
        [[ "$rc" == 2 ]] || fail "$db identity is not provably absent: $stem (getent status $rc)"
    done
}
for path in "$fragment" "$dropdir" "$receipt" "$lock" "$exe" "$probe" "$state"; do
    absent "$path" || fail "guest case path is not fresh: $path"
done
no_identity
not_loaded() {
    local loaded
    loaded=$(ctl list-units --all --plain --no-legend -- "$unit") && [[ -z "$loaded" ]]
}
# Do not use show here: it can load a not-found unit into the manager.
not_loaded ||
    fail "unit name already resolves in the real guest manager: $unit"
printf 'Case %s: %s (fixtures are intentionally retained in the disposable VM)\n' "$scenario" "$unit"

clean /usr/bin/cc -std=c11 -O2 -Wall -Wextra -Werror -o "$work/myapp" "$example"
if absent /usr/local/libexec; then install -d -o root -g root -m 0755 /usr/local/libexec; fi
install -o root -g root -m 0755 -- "$work/myapp" "$exe"
if absent /etc/lhm; then install -d -o root -g root -m 0755 /etc/lhm; fi
if absent /etc/lhm/app-service; then install -d -o root -g root -m 0755 /etc/lhm/app-service; fi
expected=ok
[[ "$scenario" != health-failure ]] || expected=no  # Same byte count; the real body must mismatch.
printf '{"port":8080,"path":"/healthz","expected_body":"%s\\n"}\n' "$expected" >"$work/probe"
install -o root -g root -m 0644 -- "$work/probe" "$probe"

run_lhm() {
    local expected_rc="$1" log="$2"
    shift 2
    local -a rc=(0 0)
    # Inherited stdin is the guest console; only the transcript is piped.
    clean /usr/bin/timeout --foreground 120 "$lhm" apply app-service "$unit" "$@" \
        2>&1 | tee "$work/$log" || rc=("${PIPESTATUS[@]}")
    [[ "${rc[0]}" == "$expected_rc" && "${rc[1]}" == 0 ]] ||
        fail "$log: expected LHM exit $expected_rc, got ${rc[0]} (tee ${rc[1]})"
}
prompted() {
    [[ "$(grep -Fc "type 'y' to continue" "$work/$1" || true)" == 1 ]] ||
        fail "$1: expected one real confirmation prompt"
}
not_prompted() {
    if grep -Fq "type 'y' to continue" "$work/$1"; then
        fail "$1: refused operation unexpectedly reached confirmation"
    fi
}
generation() {
    local observed pid start
    observed=$(ctl show --property=ActiveState,SubState,MainPID,InvocationID -- "$unit") || return
    pid=$(awk -F= '$1 == "MainPID" { print $2 }' <<<"$observed")
    [[ "$pid" =~ ^[1-9][0-9]+$ ]] || return 1
    start=$(awk '{ sub(/^.*\) /, ""); print $20 }' "/proc/$pid/stat") || return
    [[ "$start" =~ ^[0-9]+$ ]] || return 1
    printf '%s\nStartTicks=%s\n' "$observed" "$start"
}
fingerprint() {
    stat -c '%n %d %i %h %f %u %g %s %y %z' -- "$@" && sha256sum -- "$@"
}
assert_hardened() {
    local pid uid gid key value field
    pid=$(ctl show --property=MainPID --value -- "$unit")
    uid=$(id -u "$stem")
    gid=$(id -g "$stem")
    [[ "$pid" =~ ^[1-9][0-9]+$ && "$uid" != 0 && "$gid" != 0 ]] ||
        fail "expected a running, non-root application MainPID"
    [[ "$exe" -ef "/proc/$pid/exe" ]] || fail "MainPID is not running the installed native artifact"
    for field in "Uid: $uid" "Gid: $gid"; do
        read -r key value <<<"$field"
        awk -v key="$key" -v value="$value" \
            '$1 == key { ok = NF == 5 && $2 == value && $3 == value && $4 == value && $5 == value }
             END { exit !ok }' "/proc/$pid/status" || fail "MainPID credentials do not match"
    done
    [[ "$(stat -c '%u:%g:%a' -- "$state")" == "$uid:$gid:750" ]] ||
        fail "state directory owner or mode does not match the dedicated identity"
}
state_marker() {
    getfattr --absolute-names -n trusted.lhm_app_state -e hex "$state" |
        grep -E '^trusted\.lhm_app_state=0x[0-9a-f]{32}$'
}
assert_nonroot_failure_config() {
    trusted_file "$fragment" && trusted_file "$dropin" &&
        cmp -s -- "$fragment" <(printf '[Service]\nUser=%s\nGroup=%s\nType=exec\nRestart=no\nExecStart=%s\n' \
            "$stem" "$stem" "$exe") &&
        cmp -s -- "$dropin" <(
            printf '[Service]\nUser=%s\nGroup=%s\nStateDirectory=%s\n' "$stem" "$stem" "$stem"
            printf '%s\n' NoNewPrivileges=yes PrivateTmp=yes ProtectSystem=strict ProtectHome=yes \
                StateDirectoryMode=0750 UMask=0027 CapabilityBoundingSet= AmbientCapabilities=
        ) || fail "health failure did not retain the non-root unit and sandbox configuration"
}

case "$scenario" in
    success)
        printf 'Answer y to both LHM prompts.\n'
        run_lhm 0 enroll --enroll
        prompted enroll
        [[ "$(ctl show --property=ActiveState --value -- "$unit")" == active &&
            "$(ctl show --property=UnitFileState --value -- "$unit")" == static ]] ||
            fail "enrollment did not leave the service active and not enabled"
        assert_hardened
        trusted_file "$dropin" && trusted_file "$applied" && trusted_file "$receipt" &&
            trusted_file "$applied_proof" && absent "$pending" ||
            fail "successful enrollment did not leave committed records"
        receipt_gen=$(getfattr --absolute-names -n trusted.lhm_app_receipt -e hex "$applied" |
            sed -nE 's/^trusted\.lhm_app_receipt=0x([a-f0-9]{32})$/\1/p')
        receipt_hash=$(sha256sum "$applied")
        [[ -n "$receipt_gen" &&
           "$(cat "$applied_proof")" == "lhm-app-service-v2 $unit $receipt_gen ${receipt_hash%% *}" ]] ||
            fail "committed receipt lacks an independent matching proof"
        marker=$(state_marker) || fail "real trusted state marker is missing"
        before=$(generation)
        files=$(fingerprint "$fragment" "$exe" "$probe" "$dropin" "$applied" "$applied_proof" "$receipt" "$lock")
        state_info=$(stat -c '%d %i %f %u %g %y %z' -- "$state")
        run_lhm 0 verify
        prompted verify
        [[ "$(generation)" == "$before" ]] || fail "ordinary verification restarted the service"
        [[ "$(fingerprint "$fragment" "$exe" "$probe" "$dropin" "$applied" "$applied_proof" "$receipt" "$lock")" == "$files" &&
            "$(stat -c '%d %i %f %u %g %y %z' -- "$state")" == "$state_info" &&
            "$(state_marker)" == "$marker" ]] ||
            fail "ordinary verification changed the committed deployment"
        absent "$pending" || fail "ordinary verification created a pending record"
        ;;
    conflict)
        mkdir -m 0750 -- "$state"
        printf 'pre-existing guest state; do not adopt\n' >"$state/preexisting"
        conflict_data=$(fingerprint "$state/preexisting")
        conflict_dir=$(stat -c '%d %i %f %u %g %y %z' -- "$state")
        run_lhm 1 conflict --enroll
        not_prompted conflict
        grep -Fq 'existing state path is not the proven app-owned 0750 directory' \
            "$work/conflict" || fail "refusal did not identify the pre-existing state conflict"
        no_identity
        for path in "$fragment" "$receipt" "$dropdir" "$lock"; do
            absent "$path" || fail "state conflict created transaction data: $path"
        done
        not_loaded && [[ "$(fingerprint "$state/preexisting")" == "$conflict_data" &&
            "$(stat -c '%d %i %f %u %g %y %z' -- "$state")" == "$conflict_dir" ]] ||
            fail "state conflict changed the unit or the pre-existing state"
        ;;
    health-failure)
        printf 'Answer y to the enrollment prompt; the real HTTP body should fail verification.\n'
        run_lhm 1 health --enroll
        prompted health
        # The prompt has no LF when stdout is piped; the console echo is not in tee's log.
        prompt="Apply this plan? type 'y' to continue: "
        report_start='FAIL[[:blank:]]+app-enroll:'
        health_prefix='FAIL     app-enroll: application health response body did not match'
        active_state='active|reloading|inactive|failed|activating|deactivating|maintenance|refreshing'
        snapshot="observed ActiveState=($active_state) MainPID=[0-9]{1,10} InvocationID=([a-f0-9]{32}|\(none\)); "
        warning='the service may still be running; no cancellation or stop attempted'
        recovery='keep pending, identity, data and non-root unit files for manual recovery; do not retry enrollment or restore a privileged unit'
        # The outer enrollment handler appends this after publishing the lock.
        lock_retained='enrollment lock retained'
        health_record="^$health_prefix; start job /org/freedesktop/systemd1/job/([1-9][0-9]{0,9}); ($snapshot)?$warning; $recovery; $lock_retained$"
        if IFS= read -r -d '' transcript <"$work/health" || [[ "$transcript" != *$'\n' ]]; then
            fail "health failure transcript contains a NUL or is incomplete"
        fi
        seen_report=0
        seen_prompt=0
        while IFS= read -r line; do
            if (( ! seen_prompt )); then
                if [[ "$line" != "$prompt"* ]]; then
                    [[ ! "$line" =~ $report_start ]] ||
                        fail "enrollment failure report preceded confirmation"
                    continue
                fi
                seen_prompt=1
                line=${line#"$prompt"}
                [[ -n "$line" ]] || continue
            fi
            [[ "$seen_report" == 0 && "$line" =~ $health_record ]] ||
                fail "expected one complete HTTP body mismatch report after confirmation"
            (( BASH_REMATCH[1] <= 4294967295 )) ||
                fail "enrollment failure report start job ID exceeds uint32"
            seen_report=1
        done <<<"${transcript%$'\n'}"
        (( seen_report )) || fail "enrollment failure report is missing"
        trusted_file "$pending" && trusted_file "$receipt" &&
            absent "$applied" && absent "$applied_proof" ||
            fail "health failure did not retain uncommitted recovery records"
        assert_nonroot_failure_config
        if observed=$(ctl show --property=MainPID,InvocationID,ActiveState,SubState -- "$unit"); then
            printf 'Guest runtime snapshot (not proof of stop):\n%s\n' "$observed"
        else
            printf 'Guest runtime unverified; the service may still run.\n'
        fi
        retained=$(fingerprint "$pending" "$receipt" "$fragment" "$dropin")
        run_lhm 1 retry --enroll
        not_prompted retry
        run_lhm 1 verify-pending
        not_prompted verify-pending
        grep -Fq -- "${lock##*/} already exists" "$work/retry" ||
            fail "enrollment retry did not identify the previously attempted deployment"
        grep -Fq -- "$pending" "$work/verify-pending" ||
            fail "ordinary verification did not identify the retained pending transaction"
        [[ "$(fingerprint "$pending" "$receipt" "$fragment" "$dropin")" == "$retained" ]] &&
            absent "$applied" && absent "$applied_proof" ||
            fail "retry or ordinary verification changed the pending transaction"
        ;;
esac

printf 'PASS: %s (%s)\n' "$scenario" "$unit"
