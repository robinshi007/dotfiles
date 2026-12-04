#!/usr/bin/env bash
# Shared helpers for lhm integration scenarios. Sourced, never executed.
# Every scenario runs inside a fresh privileged systemd container with
# LHM_CONFIRM_BYPASS=1 already set by run.sh.
set -uo pipefail

PASS_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0

ok()   { PASS_COUNT=$((PASS_COUNT + 1)); printf '  PASS  %s\n' "$*"; }
fail() { FAIL_COUNT=$((FAIL_COUNT + 1)); printf '  FAIL  %s\n' "$*"; }
skip() { SKIP_COUNT=$((SKIP_COUNT + 1)); printf '  SKIP  %s\n' "$*"; }

# assert_contains OUTPUT NEEDLE LABEL
assert_contains() {
    if printf '%s' "$1" | grep -qF -- "$2"; then ok "$3"; else
        fail "$3 (expected '$2' in: $(printf '%s' "$1" | tail -n 3 | tr '\n' '|'))"
    fi
}

# assert_not_contains OUTPUT NEEDLE LABEL
assert_not_contains() {
    if printf '%s' "$1" | grep -qF -- "$2"; then
        fail "$3 (unexpected '$2')"
    else ok "$3"; fi
}

# assert_eq ACTUAL EXPECTED LABEL
assert_eq() {
    if [ "$1" = "$2" ]; then ok "$3"; else fail "$3 (got '$1', want '$2')"; fi
}

assert_file() {
    if [ -f "$1" ]; then ok "$2"; else fail "$2 (missing $1)"; fi
}

# run_lhm ARGS...: run lhm, keep combined output in $LHM_OUT and the exit code
# in $LHM_RC, and echo the output so `docker logs` shows what happened.
# Never aborts: each scenario decides what a non-zero rc means.
run_lhm() {
    printf -- '-- lhm %s\n' "$*"
    LHM_OUT=$(lhm "$@" 2>&1)
    LHM_RC=$?
    printf '%s\n' "$LHM_OUT" | sed 's/^/    /'
    return 0
}

expect_lhm_ok() {
    assert_eq "$LHM_RC" 0 "$1 (exit 0)"
}

# --- SSH watchdog (02, 03 and 08) --------------------------------------------
require_ssh_test_container() {
    if [[ ${container:-} != docker || ! -f /.dockerenv ||
          ! -d /run/systemd/system || $EUID != 0 ]]; then
        fail "SSH scenarios require a fresh lhm systemd test container"
        finish
    fi
}

setup_ssh_test_client() {
    local host_key
    host_key=$(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub) || return 1
    printf '%s %s\n' 127.0.0.1 "$host_key" '[127.0.0.1]:22345' "$host_key" \
        > /root/lhm-test-known-hosts || return 1
    SSH_OPTS=(-F /dev/null -o StrictHostKeyChecking=yes
              -o UserKnownHostsFile=/root/lhm-test-known-hosts -o GlobalKnownHostsFile=/dev/null
              -o HostKeyAlgorithms=ssh-ed25519 -o IdentitiesOnly=yes -o BatchMode=yes
              -o ControlPath=none -o ConnectTimeout=10)

    # Container only: keep sshd's context and let 02 try the test bypass.
    install -m 0440 /dev/null /etc/sudoers.d/lhm-integration || return 1
    cat > /etc/sudoers.d/lhm-integration <<'EOF' || return 1
Defaults:deploy env_keep += "SSH_CONNECTION LHM_CONFIRM_BYPASS"
deploy ALL=(root) NOPASSWD: /usr/local/bin/lhm apply ssh-hardening, \
    /usr/local/bin/lhm apply ssh-hardening --ssh-user deploy, /usr/local/bin/lhm apply ssh-hardening confirm *
EOF
    visudo -cf /etc/sudoers.d/lhm-integration
}

# Each call opens a fresh connection and passes one command to deploy's Bash.
run_ssh_lhm() {
    local port=$1 answers=$2 remote
    shift 2
    printf -- '-- SSH on %s: sudo lhm %s\n' "$port" "$*"
    printf -v remote '%q ' sudo -n /usr/local/bin/lhm "$@"
    LHM_OUT=$(timeout --kill-after=5 30 ssh "${SSH_OPTS[@]}" -tt -p "$port" -i /root/deploy deploy@127.0.0.1 \
        "$remote" <<< "$answers" 2>&1)
    LHM_RC=$?
    printf '%s\n' "$LHM_OUT" | tr -d '\r' | sed 's/^/    /'
}

cleanup_ssh_apply() {
    if [[ -n ${LHM_SSH_APPLY_PID:-} ]]; then
        kill "$LHM_SSH_APPLY_PID" 2>/dev/null || true
        wait "$LHM_SSH_APPLY_PID" 2>/dev/null || true
    fi
    rm -f -- "$LHM_SSH_APPLY_LOG"
}

apply_ssh_pending() {
    local deadline=$((SECONDS + 30)) remote
    LHM_SSH_APPLY_LOG=$(mktemp) || { fail "create SSH apply output log"; return 1; }
    trap cleanup_ssh_apply EXIT
    printf -- '-- SSH on 22: sudo lhm apply ssh-hardening %s\n' "$*"
    # Keep the original SSH client running with a remote TTY and one exact answer.
    printf -v remote '%q ' sudo -n /usr/local/bin/lhm apply ssh-hardening "$@"
    timeout --kill-after=5 90 ssh "${SSH_OPTS[@]}" -tt -p 22 -i /root/deploy deploy@127.0.0.1 \
        "$remote" <<< y > "$LHM_SSH_APPLY_LOG" 2>&1 &
    LHM_SSH_APPLY_PID=$!
    while (( SECONDS < deadline )) && kill -0 "$LHM_SSH_APPLY_PID" 2>/dev/null; do
        LHM_SSH_ID=$(sed -nE \
            "s#^ssh -tt .* -p 22345 deploy@HOST 'sudo --preserve-env=SSH_CONNECTION /opt/lhm/bin/lhm apply ssh-hardening confirm ([[:alnum:]_-]+)'\r?\$#\1#p" \
            "$LHM_SSH_APPLY_LOG")
        if [[ $LHM_SSH_ID =~ ^[[:alnum:]][[:alnum:]_-]*$ ]]; then
            ok "SSH apply emitted the client confirmation command"
            return 0
        fi
        sleep 0.2
    done
    tr -d '\r' < "$LHM_SSH_APPLY_LOG" | sed 's/^/    /'
    fail "SSH apply did not emit the client command while waiting"
    return 1
}

confirm_ssh_pending() {
    if ! kill -0 "$LHM_SSH_APPLY_PID" 2>/dev/null; then
        tr -d '\r' < "$LHM_SSH_APPLY_LOG" | sed 's/^/    /'
        fail "original SSH apply exited before fresh-login confirmation"
        return 1
    fi
    run_ssh_lhm 22345 y apply ssh-hardening confirm "$LHM_SSH_ID"
    expect_lhm_ok "confirm SSH hardening via a fresh key login, sudo and one TTY answer"
    [[ $LHM_RC == 0 ]] || return 1
    LHM_RC=0
    wait "$LHM_SSH_APPLY_PID" || LHM_RC=$?
    LHM_SSH_APPLY_PID=
    LHM_OUT=$(tr -d '\r' < "$LHM_SSH_APPLY_LOG")
    printf '%s\n' "$LHM_OUT" | sed 's/^/    /'
    cleanup_ssh_apply
    trap - EXIT
    expect_lhm_ok "original SSH apply reports verified confirmation"
    [[ $LHM_RC == 0 ]]
}

# --- kernel.global sysctls ----------------------------------------------------
# kernel.* sysctls are NOT namespaced: a container writing them changes the
# HOST kernel. The template sets a few that are irreversible or disruptive in a
# container, so the scenarios bind-mount /dev/null over them (writes discarded,
# reads empty) and restore the observable keys on exit.
KERNEL_SHIELDS=(kernel/kexec_load_disabled kernel/unprivileged_userns_clone
                kernel/unprivileged_bpf_disabled kernel/yama/ptrace_scope
                kernel/perf_event_paranoid
                fs/suid_dumpable fs/protected_hardlinks fs/protected_symlinks
                fs/protected_fifos fs/protected_regular)

shield_kernel_keys() {
    local key
    for key in "${KERNEL_SHIELDS[@]}"; do
        if mount --bind /dev/null "/proc/sys/$key" 2>/dev/null; then
            printf '  info  shielded %s from host writes\n' "${key//\//.}"
        else
            printf '  info  could not shield %s (host value may change)\n' "${key//\//.}"
        fi
    done
}

# save_kernel_keys KEY...: remember values so restore_kernel_keys can undo them.
SAVED_KEYS=()
save_kernel_keys() {
    local key
    for key in "$@"; do
        SAVED_KEYS+=("$key=$(sysctl -n "$key" 2>/dev/null)")
    done
}

restore_kernel_keys() {
    local entry key value
    for entry in "${SAVED_KEYS[@]:-}"; do
        [ -n "$entry" ] || continue
        key=${entry%%=*}
        value=${entry#*=}
        [ -n "$value" ] || continue
        sysctl -q -w "$key=$value" 2>/dev/null || true
    done
}

# wait_service NAME [TIMEOUT]
wait_service() {
    local name=$1 limit=${2:-30} i
    for i in $(seq 1 "$limit"); do
        systemctl is-active --quiet "$name" && return 0
        sleep 1
    done
    return 1
}

finish() {
    printf '  -- %d passed, %d failed, %d skipped\n' "$PASS_COUNT" "$FAIL_COUNT" "$SKIP_COUNT"
    [ "$FAIL_COUNT" -eq 0 ] || exit 1
    [ "$SKIP_COUNT" -eq 0 ] || exit 77
    exit 0
}
