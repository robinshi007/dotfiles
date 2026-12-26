#!/usr/bin/env bash
# 07: sandbox, logging, alert and backup modules in one container.
#   sandbox ssh      -> drop-in + systemd-analyze security on the real unit
#   logging          -> persistent journal directory
#   alert            -> timer active; webhook delivery is NOT required (pointed
#                       at https://127.0.0.1:1/hook, which fails silently)
#   backup --target  -> timer active, one archived run with a sha256 manifest
. /opt/scenarios/lib.sh

echo "-- sandbox (refuse ssh, sandbox fail2ban if installed) --"
run_lhm apply sandbox ssh
if [ "$LHM_RC" -ne 0 ]; then
    ok "apply sandbox ssh refused to prevent SSH/sudo lockout"
else
    fail "apply sandbox ssh should be refused"
fi
if systemctl show -p LoadState --value fail2ban.service 2>/dev/null | grep -qx loaded; then
    run_lhm apply sandbox fail2ban
    expect_lhm_ok "apply sandbox fail2ban"
    dropin=/etc/systemd/system/fail2ban.service.d/99-lhm-sandbox.conf
    assert_file "$dropin" "sandbox drop-in written for fail2ban.service"
    if out=$(systemd-analyze security fail2ban.service 2>&1); then
        ok "systemd-analyze security fail2ban.service runs"
        assert_contains "$out" "Overall exposure level" "exposure score reported"
    else
        fail "systemd-analyze security fail2ban.service failed: $(printf '%s' "$out" | tail -n 2 | tr '\n' '|')"
    fi
fi

echo "-- logging --"
run_lhm apply logging
expect_lhm_ok "apply logging"
assert_file /etc/systemd/journald.conf.d/99-lhm.conf "journald drop-in written"
assert_file /etc/logrotate.d/lhm-audit "logrotate config written"
if [ -d /var/log/journal ]; then ok "/var/log/journal exists (persistent journal)"; else
    fail "/var/log/journal missing after logging apply"
fi
assert_contains "$(cat /etc/systemd/journald.conf.d/99-lhm.conf)" "Storage=persistent" \
    "Storage=persistent configured"

echo "-- alert --"
alert_secret_dir=$(mktemp -d /root/.lhm-alert-test.XXXXXX)
chmod 0700 "$alert_secret_dir"
webhook_file="$alert_secret_dir/webhook"
printf 'https://127.0.0.1:1/hook\n' > "$webhook_file"
chmod 0600 "$webhook_file"
trap 'rm -rf "$alert_secret_dir"' EXIT

run_lhm apply alert --webhook-file "$webhook_file"
expect_lhm_ok "apply alert --webhook-file"
assert_file /usr/local/lib/lhm/lhm-alert.sh "alert script installed"
assert_eq "$(stat -c '%a' /usr/local/lib/lhm/lhm-alert.sh 2>&1)" "700" "alert script is 0700 (secret)"
assert_eq "$(systemctl is-active lhm-alert.timer 2>&1)" "active" "lhm-alert.timer active"
assert_eq "$(systemctl is-enabled lhm-alert.timer 2>&1)" "enabled" "lhm-alert.timer enabled"
assert_contains "$(cat /usr/local/lib/lhm/lhm-alert.sh)" "127.0.0.1:1" "webhook URL in the script only"
assert_not_contains "$(cat /etc/systemd/system/lhm-alert.service)" "127.0.0.1" \
    "unit file has no webhook URL"
# Emit an error-level journal entry so the unreachable webhook exercises the
# retry path: the first failed run must persist the pending window start, and a
# second failed run must keep that exact start rather than advancing past it.
rm -f /var/lib/lhm/alert-last-run
logger -p user.err "lhm integration alert retry probe" 2>/dev/null \
    || printf 'lhm integration alert retry probe\n' | systemd-cat -p err
sleep 1
if out=$(/usr/local/lib/lhm/lhm-alert.sh 2>&1); then
    ok "alert script first run with unreachable webhook exits 0"
else
    fail "alert script crashed on first run: $(printf '%s' "$out" | tail -n 2 | tr '\n' '|')"
fi
assert_file /var/lib/lhm/alert-last-run "first failed run persisted pending window state"
state_first=$(cat /var/lib/lhm/alert-last-run 2>/dev/null || true)
if grep -qE '^@[0-9]+$' <<< "$state_first"; then
    ok "alert state uses UTC epoch marker ($state_first)"
else
    fail "unexpected alert state timestamp: $state_first"
fi
sleep 2
if out=$(/usr/local/lib/lhm/lhm-alert.sh 2>&1); then
    ok "alert script retry with unreachable webhook exits 0"
else
    fail "alert script crashed on retry: $(printf '%s' "$out" | tail -n 2 | tr '\n' '|')"
fi
state_retry=$(cat /var/lib/lhm/alert-last-run 2>/dev/null || true)
assert_eq "$state_retry" "$state_first" "failed delivery retry keeps original window start"

echo "-- backup --"
run_lhm apply backup --target /var/backups/lhm
expect_lhm_ok "apply backup"
assert_eq "$(systemctl is-active lhm-backup.timer 2>&1)" "active" "lhm-backup.timer active"
assert_eq "$(systemctl is-enabled lhm-backup.timer 2>&1)" "enabled" "lhm-backup.timer enabled"
assert_file /var/backups/lhm/.lhm-backup-dir "backup target marker present"
assert_eq "$(stat -c '%a' /var/backups/lhm/.lhm-backup-dir 2>&1)" "600" "backup marker is 0600"
assert_eq "$(cat /var/backups/lhm/.lhm-backup-dir 2>&1)" "lhm-backup-target-v1" \
    "backup marker content matches version token"

archives=$(ls -1 /var/backups/lhm/lhm-backup-*.tar.gz 2>/dev/null | wc -l)
if [ "$archives" -ge 1 ]; then ok "backup archive present ($archives)"; else
    fail "no lhm-backup-*.tar.gz in /var/backups/lhm"
fi
latest=$(ls -1t /var/backups/lhm/lhm-backup-*.tar.gz 2>/dev/null | head -n 1)
if [ -n "$latest" ] && [ -f "$latest.sha256" ]; then ok "sha256 manifest next to the newest archive"; else
    fail "sha256 manifest missing for $latest"
fi
if [ -n "$latest" ] \
    && (cd /var/backups/lhm && sha256sum -c "$(basename "$latest").sha256" >/dev/null 2>&1) \
    && tar -tzf "$latest" >/dev/null 2>&1; then
    ok "manifest and archive tar integrity verify"
else
    fail "sha256sum -c or tar -tzf failed for the newest archive"
fi

# One extra direct run to prove the script is re-runnable (rotation path).
# STAMP has second granularity, so two runs in the same second reuse one name;
# sleep past the boundary or the "new archive" assertion can never hold.
sleep 1
before=$archives
out=$(/usr/local/lib/lhm/lhm-backup.sh 2>&1)
rc=$?
assert_eq "$rc" 0 "backup script rerun exits 0"
after=$(ls -1 /var/backups/lhm/lhm-backup-*.tar.gz 2>/dev/null | wc -l)
if [ "$after" -gt "$before" ]; then ok "rerun produced a new archive ($before -> $after)"; else
    fail "rerun produced no new archive ($before -> $after)"
fi

# Damaged-archive and -warn protection under KEEP=1: plant a newer corrupt
# archive, run KEEP=1 rotation, then force a tar rc=1 (-warn) rotation and
# verify that the recorded complete archive survives intact with matching SHA-256.
run_lhm apply backup --target /var/backups/lhm --keep 1
expect_lhm_ok "apply backup --keep 1"
corrupt_archive="/var/backups/lhm/lhm-backup-20990101T000000Z.tar.gz"
printf 'not-a-valid-gzip-archive\n' > "$corrupt_archive"
chmod 0600 "$corrupt_archive"
printf '0000000000000000000000000000000000000000000000000000000000000000  %s\n' \
    "$(basename "$corrupt_archive")" > "$corrupt_archive.sha256"
chmod 0600 "$corrupt_archive.sha256"
touch -d '2099-01-01 00:00:00 UTC' "$corrupt_archive" "$corrupt_archive.sha256"

sleep 1
out=$(/usr/local/lib/lhm/lhm-backup.sh 2>&1)
rc=$?
assert_eq "$rc" 0 "KEEP=1 backup script succeeds with newer damaged archive present"
rm -f "$corrupt_archive" "$corrupt_archive.sha256"
recovered=$(ls -1t /var/backups/lhm/lhm-backup-*.tar.gz 2>/dev/null | grep -v -- '-warn\.tar\.gz$' | head -n 1 || true)
if [ -n "$recovered" ] \
    && (cd /var/backups/lhm && sha256sum -c "$(basename "$recovered").sha256" >/dev/null 2>&1) \
    && tar -tzf "$recovered" >/dev/null 2>&1; then
    ok "verified complete backup survived KEEP=1 rotation ($(basename "$recovered"))"
else
    fail "no verified complete backup survived KEEP=1 rotation ($recovered)"
fi

if [ -n "$recovered" ]; then
    complete_sha=$(sha256sum "$recovered" | cut -d' ' -f1)
    warn_probe_dir=$(mktemp -d /root/.lhm-warn-test.XXXXXX)
    chmod 0700 "$warn_probe_dir"
    cat > "$warn_probe_dir/tar" <<'WRAP'
#!/bin/sh
if [ "${1:-}" = "-czf" ]; then
    /usr/bin/tar "$@"
    rc=$?
    [ "$rc" -eq 0 ] && exit 1
    exit "$rc"
fi
exec /usr/bin/tar "$@"
WRAP
    chmod 0755 "$warn_probe_dir/tar"

    # Seed an older -warn archive, then trigger a tar rc=1 warning run under KEEP=1.
    cp "$recovered" /var/backups/lhm/lhm-backup-20260101T000000Z-warn.tar.gz
    chmod 0600 /var/backups/lhm/lhm-backup-20260101T000000Z-warn.tar.gz
    (
        cd /var/backups/lhm
        sha256sum lhm-backup-20260101T000000Z-warn.tar.gz > lhm-backup-20260101T000000Z-warn.tar.gz.sha256
    )
    chmod 0600 /var/backups/lhm/lhm-backup-20260101T000000Z-warn.tar.gz.sha256
    touch -d '2026-01-01 00:00:00 UTC' \
        /var/backups/lhm/lhm-backup-20260101T000000Z-warn.tar.gz \
        /var/backups/lhm/lhm-backup-20260101T000000Z-warn.tar.gz.sha256

    sleep 1
    out=$(PATH="$warn_probe_dir:$PATH" /usr/local/lib/lhm/lhm-backup.sh 2>&1)
    rc=$?
    assert_eq "$rc" 0 "KEEP=1 backup script succeeds on tar rc=1 (-warn) run"
    assert_file "$recovered" "recorded complete backup still exists after -warn rotation"
    assert_eq "$(sha256sum "$recovered" 2>/dev/null | cut -d' ' -f1)" "$complete_sha" \
        "recorded complete backup SHA-256 unchanged after -warn rotation"
    if tar -tzf "$recovered" >/dev/null 2>&1; then
        ok "recorded complete backup still passes tar -tzf after -warn rotation"
    else
        fail "recorded complete backup failed tar -tzf after -warn rotation"
    fi
    warn_count=$(ls -1 /var/backups/lhm/lhm-backup-*-warn.tar.gz 2>/dev/null | wc -l)
    assert_eq "$warn_count" "1" "KEEP=1 rotated older -warn archives to 1"

    # Prove verify_archive rejects a directory containing only a -warn archive.
    warn_only_dir="$warn_probe_dir/warn-only"
    mkdir -m 0700 "$warn_only_dir"
    latest_warn=$(ls -1t /var/backups/lhm/lhm-backup-*-warn.tar.gz 2>/dev/null | head -n 1 || true)
    if [ -n "$latest_warn" ]; then
        cp "$latest_warn" "$latest_warn.sha256" "$warn_only_dir/"
        if /opt/lhm/bin/python3 -c '
import sys
from pathlib import Path
from lhm.core.report import Status
from lhm.modules.backup import verify_archive
res = verify_archive(Path(sys.argv[1]))
sys.exit(0 if res.status is Status.FAIL else 1)
' "$warn_only_dir"; then
            ok "backup.verify_archive rejects warn-only backup directory"
        else
            fail "backup.verify_archive should reject warn-only backup directory"
        fi
    else
        fail "no -warn archive produced by forced tar rc=1 run"
    fi
    rm -f /var/backups/lhm/lhm-backup-*-warn.tar.gz /var/backups/lhm/lhm-backup-*-warn.tar.gz.sha256
    rm -rf "$warn_probe_dir"
fi

finish
