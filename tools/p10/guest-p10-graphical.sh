#!/bin/sh
# Live QEMU guest verification of graphical ISO (P10-03):
# - Verifies velrud.service active + restricted /run/velru/helper.sock (0660 root)
# - Verifies non-root X11/Openbox/velru-ui autostart (PID running as non-root user)
# - Runs non-root velru CLI & local ISO verification checks via helper IPC
# - Checks terminal emulator availability without root/sudo escalation
set -eu
[ "$(cat /sys/class/dmi/id/product_name)" = VelruP10Test ] || exit 0
exec >/dev/ttyS0 2>&1
trap 'rc=$?; if [ "$rc" -ne 0 ]; then
    echo "--- P10 GRAPHICAL DEBUG (rc=$rc) ---"
    systemctl status velrud.service --no-pager || true
    ps -ef || true
    ls -la /run/velru || true
    journalctl -b --no-pager -n 30 -t velru-ui || true
    for f in /tmp/p10-*.json; do
        if [ -f "$f" ]; then echo "=== $f ==="; cat "$f"; fi
    done
    echo "VELRU_P10_FAIL rc=$rc"
fi' EXIT

echo "VELRU_P10_BEGIN"
. /usr/local/lib/velru/p10-helper-check.sh
set -x

# 1. Verify velrud systemd service & helper socket permissions (mode 660, UID 0)
i=0
while [ ! -S /run/velru/helper.sock ] && [ "$i" -lt 45 ]; do
    i=$((i + 1))
    sleep 1
done
systemctl is-active --quiet velrud.service
k=0
while [ ! -S /run/velru-health/health.sock ] && [ "$k" -lt 30 ]; do
    k=$((k + 1))
    sleep 1
done
systemctl is-active --quiet velru-healthd.service
test -S /run/velru-health/health.sock
test "$(stat -c '%u:%a' /run/velru-health)" = "1000:700"
/usr/local/bin/velru-check-ethernet
test -S /run/velru/helper.sock
sock_mode=$(stat -c '%a' /run/velru/helper.sock)
sock_uid=$(stat -c '%u' /run/velru/helper.sock)
test "$sock_uid" = "0"
test "$sock_mode" = "660"

# 2. Verify GUI autostart (Xorg + velru-ui running cleanly as unprivileged live user UID 1000)
j=0
while ! pgrep -x velru-ui >/dev/null 2>&1 && [ "$j" -lt 45 ]; do
    j=$((j + 1))
    sleep 1
done
pgrep -x velru-ui >/dev/null
ui_uid=$(ps -eo uid,comm | awk '$2 == "velru-ui" {print $1; exit}')
test "$ui_uid" = "1000"

# Exercise Firefox as the live user inside the assembled image, without network.
test "$(systemctl is-enabled chrony.service || true)" = masked
test "$(systemctl is-enabled systemd-timesyncd.service || true)" = masked
test -e /etc/chrony/velru.conf
/usr/sbin/chronyd -p -f /etc/chrony/velru.conf | grep -q 'time.cloudflare.com iburst nts'
ff_dir=$(mktemp -d)
chown 1000 "$ff_dir"
timeout 75 runuser -u "$(id -nu 1000)" -- env HOME="$ff_dir" /usr/bin/firefox-esr \
    --headless --no-remote --profile "$ff_dir" --screenshot "$ff_dir/boot.png" 'data:text/html,Velru%20ISO%20browser'
test -s "$ff_dir/boot.png"

# 3. Verify unprivileged live user can execute helper IPC flows without sudo
p10_check /tmp/p10-doctor.json doctor
if grep -q 'VELRUNVME0' /tmp/p10-doctor.json; then
    echo "Raw NVMe serial leaked in P10 doctor output!" >&2
    exit 10
fi
p10_check /tmp/p10-status.json status
grep -q '"safe_to_operate": true' /tmp/p10-status.json

# Mount/reconcile verified USB via helper & verify seeded P4/P10 local image
p10_check /tmp/p10-recovery.json recovery status --mount --read-write
grep -q '"mountpoint": "/run/velru/data"' /tmp/p10-recovery.json
p10_check /tmp/p10-reconcile.json recovery reconcile --mount
p10_check /tmp/p10-verify.json library verify p4-smoke-debian
grep -q '"trust_tier": "publisher_verified"' /tmp/p10-verify.json
p10_check /tmp/p10-prepare.json prepare p4-smoke-debian
plan_id=$(sed -n 's/.*"plan_id": "\([^"]*\)".*/\1/p' /tmp/p10-prepare.json | head -n1)
test -n "$plan_id"
p10_check /tmp/p10-reboot.json reboot "$plan_id" --confirm --dry-run
grep -q '"state": "ready"' /tmp/p10-reboot.json

# 4. Verify unprivileged terminal binary exists & user has no passwordless root shell trap
command -v xfce4-terminal >/dev/null || command -v xterm >/dev/null || command -v x-terminal-emulator >/dev/null
test "$(su -s /bin/sh user -c 'id -u')" = "1000"

command -v setxkbmap >/dev/null
if su -s /bin/sh user -c 'sudo -n true' 2>/dev/null; then
    echo "Unexpected passwordless sudo in the live session" >&2
    exit 11
fi
if su -s /bin/sh user -c 'id -nG' | tr ' ' '\n' | grep -Eq '^(disk|sudo)$'; then
    echo "Live user has privileged group access" >&2
    exit 12
fi
echo "VELRU_P10_OK"
sync
if [ "${POWEROFF:-0}" = "1" ]; then
    poweroff -f
fi
