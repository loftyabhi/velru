#!/bin/sh
# Live QEMU guest verification of P2-02 through P2-05 using compiled `velru` CLI.
set -eu
exec >/dev/ttyS0 2>&1
trap 'rc=$?; if [ "$rc" -ne 0 ]; then
    echo "--- DEBUG DUMP (rc=$rc) ---"
    /tmp/velru doctor || true
    for f in /tmp/status.json /tmp/recovery.json /tmp/status-mounted.json /tmp/status-competing.json; do
        if [ -f "$f" ]; then echo "=== $f ==="; cat "$f"; fi
    done
    echo "VELRU_DEEP_FAIL rc=$rc"
fi' EXIT

. /tmp/mode.env
echo "VELRU_DEEP_BEGIN mode=${P2_CASE}"

# 1. P2-02: Redacted diagnostics (doctor) must succeed and redact attached NVMe serial.
/tmp/velru doctor --json >/tmp/doctor.json
if grep -q 'VELRUNVME0' /tmp/doctor.json; then
    echo "Raw NVMe serial leaked in velru doctor output!" >&2
    exit 10
fi
grep -q '"architecture": "x86_64"' /tmp/doctor.json
grep -q '"firmware": "uefi"' /tmp/doctor.json

# 2. P2-02 / P2-03: Status must exit 0, confirm internal disk safety, and positively ID boot USB.
/tmp/velru status --json >/tmp/status.json
cat /tmp/status.json
grep -q '"safe_to_operate": true' /tmp/status.json
grep -q "\"boot_mode\": \"${EXPECT_BOOT_MODE}\"" /tmp/status.json
grep -q "\"disk_kname\": \"${EXPECT_USB_DISK}\"" /tmp/status.json
grep -q "\"data_part_kname\": \"${EXPECT_USB_PART}\"" /tmp/status.json
grep -q '"efi_part_kname":' /tmp/status.json

# 3. P2-04 / P2-05: Safely mount /dev/mapper/VentoyPart RW at /run/velru/data and inspect recovery.
/tmp/velru recovery status --mount --read-write --json >/tmp/recovery.json
cat /tmp/recovery.json
grep -q '"mountpoint": "/run/velru/data"' /tmp/recovery.json
grep -q '"launcher_iso_present": true' /tmp/recovery.json
if [ "${EXPECT_ORPHAN_PART:-0}" = "1" ]; then
    grep -q '"kind": "orphaned_download"' /tmp/recovery.json
    grep -q '"relative_path": "downloads/p2-partial.part"' /tmp/recovery.json
    grep -q '"needs_attention": true' /tmp/recovery.json
fi

# Re-running status while mounted via VentoyPart must still succeed with active mountpoint.
/tmp/velru status --json >/tmp/status-mounted.json
grep -q '"safe_to_operate": true' /tmp/status-mounted.json
grep -q '"usb_mountpoint": "/run/velru/data"' /tmp/status-mounted.json

# 3b. P3 CLI checks inside live Ventoy VM: catalogue, jobs, library, reconcile, and import policy.
/tmp/velru catalogue list --json >/tmp/catalogue.json
grep -q '"release_id": "debian-live-13.6.0-amd64-standard"' /tmp/catalogue.json
grep -q '"release_id": "linuxmint-22.3-cinnamon-x86_64"' /tmp/catalogue.json
/tmp/velru jobs list --json >/tmp/jobs.json
/tmp/velru library list --json >/tmp/library.json
/tmp/velru recovery reconcile --mount --json >/tmp/reconcile.json
set +e
/tmp/velru import-url http://127.0.0.1/test.iso --acknowledge-unverified --json >/tmp/import-bad.json 2>&1
bad_import_rc=$?
set -e
test "$bad_import_rc" -ne 0
grep -q 'TLS_INVALID' /tmp/import-bad.json

# 4. Negative check (P2-04): mounting VentoyPart at an unexpected mountpoint must fail closed.
# (exFAT natively forbids POSIX symlinks; symlink traversal checks are covered in velru-linux tests.)
umount /run/velru/data
mkdir -p /tmp/badmnt
mount -t exfat -o ro /dev/mapper/VentoyPart /tmp/badmnt
set +e
/tmp/velru status --json >/tmp/status-competing.json
competing_rc=$?
set -e
umount /tmp/badmnt
rmdir /tmp/badmnt
test "$competing_rc" -ne 0
grep -q 'MountMismatch' /tmp/status-competing.json

# Re-check clean status after unexpected mount removed.
/tmp/velru status --json >/dev/null

echo "IDENTIFIED_USB_DISK=${EXPECT_USB_DISK} USB_PART=${EXPECT_USB_PART}"
echo "REMOUNT_DEVICE=/dev/mapper/VentoyPart BOOT_MODE=${EXPECT_BOOT_MODE}"
echo "DISK_SAFETY_CLEAN=1"
echo "VELRU_DEEP_OK"

if [ "${POWEROFF:-0}" = "1" ]; then
    sync
    nohup /bin/sh -c 'sleep 1; poweroff' >/dev/null 2>&1 &
fi
