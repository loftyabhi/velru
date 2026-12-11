#!/bin/sh
# Read guest state from a read-only test CD after reaching the live console.
set -eu
exec >/dev/ttyS0 2>&1
echo VELRU_PROOF_BEGIN
cat /proc/uptime /proc/cmdline /etc/debian_version
uname -r
lsblk -o NAME,TYPE,FSTYPE,TRAN,MOUNTPOINTS
findmnt /
findmnt /run/live/medium
cat /proc/swaps
if test -d /sys/firmware/efi; then
    echo 'FIRMWARE=UEFI'
    set -- /sys/firmware/efi/efivars/SecureBoot-*
    test "$#" = 1 && test -f "$1"
    sb=$(od -An -j4 -N1 -tu1 "$1" | tr -d ' ')
    echo "UEFI SecureBoot=$sb"
    case "$sb" in
        0) ;;
        1)
            set -- /sys/firmware/efi/efivars/SetupMode-*
            test "$(od -An -j4 -N1 -tu1 "$1" | tr -d ' ')" = 0
            echo 'UEFI SetupMode=0'
            if command -v mokutil >/dev/null; then mokutil --sb-state; fi
            ;;
        *) exit 1 ;;
    esac
else
    echo 'FIRMWARE=BIOS'
fi
test "$(findmnt -n -o FSTYPE /)" = overlay
test "$(findmnt -n -o FSTYPE /run/live/medium)" = iso9660
if test -f /etc/velru-build; then
    grep -Fx 'Velru P1 custom launcher' /etc/velru-build
    echo VELRU_PROOF_CUSTOM_OK
else
    echo VELRU_PROOF_DEBIAN_OK
fi
