#!/bin/sh
# Deep P1 guest validation script for P1-05 through P1-09.
# Reads parameters from /mnt/mode.env on the read-only P1PROOF CD.
set -eux
exec >/dev/ttyS0 2>&1
trap 'rc=$?; if [ "$rc" -ne 0 ]; then echo "VELRU_DEEP_FAIL rc=$rc"; fi' EXIT

. /mnt/mode.env

echo "VELRU_DEEP_BEGIN mode=${CASE_MODE}"
cat /proc/uptime
cat /proc/cmdline
cat /etc/debian_version
uname -r
grep -E '^(MemTotal|MemFree|MemAvailable|Buffers|Cached|Shmem):' /proc/meminfo
lsblk -o NAME,TYPE,SIZE,FSTYPE,LABEL,UUID,PARTUUID,TRAN,MOUNTPOINTS
echo "--- findmnt ---"
findmnt
echo "--- mountinfo ---"
cat /proc/self/mountinfo
echo "--- swaps ---"
cat /proc/swaps
echo "--- mdstat ---"
if [ -e /proc/mdstat ]; then
    cat /proc/mdstat
else
    echo "(no /proc/mdstat; md_mod not loaded)"
fi
echo "--- dmsetup ---"
dmsetup ls || true
dmsetup table || true
echo "--- /dev/mapper ---"
ls -la /dev/mapper

test "$(findmnt -n -o FSTYPE /)" = overlay
grep -Fx 'Velru P1 custom launcher' /etc/velru-build

# Mandatory internal disk safety checks across every P1 mode
test "$(awk 'NR>1 {c++} END {print c+0}' /proc/swaps)" = 0
if [ -e /proc/mdstat ]; then
    awk '/^md[0-9]+/ { print "Unexpected active RAID device:", $1; exit 1 }' /proc/mdstat
fi

if [ "${EXPECT_TORAM:-0}" = 1 ]; then
    grep -qw 'toram' /proc/cmdline
    findmnt -R /run/live || true
    df -h /run/live/medium || true
    med_fstype=$(findmnt -n -o FSTYPE /run/live/medium)
    echo "TORAM_MEDIUM_FSTYPE=${med_fstype}"
    case "$med_fstype" in
        tmpfs|ramfs) ;;
        *) echo "Expected tmpfs/ramfs for toram, got $med_fstype" >&2; exit 1 ;;
    esac
else
    awk '/(^|[[:space:]])toram([=[:space:]]|$)/ { print "Unexpected toram in normal mode"; exit 1 }' /proc/cmdline
    test "$(findmnt -n -o FSTYPE /run/live/medium)" = iso9660
fi

# Positively identify the USB backing disk via Ventoy's dm-slave, not a hardcoded name.
usb_part=""
usb_disk=""
if [ -e /dev/mapper/VentoyPart ]; then
    vp_real=$(basename "$(readlink -f /dev/mapper/VentoyPart)")
    usb_part=$(ls "/sys/class/block/$vp_real/slaves" 2>/dev/null | head -n 1 || true)
    if [ -n "$usb_part" ]; then
        usb_disk=$(lsblk -ndo PKNAME "/dev/$usb_part" 2>/dev/null || true)
    fi
fi
if [ -z "$usb_disk" ]; then
    usb_disk=$(lsblk -ndo NAME,TRAN | awk '$2 == "usb" {print $1; exit}')
fi
echo "IDENTIFIED_USB_DISK=${usb_disk:-none} USB_PART=${usb_part:-none}"

# Source USB provenance dump (P1-07)
echo "--- usb provenance ---"
for dev in "/dev/${usb_disk}" "/dev/${usb_part}" /dev/mapper/VentoyPart /dev/mapper/ventoy; do
    if [ -n "$dev" ] && [ "$dev" != "/dev/" ] && [ -e "$dev" ]; then
        echo "=== udevadm $dev ==="
        udevadm info --query=property "$dev" | grep -E '^(DEVNAME|DEVTYPE|ID_BUS|ID_MODEL|ID_SERIAL|ID_FS_|ID_PART_|DM_NAME)=' || true
    fi
done

case "$CASE_MODE" in
    p1-05-*)
        ;;
    p1-06-disk-safety)
        test -n "$usb_disk"
        # Ensure no internal block device (anything other than identified USB / cdrom / loop / Ventoy dm) is mounted.
        bad_mounts=$(lsblk -nr -o NAME,MOUNTPOINT | awk -v usb="$usb_disk" '$2 != "" && $1 !~ ("^(" usb "|sr|loop|VentoyPart|ventoy)") {print $0}')
        if [ -n "$bad_mounts" ]; then
            echo "Unexpected internal mount(s): $bad_mounts" >&2
            exit 1
        fi
        # Ensure dmsetup contains no LVM/crypt/internal mappings (only Ventoy*)
        bad_dm=$(dmsetup ls | awk '$1 != "No" && $1 !~ /^Ventoy/ && $1 != "ventoy" {print $0}')
        if [ -n "$bad_dm" ]; then
            echo "Unexpected dm devices: $bad_dm" >&2
            exit 1
        fi
        echo "DISK_SAFETY_CLEAN=1"
        ;;
    p1-08-remount)
        mkdir -p /run/velru/data
        mount_dev=""
        if [ -b /dev/mapper/VentoyPart ]; then
            mount_dev="/dev/mapper/VentoyPart"
        elif [ -b /dev/sda1 ]; then
            mount_dev="/dev/sda1"
        else
            echo "No Ventoy data partition device found" >&2
            exit 1
        fi
        echo "REMOUNT_DEVICE=${mount_dev}"
        mount -t exfat -o rw,umask=022 "$mount_dev" /run/velru/data
        test -f /run/velru/data/bootable/velru-launcher.iso
        iso_actual=$(sha256sum /run/velru/data/bootable/velru-launcher.iso | awk '{print $1}')
        echo "ISO_SHA256_ON_USB=${iso_actual}"
        test "$iso_actual" = "$EXPECTED_ISO_SHA256"
        printf 'VELRU_P1_08_REMOUNT_OK\n' > /run/velru/data/p1-08-marker.txt
        sync -f /run/velru/data/p1-08-marker.txt
        sync
        grep -Fx 'VELRU_P1_08_REMOUNT_OK' /run/velru/data/p1-08-marker.txt
        umount /run/velru/data
        echo "REMOUNT_WRITE_OK=1"
        ;;
    p1-08-verify-reboot)
        mkdir -p /run/velru/data
        mount_dev="/dev/mapper/VentoyPart"
        test -b "$mount_dev"
        mount -t exfat -o ro "$mount_dev" /run/velru/data
        grep -Fx 'VELRU_P1_08_REMOUNT_OK' /run/velru/data/p1-08-marker.txt
        iso_actual=$(sha256sum /run/velru/data/bootable/velru-launcher.iso | awk '{print $1}')
        test "$iso_actual" = "$EXPECTED_ISO_SHA256"
        umount /run/velru/data
        echo "REMOUNT_REBOOT_VERIFIED=1"
        ;;
    p1-09-network)
        echo "--- network ---"
        nmcli general status
        nmcli -t -f DEVICE,TYPE,STATE device
        ip -br addr
        # Wait briefly for DHCP on virtio-net-pci if NetworkManager is still connecting.
        for i in 1 2 3 4 5 6; do
            if nmcli -t -f STATE general | grep -q '^connected'; then
                break
            fi
            sleep 2
        done
        nmcli general status
        # A pipeline ending in head would hide a failed curl in /bin/sh.
        status=$(curl -fsSIL --proto '=https' --proto-redir '=https' --max-time 25 \
            -o /dev/null -w '%{http_code}' https://deb.debian.org/debian/dists/trixie/Release)
        test "$status" = 200
        echo "NETWORK_HTTPS_OK=1"
        ;;
    *)
        echo "Unknown CASE_MODE: $CASE_MODE" >&2
        exit 1
        ;;
esac

echo "VELRU_DEEP_OK"
sync
if [ "${POWEROFF:-0}" = 1 ]; then
    echo "VELRU_POWERING_OFF"
    sleep 1
    poweroff
fi
