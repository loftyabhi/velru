#!/bin/bash
# Test real SYSLINUX graphics in SeaBIOS against a regular-file FAT image.
set -eu
cd "$(dirname "$0")/../.."
d=$(mktemp -d)
export TMPDIR="$d"
echo "$d"
bash live/branding/menus.sh "${1:-/usr/share/live/build/bootloaders}" "$d/templates" "boot=live nopersistence"
cd "$d/templates/isolinux"
sed -i '/@OPTIONAL_INSTALLER_INCLUDE@/d' menu.cfg
sed 's/@FLAVOUR@/amd64/g;s|@LINUX@|/live/vmlinuz|g;s|@INITRD@|/live/initrd.img|g;s/@APPEND_LIVE@/boot=live splash/g;s/@APPEND_LIVE_FAILSAFE@/boot=live nomodeset/g' live.cfg.in > live.cfg
sed 's/^timeout 30$/timeout 200/' isolinux.cfg > syslinux.cfg
touch utilities.cfg
truncate -s 32M "$d/test.img"
mkfs.fat "$d/test.img" >/dev/null
syslinux --install "$d/test.img"
mcopy -i "$d/test.img" *.cfg splash.png /usr/lib/syslinux/modules/bios/{libcom32,libutil,vesamenu}.c32 ::/
{ sleep 5; echo "screendump $d/bios.ppm"; sleep 1; echo quit; } |
timeout 15 qemu-system-x86_64 -display none -m 128 -nic none -drive format=raw,snapshot=on,file="$d/test.img" -monitor stdio > "$d/monitor.log"
