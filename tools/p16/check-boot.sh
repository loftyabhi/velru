#!/bin/bash
# Smoke test the same files consumed by Debian live-build without a root build.
set -eu
cd "$(dirname "$0")/../.."
src=$PWD
grep -q "quiet splash fbcon=nodefer" live/build-launcher.sh
d=$(mktemp -d)
bash live/branding/menus.sh "${1:-/usr/share/live/build/bootloaders}" "$d/files" "boot=live nopersistence"
cd "$d"
bash "$src/live/branding/splash.sh"
for f in config/includes.chroot/etc/initramfs-tools/scripts/*/velru config/hooks/live/*; do
    test -x "$f"
    sh -n "$f"
done
test -f config/includes.chroot/usr/share/plymouth/themes/velru/brand.png
grep -qx 'timeout 30' files/isolinux/isolinux.cfg
grep -q 'menu default' files/isolinux/live.cfg.in
grep -q 'append boot=live nopersistence nomodeset$' files/isolinux/live.cfg.in
grep -q 'append boot=live nopersistence quiet splash toram$' files/isolinux/live.cfg.in
grep -q '^set timeout=3' files/grub-pc/grub.cfg
grep -q '@LINUX_LIVE@' files/grub-pc/grub.cfg
sed -e 's|@KERNEL_LIVE@|/live/vmlinuz|g' -e 's|@INITRD_LIVE@|/live/initrd.img|g' \
    -e 's/@APPEND_LIVE@/boot=live splash findiso=${iso_path}/g' \
    -e 's/@LINUX_LIVE@/menuentry "Recovery" { halt; }/' \
    -e 's/@ENABLE_[A-Z_]*@/false/g' files/grub-pc/grub.cfg > fixture.cfg
grub-script-check fixture.cfg
grub-script-check files/grub-pc/theme.cfg
grep -q 'splash findiso=.* toram' fixture.cfg
grep -q 'boot=live nopersistence findiso=' fixture.cfg
echo "Checked boot templates in $d"
