#!/bin/sh
set -eu
here=$(dirname "$0")
build=$here/../../live/build-launcher.sh
block=module_blacklist=rtl8xxxu,cfg80211,mac80211
grep -Fq "wifi_block='$block'" "$build"
grep -Fq 'log_buf_len=1M $wifi_block' "$build"
grep -Fq -- '--bootappend-live-failsafe "$failsafe_args"' "$build"
grep -Fq 'failsafe_args="$verbose_args memtest ' "$build"
grep -Fxq 'RuntimeMaxUse=32M' "$build"
grep -Fxq 'Storage=volatile' "$build"
grep -Fxq 'unmanaged-devices=type:wifi' "$build"
if grep -Eq '>>[[:space:]]*/tmp/.*log' "$build"; then exit 1; fi
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/boot/grub" "$root/isolinux"
# Exercise the real renderer with minimal live-build templates.
src=$root/templates
mkdir -p "$src/grub-pc" "$src/isolinux" "$src/syslinux_common"
touch "$src/grub-pc/config.cfg" "$src/isolinux/isolinux.cfg" \
    "$src/syslinux_common/menu.cfg" "$src/syslinux_common/stdmenu.cfg"
echo '@LINUX_LIVE@' > "$src/grub-pc/grub.cfg"
printf 'label normal\n\tappend @APPEND_LIVE@\nlabel recovery\n\tappend @APPEND_LIVE_FAILSAFE@\n' > "$src/syslinux_common/live.cfg.in"
verbose="boot=live log_buf_len=1M $block"
bash "$here/../../live/branding/menus.sh" "${1:-$src}" "$root/render" "$verbose" "$verbose quiet splash" "$verbose memtest noapic"
sed "s|@KERNEL_LIVE@|/live/vmlinuz|g;s|@APPEND_LIVE@|$verbose quiet splash|g;s|@APPEND_VERIFY_CHECKSUMS@|$verbose verify-checksums|g" \
    "$root/render/grub-pc/grub.cfg" > "$root/boot/grub/grub.cfg"
cp "$root/render/isolinux/live.cfg.in" "$root/isolinux/live.cfg"
grep -Fq "append $verbose memtest noapic" "$root/isolinux/live.cfg"
grep -Fq "append $verbose quiet splash toram" "$root/isolinux/live.cfg"
sh "$here/check-menus.sh" "$root" "$block"
for menu in "$root/boot/grub/grub.cfg" "$root/isolinux/live.cfg"; do
    cp "$menu" "$menu.good"
    sed -i "/toram/s/$block//" "$menu"
    if sh "$here/check-menus.sh" "$root" "$block" 2>/dev/null; then exit 1; fi
    mv "$menu.good" "$menu"
done
menu="$root/isolinux/live.cfg"
for token in "$block" log_buf_len=1M; do
    cp "$menu" "$menu.good"
    sed -i "/memtest/s/$token//" "$menu"
    if sh "$here/check-menus.sh" "$root" "$block" 2>/dev/null; then exit 1; fi
    mv "$menu.good" "$menu"
done
echo "Launcher policy fixtures passed"
