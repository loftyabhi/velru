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
printf 'label normal\n\tlinux @LINUX@\n\tinitrd @INITRD@\n\tappend @APPEND_LIVE@\nlabel recovery\n\tlinux @LINUX@\n\tinitrd @INITRD@\n\tappend @APPEND_LIVE_FAILSAFE@\n' > "$src/syslinux_common/live.cfg.in"
verbose="boot=live log_buf_len=1M $block"
bash "$here/../../live/branding/menus.sh" "${1:-$src}" "$root/render" "$verbose" "$verbose quiet splash" "$verbose memtest noapic"
sed -e 's|@KERNEL_LIVE@|/live/vmlinuz|g' \
    -e 's|@INITRD_LIVE@|/live/initrd.img|g' \
    -e "s|@APPEND_LIVE@|$verbose quiet splash|g" \
    -e "s|@APPEND_VERIFY_CHECKSUMS@|$verbose verify-checksums|g" \
    -e "s|^@LINUX_LIVE@$|linux /live/vmlinuz $verbose memtest noapic|" \
    "$root/render/grub-pc/grub.cfg" > "$root/boot/grub/grub.cfg"
# Match binary_syslinux substitutions. The unexpanded @LINUX@ hid a
# regression where the validator treated a BIOS path as GRUB arguments.
sed 's|@LINUX@|/live/vmlinuz|g;s|@INITRD@|/live/initrd.img|g;s|@FLAVOUR@|amd64|g' \
    "$root/render/isolinux/live.cfg.in" > "$root/isolinux/live.cfg"
grep -Fq "append $verbose memtest noapic" "$root/isolinux/live.cfg"
grep -Fq "append $verbose quiet splash toram" "$root/isolinux/live.cfg"
sh "$here/check-menus.sh" "$root" "$block"
expect_rejection() {
    sed "$1" "$menu.good" > "$menu"
    if sh "$here/check-menus.sh" "$root" "$block" 2>/dev/null; then
        echo "Unexpectedly accepted $1 in $menu" >&2
        exit 1
    fi
}
for menu in "$root/boot/grub/grub.cfg" "$root/isolinux/live.cfg"; do
    cp "$menu" "$menu.good"
    expect_rejection "/toram/s/$block//"
    expect_rejection "/memtest/s/$block//"
    expect_rejection '/memtest/s/log_buf_len=1M//'
    expect_rejection '/memtest/s/$/ log_buf_len=8M/'
    expect_rejection '/memtest/s/$/ module_blacklist=other/'
    expect_rejection '/memtest/s/$/ @APPEND_LIVE@/'
    expect_rejection '0,/\/live\/vmlinuz/s|/live/vmlinuz|@LINUX@|'
    if [ "$menu" = "$root/isolinux/live.cfg" ]; then
        expect_rejection '/memtest/d'
        expect_rejection '/memtest/p'
        expect_rejection '0,/linux .*vmlinuz/{/linux .*vmlinuz/d;}'
        expect_rejection '/^label velru-verbose/s/verbose/ram/'
    fi
    mv "$menu.good" "$menu"
done
echo "Launcher policy fixtures passed"
