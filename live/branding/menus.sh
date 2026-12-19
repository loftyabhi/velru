#!/bin/bash
# Render live-build overrides. No root or block devices needed.
set -eu
src=${1:?bootloader templates}
out=${2:?output}
verbose=${3:?verbose boot arguments}
normal=${4:-"$verbose quiet splash"}
failsafe=${5:-"$verbose nomodeset"}
art=$(dirname "$0")/menu
grub=$out/grub-pc
bios=$out/isolinux
mkdir -p "$grub/velru" "$bios"
cp "$art"/{boot.png,pick_c.png,theme.txt} "$grub/velru/"
sed -e '/^insmod play/d' -e '/^play /d' -e 's/gfxmode=800x600/gfxmode=1024x768,800x600,auto/' \
    "$src/grub-pc/config.cfg" > "$grub/config.cfg"
cat > "$grub/theme.cfg" <<'EOF'
set menu_color_normal=light-gray/black
set menu_color_highlight=black/light-cyan
if [ -f /boot/grub/velru/theme.txt ]; then
    insmod gfxmenu
    set theme=/boot/grub/velru/theme.txt
    export theme
fi
EOF
# Keep upstream generated failsafe, utilities, checksum and firmware entries.
grep -q '^@LINUX_LIVE@$' "$src/grub-pc/grub.cfg"
awk -v verbose="$verbose" '
/^@LINUX_LIVE@$/ {
    print "set timeout_style=menu"
    print "set timeout=3"
    print "menuentry \"Start Velru\" {"
    print "    linux @KERNEL_LIVE@ @APPEND_LIVE@"
    print "    initrd @INITRD_LIVE@"
    print "}"
    print "menuentry \"Velru launcher (RAM mode - toram)\" --hotkey=r {"
    print "    linux @KERNEL_LIVE@ @APPEND_LIVE@ toram"
    print "    initrd @INITRD_LIVE@"
    print "}"
    print "menuentry \"Velru launcher (Verbose diagnostics)\" --hotkey=v {"
    print "    linux @KERNEL_LIVE@ " verbose " findiso=${iso_path}"
    print "    initrd @INITRD_LIVE@"
    print "}"
    print "submenu \"Debian Live recovery\" {"
    print $0
    print "}"
    next
}
{print}
' "$src/grub-pc/grub.cfg" > "$grub/grub.cfg"
# Debian 13 expands syslinux_common/live.cfg.in after copying isolinux overrides.
sed 's/^timeout .*/timeout 30/' "$src/isolinux/isolinux.cfg" > "$bios/isolinux.cfg"
sed 's/^menu title Boot menu.*/menu title Velru USB/' "$src/syslinux_common/menu.cfg" > "$bios/menu.cfg"
# Render every BIOS command before live-build copies the overrides. Only
# kernel, initrd and flavour substitutions are left to binary_syslinux.
awk -v normal="$normal" -v failsafe="$failsafe" '
    /^[[:space:]]*append[[:space:]]+@APPEND_LIVE@$/ {print "    append " normal; next}
    /^[[:space:]]*append[[:space:]]+@APPEND_LIVE_FAILSAFE@$/ {print "    append " failsafe; next}
    {sub(/\^Live system \(@FLAVOUR@\)$/, "^Start Velru"); print}
' "$src/syslinux_common/live.cfg.in" > "$bios/live.cfg.in"
cat >> "$bios/live.cfg.in" <<EOF

label velru-ram
    menu label Velru launcher (^RAM mode - toram)
    linux @LINUX@
    initrd @INITRD@
    append $normal toram

label velru-verbose
    menu label Velru launcher (^Verbose diagnostics)
    linux @LINUX@
    initrd @INITRD@
    append $verbose
EOF
cp "$art/bios.png" "$bios/splash.png"
sed -e 's/#ffffffff #76a1d0ff/#ff102127 #ff83e0c7/g' -e 's/menu vshift 12/menu vshift 9/' \
    "$src/syslinux_common/stdmenu.cfg" > "$bios/stdmenu.cfg"
