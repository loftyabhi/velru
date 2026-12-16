#!/bin/bash
# Disposable GRUB/OVMF theme test. No host block devices or network.
set -eu
cd "$(dirname "$0")/../.."
d=$(mktemp -d)
echo "$d"
export TMPDIR="$d"
cat > "$d/grub.cfg" <<'GRUB'
insmod all_video
insmod png
insmod gfxmenu
loadfont (memdisk)/boot/grub/fonts/unicode.pf2
set gfxmode=1024x768,auto
terminal_output gfxterm
set theme=(memdisk)/theme.txt
export theme
set timeout=30
menuentry "Start Velru" { halt; }
menuentry "Velru launcher (RAM mode - toram)" --hotkey=r { halt; }
menuentry "Velru launcher (Verbose diagnostics)" --hotkey=v { halt; }
menuentry "Live system (failsafe)" { halt; }
GRUB
grub-script-check "$d/grub.cfg"
grub-mkstandalone -O x86_64-efi -o "$d/bootx64.efi" --locales="" --fonts="unicode" \
 "boot/grub/grub.cfg=$d/grub.cfg" theme.txt=live/branding/menu/theme.txt \
 boot.png=live/branding/menu/boot.png pick_c.png=live/branding/menu/pick_c.png
truncate -s 64M "$d/test.img"
mkfs.fat "$d/test.img" >/dev/null
mmd -i "$d/test.img" ::/EFI ::/EFI/BOOT
mcopy -i "$d/test.img" "$d/bootx64.efi" ::/EFI/BOOT/
{ sleep 15; echo "screendump $d/start.ppm"; sleep 1; echo 'sendkey down'; sleep 1; echo "screendump $d/ram.ppm"; sleep 1; echo quit; } |
 timeout 25 qemu-system-x86_64 -display none -nodefaults -machine q35 -device VGA -m 512 \
 -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
 -drive if=pflash,format=raw,snapshot=on,file=/usr/share/OVMF/OVMF_VARS_4M.fd \
 -drive format=raw,snapshot=on,file="$d/test.img" -monitor stdio > "$d/monitor.log"
test -s "$d/start.ppm" && ! cmp -s "$d/start.ppm" "$d/ram.ppm"
