#!/usr/bin/env bash
# Build an intentionally unsigned harmless EFI ISO fixture for P1-03 negative control.
set -euo pipefail

out=${1:-unsigned-efi.iso}
for tool in grub-mkstandalone mformat mmd mcopy genisoimage sha256sum; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done

out_dir=$(cd "$(dirname "$out")" && pwd)
out_path="$out_dir/$(basename "$out")"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

cat > "$work/grub.cfg" <<'GRUB'
serial --unit=0 --speed=115200
terminal_output serial
echo VELRU_UNSIGNED_EFI_STARTED
halt
GRUB

grub-mkstandalone -O x86_64-efi --install-modules='normal serial echo halt' \
    --locales='' --fonts='' --themes='' \
    -o "$work/BOOTX64.EFI" "boot/grub/grub.cfg=$work/grub.cfg"

truncate -s 4M "$work/efiboot.img"
mformat -i "$work/efiboot.img" ::
mmd -i "$work/efiboot.img" ::/EFI ::/EFI/BOOT
mcopy -i "$work/efiboot.img" "$work/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI

mkdir -p "$work/iso/EFI/BOOT"
cp "$work/efiboot.img" "$work/iso/efiboot.img"
cp "$work/BOOTX64.EFI" "$work/iso/EFI/BOOT/BOOTX64.EFI"

genisoimage -quiet -R -J -V VELRU_UNSIGNED \
    -e efiboot.img -no-emul-boot \
    -o "$out_path" "$work/iso"

sha256sum "$work/BOOTX64.EFI" "$out_path"
