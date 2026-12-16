#!/usr/bin/env bash
# Test the actual helper-generated handoff with Ventoy and Debian, on files only.
set -euo pipefail
cd "$(dirname "$0")/../.."
scripts=$PWD/tools/p16
archive=$(realpath "${1:?Ventoy 1.1.19 Linux tar.gz}")
installer=$(realpath "${2:?Debian trixie amd64 netboot mini.iso}")
[[ -f "$archive" && -f "$installer" ]]
echo "7eaa775fc5ecaef75ee81b5f0e98c976560db8e1d4032190ea8d70144da1e4a9  $archive" | sha256sum -c -
echo "d69ef04351f88be12f06a226a5b798d561ad4fa317e4ec74f4cce6a621ff9b1e  $installer" | sha256sum -c -
work=$(mktemp -d)
echo "Evidence directory $work"
mkdir "$work/rust"
cp "$installer" "$work/rust/installer.iso"
truncate -s 490496K "$work/data.img"
mkfs.exfat -L Ventoy "$work/data.img" >/dev/null
blkid -p -s UUID -o value "$work/data.img" > "$work/rust/uuid"
VELRU_P16_FIXTURE="$work/rust" cargo test --offline --locked -p velru-core --test p4_handoff_tests p16_confirm
grub-script-check "$work/rust/ventoy_grub.cfg"
cd "$work"
tar -xzf "$archive"
xz -dc ventoy-1.1.19/ventoy/ventoy.disk.img.xz > efi.img
# Dual-platform return marker, separate from the actual installer under test.
iso=velru-launcher
mkdir -p iso
printf 'serial --unit=0 --speed=115200\nterminal_output serial\necho ENTERED-%s\nhalt\n' "$iso" > marker.cfg
grub-mkstandalone -O x86_64-efi --locales="" --fonts="" -o bootx64.efi boot/grub/grub.cfg=marker.cfg
truncate -s 16M iso/efi.img
mkfs.fat iso/efi.img >/dev/null
mmd -i iso/efi.img ::/EFI ::/EFI/BOOT
mcopy -i iso/efi.img bootx64.efi ::/EFI/BOOT/
grub-mkstandalone -O i386-pc --locales="" --fonts="" --install-modules='biosdisk iso9660 normal serial halt echo' --modules='biosdisk iso9660 serial halt' -o bios.core boot/grub/grub.cfg=marker.cfg
cat /usr/lib/grub/i386-pc/cdboot.img bios.core > iso/bios.img
genisoimage -quiet -R -J -V VELRU -b bios.img -no-emul-boot -boot-load-size 4 -boot-info-table -eltorito-alt-boot -e efi.img -no-emul-boot -o "$iso.iso" iso
truncate -s 512M stick
printf 'label: dos\nstart=2048,size=980992,type=7,bootable\nstart=983040,size=65536,type=ef\n'|sfdisk stick >/dev/null
dd if=ventoy-1.1.19/boot/boot.img of=stick conv=notrunc bs=1 count=440 status=none
xz -dc ventoy-1.1.19/boot/core.img.xz|dd of=stick conv=notrunc bs=512 seek=1 status=none
dd if=efi.img of=stick conv=notrunc bs=512 seek=983040 status=none
dd if=/dev/urandom of=stick conv=notrunc bs=1 count=16 seek=384 status=none
python3 "$scripts/once-vm.py" populate
dd if=data.img of=stick bs=1M seek=1 conv=notrunc status=none
python3 "$scripts/once-vm.py" test
