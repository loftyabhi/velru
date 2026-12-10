#!/usr/bin/env bash
# Boot a local EFI fixture over emulated USB before provisioning Ventoy.
set -euo pipefail

if (( EUID == 0 )); then
    echo "Run this test as an unprivileged user." >&2
    exit 1
fi

code=/usr/share/OVMF/OVMF_CODE_4M.fd
vars=/usr/share/OVMF/OVMF_VARS_4M.fd
for firmware in "$code" "$vars"; do
    [[ -f "$firmware" && -r "$firmware" ]] || { echo "Missing $firmware" >&2; exit 1; }
done
for tool in qemu-system-x86_64 grub-mkstandalone mformat mmd mcopy timeout; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done

umask 077
work=$(mktemp -d /tmp/velru-uefi.XXXXXXXX)
echo "Evidence directory: $work"
cd "$work"
cat > grub.cfg <<'GRUB'
serial --unit=0 --speed=115200
terminal_output serial
echo VELRU_EFI_FIXTURE_STARTED
halt
GRUB
grub-mkstandalone -O x86_64-efi --install-modules='normal serial echo halt' \
    --locales='' --fonts='' --themes='' -o BOOTX64.EFI boot/grub/grub.cfg=grub.cfg

truncate -s 64M stick.raw
mformat -i stick.raw -F ::
mmd -i stick.raw ::/EFI ::/EFI/BOOT
mcopy -i stick.raw BOOTX64.EFI ::/EFI/BOOT/BOOTX64.EFI
cp "$vars" vars.fd
sha256sum "$code" "$vars" BOOTX64.EFI stick.raw > inputs.sha256

timeout -k 5s 90s qemu-system-x86_64 -no-user-config -nodefaults \
    -machine q35 -accel tcg -m 256 -smp 1 -display none -monitor none \
    -serial file:serial.log -nic none -no-reboot \
    -drive "if=pflash,unit=0,format=raw,readonly=on,file=$code" \
    -drive if=pflash,unit=1,format=raw,file=vars.fd \
    -device qemu-xhci,id=xhci \
    -drive if=none,id=stick,format=raw,readonly=on,file=stick.raw \
    -device usb-storage,bus=xhci.0,drive=stick,bootindex=1

if ! grep -aFq VELRU_EFI_FIXTURE_STARTED serial.log; then
    echo "Guest marker missing. Inspect $work/serial.log." >&2
    exit 1
fi
echo "PASS: OVMF booted the EFI fixture from the emulated USB."
