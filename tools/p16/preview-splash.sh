#!/bin/bash
# Run installed Plymouth in a tiny RAM-only VM using a readable local kernel.
set -eu
cd "$(dirname "$0")/../.."
checker=$PWD/tools/p16/check-frames.py
kernel=${1:?Pass kernel version, e.g. 6.14.0-37-generic}
d=$(mktemp -d)
echo "$d"
mkdir -p "$d"/root/{proc,sys,dev,run/plymouth,tmp,etc/plymouth,bin,usr/share/plymouth/themes}
cp -r live/branding/plymouth "$d/root/usr/share/plymouth/themes/velru"
if [ -n "${2:-}" ]; then
    bash live/branding/menus.sh "$2" "$d/templates" "boot=live nopersistence"
fi
cd "$d/root"
cp /usr/bin/busybox bin/
ln -s busybox bin/sh
echo -e '[Daemon]\nTheme=velru\nShowDelay=0' > etc/plymouth/plymouthd.conf
for f in /usr/sbin/plymouthd /usr/bin/plymouth /usr/lib/x86_64-linux-gnu/plymouth/{details,script,text,renderers/*}.so; do
    cp -L --parents "$f" .
    for lib in $(ldd "$f" | awk '$3 ~ /^\// {print $3} $1 ~ /^\// {print $1}'); do
        cp -L --parents "$lib" .
    done
done
zstd -dc /lib/modules/"$kernel"/kernel/drivers/gpu/drm/tiny/bochs.ko.zst > bochs.ko
cat >init <<'EOF'
#!/bin/sh
/bin/busybox --install -s /bin
export PATH=/bin:/usr/bin:/usr/sbin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
exec > /dev/ttyS0 2>&1
insmod /bochs.ko
ls /dev/dri /dev/fb*
plymouthd --mode=boot --tty=/dev/tty1
plymouth show-splash
sleep 3
plymouth --ping || echo "Plymouth is unavailable"
plymouth display-message --text=velru-ram
sleep 5
plymouth display-message --text=velru-desktop
sleep 45
poweroff -f
EOF
chmod +x init
find . | cpio --quiet -o -H newc > "$d/initrd"
cd "$d"
export TMPDIR="$d"
if [ -d templates ]; then
    # The same Velru GRUB template, with a synthetic fallback and the tiny test initrd.
    mkdir -p boot/grub live
    cp -r templates/grub-pc/* boot/grub/
    cp /usr/share/grub/unicode.pf2 boot/grub/
    cp /boot/vmlinuz-"$kernel" live/vmlinuz
    cp initrd live/initrd.img
    sed -i -e 's|@KERNEL_LIVE@|/live/vmlinuz|g' -e 's|@INITRD_LIVE@|/live/initrd.img|g' -e 's|@APPEND_LIVE@|quiet splash fbcon=nodefer plymouth.ignore-udev|g' -e 's/@LINUX_LIVE@/menuentry "Recovery" { halt; }/' -e 's/@ENABLE_[A-Z_]*@/false/g' boot/grub/grub.cfg
    echo 'search --no-floppy --file --set=root /live/vmlinuz
    configfile /boot/grub/grub.cfg' >early.cfg
    grub-mkstandalone -O x86_64-efi -o bootx64.efi --locales="" --fonts="unicode" --modules='linux gfxmenu gfxterm png all_video play' boot/grub/grub.cfg=early.cfg
    truncate -s 96M test.img
    mkfs.fat test.img >/dev/null
    mmd -i test.img ::/EFI ::/EFI/BOOT
    mcopy -i test.img bootx64.efi ::/EFI/BOOT/
    mcopy -si test.img boot live ::/
    { for i in $(seq 1 43); do sleep 1; echo "screendump $d/frame$i.ppm"; done; echo quit; } | timeout 55 qemu-system-x86_64 -display none -nodefaults -machine q35 -device VGA -m 1024 -serial file:serial.log \
     -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
     -drive if=pflash,format=raw,snapshot=on,file=/usr/share/OVMF/OVMF_VARS_4M.fd \
     -drive format=raw,snapshot=on,file=test.img -monitor stdio >monitor.log
    python3 "$checker" "$d"
    exit
fi
{ sleep 9; echo "screendump $d/start.ppm"; sleep 4; echo "screendump $d/desktop.ppm"; sleep 2; echo quit; } |
timeout 25 qemu-system-x86_64 -display none -machine q35 -m 512 -vga std -net none -serial file:serial.log \
    -kernel /boot/vmlinuz-"$kernel" -initrd initrd -append 'quiet splash fbcon=nodefer plymouth.ignore-udev nokaslr' -monitor stdio >monitor.log
