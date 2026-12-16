#!/bin/bash
set -eu
root=config/includes.chroot
scripts=$root/etc/initramfs-tools/scripts
mkdir -p "$root/usr/share/plymouth/themes/velru" "$scripts/init-premount" "$scripts/init-bottom" config/hooks/live
cp "$(dirname "$0")"/plymouth/* "$root/usr/share/plymouth/themes/velru/"
cat > "$scripts/init-premount/velru" <<'EOF'
#!/bin/sh
if [ "${1:-}" = prereqs ]; then echo plymouth; exit 0; fi
grep -qw splash /proc/cmdline || exit 0
# On slow or stuck media leave the console visible without interrupting boot.
(
    sleep 90
    if [ -e /run/velru-waiting-for-medium ]; then
        plymouth hide-splash || :
        echo "Velru is still preparing the live system. Keep the USB connected. For boot logs, restart with Verbose diagnostics." > /dev/console
    fi
) </dev/null >/dev/null 2>&1 &
touch /run/velru-waiting-for-medium
if grep -qw toram /proc/cmdline; then
    plymouth display-message --text=velru-ram || :
fi
EOF
cat > "$scripts/init-bottom/velru" <<'EOF'
#!/bin/sh
if [ "${1:-}" = prereqs ]; then exit 0; fi
rm -f /run/velru-waiting-for-medium
grep -qw splash /proc/cmdline || exit 0
plymouth display-message --text=velru-desktop || :
EOF
cat > config/hooks/live/0999-velru.hook.chroot <<'EOF'
#!/bin/sh
set -eu
plymouth-set-default-theme velru
update-initramfs -u -k all
for image in /boot/initrd.img-*; do
    lsinitramfs "$image" | grep -q 'themes/velru/velru.script$'
done
EOF
chmod 755 "$scripts/init-premount/velru" "$scripts/init-bottom/velru" config/hooks/live/0999-velru.hook.chroot
