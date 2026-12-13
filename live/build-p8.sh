#!/usr/bin/env bash
# P8 full graphical launcher ISO build (Debian 13 amd64 live-build + velru/velrud/velru-ui).
# Pass --bin-dir <DIR> containing compiled `velru`, `velrud`, and `velru-ui` release binaries.
set -euo pipefail

BIN_DIR=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --bin-dir)
            BIN_DIR=${2:?Missing --bin-dir path}
            shift 2
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

. /etc/os-release
[[ $ID == debian && $VERSION_CODENAME == trixie && $(dpkg --print-architecture) == amd64 && $EUID == 0 ]] || {
    echo 'Use a disposable Debian 13 amd64 build environment as root.' >&2
    exit 1
}
command -v lb >/dev/null || { echo 'Install live-build in the build VM.' >&2; exit 1; }
[[ -n "$BIN_DIR" ]] || { echo 'Provide --bin-dir containing velru, velrud, and velru-ui.' >&2; exit 1; }
for b in velru velrud velru-ui; do
    [[ -x "$BIN_DIR/$b" ]] || { echo "Missing executable binary: $BIN_DIR/$b" >&2; exit 1; }
done

source_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$source_dir/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/var/tmp}/velru-p8-build.XXXXXXXX")
echo "Build directory: $work"
cd "$work"

export SOURCE_DATE_EPOCH=1796860800
snapshot=https://snapshot.debian.org/archive/debian/20261210T000000Z/
boot_args='boot=live components live-config.noroot nopersistence noresume systemd.gpt_auto=0'

lb config --distribution trixie --architecture amd64 --binary-image iso-hybrid \
    --bootloaders 'syslinux grub-efi' --uefi-secure-boot enable \
    --archive-areas 'main non-free-firmware' --mirror-bootstrap "$snapshot" \
    --mirror-chroot "$snapshot" --security false --updates false \
    --apt-recommends false --apt-indices false --firmware-chroot false \
    --debian-installer none --bootappend-live "$boot_args" \
    --iso-volume VELRU_LIVE

# Keep the console-only sudo dependency out of the graphical package list.
sed '/^sudo$/d' "$source_dir/config/package-lists/velru.list.chroot" > config/package-lists/velru.list.chroot
cp "$source_dir/config/package-lists/velru-desktop.list.chroot" config/package-lists/

# Inject compiled binaries, helper systemd service, notices, and GUI auto-launch config
mkdir -p config/includes.chroot/usr/local/bin \
         config/includes.chroot/etc/systemd/system/multi-user.target.wants \
         config/includes.chroot/etc/systemd/system/getty@tty1.service.d \
         config/includes.chroot/etc/skel \
         config/includes.chroot/usr/share/velru

install -m 0755 "$BIN_DIR/velru" config/includes.chroot/usr/local/bin/velru
install -m 0755 "$BIN_DIR/velrud" config/includes.chroot/usr/local/bin/velrud
install -m 0755 "$BIN_DIR/velru-ui" config/includes.chroot/usr/local/bin/velru-ui

for doc in LICENSE THIRD_PARTY_NOTICES.md SECURITY.md; do
    if [[ -f "$repo_root/$doc" ]]; then
        install -m 0644 "$repo_root/$doc" "config/includes.chroot/usr/share/velru/$doc"
    fi
done

echo 'Velru P8 graphical launcher' > config/includes.chroot/etc/velru-build

cat > config/includes.chroot/etc/systemd/system/velrud.service << 'EOF'
[Unit]
Description=Velru privileged USB helper daemon
After=local-fs.target systemd-udev-settle.service
Before=display-manager.service getty@tty1.service

[Service]
Type=simple
ExecStart=/usr/local/bin/velrud --socket /run/velru/helper.sock --allow-uid 1000 --socket-gid 1000 --mode 660
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
ln -sf ../velrud.service config/includes.chroot/etc/systemd/system/multi-user.target.wants/velrud.service

cat > config/includes.chroot/etc/skel/.xinitrc << 'EOF'
#!/bin/sh
openbox --sm-disable &
while true; do
    /usr/local/bin/velru-ui --helper-socket /run/velru/helper.sock >>/tmp/velru-ui.log 2>&1
    sleep 1
done
EOF
chmod 0755 config/includes.chroot/etc/skel/.xinitrc

cat > config/includes.chroot/etc/skel/.bash_profile << 'EOF'
if [ -z "${DISPLAY:-}" ] && [ "$(tty)" = "/dev/tty1" ]; then
    exec startx -- -nolisten tcp
fi
EOF
chmod 0644 config/includes.chroot/etc/skel/.bash_profile

dpkg-query -W live-build debootstrap > build-tools.txt

{
    lb bootstrap
    lb chroot

    mapfile -t kernels < <(ls -1 chroot/boot/vmlinuz-* | sort -V)
    mapfile -t initrds < <(ls -1 chroot/boot/initrd.img-* | sort -V)
    [[ ${#kernels[@]} -ge 1 && ${#initrds[@]} -ge 1 ]] || {
        echo "Missing chroot kernel/initrd under chroot/boot" >&2
        exit 1
    }
    kfile=$(basename "${kernels[-1]}")
    ifile=$(basename "${initrds[-1]}")

    mkdir -p config/bootloaders
    cp -r /usr/share/live/build/bootloaders/grub-pc config/bootloaders/grub-pc
    grub_tpl=config/bootloaders/grub-pc/grub.cfg
    grep -Fq '@LINUX_LIVE@' "$grub_tpl" || { echo "Expected @LINUX_LIVE@ in $grub_tpl" >&2; exit 1; }
    awk -v k="/live/$kfile" -v i="/live/$ifile" -v args="$boot_args" '
    { print }
    /@LINUX_LIVE@/ {
        print ""
        print "menuentry \"Velru launcher (RAM mode - toram)\" --hotkey=r {"
        print "\tlinux\t" k " " args " findiso=${iso_path} toram"
        print "\tinitrd\t" i
        print "}"
    }
    ' "$grub_tpl" > "${grub_tpl}.tmp"
    mv "${grub_tpl}.tmp" "$grub_tpl"

    lb installer
    lb binary
} 2>&1 | tee build.log

grep -Fq 'Velru launcher (RAM mode - toram)' binary/boot/grub/grub.cfg || {
    echo "Generated binary/boot/grub/grub.cfg lacks toram menuentry" >&2
    exit 1
}
mv live-image-amd64.hybrid.iso velru-launcher.iso
sha256sum velru-launcher.iso | tee SHA256SUMS
stat -c 'ISO size: %s bytes' velru-launcher.iso
echo "P8 launcher ISO: $work/velru-launcher.iso"
