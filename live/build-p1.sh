#!/usr/bin/env bash
# Run in a disposable Debian 13 amd64 build VM with live-build installed.
set -euo pipefail
. /etc/os-release
[[ $ID == debian && $VERSION_CODENAME == trixie && $(dpkg --print-architecture) == amd64 && $EUID == 0 ]] || {
    echo 'Use a disposable Debian 13 amd64 build environment as root.' >&2
    exit 1
}
command -v lb >/dev/null || { echo 'Install live-build in the build VM.' >&2; exit 1; }
source_dir=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/var/tmp}/velru-build.XXXXXXXX")
echo "Build directory: $work"
cd "$work"
export SOURCE_DATE_EPOCH=1796860800
snapshot=https://snapshot.debian.org/archive/debian/20261210T000000Z/
boot_args='boot=live components nopersistence noresume systemd.gpt_auto=0'
lb config --distribution trixie --architecture amd64 --binary-image iso-hybrid \
    --bootloaders 'syslinux grub-efi' --uefi-secure-boot enable \
    --archive-areas 'main non-free-firmware' --mirror-bootstrap "$snapshot" \
    --mirror-chroot "$snapshot" --security false --updates false \
    --apt-recommends false --apt-indices false --firmware-chroot false \
    --debian-installer none --bootappend-live "$boot_args" \
    --iso-volume VELRU_P1
cp "$source_dir/config/package-lists/velru.list.chroot" config/package-lists/
mkdir -p config/includes.chroot/etc
echo 'Velru P1 custom launcher' > config/includes.chroot/etc/velru-build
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
        print "menuentry \"Velru P1 launcher (RAM mode - toram)\" --hotkey=r {"
        print "\tlinux\t" k " " args " findiso=${iso_path} toram"
        print "\tinitrd\t" i
        print "}"
    }
    ' "$grub_tpl" > "${grub_tpl}.tmp"
    mv "${grub_tpl}.tmp" "$grub_tpl"
    echo "Patched GRUB template:"
    cat "$grub_tpl"

    lb installer
    lb binary
} 2>&1 | tee build.log

grep -Fq 'Velru P1 launcher (RAM mode - toram)' binary/boot/grub/grub.cfg || {
    echo "Generated binary/boot/grub/grub.cfg lacks toram menuentry" >&2
    exit 1
}
mv live-image-amd64.hybrid.iso velru-launcher.iso
sha256sum velru-launcher.iso | tee SHA256SUMS
stat -c 'ISO size: %s bytes' velru-launcher.iso
echo "Custom launcher: $work/velru-launcher.iso"
