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
lb config --distribution trixie --architecture amd64 --binary-image iso-hybrid \
    --bootloaders 'syslinux grub-efi' --uefi-secure-boot enable \
    --archive-areas 'main non-free-firmware' --mirror-bootstrap "$snapshot" \
    --mirror-chroot "$snapshot" --security false --updates false \
    --apt-recommends false --apt-indices false --firmware-chroot false \
    --debian-installer none --bootappend-live 'boot=live components nopersistence noresume systemd.gpt_auto=0' \
    --iso-volume VELRU_P1
cp "$source_dir/config/package-lists/velru.list.chroot" config/package-lists/
if [ -d "$source_dir/config/hooks" ]; then
    cp -a "$source_dir/config/hooks/." config/hooks/
fi
mkdir -p config/includes.chroot/etc
echo 'Velru P1 custom launcher' > config/includes.chroot/etc/velru-build
dpkg-query -W live-build debootstrap > build-tools.txt
lb build 2>&1 | tee build.log
mv live-image-amd64.hybrid.iso velru-launcher.iso
sha256sum velru-launcher.iso | tee SHA256SUMS
stat -c 'ISO size: %s bytes' velru-launcher.iso
echo "Custom launcher: $work/velru-launcher.iso"
