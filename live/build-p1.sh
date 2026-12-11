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

# Add an explicit Copy-to-RAM (toram) menuentry via live-build's GRUB template.
mkdir -p config/bootloaders
cp -r /usr/share/live/build/bootloaders/grub-pc config/bootloaders/grub-pc
toram_added=0
for tpl in config/bootloaders/grub-pc/live.cfg.in config/bootloaders/grub-pc/grub.cfg; do
    if [[ -f $tpl ]] && grep -q '^[[:space:]]*menuentry[[:space:]]' "$tpl"; then
        awk '
        BEGIN { in_entry = 0; captured = 0; inserted = 0; block = "" }
        /^[[:space:]]*menuentry[[:space:]]/ && !captured {
            in_entry = 1
            block = $0 "\n"
            next
        }
        in_entry {
            block = block $0 "\n"
            if (/^[[:space:]]*}[[:space:]]*$/) {
                in_entry = 0
                captured = 1
                toram_block = block
                sub(/menuentry[[:space:]]+"[^"]+"/, "menuentry \"Velru P1 launcher (RAM mode - toram)\"", toram_block)
                sub(/menuentry[[:space:]]+\x27[^\x27]+\x27/, "menuentry \"Velru P1 launcher (RAM mode - toram)\"", toram_block)
                gsub(/linux[[:space:]]+[^\n]+/, "& toram", toram_block)
                printf "%s%s", block, toram_block
                inserted = 1
                next
            }
            next
        }
        { print }
        END { if (!inserted) exit 2 }
        ' "$tpl" > "${tpl}.tmp"
        mv "${tpl}.tmp" "$tpl"
        toram_added=1
        echo "Patched GRUB template with toram entry: $tpl"
        cat "$tpl"
        break
    fi
done
[[ $toram_added == 1 ]] || { echo "Failed to locate GRUB menuentry template under config/bootloaders/grub-pc" >&2; exit 1; }

mkdir -p config/includes.chroot/etc
echo 'Velru P1 custom launcher' > config/includes.chroot/etc/velru-build
dpkg-query -W live-build debootstrap > build-tools.txt
lb build 2>&1 | tee build.log
grep -Fq 'toram' binary/boot/grub/grub.cfg || { echo "Generated binary/boot/grub/grub.cfg lacks toram entry" >&2; exit 1; }
mv live-image-amd64.hybrid.iso velru-launcher.iso
sha256sum velru-launcher.iso | tee SHA256SUMS
stat -c 'ISO size: %s bytes' velru-launcher.iso
echo "Custom launcher: $work/velru-launcher.iso"
