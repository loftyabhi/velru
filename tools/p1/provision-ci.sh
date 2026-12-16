#!/usr/bin/env bash
# Build the P1 fixture on a disposable GitHub VM. The only block target is a
# fresh loop device backed by this script's newly created regular file.
set -euo pipefail
[[ $EUID == 0 && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
(( $# == 3 )) || { echo "Expected verified ISO, Ventoy archive, ventoy.json" >&2; exit 2; }
iso=$(realpath "$1")
archive=$(realpath "$2")
config=$(realpath "$3")
for file in "$iso" "$archive" "$config"; do [[ -f $file ]]; done
printf '%s  %s\n' 7eaa775fc5ecaef75ee81b5f0e98c976560db8e1d4032190ea8d70144da1e4a9 "$archive" | sha256sum -c -
scratch=$(mktemp -d)
image=$PWD/stick.raw
(set -C; : > "$image")
truncate -s 32G "$image"
loop=$(losetup --find --show --partscan "$image")
mnt=$scratch/mount
mkdir "$mnt"
cleanup() {
    if mountpoint -q "$mnt"; then umount "$mnt"; fi
    losetup -d "$loop"
}
trap cleanup EXIT
[[ $loop =~ ^/dev/loop[0-9]+$ ]]
[[ $(losetup -lnO BACK-FILE "$loop") == "$image" ]]
[[ $(blockdev --getsize64 "$loop") == 34359738368 ]]
tar -xzf "$archive" -C "$scratch"
(cd "$scratch/ventoy-1.1.19" && printf 'y\ny\n' | sh Ventoy2Disk.sh -i -s "$loop" && sh Ventoy2Disk.sh -l "$loop")
udevadm settle
part=${loop}p1
[[ $(lsblk -ndo PKNAME "$part") == "${loop#/dev/}" ]]
[[ $(blkid -s TYPE -o value "$part") == exfat ]]
mount "$part" "$mnt"
mkdir -p "$mnt"/{bootable,ventoy}
if grep -q '/ventoy/velru/theme.txt' "$config"; then
    theme="$(dirname "$config")/../branding/menu"
    mkdir -p "$mnt/ventoy/velru"
    cp "$theme"/{boot.png,pick_c.png,theme.txt} "$mnt/ventoy/velru/"
fi
cp "$config" "$mnt/ventoy/ventoy.json"
cp "$iso" "$mnt/bootable/velru-launcher.iso"
sync -f "$mnt"
cmp "$iso" "$mnt/bootable/velru-launcher.iso"
