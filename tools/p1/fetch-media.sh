#!/usr/bin/env bash
# Fetch and verify the upstream P1 control media on a networked host.
set -euo pipefail
umask 077

dest=${1:-"$HOME/Downloads/velru-p1"}
mkdir -p -- "$dest"
cd -- "$dest"
work=$(mktemp -d .verify.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
mkdir -m 700 "$work/gnupg"
export GNUPGHOME="$PWD/$work/gnupg"

ventoy=ventoy-1.1.19-linux.tar.gz
ventoy_hash=7eaa775fc5ecaef75ee81b5f0e98c976560db8e1d4032190ea8d70144da1e4a9
iso=debian-live-13.6.0-amd64-standard.iso
debian=https://cdimage.debian.org/cdimage/archive/13.6.0-live/amd64/iso-hybrid
active=https://cdimage.debian.org/debian-cd/13.6.0-live/amd64/iso-hybrid

fetch() {
    curl --fail --location --proto '=https' --proto-redir '=https' \
        --retry 2 --connect-timeout 15 --output "$2" "$1"
}

# Debian moves point releases from the release tree to the archive.
if ! fetch "$debian/SHA512SUMS" "$work/SHA512SUMS"; then
    debian=$active
    fetch "$debian/SHA512SUMS" "$work/SHA512SUMS"
fi
fetch "$debian/SHA512SUMS.sign" "$work/SHA512SUMS.sign"
for fingerprint in 10460DAD76165AD81FBC0CE9988021A964E6EA7D DF9B9C49EAA9298432589D76DA87E80D6294BE9B; do
    fetch "https://www.debian.org/CD/key-${fingerprint: -16}.txt" "$work/key.asc"
    gpg --batch --no-autostart --import "$work/key.asc"
    gpg --batch --list-keys "$fingerprint" >/dev/null
    gpg --batch --export "$fingerprint" >> "$work/cd.gpg"
done
gpgv --status-fd 1 --keyring "$PWD/$work/cd.gpg" "$work/SHA512SUMS.sign" "$work/SHA512SUMS" > "$work/signature.status"
iso_hash=$(awk -v iso="$iso" '$2 == iso || $2 == "*" iso { print $1 }' "$work/SHA512SUMS")
[[ $iso_hash =~ ^[[:xdigit:]]{128}$ ]] || { echo "Expected one signed checksum for $iso" >&2; exit 1; }

verify_media() {
    local name=$1 url=$2 checksum=$3 digest=$4
    if [[ -e $name ]]; then
        printf '%s  %s\n' "$digest" "$name" | "$checksum" -c -
    else
        fetch "$url" "$work/$name"
        printf '%s  %s\n' "$digest" "$work/$name" | "$checksum" -c -
        mv -- "$work/$name" "$name"
    fi
}
verify_media "$ventoy" "https://github.com/ventoy/Ventoy/releases/download/v1.1.19/$ventoy" sha256sum "$ventoy_hash"
verify_media "$iso" "$debian/$iso" sha512sum "$iso_hash"
for evidence in SHA512SUMS SHA512SUMS.sign signature.status cd.gpg; do
    mv -- "$work/$evidence" "$evidence"
done
printf 'Verified P1 control media in %s\n' "$PWD"
