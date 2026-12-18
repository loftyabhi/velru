#!/usr/bin/env bash
# Ephemeral validation before approval. Production signatures are verified separately.
set -euo pipefail
flasher=$1
manifest=$2
version=$3
if "$flasher" verify-manifest "$manifest" --version "$version"; then
    echo "Unsigned manifest accepted" >&2
    exit 1
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work"
gpg --batch --passphrase '' --quick-generate-key 'Velru CI Test <ci@velru.invalid>' ed25519 sign 1d
fpr=$(gpg --with-colons --list-keys | awk -F: '$1=="fpr" {print $10; exit}')
test -n "$fpr"
gpg --export "$fpr" > "$work/ring.gpg"
gpg --batch --yes --armor --detach-sign -u "$fpr" -o "$work/test.sig" "$manifest"
"$flasher" verify-manifest "$manifest" --sig "$work/test.sig" --keyring "$work/ring.gpg" --fingerprint "$fpr" --version "$version"
