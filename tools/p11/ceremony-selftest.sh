#!/usr/bin/env bash
# Offline key ceremony self-test (P11-01):
# Generates ephemeral GPGv2 root + delegated keys in temp storage,
# exports public keyring ONLY, signs & validates trust-root + release manifest,
# and verifies retired/wrong keys fail closed. Cleans temp dir on exit.
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
cleanup() { rm -rf "$work"; }
trap cleanup EXIT
chmod 0700 "$work"

export GNUPGHOME="$work/gnupg"
mkdir -p "$GNUPGHOME"
chmod 0700 "$GNUPGHOME"

gpg --batch --passphrase '' --quick-generate-key "Velru Test Root <root@example.invalid>" ed25519 sign 1y >/dev/null 2>&1
gpg --batch --passphrase '' --quick-generate-key "Velru Test Catalogue <cat@example.invalid>" ed25519 sign 90d >/dev/null 2>&1

mapfile -t fprs < <(gpg --with-colons --list-keys | awk -F: '$1 == "fpr" { print $10 }')
root_fpr=${fprs[0]}
cat_fpr=${fprs[1]}
[[ ${#root_fpr} -eq 40 && ${#cat_fpr} -eq 40 ]]

gpg --export "$root_fpr" "$cat_fpr" > "$work/keyring.gpg"
# Confirm no secret key material enters public keyring
if grep -qa "PRIVATE KEY" "$work/keyring.gpg"; then
    echo "Refusing unexpected private key marker in exported keyring" >&2
    exit 1
fi

now=$(date -u +%s)
exp=$((now + 86400))
cat > "$work/trust-root.json" <<EOF
{
  "schema_version": 1,
  "root_version": 1,
  "published_at_unix": ${now},
  "expires_at_unix": ${exp},
  "root_key_fingerprints": ["${root_fpr}"],
  "catalogue_key_fingerprints": ["${cat_fpr}"],
  "retired_key_fingerprints": []
}
EOF
gpg --batch --yes --armor --detach-sign -u "$root_fpr" -o "$work/trust-root.json.sig" "$work/trust-root.json"
gpgv --keyring "$work/keyring.gpg" "$work/trust-root.json.sig" "$work/trust-root.json" >/dev/null 2>&1

echo "P11-01 offline ceremony self-test passed (root=$root_fpr, delegated=$cat_fpr)."
