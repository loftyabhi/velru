#!/usr/bin/env bash
# Run on the offline approver's Linux computer. Never put the PEM in the checkout.
set -euo pipefail
umask 077
ulimit -c 0
here=$(cd -- "$(dirname -- "$0")" && pwd)
dir="$HOME/.velru-catalogue"
key="$dir/approver.pem"
command -v node >/dev/null
command -v openssl >/dev/null

case "${1:-setup}" in
  setup)
    if [[ -e "$dir" || -L "$dir" ]]; then
      echo "Existing key folder at $dir. Refusing to overwrite. Use the public command to display your public key." >&2
      exit 1
    fi
    echo "Use a long, unique passphrase. Type it twice when prompted. Input is hidden."
    mkdir -m 700 -- "$dir"
    # Only encrypted PKCS#8 goes to disk. OpenSSL prompts through the terminal.
    openssl genpkey -algorithm ED25519 |
      openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 600000 -out "$key"
    echo "Private key saved at $key. Keep it offline. Re-enter the passphrase to verify."
    ;;
  public) ;;
  sign)
    [[ -f "${2:-}" ]] || { echo "Supply a reviewed revision.json file." >&2; exit 1; }
    openssl pkey -in "$key" | node "$here/sign_catalogue.mjs" "$2" -
    exit
    ;;
  *) echo "Use setup, public, or sign revision.json" >&2; exit 1 ;;
esac
openssl pkey -in "$key" -pubout | node -e '
  const key = require("node:crypto").createPublicKey(require("node:fs").readFileSync(0));
  if (key.asymmetricKeyType !== "ed25519") throw Error("Expected Ed25519");
  console.log("PUBLIC key for CATALOGUE_PUBLIC_KEY_B64 (safe to share)");
  console.log(Buffer.from(key.export({format:"jwk"}).x,"base64url").toString("base64"));
'
