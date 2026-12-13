# Velru Production Signing Key Ceremony & Trust Root Rotation (`P11-01`)

**Goal:** Establish operator-controlled offline root signing custody and delegated short-lived catalogue/release signing keys so no production private keys ever touch CI runners or git history.

## 1. Key Hierarchy
1. **Offline Root Key (`RootKey`):**
   - Generated on an air-gapped machine (e.g., encrypted hardware token or offline live USB).
   - Valid for 3–5 years (`expire=3y`), sign-only (`--quick-add-key` unnecessary).
   - Only signs **`catalogue/trust-root.json.sig`** (root metadata listing active & retired fingerprints).
   - **Never stored in GitHub Actions secrets or git.**
2. **Delegated Catalogue & Release Key (`CatKey`):**
   - Separate signing key (`expire=90d`–`180d`) authorized by `RootKey` via `trust-root.json`.
   - Signs **`catalogue/catalogue.json.sig`** and **`velru-release-manifest.json.sig`**.
   - Can be rotated cleanly on schedule or emergency compromise without shipping a new ISO trust root.

## 2. Offline Key Generation Procedure
Run in an isolated `GNUPGHOME` on an offline workstation:
```bash
export GNUPGHOME=$(mktemp -d -m 0700)
gpg --batch --passphrase-fd 0 --quick-generate-key "Velru Offline Root <security@velru.invalid>" ed25519 sign 3y
gpg --batch --passphrase-fd 0 --quick-generate-key "Velru Catalogue Signing <release@velru.invalid>" ed25519 sign 180d
```
Record both 40-character uppercase fingerprints (`gpg --with-colons --fingerprint`).

## 3. Publishing & Rotating Trust Metadata
1. Populate `catalogue/trust-root.json` (`root_version` strictly monotonic, `published_at_unix >= 1700000000`, `expires_at_unix > published_at_unix`):
   - `root_key_fingerprints`: active offline root fingerprint(s)
   - `catalogue_key_fingerprints`: currently authorized delegated key fingerprint(s)
   - `retired_key_fingerprints`: any rotated/compromised fingerprints to reject immediately (`SignatureInvalid` / `PolicyRejected`)
2. Sign with the offline `RootKey`:
   ```bash
   gpg --batch --yes --armor --detach-sign -u <ROOT_FPR> -o catalogue/trust-root.json.sig catalogue/trust-root.json
   ```
3. Export public keys ONLY (no secret keys) into the pinned keyring (`gpg --export <ROOT_FPR> <CAT_FPR> > catalogue/keys/velru-trust-root.gpg`).
4. Sign `catalogue.json` and `velru-release-manifest.json` with `CatKey`, then verify both locally:
   ```bash
   velru-flasher verify-manifest velru-release-manifest.json --version 0.2.0
   cargo test -p velru-core --test p7_signed_catalogue --locked
   cargo test -p velru-linux --test p7_catalogue_refresh --locked
   ```
5. Back up secret subkeys offline (`paperkey` / encrypted LUKS), shred transient temp dirs, and **verify `git status` contains zero `.sec` / private key material before committing public metadata**.
