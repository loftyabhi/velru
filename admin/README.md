# Velru Control Center

Serve these files on a private HTTPS origin behind Cloudflare Access. Route
`/v1/admin/*` and `/v2/admin/*` on that same origin to the telemetry Worker.
Keep the public site and public ingestion endpoints separate. Set
`Content-Security-Policy: frame-ancestors 'none'` at the private origin.
The demo button works with a local static server and does not authorize writes. Verified boot compatibility counts recorded in `boot_compatibility` (`>= 1`) are exposed on the public `/v2/stats` endpoint and reflected dynamically on [loftyabhi.site/velru](https://loftyabhi.site/velru/#support); all other operational and health tables stay private.

## Configuration

Apply the complete idempotent D1 schema including the publication trigger.
Set Worker bindings for the exact HTTPS `ADMIN_ORIGIN` (no trailing slash),
`ACCESS_ISSUER`, application `ACCESS_AUD`, comma-separated `ADMIN_EMAILS`
and `ACCESS_PUBLIC_JWK` (JSON RSA public key including kid, pinned from the
team's Access certificates endpoint). Rotate the pin when the signing key
changes. A missing pin or a failed verification denies access. Use the Access
session through Connect. No shared API password is entered or stored here.

Follow the [offline signing guide](../tools/ci/catalogue-signing.md) to create an encrypted key.
Configure `CATALOGUE_PUBLIC_KEY_B64` with the separate offline approver's raw
32-byte Ed25519 public key, standard base64. Keep the private PEM offline.
The Worker catalogue is a separate signed API. It does not change the launcher's
embedded OpenPGP roots or authorize a launcher catalogue update.

## Change review

1. Paste a complete manifest (start with the reviewed catalogue JSON), load it
   into the editor, edit and save. Publisher host, fingerprint and verification
   method changes require review in `telemetry/admin-security.mjs`.
2. Open the latest validated revision. Copy its exact compact JSON to
   `revision.json`. Independently check version, expiry, publisher checksums,
   image size, mirror URLs and evidence before approving it.
3. On the offline signer run
   `bash tools/ci/catalogue-key.sh sign revision.json`.
   The signed bytes are UTF-8 of `Velru catalogue v1`, LF, then the compact
   JSON without a trailing newline. Paste only the base64 signature, confirm
   and publish. Consumers must verify the signed manifest_json, expiry and
   increasing revision with an independently provisioned public key.
4. Rollback loads a previously signed superseded release as a new draft.
   Verify and sign it again. Expired or legacy unsigned revisions are rejected.
