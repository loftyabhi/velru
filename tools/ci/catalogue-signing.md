# Velru offline catalogue signing

Use a trusted Linux computer with Bash, Node.js 22 or newer and OpenSSL 3.
Extract this kit, open a terminal in the extracted folder and disconnect from the network.
Use a local home folder that is never synced to cloud storage.

1. Run `bash tools/ci/catalogue-key.sh setup` once. Type a long unique passphrase twice and once more to check it. The terminal hides your typing.
2. Share only the last 44-character line marked PUBLIC. It goes in the velru-telemetry Worker setting CATALOGUE_PUBLIC_KEY_B64. To display it again, run `bash tools/ci/catalogue-key.sh public`.
3. Keep ~/.velru-catalogue/approver.pem offline and save an encrypted backup on separate offline media. Store your passphrase separately. Never share the PEM or passphrase. Setup refuses to replace an existing folder.
4. After the public key is configured, save a validated draft in Catalogue Manager. Open Publish Revision and copy the exact compact manifest into revision.json. Transfer it to the offline computer. Independently review the version, expiry, mirrors, hashes and publisher evidence.
5. Only if you approve that revision, run `bash tools/ci/catalogue-key.sh sign revision.json`. Transfer only the printed signature to the Publish dialog and confirm. A changed draft needs a new review and signature.

Losing the key or passphrase requires provisioning a new trust key for the Worker and consumers. Changing the key can invalidate earlier releases. This key signs the catalogue only.
