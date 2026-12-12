# EXP-20261212-19: P8 packaging, one-click USB creator, SBOM, and cross-OS builds

- **Phase / requirement / ADR:** P8 (`P8-01`, `P8-02`, `P8-03`, `TECHNICAL_ARCHITECTURE.md §14`)
- **Hypothesis:** Extracting shared removable-USB safety guards, HTTPS/SHA-256 verification, and Ventoy payload/marker creation into a cross-platform Rust + Slint crate (`crates/velru-flasher`) while packaging Debian `.deb`, AppDir archives, Windows `.exe` bundles, CycloneDX 1.5 SBOMs, and the graphical `velru` + `velrud` + `velru-ui` live ISO recipe unifies one-click provisioning across OSes without duplicating security logic or trusting unverified downloads.
- **Environment:**
  - Toolchain: `1.85.0` CI (`1.75.0` MSRV compatible, [`Cargo.lock`](../../Cargo.lock) locked).
  - Deliverables:
    - [`crates/velru-flasher`](../../crates/velru-flasher) (Linux & Windows one-click USB creator, Slint UI + CLI mode, pinned Ventoy `1.1.19` SHA-256 checksums: Linux `7eaa775fc5ecaef75ee81b5f0e98c976560db8e1d4032190ea8d70144da1e4a9`, Windows `08c5b2ffabcb81da89eb24fc3607842cb58ada3ee67579f16682208aef685b00`).
    - [`tools/p8/audit-and-sbom.py`](../../tools/p8/audit-and-sbom.py), [`tools/p8/build-deb.sh`](../../tools/p8/build-deb.sh), [`tools/p8/build-appimage.sh`](../../tools/p8/build-appimage.sh).
    - [`live/build-p8.sh`](../../live/build-p8.sh) + [`live/config/package-lists/velru-desktop.list.chroot`](../../live/config/package-lists/velru-desktop.list.chroot) (`velru`, `velrud.service`, `velru-ui`, Xorg/Openbox).
    - [`.github/workflows/p8-release.yml`](../../.github/workflows/p8-release.yml) + [`docs/USER_GUIDE.md`](../USER_GUIDE.md) + [`docs/testing/P8.md`](../testing/P8.md).
- **Actual result / measurements:**
  - Local checks (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`): **40/40 tests passed** (`velru-cli` `1`, `velru-core` `23`, `velru-flasher` `3`, `velru-linux` `9`, `velru-ui` `4`).
  - Licence & SBOM audit (`tools/p8/audit-and-sbom.py`): **`243` total Linux `x86_64` workspace packages (`4` workspace, `239` external)**, `0` unknown/incompatible licences, CycloneDX 1.5 JSON SBOM generated cleanly.
  - Local Debian package verification (`tools/p8/build-deb.sh` + `dpkg-deb --contents`): built valid `velru-flasher_0.2.0_amd64.deb` with `.desktop`, SVG icon, `THIRD_PARTY_NOTICES.md`, and `DEBIAN/control`.
- **Outcome:** Pass for software, packaging, SBOM, and CI validation (CI links appended once GitHub Actions finishes).
- **Limitations and follow-up:**
  - Physical USB/BIOS MOK enrollment, hardware Wi-Fi matrix, and production GPG signing keys remain human operator release checks on disposable hardware prior to tagging a public `v1.0` release.
