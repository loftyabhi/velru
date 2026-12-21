# Third-Party Notices & Dependency Inventory (`P6-02` + `P8-01`)

**Working Project Licence:** `GPL-3.0-only` across `velru-core`, `velru-linux`, `velru-cli`, `velru-ui`, and `velru-flasher` (`0.2.0`). All third-party components retain their respective upstream licences.

## 1. Locked Rust Crate Dependencies (`Cargo.lock`, Linux `x86_64`: `239` external crates / `244` total packages)
Verified via `tools/p8/audit-and-sbom.py` (`cargo metadata --filter-platform x86_64-unknown-linux-gnu --format-version 1 --locked`) against Rust `1.75` MSRV / `1.85.0` CI toolchain:

| SPDX Licence Expression | Count | Representative Packages |
|---|---|---|
| `MIT OR Apache-2.0` | 110 | `ahash`, `anstyle`, `arrayvec`, `base64`, `bitflags`, `clap` (`4.4.18`), `idna` (`0.5.0`), `libc`, `once_cell`, `proc-macro2`, `quote`, `serde`, `serde_json`, `sha2`, `syn`, `thiserror`, `ureq` (`2.10.1`), `url` (`2.5.0`) |
| `MIT` | 42 | `bytes`, `calloop`, `clru`, `fontconfig-parser`, `roxmltree`, `smithay-client-toolkit`, `ttf-parser` |
| `Apache-2.0 OR MIT` | 15 | `autocfg`, `equivalent`, `indexmap`, `kurbo`, `pin-project`, `rustybuzz`, `vtable` |
| `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0` | 11 | `slint` (`1.8.0`), `slint-build`, `slint-macros`, `i-slint-core`, `i-slint-compiler`, `i-slint-backend-winit`, `i-slint-backend-linuxkms`, `i-slint-backend-testing` |
| `MIT/Apache-2.0` | 10 | `bitflags` (`1.3.2`), `codemap`, `linked-hash-map`, `qoi`, `scoped-tls-hkt`, `unicode-ccc` |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 6 | `io-lifetimes`, `linux-raw-sys`, `rustix` |
| `BSD-3-Clause` | 5 | `exr`, `lebe`, `subtle`, `tiny-skia`, `tiny-skia-path` |
| `MIT OR Apache-2.0 OR Zlib` | 5 | `cursor-icon`, `fontdue` (`0.9.2`), `raw-window-handle`, `xkeysym`, `zune-inflate` |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 3 | `unicode-ident`, `unicode-normalization`, `unicode-properties` |
| `Apache-2.0` | 3 | `linked_hash_set`, `unicode-linebreak`, `winit` |
| `ISC` | 3 | `libloading`, `rustls-webpki`, `untrusted` |
| `Unlicense OR MIT` | 3 | `byteorder`, `memchr`, `termcolor` |
| `Zlib OR Apache-2.0 OR MIT` | 3 | `bytemuck`, `bytemuck_derive`, `tinyvec` |
| `MPL-2.0` | 2 | `resvg` (`0.42.0`), `usvg` (`0.42.0`) |
| `CDLA-Permissive-2.0` | 2 | `webpki-roots` (`0.26.11`, `1.0.12`) |
| `Apache-2.0 AND ISC` / `Apache-2.0 OR ISC OR MIT` | 2 | `ring` (`0.17.14`), `rustls` (`0.23.49`) |
| Other permissive (`0BSD`, `BSD-2-Clause`, `CC0-1.0`, `Zlib`, etc.) | 14 | `adler2`, `arrayref`, `dpi`, `imgref`, `miniz_oxide`, `num_enum`, `slotmap`, `zerocopy`, `zlib-rs`, `copypasta`, `integer-sqrt`, `rustc-hash` |

All audited Rust dependencies use permissive or GPLv3-compatible licences (`slint` used under its `GPL-3.0-only` option). Full CycloneDX 1.5 SBOM generation is automated by `tools/p8/audit-and-sbom.py`.

## 2. Pinned Upstream Tools & Verification Artifacts
- **Ventoy `1.1.19` (`GPL-3.0-or-later` + upstream bundled EFI/bootloader blobs):**
  - Linux archive: `ventoy-1.1.19-linux.tar.gz` (SHA-256 `7eaa775fc5ecaef75ee81b5f0e98c976560db8e1d4032190ea8d70144da1e4a9`)
  - Windows archive: `ventoy-1.1.19-windows.zip` (SHA-256 `08c5b2ffabcb81da89eb24fc3607842cb58ada3ee67579f16682208aef685b00`)
- **Debian `13` (`trixie`) live runtime (`velru-launcher.iso`):** Packages recorded in live build manifest `live-image-amd64.packages`; build recipe in `live/build-launcher.sh` & `live/build-p1.sh`.
- **Pinned Publisher Public Signing Keyrings (`catalogue/keys/`):**
  - `linuxmint-signing.gpg`: SHA-256 `a0c7ebc8e2866a16580e92f959939f0c6475863066e96262b00d6b43a3413421` (fingerprint `27DEB15644C6B3CF3BD7D291300F846BA25BAE09`)
  - `ubuntu-cdimage-signing.gpg`: SHA-256 `192b3782ba2e00e05b6521371fbe67847efad3fdd1cfb87621882d833c8703fa` (fingerprint `843938DF228D22F7B3742BC0D94AA3F0EFE21092`)
  - `fedora-44-signing.gpg`: SHA-256 `ee42b9c07cf45061e59446506442fed9a68270e2a65b775d41b2549501fc4dbc` (fingerprint `36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6`)

## 3. Redistribution, Firmware Blobs & Corresponding Source (`P11-02`)
- **Velru Source & GPL-3.0-only Compliance:** Full corresponding source code and `Cargo.lock` dependency graph are published at `https://github.com/loftyabhi/velru` under `GPL-3.0-only` (see [`LICENSE`](LICENSE)). Binary distributions (`.deb`, portable tarball, AppDir, Windows ZIP, and live ISO `/usr/share/velru/`) bundle `LICENSE`, `THIRD_PARTY_NOTICES.md`, and generated CycloneDX 1.5 SBOMs (`velru-sbom.cdx.json` / `velru-windows-sbom.cdx.json`).
- **Debian `13` (`trixie`) & `non-free-firmware`:** Live ISO builds pin `snapshot.debian.org/archive/debian/20261210T000000Z/` (`SOURCE_DATE_EPOCH=1796860800`) and record exact included Debian source/binary package versions in `live-image-amd64.packages`. Wireless/NIC firmware packages (`non-free-firmware`) are unmodified Debian archive packages distributed alongside the live image for hardware network bring-up only; Debian source packages are archived at the same pinned snapshot timestamp.
- **Ventoy `1.1.19`:** Distributed unmodified from pinned upstream release tag `v1.1.19` (SHA-256 verified before extraction and installation; corresponding source hosted at `https://github.com/ventoy/Ventoy/releases/tag/v1.1.19`).
- **Windows `velru-flasher.exe`:** Compiled cleanly from `crates/velru-flasher` (`#![forbid(unsafe_code)]`) linking standard Rust/Win32 system libraries, `clipboard-win` (`5.5.0`) / `error-code` (`3.4.0`) under Boost Software License (`BSL-1.0`, GPLv3-compatible), and Slint under its `GPL-3.0-only` licence option; Windows ZIP releases bundle `LICENSE`, `THIRD_PARTY_NOTICES.md`, `velru-windows-sbom.cdx.json`, and `SHA256SUMS.txt`.
- **Trademarks:** Distribution names ("Debian", "Linux Mint", "Ubuntu", "Fedora", "Ventoy") identify upstream operating systems and boot tooling descriptively; Velru application icons in `crates/velru-ui/ui/icons/` and `crates/velru-flasher/ui/icons/` are independent custom geometric badges.

## Windows offline verifier

The portable Windows archive contains the unmodified gpgv executable from
[GnuPG for Windows](https://gnupg.org/ftp/gcrypt/binary/) 2.5.25 and its
support libraries libassuan 3.0.2, libgcrypt 1.12.5, libgpg-error 1.62,
npth 1.8 and zlib 1.2.12. These run as a separate program. See
`verifier/README.txt` for the GnuPG copyright notices and
`verifier/pkgversioninfo.txt` for upstream versions. The archive includes
the matching source distributions and their license texts under `sources/`.
Consult each source archive for its individual copyright notices, build
instructions and licensing terms, including the GNU GPL, LGPL and zlib
licenses. Velru's extraction and packaging recipe is in
`tools/ci/windows_package.py`. Keep the verifier folder intact.
