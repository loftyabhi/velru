# Third-Party Notices & Dependency Inventory (`P6-02`)

**Working Project Licence:** `GPL-3.0-only` across `velru-core`, `velru-linux`, and `velru-cli` (`0.2.0`). All third-party components retain their respective upstream licences.

## 1. Locked Rust Crate Dependencies (`Cargo.lock`, `65` external crates / `68` total packages)
Audited via `cargo metadata --format-version 1 --locked` against Rust `1.75` MSRV / `1.85.0` CI toolchain:

| SPDX Licence | Count | Packages |
|---|---|---|
| `MIT OR Apache-2.0` | 49 | `anstyle`, `base64`, `block-buffer`, `cc`, `cfg-if`, `clap` (`4.4.18`), `clap_builder`, `clap_derive`, `clap_lex`, `cpufeatures`, `crypto-common`, `digest`, `find-msvc-tools`, `form_urlencoded`, `getrandom`, `heck`, `idna` (`0.5.0`), `itoa`, `libc`, `log`, `once_cell`, `percent-encoding`, `proc-macro2`, `quote`, `rustls-pki-types`, `serde`, `serde_core`, `serde_derive`, `serde_json`, `sha2`, `shlex`, `syn`, `thiserror`, `thiserror-impl`, `typenum`, `unicode-bidi`, `ureq` (`2.10.1`), `url` (`2.5.0`), `windows-sys` / `windows-targets` / Windows target crates |
| `Apache-2.0 AND ISC` | 1 | `ring` (`0.17.14`) |
| `Apache-2.0 OR ISC OR MIT` | 1 | `rustls` (`0.23.49`) |
| `ISC` | 2 | `rustls-webpki` (`0.103.17`), `untrusted` (`0.9.0`) |
| `CDLA-Permissive-2.0` | 2 | `webpki-roots` (`0.26.11`, `1.0.12`) |
| `BSD-3-Clause` | 1 | `subtle` (`2.6.1`) |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 2 | `unicode-ident`, `unicode-normalization` |
| `Apache-2.0 OR MIT` | 1 | `zeroize` (`1.8.1`) |
| `MIT` | 2 | `generic-array`, `zmij` |
| `MIT/Apache-2.0` | 1 | `version_check` |
| `Unlicense OR MIT` | 1 | `memchr` |
| `Zlib OR Apache-2.0 OR MIT` | 1 | `tinyvec` |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 1 | `wasi` |

All audited crates use permissive GPL-3.0-compatible licences.

## 2. Pinned Runtime & Verification Artifacts
- **Ventoy `1.1.19`:** `ventoy-1.1.19-linux.tar.gz` (SHA-256 `7eaa775fc5ecaef75ee81b5f0e98c976560db8e1d4032190ea8d70144da1e4a9`, upstream `GPL-3.0-or-later` + bundled EFI/bootloader components).
- **Debian `13` (`trixie`) live runtime (`velru-launcher.iso`):** Packages recorded in live build manifest `live-image-amd64.packages`; full distro binary source obligations and SBOM generation belong to `P8-01`.
- **Pinned Publisher Public Signing Keyrings (`catalogue/keys/`):**
  - `linuxmint-signing.gpg`: SHA-256 `a0c7ebc8e2866a16580e92f959939f0c6475863066e96262b00d6b43a3413421` (fingerprint `27DEB15644C6B3CF3BD7D291300F846BA25BAE09`)
  - `ubuntu-cdimage-signing.gpg`: SHA-256 `192b3782ba2e00e05b6521371fbe67847efad3fdd1cfb87621882d833c8703fa` (fingerprint `843938DF228D22F7B3742BC0D94AA3F0EFE21092`)
  - `fedora-44-signing.gpg`: SHA-256 `ee42b9c07cf45061e59446506442fed9a68270e2a65b775d41b2549501fc4dbc` (fingerprint `36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6`)
