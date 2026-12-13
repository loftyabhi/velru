//! Manually reviewed embedded trusted fixture catalogue for P3 (`S-12`, §14).
//!
//! Digests and sizes recorded here were independently verified against upstream publisher
//! checksums/GPG signatures. Untested releases stay explicitly marked `Untested` until P4.

use super::{
    validate_release_entry, CompatibilitySupport, ImageSpec, InstallationSpec,
    PublisherRequirements, PublisherVerificationSpec, ReleaseEntry, TestedCompatibility,
};

/// Official Linux Mint ISO Signing Key primary fingerprint (verified `27DEB15644C6B3CF3BD7D291300F846BA25BAE09`).
pub const LINUXMINT_SIGNING_FINGERPRINT: &str = "27DEB15644C6B3CF3BD7D291300F846BA25BAE09";
/// Official Ubuntu CD Image Automatic Signing Key (2012) fingerprint (verified `843938DF228D22F7B3742BC0D94AA3F0EFE21092`).
pub const UBUNTU_CDIMAGE_SIGNING_FINGERPRINT: &str = "843938DF228D22F7B3742BC0D94AA3F0EFE21092";
/// Official Fedora 44 Primary Signing Key fingerprint (verified `36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6`).
pub const FEDORA_44_SIGNING_FINGERPRINT: &str = "36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6";

/// Return the embedded, schema-validated P3 fixture catalogue.
pub fn embedded_fixture_catalogue() -> Vec<ReleaseEntry> {
    let entries = vec![
        ReleaseEntry {
            schema_version: 1,
            release_id: "debian-live-13.6.0-amd64-standard".to_string(),
            distribution: "debian".to_string(),
            display_name: "Debian Live 13.6.0 (Standard)".to_string(),
            version: "13.6.0".to_string(),
            architecture: "x86_64".to_string(),
            trusted_catalogue_version: 1,
            image: ImageSpec {
                format: "iso".to_string(),
                filename: "debian-live-13.6.0-amd64-standard.iso".to_string(),
                size_bytes: Some(2_018_148_352),
                sha256: Some(
                    "00aaed9a8c77c42a6469a1a11f33765ebe3066b0331dcea6895d41d5fc591344".to_string(),
                ),
                mirrors: vec![
                    "https://cdimage.debian.org/cdimage/archive/13.6.0-live/amd64/iso-hybrid/debian-live-13.6.0-amd64-standard.iso".to_string(),
                    "https://chuangtzu.ftp.acc.umu.se/cdimage/archive/13.6.0-live/amd64/iso-hybrid/debian-live-13.6.0-amd64-standard.iso".to_string(),
                ],
            },
            publisher_verification: PublisherVerificationSpec {
                method: "trusted-catalogue-digest".to_string(),
                checksum_url: Some(
                    "https://cdimage.debian.org/cdimage/archive/13.6.0-live/amd64/iso-hybrid/SHA512SUMS".to_string(),
                ),
                signature_url: Some(
                    "https://cdimage.debian.org/cdimage/archive/13.6.0-live/amd64/iso-hybrid/SHA512SUMS.sign".to_string(),
                ),
                key_fingerprint: Some("DF9B9C49EAA9298432589D76DA87E80D6294BE9B".to_string()),
            },
            publisher_requirements: PublisherRequirements {
                minimum_ram_mib: Some(2048),
                minimum_disk_bytes: Some(10_000_000_000),
                firmware: vec!["uefi".to_string(), "legacy-bios".to_string()],
            },
            tested_compatibility: TestedCompatibility {
                ventoy_version: Some("1.1.19".to_string()),
                uefi: CompatibilitySupport::Supported,
                legacy_bios: CompatibilitySupport::Supported,
                secure_boot_strict: CompatibilitySupport::Supported,
                evidence_ids: vec![
                    "EXP-20261211-02".to_string(),
                    "EXP-20261211-04".to_string(),
                    "EXP-20261212-11".to_string(),
                ],
            },
            installation: InstallationSpec {
                strategy: "ventoy-iso".to_string(),
                mode: "guided".to_string(),
            },
            release_notes_url: Some("https://www.debian.org/releases/trixie/".to_string()),
        },
        ReleaseEntry {
            schema_version: 1,
            release_id: "linuxmint-22.3-cinnamon-x86_64".to_string(),
            distribution: "linuxmint".to_string(),
            display_name: "Linux Mint 22.3 Cinnamon".to_string(),
            version: "22.3".to_string(),
            architecture: "x86_64".to_string(),
            trusted_catalogue_version: 1,
            image: ImageSpec {
                format: "iso".to_string(),
                filename: "linuxmint-22.3-cinnamon-64bit.iso".to_string(),
                size_bytes: Some(3_091_660_800),
                sha256: Some(
                    "a081ab202cfda17f6924128dbd2de8b63518ac0531bcfe3f1a1b88097c459bd4".to_string(),
                ),
                mirrors: vec![
                    "https://mirrors.edge.kernel.org/linuxmint/stable/22.3/linuxmint-22.3-cinnamon-64bit.iso".to_string(),
                ],
            },
            publisher_verification: PublisherVerificationSpec {
                method: "openpgp-checksum-file".to_string(),
                checksum_url: Some(
                    "https://mirrors.edge.kernel.org/linuxmint/stable/22.3/sha256sum.txt".to_string(),
                ),
                signature_url: Some(
                    "https://mirrors.edge.kernel.org/linuxmint/stable/22.3/sha256sum.txt.gpg".to_string(),
                ),
                key_fingerprint: Some(LINUXMINT_SIGNING_FINGERPRINT.to_string()),
            },
            publisher_requirements: PublisherRequirements {
                minimum_ram_mib: Some(2048),
                minimum_disk_bytes: Some(20_000_000_000),
                firmware: vec!["uefi".to_string(), "legacy-bios".to_string()],
            },
            tested_compatibility: TestedCompatibility {
                ventoy_version: None,
                uefi: CompatibilitySupport::Untested,
                legacy_bios: CompatibilitySupport::Untested,
                secure_boot_strict: CompatibilitySupport::Untested,
                evidence_ids: vec![],
            },
            installation: InstallationSpec {
                strategy: "ventoy-iso".to_string(),
                mode: "guided".to_string(),
            },
            release_notes_url: Some("https://linuxmint.com/rel_zena.php".to_string()),
        },
        ReleaseEntry {
            schema_version: 1,
            release_id: "ubuntu-24.04.4-desktop-amd64".to_string(),
            distribution: "ubuntu".to_string(),
            display_name: "Ubuntu 24.04.4 LTS Desktop".to_string(),
            version: "24.04.4".to_string(),
            architecture: "x86_64".to_string(),
            trusted_catalogue_version: 1,
            image: ImageSpec {
                format: "iso".to_string(),
                filename: "ubuntu-24.04.4-desktop-amd64.iso".to_string(),
                size_bytes: Some(6_655_619_072),
                sha256: Some(
                    "3a4c9877b483ab46d7c3fbe165a0db275e1ae3cfe56a5657e5a47c2f99a99d1e".to_string(),
                ),
                mirrors: vec![
                    "https://releases.ubuntu.com/noble/ubuntu-24.04.4-desktop-amd64.iso".to_string(),
                ],
            },
            publisher_verification: PublisherVerificationSpec {
                method: "openpgp-checksum-file".to_string(),
                checksum_url: Some("https://releases.ubuntu.com/noble/SHA256SUMS".to_string()),
                signature_url: Some("https://releases.ubuntu.com/noble/SHA256SUMS.gpg".to_string()),
                key_fingerprint: Some(UBUNTU_CDIMAGE_SIGNING_FINGERPRINT.to_string()),
            },
            publisher_requirements: PublisherRequirements {
                minimum_ram_mib: Some(4096),
                minimum_disk_bytes: Some(25_000_000_000),
                firmware: vec!["uefi".to_string(), "legacy-bios".to_string()],
            },
            tested_compatibility: TestedCompatibility {
                ventoy_version: None,
                uefi: CompatibilitySupport::Untested,
                legacy_bios: CompatibilitySupport::Untested,
                secure_boot_strict: CompatibilitySupport::Untested,
                evidence_ids: vec![],
            },
            installation: InstallationSpec {
                strategy: "ventoy-iso".to_string(),
                mode: "guided".to_string(),
            },
            release_notes_url: Some("https://discourse.ubuntu.com/t/noble-numbat-release-notes/39890".to_string()),
        },
        ReleaseEntry {
            schema_version: 1,
            release_id: "fedora-workstation-44-x86_64".to_string(),
            distribution: "fedora".to_string(),
            display_name: "Fedora Workstation 44 Live".to_string(),
            version: "44-1.7".to_string(),
            architecture: "x86_64".to_string(),
            trusted_catalogue_version: 1,
            image: ImageSpec {
                format: "iso".to_string(),
                filename: "Fedora-Workstation-Live-44-1.7.x86_64.iso".to_string(),
                size_bytes: Some(2_851_612_672),
                sha256: Some(
                    "1620295f6a00c27c3208f0c00b8ece4eab1ec69b9002152d97488bf26a426ddf".to_string(),
                ),
                mirrors: vec![
                    "https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Workstation/x86_64/iso/Fedora-Workstation-Live-44-1.7.x86_64.iso".to_string(),
                    "https://mirrors.kernel.org/fedora/releases/44/Workstation/x86_64/iso/Fedora-Workstation-Live-44-1.7.x86_64.iso".to_string(),
                ],
            },
            publisher_verification: PublisherVerificationSpec {
                method: "openpgp-clearsigned-checksum".to_string(),
                checksum_url: Some(
                    "https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Workstation/x86_64/iso/Fedora-Workstation-44-1.7-x86_64-CHECKSUM".to_string(),
                ),
                signature_url: None,
                key_fingerprint: Some(FEDORA_44_SIGNING_FINGERPRINT.to_string()),
            },
            publisher_requirements: PublisherRequirements {
                minimum_ram_mib: Some(2048),
                minimum_disk_bytes: Some(20_000_000_000),
                firmware: vec!["uefi".to_string(), "legacy-bios".to_string()],
            },
            tested_compatibility: TestedCompatibility {
                ventoy_version: None,
                uefi: CompatibilitySupport::Untested,
                legacy_bios: CompatibilitySupport::Untested,
                secure_boot_strict: CompatibilitySupport::Untested,
                evidence_ids: vec![],
            },
            installation: InstallationSpec {
                strategy: "ventoy-iso".to_string(),
                mode: "guided".to_string(),
            },
            release_notes_url: Some("https://docs.fedoraproject.org/en-US/fedora/latest/release-notes/".to_string()),
        },
    ];

    for entry in &entries {
        validate_release_entry(entry).expect("embedded catalogue fixture must always validate");
    }
    entries
}
