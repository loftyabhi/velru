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
                    "https://cdimage.debian.org/debian-cd/13.6.0-live/amd64/iso-hybrid/debian-live-13.6.0-amd64-standard.iso".to_string(),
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
    ];

    for entry in &entries {
        validate_release_entry(entry).expect("embedded catalogue fixture must always validate");
    }
    entries
}
