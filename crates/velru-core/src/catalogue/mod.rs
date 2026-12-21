//! Typed catalogue models, strict schema validation, compatibility evaluation, and embedded fixture (`P3-01`).

pub mod fixture;
pub mod live;
pub mod signed;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{ErrorCode, VelruError};
use crate::model::{Architecture, FirmwareMode, Inventory, SecureBootState};
use crate::policy::url_policy::{validate_url, UrlPolicy};
use crate::verification::is_valid_sha256_hex;

pub use fixture::embedded_fixture_catalogue;
pub use signed::{
    check_metadata_window, inspect_cached_manifest_status, parse_and_validate_catalogue_manifest,
    parse_and_validate_trust_root, validate_catalogue_manifest_schema, CatalogueFreshness,
    CatalogueRefreshReport, CatalogueTrustContext, CatalogueTrustRoot, SignedCatalogueManifest,
    CACHE_CATALOGUE_REL, CACHE_CATALOGUE_SIG_REL, CACHE_TRUST_ROOT_REL, CACHE_TRUST_ROOT_SIG_REL,
    DEFAULT_CATALOGUE_SIG_URL, DEFAULT_CATALOGUE_URL, MAX_CATALOGUE_MANIFEST_BYTES,
    MAX_TRUST_METADATA_BYTES, MINIMUM_SANE_UNIX_EPOCH,
};

/// Catalogue compatibility support classification (§6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatibilitySupport {
    Supported,
    NotRecommended,
    Untested,
    Incompatible,
}

/// Binary artifact description within a [`ReleaseEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageSpec {
    pub format: String,
    pub filename: String,
    pub size_bytes: Option<u64>,
    pub sha256: Option<String>,
    pub mirrors: Vec<String>,
}

/// Publisher verification metadata (§6.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublisherVerificationSpec {
    pub method: String,
    pub checksum_url: Option<String>,
    pub signature_url: Option<String>,
    pub key_fingerprint: Option<String>,
}

/// Upstream publisher minimum requirements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublisherRequirements {
    pub minimum_ram_mib: Option<u64>,
    pub minimum_disk_bytes: Option<u64>,
    pub firmware: Vec<String>,
}

/// Independently tested compatibility against Velru's baseline (`§6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestedCompatibility {
    pub ventoy_version: Option<String>,
    pub uefi: CompatibilitySupport,
    pub legacy_bios: CompatibilitySupport,
    pub secure_boot_strict: CompatibilitySupport,
    pub evidence_ids: Vec<String>,
}

/// Guided hand-off metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallationSpec {
    pub strategy: String,
    pub mode: String,
}

/// Immutable OS release catalogue record (`§6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseEntry {
    pub schema_version: u32,
    pub release_id: String,
    pub distribution: String,
    pub display_name: String,
    pub version: String,
    pub architecture: String,
    pub trusted_catalogue_version: u64,
    pub image: ImageSpec,
    pub publisher_verification: PublisherVerificationSpec,
    pub publisher_requirements: PublisherRequirements,
    pub tested_compatibility: TestedCompatibility,
    pub installation: InstallationSpec,
    pub release_notes_url: Option<String>,
}

/// Result of comparing a [`ReleaseEntry`] against the running host [`Inventory`] (§6.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityAssessment {
    pub release_id: String,
    pub verdict: CompatibilitySupport,
    pub reasons: Vec<String>,
    pub evidence_ids: Vec<String>,
}

/// Validate a [`ReleaseEntry`] strictly (`P3-01`). Rejects incomplete fixtures and fake defaults.
pub fn validate_release_entry(entry: &ReleaseEntry) -> Result<(), VelruError> {
    if entry.schema_version != 1 {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!(
                "Unsupported release schema_version {}",
                entry.schema_version
            ),
        ));
    }
    if entry.release_id.is_empty()
        || entry.release_id.len() > 80
        || !entry.release_id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' || b == b'.'
        })
    {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Invalid release_id {:?}", entry.release_id),
        ));
    }
    if entry.distribution.len() > 40
        || !entry
            .distribution
            .starts_with(|x: char| x.is_ascii_lowercase())
        || !entry
            .distribution
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Unsupported distribution {:?}", entry.distribution),
        ));
    }
    if entry.display_name.is_empty() || entry.display_name.len() > 100 {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Invalid display_name length",
        ));
    }
    if entry.version.is_empty()
        || entry.version.len() > 40
        || entry.version.eq_ignore_ascii_case("latest")
    {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Invalid or mutable version {:?}", entry.version),
        ));
    }
    if entry.architecture != "x86_64" {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Unsupported architecture {:?}", entry.architecture),
        ));
    }
    if entry.image.format != "iso" {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Unsupported image format {:?}", entry.image.format),
        ));
    }
    if entry.image.filename.is_empty()
        || entry.image.filename.contains('/')
        || entry.image.filename.contains('\\')
        || !entry.image.filename.ends_with(".iso")
    {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Invalid image filename {:?}", entry.image.filename),
        ));
    }
    let Some(sz) = entry.image.size_bytes else {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Curated release image size_bytes must be known and positive",
        ));
    };
    if sz == 0 {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Curated release size_bytes must be > 0",
        ));
    }
    let Some(sha) = entry.image.sha256.as_deref() else {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Curated release image sha256 digest is required",
        ));
    };
    if !is_valid_sha256_hex(sha) {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Curated release sha256 must be 64 lowercase hex characters",
        ));
    }
    if entry.image.mirrors.is_empty() {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Curated release must list at least one mirror URL",
        ));
    }
    let mut allowed_hosts = Vec::new();
    for m in &entry.image.mirrors {
        let u = Url::parse(m).map_err(|_| {
            VelruError::new(ErrorCode::PolicyRejected, "Invalid mirror URL in catalogue")
        })?;
        if let Some(h) = u.host_str() {
            allowed_hosts.push(h.to_string());
        }
    }
    let mirror_policy = UrlPolicy::CuratedMirrors {
        allowed_hosts: allowed_hosts.clone(),
    };
    for m in &entry.image.mirrors {
        validate_url(m, &mirror_policy)?;
    }

    match entry.publisher_verification.method.as_str() {
        "openpgp-checksum-file" | "openpgp-clearsigned-checksum" => {
            let fp = entry
                .publisher_verification
                .key_fingerprint
                .as_deref()
                .ok_or_else(|| {
                    VelruError::new(
                        ErrorCode::PolicyRejected,
                        "OpenPGP verification requires pinned key_fingerprint",
                    )
                })?;
            if fp.len() != 40
                || !fp
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return Err(VelruError::new(
                    ErrorCode::PolicyRejected,
                    "Pinned key_fingerprint must be 40 uppercase hex characters",
                ));
            }
            let cs = entry
                .publisher_verification
                .checksum_url
                .as_deref()
                .ok_or_else(|| {
                    VelruError::new(
                        ErrorCode::PolicyRejected,
                        "OpenPGP verification requires checksum_url",
                    )
                })?;
            validate_url(cs, &UrlPolicy::StrictPublicHttps)?;
            if entry.publisher_verification.method == "openpgp-checksum-file" {
                let sig = entry
                    .publisher_verification
                    .signature_url
                    .as_deref()
                    .ok_or_else(|| {
                        VelruError::new(
                            ErrorCode::PolicyRejected,
                            "openpgp-checksum-file requires signature_url",
                        )
                    })?;
                validate_url(sig, &UrlPolicy::StrictPublicHttps)?;
            }
        }
        "trusted-catalogue-digest" => {}
        other => {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                format!("Unsupported publisher_verification method {other:?}"),
            ));
        }
    }

    Ok(())
}

/// Evaluate runtime compatibility without conflating publisher minimums with tested evidence (§6.4).
pub fn assess_compatibility(
    inventory: &Inventory,
    entry: &ReleaseEntry,
) -> CompatibilityAssessment {
    let mut reasons = Vec::new();
    let mut verdict = match inventory.firmware {
        FirmwareMode::Uefi => match inventory.secure_boot {
            SecureBootState::Enabled => entry.tested_compatibility.secure_boot_strict,
            SecureBootState::Disabled | SecureBootState::Unknown => entry.tested_compatibility.uefi,
        },
        FirmwareMode::Bios => entry.tested_compatibility.legacy_bios,
    };

    if inventory.architecture != Architecture::X86_64 {
        verdict = CompatibilitySupport::Incompatible;
        reasons.push("Host CPU architecture is not x86_64".to_string());
    }

    if let Some(min_ram_mib) = entry.publisher_requirements.minimum_ram_mib {
        let total_mib = inventory.memory.total_kib / 1024;
        if total_mib < min_ram_mib {
            verdict = CompatibilitySupport::Incompatible;
            reasons.push(format!(
                "Host RAM ({total_mib} MiB) is below publisher minimum ({min_ram_mib} MiB)"
            ));
        }
    }

    if inventory.secure_boot == SecureBootState::Unknown
        && verdict == CompatibilitySupport::Supported
    {
        verdict = CompatibilitySupport::Untested;
        reasons.push(
            "Firmware Secure Boot enforcement is unknown; treating support as untested".to_string(),
        );
    }

    if verdict == CompatibilitySupport::Untested && reasons.is_empty() {
        reasons.push("Release has not completed Velru P4 boot/install testing yet".to_string());
    } else if verdict == CompatibilitySupport::Supported {
        reasons.push("Matches tested firmware and hardware profile".to_string());
    }

    CompatibilityAssessment {
        release_id: entry.release_id.clone(),
        verdict,
        reasons,
        evidence_ids: entry.tested_compatibility.evidence_ids.clone(),
    }
}
