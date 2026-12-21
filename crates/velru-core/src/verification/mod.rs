//! Image digest, Mint checksum file parsing, `gpgv` status parsing, and trust receipts (`P3-04`, §7.4).

use serde::{Deserialize, Serialize};

use crate::catalogue::{CompatibilitySupport, ReleaseEntry};
use crate::error::{ErrorCode, VelruError};

/// Security/authenticity decision for a staged or published image (`S-05`, §7.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    /// Verified publisher signature chain + matching digest. Eligible for Smart & Advanced.
    PublisherVerified,
    /// Signed Velru metadata and matching size and digest. No local publisher proof.
    CatalogueVerified,
    /// Matches user-supplied SHA-256 digest only (no independent publisher signature). Advanced only.
    IntegrityChecked,
    /// No checksum or signature supplied; requires explicit acknowledgement. Advanced only.
    Unverified,
    /// Checksum/signature/policy failed; cannot be overridden as unverified.
    Rejected,
}

/// Cryptographic method used to establish trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationMethod {
    OpenPgpChecksumFile,
    TrustedCatalogueDigest,
    UserSha256,
    None,
}

/// Persisted publication receipt written under `/state/receipts/<id>.json` (§7.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageReceipt {
    pub schema_version: u32,
    pub image_id: String,
    pub release_id: String,
    pub generated_name: String,
    pub size_bytes: u64,
    pub actual_sha256: String,
    pub trust_tier: TrustTier,
    pub verification_method: VerificationMethod,
    pub signer_fingerprint: Option<String>,
    pub trusted_catalogue_version: Option<u64>,
    pub verified_at_unix: u64,
    pub explicit_acknowledgement: bool,
    pub compatibility_evidence_ids: Vec<String>,
    #[serde(default)]
    pub secure_boot_support: Option<CompatibilitySupport>,
}

/// Resolve strict Secure Boot compatibility independently of publisher verification (`S-06`, §9.4).
pub fn receipt_secure_boot_support(
    receipt: &ImageReceipt,
    catalogue: &[ReleaseEntry],
) -> CompatibilitySupport {
    if receipt.trust_tier != TrustTier::PublisherVerified {
        return CompatibilitySupport::Untested;
    }
    // Removable media receipts are mutable. Never let a saved verdict upgrade an unknown digest.
    let Some(entry) = catalogue.iter().find(|r| {
        r.release_id == receipt.release_id
            && r.image.sha256.as_deref() == Some(&receipt.actual_sha256)
            && r.image.size_bytes == Some(receipt.size_bytes)
    }) else {
        return CompatibilitySupport::Untested;
    };
    if entry.tested_compatibility.evidence_ids.is_empty() {
        return CompatibilitySupport::Untested;
    }
    match receipt.secure_boot_support {
        Some(v) if v != CompatibilitySupport::Supported => v,
        _ => entry.tested_compatibility.secure_boot_strict,
    }
}

/// Return true iff `digest` is exactly 64 lowercase hexadecimal characters.
pub fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parse an upstream Mint/standard `sha256sum.txt` file and extract the digest for `target_filename`.
pub fn parse_sha256sum_txt(content: &str, target_filename: &str) -> Result<String, VelruError> {
    let mut matched: Option<String> = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Standard format: `<64-hex> *<name>` or `<64-hex>  <name>`
        if trimmed.len() < 67 {
            continue;
        }
        let (hex_part, rest) = trimmed.split_at(64);
        if !rest.starts_with(" *") && !rest.starts_with("  ") {
            continue;
        }
        let lower_hex = hex_part.to_ascii_lowercase();
        if !is_valid_sha256_hex(&lower_hex) {
            continue;
        }
        let fname = rest[2..].trim();
        if fname == target_filename {
            if matched.is_some() {
                return Err(VelruError::new(
                    ErrorCode::SignatureInvalid,
                    format!("Duplicate checksum entry for {target_filename:?}"),
                ));
            }
            matched = Some(lower_hex);
        }
    }

    matched.ok_or_else(|| {
        VelruError::new(
            ErrorCode::SignatureInvalid,
            format!("Checksum file does not list target artifact {target_filename:?}"),
        )
    })
}

/// Parse Fedora-style BSD SHA256 checksum line (`SHA256 (<filename>) = <64-hex>`) (`P4-04`, §7.4).
pub fn parse_fedora_checksum_txt(
    content: &str,
    target_filename: &str,
) -> Result<String, VelruError> {
    let prefix = format!("SHA256 ({target_filename}) = ");
    let mut matched: Option<String> = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(hex) = trimmed.strip_prefix(&prefix) {
            let lower = hex.trim().to_ascii_lowercase();
            if is_valid_sha256_hex(&lower) {
                if matched.is_some() {
                    return Err(VelruError::new(
                        ErrorCode::SignatureInvalid,
                        format!("Duplicate Fedora checksum entry for {target_filename:?}"),
                    ));
                }
                matched = Some(lower);
            }
        }
    }
    matched.ok_or_else(|| {
        VelruError::new(
            ErrorCode::SignatureInvalid,
            format!("Fedora CHECKSUM file does not list target artifact {target_filename:?}"),
        )
    })
}

/// Parsed outcome of `gpgv --status-fd 1` verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpgvOutcome {
    pub signer_fingerprint: String,
}

/// Strictly verify structured `gpgv --status-fd 1` lines against pinned fingerprints (`§7.4`).
///
/// Process exit status 0 alone is NEVER sufficient: requires `GOODSIG`, a `VALIDSIG` matching
/// `pinned_fingerprints`, and zero error/revoked/expired signature tags.
pub fn parse_gpgv_status(
    exit_code: Option<i32>,
    status_output: &str,
    pinned_fingerprints: &[&str],
) -> Result<GpgvOutcome, VelruError> {
    if exit_code != Some(0) {
        return Err(VelruError::new(
            ErrorCode::SignatureInvalid,
            format!("gpgv verification exited with non-zero status {exit_code:?}"),
        ));
    }

    let mut saw_goodsig = false;
    let mut valid_primary_fps: Vec<String> = Vec::new();

    for line in status_output.lines() {
        let Some(rest) = line.strip_prefix("[GNUPG:] ") else {
            continue;
        };
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        match parts[0] {
            "BADSIG" | "ERRSIG" | "EXPKEYSIG" | "EXPSIG" | "REVKEYSIG" => {
                return Err(VelruError::new(
                    ErrorCode::SignatureInvalid,
                    format!("OpenPGP signature rejected ({})", parts[0]),
                ));
            }
            "GOODSIG" => {
                saw_goodsig = true;
            }
            "VALIDSIG" => {
                // Format: VALIDSIG <fpr> <sig_date> <ts> <exp> <sig-ver> <reserved> <pub-algo> <hash-algo> <sig-class> [primary-fpr]
                if parts.len() >= 11 {
                    valid_primary_fps.push(parts[10].to_ascii_uppercase());
                } else if parts.len() >= 2 {
                    valid_primary_fps.push(parts[1].to_ascii_uppercase());
                }
            }
            _ => {}
        }
    }

    if !saw_goodsig || valid_primary_fps.is_empty() {
        return Err(VelruError::new(
            ErrorCode::SignatureInvalid,
            "gpgv did not emit both GOODSIG and VALIDSIG status records",
        ));
    }

    for fp in &valid_primary_fps {
        if pinned_fingerprints
            .iter()
            .any(|pin| pin.eq_ignore_ascii_case(fp))
        {
            return Ok(GpgvOutcome {
                signer_fingerprint: fp.clone(),
            });
        }
    }

    Err(VelruError::new(
        ErrorCode::SignatureInvalid,
        format!(
            "Valid OpenPGP signature came from unpinned key fingerprint(s): {:?}",
            valid_primary_fps
        ),
    ))
}
