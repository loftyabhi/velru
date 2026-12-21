//! Signed static catalogue metadata, expiry, rollback protection, and root key rotation (`P7-01`, §6.2–§6.3, ADR-009).

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::catalogue::{validate_release_entry, ReleaseEntry};
use crate::error::{ErrorCode, VelruError};

/// Maximum permitted size for `catalogue.json` metadata fetches and cache reads (512 KiB).
pub const MAX_CATALOGUE_MANIFEST_BYTES: usize = 512 * 1024;
/// Maximum permitted size for `trust-root.json` and detached OpenPGP `.sig`/`.asc` files (64 KiB).
pub const MAX_TRUST_METADATA_BYTES: usize = 64 * 1024;
/// Earliest plausible wall-clock timestamp (2023-11-14T22:13:20Z) used to detect broken/unset hardware clocks (§6.2).
pub const MINIMUM_SANE_UNIX_EPOCH: u64 = 1_700_000_000;

/// Managed relative paths on the verified USB partition (`ALLOWED_TOP_DIRS` includes `"catalogue"`).
pub const CACHE_CATALOGUE_REL: &str = "catalogue/catalogue.json";
pub const CACHE_CATALOGUE_SIG_REL: &str = "catalogue/catalogue.json.sig";
pub const CACHE_TRUST_ROOT_REL: &str = "catalogue/trust-root.json";
pub const CACHE_TRUST_ROOT_SIG_REL: &str = "catalogue/trust-root.json.sig";

/// Default static HTTPS publication endpoints (ADR-009 / ADR-017).
pub const DEFAULT_CATALOGUE_URL: &str =
    "https://raw.githubusercontent.com/loftyabhi/velru/main/catalogue/catalogue.json";
pub const DEFAULT_CATALOGUE_SIG_URL: &str =
    "https://raw.githubusercontent.com/loftyabhi/velru/main/catalogue/catalogue.json.sig";

/// Trusted bootstrap root and binary OpenPGP keyrings required to reverify cached USB metadata.
#[derive(Debug, Clone, Copy)]
pub struct CatalogueTrustContext<'a> {
    pub bootstrap_root: &'a CatalogueTrustRoot,
    pub root_keyring: &'a [u8],
    pub catalogue_keyring: &'a [u8],
}

/// Trusted signing keys & rotation state (`P7-01`, §6.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogueTrustRoot {
    pub schema_version: u32,
    pub root_version: u64,
    pub published_at_unix: u64,
    pub expires_at_unix: u64,
    pub root_key_fingerprints: Vec<String>,
    pub catalogue_key_fingerprints: Vec<String>,
    #[serde(default)]
    pub retired_key_fingerprints: Vec<String>,
}

/// Signed immutable release catalogue payload (`P7-01`, §6.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCatalogueManifest {
    pub schema_version: u32,
    pub catalogue_version: u64,
    pub published_at_unix: u64,
    pub expires_at_unix: u64,
    pub releases: Vec<ReleaseEntry>,
}

/// Freshness state of the active catalogue metadata presented to the user (`§6.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CatalogueFreshness {
    /// Offline/default embedded trusted fixture catalogue (`P3-01` baseline).
    EmbeddedBaseline,
    /// Offline-verifiable Worker envelope.
    Live {
        catalogue_version: u64,
        expires_at_unix: u64,
    },
    /// Verified signed USB cache within validity window.
    Fresh {
        catalogue_version: u64,
        root_version: u64,
        published_at_unix: u64,
        expires_at_unix: u64,
    },
    /// Cached signed metadata has expired or host clock is uncertain; offline browse allowed, new Smart downloads blocked (§6.3).
    Expired {
        catalogue_version: u64,
        expires_at_unix: u64,
        reason: String,
    },
}

/// Result returned by `velru catalogue refresh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogueRefreshReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_date: Option<String>,
    pub catalogue_version: u64,
    pub root_version: u64,
    pub release_count: usize,
    pub signer_fingerprint: String,
    pub expires_at_unix: u64,
    pub rotated_trust_root: bool,
}

fn validate_fingerprint_hex(fp: &str) -> Result<(), VelruError> {
    if fp.len() != 40
        || !fp
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
    {
        return Err(VelruError::new(
            ErrorCode::SignatureInvalid,
            format!("Invalid 40-char uppercase OpenPGP fingerprint {fp:?}"),
        ));
    }
    Ok(())
}

/// Validate host clock & expiry window for signed metadata (`§6.2`).
pub fn check_metadata_window(
    published_at_unix: u64,
    expires_at_unix: u64,
    now_unix: u64,
    label: &str,
) -> Result<(), VelruError> {
    if now_unix < MINIMUM_SANE_UNIX_EPOCH {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("System clock ({now_unix}) is before minimum trusted epoch; cannot validate {label} expiry"),
        ));
    }
    if expires_at_unix <= published_at_unix {
        return Err(VelruError::new(
            ErrorCode::SignatureInvalid,
            format!("{label} expires_at_unix ({expires_at_unix}) must be after published_at_unix ({published_at_unix})"),
        ));
    }
    // Allow tiny 300s clock skew cleanly while rejecting future-dated manifests or expired manifests.
    if now_unix.saturating_add(300) < published_at_unix {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Host clock appears behind {label} published_at_unix ({now_unix} < {published_at_unix})"),
        ));
    }
    if now_unix >= expires_at_unix {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("{label} expired at unix {expires_at_unix} (now={now_unix})"),
        ));
    }
    Ok(())
}

/// Validate structural, key-fingerprint, retired-key, and monotonic version invariants for a [`CatalogueTrustRoot`] without checking wall-clock expiry.
pub fn validate_trust_root_structure(
    raw: &[u8],
    current: Option<&CatalogueTrustRoot>,
) -> Result<CatalogueTrustRoot, VelruError> {
    if raw.len() > MAX_TRUST_METADATA_BYTES {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "trust-root.json exceeds 64 KiB cap",
        ));
    }
    let root: CatalogueTrustRoot = serde_json::from_slice(raw).map_err(|e| {
        VelruError::new(
            ErrorCode::SignatureInvalid,
            format!("Malformed trust-root.json: {e}"),
        )
    })?;
    if root.schema_version != 1 {
        return Err(VelruError::new(
            ErrorCode::SignatureInvalid,
            format!(
                "Unsupported trust-root schema_version {}",
                root.schema_version
            ),
        ));
    }
    if root.root_key_fingerprints.is_empty() || root.catalogue_key_fingerprints.is_empty() {
        return Err(VelruError::new(
            ErrorCode::SignatureInvalid,
            "trust-root must specify non-empty root and catalogue signing keys",
        ));
    }
    for fp in root
        .root_key_fingerprints
        .iter()
        .chain(root.catalogue_key_fingerprints.iter())
        .chain(root.retired_key_fingerprints.iter())
    {
        validate_fingerprint_hex(fp)?;
    }

    let retired: HashSet<&str> = root
        .retired_key_fingerprints
        .iter()
        .map(String::as_str)
        .collect();
    for active in root
        .catalogue_key_fingerprints
        .iter()
        .chain(root.root_key_fingerprints.iter())
    {
        if retired.contains(active.as_str()) {
            return Err(VelruError::new(
                ErrorCode::SignatureInvalid,
                format!("Retired key {active} cannot remain active in trust-root"),
            ));
        }
    }

    if root.expires_at_unix <= root.published_at_unix {
        return Err(VelruError::new(
            ErrorCode::SignatureInvalid,
            format!(
                "catalogue trust-root expires_at_unix ({}) must be after published_at_unix ({})",
                root.expires_at_unix, root.published_at_unix
            ),
        ));
    }

    if root.root_version == 0 {
        return Err(VelruError::new(
            ErrorCode::SignatureInvalid,
            "Invalid root version",
        ));
    }
    if let Some(prev) = current {
        if root.root_version == prev.root_version && root != *prev {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                "Changed trust root requires a new version",
            ));
        }
        if !prev
            .retired_key_fingerprints
            .iter()
            .all(|fp| retired.contains(fp.as_str()))
        {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                "Trust-root cannot forget retired keys",
            ));
        }
        if root.root_version < prev.root_version {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                format!(
                    "Rollback rejected: trust-root version {} < cached version {}",
                    root.root_version, prev.root_version
                ),
            ));
        }
    }

    Ok(root)
}

/// Parse and validate a [`CatalogueTrustRoot`] including key rotation invariants (`P7-01`).
pub fn parse_and_validate_trust_root(
    raw: &[u8],
    current: Option<&CatalogueTrustRoot>,
    now_unix: u64,
) -> Result<CatalogueTrustRoot, VelruError> {
    let root = validate_trust_root_structure(raw, current)?;
    check_metadata_window(
        root.published_at_unix,
        root.expires_at_unix,
        now_unix,
        "catalogue trust-root",
    )?;
    Ok(root)
}

/// Parse and validate a [`SignedCatalogueManifest`] offline for static CI/PR review checks (`P7-01`, §6.3).
///
/// Validates schema version, monotonic version >= 1, expiry > published_at, optional wall-clock expiry check,
/// zero duplicate release IDs, and strict [`validate_release_entry`] compliance on every entry.
pub fn validate_catalogue_manifest_schema(
    raw: &[u8],
    min_catalogue_version: u64,
    now_unix_if_checking_expiry: Option<u64>,
) -> Result<SignedCatalogueManifest, VelruError> {
    if raw.len() > MAX_CATALOGUE_MANIFEST_BYTES {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "catalogue.json exceeds 512 KiB cap",
        ));
    }
    let manifest: SignedCatalogueManifest = serde_json::from_slice(raw).map_err(|e| {
        VelruError::new(
            ErrorCode::SignatureInvalid,
            format!("Malformed catalogue.json: {e}"),
        )
    })?;
    if manifest.schema_version != 1 {
        return Err(VelruError::new(
            ErrorCode::SignatureInvalid,
            format!(
                "Unsupported catalogue schema_version {}",
                manifest.schema_version
            ),
        ));
    }
    if manifest.catalogue_version < 1 || manifest.catalogue_version < min_catalogue_version {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!(
                "Catalogue rollback rejected: version {} < required minimum {}",
                manifest.catalogue_version, min_catalogue_version
            ),
        ));
    }
    if manifest.expires_at_unix <= manifest.published_at_unix {
        return Err(VelruError::new(
            ErrorCode::SignatureInvalid,
            format!(
                "catalogue manifest expires_at_unix ({}) must be after published_at_unix ({})",
                manifest.expires_at_unix, manifest.published_at_unix
            ),
        ));
    }
    if let Some(now_unix) = now_unix_if_checking_expiry {
        check_metadata_window(
            manifest.published_at_unix,
            manifest.expires_at_unix,
            now_unix,
            "catalogue manifest",
        )?;
    }
    if manifest.releases.is_empty() {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Signed catalogue manifest contains zero releases",
        ));
    }
    let mut seen_ids = HashSet::new();
    for entry in &manifest.releases {
        validate_release_entry(entry)?;
        if !seen_ids.insert(entry.release_id.as_str()) {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                format!(
                    "Duplicate release_id {:?} in catalogue manifest",
                    entry.release_id
                ),
            ));
        }
    }
    Ok(manifest)
}

/// Parse and strictly validate a [`SignedCatalogueManifest`] against expiry, rollback, and duplicate rules.
pub fn parse_and_validate_catalogue_manifest(
    raw: &[u8],
    min_catalogue_version: u64,
    now_unix: u64,
) -> Result<SignedCatalogueManifest, VelruError> {
    validate_catalogue_manifest_schema(raw, min_catalogue_version, Some(now_unix))
}

/// Inspect a cached signed manifest when offline without rejecting expired entries (marks `Expired` cleanly instead).
pub fn inspect_cached_manifest_status(
    raw_manifest: &[u8],
    trust_root: &CatalogueTrustRoot,
    now_unix: u64,
) -> Result<(SignedCatalogueManifest, CatalogueFreshness), VelruError> {
    if raw_manifest.len() > MAX_CATALOGUE_MANIFEST_BYTES {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Cached catalogue.json exceeds 512 KiB cap",
        ));
    }
    let manifest: SignedCatalogueManifest = serde_json::from_slice(raw_manifest).map_err(|e| {
        VelruError::new(
            ErrorCode::RecoveryRequired,
            format!("Corrupt cached catalogue.json: {e}"),
        )
    })?;
    if manifest.schema_version != 1
        || manifest.catalogue_version == 0
        || manifest.releases.is_empty()
    {
        return Err(VelruError::new(
            ErrorCode::RecoveryRequired,
            "Cached catalogue.json failed baseline validation",
        ));
    }
    let mut seen_ids = HashSet::new();
    for entry in &manifest.releases {
        validate_release_entry(entry)?;
        if !seen_ids.insert(entry.release_id.as_str()) {
            return Err(VelruError::new(
                ErrorCode::RecoveryRequired,
                "Duplicate release_id in cached catalogue",
            ));
        }
    }

    let freshness = match check_metadata_window(
        manifest.published_at_unix,
        manifest.expires_at_unix,
        now_unix,
        "cached catalogue",
    ) {
        Ok(()) => match check_metadata_window(
            trust_root.published_at_unix,
            trust_root.expires_at_unix,
            now_unix,
            "cached trust-root",
        ) {
            Ok(()) => CatalogueFreshness::Fresh {
                catalogue_version: manifest.catalogue_version,
                root_version: trust_root.root_version,
                published_at_unix: manifest.published_at_unix,
                expires_at_unix: manifest.expires_at_unix,
            },
            Err(e) => CatalogueFreshness::Expired {
                catalogue_version: manifest.catalogue_version,
                expires_at_unix: trust_root.expires_at_unix,
                reason: e.message,
            },
        },
        Err(e) => CatalogueFreshness::Expired {
            catalogue_version: manifest.catalogue_version,
            expires_at_unix: manifest.expires_at_unix,
            reason: e.message,
        },
    };

    Ok((manifest, freshness))
}

/// Bootstrap exclusively from bytes compiled into this build, never from the USB.
pub fn embedded_trust(
    verifier: &dyn crate::ports::SignatureVerifierPort,
) -> Result<Option<(CatalogueTrustRoot, &'static [u8])>, VelruError> {
    let root = include_bytes!(concat!(env!("OUT_DIR"), "/trust-root.json"));
    let sig = include_bytes!(concat!(env!("OUT_DIR"), "/trust-root.json.sig"));
    let ring = include_bytes!(concat!(env!("OUT_DIR"), "/velru-trust-root.gpg"));
    if root.is_empty() {
        return Ok(None);
    }
    let parsed = validate_trust_root_structure(root, None)?;
    let pins: Vec<_> = parsed
        .root_key_fingerprints
        .iter()
        .map(String::as_str)
        .collect();
    verifier.verify_detached(root, sig, ring, &pins)?;
    Ok(Some((parsed, ring)))
}

impl<'a> CatalogueTrustContext<'a> {
    pub fn from_bundle(bundle: &'a (CatalogueTrustRoot, &'static [u8])) -> Self {
        Self {
            bootstrap_root: &bundle.0,
            root_keyring: bundle.1,
            catalogue_keyring: bundle.1,
        }
    }
}
