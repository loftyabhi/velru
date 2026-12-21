//! Signed Worker protocol. Only the original compact manifest bytes are trusted.
use super::{
    embedded_fixture_catalogue, validate_catalogue_manifest_schema, SignedCatalogueManifest,
};
use crate::error::{ErrorCode, VelruError};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use url::Url;

pub const ENDPOINT: &str = "https://velru-telemetry.loftyabhi.site/v2/catalogue";
pub const KEY: &str = "T7rpcujoO6x7E96MfTRJFpV9Q8d3Pcl11AXfVa8RrKw=";
pub const CACHE: &str = "catalogue/velru-live.json";
pub const MAX_RESPONSE: usize = 1536 * 1024;
const PREFIX: &[u8] = b"Velru catalogue v1\n";

#[derive(Serialize, Deserialize)]
pub struct Envelope {
    pub revision: u64,
    pub manifest_json: String,
    pub signature_b64: String,
}

fn invalid() -> VelruError {
    VelruError::new(
        ErrorCode::SignatureInvalid,
        "Invalid Velru catalogue signature or publisher policy",
    )
}

pub fn extended(distribution: &str) -> bool {
    !matches!(distribution, "debian" | "fedora" | "ubuntu" | "linuxmint")
}

fn public(s: &str) -> bool {
    let Ok(u) = crate::policy::url_policy::validate_url(
        s,
        &crate::policy::url_policy::UrlPolicy::StrictPublicHttps,
    ) else {
        return false;
    };
    let Some(host) = u.domain() else { return false };
    s.len() <= 1024
        && u.as_str() == s
        && host.contains('.')
        && !host.ends_with('.')
        && ![
            "localhost",
            "local",
            "internal",
            "lan",
            "home",
            "arpa",
            "invalid",
            "example",
            "test",
            "onion",
        ]
        .contains(&host.rsplit('.').next().unwrap_or(""))
        && u.port().is_none()
        && u.fragment().is_none()
        && u.query().is_none()
        && u.path()
            .bytes()
            .all(|x| x.is_ascii_alphanumeric() || b"._+/-".contains(&x))
}

pub fn verify(bytes: &[u8]) -> Result<(Envelope, SignedCatalogueManifest), VelruError> {
    verify_with(bytes, &STANDARD.decode(KEY).map_err(|_| invalid())?)
}

fn verify_with(
    bytes: &[u8],
    key: &[u8],
) -> Result<(Envelope, SignedCatalogueManifest), VelruError> {
    if bytes.len() > MAX_RESPONSE {
        return Err(invalid());
    }
    let e: Envelope = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let data = e.manifest_json.as_bytes();
    let sig = STANDARD.decode(&e.signature_b64).map_err(|_| invalid())?;
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&[PREFIX, data].concat(), &sig)
        .map_err(|_| invalid())?;
    let m = validate_catalogue_manifest_schema(data, 2, None)?;
    if m.catalogue_version != e.revision
        || m.expires_at_unix - m.published_at_unix > 400 * 86400
        || m.releases.len() > 100
    {
        return Err(invalid());
    }
    let pins = embedded_fixture_catalogue();
    let mut files = HashSet::new();
    for r in &m.releases {
        if extended(&r.distribution) {
            let i = &r.image;
            let v = &r.publisher_verification;
            if r.trusted_catalogue_version != e.revision
                || !files.insert(i.filename.to_ascii_lowercase())
                || i.size_bytes.unwrap_or_default() > 64 * 1024 * 1024 * 1024
                || i.mirrors.len() > 8
                || i.sha256
                    .as_ref()
                    .is_none_or(|x| x.bytes().all(|b| b == b'0'))
                || i.filename.len() > 154
                || !i.filename.starts_with(|x: char| x.is_ascii_alphanumeric())
                || !i
                    .filename
                    .bytes()
                    .all(|x| x.is_ascii_alphanumeric() || b"._+-".contains(&x))
                || i.mirrors
                    .iter()
                    .any(|s| !public(s) || !s.ends_with(&format!("/{}", i.filename)))
                || v.method != "trusted-catalogue-digest"
                || v.key_fingerprint.is_some()
                || !v.checksum_url.as_deref().is_some_and(public)
                || v.signature_url.as_deref().is_some_and(|x| !public(x))
                || !r.release_notes_url.as_deref().is_some_and(public)
                || r.installation.strategy != "ventoy-iso"
                || r.installation.mode != "guided"
                || r.display_name.chars().any(char::is_control)
            {
                return Err(invalid());
            }
            continue;
        }
        let pin = pins
            .iter()
            .find(|p| p.distribution == r.distribution)
            .ok_or_else(invalid)?;
        let v = &r.publisher_verification;
        let p = &pin.publisher_verification;
        let trusted = |s: &str, base: &str| {
            let (Ok(u), Ok(b)) = (Url::parse(s), Url::parse(base)) else {
                return false;
            };
            u.scheme() == "https"
                && u.origin() == b.origin()
                && u.as_str() == s
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
                && !s.contains('%')
        };
        let pair = |a: &Option<String>, b: &Option<String>| match (a, b) {
            (Some(a), Some(b)) => trusted(a, b),
            (None, None) => true,
            _ => false,
        };
        if r.trusted_catalogue_version != e.revision
            || !files.insert(r.image.filename.to_ascii_lowercase())
            || r.image.size_bytes.unwrap_or_default() > 64 * 1024 * 1024 * 1024
            || r.image.mirrors.len() > 8
            || r.image.mirrors.iter().any(|s| {
                !s.ends_with(&format!("/{}", r.image.filename))
                    || !pin.image.mirrors.iter().any(|b| trusted(s, b))
            })
            || v.key_fingerprint != p.key_fingerprint
            || v.method != p.method
            || !pair(&v.checksum_url, &p.checksum_url)
            || !pair(&v.signature_url, &p.signature_url)
            || !pair(&r.release_notes_url, &pin.release_notes_url)
            || r.installation != pin.installation
            || r.display_name.chars().any(char::is_control)
        {
            return Err(invalid());
        }
    }
    Ok((e, m))
}

pub fn fresh(m: &SignedCatalogueManifest, now: u64) -> Result<(), VelruError> {
    if now < m.published_at_unix {
        return Err(invalid());
    }
    super::check_metadata_window(
        m.published_at_unix,
        m.expires_at_unix,
        now,
        "Velru catalogue",
    )
}

pub fn changed(old: &Envelope, new: &Envelope) -> Result<bool, VelruError> {
    if new.revision < old.revision
        || (old.revision == new.revision && old.manifest_json != new.manifest_json)
    {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Catalogue rollback or conflicting revision",
        ));
    }
    Ok(new.revision != old.revision)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn verify_exact_bytes_pins_time_and_revision() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let now = 1_800_000_000;
        let mut m = SignedCatalogueManifest {
            schema_version: 1,
            catalogue_version: 2,
            published_at_unix: now,
            expires_at_unix: now + 3600,
            releases: embedded_fixture_catalogue(),
        };
        for r in &mut m.releases {
            r.trusted_catalogue_version = 2;
        }
        let sign = |m: &SignedCatalogueManifest| {
            let manifest_json = serde_json::to_string(m).unwrap();
            let sig = key.sign(&[PREFIX, manifest_json.as_bytes()].concat());
            Envelope {
                revision: m.catalogue_version,
                manifest_json,
                signature_b64: STANDARD.encode(sig.as_ref()),
            }
        };
        let valid = |e: &Envelope| {
            verify_with(&serde_json::to_vec(e).unwrap(), key.public_key().as_ref()).is_ok()
        };
        let original = sign(&m);
        assert!(valid(&original));
        assert!(verify(&serde_json::to_vec(&original).unwrap()).is_err());
        assert!(fresh(&m, now).is_ok());
        assert!(fresh(&m, now - 1).is_err());
        assert!(fresh(&m, now + 3600).is_err());
        assert!(!changed(&original, &original).unwrap());
        let mut edited = sign(&m);
        edited.manifest_json.push(' ');
        assert!(!valid(&edited));
        assert!(changed(&original, &edited).is_err());
        let mut replay = sign(&m);
        replay.revision = 3;
        assert!(!valid(&replay));
        assert!(changed(&replay, &original).is_err());
        let mut expanded = m.clone();
        let r = &mut expanded.releases[0];
        r.distribution = "new-linux".into();
        r.publisher_verification.method = "trusted-catalogue-digest".into();
        r.publisher_verification.key_fingerprint = None;
        r.image.mirrors = vec![format!("https://downloads.vendor.org/{}", r.image.filename)];
        assert!(valid(&sign(&expanded)));
        expanded.releases[0].image.mirrors[0] =
            format!("https://127.0.0.1/{}", expanded.releases[0].image.filename);
        assert!(!valid(&sign(&expanded)));
        m.releases[0].image.mirrors[0] = "https://example.com/other.iso".into();
        assert!(!valid(&sign(&m)));
    }
}
