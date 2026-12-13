//! Shared signed launcher metadata and authenticated, side-by-side updates.
use crate::error::{ErrorCode, VelruError};
use crate::policy::{validate_url, UrlPolicy};
use crate::ports::{
    DeviceProbe, DurableUsbStore, HttpDownloadPort, SignatureVerifierPort, UsbMountPort,
};
use crate::verification::is_valid_sha256_hex;
use serde::{Deserialize, Serialize};
pub const VELRU_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const VENTOY_VERSION: &str = "1.1.19";
pub const VENTOY_LINUX_URL: &str =
    "https://github.com/ventoy/Ventoy/releases/download/v1.1.19/ventoy-1.1.19-linux.tar.gz";
pub const VENTOY_LINUX_SHA256: &str =
    "7eaa775fc5ecaef75ee81b5f0e98c976560db8e1d4032190ea8d70144da1e4a9";
pub const VENTOY_WINDOWS_URL: &str =
    "https://github.com/ventoy/Ventoy/releases/download/v1.1.19/ventoy-1.1.19-windows.zip";
pub const VENTOY_WINDOWS_SHA256: &str =
    "08c5b2ffabcb81da89eb24fc3607842cb58ada3ee67579f16682208aef685b00";
pub const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseArtifactSpec {
    pub version: String,
    pub artifact_name: String,
    pub ventoy_url: String,
    pub ventoy_sha256: String,
    pub iso_url: String,
    pub iso_sha256: String,
}

/// Versioned, strictly validated release manifest metadata bound to an exact graphical ISO (`P10-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    pub schema_version: u32,
    pub version: String,
    pub artifact_name: String,
    pub iso_url: String,
    pub iso_sha256: String,
    pub ventoy_version: String,
    pub ventoy_linux_url: String,
    pub ventoy_linux_sha256: String,
    pub ventoy_windows_url: String,
    pub ventoy_windows_sha256: String,
}

/// Returns the immutable version-pinned manifest URL for a release version (never `/releases/latest/`).
pub fn versioned_manifest_url(version: &str) -> String {
    format!(
        "https://github.com/loftyabhi/velru/releases/download/v{version}/velru-release-manifest.json"
    )
}

/// Returns the immutable version-pinned detached OpenPGP signature URL for a release manifest.
pub fn versioned_manifest_sig_url(version: &str) -> String {
    format!(
        "https://github.com/loftyabhi/velru/releases/download/v{version}/velru-release-manifest.json.sig"
    )
}

/// Validate a [`ReleaseManifest`] bound strictly to `expected_version` (`P10-02`).
pub fn validate_release_manifest(
    manifest: &ReleaseManifest,
    expected_version: &str,
) -> Result<ReleaseArtifactSpec, VelruError> {
    numeric_version(expected_version)?;
    if manifest.schema_version != 1 {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!(
                "Unsupported release manifest schema_version {}",
                manifest.schema_version
            ),
        ));
    }
    if manifest.version != expected_version {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!(
                "Release manifest version {:?} does not match expected {:?}",
                manifest.version, expected_version
            ),
        ));
    }
    let expected_name = format!("velru-launcher-{expected_version}-amd64.iso");
    if manifest.artifact_name != expected_name {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!(
                "Release manifest artifact {:?} must equal {:?}",
                manifest.artifact_name, expected_name
            ),
        ));
    }
    if manifest.iso_url != format!("https://github.com/loftyabhi/velru/releases/download/v{expected_version}/{expected_name}")
        || manifest.ventoy_linux_url != VENTOY_LINUX_URL || manifest.ventoy_windows_url != VENTOY_WINDOWS_URL
    {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Release ISO URL must be pinned to the exact release version (mutable `/releases/latest/` forbidden)",
        ));
    }
    let iso_sha = validate_artifact_url_and_sha(&manifest.iso_url, &manifest.iso_sha256)?;
    if manifest.ventoy_version != VENTOY_VERSION {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!(
                "Manifest Ventoy version {:?} does not match pinned {:?}",
                manifest.ventoy_version, VENTOY_VERSION
            ),
        ));
    }
    let v_linux_sha =
        validate_artifact_url_and_sha(&manifest.ventoy_linux_url, &manifest.ventoy_linux_sha256)?;
    let v_win_sha = validate_artifact_url_and_sha(
        &manifest.ventoy_windows_url,
        &manifest.ventoy_windows_sha256,
    )?;
    if v_linux_sha != VENTOY_LINUX_SHA256 || v_win_sha != VENTOY_WINDOWS_SHA256 {
        return Err(VelruError::new(
            ErrorCode::SignatureInvalid,
            "Manifest Ventoy archive digest does not match pinned trusted digest",
        ));
    }

    #[cfg(target_os = "windows")]
    let (ventoy_url, ventoy_sha256) = (manifest.ventoy_windows_url.clone(), v_win_sha);
    #[cfg(not(target_os = "windows"))]
    let (ventoy_url, ventoy_sha256) = (manifest.ventoy_linux_url.clone(), v_linux_sha);

    Ok(ReleaseArtifactSpec {
        version: manifest.version.clone(),
        artifact_name: manifest.artifact_name.clone(),
        ventoy_url,
        ventoy_sha256,
        iso_url: manifest.iso_url.clone(),
        iso_sha256: iso_sha,
    })
}

/// Parse and cryptographically verify a detached OpenPGP-signed release manifest (`P10-02`).
pub fn parse_and_verify_signed_release_manifest(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    keyring_bytes: &[u8],
    pinned_fingerprints: &[&str],
    expected_version: &str,
    verifier: &dyn SignatureVerifierPort,
) -> Result<ReleaseArtifactSpec, VelruError> {
    if manifest_bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Release manifest exceeds maximum permitted byte bound",
        ));
    }
    verifier.verify_detached(
        manifest_bytes,
        sig_bytes,
        keyring_bytes,
        pinned_fingerprints,
    )?;
    let manifest: ReleaseManifest = serde_json::from_slice(manifest_bytes).map_err(|e| {
        VelruError::new(ErrorCode::Io, format!("Invalid release manifest JSON: {e}"))
    })?;
    validate_release_manifest(&manifest, expected_version)
}

pub fn validate_artifact_url_and_sha(
    url_str: &str,
    sha256_hex: &str,
) -> Result<String, VelruError> {
    validate_url(url_str.trim(), &UrlPolicy::StrictPublicHttps)?;
    let lower = sha256_hex.trim().to_ascii_lowercase();
    if !is_valid_sha256_hex(&lower) {
        return Err(VelruError::new(
            ErrorCode::SignatureInvalid,
            "Expected SHA-256 must be 64 hexadecimal characters",
        ));
    }
    Ok(lower)
}

pub(crate) fn numeric_version(version: &str) -> Result<[u32; 3], VelruError> {
    let invalid = || {
        VelruError::new(
            ErrorCode::PolicyRejected,
            "Expected a numeric major.minor.patch version",
        )
    };
    let mut result = [0; 3];
    let mut parts = version.split('.');
    for n in &mut result {
        let part = parts.next().ok_or_else(invalid)?;
        *n = part.parse().map_err(|_| invalid())?;
        if n.to_string() != part {
            return Err(invalid());
        }
    }
    if parts.next().is_some() {
        return Err(invalid());
    }
    Ok(result)
}

pub fn validate_upgrade(version: &str) -> Result<(), VelruError> {
    if numeric_version(version)? <= numeric_version(VELRU_VERSION)? {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Choose a newer stable launcher version",
        ));
    }
    Ok(())
}

/// Preserve the original Ventoy default for rollback and never replace a bootable image.
pub fn stage_launcher(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    http: &dyn HttpDownloadPort,
    verifier: &dyn SignatureVerifierPort,
    version: &str,
) -> Result<String, VelruError> {
    validate_upgrade(version)?;
    let bundle = crate::catalogue::signed::embedded_trust(verifier)?.ok_or_else(|| {
        VelruError::new(
            ErrorCode::SignatureInvalid,
            "This build has no production signing root",
        )
    })?;
    stage_signed_launcher(
        probe,
        mounter,
        store,
        http,
        verifier,
        version,
        &crate::catalogue::CatalogueTrustContext::from_bundle(&bundle),
    )
}

/// Use the same authenticated root rotation as the catalogue, including retired keys.
pub fn stage_signed_launcher(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    http: &dyn HttpDownloadPort,
    verifier: &dyn SignatureVerifierPort,
    version: &str,
    trust: &crate::catalogue::CatalogueTrustContext<'_>,
) -> Result<String, VelruError> {
    validate_upgrade(version)?;
    let (session, mount) = crate::app::ensure_verified_usb_mount(probe, mounter, true, true)?;
    let root = crate::app::verified_cached_root(store, &session, &mount, verifier, trust)?;
    crate::catalogue::check_metadata_window(
        root.published_at_unix,
        root.expires_at_unix,
        crate::app::now_unix_secs(),
        "launcher signing root",
    )?;
    let policy = UrlPolicy::StrictPublicHttps;
    let manifest = http.fetch_bounded_bytes(
        &versioned_manifest_url(version),
        &policy,
        MAX_MANIFEST_BYTES as usize,
    )?;
    let sig = http.fetch_bounded_bytes(
        &versioned_manifest_sig_url(version),
        &policy,
        MAX_MANIFEST_BYTES as usize,
    )?;
    let pins: Vec<_> = root
        .catalogue_key_fingerprints
        .iter()
        .map(String::as_str)
        .collect();
    let spec = parse_and_verify_signed_release_manifest(
        &manifest,
        &sig,
        trust.catalogue_keyring,
        &pins,
        version,
        verifier,
    )?;
    crate::policy::revalidate_usb_session(&session, &probe.inventory()?)?;
    let target = format!("bootable/launchers/{}", spec.artifact_name);
    let part = format!("downloads/{}.part", spec.artifact_name);
    if !store.file_exists(&session, &mount, "bootable/velru-launcher.iso")?
        || store.file_exists(&session, &mount, &target)?
    {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Rollback launcher missing or requested version already present",
        ));
    }
    let free = mounter
        .free_bytes(mount.mountpoint())?
        .saturating_sub(crate::policy::DEFAULT_USB_RESERVE_BYTES);
    if free == 0 {
        return Err(VelruError::new(
            ErrorCode::StorageFull,
            "No space for a second launcher",
        ));
    }
    let mut sink = store.open_staging_sink(&session, &mount, &part)?;
    let outcome = http.download_stream(
        &spec.iso_url,
        &UrlPolicy::StrictPublicHttps,
        &crate::download::ResumePlan::FreshStart,
        None,
        free.min(1_073_741_823),
        0,
        sink.as_mut(),
    )?;
    drop(sink);
    if !outcome.completed || outcome.total_written_bytes == 0 {
        return Err(VelruError::new(
            ErrorCode::CommitInterrupted,
            "Launcher transfer interrupted",
        ));
    }
    let (size, digest) = store.stream_sha256(&session, &mount, &part)?;
    if size != outcome.total_written_bytes || digest != spec.iso_sha256 {
        return Err(VelruError::new(
            ErrorCode::ImageHashMismatch,
            "Staged launcher failed SHA-256 verification",
        ));
    }
    let fresh = crate::policy::revalidate_usb_session(&session, &probe.inventory()?)?;
    if store.file_exists(&fresh, &mount, &target)? {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Launcher already exists",
        ));
    }
    store.rename_and_sync(&fresh, &mount, &part, &target)?;
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn upgrade_version_is_canonical_and_newer() {
        for bad in [
            VELRU_VERSION,
            "0.0.0",
            "0.2.1/other",
            "0.2.02",
            "0.2.3.4",
            "+1.0.0",
            "0.2",
        ] {
            assert!(validate_upgrade(bad).is_err());
        }
        assert!(validate_upgrade("999.0.0").is_ok());
    }
}
