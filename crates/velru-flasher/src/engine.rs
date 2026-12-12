use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use velru_core::error::{ErrorCode, VelruError};
use velru_core::handoff::parse_and_validate_ventoy_json;
use velru_core::model::UsbIdentityMarker;
use velru_core::policy::{validate_url, UrlPolicy};
use velru_core::verification::is_valid_sha256_hex;

pub const VENTOY_VERSION: &str = "1.1.19";
pub const VENTOY_LINUX_URL: &str =
    "https://github.com/ventoy/Ventoy/releases/download/v1.1.19/ventoy-1.1.19-linux.tar.gz";
pub const VENTOY_LINUX_SHA256: &str =
    "7eaa775fc5ecaef75ee81b5f0e98c976560db8e1d4032190ea8d70144da1e4a9";
pub const VENTOY_WINDOWS_URL: &str =
    "https://github.com/ventoy/Ventoy/releases/download/v1.1.19/ventoy-1.1.19-windows.zip";
pub const VENTOY_WINDOWS_SHA256: &str =
    "08c5b2ffabcb81da89eb24fc3607842cb58ada3ee67579f16682208aef685b00";
pub const DEFAULT_VELRU_ISO_SHA256: &str =
    "1e5426aca94e6d6c6d4f74149a98500ecbe4e3b2a13355d0f4b2c2cf8a670fec";
pub const MIN_USB_TARGET_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const MAX_ARTIFACT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const EMBEDDED_VENTOY_JSON: &[u8] = include_bytes!("../../../live/ventoy/ventoy.json");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbDrive {
    pub device_path: String,
    pub kname: String,
    pub vendor: String,
    pub model: String,
    pub size_bytes: u64,
    pub transport: String,
    pub removable: bool,
    pub has_system_mount: bool,
    pub mountpoints: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseArtifactSpec {
    pub ventoy_url: String,
    pub ventoy_sha256: String,
    pub iso_url: String,
    pub iso_sha256: String,
}

impl Default for ReleaseArtifactSpec {
    fn default() -> Self {
        #[cfg(target_os = "windows")]
        let (ventoy_url, ventoy_sha256) = (
            VENTOY_WINDOWS_URL.to_string(),
            VENTOY_WINDOWS_SHA256.to_string(),
        );
        #[cfg(not(target_os = "windows"))]
        let (ventoy_url, ventoy_sha256) = (
            VENTOY_LINUX_URL.to_string(),
            VENTOY_LINUX_SHA256.to_string(),
        );

        Self {
            ventoy_url,
            ventoy_sha256,
            iso_url:
                "https://github.com/loftyabhi/velru/releases/latest/download/velru-launcher.iso"
                    .to_string(),
            iso_sha256: DEFAULT_VELRU_ISO_SHA256.to_string(),
        }
    }
}

/// Strictly validates that a candidate drive is an external removable USB >= 4 GiB with no system mounts.
pub fn is_safe_usb_target(drive: &UsbDrive) -> Result<(), VelruError> {
    if !drive.removable {
        return Err(VelruError::new(
            ErrorCode::InternalStoragePolicyFailed,
            format!("Refusing non-removable drive {}", drive.device_path),
        ));
    }
    if !drive.transport.eq_ignore_ascii_case("usb") {
        return Err(VelruError::new(
            ErrorCode::InternalStoragePolicyFailed,
            format!(
                "Refusing non-USB transport ({}) on {}",
                drive.transport, drive.device_path
            ),
        ));
    }
    if drive.has_system_mount
        || drive.mountpoints.iter().any(|m| {
            let t = m.trim();
            t == "/"
                || t == "/boot"
                || t == "/boot/efi"
                || t == "/home"
                || t.eq_ignore_ascii_case("C:\\")
        })
    {
        return Err(VelruError::new(
            ErrorCode::InternalStoragePolicyFailed,
            format!("Refusing system-mounted drive {}", drive.device_path),
        ));
    }
    if drive.size_bytes < MIN_USB_TARGET_BYTES {
        return Err(VelruError::new(
            ErrorCode::StorageFull,
            format!(
                "USB drive {} ({:.1} GiB) is smaller than 4.0 GiB minimum",
                drive.device_path,
                (drive.size_bytes as f64) / 1_073_741_824.0
            ),
        ));
    }
    Ok(())
}

pub fn filter_safe_usb_targets(candidates: Vec<UsbDrive>) -> Vec<UsbDrive> {
    candidates
        .into_iter()
        .filter(|d| is_safe_usb_target(d).is_ok())
        .collect()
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

pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<String, VelruError> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if !is_valid_sha256_hex(&expected) {
        return Err(VelruError::new(
            ErrorCode::SignatureInvalid,
            "Invalid expected SHA-256 hex digest",
        ));
    }
    let mut f = File::open(path).map_err(|e| {
        VelruError::new(
            ErrorCode::Io,
            format!("Failed opening {}: {e}", path.display()),
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| {
            VelruError::new(
                ErrorCode::Io,
                format!("Failed reading {}: {e}", path.display()),
            )
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = format!("{:x}", hasher.finalize());
    if actual != expected {
        return Err(VelruError::new(
            ErrorCode::ImageHashMismatch,
            format!(
                "SHA-256 mismatch for {}: expected {expected}, got {actual}",
                path.display()
            ),
        ));
    }
    Ok(actual)
}

pub fn download_and_verify_https(
    url_str: &str,
    expected_sha256: &str,
    dest_path: &Path,
    max_bytes: u64,
) -> Result<u64, VelruError> {
    let expected = validate_artifact_url_and_sha(url_str, expected_sha256)?;
    let parent = dest_path.parent().ok_or_else(|| {
        VelruError::new(
            ErrorCode::InvalidManagedPath,
            "Destination has no parent directory",
        )
    })?;
    fs::create_dir_all(parent).map_err(|e| {
        VelruError::new(
            ErrorCode::Io,
            format!("Failed creating {}: {e}", parent.display()),
        )
    })?;
    let part_path = dest_path.with_extension("part");
    let _ = fs::remove_file(&part_path);

    let resp = ureq::get(url_str.trim()).call().map_err(|e| {
        VelruError::new(ErrorCode::NetworkOffline, format!("HTTPS GET failed: {e}"))
    })?;

    let mut reader = resp.into_reader().take(max_bytes.saturating_add(1));
    let mut out = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&part_path)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Failed creating temp file: {e}")))?;

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| VelruError::new(ErrorCode::Io, format!("Stream read failed: {e}")))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            drop(out);
            let _ = fs::remove_file(&part_path);
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                "Downloaded artifact exceeded maximum size cap",
            ));
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])
            .map_err(|e| VelruError::new(ErrorCode::Io, format!("Temp write failed: {e}")))?;
    }
    out.sync_all()
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Temp fsync failed: {e}")))?;
    drop(out);

    let actual = format!("{:x}", hasher.finalize());
    if actual != expected {
        let _ = fs::remove_file(&part_path);
        return Err(VelruError::new(
            ErrorCode::ImageHashMismatch,
            format!("Downloaded artifact SHA-256 mismatch: expected {expected}, got {actual}"),
        ));
    }

    fs::rename(&part_path, dest_path)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Failed committing artifact: {e}")))?;
    Ok(total)
}

/// Validates and copies `velru-launcher.iso`, `/ventoy/ventoy.json`, and `/state/usb-identity.json`
/// into `usb_root`, then performs full SHA-256 readback verification from the written ISO.
pub fn write_managed_usb_payload(
    usb_root: &Path,
    iso_source: &Path,
    expected_iso_sha256: &str,
    ventoy_json: &[u8],
    marker_id: &str,
    expected_part_uuid: Option<&str>,
) -> Result<(), VelruError> {
    parse_and_validate_ventoy_json(ventoy_json)?;
    let normalized_sha = verify_file_sha256(iso_source, expected_iso_sha256)?;

    let bootable_dir = usb_root.join("bootable");
    let ventoy_dir = usb_root.join("ventoy");
    let state_dir = usb_root.join("state");
    fs::create_dir_all(&bootable_dir).map_err(|e| {
        VelruError::new(ErrorCode::Io, format!("Failed creating bootable dir: {e}"))
    })?;
    fs::create_dir_all(&ventoy_dir)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Failed creating ventoy dir: {e}")))?;
    fs::create_dir_all(&state_dir)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Failed creating state dir: {e}")))?;

    let target_iso = bootable_dir.join("velru-launcher.iso");
    fs::copy(iso_source, &target_iso)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Failed copying launcher ISO: {e}")))?;
    if let Ok(f) = File::open(&target_iso) {
        let _ = f.sync_all();
    }

    let target_vjson = ventoy_dir.join("ventoy.json");
    fs::write(target_vjson, ventoy_json)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Failed writing ventoy.json: {e}")))?;

    let marker = UsbIdentityMarker {
        schema_version: 1,
        marker_id: marker_id.to_string(),
        expected_part_uuid: expected_part_uuid.map(ToString::to_string),
    };
    let marker_bytes = serde_json::to_vec_pretty(&marker)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Failed encoding USB marker: {e}")))?;
    fs::write(state_dir.join("usb-identity.json"), marker_bytes)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Failed writing USB marker: {e}")))?;

    // Mandatory post-write readback verification
    verify_file_sha256(&target_iso, &normalized_sha)?;
    Ok(())
}
