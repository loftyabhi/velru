use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use velru_core::error::{ErrorCode, VelruError};
use velru_core::handoff::parse_and_validate_ventoy_json;
use velru_core::model::UsbIdentityMarker;
use velru_core::policy::{validate_url, UrlPolicy};
use velru_core::ports::SignatureVerifierPort;
pub use velru_core::release::*;
use velru_core::telemetry::{
    generate_event_id, sanitize_telemetry_text, TelemetryDurations, TelemetryErrorDetail,
    TelemetryEventV2, TelemetryHardwareSummary, TelemetryPreference, TelemetryQueue,
    TELEMETRY_PREF_REL, TELEMETRY_V2_URL,
};
use velru_core::verification::{is_valid_sha256_hex, parse_gpgv_status, GpgvOutcome};

pub const MIN_USB_TARGET_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const MAX_ARTIFACT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const EMBEDDED_VENTOY_JSON: &[u8] = include_bytes!("../../../live/ventoy/ventoy.json");

#[cfg(target_os = "windows")]
pub const EXPECTED_VENTOY_ARCHIVE_SHA256: &str = VENTOY_WINDOWS_SHA256;
#[cfg(not(target_os = "windows"))]
pub const EXPECTED_VENTOY_ARCHIVE_SHA256: &str = VENTOY_LINUX_SHA256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbDrive {
    pub device_path: String,
    pub kname: String,
    /// Local-only kernel media sequence or Windows disk identity. Never serialize it.
    #[serde(skip)]
    pub media_id: String,
    pub vendor: String,
    pub model: String,
    pub size_bytes: u64,
    pub transport: String,
    pub removable: bool,
    pub has_system_mount: bool,
    pub mountpoints: Vec<String>,
}

/// Detached OpenPGP signature verifier backed by `gpgv --status-fd 1` with an isolated keyring.
#[derive(Debug, Default, Clone, Copy)]
pub struct GpgvVerifier;

struct TempDirGuard(std::path::PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl SignatureVerifierPort for GpgvVerifier {
    fn verify_detached(
        &self,
        data: &[u8],
        signature: &[u8],
        keyring_bytes: &[u8],
        pinned_fingerprints: &[&str],
    ) -> Result<GpgvOutcome, VelruError> {
        if keyring_bytes.is_empty() || pinned_fingerprints.is_empty() {
            return Err(VelruError::new(
                ErrorCode::SignatureInvalid,
                "OpenPGP keyring and pinned fingerprints must be non-empty",
            ));
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("velru-flasher-gpgv-{}-{nanos}", std::process::id()));
        fs::create_dir(&dir).map_err(|e| {
            VelruError::new(
                ErrorCode::Io,
                format!("Failed creating gpgv sandbox dir: {e}"),
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
                VelruError::new(
                    ErrorCode::Io,
                    format!("Failed hardening gpgv sandbox dir permissions: {e}"),
                )
            })?;
        }
        let _guard = TempDirGuard(dir.clone());

        let keyring_path = dir.join("trusted.gpg");
        let data_path = dir.join("payload");
        let sig_path = dir.join("payload.sig");
        fs::write(&keyring_path, keyring_bytes)
            .and_then(|_| fs::write(&data_path, data))
            .and_then(|_| fs::write(&sig_path, signature))
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::Io,
                    format!("Failed staging gpgv verification files: {e}"),
                )
            })?;

        #[cfg(not(windows))]
        let mut command = Command::new("gpgv");
        #[cfg(windows)]
        let mut command = {
            use std::os::windows::process::CommandExt;
            let exe = std::env::current_exe()
                .map_err(|_| VelruError::new(ErrorCode::Io, "Cannot locate flasher"))?;
            let folder = exe
                .parent()
                .ok_or_else(|| VelruError::new(ErrorCode::Io, "Cannot locate verifier directory"))?
                .join("verifier");
            let mut cmd = Command::new(checked_verifier(&folder)?);
            cmd.current_dir(&dir)
                .arg("--homedir")
                .arg(&dir)
                .env_remove("PATH")
                .creation_flags(0x08000000);
            cmd
        };
        let out = command
            .args(["--status-fd", "1", "--keyring"])
            .arg(&keyring_path)
            .arg("--")
            .arg(&sig_path)
            .arg(&data_path)
            .output()
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::CommandFailed,
                    format!("Failed executing gpgv (OpenPGP verifier required): {e}"),
                )
            })?;

        let status_stdout = String::from_utf8_lossy(&out.stdout);
        parse_gpgv_status(out.status.code(), &status_stdout, pinned_fingerprints)
    }
}

#[cfg(any(windows, test))]
fn checked_verifier(folder: &Path) -> Result<std::path::PathBuf, VelruError> {
    for line in include_str!("../verifier.sha256").lines() {
        let (hash, name) = line.split_once("  ").expect("embedded verifier pin");
        let path = folder.join(name);
        if path.is_symlink() || !path.is_file() {
            return Err(VelruError::new(
                ErrorCode::CommandFailed,
                format!("Missing verifier file {name}. Extract the entire Windows ZIP."),
            ));
        }
        verify_file_sha256(&path, hash).map_err(|_| {
            VelruError::new(
                ErrorCode::SignatureInvalid,
                format!("Verifier integrity failure for {name}. Download a fresh Velru ZIP."),
            )
        })?;
    }
    Ok(folder.join("gpgv.exe"))
}

#[test]
fn missing_verifier_fails_closed() {
    assert_eq!(
        checked_verifier(Path::new("missing-verifier-directory"))
            .unwrap_err()
            .code,
        ErrorCode::CommandFailed
    );
}

/// Optional embedded production release trust bundle provisioned by P11-01 key ceremony.
#[derive(Debug, Clone)]
pub struct ReleaseTrustBundle {
    pub keyring_bytes: &'static [u8],
    pub pinned_fingerprints: Vec<String>,
}

/// Returns the embedded production release trust bundle if provisioned at build time (`P11-01`).
pub fn embedded_release_trust_bundle() -> Option<ReleaseTrustBundle> {
    checked_release_trust_bundle().ok().flatten()
}

pub fn checked_release_trust_bundle() -> Result<Option<ReleaseTrustBundle>, VelruError> {
    let Some((root, keyring_bytes)) = velru_core::catalogue::signed::embedded_trust(&GpgvVerifier)?
    else {
        return Ok(None);
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| VelruError::new(ErrorCode::Io, "Check your system clock"))?
        .as_secs();
    velru_core::catalogue::check_metadata_window(
        root.published_at_unix,
        root.expires_at_unix,
        now,
        "release signing root",
    )?;
    Ok(Some(ReleaseTrustBundle {
        keyring_bytes,
        pinned_fingerprints: root.catalogue_key_fingerprints,
    }))
}

/// Fetch and cryptographically verify a versioned HTTPS release manifest and detached `.sig` (`P10-02`).
pub fn fetch_and_verify_signed_release_manifest(
    manifest_url: &str,
    sig_url: &str,
    keyring_bytes: &[u8],
    pinned_fingerprints: &[&str],
    expected_version: &str,
    verifier: &dyn SignatureVerifierPort,
) -> Result<ReleaseArtifactSpec, VelruError> {
    validate_url(manifest_url.trim(), &UrlPolicy::StrictPublicHttps)?;
    validate_url(sig_url.trim(), &UrlPolicy::StrictPublicHttps)?;
    if manifest_url.contains("/releases/latest/") || sig_url.contains("/releases/latest/") {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Refusing mutable `/releases/latest/` manifest or signature URL",
        ));
    }
    if keyring_bytes.is_empty() || pinned_fingerprints.is_empty() {
        return Err(VelruError::new(
            ErrorCode::SignatureInvalid,
            "Release manifest verification requires a non-empty keyring and pinned fingerprint",
        ));
    }
    let manifest_bytes = fetch_bounded_https(
        manifest_url,
        MAX_MANIFEST_BYTES,
        "versioned release manifest",
    )?;
    let sig_bytes = fetch_bounded_https(sig_url, MAX_MANIFEST_BYTES, "release manifest signature")?;
    parse_and_verify_signed_release_manifest(
        &manifest_bytes,
        &sig_bytes,
        keyring_bytes,
        pinned_fingerprints,
        expected_version,
        verifier,
    )
}

pub const GITHUB_RELEASES_API_URL: &str =
    "https://api.github.com/repos/loftyabhi/velru/releases?per_page=10";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedReleaseBundle {
    pub manifest: ReleaseArtifactSpec,
    pub sums: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlasherUpdateStatus {
    pub current_version: String,
    pub latest_version: String,
    pub flasher_update_available: bool,
    pub iso_update_available: bool,
    pub iso_url: String,
    pub iso_sha256: String,
    pub package_name: Option<String>,
    pub package_url: Option<String>,
    pub package_sha256: Option<String>,
}

fn fetch_bounded_https(url: &str, max_bytes: u64, label: &str) -> Result<Vec<u8>, VelruError> {
    validate_url(url.trim(), &UrlPolicy::StrictPublicHttps)?;
    let agent = format!("velru-flasher/{VELRU_VERSION}");
    let resp = ureq::get(url.trim())
        .set("User-Agent", &agent)
        .call()
        .map_err(|e| {
            VelruError::new(
                ErrorCode::NetworkOffline,
                format!("Failed fetching {label}: {e}"),
            )
        })?;
    let mut raw = Vec::new();
    resp.into_reader()
        .take(max_bytes + 1)
        .read_to_end(&mut raw)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("{label} read failed: {e}")))?;
    if raw.len() as u64 > max_bytes {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Fetched {label} exceeds size limit"),
        ));
    }
    Ok(raw)
}

/// Select the highest canonical `vX.Y.Z` non-draft, non-prerelease version from GitHub Releases JSON.
pub fn select_latest_stable_release_version(releases_json: &[u8]) -> Result<String, VelruError> {
    #[derive(Deserialize)]
    struct GhRelease {
        tag_name: String,
        #[serde(default)]
        draft: bool,
        #[serde(default)]
        prerelease: bool,
    }
    let releases: Vec<GhRelease> = serde_json::from_slice(releases_json).map_err(|e| {
        VelruError::new(
            ErrorCode::Io,
            format!("Invalid GitHub releases metadata: {e}"),
        )
    })?;
    releases
        .into_iter()
        .filter(|r| !r.draft && !r.prerelease)
        .filter_map(|r| {
            let ver = r.tag_name.trim().strip_prefix('v')?.to_string();
            let parsed = numeric_version(&ver).ok()?;
            Some((parsed, ver))
        })
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, ver)| ver)
        .ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "No signed stable release found on GitHub Releases",
            )
        })
}

/// Parse GNU `SHA256SUMS` lines (`<64-hex>  <filename>`) strictly without unsafe paths.
pub fn parse_signed_sha256sums(sums_bytes: &[u8]) -> Result<BTreeMap<String, String>, VelruError> {
    let text = std::str::from_utf8(sums_bytes).map_err(|_| {
        VelruError::new(ErrorCode::SignatureInvalid, "SHA256SUMS is not valid UTF-8")
    })?;
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((digest, name)) = trimmed.split_once("  ") else {
            return Err(VelruError::new(
                ErrorCode::SignatureInvalid,
                "Malformed SHA256SUMS entry",
            ));
        };
        let lower = digest.trim().to_ascii_lowercase();
        let name = name.trim();
        if !is_valid_sha256_hex(&lower)
            || name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name.contains("..")
        {
            return Err(VelruError::new(
                ErrorCode::SignatureInvalid,
                "Invalid SHA256SUMS digest or filename",
            ));
        }
        out.insert(name.to_string(), lower);
    }
    if out.is_empty() {
        return Err(VelruError::new(
            ErrorCode::SignatureInvalid,
            "SHA256SUMS contains no artifacts",
        ));
    }
    Ok(out)
}

/// Determine the expected signed release package asset name for the running Flasher binary.
pub fn expected_flasher_package_name(
    version: &str,
    sums: &BTreeMap<String, String>,
) -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        let zip = format!("velru-flasher-{version}-windows-x86_64.zip");
        return sums.contains_key(&zip).then_some(zip);
    }
    #[cfg(not(target_os = "windows"))]
    {
        if std::env::var_os("APPIMAGE").is_some() {
            let appimage = format!("velru-flasher-{version}-x86_64.AppImage");
            if sums.contains_key(&appimage) {
                return Some(appimage);
            }
        }
        let installed_deb = std::env::current_exe()
            .ok()
            .is_some_and(|p| p == Path::new("/usr/bin/velru-flasher"));
        let candidates = if installed_deb {
            [
                format!("velru-flasher_{version}_amd64.deb"),
                format!("velru-flasher-{version}-x86_64-AppDir.tar.gz"),
                format!("velru-linux-x86_64-{version}.tar.gz"),
            ]
        } else {
            [
                format!("velru-flasher-{version}-x86_64-AppDir.tar.gz"),
                format!("velru-flasher-{version}-x86_64.AppImage"),
                format!("velru-linux-x86_64-{version}.tar.gz"),
            ]
        };
        candidates.into_iter().find(|name| sums.contains_key(name))
    }
}

/// Resolve and OpenPGP-verify the latest signed GitHub Release (`velru-release-manifest.json` + `SHA256SUMS`).
pub fn fetch_latest_signed_release(
    verifier: &dyn SignatureVerifierPort,
) -> Result<SignedReleaseBundle, VelruError> {
    let trust = checked_release_trust_bundle()?.ok_or_else(|| {
        VelruError::new(
            ErrorCode::SignatureInvalid,
            "Release trust unavailable. Check gpgv and embedded signing keys.",
        )
    })?;
    let pins: Vec<_> = trust
        .pinned_fingerprints
        .iter()
        .map(String::as_str)
        .collect();
    let releases_raw = fetch_bounded_https(
        GITHUB_RELEASES_API_URL,
        MAX_MANIFEST_BYTES * 2,
        "GitHub releases list",
    )?;
    let version = select_latest_stable_release_version(&releases_raw)?;
    let manifest = fetch_and_verify_signed_release_manifest(
        &versioned_manifest_url(&version),
        &versioned_manifest_sig_url(&version),
        trust.keyring_bytes,
        &pins,
        &version,
        verifier,
    )?;
    let sums_url =
        format!("https://github.com/loftyabhi/velru/releases/download/v{version}/SHA256SUMS");
    let sums_sig_url = format!("{sums_url}.sig");
    let sums_bytes = fetch_bounded_https(&sums_url, MAX_MANIFEST_BYTES, "signed SHA256SUMS")?;
    let sums_sig = fetch_bounded_https(&sums_sig_url, MAX_MANIFEST_BYTES, "SHA256SUMS signature")?;
    verifier.verify_detached(&sums_bytes, &sums_sig, trust.keyring_bytes, &pins)?;
    let sums = parse_signed_sha256sums(&sums_bytes)?;
    if sums.get(&manifest.artifact_name) != Some(&manifest.iso_sha256) {
        return Err(VelruError::new(
            ErrorCode::SignatureInvalid,
            "Signed SHA256SUMS does not match manifest ISO digest",
        ));
    }
    Ok(SignedReleaseBundle { manifest, sums })
}

/// Inspect latest signed release against running Flasher version and local cached ISO digest.
pub fn check_for_updates(
    cache_dir: &Path,
    verifier: &dyn SignatureVerifierPort,
) -> Result<FlasherUpdateStatus, VelruError> {
    let bundle = fetch_latest_signed_release(verifier)?;
    let latest = &bundle.manifest.version;
    let flasher_update_available = numeric_version(latest)? > numeric_version(VELRU_VERSION)?;
    let cached_iso = cache_dir.join(format!("velru-launcher-{}.iso", bundle.manifest.iso_sha256));
    let iso_update_available =
        verify_file_sha256(&cached_iso, &bundle.manifest.iso_sha256).is_err();
    let package_name = expected_flasher_package_name(latest, &bundle.sums);
    let package_sha256 = package_name
        .as_ref()
        .and_then(|name| bundle.sums.get(name).cloned());
    let package_url = package_name.as_ref().map(|name| {
        format!("https://github.com/loftyabhi/velru/releases/download/v{latest}/{name}")
    });
    Ok(FlasherUpdateStatus {
        current_version: VELRU_VERSION.to_string(),
        latest_version: latest.clone(),
        flasher_update_available,
        iso_update_available,
        iso_url: bundle.manifest.iso_url,
        iso_sha256: bundle.manifest.iso_sha256,
        package_name,
        package_url,
        package_sha256,
    })
}

/// Return true if a mountpoint represents an OS, boot, live-medium, or swap mount that must never be formatted.
pub fn is_system_mountpoint(mp: &str) -> bool {
    let t = mp.trim();
    if t.is_empty() {
        return false;
    }
    if t.eq_ignore_ascii_case("[SWAP]")
        || t.eq_ignore_ascii_case("C:")
        || t.eq_ignore_ascii_case("C:\\")
        || t.eq_ignore_ascii_case("C:/")
    {
        return true;
    }
    const SYSTEM_PREFIXES: &[&str] = &[
        "/boot",
        "/efi",
        "/home",
        "/usr",
        "/var",
        "/etc",
        "/opt",
        "/srv",
        "/root",
        "/tmp",
        "/cdrom",
        "/run/live",
        "/usr/lib/live",
        "/lib/live",
    ];
    t == "/"
        || SYSTEM_PREFIXES
            .iter()
            .any(|p| t == *p || t.starts_with(&format!("{p}/")))
}

fn collect_node_mounts(node: &serde_json::Value, out: &mut Vec<String>) {
    let mut push_unique = |s: &str| {
        let trimmed = s.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_string());
        }
    };
    if let Some(mps) = node.get("mountpoints").and_then(|v| v.as_array()) {
        for mp in mps {
            if let Some(s) = mp.as_str() {
                push_unique(s);
            }
        }
    }
    if let Some(mp) = node.get("mountpoint").and_then(|v| v.as_str()) {
        push_unique(mp);
    }
    if let Some(children) = node.get("children").and_then(|v| v.as_array()) {
        for child in children {
            collect_node_mounts(child, out);
        }
    }
}

/// Parse `lsblk -J` JSON output (tree with `children` and/or flat entries with `pkname`) into [`UsbDrive`] records.
pub fn parse_lsblk_drives(raw: &[u8]) -> Result<Vec<UsbDrive>, VelruError> {
    let val: serde_json::Value = serde_json::from_slice(raw)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Invalid lsblk JSON output: {e}")))?;
    let Some(arr) = val.get("blockdevices").and_then(|v| v.as_array()) else {
        return Ok(Vec::new());
    };

    // Collect flat fallback mounts keyed by `pkname` in case `lsblk` omitted tree nesting.
    let mut flat_child_mounts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for dev in arr {
        let dtype = dev.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if dtype == "disk" {
            continue;
        }
        if let Some(pk) = dev
            .get("pkname")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let entry = flat_child_mounts.entry(pk.to_string()).or_default();
            collect_node_mounts(dev, entry);
        }
    }

    let mut out = Vec::new();
    for dev in arr {
        let dtype = dev.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if dtype != "disk" {
            continue;
        }
        let path = dev
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let kname = dev
            .get("kname")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let name = dev
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let removable = dev
            .get("rm")
            .and_then(|v| v.as_bool().or_else(|| v.as_u64().map(|n| n != 0)))
            .unwrap_or(false);
        let transport = dev
            .get("tran")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let size_bytes = dev
            .get("size")
            .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
            .unwrap_or(0);
        let vendor = dev
            .get("vendor")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let model = dev
            .get("model")
            .and_then(|v| v.as_str())
            .unwrap_or("USB Drive")
            .trim()
            .to_string();

        let mut mountpoints = Vec::new();
        collect_node_mounts(dev, &mut mountpoints);

        let short_kname = kname.rsplit('/').next().unwrap_or(kname.as_str());
        let short_name = name.rsplit('/').next().unwrap_or(name.as_str());
        for key in [
            kname.as_str(),
            short_kname,
            name.as_str(),
            short_name,
            path.as_str(),
        ] {
            if key.is_empty() {
                continue;
            }
            if let Some(extra) = flat_child_mounts.get(key) {
                for mp in extra {
                    if !mountpoints.iter().any(|m| m == mp) {
                        mountpoints.push(mp.clone());
                    }
                }
            }
        }

        let has_system_mount = mountpoints.iter().any(|m| is_system_mountpoint(m));
        out.push(UsbDrive {
            device_path: path,
            media_id: String::new(),
            kname,
            vendor,
            model,
            size_bytes,
            transport,
            removable,
            has_system_mount,
            mountpoints,
        });
    }
    Ok(out)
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
    if drive.has_system_mount || drive.mountpoints.iter().any(|m| is_system_mountpoint(m)) {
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

/// Re-verify USB target identity immediately before privileged disk mutation (`P10-01`).
///
/// Rejects disconnect/missing device, ambiguous matches, swapped capacity/vendor/model,
/// newly appeared system mounts, or non-USB devices.
pub fn verify_stable_target(
    expected: &UsbDrive,
    live_scan: &[UsbDrive],
) -> Result<UsbDrive, VelruError> {
    is_safe_usb_target(expected)?;
    let matches: Vec<&UsbDrive> = live_scan
        .iter()
        .filter(|d| d.device_path == expected.device_path && d.kname == expected.kname)
        .collect();
    if matches.is_empty() {
        return Err(VelruError::new(
            ErrorCode::UsbIdentityMissing,
            format!(
                "Target drive {} disappeared before provisioning",
                expected.device_path
            ),
        ));
    }
    if matches.len() > 1
        || (!expected.media_id.is_empty()
            && live_scan
                .iter()
                .filter(|d| d.media_id == expected.media_id)
                .count()
                > 1)
    {
        return Err(VelruError::new(
            ErrorCode::UsbIdentityAmbiguous,
            format!(
                "Ambiguous duplicate target drives matched {}",
                expected.device_path
            ),
        ));
    }
    let current = matches[0];
    is_safe_usb_target(current)?;
    if current.media_id != expected.media_id
        || current.size_bytes != expected.size_bytes
        || current.vendor != expected.vendor
        || current.model != expected.model
    {
        return Err(VelruError::new(
            ErrorCode::UsbRemoved,
            format!(
                "Target drive {} hardware identity changed before write",
                expected.device_path
            ),
        ));
    }
    Ok(current.clone())
}

/// Re-verify both the Ventoy archive digest and launcher ISO digest at the privilege boundary (`P10-01`).
pub fn validate_ventoy_and_iso_artifacts(
    ventoy_archive: &Path,
    expected_ventoy_sha: &str,
    iso_path: &Path,
    expected_iso_sha: &str,
) -> Result<(), VelruError> {
    verify_file_sha256(ventoy_archive, expected_ventoy_sha)?;
    verify_file_sha256(iso_path, expected_iso_sha)?;
    Ok(())
}

/// Create and return a user-private cache directory instead of shared `/tmp` (`P10-01`).
pub fn user_private_cache_dir() -> Result<std::path::PathBuf, VelruError> {
    #[cfg(unix)]
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".cache")))
        .unwrap_or_else(std::env::temp_dir);
    #[cfg(windows)]
    let base = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    #[cfg(not(any(unix, windows)))]
    let base = std::env::temp_dir();

    let dir = base.join("velru-flasher");
    fs::create_dir_all(&dir).map_err(|e| {
        VelruError::new(
            ErrorCode::Io,
            format!("Failed creating cache directory {}: {e}", dir.display()),
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            VelruError::new(
                ErrorCode::Io,
                format!("Failed securing cache directory {}: {e}", dir.display()),
            )
        })?;
    }
    Ok(dir)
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
    progress: impl Fn(u64, u64),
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

    let length = resp
        .header("Content-Length")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(max_bytes);
    let mut reader = resp.into_reader().take(max_bytes.saturating_add(1));
    let mut out = OpenOptions::new()
        .create_new(true)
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
        if total == 0 || total / 1048576 != (total + n as u64) / 1048576 {
            progress(total + n as u64, length);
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

fn write_atomic_file_with_sync(path: &Path, bytes: &[u8]) -> Result<(), VelruError> {
    let parent = path.parent().ok_or_else(|| {
        VelruError::new(
            ErrorCode::Io,
            format!("Missing parent directory for {}", path.display()),
        )
    })?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| VelruError::new(ErrorCode::Io, "Invalid destination file name"))?;
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(VelruError::new(
            ErrorCode::Io,
            format!("Failed writing temp {}: {e}", tmp_path.display()),
        ));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(VelruError::new(
            ErrorCode::Io,
            format!("Atomic rename to {} failed: {e}", path.display()),
        ));
    }
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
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
    write_managed_usb_payload_with_telemetry(
        usb_root,
        iso_source,
        expected_iso_sha256,
        ventoy_json,
        marker_id,
        expected_part_uuid,
        false,
    )
}

/// Same as [`write_managed_usb_payload`], also writing the user's one-time `/state/telemetry.json` consent choice (`P17`).
pub fn write_managed_usb_payload_with_telemetry(
    usb_root: &Path,
    iso_source: &Path,
    expected_iso_sha256: &str,
    ventoy_json: &[u8],
    marker_id: &str,
    expected_part_uuid: Option<&str>,
    telemetry_enabled: bool,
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
    OpenOptions::new()
        .write(true)
        .open(&target_iso)
        .and_then(|f| f.sync_all())
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Launcher flush failed: {e}")))?;

    // Install assets before referencing them. Never replace a third-party theme.
    if ventoy_json == EMBEDDED_VENTOY_JSON {
        let theme = ventoy_dir.join("velru");
        fs::create_dir_all(&theme)
            .map_err(|e| VelruError::new(ErrorCode::Io, format!("Boot theme directory: {e}")))?;
        for (name, bytes) in [
            (
                "theme.txt",
                include_bytes!("../../../live/branding/menu/theme.txt").as_slice(),
            ),
            (
                "boot.png",
                include_bytes!("../../../live/branding/menu/boot.png").as_slice(),
            ),
            (
                "pick_c.png",
                include_bytes!("../../../live/branding/menu/pick_c.png").as_slice(),
            ),
        ] {
            write_atomic_file_with_sync(&theme.join(name), bytes)?;
        }
    }
    let target_vjson = ventoy_dir.join("ventoy.json");
    write_atomic_file_with_sync(&target_vjson, ventoy_json)?;

    let marker = UsbIdentityMarker {
        schema_version: 1,
        marker_id: marker_id.to_string(),
        expected_part_uuid: expected_part_uuid.map(ToString::to_string),
    };
    let marker_bytes = serde_json::to_vec_pretty(&marker)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Failed encoding USB marker: {e}")))?;
    write_atomic_file_with_sync(&state_dir.join("usb-identity.json"), &marker_bytes)?;

    let pref = TelemetryPreference {
        schema_version: 1,
        enabled: telemetry_enabled,
        updated_at_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    };
    let pref_bytes = serde_json::to_vec_pretty(&pref).map_err(|e| {
        VelruError::new(
            ErrorCode::Io,
            format!("Failed encoding telemetry pref: {e}"),
        )
    })?;
    let pref_path = usb_root.join(TELEMETRY_PREF_REL);
    write_atomic_file_with_sync(&pref_path, &pref_bytes)?;

    // Mandatory post-write readback verification (launcher ISO SHA-256 + telemetry pref readback)
    verify_file_sha256(&target_iso, &normalized_sha)?;
    let pref_readback = fs::read(&pref_path).map_err(|e| {
        VelruError::new(
            ErrorCode::Io,
            format!("Failed reading back telemetry pref: {e}"),
        )
    })?;
    let decoded_pref: TelemetryPreference =
        serde_json::from_slice(&pref_readback).map_err(|e| {
            VelruError::new(
                ErrorCode::Io,
                format!("Corrupt telemetry preference after readback: {e}"),
            )
        })?;
    if decoded_pref.schema_version != 1 || decoded_pref.enabled != telemetry_enabled {
        return Err(VelruError::new(
            ErrorCode::Io,
            "Telemetry preference readback mismatch",
        ));
    }
    Ok(())
}

/// Returns the documented Windows `Ventoy2Disk.exe` CLI arguments (`VTOYCLI /I /PhyDrive:<N> /GPT`).
///
/// Secure Boot support is enabled by default in Ventoy CLI (`/NOSB` disables it; `/SECB` is invalid).
pub fn windows_ventoy_cli_args(disk_num: u64) -> Vec<String> {
    vec![
        "VTOYCLI".to_string(),
        "/I".to_string(),
        format!("/PhyDrive:{disk_num}"),
        "/GPT".to_string(),
    ]
}

/// Validate `Ventoy2Disk.exe VTOYCLI` completion marker (`cli_done.txt` must contain `"0"`).
pub fn validate_ventoy_cli_done(done_contents: &str) -> Result<(), VelruError> {
    match done_contents.trim() {
        "0" => Ok(()),
        other => Err(VelruError::new(
            ErrorCode::CommandFailed,
            format!("Ventoy2Disk.exe did not report completion success (cli_done.txt={other:?})"),
        )),
    }
}

/// Build an elevated PowerShell script that revalidates USB hardware identity inside UAC before running `Ventoy2Disk.exe`.
pub fn build_windows_elevated_ps_script(
    archive: &Path,
    expected_drive: &UsbDrive,
    disk_num: u64,
) -> String {
    let archive_esc = archive.to_string_lossy().replace('\'', "''");
    let media_esc = expected_drive.media_id.replace('\'', "''");
    let model_esc = expected_drive.model.trim().replace('\'', "''");
    let args_ps = windows_ventoy_cli_args(disk_num)
        .into_iter()
        .map(|a| format!("'{a}'"))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"$ErrorActionPreference = 'Stop'
$work = Join-Path $env:ProgramFiles ('Velru-' + [Guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $work -ErrorAction Stop | Out-Null
try {{
$zip = Join-Path $work 'ventoy.zip'
Copy-Item -LiteralPath '{archive_esc}' -Destination $zip
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne '{VENTOY_WINDOWS_SHA256}') {{exit 41}}
Expand-Archive -LiteralPath $zip -DestinationPath $work
$dir = Join-Path $work 'ventoy-{VENTOY_VERSION}'
$exe = Join-Path $dir 'Ventoy2Disk.exe'
$physical = Get-CimInstance Win32_DiskDrive -Filter 'Index = {disk_num}'
if ($null -eq $physical -or $physical.Capabilities -notcontains 7) {{exit 42}}
$d = Get-Disk -Number {disk_num}
if (!$d.UniqueId -or $d.UniqueId.Trim() -ne '{media_esc}') {{exit 42}}
if ($null -eq $d -or $d.BusType -ne 'USB' -or $d.IsSystem -or $d.IsBoot -or $d.Size -ne {size}) {{ exit 42 }}
$model = if ($null -eq $d.FriendlyName) {{ '' }} else {{ $d.FriendlyName.Trim() }}
if ($model -ne '{model_esc}') {{ exit 42 }}
$parts = @(Get-Partition -DiskNumber {disk_num} -ErrorAction Stop)
foreach ($pt in $parts) {{
    if ($pt.IsSystem -or $pt.IsBoot -or $pt.DriveLetter -eq 'C') {{ exit 43 }}
}}
Set-Location -LiteralPath $dir
Remove-Item -LiteralPath 'cli_done.txt','cli_log.txt' -Force -ErrorAction SilentlyContinue
$p = Start-Process -FilePath $exe -ArgumentList @({args_ps}) -WorkingDirectory $dir -PassThru -Wait
$rc = $p.ExitCode
if ($rc -ne 0) {{ exit $rc }}
if (-not (Test-Path -LiteralPath 'cli_done.txt')) {{ exit 44 }}
$done = (Get-Content -LiteralPath 'cli_done.txt' -Raw).Trim()
if ($done -ne '0') {{ exit 45 }}
}} finally {{
    Set-Location -LiteralPath $env:ProgramFiles
    Remove-Item -LiteralPath $work -Recurse -Force
}}
exit 0
"#,
        size = expected_drive.size_bytes
    )
}

/// Flasher GUI state separated for deterministic unit testing of safety resets.
#[derive(Debug, Clone)]
pub struct FlashUiState {
    pub drives: Vec<UsbDrive>,
    pub selected_device: String,
    pub iso_path: String,
    pub iso_sha256: String,
    pub confirm_erase: bool,
    pub telemetry_opt_in: bool,
    pub busy: bool,
    pub dark_mode: bool,
    pub status_title: String,
    pub status_detail: String,
    pub status_tone: String,
    pub progress: i32,
    pub update_available: bool,
    pub update_banner: String,
    pub cached_update: Option<FlasherUpdateStatus>,
}

impl FlashUiState {
    pub fn new(drives: Vec<UsbDrive>) -> Self {
        let selected_device = drives
            .first()
            .map(|d| d.device_path.clone())
            .unwrap_or_default();
        Self {
            drives,
            selected_device,
            iso_path: String::new(),
            iso_sha256: String::new(),
            confirm_erase: false,
            telemetry_opt_in: false,
            busy: false,
            dark_mode: false,
            status_title: "Ready to provision".to_string(),
            status_detail: "Select a removable USB drive and verify launcher ISO checksum."
                .to_string(),
            status_tone: "info".to_string(),
            progress: 0,
            update_available: false,
            update_banner: String::new(),
            cached_update: None,
        }
    }

    pub fn select_local_iso(&mut self, path: String) {
        if self.iso_path != path {
            self.iso_path = path;
            self.iso_sha256.clear();
            self.confirm_erase = false;
            self.progress = 0;
            self.status_title = "Local launcher".into();
            self.status_detail = "Enter the expected SHA-256 from the download page.".into();
            self.status_tone = "info".into();
        }
    }

    pub fn finish_download(&mut self, result: Result<(std::path::PathBuf, String), VelruError>) {
        self.busy = false;
        self.confirm_erase = false;
        match result {
            Ok((path, sha)) => {
                self.iso_path = path.to_string_lossy().into_owned();
                self.iso_sha256 = sha;
                self.progress = 100;
                self.status_title = "Launcher verified and selected".into();
                self.status_detail = "Check the USB drive before confirming erasure.".into();
                self.status_tone = "good".into();
            }
            Err(error) => {
                self.progress = 0;
                self.status_title = "Launcher download failed".into();
                self.status_detail = error.message;
                self.status_tone = "bad".into();
            }
        }
    }

    /// Select a drive and always clear erase confirmation whenever the selected device changes.
    pub fn select_drive(&mut self, device_path: &str) {
        if self.selected_device != device_path {
            self.selected_device = device_path.to_string();
            self.confirm_erase = false;
        }
    }

    /// Update discovered drives and clear erase confirmation if the selected drive disappeared or changed identity.
    pub fn apply_refreshed_drives(&mut self, new_drives: Vec<UsbDrive>) {
        let prev_selected = self
            .drives
            .iter()
            .find(|d| d.device_path == self.selected_device)
            .cloned();
        self.drives = new_drives;

        let matching_current = self
            .drives
            .iter()
            .find(|d| d.device_path == self.selected_device);

        let identity_unchanged = match (prev_selected, matching_current) {
            (Some(prev), Some(curr)) => {
                prev.kname == curr.kname
                    && prev.media_id == curr.media_id
                    && prev.vendor == curr.vendor
                    && prev.model == curr.model
                    && prev.size_bytes == curr.size_bytes
            }
            _ => false,
        };

        if matching_current.is_none() {
            self.selected_device = self
                .drives
                .first()
                .map(|x| x.device_path.clone())
                .unwrap_or_default();
        }
        if !identity_unchanged {
            self.confirm_erase = false;
        }
    }
}

/// Queue and flush Flasher benchmark or sanitized error telemetry cleanly via user-private cache (`P17`).
pub fn record_and_flush_flasher_telemetry(
    enabled: bool,
    milestone_key: &str,
    event: TelemetryEventV2,
) {
    if !enabled {
        return;
    }
    let Ok(cache) = user_private_cache_dir() else {
        return;
    };
    let queue_path = cache.join("telemetry-queue.json");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut queue = fs::read(&queue_path)
        .ok()
        .and_then(|b| serde_json::from_slice::<TelemetryQueue>(&b).ok())
        .filter(|q| q.schema_version == 1)
        .unwrap_or_default();
    queue.enqueue(milestone_key, event, now);

    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(5))
        .build();
    let ids: Vec<String> = queue
        .pending
        .iter()
        .take(4)
        .map(|q| q.event.event_id.clone())
        .collect();
    for id in ids {
        let Some(item) = queue.pending.iter().find(|q| q.event.event_id == id) else {
            continue;
        };
        if velru_core::telemetry::validate_telemetry_event_v2(&item.event).is_err() {
            queue.mark_acked(&id);
            continue;
        }
        let Ok(body) = serde_json::to_vec(&item.event) else {
            queue.mark_acked(&id);
            continue;
        };
        match agent
            .post(TELEMETRY_V2_URL)
            .set("Content-Type", "application/json")
            .set("User-Agent", "VelruFlasher")
            .send_bytes(&body)
        {
            Ok(resp) if matches!(resp.status(), 200 | 204) => queue.mark_acked(&id),
            Err(ureq::Error::Status(400 | 409 | 413 | 415, _)) => {
                queue.mark_acked(&id);
            }
            _ => queue.record_retry_failure(&id),
        }
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(&queue) {
        let _ = fs::write(queue_path, bytes);
    }
}

/// Construct a Flasher `flash` or `error` [`TelemetryEventV2`] cleanly.
pub fn build_flasher_telemetry_event(
    hw: TelemetryHardwareSummary,
    cache_hit: bool,
    durations: TelemetryDurations,
    error: Option<(String, &VelruError)>,
) -> (String, TelemetryEventV2) {
    let event_id = generate_event_id();
    let (kind, milestone, detail) = match error {
        None => (
            "flash".to_string(),
            format!(
                "flash:{}:{}:{}",
                hw.usb_size_bucket, hw.usb_bus_speed, event_id
            ),
            None,
        ),
        Some((stage, err)) => {
            let clean_stage = sanitize_telemetry_text(&stage, 24);
            let sig = err.code.user_summary().to_string();
            (
                "error".to_string(),
                format!("error:flasher:{clean_stage}:{}", err.code.label()),
                Some(TelemetryErrorDetail {
                    stage: clean_stage,
                    code: err.code.label().to_string(),
                    subcode: None,
                    signature: sig,
                }),
            )
        }
    };
    (
        milestone,
        TelemetryEventV2 {
            v: 2,
            event_id,
            kind,
            source: "flasher".to_string(),
            app_version: VELRU_VERSION.to_string(),
            boot_mode: None,
            release_id: None,
            mirror_host: None,
            cache_hit: Some(cache_hit),
            durations_ms: Some(durations),
            error: detail,
            hw,
        },
    )
}
