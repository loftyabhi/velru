//! Detached OpenPGP verification adapter using `gpgv` with a pinned dedicated keyring (`P3-04`).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use velru_core::error::{ErrorCode, VelruError};
use velru_core::ports::SignatureVerifierPort;
use velru_core::verification::{parse_gpgv_status, GpgvOutcome};

/// Isolated `gpgv` signature verifier (never touches default `~/.gnupg` or fetches remote keys).
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxGpgvVerifier;

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl LinuxGpgvVerifier {
    fn run_gpgv(
        &self,
        data: &[u8],
        signature: Option<&[u8]>,
        keyring_bytes: &[u8],
        pinned_fingerprints: &[&str],
    ) -> Result<GpgvOutcome, VelruError> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("velru-gpgv-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|e| {
            VelruError::new(
                ErrorCode::Io,
                format!("Failed creating gpgv sandbox dir: {e}"),
            )
        })?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            VelruError::new(
                ErrorCode::Io,
                format!("Failed hardening gpgv sandbox dir permissions: {e}"),
            )
        })?;
        let _guard = TempDirGuard(dir.clone());

        let keyring_path = dir.join("trusted.gpg");
        let data_path = dir.join("payload");
        fs::write(&keyring_path, keyring_bytes)
            .and_then(|_| fs::write(&data_path, data))
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::Io,
                    format!("Failed staging gpgv verification files: {e}"),
                )
            })?;

        let mut cmd = Command::new("gpgv");
        cmd.args(["--status-fd", "1", "--keyring"])
            .arg(&keyring_path);
        if let Some(sig) = signature {
            let sig_path = dir.join("payload.sig");
            fs::write(&sig_path, sig).map_err(|e| {
                VelruError::new(
                    ErrorCode::Io,
                    format!("Failed staging gpgv signature file: {e}"),
                )
            })?;
            cmd.arg("--").arg(&sig_path).arg(&data_path);
        } else {
            cmd.args(["--output", "/dev/null", "--"]).arg(&data_path);
        }

        let out = cmd.output().map_err(|e| {
            VelruError::new(
                ErrorCode::CommandFailed,
                format!("Failed executing gpgv: {e}"),
            )
        })?;

        let status_stdout = String::from_utf8_lossy(&out.stdout);
        parse_gpgv_status(out.status.code(), &status_stdout, pinned_fingerprints)
    }
}

impl SignatureVerifierPort for LinuxGpgvVerifier {
    fn verify_detached(
        &self,
        data: &[u8],
        signature: &[u8],
        keyring_bytes: &[u8],
        pinned_fingerprints: &[&str],
    ) -> Result<GpgvOutcome, VelruError> {
        self.run_gpgv(data, Some(signature), keyring_bytes, pinned_fingerprints)
    }

    fn verify_clearsigned(
        &self,
        clearsigned_data: &[u8],
        keyring_bytes: &[u8],
        pinned_fingerprints: &[&str],
    ) -> Result<GpgvOutcome, VelruError> {
        self.run_gpgv(clearsigned_data, None, keyring_bytes, pinned_fingerprints)
    }
}
