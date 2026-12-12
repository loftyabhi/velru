//! Read-only recovery inventory on a verified USB mount (`P2-05`, §8.2).
//!
//! Never executes `fsck`, never modifies files, and bounds directory traversal & JSON reads.

use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use velru_core::error::{ErrorCode, VelruError};
use velru_core::model::{RecoveryEntry, RecoveryStatusKind, VerifiedUsbSession};
use velru_core::ports::{RecoveryScanSnapshot, RecoveryStore};

const MAX_DIR_ENTRIES: usize = 512;
const MAX_STATE_JSON_BYTES: usize = 64 * 1024;

/// Production read-only scanner over `/run/velru/data`.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxRecoveryScanner;

fn safe_file_len(path: &Path, expected_fs_dev: u64) -> Option<u64> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.dev() != expected_fs_dev {
        return None;
    }
    Some(meta.len())
}

fn read_bounded_json_value(path: &Path, expected_fs_dev: u64) -> Result<serde_json::Value, ()> {
    let meta = fs::symlink_metadata(path).map_err(|_| ())?;
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.dev() != expected_fs_dev
        || meta.len() > MAX_STATE_JSON_BYTES as u64
    {
        return Err(());
    }
    let file = fs::File::open(path).map_err(|_| ())?;
    let mut buf = Vec::new();
    file.take((MAX_STATE_JSON_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| ())?;
    if buf.len() > MAX_STATE_JSON_BYTES {
        return Err(());
    }
    serde_json::from_slice(&buf).map_err(|_| ())
}

impl RecoveryStore for LinuxRecoveryScanner {
    fn scan_recovery(
        &self,
        session: &VerifiedUsbSession,
    ) -> Result<RecoveryScanSnapshot, VelruError> {
        let root = session.mountpoint().ok_or_else(|| {
            VelruError::new(
                ErrorCode::MountMismatch,
                "Cannot scan recovery without an active verified USB mountpoint",
            )
        })?;
        let root_meta = fs::symlink_metadata(root).map_err(|e| {
            VelruError::new(
                ErrorCode::MountMismatch,
                format!("Failed inspecting USB mount root {}: {e}", root.display()),
            )
        })?;
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return Err(VelruError::new(
                ErrorCode::MountMismatch,
                "USB mount root is not a real directory",
            ));
        }
        let fs_dev = root_meta.dev();

        let mut entries = Vec::new();
        let launcher_path = root.join("bootable/velru-launcher.iso");
        let launcher_iso_bytes = safe_file_len(&launcher_path, fs_dev);
        let launcher_iso_present = launcher_iso_bytes.is_some();
        if let Some(size) = launcher_iso_bytes {
            entries.push(RecoveryEntry {
                kind: RecoveryStatusKind::CleanLauncher,
                relative_path: "bootable/velru-launcher.iso".to_string(),
                size_bytes: size,
                note: "Baseline launcher ISO present".to_string(),
            });
        } else {
            entries.push(RecoveryEntry {
                kind: RecoveryStatusKind::MissingLauncherIso,
                relative_path: "bootable/velru-launcher.iso".to_string(),
                size_bytes: 0,
                note: "Baseline launcher ISO not found at bootable/velru-launcher.iso".to_string(),
            });
        }

        let baseline_backup_present =
            safe_file_len(&root.join("state/recovery/ventoy.last-good.json"), fs_dev).is_some();

        // Scan /downloads/*.part without trusting or deleting orphaned state.
        let downloads_dir = root.join("downloads");
        if let Ok(dm) = fs::symlink_metadata(&downloads_dir) {
            if !dm.file_type().is_symlink() && dm.is_dir() && dm.dev() == fs_dev {
                if let Ok(rd) = fs::read_dir(&downloads_dir) {
                    for entry in rd.take(MAX_DIR_ENTRIES).flatten() {
                        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                            continue;
                        };
                        if meta.file_type().is_symlink() || !meta.is_file() || meta.dev() != fs_dev
                        {
                            continue;
                        }
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if !name.ends_with(".part") {
                            continue;
                        }
                        let stem = name.trim_end_matches(".part");
                        let job_path = root.join("state/jobs").join(format!("{stem}.json"));
                        let (kind, note) = if safe_file_len(&job_path, fs_dev).is_some() {
                            match read_bounded_json_value(&job_path, fs_dev) {
                                Ok(val) if val.get("release_id").is_some() => (
                                    RecoveryStatusKind::ResumablePartial,
                                    "Partial file paired with valid job metadata".to_string(),
                                ),
                                _ => (
                                    RecoveryStatusKind::InvalidPartialMetadata,
                                    "Job metadata malformed or unreadable".to_string(),
                                ),
                            }
                        } else {
                            (
                                RecoveryStatusKind::OrphanedDownload,
                                "Partial file without state/jobs metadata (e.g. interrupted write)"
                                    .to_string(),
                            )
                        };
                        entries.push(RecoveryEntry {
                            kind,
                            relative_path: format!("downloads/{name}"),
                            size_bytes: meta.len(),
                            note,
                        });
                    }
                }
            }
        }

        // Scan /quarantine/*.
        let quarantine_dir = root.join("quarantine");
        if let Ok(qm) = fs::symlink_metadata(&quarantine_dir) {
            if !qm.file_type().is_symlink() && qm.is_dir() && qm.dev() == fs_dev {
                if let Ok(rd) = fs::read_dir(&quarantine_dir) {
                    for entry in rd.take(MAX_DIR_ENTRIES).flatten() {
                        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                            continue;
                        };
                        if meta.file_type().is_symlink() || !meta.is_file() || meta.dev() != fs_dev
                        {
                            continue;
                        }
                        let name = entry.file_name().to_string_lossy().into_owned();
                        entries.push(RecoveryEntry {
                            kind: RecoveryStatusKind::QuarantinedArtifact,
                            relative_path: format!("quarantine/{name}"),
                            size_bytes: meta.len(),
                            note: "Quarantined artifact outside bootable root".to_string(),
                        });
                    }
                }
            }
        }

        // Scan /state/transactions/*.json.
        let tx_dir = root.join("state/transactions");
        if let Ok(tm) = fs::symlink_metadata(&tx_dir) {
            if !tm.file_type().is_symlink() && tm.is_dir() && tm.dev() == fs_dev {
                if let Ok(rd) = fs::read_dir(&tx_dir) {
                    for entry in rd.take(MAX_DIR_ENTRIES).flatten() {
                        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                            continue;
                        };
                        if meta.file_type().is_symlink() || !meta.is_file() || meta.dev() != fs_dev
                        {
                            continue;
                        }
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if !name.ends_with(".json") {
                            continue;
                        }
                        let incomplete = match read_bounded_json_value(&entry.path(), fs_dev) {
                            Ok(v) => v.get("state").and_then(|s| s.as_str()) != Some("committed"),
                            Err(()) => true,
                        };
                        if incomplete {
                            entries.push(RecoveryEntry {
                                kind: RecoveryStatusKind::PendingTransaction,
                                relative_path: format!("state/transactions/{name}"),
                                size_bytes: meta.len(),
                                note: "Unfinished or unreadable commit transaction intent"
                                    .to_string(),
                            });
                        }
                    }
                }
            }
        }

        Ok(RecoveryScanSnapshot {
            launcher_iso_present,
            launcher_iso_bytes,
            baseline_backup_present,
            entries,
        })
    }
}
