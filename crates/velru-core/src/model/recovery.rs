//! Safety preflight, status, doctor, and recovery report structures.

use serde::{Deserialize, Serialize};

use super::system::{Architecture, BootMode, FirmwareMode, MemoryInfo, SecureBootState};
use super::usb::UsbIdentity;
use crate::error::ErrorCode;

/// Severity level for internal disk safety and runtime preflight findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetySeverity {
    Block,
    Warn,
}

/// One concrete safety finding detected during system inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyFinding {
    pub severity: SafetySeverity,
    pub code: ErrorCode,
    pub summary: String,
    pub detail: String,
}

/// Result of internal storage safety policy evaluation (`S-01`, `S-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightReport {
    pub safe_to_operate: bool,
    pub active_swaps: usize,
    pub active_md_arrays: usize,
    pub unexpected_mounts: Vec<String>,
    pub findings: Vec<SafetyFinding>,
}

/// High-level `velru status` machine-readable report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    pub schema_version: u32,
    pub architecture: Architecture,
    pub firmware: FirmwareMode,
    pub secure_boot: SecureBootState,
    pub boot_mode: BootMode,
    pub memory: MemoryInfo,
    pub preflight: PreflightReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_usb: Option<UsbIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usb_mountpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usb_error: Option<String>,
}

/// Redacted `velru doctor` diagnostic snapshot (`S-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub schema_version: u32,
    pub kernel_release: String,
    pub redacted_cmdline: String,
    pub status: StatusReport,
    pub block_summaries: Vec<RedactedBlockSummary>,
    pub mount_summaries: Vec<RedactedMountSummary>,
}

/// Safe structural summary of a block device with raw hardware serials redacted (`S-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedBlockSummary {
    pub kname: String,
    pub devno: String,
    pub size_bytes: u64,
    pub is_partition: bool,
    pub parent_kname: Option<String>,
    pub dm_name: Option<String>,
    pub slaves: Vec<String>,
    pub transport: String,
    pub fstype: Option<String>,
    pub label: Option<String>,
    pub read_only: bool,
    pub removable: bool,
    pub serial_redacted: Option<String>,
}

/// Safe summary of a mounted filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedMountSummary {
    pub mountpoint: String,
    pub source: String,
    pub fstype: String,
    pub devno: String,
    pub read_write: bool,
}

/// Classification of recovered/pending artifacts on the USB data partition (§8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryStatusKind {
    CleanLauncher,
    ResumablePartial,
    InvalidPartialMetadata,
    OrphanedDownload,
    QuarantinedArtifact,
    PendingTransaction,
    MissingLauncherIso,
}

/// One discovered artifact or recovery condition on the verified USB data partition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryEntry {
    pub kind: RecoveryStatusKind,
    pub relative_path: String,
    pub size_bytes: u64,
    pub note: String,
}

/// Report emitted by `velru recovery status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub schema_version: u32,
    pub usb_disk: String,
    pub data_partition: String,
    pub mountpoint: String,
    pub launcher_iso_present: bool,
    pub launcher_iso_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub baseline_backup_present: bool,
    pub needs_attention: bool,
    pub entries: Vec<RecoveryEntry>,
}
