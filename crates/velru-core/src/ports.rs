//! Platform adapter trait boundaries implemented by `velru-linux` and test fakes.

use std::path::Path;

use crate::error::VelruError;
use crate::model::{Inventory, RawMountObservation, RecoveryEntry, VerifiedUsbSession};

/// Snapshot observed on a verified USB data partition prior to constructing [`crate::model::RecoveryReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryScanSnapshot {
    pub launcher_iso_present: bool,
    pub launcher_iso_bytes: Option<u64>,
    pub baseline_backup_present: bool,
    pub entries: Vec<RecoveryEntry>,
}

/// Read-only hardware, OS, mount, and block-topology probe (`P2-02`, `P2-03`).
pub trait DeviceProbe {
    fn inventory(&self) -> Result<Inventory, VelruError>;
}

/// Safe single-mount controller for the verified Ventoy data partition (`P2-04`).
pub trait UsbMountPort {
    /// Mount `/dev/mapper/VentoyPart` onto `target_dir` and return raw mount details
    /// so core policy can promote or reject the mount.
    fn mount_data_partition(
        &self,
        session: &VerifiedUsbSession,
        target_dir: &Path,
        read_write: bool,
    ) -> Result<RawMountObservation, VelruError>;

    /// Unmount a managed USB data mount safely.
    fn unmount_data_partition(&self, target_dir: &Path) -> Result<(), VelruError>;

    /// Available bytes on a verified mountpoint via `statvfs`.
    fn free_bytes(&self, mountpoint: &Path) -> Result<u64, VelruError>;
}

/// Read-only recovery scanner over a verified USB mountpoint (`P2-05`, §8.2).
pub trait RecoveryStore {
    fn scan_recovery(
        &self,
        session: &VerifiedUsbSession,
    ) -> Result<RecoveryScanSnapshot, VelruError>;
}
