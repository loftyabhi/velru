//! Platform adapter trait boundaries implemented by `velru-linux` and test fakes.

use std::path::Path;

use crate::download::{ResumePlan, TransferProgressSnapshot, TransferStage};
use crate::error::VelruError;
use crate::model::{
    Inventory, RawMountObservation, RecoveryEntry, VerifiedMount, VerifiedUsbSession,
};
use crate::policy::UrlPolicy;
use crate::verification::GpgvOutcome;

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

/// Streaming download writer bounded strictly to one validated `.part` file on the verified USB.
pub trait DownloadSink {
    /// Truncate/create staging file for fresh offset 0 writes.
    fn prepare_fresh(&mut self) -> Result<(), VelruError>;
    /// Open existing staging file positioned at verified `offset` for append.
    fn prepare_append(&mut self, offset: u64) -> Result<(), VelruError>;
    /// Append bounded chunk bytes (never buffering full ISO in memory).
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), VelruError>;
    /// Flush staging data to storage and report durable byte count + validator.
    fn flush_checkpoint(&mut self) -> Result<u64, VelruError>;
    /// Cooperative cancellation flag polled every chunk.
    fn is_cancelled(&self) -> bool;
    /// Notify sink of the accepted HTTP response metadata before streaming bytes.
    fn on_response_accepted(
        &mut self,
        _start_offset: u64,
        _expected_total: Option<u64>,
        _strong_etag: Option<&str>,
        _restart_reason: Option<&str>,
        _active_source: Option<&str>,
    ) -> Result<(), VelruError> {
        Ok(())
    }
    /// Notify sink of live in-flight byte progress (not yet necessarily fsynced).
    fn on_bytes_written(&mut self, _total_written: u64) {}
    /// Notify sink of stage transition for live progress reporting.
    fn on_stage_change(&mut self, _stage: TransferStage) {}
}

/// Outcome returned when a streaming HTTP transfer finishes or interrupts cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamTransferOutcome {
    pub total_written_bytes: u64,
    pub strong_etag: Option<String>,
    pub completed: bool,
}

/// Network HTTP/HTTPS adapter enforcing TLS, redirect validation, identity encoding, and RFC 9110 resume (`P3-02`, `P3-03`).
pub trait HttpDownloadPort {
    /// Received, written, durable bytes and worker occupancy percentage.
    fn stream_metrics(&self) -> (u64, u64, u64, u8) {
        (0, 0, 0, 0)
    }

    /// Measure latency/health of reviewed mirrors within a bounded budget, sorted best-first (`#32`).
    fn rank_mirrors(&self, mirrors: &[String], _policy: &UrlPolicy) -> Vec<String> {
        mirrors.to_vec()
    }

    /// Fetch bounded metadata (e.g. `sha256sum.txt` / `.gpg`) with a hard byte limit.
    fn fetch_bounded_bytes(
        &self,
        url: &str,
        policy: &UrlPolicy,
        max_bytes: usize,
    ) -> Result<Vec<u8>, VelruError>;

    /// Optional HTTP Date is for the display clock only, never trust decisions.
    fn fetch_with_date(
        &self,
        url: &str,
        policy: &UrlPolicy,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, Option<String>), VelruError> {
        self.fetch_bounded_bytes(url, policy, max_bytes)
            .map(|bytes| (bytes, None))
    }

    /// Stream an image transfer directly into `sink`.
    #[allow(clippy::too_many_arguments)]
    fn download_stream(
        &self,
        url: &str,
        policy: &UrlPolicy,
        plan: &ResumePlan,
        expected_size: Option<u64>,
        max_bytes: u64,
        on_disk_bytes: u64,
        sink: &mut dyn DownloadSink,
    ) -> Result<StreamTransferOutcome, VelruError>;
}

/// Detached and clearsigned OpenPGP verifier using an isolated pinned keyring (`P3-04`, `P4-04`).
pub trait SignatureVerifierPort {
    fn verify_detached(
        &self,
        data: &[u8],
        signature: &[u8],
        keyring_bytes: &[u8],
        pinned_fingerprints: &[&str],
    ) -> Result<GpgvOutcome, VelruError>;

    fn verify_clearsigned(
        &self,
        _clearsigned_data: &[u8],
        _keyring_bytes: &[u8],
        _pinned_fingerprints: &[&str],
    ) -> Result<GpgvOutcome, VelruError> {
        Err(VelruError::new(
            crate::error::ErrorCode::SignatureInvalid,
            "Clearsigned OpenPGP verification is not supported by this verifier",
        ))
    }
}

/// Durable storage adapter bound strictly to [`VerifiedUsbSession`] + [`VerifiedMount`] (`P3-03`, `P3-05`).
pub trait DurableUsbStore {
    fn file_exists(
        &self,
        session: &VerifiedUsbSession,
        mount: &VerifiedMount,
        rel: &str,
    ) -> Result<bool, VelruError>;

    fn file_len(
        &self,
        session: &VerifiedUsbSession,
        mount: &VerifiedMount,
        rel: &str,
    ) -> Result<u64, VelruError>;

    fn read_bounded_file(
        &self,
        session: &VerifiedUsbSession,
        mount: &VerifiedMount,
        rel: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, VelruError>;

    fn write_atomic_fsync(
        &self,
        session: &VerifiedUsbSession,
        mount: &VerifiedMount,
        rel: &str,
        bytes: &[u8],
    ) -> Result<(), VelruError>;

    fn rename_and_sync(
        &self,
        session: &VerifiedUsbSession,
        mount: &VerifiedMount,
        from_rel: &str,
        to_rel: &str,
    ) -> Result<(), VelruError>;

    fn delete_managed_file(
        &self,
        session: &VerifiedUsbSession,
        mount: &VerifiedMount,
        rel: &str,
    ) -> Result<(), VelruError>;

    fn list_managed_rel_paths(
        &self,
        session: &VerifiedUsbSession,
        mount: &VerifiedMount,
        dir_rel: &str,
    ) -> Result<Vec<String>, VelruError>;

    fn stream_sha256(
        &self,
        session: &VerifiedUsbSession,
        mount: &VerifiedMount,
        rel: &str,
    ) -> Result<(u64, String), VelruError>;

    fn open_staging_sink(
        &self,
        session: &VerifiedUsbSession,
        mount: &VerifiedMount,
        staging_rel: &str,
    ) -> Result<Box<dyn DownloadSink>, VelruError>;
}

/// Normal OS/firmware reboot and poweroff port (`P4-02`, §9.2). Never writes EFI BootOrder variables.
pub trait RebootPort {
    fn trigger_reboot(&self) -> Result<(), VelruError>;
    fn trigger_poweroff(&self) -> Result<(), VelruError>;
}

/// Optional observer notified of fine-grained transfer stage, accepted offsets, and durability.
pub trait TransferProgressObserver: Send + Sync {
    fn update(&self, snapshot: TransferProgressSnapshot);
}
