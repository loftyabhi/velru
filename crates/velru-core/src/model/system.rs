//! Read-only system inventory models for architecture, firmware, memory, mounts, and blocks.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::usb::{DevNo, UsbIdentityMarker};

/// Schema version emitted in machine-readable JSON diagnostics and reports.
pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// Host CPU architecture classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Architecture {
    X86_64,
    Other(String),
}

/// Firmware boot mode (`S-06`, P1-01/P1-04).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirmwareMode {
    Uefi,
    Bios,
}

/// Firmware Secure Boot enforcement state (`S-06`: unknown is never treated as enabled).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecureBootState {
    Enabled,
    Disabled,
    /// Present on Legacy BIOS or UEFI hosts whose EFI variables cannot be read/parsed.
    Unknown,
}

/// Live OS boot mode derived from kernel command line and live media mount (`P1-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootMode {
    Normal,
    ToRam,
    Unknown,
}

/// Host memory capacity and headroom snapshot from `/proc/meminfo` (in KiB).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryInfo {
    pub total_kib: u64,
    pub available_kib: u64,
}

/// Entry parsed from `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountEntry {
    pub mount_id: u64,
    pub parent_id: u64,
    pub devno: DevNo,
    pub root: String,
    pub mountpoint: PathBuf,
    pub mount_options: Vec<String>,
    pub fstype: String,
    pub source: String,
    pub super_options: Vec<String>,
}

impl MountEntry {
    /// Return true when the VFS mount options include `rw`.
    pub fn is_read_write(&self) -> bool {
        self.mount_options.iter().any(|opt| opt == "rw")
    }
}

/// Active swap partition/file parsed from `/proc/swaps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapEntry {
    pub filename: String,
    pub swap_type: String,
    pub size_kib: u64,
    pub used_kib: u64,
}

/// Active Linux MD RAID array parsed from `/proc/mdstat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdArraySnapshot {
    pub name: String,
    pub raw_line: String,
}

/// Block device transport inferred from sysfs/udev.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    Usb,
    Nvme,
    SataOrAta,
    Virtio,
    DeviceMapper,
    Loop,
    Other,
}

/// Snapshot of one sysfs/udev block node (`/sys/class/block/*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockDeviceSnapshot {
    pub kname: String,
    pub devno: DevNo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev_node_rdev: Option<DevNo>,
    pub size_bytes: u64,
    pub is_partition: bool,
    pub partition_number: Option<u32>,
    pub parent_kname: Option<String>,
    pub dm_name: Option<String>,
    pub dm_uuid: Option<String>,
    pub slaves: Vec<String>,
    pub holders: Vec<String>,
    pub removable: bool,
    pub read_only: bool,
    pub transport: TransportKind,
    pub fstype: Option<String>,
    pub label: Option<String>,
    pub fs_uuid: Option<String>,
    pub part_uuid: Option<String>,
    pub serial: Option<String>,
    pub wwn: Option<String>,
}

/// Live root/medium mount provenance captured from `/run/live/medium` (or equivalent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveMediaBacking {
    pub mountpoint: PathBuf,
    pub source: String,
    pub fstype: String,
    pub devno: DevNo,
}

/// USB identity marker observed on an inspected mounted filesystem (`/state/usb-identity.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedUsbMarker {
    pub source_devno: DevNo,
    pub mountpoint: PathBuf,
    pub marker: UsbIdentityMarker,
}

/// Complete read-only system inventory gathered by [`crate::ports::DeviceProbe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    pub architecture: Architecture,
    pub kernel_release: String,
    pub cmdline: String,
    pub firmware: FirmwareMode,
    pub secure_boot: SecureBootState,
    pub boot_mode: BootMode,
    pub memory: MemoryInfo,
    pub mounts: Vec<MountEntry>,
    pub swaps: Vec<SwapEntry>,
    pub mdstat_arrays: Vec<MdArraySnapshot>,
    pub blocks: Vec<BlockDeviceSnapshot>,
    pub live_medium: Option<LiveMediaBacking>,
    pub observed_markers: Vec<ObservedUsbMarker>,
}

/// Active host network link category (`P9-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkConnectionKind {
    Ethernet,
    Wifi,
    Offline,
}

/// Redacted nearby Wi-Fi network discovered via NetworkManager (`P9-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiAccessPoint {
    pub ssid: String,
    pub signal: u8,
    pub security: String,
    pub active: bool,
}

/// Summary of active host connectivity and nearby wireless networks (`P9-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkStatusSummary {
    pub nm_available: bool,
    pub kind: NetworkConnectionKind,
    pub active_wifi_ssid: Option<String>,
    pub wifi_networks: Vec<WifiAccessPoint>,
}
