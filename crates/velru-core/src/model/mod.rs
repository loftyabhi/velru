//! Pure domain data types for system inventory, USB identity, and recovery state.

pub mod recovery;
pub mod system;
pub mod usb;

pub use recovery::{
    DoctorReport, PreflightReport, RecoveryEntry, RecoveryReport, RecoveryStatusKind,
    RedactedBlockSummary, RedactedMountSummary, SafetyFinding, SafetySeverity, StatusReport,
};
pub use system::{
    Architecture, BlockDeviceSnapshot, BootMode, FirmwareMode, Inventory, LiveMediaBacking,
    MdArraySnapshot, MemoryInfo, MountEntry, SecureBootState, SwapEntry, TransportKind,
    REPORT_SCHEMA_VERSION,
};
pub use usb::{
    DevNo, RawMountObservation, UsbIdentity, UsbIdentityMarker, VerifiedMount, VerifiedUsbSession,
};
