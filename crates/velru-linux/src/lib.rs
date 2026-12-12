//! Linux platform adapters for Velru (`P2` + `P3`).
//!
//! Reads `/proc`, `/sys/class/block`, and `/run/udev/data` without spawning shells,
//! mounts `/dev/mapper/VentoyPart` using fixed arguments, streams HTTPS with TLS and RFC 9110
//! range validation, verifies OpenPGP signatures via `gpgv`, and performs fsynced USB commits.

#![deny(unsafe_code)]

pub mod fs_stat;
pub mod gpgv;
pub mod http;
pub mod mount;
pub mod reboot;
pub mod recovery;
pub mod store;
pub mod sysfs;

pub use gpgv::LinuxGpgvVerifier;
pub use http::LinuxHttpAdapter;
pub use mount::{safe_open_read_path, safe_open_target_path, LinuxMountAdapter};
pub use reboot::LinuxRebootAdapter;
pub use recovery::LinuxRecoveryScanner;
pub use store::LinuxDurableStore;
pub use sysfs::LinuxDeviceProbe;
