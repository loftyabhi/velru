//! Linux platform adapters for Velru (`P2-02` through `P2-05`).
//!
//! Reads `/proc` and `/sys/class/block` and `/run/udev/data` without spawning shells,
//! binds verified paths with symlink and `st_dev` verification, and mounts `/dev/mapper/VentoyPart`
//! using fixed arguments only.

#![deny(unsafe_code)]

pub mod fs_stat;
pub mod mount;
pub mod recovery;
pub mod sysfs;

pub use mount::{safe_open_target_path, LinuxMountAdapter};
pub use recovery::LinuxRecoveryScanner;
pub use sysfs::LinuxDeviceProbe;
