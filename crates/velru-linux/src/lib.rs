//! Linux platform adapters for Velru (`P2` + `P3`).
//!
//! Reads `/proc`, `/sys/class/block`, and `/run/udev/data` without spawning shells,
//! mounts `/dev/mapper/VentoyPart` using fixed arguments, streams HTTPS with TLS and RFC 9110
//! range validation, verifies OpenPGP signatures via `gpgv`, and performs fsynced USB commits.

#![deny(unsafe_code)]

pub mod fs_stat;
pub mod gpgv;
pub mod health;
pub mod http;
pub mod ipc;
pub mod locale;
pub mod mount;
pub mod network;
pub mod peer_cred;
pub mod reboot;
pub mod recovery;
pub mod store;
pub mod sysfs;
pub mod telemetry;

pub use gpgv::LinuxGpgvVerifier;
pub use http::LinuxHttpAdapter;
pub use ipc::{
    is_helper_socket_ready, HelperServerConfig, LinuxHelperClient, LinuxHelperServer,
    TransferRuntimeControls, DEFAULT_HELPER_SOCKET,
};
pub use locale::{apply_live_keyboard_layout, locale_for_language_label, xkb_layout_for_label};
pub use mount::{safe_open_read_path, safe_open_target_path, LinuxMountAdapter};
pub use network::{parse_nmcli_device_status, parse_nmcli_wifi_list, LinuxNetworkAdapter};
pub use peer_cred::{current_effective_uid, peer_credentials, PeerCredentials};
pub use reboot::LinuxRebootAdapter;
pub use recovery::LinuxRecoveryScanner;
pub use store::LinuxDurableStore;
pub use sysfs::LinuxDeviceProbe;
pub use telemetry::{
    boot_mode_label, collect_linux_hardware_summary, parse_os_release, parse_proc_cpuinfo,
    parse_uevent_driver, probe_usb_bus_speed, usb_speed_bucket_from_mbps,
};
