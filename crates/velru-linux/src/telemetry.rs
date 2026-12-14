//! Read-only Linux hardware, driver, storage-class, and USB-speed summary for PII-free telemetry (`P17`).
//!
//! Reads `/proc/cpuinfo`, `/etc/os-release`, and non-identifying `/sys` attributes without shell execution.
//! Never reads serial numbers, UUIDs, MAC addresses, usernames, or Wi-Fi SSIDs.

use std::fs;
use std::path::{Path, PathBuf};

use velru_core::model::{BootMode, FirmwareMode, Inventory, SecureBootState, TransportKind};
use velru_core::telemetry::{
    normalize_pci_id, round_ram_gib, sanitize_hardware_summary, sanitize_telemetry_text,
    usb_size_bucket, TelemetryHardwareSummary,
};

/// Parse `vendor_id`, normalized `model name`, and logical core count from `/proc/cpuinfo`.
pub fn parse_proc_cpuinfo(raw: &str) -> (String, String, u16) {
    let mut vendor = "unknown".to_string();
    let mut model = "unknown".to_string();
    let mut cores: u16 = 0;

    for line in raw.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "processor" => cores = cores.saturating_add(1),
            "vendor_id" if vendor == "unknown" => {
                vendor = match val {
                    "AuthenticAMD" => "amd",
                    "GenuineIntel" => "intel",
                    _ => "other",
                }
                .to_string();
            }
            "model name" | "Model Name" | "Hardware" if model == "unknown" => {
                model = sanitize_telemetry_text(val, 64);
            }
            _ => {}
        }
    }
    (vendor, model, cores)
}

/// Extract `PRETTY_NAME` or `NAME` + `VERSION_ID` from `/etc/os-release`.
pub fn parse_os_release(raw: &str) -> String {
    let mut pretty = None;
    let mut name = None;
    let mut version = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let clean = v.trim().trim_matches('"').trim_matches('\'');
        match k.trim() {
            "PRETTY_NAME" if !clean.is_empty() => pretty = Some(clean.to_string()),
            "NAME" if !clean.is_empty() => name = Some(clean.to_string()),
            "VERSION_ID" if !clean.is_empty() => version = Some(clean.to_string()),
            _ => {}
        }
    }
    let chosen = pretty.unwrap_or_else(|| match (name, version) {
        (Some(n), Some(v)) => format!("{n} {v}"),
        (Some(n), None) => n,
        _ => "Linux".to_string(),
    });
    sanitize_telemetry_text(&chosen, 48)
}

/// Extract `DRIVER=<name>` from a sysfs `uevent` file cleanly.
pub fn parse_uevent_driver(uevent: &str) -> Option<String> {
    for line in uevent.lines() {
        if let Some(drv) = line.strip_prefix("DRIVER=") {
            let clean = sanitize_telemetry_text(drv, 24).to_ascii_lowercase();
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

/// Bucket USB negotiation rate in Mbps (`>= 5000` -> `usb3`, `> 0` -> `usb2`).
pub fn usb_speed_bucket_from_mbps(mbps: u64) -> String {
    if mbps >= 5000 {
        "usb3".to_string()
    } else if mbps > 0 {
        "usb2".to_string()
    } else {
        "unknown".to_string()
    }
}

fn read_trimmed(path: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn collect_dmi_board() -> (String, String) {
    // Strictly never read *_serial or *_uuid.
    let vendor = read_trimmed("/sys/class/dmi/id/board_vendor")
        .or_else(|| read_trimmed("/sys/class/dmi/id/sys_vendor"))
        .unwrap_or_else(|| "unknown".to_string());
    let model = read_trimmed("/sys/class/dmi/id/board_name")
        .or_else(|| read_trimmed("/sys/class/dmi/id/product_name"))
        .unwrap_or_else(|| "unknown".to_string());
    (
        sanitize_telemetry_text(&vendor, 32),
        sanitize_telemetry_text(&model, 48),
    )
}

fn collect_primary_gpu() -> (Option<String>, String) {
    let Ok(entries) = fs::read_dir("/sys/class/drm") else {
        return (None, "unknown".to_string());
    };
    let mut cards: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("card") && !n.contains('-'))
        })
        .collect();
    cards.sort();

    for card in cards {
        let dev = card.join("device");
        let pci_id = match (
            read_trimmed(dev.join("vendor")),
            read_trimmed(dev.join("device")),
        ) {
            (Some(v), Some(d)) => normalize_pci_id(&v, &d),
            _ => None,
        };
        let drv = read_trimmed(dev.join("uevent"))
            .and_then(|u| parse_uevent_driver(&u))
            .unwrap_or_else(|| "unknown".to_string());
        if pci_id.is_some() || drv != "unknown" {
            return (pci_id, drv);
        }
    }
    (None, "unknown".to_string())
}

fn collect_wifi_chipset() -> Option<String> {
    // Strictly never read `address` (MAC) or ESSIDs.
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return None;
    };
    let mut names: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    names.sort();
    for iface in names {
        if !iface.join("wireless").is_dir() && !iface.join("phy80211").is_dir() {
            continue;
        }
        let dev = iface.join("device");
        let drv = read_trimmed(dev.join("uevent")).and_then(|u| parse_uevent_driver(&u));
        let pci = match (
            read_trimmed(dev.join("vendor")),
            read_trimmed(dev.join("device")),
        ) {
            (Some(v), Some(d)) => normalize_pci_id(&v, &d),
            _ => None,
        };
        match (pci, drv) {
            (Some(id), Some(d)) => return Some(format!("{id}:{d}")),
            (None, Some(d)) => return Some(d),
            (Some(id), None) => return Some(id),
            (None, None) => return Some("wifi_unknown".to_string()),
        }
    }
    None
}

fn collect_storage_classes(inv: &Inventory) -> Vec<String> {
    let mut classes = Vec::new();
    for blk in &inv.blocks {
        if blk.is_partition {
            continue;
        }
        match blk.transport {
            TransportKind::Nvme => classes.push("nvme".to_string()),
            TransportKind::Usb => classes.push("usb".to_string()),
            TransportKind::SataOrAta => {
                let rot = read_trimmed(format!("/sys/block/{}/queue/rotational", blk.kname));
                if rot.as_deref() == Some("1") {
                    classes.push("sata_hdd".to_string());
                } else {
                    classes.push("sata_ssd".to_string());
                }
            }
            _ => {
                if blk.kname.starts_with("nvme") {
                    classes.push("nvme".to_string());
                } else if blk.kname.starts_with("mmcblk") {
                    classes.push("emmc".to_string());
                }
            }
        }
    }
    classes.sort();
    classes.dedup();
    classes
}

/// Walk up `/sys/block/<usb>/device` looking for the USB hub's `speed` file (in Mbps).
pub fn probe_usb_bus_speed(usb_kname: Option<&str>) -> String {
    let Some(raw) = usb_kname else {
        return "unknown".to_string();
    };
    let name = raw.trim_start_matches("/dev/");
    let sys_dev = PathBuf::from(format!("/sys/block/{name}/device"));
    let Ok(mut cur) = fs::canonicalize(sys_dev) else {
        return "unknown".to_string();
    };
    for _ in 0..8 {
        if let Some(mbps) = read_trimmed(cur.join("speed")).and_then(|s| s.parse::<u64>().ok()) {
            return usb_speed_bucket_from_mbps(mbps);
        }
        if !cur.pop() {
            break;
        }
    }
    "unknown".to_string()
}

/// Collect a sanitized [`TelemetryHardwareSummary`] from live Linux kernel interfaces.
pub fn collect_linux_hardware_summary(
    inv: &Inventory,
    usb_kname: Option<&str>,
    usb_size_bytes: Option<u64>,
) -> TelemetryHardwareSummary {
    let (cpu_vendor, cpu_model, cpu_cores) = fs::read_to_string("/proc/cpuinfo")
        .map(|s| parse_proc_cpuinfo(&s))
        .unwrap_or_else(|_| ("unknown".to_string(), "unknown".to_string(), 0));
    let os_label = fs::read_to_string("/etc/os-release")
        .map(|s| parse_os_release(&s))
        .unwrap_or_else(|_| "Linux".to_string());
    let (board_vendor, board_model) = collect_dmi_board();
    let (gpu_pci_id, gpu_driver) = collect_primary_gpu();
    let wifi_chipset = collect_wifi_chipset();
    let storage_classes = collect_storage_classes(inv);
    let display_backend = if std::env::var_os("WAYLAND_DISPLAY").is_some() {
        "wayland"
    } else if std::env::var_os("DISPLAY").is_some() {
        "x11"
    } else {
        "console"
    };

    let raw = TelemetryHardwareSummary {
        os_family: "linux".to_string(),
        os_label,
        arch: format!("{:?}", inv.architecture).to_ascii_lowercase(),
        cpu_vendor,
        cpu_model,
        cpu_cores,
        gpu_pci_id,
        gpu_driver,
        display_backend: display_backend.to_string(),
        board_vendor,
        board_model,
        ram_gib: round_ram_gib(inv.memory.total_kib),
        storage_classes,
        wifi_chipset,
        firmware: match inv.firmware {
            FirmwareMode::Uefi => "uefi",
            FirmwareMode::Bios => "bios",
        }
        .to_string(),
        secure_boot: match inv.secure_boot {
            SecureBootState::Enabled => "enabled",
            SecureBootState::Disabled => "disabled",
            SecureBootState::Unknown => "unknown",
        }
        .to_string(),
        usb_bus_speed: probe_usb_bus_speed(usb_kname),
        usb_size_bucket: usb_size_bucket(usb_size_bytes),
    };
    sanitize_hardware_summary(raw)
}

/// Map [`BootMode`] to a normalized telemetry label.
pub fn boot_mode_label(mode: BootMode) -> &'static str {
    match mode {
        BootMode::Normal => "normal",
        BootMode::ToRam => "toram",
        BootMode::Unknown => "unknown",
    }
}
