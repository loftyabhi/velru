//! Internal disk safety policy (`S-01`, `S-04`, `P2-05`).

use std::collections::HashSet;

use crate::error::ErrorCode;
use crate::model::{
    BlockDeviceSnapshot, DevNo, Inventory, MountEntry, PreflightReport, SafetyFinding,
    SafetySeverity, UsbIdentity,
};

const PSEUDO_FSTYPES: &[&str] = &[
    "autofs",
    "binfmt_misc",
    "bpf",
    "cgroup",
    "cgroup2",
    "configfs",
    "debugfs",
    "devpts",
    "devtmpfs",
    "efivarfs",
    "fusectl",
    "hugetlbfs",
    "mqueue",
    "nsfs",
    "overlay",
    "proc",
    "pstore",
    "ramfs",
    "rpc_pipefs",
    "securityfs",
    "sysfs",
    "tmpfs",
    "tracefs",
];

fn is_pseudo_fstype(fstype: &str) -> bool {
    PSEUDO_FSTYPES.contains(&fstype)
}

fn is_live_medium_mount(mount: &MountEntry, inventory: &Inventory) -> bool {
    let mp = mount.mountpoint.to_string_lossy();
    let is_live_path = mp == "/run/live/medium"
        || mp == "/usr/lib/live/mount/medium"
        || mp.starts_with("/run/live/rootfs/")
        || mp.starts_with("/usr/lib/live/mount/rootfs/")
        || mp == "/run/live/overlay"
        || mp == "/usr/lib/live/mount/overlay";
    if !is_live_path {
        return false;
    }
    if mount.is_read_write() && matches!(mount.fstype.as_str(), "iso9660" | "squashfs") {
        return false;
    }
    if let Some(live) = &inventory.live_medium {
        if mount.mountpoint == live.mountpoint && !mount.is_read_write() {
            return true;
        }
    }
    matches!(mount.fstype.as_str(), "iso9660" | "squashfs" | "tmpfs") && !mount.is_read_write()
}

fn is_vtoyefi_block(b: &BlockDeviceSnapshot) -> bool {
    let explicit_label = b
        .label
        .as_deref()
        .map(|l| l.eq_ignore_ascii_case("VTOYEFI"))
        .unwrap_or(false);
    let ventoy_replaced_part2 = b.is_partition
        && b.partition_number == Some(2)
        && b.size_bytes == 33_554_432
        && matches!(b.dev_node_rdev, Some(rdev) if rdev != b.devno);
    explicit_label || ventoy_replaced_part2
}

/// Evaluate live OS inventory against `S-01` (no internal disk writes, swap, RAID, or unsafe mounts).
pub fn evaluate_internal_safety(
    inventory: &Inventory,
    verified_usb: Option<&UsbIdentity>,
) -> PreflightReport {
    let mut findings = Vec::new();
    let mut unexpected_mounts = Vec::new();

    // 1. No active swaps allowed (S-01).
    for swap in &inventory.swaps {
        findings.push(SafetyFinding {
            severity: SafetySeverity::Block,
            code: ErrorCode::InternalStoragePolicyFailed,
            summary: "Active swap device detected".to_string(),
            detail: format!("swap {} ({} KiB)", swap.filename, swap.size_kib),
        });
    }

    // 2. No active MD RAID arrays allowed (S-01).
    for md in &inventory.mdstat_arrays {
        findings.push(SafetyFinding {
            severity: SafetySeverity::Block,
            code: ErrorCode::InternalStoragePolicyFailed,
            summary: "Active MD RAID array detected".to_string(),
            detail: md.raw_line.clone(),
        });
    }

    let allowed_usb_devnos: HashSet<DevNo> = verified_usb
        .map(|id| {
            let mut set = HashSet::new();
            set.insert(id.dm_ventoy_part_devno);
            if let Some(iso_dev) = id.dm_ventoy_iso_devno {
                set.insert(iso_dev);
            }
            set
        })
        .unwrap_or_default();

    // 2b. No non-Ventoy active device-mapper / LVM / LUKS activations (S-01 / P1-06).
    for b in &inventory.blocks {
        if b.transport == crate::model::TransportKind::DeviceMapper
            && !allowed_usb_devnos.contains(&b.devno)
        {
            findings.push(SafetyFinding {
                severity: SafetySeverity::Block,
                code: ErrorCode::InternalStoragePolicyFailed,
                summary: "Active non-Ventoy device-mapper (LVM/dm-crypt) target detected"
                    .to_string(),
                detail: format!("{} (dm={:?})", b.kname, b.dm_name),
            });
        }
    }

    let vtoyefi_devnos: HashSet<DevNo> = inventory
        .blocks
        .iter()
        .filter(|b| is_vtoyefi_block(b))
        .map(|b| b.devno)
        .collect();

    // 3. Inspect every real filesystem mount; anything outside pseudo-FS, RO live medium, and
    //    verified USB data mount blocks safe execution (S-01 / S-03 / S-04).
    for m in &inventory.mounts {
        if is_pseudo_fstype(&m.fstype) {
            continue;
        }
        if is_live_medium_mount(m, inventory) {
            continue;
        }
        if vtoyefi_devnos.contains(&m.devno) {
            let desc = format!("{} -> {} ({})", m.source, m.mountpoint.display(), m.fstype);
            unexpected_mounts.push(desc.clone());
            findings.push(SafetyFinding {
                severity: SafetySeverity::Block,
                code: ErrorCode::InternalStoragePolicyFailed,
                summary: "VTOYEFI partition must not be mounted".to_string(),
                detail: desc,
            });
            continue;
        }
        if let Some(usb) = verified_usb {
            if m.devno == usb.dm_ventoy_part_devno
                && m.mountpoint == std::path::Path::new(super::EXPECTED_DATA_MOUNTPOINT)
            {
                continue;
            }
            if m.devno == usb.data_part_devno {
                let desc = format!("{} -> {} ({})", m.source, m.mountpoint.display(), m.fstype);
                unexpected_mounts.push(desc.clone());
                findings.push(SafetyFinding {
                    severity: SafetySeverity::Block,
                    code: ErrorCode::MountMismatch,
                    summary: "Competing physical USB partition mount detected".to_string(),
                    detail: desc,
                });
                continue;
            }
            if allowed_usb_devnos.contains(&m.devno) && !m.is_read_write() {
                continue;
            }
        }

        let desc = format!(
            "{} -> {} ({}, {})",
            m.source,
            m.mountpoint.display(),
            m.fstype,
            if m.is_read_write() { "rw" } else { "ro" }
        );
        unexpected_mounts.push(desc.clone());
        findings.push(SafetyFinding {
            severity: SafetySeverity::Block,
            code: ErrorCode::InternalStoragePolicyFailed,
            summary: "Unexpected block/filesystem mount detected".to_string(),
            detail: desc,
        });
    }

    let safe_to_operate = !findings
        .iter()
        .any(|f| matches!(f.severity, SafetySeverity::Block));

    PreflightReport {
        safe_to_operate,
        active_swaps: inventory.swaps.len(),
        active_md_arrays: inventory.mdstat_arrays.len(),
        unexpected_mounts,
        findings,
    }
}
