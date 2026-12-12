//! Strict Ventoy boot-source provenance discovery and session revalidation (`S-02`, `S-04`, §5.2).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::error::{ErrorCode, VelruError};
use crate::model::{
    BlockDeviceSnapshot, BootMode, DevNo, Inventory, TransportKind, UsbIdentity, VerifiedUsbSession,
};

use super::EXPECTED_DATA_MOUNTPOINT;

fn find_by_dm_name<'a>(
    blocks: &'a [BlockDeviceSnapshot],
    dm_name: &str,
) -> Vec<&'a BlockDeviceSnapshot> {
    blocks
        .iter()
        .filter(|b| b.dm_name.as_deref() == Some(dm_name))
        .collect()
}

const VENTOY_EFI_PART_BYTES: u64 = 33_554_432;

fn is_vtoyefi_partition(b: &BlockDeviceSnapshot, dm_ventoy_iso_devno: Option<DevNo>) -> bool {
    if !b.is_partition {
        return false;
    }
    if b.label
        .as_deref()
        .map(|l| l.eq_ignore_ascii_case("VTOYEFI"))
        .unwrap_or(false)
    {
        return true;
    }
    // At live boot, Ventoy's udev hook replaces `/dev/<usb>2` with a device node pointing to
    // `/dev/mapper/ventoy` (`dm_ventoy_iso_devno`) while sysfs retains partition 2 (`32 MiB`).
    b.partition_number == Some(2)
        && b.size_bytes == VENTOY_EFI_PART_BYTES
        && dm_ventoy_iso_devno.is_some()
        && b.dev_node_rdev == dm_ventoy_iso_devno
        && b.dev_node_rdev != Some(b.devno)
}

fn resolve_underlying_partitions<'a>(
    start_kname: &str,
    by_kname: &HashMap<&str, &'a BlockDeviceSnapshot>,
) -> Result<Vec<&'a BlockDeviceSnapshot>, VelruError> {
    let mut visited = HashSet::new();
    let mut stack = vec![start_kname];
    let mut leaves = Vec::new();

    while let Some(kname) = stack.pop() {
        if !visited.insert(kname.to_string()) {
            return Err(VelruError::new(
                ErrorCode::UsbIdentityAmbiguous,
                format!("Cycle in block device slave graph at {kname}"),
            ));
        }
        let Some(dev) = by_kname.get(kname).copied() else {
            return Err(VelruError::new(
                ErrorCode::UsbIdentityAmbiguous,
                format!("Missing backing block node {kname} in slave graph"),
            ));
        };
        if dev.slaves.is_empty() {
            leaves.push(dev);
        } else {
            for s in &dev.slaves {
                stack.push(s.as_str());
            }
        }
    }
    Ok(leaves)
}

fn transport_label(t: TransportKind) -> &'static str {
    match t {
        TransportKind::Usb => "usb",
        TransportKind::Nvme => "nvme",
        TransportKind::SataOrAta => "sata",
        TransportKind::Virtio => "virtio",
        TransportKind::DeviceMapper => "dm",
        TransportKind::Loop => "loop",
        TransportKind::Other => "other",
    }
}

fn check_single_mount(
    inventory: &Inventory,
    data_part_devno: DevNo,
    dm_ventoy_part_devno: DevNo,
) -> Result<Option<PathBuf>, VelruError> {
    // Reject any direct mount of the underlying physical partition (/dev/sda1 etc.).
    let raw_mounts: Vec<_> = inventory
        .mounts
        .iter()
        .filter(|m| m.devno == data_part_devno)
        .collect();
    if !raw_mounts.is_empty() {
        return Err(VelruError::new(
            ErrorCode::MountMismatch,
            format!(
                "Competing mount on physical partition ({})",
                raw_mounts[0].mountpoint.display()
            ),
        ));
    }

    let dm_mounts: Vec<_> = inventory
        .mounts
        .iter()
        .filter(|m| m.devno == dm_ventoy_part_devno)
        .collect();
    if dm_mounts.len() > 1 {
        return Err(VelruError::new(
            ErrorCode::MountMismatch,
            format!(
                "Multiple mounts ({}) detected for /dev/mapper/VentoyPart",
                dm_mounts.len()
            ),
        ));
    }
    if let Some(m) = dm_mounts.first() {
        if m.mountpoint != Path::new(EXPECTED_DATA_MOUNTPOINT) {
            return Err(VelruError::new(
                ErrorCode::MountMismatch,
                format!(
                    "/dev/mapper/VentoyPart is mounted at unexpected path {}; expected {}",
                    m.mountpoint.display(),
                    EXPECTED_DATA_MOUNTPOINT
                ),
            ));
        }
        return Ok(Some(m.mountpoint.clone()));
    }
    Ok(None)
}

/// Positively identify the single backing Ventoy boot USB data partition (`S-02`).
///
/// Fails closed on missing mapper, non-unique Ventoy disks, cloned FS/PART UUIDs,
/// inconsistent live-medium backing, duplicate markers, or competing mounts.
pub fn identify_boot_usb(inventory: &Inventory) -> Result<VerifiedUsbSession, VelruError> {
    let by_kname: HashMap<&str, &BlockDeviceSnapshot> = inventory
        .blocks
        .iter()
        .map(|b| (b.kname.as_str(), b))
        .collect();

    // 1. Locate /dev/mapper/VentoyPart uniquely.
    let ventoy_parts = find_by_dm_name(&inventory.blocks, "VentoyPart");
    let dm_vp = match ventoy_parts.as_slice() {
        [] => {
            return Err(VelruError::new(
                ErrorCode::UsbIdentityMissing,
                "Device-mapper node VentoyPart is not present",
            )
            .with_hint("Boot from the Ventoy USB launcher so VentoyPart is mapped"));
        }
        [one] => *one,
        many => {
            return Err(VelruError::new(
                ErrorCode::UsbIdentityAmbiguous,
                format!("Multiple VentoyPart mappers found ({})", many.len()),
            ));
        }
    };

    // 2. Resolve VentoyPart -> single backing partition -> single parent disk.
    let vp_leaves = resolve_underlying_partitions(&dm_vp.kname, &by_kname)?;
    let data_part = match vp_leaves.as_slice() {
        [one] if one.is_partition => *one,
        [other] => {
            return Err(VelruError::new(
                ErrorCode::UsbIdentityAmbiguous,
                format!("VentoyPart leaf {} is not a partition", other.kname),
            ));
        }
        _ => {
            return Err(VelruError::new(
                ErrorCode::UsbIdentityAmbiguous,
                format!(
                    "VentoyPart must map cleanly to 1 partition (found {})",
                    vp_leaves.len()
                ),
            ));
        }
    };

    let parent_kname = data_part.parent_kname.as_deref().ok_or_else(|| {
        VelruError::new(
            ErrorCode::UsbIdentityAmbiguous,
            format!("Data partition {} has no parent disk", data_part.kname),
        )
    })?;
    let parent_disk = by_kname.get(parent_kname).copied().ok_or_else(|| {
        VelruError::new(
            ErrorCode::UsbIdentityAmbiguous,
            format!("Parent disk {parent_kname} missing from sysfs snapshot"),
        )
    })?;

    // 3. Verify /dev/mapper/ventoy (if mapped) agrees with the exact same partition & disk.
    let ventoy_isos = find_by_dm_name(&inventory.blocks, "ventoy");
    let dm_ventoy_iso_devno = match ventoy_isos.as_slice() {
        [] => None,
        [iso_dm] => {
            let leaves = resolve_underlying_partitions(&iso_dm.kname, &by_kname)?;
            for leaf in &leaves {
                if leaf.parent_kname.as_deref() != Some(parent_disk.kname.as_str()) {
                    return Err(VelruError::new(
                        ErrorCode::UsbIdentityAmbiguous,
                        format!(
                            "/dev/mapper/ventoy backing ({}) disagrees with VentoyPart disk ({})",
                            leaf.kname, parent_disk.kname
                        ),
                    ));
                }
            }
            Some(iso_dm.devno)
        }
        many => {
            return Err(VelruError::new(
                ErrorCode::UsbIdentityAmbiguous,
                format!("Multiple ventoy mappers found ({})", many.len()),
            ));
        }
    };

    if is_vtoyefi_partition(data_part, dm_ventoy_iso_devno) {
        return Err(VelruError::new(
            ErrorCode::UsbIdentityAmbiguous,
            "VentoyPart points to VTOYEFI instead of the data partition",
        ));
    }

    // 4. Parent disk must host a sibling VTOYEFI partition, and NO OTHER disk may have VTOYEFI.
    let all_vtoyefi: Vec<&BlockDeviceSnapshot> = inventory
        .blocks
        .iter()
        .filter(|b| is_vtoyefi_partition(b, dm_ventoy_iso_devno))
        .collect();
    let mut efi_part: Option<&BlockDeviceSnapshot> = None;
    for efi in all_vtoyefi {
        if efi.parent_kname.as_deref() == Some(parent_disk.kname.as_str()) {
            if efi.kname == data_part.kname {
                return Err(VelruError::new(
                    ErrorCode::UsbIdentityAmbiguous,
                    "VTOYEFI partition collides with Ventoy data partition",
                ));
            }
            if efi_part.is_some() {
                return Err(VelruError::new(
                    ErrorCode::UsbIdentityAmbiguous,
                    format!("Multiple VTOYEFI partitions on disk {}", parent_disk.kname),
                ));
            }
            efi_part = Some(efi);
        } else {
            return Err(VelruError::new(
                ErrorCode::UsbIdentityAmbiguous,
                format!(
                    "Second Ventoy-formatted disk detected ({:?}); refusing ambiguous USB identity",
                    efi.parent_kname
                ),
            ));
        }
    }
    let efi_part = efi_part.ok_or_else(|| {
        VelruError::new(
            ErrorCode::UsbIdentityMissing,
            format!(
                "Disk {} has no VTOYEFI sibling partition",
                parent_disk.kname
            ),
        )
    })?;

    // 5. In normal (non-toram) mode, verify live_medium agrees with parent_disk.
    if inventory.boot_mode == BootMode::Normal {
        if let Some(live) = &inventory.live_medium {
            if let Some(live_block) = inventory.blocks.iter().find(|b| b.devno == live.devno) {
                let leaves = resolve_underlying_partitions(&live_block.kname, &by_kname)?;
                if leaves.is_empty()
                    || leaves
                        .iter()
                        .any(|l| l.parent_kname.as_deref() != Some(parent_disk.kname.as_str()))
                {
                    return Err(VelruError::new(
                        ErrorCode::UsbIdentityAmbiguous,
                        "Live boot medium backing disk does not match VentoyPart disk",
                    ));
                }
            }
        }
    }

    // 6. Reject cloned UUIDs or PARTUUIDs anywhere else on distinct disks/partitions (S-02).
    for other in &inventory.blocks {
        if other.kname == data_part.kname || other.kname == dm_vp.kname {
            continue;
        }
        // Device-mapper nodes that slave directly to data_part reflect the same partition's FS.
        if other.transport == TransportKind::DeviceMapper
            && other.slaves.iter().any(|s| s == &data_part.kname)
        {
            continue;
        }
        if let (Some(u1), Some(u2)) = (&data_part.fs_uuid, &other.fs_uuid) {
            if !u1.is_empty() && u1.eq_ignore_ascii_case(u2) {
                return Err(VelruError::new(
                    ErrorCode::UsbIdentityAmbiguous,
                    format!(
                        "Cloned filesystem UUID detected between {} and {}",
                        data_part.kname, other.kname
                    ),
                ));
            }
        }
        if let (Some(p1), Some(p2)) = (&data_part.part_uuid, &other.part_uuid) {
            if !p1.is_empty() && p1.eq_ignore_ascii_case(p2) {
                return Err(VelruError::new(
                    ErrorCode::UsbIdentityAmbiguous,
                    format!(
                        "Cloned partition UUID detected between {} and {}",
                        data_part.kname, other.kname
                    ),
                ));
            }
        }
    }

    // 7. Cross-check optional provisioned /state/usb-identity.json markers (`S-02`).
    let mut verified_marker_id = None;
    if !inventory.observed_markers.is_empty() {
        if inventory.observed_markers.len() > 1 {
            return Err(VelruError::new(
                ErrorCode::UsbIdentityAmbiguous,
                format!(
                    "Duplicate USB identity markers detected ({})",
                    inventory.observed_markers.len()
                ),
            ));
        }
        let obs = &inventory.observed_markers[0];
        if obs.source_devno != data_part.devno && obs.source_devno != dm_vp.devno {
            return Err(VelruError::new(
                ErrorCode::UsbIdentityAmbiguous,
                format!(
                    "USB identity marker on {} does not belong to boot USB",
                    obs.mountpoint.display()
                ),
            ));
        }
        if let Some(expected_pu) = &obs.marker.expected_part_uuid {
            if data_part.part_uuid.as_deref() != Some(expected_pu.as_str()) {
                return Err(VelruError::new(
                    ErrorCode::UsbIdentityAmbiguous,
                    "Provisioned USB marker PARTUUID mismatch",
                ));
            }
        }
        verified_marker_id = Some(obs.marker.marker_id.clone());
    }

    if data_part.read_only || dm_vp.read_only {
        return Err(VelruError::new(
            ErrorCode::UsbReadOnly,
            "Backing Ventoy USB data partition is read-only",
        ));
    }

    let mountpoint = check_single_mount(inventory, data_part.devno, dm_vp.devno)?;

    let fstype = dm_vp
        .fstype
        .clone()
        .or_else(|| data_part.fstype.clone())
        .unwrap_or_else(|| "exfat".to_string());

    let identity = UsbIdentity {
        disk_kname: parent_disk.kname.clone(),
        disk_devno: parent_disk.devno,
        data_part_kname: data_part.kname.clone(),
        data_part_devno: data_part.devno,
        efi_part_kname: efi_part.kname.clone(),
        efi_part_devno: efi_part.devno,
        dm_ventoy_part_devno: dm_vp.devno,
        dm_ventoy_iso_devno,
        fstype,
        fs_uuid: data_part.fs_uuid.clone(),
        part_uuid: data_part.part_uuid.clone(),
        transport: transport_label(parent_disk.transport).to_string(),
        marker_id: verified_marker_id,
    };

    Ok(VerifiedUsbSession::new(identity, mountpoint, 1))
}

/// Revalidate an existing [`VerifiedUsbSession`] against a fresh [`Inventory`] (`P2-05`, `S-04`).
///
/// Distinguishes USB removal (`UsbRemoved`) from identity/mount tampering (`UsbIdentityAmbiguous` / `MountMismatch`).
pub fn revalidate_usb_session(
    session: &VerifiedUsbSession,
    inventory: &Inventory,
) -> Result<VerifiedUsbSession, VelruError> {
    let prev = session.identity();
    let disk_still_present = inventory
        .blocks
        .iter()
        .any(|b| b.kname == prev.disk_kname && b.devno == prev.disk_devno);
    let part_still_present = inventory
        .blocks
        .iter()
        .any(|b| b.kname == prev.data_part_kname && b.devno == prev.data_part_devno);
    if !disk_still_present || !part_still_present {
        return Err(VelruError::new(
            ErrorCode::UsbRemoved,
            format!(
                "Verified boot USB {} ({}) is no longer connected",
                prev.disk_kname, prev.data_part_kname
            ),
        )
        .with_hint("Reconnect the original boot USB and restart verification"));
    }

    let fresh = identify_boot_usb(inventory)?;
    let cur = fresh.identity();
    if cur.disk_devno != prev.disk_devno
        || cur.data_part_devno != prev.data_part_devno
        || cur.dm_ventoy_part_devno != prev.dm_ventoy_part_devno
        || cur.fs_uuid != prev.fs_uuid
        || cur.part_uuid != prev.part_uuid
    {
        return Err(VelruError::new(
            ErrorCode::UsbIdentityAmbiguous,
            "Boot USB identity changed during active session",
        ));
    }

    if let Some(prev_mp) = session.mountpoint() {
        if let Some(cur_mp) = fresh.mountpoint() {
            if prev_mp != cur_mp {
                return Err(VelruError::new(
                    ErrorCode::MountMismatch,
                    format!(
                        "USB mountpoint changed from {} to {}",
                        prev_mp.display(),
                        cur_mp.display()
                    ),
                ));
            }
        }
    }

    Ok(VerifiedUsbSession::new(
        cur.clone(),
        fresh.mountpoint().map(Path::to_path_buf),
        session.generation().saturating_add(1),
    ))
}
