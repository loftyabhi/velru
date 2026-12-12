//! Application-level P2 workflows shared across CLI and future Slint UI.

use std::path::Path;

use crate::error::{ErrorCode, VelruError};
use crate::model::REPORT_SCHEMA_VERSION;
use crate::model::{
    DoctorReport, RecoveryReport, RecoveryStatusKind, StatusReport, VerifiedMount,
    VerifiedUsbSession,
};
use crate::policy::{
    build_doctor_report, evaluate_internal_safety, identify_boot_usb, revalidate_usb_session,
    EXPECTED_DATA_MOUNTPOINT,
};
use crate::ports::{DeviceProbe, RecoveryStore, UsbMountPort};

/// Inspect system readiness, internal disk safety, and optional boot-USB identity (`velru status`).
pub fn inspect_status(
    probe: &dyn DeviceProbe,
) -> Result<(StatusReport, Option<VerifiedUsbSession>), VelruError> {
    let inventory = probe.inventory()?;
    let (session, usb_error) = match identify_boot_usb(&inventory) {
        Ok(s) => (Some(s), None),
        Err(err) => (None, Some(format!("{:?}: {}", err.code, err.message))),
    };
    let usb_identity = session.as_ref().map(|s| s.identity().clone());
    let usb_mountpoint = session
        .as_ref()
        .and_then(|s| s.mountpoint())
        .map(|p| p.to_string_lossy().into_owned());
    let preflight = evaluate_internal_safety(&inventory, usb_identity.as_ref());

    let report = StatusReport {
        schema_version: REPORT_SCHEMA_VERSION,
        architecture: inventory.architecture,
        firmware: inventory.firmware,
        secure_boot: inventory.secure_boot,
        boot_mode: inventory.boot_mode,
        memory: inventory.memory,
        preflight,
        verified_usb: usb_identity,
        usb_mountpoint,
        usb_error,
    };

    Ok((report, session))
}

/// Run redacted system diagnostics (`velru doctor`, `S-11`).
pub fn inspect_doctor(probe: &dyn DeviceProbe) -> Result<DoctorReport, VelruError> {
    let inventory = probe.inventory()?;
    let (session, usb_error) = match identify_boot_usb(&inventory) {
        Ok(s) => (Some(s), None),
        Err(err) => (None, Some(format!("{:?}: {}", err.code, err.message))),
    };
    let usb_identity = session.as_ref().map(|s| s.identity().clone());
    let usb_mountpoint = session
        .as_ref()
        .and_then(|s| s.mountpoint())
        .map(|p| p.to_string_lossy().into_owned());
    let preflight = evaluate_internal_safety(&inventory, usb_identity.as_ref());

    let status = StatusReport {
        schema_version: REPORT_SCHEMA_VERSION,
        architecture: inventory.architecture.clone(),
        firmware: inventory.firmware,
        secure_boot: inventory.secure_boot,
        boot_mode: inventory.boot_mode,
        memory: inventory.memory,
        preflight: preflight.clone(),
        verified_usb: usb_identity,
        usb_mountpoint,
        usb_error,
    };

    Ok(build_doctor_report(&inventory, status, &preflight))
}

/// Verify internal safety and USB provenance, ensure a single verified mount if requested
/// (or reuse an existing verified mount), revalidate identity, and scan recovery state (`velru recovery status`).
pub fn inspect_recovery(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    scanner: &dyn RecoveryStore,
    mount_if_unmounted: bool,
    read_write_mount: bool,
) -> Result<(RecoveryReport, VerifiedUsbSession, VerifiedMount), VelruError> {
    let inventory = probe.inventory()?;
    let session = identify_boot_usb(&inventory)?;
    let preflight = evaluate_internal_safety(&inventory, Some(session.identity()));
    if !preflight.safe_to_operate {
        let details = preflight
            .findings
            .iter()
            .map(|f| format!("{}: {}", f.summary, f.detail))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(VelruError::new(
            ErrorCode::InternalStoragePolicyFailed,
            format!("Internal disk safety policy failed: {details}"),
        )
        .with_hint(
            "Refusing USB mount or recovery while swaps/RAID/unexpected mounts are active",
        ));
    }

    let target = Path::new(EXPECTED_DATA_MOUNTPOINT);
    let (active_session, verified_mount) = if let Some(existing_mp) = session.mountpoint() {
        let mount_entry = inventory
            .mounts
            .iter()
            .find(|m| m.mountpoint == existing_mp)
            .ok_or_else(|| {
                VelruError::new(
                    ErrorCode::MountMismatch,
                    "Verified USB mount disappeared during inspection",
                )
            })?;
        let obs = crate::model::RawMountObservation {
            mountpoint: mount_entry.mountpoint.clone(),
            devno: mount_entry.devno,
            fstype: mount_entry.fstype.clone(),
            writable: mount_entry.is_read_write(),
        };
        let vm = VerifiedMount::verify_from(&session, target, obs, read_write_mount)?;
        (session, vm)
    } else if mount_if_unmounted {
        // Revalidate immediately before attempting mount (TOCTOU window minimization).
        let fresh_inv = probe.inventory()?;
        let fresh_session = revalidate_usb_session(&session, &fresh_inv)?;
        let obs = mounter.mount_data_partition(&fresh_session, target, read_write_mount)?;
        let vm = VerifiedMount::verify_from(&fresh_session, target, obs, read_write_mount)?;
        // Revalidate again against post-mount kernel state.
        let post_inv = probe.inventory()?;
        let bound_session = fresh_session.with_mountpoint(target.to_path_buf());
        let final_session = revalidate_usb_session(&bound_session, &post_inv)?;
        (final_session, vm)
    } else {
        return Err(VelruError::new(
            ErrorCode::MountMismatch,
            format!("Boot USB data partition is not mounted at {EXPECTED_DATA_MOUNTPOINT}"),
        )
        .with_hint("Run with `--mount` to establish a single verified mount after preflight"));
    };

    let free_bytes = mounter.free_bytes(verified_mount.mountpoint()).ok();
    let scan = scanner.scan_recovery(&active_session)?;

    let needs_attention = !scan.launcher_iso_present
        || scan.entries.iter().any(|e| {
            matches!(
                e.kind,
                RecoveryStatusKind::InvalidPartialMetadata
                    | RecoveryStatusKind::OrphanedDownload
                    | RecoveryStatusKind::QuarantinedArtifact
                    | RecoveryStatusKind::PendingTransaction
                    | RecoveryStatusKind::MissingLauncherIso
            )
        });

    let report = RecoveryReport {
        schema_version: REPORT_SCHEMA_VERSION,
        usb_disk: active_session.identity().disk_kname.clone(),
        data_partition: active_session.identity().data_part_kname.clone(),
        mountpoint: verified_mount.mountpoint().to_string_lossy().into_owned(),
        launcher_iso_present: scan.launcher_iso_present,
        launcher_iso_bytes: scan.launcher_iso_bytes,
        free_bytes,
        baseline_backup_present: scan.baseline_backup_present,
        needs_attention,
        entries: scan.entries,
    };

    Ok((report, active_session, verified_mount))
}
