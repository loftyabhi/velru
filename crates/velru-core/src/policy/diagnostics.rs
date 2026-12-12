//! Diagnostic redaction (`S-11`, §10.1) so exported `doctor` output omits credentials and raw serials.

use crate::model::{
    DoctorReport, Inventory, PreflightReport, RedactedBlockSummary, RedactedMountSummary,
    StatusReport, REPORT_SCHEMA_VERSION,
};

/// Redact hardware serial identifiers while retaining prefix context for support debugging.
pub fn redact_serial(serial: Option<&str>) -> Option<String> {
    let raw = serial?.trim();
    if raw.is_empty() {
        return None;
    }
    if raw.len() <= 4 {
        return Some("<redacted>".to_string());
    }
    let prefix: String = raw.chars().take(2).collect();
    Some(format!("{prefix}***({} chars)", raw.len()))
}

/// Redact potential query tokens, passwords, or URL credentials from `/proc/cmdline`.
pub fn redact_cmdline(cmdline: &str) -> String {
    cmdline
        .split_whitespace()
        .map(|tok| {
            let lower = tok.to_ascii_lowercase();
            if lower.starts_with("url=")
                || lower.starts_with("password=")
                || lower.starts_with("token=")
                || lower.contains("://")
                || lower.contains("secret")
            {
                if let Some((k, _)) = tok.split_once('=') {
                    format!("{k}=<redacted>")
                } else {
                    "<redacted>".to_string()
                }
            } else {
                tok.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Assemble a redacted diagnostic report from raw inventory and preflight status.
pub fn build_doctor_report(
    inventory: &Inventory,
    status: StatusReport,
    _preflight: &PreflightReport,
) -> DoctorReport {
    let block_summaries = inventory
        .blocks
        .iter()
        .map(|b| RedactedBlockSummary {
            kname: b.kname.clone(),
            devno: b.devno.to_string(),
            size_bytes: b.size_bytes,
            is_partition: b.is_partition,
            parent_kname: b.parent_kname.clone(),
            dm_name: b.dm_name.clone(),
            slaves: b.slaves.clone(),
            transport: format!("{:?}", b.transport).to_ascii_lowercase(),
            fstype: b.fstype.clone(),
            label: b.label.clone(),
            read_only: b.read_only,
            removable: b.removable,
            serial_redacted: redact_serial(b.serial.as_deref()),
        })
        .collect();

    let mount_summaries = inventory
        .mounts
        .iter()
        .map(|m| RedactedMountSummary {
            mountpoint: m.mountpoint.to_string_lossy().into_owned(),
            source: m.source.clone(),
            fstype: m.fstype.clone(),
            devno: m.devno.to_string(),
            read_write: m.is_read_write(),
        })
        .collect();

    DoctorReport {
        schema_version: REPORT_SCHEMA_VERSION,
        kernel_release: inventory.kernel_release.clone(),
        redacted_cmdline: redact_cmdline(&inventory.cmdline),
        status,
        block_summaries,
        mount_summaries,
    }
}
