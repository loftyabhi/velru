use std::path::Path;
use std::process::Command;

use velru_core::error::{ErrorCode, VelruError};

use crate::engine::{
    filter_safe_usb_targets, is_safe_usb_target, validate_ventoy_and_iso_artifacts,
    verify_stable_target, UsbDrive,
};

/// Enumerate safe removable USB target drives >= 4 GiB without listing internal disks.
pub fn discover_usb_drives() -> Result<Vec<UsbDrive>, VelruError> {
    let raw = discover_raw_drives()?;
    Ok(filter_safe_usb_targets(raw))
}

#[cfg(target_os = "linux")]
pub fn discover_raw_drives() -> Result<Vec<UsbDrive>, VelruError> {
    let output = Command::new("lsblk")
        .args([
            "-J",
            "-b",
            "-p",
            "-o",
            "PATH,KNAME,TYPE,RM,TRAN,SIZE,VENDOR,MODEL,MOUNTPOINTS",
        ])
        .output()
        .map_err(|e| {
            VelruError::new(
                ErrorCode::CommandFailed,
                format!("Failed running lsblk: {e}"),
            )
        })?;

    if !output.status.success() {
        return Err(VelruError::new(
            ErrorCode::CommandFailed,
            "lsblk exited with non-zero status",
        ));
    }
    let val: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Invalid lsblk JSON output: {e}")))?;
    let mut out = Vec::new();
    if let Some(arr) = val.get("blockdevices").and_then(|v| v.as_array()) {
        for dev in arr {
            let dtype = dev.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if dtype != "disk" {
                continue;
            }
            let path = dev
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let kname = dev
                .get("kname")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let removable = dev.get("rm").and_then(|v| v.as_bool()).unwrap_or(false);
            let transport = dev
                .get("tran")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let size_bytes = dev
                .get("size")
                .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
                .unwrap_or(0);
            let vendor = dev
                .get("vendor")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let model = dev
                .get("model")
                .and_then(|v| v.as_str())
                .unwrap_or("USB Drive")
                .trim()
                .to_string();
            let mut mountpoints = Vec::new();
            collect_lsblk_mounts(dev, &mut mountpoints);
            let has_system_mount = mountpoints
                .iter()
                .any(|m| m == "/" || m.starts_with("/boot") || m == "/home");

            out.push(UsbDrive {
                device_path: path,
                kname,
                vendor,
                model,
                size_bytes,
                transport,
                removable,
                has_system_mount,
                mountpoints,
            });
        }
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
fn collect_lsblk_mounts(node: &serde_json::Value, out: &mut Vec<String>) {
    if let Some(mps) = node.get("mountpoints").and_then(|v| v.as_array()) {
        for mp in mps {
            if let Some(s) = mp.as_str() {
                if !s.is_empty() {
                    out.push(s.to_string());
                }
            }
        }
    }
    if let Some(children) = node.get("children").and_then(|v| v.as_array()) {
        for child in children {
            collect_lsblk_mounts(child, out);
        }
    }
}

#[cfg(target_os = "windows")]
pub fn discover_raw_drives() -> Result<Vec<UsbDrive>, VelruError> {
    let ps = "Get-Disk | Where-Object { $_.BusType -eq 'USB' } | Select-Object Number,FriendlyName,Manufacturer,Size,BusType,IsSystem,IsBoot | ConvertTo-Json";
    let output = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps])
        .output()
        .map_err(|e| {
            VelruError::new(
                ErrorCode::CommandFailed,
                format!("Failed enumerating Windows disks: {e}"),
            )
        })?;
    if !output.status.success() {
        return Err(VelruError::new(
            ErrorCode::CommandFailed,
            "PowerShell disk query failed",
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    let parsed: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Invalid Get-Disk JSON: {e}")))?;
    let rows: Vec<&serde_json::Value> = match &parsed {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        obj @ serde_json::Value::Object(_) => vec![obj],
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    for d in rows {
        let num = d.get("Number").and_then(|v| v.as_u64()).unwrap_or(0);
        let is_sys = d.get("IsSystem").and_then(|v| v.as_bool()).unwrap_or(true)
            || d.get("IsBoot").and_then(|v| v.as_bool()).unwrap_or(true);
        let size_bytes = d.get("Size").and_then(|v| v.as_u64()).unwrap_or(0);
        let model = d
            .get("FriendlyName")
            .and_then(|v| v.as_str())
            .unwrap_or("USB Drive")
            .trim()
            .to_string();
        let vendor = d
            .get("Manufacturer")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        out.push(UsbDrive {
            device_path: format!("\\\\.\\PhysicalDrive{num}"),
            kname: format!("PhysicalDrive{num}"),
            vendor,
            model,
            size_bytes,
            transport: "usb".to_string(),
            removable: true,
            has_system_mount: is_sys,
            mountpoints: Vec::new(),
        });
    }
    Ok(out)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub fn discover_raw_drives() -> Result<Vec<UsbDrive>, VelruError> {
    Ok(Vec::new())
}

/// Provisions a confirmed target USB disk after re-verifying target stability and artifact digests (`P10-01`).
pub fn execute_usb_provision(
    drive: &UsbDrive,
    ventoy_archive: &Path,
    expected_ventoy_sha: &str,
    iso_path: &Path,
    expected_iso_sha: &str,
) -> Result<(), VelruError> {
    is_safe_usb_target(drive)?;
    validate_ventoy_and_iso_artifacts(
        ventoy_archive,
        expected_ventoy_sha,
        iso_path,
        expected_iso_sha,
    )?;
    let live = discover_raw_drives()?;
    let verified_drive = verify_stable_target(drive, &live)?;

    #[cfg(target_os = "linux")]
    {
        // Re-verify Ventoy archive digest inside the privileged pkexec script before unpacking/formatting.
        let status = Command::new("pkexec")
            .args([
                "bash",
                "-c",
                "set -euo pipefail; printf '%s  %s\\n' \"$3\" \"$1\" | sha256sum -c - >/dev/null; [ -b \"$2\" ]; tmp=$(mktemp -d); trap 'rm -rf \"$tmp\"' EXIT; tar -xzf \"$1\" -C \"$tmp\"; vdir=$(find \"$tmp\" -maxdepth 1 -type d -name 'ventoy-*' | head -n1); [ -n \"$vdir\" ]; \"$vdir/Ventoy2Disk.sh\" -I -g -s \"$2\"",
                "_",
                &ventoy_archive.to_string_lossy(),
                &verified_drive.device_path,
                expected_ventoy_sha,
            ])
            .status()
            .map_err(|e| VelruError::new(ErrorCode::CommandFailed, format!("pkexec launch failed: {e}")))?;
        if !status.success() {
            return Err(VelruError::new(
                ErrorCode::CommandFailed,
                "Privileged Ventoy USB installation cancelled or failed verification",
            ));
        }
        let part1 = format!("{}1", verified_drive.device_path);
        let mnt_out = Command::new("udisksctl")
            .args(["mount", "-b", &part1])
            .output()
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::CommandFailed,
                    format!("udisksctl mount failed: {e}"),
                )
            })?;
        if !mnt_out.status.success() {
            return Err(VelruError::new(
                ErrorCode::MountMismatch,
                "Failed mounting newly created Ventoy data partition",
            ));
        }
        let stdout = String::from_utf8_lossy(&mnt_out.stdout);
        let mount_path = stdout
            .split(" at ")
            .nth(1)
            .map(|s| s.trim().trim_end_matches('.'))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                VelruError::new(
                    ErrorCode::MountMismatch,
                    "Could not resolve mounted USB data partition path",
                )
            })?;
        let write_res = crate::engine::write_managed_usb_payload(
            Path::new(mount_path),
            iso_path,
            expected_iso_sha,
            crate::engine::EMBEDDED_VENTOY_JSON,
            "velru-oneclick-usb-v1",
            None,
        );
        let umount = Command::new("udisksctl")
            .args(["unmount", "-b", &part1])
            .status()
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::CommandFailed,
                    format!("udisksctl unmount failed: {e}"),
                )
            })?;
        write_res?;
        if !umount.success() {
            return Err(VelruError::new(
                ErrorCode::Io,
                "USB partition remained busy during post-write unmount; do not remove until flushed",
            ));
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let disk_num: u64 = verified_drive
            .kname
            .strip_prefix("PhysicalDrive")
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                VelruError::new(
                    ErrorCode::InvalidManagedPath,
                    format!(
                        "Invalid Windows physical drive identifier {}",
                        verified_drive.kname
                    ),
                )
            })?;

        let extract_dir =
            std::env::temp_dir().join(format!("velru-ventoy-win-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&extract_dir);
        std::fs::create_dir_all(&extract_dir).map_err(|e| {
            VelruError::new(ErrorCode::Io, format!("Failed creating extract dir: {e}"))
        })?;

        let expand_cmd = format!(
            "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
            ventoy_archive.to_string_lossy().replace('\'', "''"),
            extract_dir.to_string_lossy().replace('\'', "''")
        );
        let expand_status = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &expand_cmd])
            .status()
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::CommandFailed,
                    format!("Expand-Archive failed: {e}"),
                )
            })?;
        if !expand_status.success() {
            return Err(VelruError::new(
                ErrorCode::CommandFailed,
                "Failed extracting Ventoy Windows zip archive",
            ));
        }

        // Locate Ventoy2Disk.exe cleanly inside extracted folder
        let ventoy_exe = std::fs::read_dir(&extract_dir)
            .ok()
            .and_then(|rd| {
                rd.filter_map(|e| e.ok())
                    .map(|e| e.path().join("Ventoy2Disk.exe"))
                    .find(|p| p.exists())
            })
            .ok_or_else(|| {
                VelruError::new(
                    ErrorCode::Io,
                    "Ventoy2Disk.exe not found inside extracted archive",
                )
            })?;

        // Run Ventoy2Disk.exe with elevated UAC prompt targeting verified PhyDrive:<N>
        let run_uac = format!(
            "$p = Start-Process -FilePath '{}' -ArgumentList 'VTOYCLI','/I','/GPT','/SECB','/PhyDrive:{disk_num}' -Verb RunAs -PassThru -Wait; exit $p.ExitCode",
            ventoy_exe.to_string_lossy().replace('\'', "''")
        );
        let uac_status = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &run_uac])
            .status()
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::CommandFailed,
                    format!("UAC Ventoy invocation failed: {e}"),
                )
            })?;
        if !uac_status.success() {
            return Err(VelruError::new(
                ErrorCode::CommandFailed,
                "Elevated Ventoy2Disk.exe installation failed or was cancelled",
            ));
        }

        let letter_cmd = format!(
            "(Get-Partition -DiskNumber {disk_num} | Where-Object {{ $_.PartitionNumber -eq 1 }}).DriveLetter"
        );
        let letter_out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &letter_cmd])
            .output()
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::CommandFailed,
                    format!("Failed querying USB drive letter: {e}"),
                )
            })?;
        let letter = String::from_utf8_lossy(&letter_out.stdout)
            .trim()
            .to_string();
        if letter.len() != 1 || !letter.chars().all(|c| c.is_ascii_alphabetic()) {
            return Err(VelruError::new(
                ErrorCode::MountMismatch,
                "Could not resolve assigned Windows drive letter for Ventoy data partition",
            ));
        }
        let usb_root = format!("{letter}:\\");
        crate::engine::write_managed_usb_payload(
            Path::new(&usb_root),
            iso_path,
            expected_iso_sha,
            crate::engine::EMBEDDED_VENTOY_JSON,
            "velru-oneclick-usb-v1",
            None,
        )?;
        let _ = std::fs::remove_dir_all(&extract_dir);
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = verified_drive;
        Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "USB provisioning on this OS is not supported yet",
        ))
    }
}
