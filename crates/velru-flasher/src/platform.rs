use std::path::Path;
use std::process::Command;

use velru_core::error::{ErrorCode, VelruError};

#[cfg(target_os = "windows")]
use crate::engine::build_windows_elevated_ps_script;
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
            "NAME,PATH,KNAME,PKNAME,TYPE,RM,TRAN,SIZE,VENDOR,MODEL,MOUNTPOINTS",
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
    let mut disks = crate::engine::parse_lsblk_drives(&output.stdout)?;
    for disk in &mut disks {
        let name = disk.kname.trim_start_matches("/dev/");
        if disk.removable && disk.transport == "usb" {
            disk.media_id = std::fs::read_to_string(format!("/sys/class/block/{name}/diskseq"))
                .unwrap_or_default()
                .trim()
                .to_string();
        }
    }
    Ok(disks)
}

#[cfg(target_os = "windows")]
pub fn discover_raw_drives() -> Result<Vec<UsbDrive>, VelruError> {
    let ps = r#"$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$removable = @(Get-CimInstance Win32_DiskDrive | Where-Object { $_.Capabilities -contains 7 } | Select-Object -ExpandProperty Index)
Get-Disk | Where-Object { $_.BusType -eq 'USB' -and $removable -contains $_.Number } |
    Select-Object Number,UniqueId,FriendlyName,Manufacturer,Size,BusType,IsSystem,IsBoot | ConvertTo-Json"#;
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
        let Some(num) = d.get("Number").and_then(|v| v.as_u64()) else {
            continue;
        };
        let Some(media_id) = d
            .get("UniqueId")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty())
        else {
            continue;
        };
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
            media_id: media_id.to_string(),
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
    progress: &dyn Fn(i32, String),
) -> Result<(), VelruError> {
    is_safe_usb_target(drive)?;
    if drive.media_id.is_empty()
        || expected_ventoy_sha != crate::engine::EXPECTED_VENTOY_ARCHIVE_SHA256
    {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Missing disk identity or untrusted Ventoy digest",
        ));
    }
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
        const PRIVILEGED_SCRIPT: &str = r#"set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -- "$1" "$tmp/ventoy.tar.gz"
cd "$tmp"
printf '%s  ventoy.tar.gz\n' "$3" | sha256sum -c - >/dev/null
tar -xzf ventoy.tar.gz
cd ventoy-1.1.19
check_target() {
    [[ -b "$2" && "$2" =~ ^/dev/sd[a-z]+$ ]]
    [[ "$(cat "/sys/class/block/${2##*/}/diskseq")" = "$7" ]]
    [[ "$(lsblk -bdno TYPE,RM,TRAN,SIZE -r "$2")" = "disk 1 usb $4" ]]
    [[ "$(lsblk -bdno VENDOR "$2" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')" = "$5" ]]
    [[ "$(lsblk -bdno MODEL "$2" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')" = "$6" ]]
}
check_target "$@"
# Only ordinary desktop automounts may be unmounted. Failed scans abort.
mounts=$(lsblk -nrpo PATH,TYPE,MOUNTPOINTS "$2")
while read -r node kind mp; do
    [[ "$kind" == disk || "$kind" == part ]]
    [[ -z "$mp" ]] && continue
    case "$mp" in
        /media/*|/run/media/*) umount -- "$node" ;;
        *) exit 42 ;;
    esac
done <<< "$mounts"
remaining=$(lsblk -nro MOUNTPOINTS "$2")
[[ -z "$remaining" ]]
check_target "$@"
printf 'y\ny\n' | sh Ventoy2Disk.sh -I -g -s "$2"
udevadm settle
check_target "$@"
[[ "$(lsblk -ndro FSTYPE "${2}1")" = exfat ]]
[[ "$(lsblk -ndro LABEL "${2}2")" = VTOYEFI ]]
"#;
        // Re-verify Ventoy archive digest, USB identity, and child mounts inside privileged pkexec boundary.
        let status = Command::new("pkexec")
            .args([
                "bash",
                "-c",
                PRIVILEGED_SCRIPT,
                "_",
                &ventoy_archive.to_string_lossy(),
                &verified_drive.device_path,
                expected_ventoy_sha,
                &verified_drive.size_bytes.to_string(),
                &verified_drive.vendor,
                &verified_drive.model,
                &verified_drive.media_id,
            ])
            .status()
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::CommandFailed,
                    format!("pkexec launch failed: {e}"),
                )
            })?;
        if !status.success() {
            return Err(VelruError::new(
                ErrorCode::CommandFailed,
                "Privileged Ventoy USB installation cancelled or failed verification",
            ));
        }
        let part1 = format!("{}1", verified_drive.device_path);
        verify_stable_target(&verified_drive, &discover_raw_drives()?)?;
        let mount = Command::new("udisksctl")
            .args(["mount", "-b", &part1])
            .output()
            .map_err(|e| {
                VelruError::new(ErrorCode::MountMismatch, format!("USB mount failed: {e}"))
            })?;
        // Desktop automount can win this race. Check the actual mounted source in either case.
        let write_res = (|| {
            let out = Command::new("findmnt")
                .args(["--json", "--source", &part1, "-o", "TARGET,FSTYPE"])
                .output()
                .map_err(|e| VelruError::new(ErrorCode::MountMismatch, e.to_string()))?;
            let info: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
            let mount_path = info["filesystems"]
                .as_array()
                .filter(|a| a.len() == 1 && a[0]["fstype"] == "exfat")
                .and_then(|a| a[0]["target"].as_str())
                .filter(|p| p.starts_with("/media/") || p.starts_with("/run/media/"))
                .ok_or_else(|| {
                    VelruError::new(
                        ErrorCode::MountMismatch,
                        if mount.status.success() {
                            "Could not verify Ventoy mount"
                        } else {
                            "Unable to mount Ventoy partition"
                        },
                    )
                })?;
            verify_stable_target(&verified_drive, &discover_raw_drives()?)?;
            progress(80, "Copying launcher and verifying USB readback…".into());
            crate::engine::write_managed_usb_payload(
                Path::new(mount_path),
                iso_path,
                expected_iso_sha,
                crate::engine::EMBEDDED_VENTOY_JSON,
                "velru-oneclick-usb-v1",
                None,
            )
        })();
        verify_stable_target(&verified_drive, &discover_raw_drives()?)?;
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

        // Keep elevated code out of user-writable temporary files. Extract only after
        // re-hashing a private copy inside the privileged process.
        let script = build_windows_elevated_ps_script(ventoy_archive, &verified_drive, disk_num);
        let run_uac = format!(
            r#"$ErrorActionPreference='Stop'
$cmd=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('{}'))
$p=Start-Process -FilePath "$PSHOME\powershell.exe" -ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand',$cmd -Verb RunAs -PassThru -Wait
exit $p.ExitCode"#,
            script.replace('\'', "''")
        );
        let status = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &run_uac])
            .status()
            .map_err(|e| {
                VelruError::new(ErrorCode::CommandFailed, format!("UAC launch failed: {e}"))
            })?;
        if !status.success() {
            return Err(VelruError::new(
                ErrorCode::CommandFailed,
                "Ventoy failed, the target changed, or UAC was cancelled",
            ));
        }
        let part_cmd = format!(
            "$parts = @(Get-Partition -DiskNumber {disk_num}); if ($parts.Count -lt 2) {{ exit 46 }}; $p1 = $parts | Where-Object {{ $_.PartitionNumber -eq 1 }} | Select-Object -First 1; if ($null -eq $p1) {{ exit 46 }}; $v = $p1 | Get-Volume; if ($v.FileSystem -ne 'exFAT' -or $v.FileSystemLabel -ne 'Ventoy') {{exit 47}}; $p1.DriveLetter"
        );
        let letter_out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &part_cmd])
            .output()
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::CommandFailed,
                    format!("Failed querying USB drive letter: {e}"),
                )
            })?;
        if !letter_out.status.success() {
            return Err(VelruError::new(
                ErrorCode::MountMismatch,
                "Expected Ventoy partitions were not created on target USB disk",
            ));
        }
        let letter = String::from_utf8_lossy(&letter_out.stdout)
            .trim()
            .to_string();
        if letter.len() != 1
            || !letter.chars().all(|c| c.is_ascii_alphabetic())
            || letter.eq_ignore_ascii_case("C")
        {
            return Err(VelruError::new(
                ErrorCode::MountMismatch,
                "Could not resolve safe assigned Windows drive letter for Ventoy data partition",
            ));
        }
        let usb_root = format!("{letter}:\\");
        verify_stable_target(&verified_drive, &discover_raw_drives()?)?;
        progress(80, "Copying launcher and verifying USB readback…".into());
        crate::engine::write_managed_usb_payload(
            Path::new(&usb_root),
            iso_path,
            expected_iso_sha,
            crate::engine::EMBEDDED_VENTOY_JSON,
            "velru-oneclick-usb-v1",
            None,
        )?;
        verify_stable_target(&verified_drive, &discover_raw_drives()?)?;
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
