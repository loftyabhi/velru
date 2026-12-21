use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use velru_core::error::{ErrorCode, VelruError};
use velru_core::telemetry::TelemetryHardwareSummary;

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

/// Step timings returned by USB provisioning (`P17`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ProvisionTimings {
    pub ventoy_provision_ms: u64,
    pub write_ms: u64,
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
    execute_usb_provision_with_telemetry(
        drive,
        ventoy_archive,
        expected_ventoy_sha,
        iso_path,
        expected_iso_sha,
        false,
        progress,
    )
    .map(|_| ())
}

/// Provisions a confirmed USB drive, persists telemetry preference onto USB, and returns step timings (`P17`).
pub fn execute_usb_provision_with_telemetry(
    drive: &UsbDrive,
    ventoy_archive: &Path,
    expected_ventoy_sha: &str,
    iso_path: &Path,
    expected_iso_sha: &str,
    telemetry_enabled: bool,
    progress: &dyn Fn(i32, String),
) -> Result<ProvisionTimings, VelruError> {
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
        let t_ventoy = Instant::now();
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
        let ventoy_provision_ms = t_ventoy.elapsed().as_millis() as u64;
        let part1 = format!("{}1", verified_drive.device_path);
        verify_stable_target(&verified_drive, &discover_raw_drives()?)?;
        let mount = Command::new("udisksctl")
            .args(["mount", "-b", &part1])
            .output()
            .map_err(|e| {
                VelruError::new(ErrorCode::MountMismatch, format!("USB mount failed: {e}"))
            })?;
        // Desktop automount can win this race. Check the actual mounted source in either case.
        let t_write = Instant::now();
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
            crate::engine::write_managed_usb_payload_with_telemetry(
                Path::new(mount_path),
                iso_path,
                expected_iso_sha,
                crate::engine::EMBEDDED_VENTOY_JSON,
                "velru-oneclick-usb-v1",
                None,
                telemetry_enabled,
            )
        })();
        let write_ms = t_write.elapsed().as_millis() as u64;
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
        Ok(ProvisionTimings {
            ventoy_provision_ms,
            write_ms,
        })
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
        let t_ventoy = Instant::now();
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
        let ventoy_provision_ms = t_ventoy.elapsed().as_millis() as u64;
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
        let t_write = Instant::now();
        crate::engine::write_managed_usb_payload_with_telemetry(
            Path::new(&usb_root),
            iso_path,
            expected_iso_sha,
            crate::engine::EMBEDDED_VENTOY_JSON,
            "velru-oneclick-usb-v1",
            None,
            telemetry_enabled,
        )?;
        let write_ms = t_write.elapsed().as_millis() as u64;
        verify_stable_target(&verified_drive, &discover_raw_drives()?)?;
        Ok(ProvisionTimings {
            ventoy_provision_ms,
            write_ms,
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (verified_drive, telemetry_enabled);
        Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "USB provisioning on this OS is not supported yet",
        ))
    }
}

/// Collect a non-identifying host hardware & target-USB summary for Flasher telemetry (`P17`).
pub fn collect_flasher_hardware_summary(drive: Option<&UsbDrive>) -> TelemetryHardwareSummary {
    #[cfg(target_os = "linux")]
    {
        use velru_core::ports::DeviceProbe;
        if let Ok(inv) = velru_linux::LinuxDeviceProbe.inventory() {
            return velru_linux::collect_linux_hardware_summary(
                &inv,
                drive.map(|d| d.kname.as_str()),
                drive.map(|d| d.size_bytes),
            );
        }
    }
    #[cfg(target_os = "windows")]
    {
        use velru_core::telemetry::{round_ram_gib, sanitize_hardware_summary, usb_size_bucket};
        let ps = r#"$ErrorActionPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1 Name,Manufacturer,NumberOfLogicalProcessors
$gpu = Get-CimInstance Win32_VideoController | Select-Object -First 1 Name,PNPDeviceID
$board = Get-CimInstance Win32_BaseBoard | Select-Object -First 1 Manufacturer,Product
$os = Get-CimInstance Win32_OperatingSystem | Select-Object -First 1 Caption,BuildNumber,TotalVisibleMemorySize
$disks = @(Get-PhysicalDisk | Select-Object -ExpandProperty MediaType)
$sb = try { if (Confirm-SecureBootUEFI) { 'enabled' } else { 'disabled' } } catch { 'unknown' }
[pscustomobject]@{
  os_label = "$($os.Caption) ($($os.BuildNumber))"
  cpu_vendor = "$($cpu.Manufacturer)"
  cpu_model = "$($cpu.Name)"
  cpu_cores = [int]($cpu.NumberOfLogicalProcessors)
  gpu_pnp = "$($gpu.PNPDeviceID)"
  board_vendor = "$($board.Manufacturer)"
  board_model = "$($board.Product)"
  ram_kib = [uint64]($os.TotalVisibleMemorySize)
  disks = $disks
  secure_boot = $sb
} | ConvertTo-Json -Compress"#;
        if let Ok(out) = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps])
            .output()
        {
            if out.status.success() {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                    let mut storage_classes = Vec::new();
                    if let Some(arr) = v["disks"].as_array() {
                        for d in arr {
                            match d.as_str().unwrap_or("") {
                                "SSD" => storage_classes.push("sata_ssd".to_string()),
                                "HDD" => storage_classes.push("sata_hdd".to_string()),
                                "NVMe" => storage_classes.push("nvme".to_string()),
                                _ => {}
                            }
                        }
                    }
                    let cpu_v = v["cpu_vendor"].as_str().unwrap_or("unknown");
                    let cpu_vendor = if cpu_v.contains("AMD") {
                        "amd"
                    } else if cpu_v.contains("Intel") {
                        "intel"
                    } else {
                        "other"
                    }
                    .to_string();
                    let pnp = v["gpu_pnp"].as_str().unwrap_or("");
                    let gpu_pci_id = extract_windows_pci_id(pnp);
                    return sanitize_hardware_summary(TelemetryHardwareSummary {
                        os_family: "windows".to_string(),
                        os_label: v["os_label"].as_str().unwrap_or("Windows").to_string(),
                        arch: std::env::consts::ARCH.to_string(),
                        cpu_vendor,
                        cpu_model: v["cpu_model"].as_str().unwrap_or("unknown").to_string(),
                        cpu_cores: v["cpu_cores"].as_u64().unwrap_or(0).min(1024) as u16,
                        gpu_pci_id,
                        gpu_driver: "windows_wddm".to_string(),
                        display_backend: "windows".to_string(),
                        board_vendor: v["board_vendor"].as_str().unwrap_or("unknown").to_string(),
                        board_model: v["board_model"].as_str().unwrap_or("unknown").to_string(),
                        ram_gib: round_ram_gib(v["ram_kib"].as_u64().unwrap_or(0)),
                        storage_classes,
                        wifi_chipset: None,
                        firmware: if v["secure_boot"].as_str() == Some("unknown") {
                            "unknown".to_string()
                        } else {
                            "uefi".to_string()
                        },
                        secure_boot: v["secure_boot"].as_str().unwrap_or("unknown").to_string(),
                        usb_bus_speed: "unknown".to_string(),
                        usb_size_bucket: usb_size_bucket(drive.map(|d| d.size_bytes)),
                    });
                }
            }
        }
    }
    let _ = drive;
    TelemetryHardwareSummary::default()
}

/// Apply a verified Flasher package update (`pkg_path` already verified against signed `SHA256SUMS`) and spawn the updated app.
pub fn apply_verified_flasher_update(
    pkg_path: &Path,
    pkg_name: &str,
    version: &str,
) -> Result<bool, VelruError> {
    #[cfg(target_os = "windows")]
    let _ = pkg_name;
    velru_core::release::numeric_version(version)?;
    let update_dir = crate::engine::user_private_cache_dir()?
        .join("updates")
        .join(format!("v{version}"));
    let _ = fs::remove_dir_all(&update_dir);
    fs::create_dir_all(&update_dir).map_err(|e| {
        VelruError::new(
            ErrorCode::Io,
            format!("Failed creating update staging directory: {e}"),
        )
    })?;

    #[cfg(not(target_os = "windows"))]
    {
        use std::os::unix::fs::PermissionsExt;
        if pkg_name.ends_with(".AppImage") {
            let staged = update_dir.join(pkg_name);
            fs::copy(pkg_path, &staged).map_err(|e| {
                VelruError::new(ErrorCode::Io, format!("Failed staging AppImage: {e}"))
            })?;
            fs::set_permissions(&staged, fs::Permissions::from_mode(0o755)).map_err(|e| {
                VelruError::new(ErrorCode::Io, format!("Failed chmod AppImage: {e}"))
            })?;
            let launch_target = if let Some(curr) = std::env::var_os("APPIMAGE") {
                let curr_path = std::path::PathBuf::from(curr);
                let backup = curr_path.with_extension("AppImage.bak");
                let _ = fs::copy(&curr_path, backup);
                if fs::copy(&staged, &curr_path).is_ok() {
                    let _ = fs::set_permissions(&curr_path, fs::Permissions::from_mode(0o755));
                    curr_path
                } else {
                    staged
                }
            } else {
                staged
            };
            Command::new(launch_target).spawn().map_err(|e| {
                VelruError::new(
                    ErrorCode::CommandFailed,
                    format!("Failed starting updated AppImage: {e}"),
                )
            })?;
            return Ok(true);
        }
        if pkg_name.ends_with(".deb") {
            let status = Command::new("pkexec")
                .args(["dpkg", "-i"])
                .arg(pkg_path)
                .status()
                .map_err(|e| {
                    VelruError::new(
                        ErrorCode::CommandFailed,
                        format!("Failed running pkexec dpkg update: {e}"),
                    )
                })?;
            if !status.success() {
                return Err(VelruError::new(
                    ErrorCode::CommandFailed,
                    "Package upgrade was cancelled or failed",
                ));
            }
            Command::new("/usr/bin/velru-flasher")
                .spawn()
                .map_err(|e| {
                    VelruError::new(
                        ErrorCode::CommandFailed,
                        format!("Failed relaunching velru-flasher: {e}"),
                    )
                })?;
            return Ok(true);
        }
        let status = Command::new("tar")
            .arg("-xzf")
            .arg(pkg_path)
            .arg("-C")
            .arg(&update_dir)
            .status()
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::CommandFailed,
                    format!("Failed extracting verified tarball: {e}"),
                )
            })?;
        if !status.success() {
            return Err(VelruError::new(
                ErrorCode::CommandFailed,
                "Failed extracting verified Linux update archive",
            ));
        }
        let extracted_bin = find_flasher_binary(&update_dir).ok_or_else(|| {
            VelruError::new(
                ErrorCode::Io,
                "Updated archive did not contain velru-flasher executable",
            )
        })?;
        fs::set_permissions(&extracted_bin, fs::Permissions::from_mode(0o755)).map_err(|e| {
            VelruError::new(ErrorCode::Io, format!("Failed setting executable bit: {e}"))
        })?;
        let launch_target = if let Ok(curr_exe) = std::env::current_exe() {
            let tmp_new = curr_exe.with_extension("new");
            if fs::copy(&extracted_bin, &tmp_new).is_ok()
                && fs::set_permissions(&tmp_new, fs::Permissions::from_mode(0o755)).is_ok()
                && fs::rename(&tmp_new, &curr_exe).is_ok()
            {
                curr_exe
            } else {
                let _ = fs::remove_file(&tmp_new);
                extracted_bin
            }
        } else {
            extracted_bin
        };
        Command::new(launch_target).spawn().map_err(|e| {
            VelruError::new(
                ErrorCode::CommandFailed,
                format!("Failed launching updated Flasher: {e}"),
            )
        })?;
        Ok(true)
    }

    #[cfg(target_os = "windows")]
    {
        let zip_esc = pkg_path.to_string_lossy().replace('\'', "''");
        let dir_esc = update_dir.to_string_lossy().replace('\'', "''");
        let expand =
            format!("Expand-Archive -LiteralPath '{zip_esc}' -DestinationPath '{dir_esc}' -Force");
        let st = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &expand])
            .status()
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::CommandFailed,
                    format!("Failed extracting verified Windows zip: {e}"),
                )
            })?;
        if !st.success() {
            return Err(VelruError::new(
                ErrorCode::CommandFailed,
                "Failed extracting verified Windows update",
            ));
        }
        let new_exe = update_dir.join("velru-flasher.exe");
        if !new_exe.is_file() {
            return Err(VelruError::new(
                ErrorCode::Io,
                "Verified Windows zip missing velru-flasher.exe",
            ));
        }
        if let Ok(curr_exe) = std::env::current_exe() {
            let pid = std::process::id();
            let src_esc = new_exe.to_string_lossy().replace('\'', "''");
            let dst_esc = curr_exe.to_string_lossy().replace('\'', "''");
            let swap_ps = format!(
                "Wait-Process -Id {pid} -ErrorAction SilentlyContinue; try {{ Copy-Item -LiteralPath '{src_esc}' -Destination '{dst_esc}' -Force; Start-Process -FilePath '{dst_esc}' }} catch {{ Start-Process -FilePath '{src_esc}' }}"
            );
            Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-WindowStyle",
                    "Hidden",
                    "-Command",
                    &swap_ps,
                ])
                .spawn()
                .map_err(|e| {
                    VelruError::new(
                        ErrorCode::CommandFailed,
                        format!("Failed scheduling Windows relaunch: {e}"),
                    )
                })?;
            return Ok(true);
        }
        Command::new(new_exe).spawn().map_err(|e| {
            VelruError::new(
                ErrorCode::CommandFailed,
                format!("Failed launching updated Windows Flasher: {e}"),
            )
        })?;
        Ok(true)
    }
}

#[cfg(not(target_os = "windows"))]
fn find_flasher_binary(dir: &Path) -> Option<std::path::PathBuf> {
    let direct = dir.join("velru-flasher");
    if direct.is_file() {
        return Some(direct);
    }
    let apprun = dir.join("AppRun");
    if apprun.is_file() {
        return Some(apprun);
    }
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if let Some(found) = find_flasher_binary(&p) {
                return Some(found);
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn extract_windows_pci_id(pnp: &str) -> Option<String> {
    let upper = pnp.to_ascii_uppercase();
    let v_idx = upper.find("VEN_")?;
    let d_idx = upper.find("DEV_")?;
    let ven = upper.get(v_idx + 4..v_idx + 8)?;
    let dev = upper.get(d_idx + 4..d_idx + 8)?;
    velru_core::telemetry::normalize_pci_id(ven, dev)
}
