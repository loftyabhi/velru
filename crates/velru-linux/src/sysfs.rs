//! Read-only Linux `/proc`, `/sys/class/block`, and `/run/udev/data` probe (`P2-02`, `P2-03`).

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use velru_core::error::{ErrorCode, VelruError};
use velru_core::model::system::ObservedUsbMarker;
use velru_core::model::{
    Architecture, BlockDeviceSnapshot, BootMode, DevNo, FirmwareMode, Inventory, LiveMediaBacking,
    MdArraySnapshot, MemoryInfo, MountEntry, SecureBootState, SwapEntry, TransportKind,
    UsbIdentityMarker,
};
use velru_core::policy::EXPECTED_DATA_MOUNTPOINT;
use velru_core::ports::DeviceProbe;

const MAX_MARKER_JSON_BYTES: usize = 64 * 1024;
const SECTOR_BYTES: u64 = 512;

/// Production Linux sysfs/procfs probe.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxDeviceProbe;

impl DeviceProbe for LinuxDeviceProbe {
    fn inventory(&self) -> Result<Inventory, VelruError> {
        collect_linux_inventory()
    }
}

/// Collect a complete read-only inventory from live Linux kernel interfaces.
pub fn collect_linux_inventory() -> Result<Inventory, VelruError> {
    let architecture = match std::env::consts::ARCH {
        "x86_64" => Architecture::X86_64,
        other => Architecture::Other(other.to_string()),
    };
    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_else(|_| "unknown".to_string())
        .trim()
        .to_string();
    let cmdline = fs::read_to_string("/proc/cmdline")
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Failed reading /proc/cmdline: {e}")))?
        .trim()
        .to_string();

    let firmware = if Path::new("/sys/firmware/efi").is_dir() {
        FirmwareMode::Uefi
    } else {
        FirmwareMode::Bios
    };
    let secure_boot = read_secure_boot_state(firmware);

    let meminfo_raw = fs::read_to_string("/proc/meminfo").map_err(|e| {
        VelruError::new(ErrorCode::Io, format!("Failed reading /proc/meminfo: {e}"))
    })?;
    let memory = parse_meminfo(&meminfo_raw)?;

    let mountinfo_raw = fs::read_to_string("/proc/self/mountinfo").map_err(|e| {
        VelruError::new(
            ErrorCode::Io,
            format!("Failed reading /proc/self/mountinfo: {e}"),
        )
    })?;
    let mounts = parse_mountinfo(&mountinfo_raw)?;

    let swaps_raw = fs::read_to_string("/proc/swaps").unwrap_or_default();
    let swaps = parse_swaps(&swaps_raw);

    let mdstat_arrays = match fs::read_to_string("/proc/mdstat") {
        Ok(raw) => parse_mdstat(&raw),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(err) => {
            return Err(VelruError::new(
                ErrorCode::Io,
                format!("Failed reading /proc/mdstat: {err}"),
            ));
        }
    };

    let live_medium = find_live_medium(&mounts);
    let boot_mode = detect_boot_mode(&cmdline, live_medium.as_ref());
    let blocks = scan_sysfs_blocks()?;
    let observed_markers = collect_observed_markers(&mounts);

    Ok(Inventory {
        architecture,
        kernel_release,
        cmdline,
        firmware,
        secure_boot,
        boot_mode,
        memory,
        mounts,
        swaps,
        mdstat_arrays,
        blocks,
        live_medium,
        observed_markers,
    })
}

fn read_secure_boot_state(firmware: FirmwareMode) -> SecureBootState {
    if firmware != FirmwareMode::Uefi {
        return SecureBootState::Unknown;
    }
    let path =
        Path::new("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c");
    let Ok(bytes) = fs::read(path) else {
        return SecureBootState::Unknown;
    };
    // EFI variable format: 4-byte attribute header followed by 1-byte value (`0` or `1`).
    match bytes.get(4) {
        Some(1) => SecureBootState::Enabled,
        Some(0) => SecureBootState::Disabled,
        _ => SecureBootState::Unknown,
    }
}

/// Parse `MemTotal` and `MemAvailable` from `/proc/meminfo` (in KiB).
pub fn parse_meminfo(raw: &str) -> Result<MemoryInfo, VelruError> {
    let mut total_kib = None;
    let mut available_kib = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kib = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            available_kib = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        }
    }
    Ok(MemoryInfo {
        total_kib: total_kib
            .ok_or_else(|| VelruError::new(ErrorCode::Io, "MemTotal missing from /proc/meminfo"))?,
        available_kib: available_kib.unwrap_or(0),
    })
}

/// Unescape Linux mountinfo octal sequences such as `\040` (space).
pub fn unescape_mount_field(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &bytes[i + 1..i + 4];
            if oct.iter().all(|b| (b'0'..=b'7').contains(b)) {
                if let Ok(s) = std::str::from_utf8(oct) {
                    if let Ok(val) = u8::from_str_radix(s, 8) {
                        out.push(val);
                        i += 4;
                        continue;
                    }
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse `/proc/self/mountinfo` rows cleanly, handling optional tagged fields before `-`.
pub fn parse_mountinfo(raw: &str) -> Result<Vec<MountEntry>, VelruError> {
    let mut entries = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((left, right)) = trimmed.split_once(" - ") else {
            continue;
        };
        let lparts: Vec<&str> = left.split_whitespace().collect();
        let rparts: Vec<&str> = right.split_whitespace().collect();
        if lparts.len() < 6 || rparts.len() < 3 {
            continue;
        }
        let mount_id = lparts[0].parse::<u64>().unwrap_or(0);
        let parent_id = lparts[1].parse::<u64>().unwrap_or(0);
        let devno: DevNo = lparts[2].parse()?;
        let root = unescape_mount_field(lparts[3]);
        let mountpoint = PathBuf::from(unescape_mount_field(lparts[4]));
        let mount_options = lparts[5].split(',').map(str::to_string).collect();

        let fstype = rparts[0].to_string();
        let source = unescape_mount_field(rparts[1]);
        let super_options = rparts[2].split(',').map(str::to_string).collect();

        entries.push(MountEntry {
            mount_id,
            parent_id,
            devno,
            root,
            mountpoint,
            mount_options,
            fstype,
            source,
            super_options,
        });
    }
    Ok(entries)
}

/// Parse `/proc/swaps` active swap lines (skipping header).
pub fn parse_swaps(raw: &str) -> Vec<SwapEntry> {
    let mut out = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        if idx == 0 {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 {
            out.push(SwapEntry {
                filename: cols[0].to_string(),
                swap_type: cols[1].to_string(),
                size_kib: cols[2].parse().unwrap_or(0),
                used_kib: cols[3].parse().unwrap_or(0),
            });
        }
    }
    out
}

/// Parse `/proc/mdstat` for any active `md*` arrays.
pub fn parse_mdstat(raw: &str) -> Vec<MdArraySnapshot> {
    raw.lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let (name, _) = trimmed.split_once(':')?;
            let clean = name.trim();
            if clean.starts_with("md") && trimmed.contains("active") {
                Some(MdArraySnapshot {
                    name: clean.to_string(),
                    raw_line: trimmed.to_string(),
                })
            } else {
                None
            }
        })
        .collect()
}

fn find_live_medium(mounts: &[MountEntry]) -> Option<LiveMediaBacking> {
    for candidate in ["/run/live/medium", "/usr/lib/live/mount/medium"] {
        if let Some(m) = mounts.iter().find(|m| m.mountpoint == Path::new(candidate)) {
            return Some(LiveMediaBacking {
                mountpoint: m.mountpoint.clone(),
                source: m.source.clone(),
                fstype: m.fstype.clone(),
                devno: m.devno,
            });
        }
    }
    None
}

/// Derive `Normal` vs `ToRam` mode from cmdline and live medium filesystem (`P1-05`).
pub fn detect_boot_mode(cmdline: &str, live_medium: Option<&LiveMediaBacking>) -> BootMode {
    let has_toram = cmdline.split_whitespace().any(|t| t == "toram");
    if has_toram {
        if let Some(lm) = live_medium {
            if lm.fstype == "tmpfs" {
                return BootMode::ToRam;
            }
        }
        return BootMode::ToRam;
    }
    if let Some(lm) = live_medium {
        if lm.fstype == "tmpfs" {
            return BootMode::ToRam;
        }
        if lm.fstype == "iso9660" {
            return BootMode::Normal;
        }
    }
    if cmdline.split_whitespace().any(|t| t == "boot=live") {
        BootMode::Normal
    } else {
        BootMode::Unknown
    }
}

/// Unescape udev `E:` values using `\xHH` hex escapes.
pub fn unescape_udev_value(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1] == b'x' {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 2..i + 4]) {
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse key-value `E:KEY=VAL` entries from `/run/udev/data/b<maj>:<min>`.
pub fn parse_udev_data(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in raw.lines() {
        if let Some(kv) = line.strip_prefix("E:") {
            if let Some((k, v)) = kv.split_once('=') {
                map.insert(k.to_string(), unescape_udev_value(v));
            }
        }
    }
    map
}

fn infer_transport(
    kname: &str,
    sys_block_path: &Path,
    udev: &HashMap<String, String>,
) -> TransportKind {
    if kname.starts_with("dm-") {
        return TransportKind::DeviceMapper;
    }
    if kname.starts_with("loop") {
        return TransportKind::Loop;
    }
    if let Some(bus) = udev.get("ID_BUS") {
        match bus.as_str() {
            "usb" => return TransportKind::Usb,
            "ata" | "scsi" => {
                // Fall through to sysfs symlink check to distinguish USB-attached SCSI (`usb`) vs SATA.
            }
            _ => {}
        }
    }
    if let Ok(real) = fs::canonicalize(sys_block_path) {
        let s = real.to_string_lossy();
        if s.contains("/usb") {
            return TransportKind::Usb;
        }
        if s.contains("/nvme") {
            return TransportKind::Nvme;
        }
        if s.contains("/ata") {
            return TransportKind::SataOrAta;
        }
        if s.contains("/virtio") {
            return TransportKind::Virtio;
        }
    }
    TransportKind::Other
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn list_dir_names(dir: &Path) -> Vec<String> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = rd
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    names
}

fn scan_sysfs_blocks() -> Result<Vec<BlockDeviceSnapshot>, VelruError> {
    let block_dir = Path::new("/sys/class/block");
    let entries = fs::read_dir(block_dir).map_err(|e| {
        VelruError::new(
            ErrorCode::Io,
            format!("Failed listing /sys/class/block: {e}"),
        )
    })?;

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let Some(kname) = entry.file_name().into_string().ok() else {
            continue;
        };
        // Ignore unused ram/zram virtual noise devices.
        if kname.starts_with("ram") || kname.starts_with("zram") {
            continue;
        }
        let dev_path = entry.path();
        let Some(dev_raw) = read_trimmed(&dev_path.join("dev")) else {
            continue;
        };
        let Ok(devno) = dev_raw.parse::<DevNo>() else {
            continue;
        };

        let size_sectors = read_trimmed(&dev_path.join("size"))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let size_bytes = size_sectors.saturating_mul(SECTOR_BYTES);
        let read_only = read_trimmed(&dev_path.join("ro")).as_deref() == Some("1");
        let removable = read_trimmed(&dev_path.join("removable")).as_deref() == Some("1");
        let partition_number =
            read_trimmed(&dev_path.join("partition")).and_then(|s| s.parse::<u32>().ok());
        let is_partition = partition_number.is_some();

        let parent_kname = if is_partition {
            fs::canonicalize(&dev_path).ok().and_then(|p| {
                p.parent()
                    .and_then(|pp| pp.file_name())
                    .map(|n| n.to_string_lossy().into_owned())
            })
        } else {
            None
        };

        let dm_name = read_trimmed(&dev_path.join("dm/name"));
        let dm_uuid = read_trimmed(&dev_path.join("dm/uuid"));
        let slaves = list_dir_names(&dev_path.join("slaves"));
        let holders = list_dir_names(&dev_path.join("holders"));

        let udev_path =
            Path::new("/run/udev/data").join(format!("b{}:{}", devno.major, devno.minor));
        let udev = fs::read_to_string(&udev_path)
            .map(|s| parse_udev_data(&s))
            .unwrap_or_default();

        let mut fstype = udev.get("ID_FS_TYPE").cloned();
        let mut label = udev
            .get("ID_FS_LABEL_ENC")
            .cloned()
            .or_else(|| udev.get("ID_FS_LABEL").cloned());
        let mut fs_uuid = udev.get("ID_FS_UUID").cloned();
        let mut part_uuid = udev.get("ID_PART_ENTRY_UUID").cloned();

        let dev_node = Path::new("/dev").join(&kname);
        let dev_node_rdev = read_block_node_rdev(&dev_node);

        // In minimal environments or when Ventoy/initramfs rules omit udev DB fields on a
        // partition/mapper, fall back safely to fixed-arg `blkid` ONLY when `/dev/<kname>`
        // actually points to the same kernel `devno` (`S-02`: Ventoy replaces `/dev/<usb>2`
        // with `/dev/mapper/ventoy`).
        if (fstype.is_none() || label.is_none() || fs_uuid.is_none())
            && size_bytes > 0
            && (is_partition || dm_name.is_some())
            && dev_node_rdev == Some(devno)
        {
            if let Some(blkid_kv) = probe_blkid_export(&dev_node) {
                fstype = fstype.or_else(|| blkid_kv.get("TYPE").cloned());
                label = label.or_else(|| blkid_kv.get("LABEL").cloned());
                fs_uuid = fs_uuid.or_else(|| blkid_kv.get("UUID").cloned());
                part_uuid = part_uuid.or_else(|| blkid_kv.get("PARTUUID").cloned());
            }
        }

        let transport = infer_transport(&kname, &dev_path, &udev);
        let serial = udev
            .get("ID_SERIAL_SHORT")
            .cloned()
            .or_else(|| read_trimmed(&dev_path.join("device/serial")));
        let wwn = udev.get("ID_WWN").cloned();

        out.push(BlockDeviceSnapshot {
            kname,
            devno,
            dev_node_rdev,
            size_bytes,
            is_partition,
            partition_number,
            parent_kname,
            dm_name,
            dm_uuid,
            slaves,
            holders,
            removable,
            read_only,
            transport,
            fstype,
            label,
            fs_uuid,
            part_uuid,
            serial,
            wwn,
        });
    }

    out.sort_by(|a, b| a.kname.cmp(&b.kname));
    Ok(out)
}

fn read_block_node_rdev(dev_node: &Path) -> Option<DevNo> {
    let meta = fs::metadata(dev_node).ok()?;
    if !meta.file_type().is_block_device() {
        return None;
    }
    let rdev = meta.rdev();
    Some(DevNo {
        major: libc::major(rdev),
        minor: libc::minor(rdev),
    })
}

fn probe_blkid_export(dev_node: &Path) -> Option<HashMap<String, String>> {
    let mut out = None;
    for bin in ["blkid", "/sbin/blkid", "/usr/sbin/blkid"] {
        match Command::new(bin)
            .args(["-o", "export", "-p"])
            .arg(dev_node)
            .output()
        {
            Ok(res) => {
                out = Some(res);
                break;
            }
            Err(_) => continue,
        }
    }
    let out = out?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut map = HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    Some(map)
}

fn collect_observed_markers(mounts: &[MountEntry]) -> Vec<ObservedUsbMarker> {
    let mut markers = Vec::new();
    for m in mounts {
        if matches!(m.fstype.as_str(), "exfat" | "ext4" | "vfat")
            && (m.mountpoint == Path::new(EXPECTED_DATA_MOUNTPOINT)
                || m.source.contains("VentoyPart"))
        {
            if let Some(marker) = read_bounded_marker(&m.mountpoint.join("state/usb-identity.json"))
            {
                markers.push(ObservedUsbMarker {
                    source_devno: m.devno,
                    mountpoint: m.mountpoint.clone(),
                    marker,
                });
            }
        }
    }
    markers
}

/// Read an optional USB identity marker file with symlink rejection and strict 64 KiB cap (`S-04`).
pub fn read_bounded_marker(path: &Path) -> Option<UsbIdentityMarker> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_MARKER_JSON_BYTES as u64
    {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take((MAX_MARKER_JSON_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > MAX_MARKER_JSON_BYTES {
        return None;
    }
    // Verify parent directory/root wasn't changed to a different filesystem mid-read if possible.
    if let Ok(fmeta) = fs::symlink_metadata(path) {
        if fmeta.dev() != meta.dev() || fmeta.ino() != meta.ino() {
            return None;
        }
    }
    serde_json::from_slice(&buf).ok()
}
