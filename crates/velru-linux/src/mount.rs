//! Controlled single-mount USB adapter and symlink/device-ID path containment (`P2-04`, `S-02`).

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use velru_core::error::{ErrorCode, VelruError};
use velru_core::model::{DevNo, RawMountObservation, VerifiedMount, VerifiedUsbSession};
use velru_core::policy::{resolve_readable_under_verified_root, resolve_under_verified_root};
use velru_core::ports::UsbMountPort;

use crate::fs_stat::statvfs_available_bytes;
use crate::sysfs::parse_mountinfo;

/// Production Linux mount adapter targeting `/dev/mapper/VentoyPart` only.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxMountAdapter;

fn verify_no_symlink_components(path: &Path) -> Result<(), VelruError> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        if comp == Component::RootDir {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(VelruError::new(
                        ErrorCode::MountMismatch,
                        format!("Refusing symlink along mount path: {}", cur.display()),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(VelruError::new(
                    ErrorCode::Io,
                    format!("Failed checking {}: {err}", cur.display()),
                ));
            }
        }
    }
    Ok(())
}

/// Resolve `rel` safely inside a mounted [`VerifiedUsbSession`] for writable targets (`bootable/images/...`, `state/...`, `ventoy/...`).
pub fn safe_open_target_path(
    session: &VerifiedUsbSession,
    verified_mount: &VerifiedMount,
    rel: &str,
) -> Result<PathBuf, VelruError> {
    safe_resolve_managed_path(session, verified_mount, rel, true)
}

/// Resolve `rel` safely inside a mounted [`VerifiedUsbSession`] for read-only inspection (including `bootable/velru-launcher.iso`).
pub fn safe_open_read_path(
    session: &VerifiedUsbSession,
    verified_mount: &VerifiedMount,
    rel: &str,
) -> Result<PathBuf, VelruError> {
    safe_resolve_managed_path(session, verified_mount, rel, false)
}

fn safe_resolve_managed_path(
    session: &VerifiedUsbSession,
    verified_mount: &VerifiedMount,
    rel: &str,
    writable: bool,
) -> Result<PathBuf, VelruError> {
    let full = if writable {
        resolve_under_verified_root(session, rel)?
    } else {
        resolve_readable_under_verified_root(session, rel)?
    };
    let root = verified_mount.mountpoint();
    let root_meta = fs::symlink_metadata(root).map_err(|e| {
        VelruError::new(
            ErrorCode::MountMismatch,
            format!("Mount root {} unavailable: {e}", root.display()),
        )
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(VelruError::new(
            ErrorCode::MountMismatch,
            format!("Mount root {} is not a real directory", root.display()),
        ));
    }
    let root_dev = root_meta.dev();

    let mut cur = root.to_path_buf();
    let rel_tail = full.strip_prefix(root).map_err(|_| {
        VelruError::new(
            ErrorCode::InvalidManagedPath,
            "Resolved path escaped verified mount root",
        )
    })?;

    for comp in rel_tail.components() {
        cur.push(comp.as_os_str());
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(VelruError::new(
                        ErrorCode::InvalidManagedPath,
                        format!(
                            "Refusing symlink inside managed USB tree: {}",
                            cur.display()
                        ),
                    ));
                }
                if meta.dev() != root_dev {
                    return Err(VelruError::new(
                        ErrorCode::MountMismatch,
                        format!(
                            "Device boundary crossed at {} inside managed USB tree",
                            cur.display()
                        ),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Nonexistent leaf or subdirectory is valid before creation; check remaining names only.
            }
            Err(err) => {
                return Err(VelruError::new(
                    ErrorCode::Io,
                    format!("Failed inspecting {}: {err}", cur.display()),
                ));
            }
        }
    }

    Ok(full)
}

impl UsbMountPort for LinuxMountAdapter {
    fn mount_data_partition(
        &self,
        session: &VerifiedUsbSession,
        target_dir: &Path,
        read_write: bool,
    ) -> Result<RawMountObservation, VelruError> {
        verify_no_symlink_components(target_dir)?;
        fs::create_dir_all(target_dir).map_err(|e| {
            VelruError::new(
                ErrorCode::Io,
                format!("Failed creating {}: {e}", target_dir.display()),
            )
        })?;
        let dir_meta = fs::symlink_metadata(target_dir).map_err(|e| {
            VelruError::new(
                ErrorCode::Io,
                format!("Failed inspecting target mountpoint: {e}"),
            )
        })?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(VelruError::new(
                ErrorCode::MountMismatch,
                format!("{} is not a real directory", target_dir.display()),
            ));
        }

        let mapper_node = Path::new("/dev/mapper/VentoyPart");
        if !mapper_node.exists() {
            return Err(VelruError::new(
                ErrorCode::UsbIdentityMissing,
                "/dev/mapper/VentoyPart is missing",
            ));
        }

        let fstype = match session.identity().fstype.as_str() {
            "exfat" => "exfat",
            "ext4" => "ext4",
            other => {
                return Err(VelruError::new(
                    ErrorCode::MountMismatch,
                    format!("Unsupported USB data partition filesystem {other:?}"),
                ));
            }
        };

        let opts = match (fstype, read_write) {
            ("exfat", true) => "rw,umask=022,nodev,nosuid,noexec",
            ("exfat", false) => "ro,umask=022,nodev,nosuid,noexec",
            ("ext4", true) => "rw,nodev,nosuid,noexec",
            ("ext4", false) => "ro,nodev,nosuid,noexec",
            _ => unreachable!(),
        };

        let out = Command::new("mount")
            .args(["-t", fstype, "-o", opts])
            .arg(mapper_node)
            .arg(target_dir)
            .output()
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::CommandFailed,
                    format!("Failed spawning mount: {e}"),
                )
            })?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(VelruError::new(
                ErrorCode::CommandFailed,
                format!("mount {} failed: {stderr}", target_dir.display()),
            ));
        }

        let mountinfo = fs::read_to_string("/proc/self/mountinfo").map_err(|e| {
            VelruError::new(ErrorCode::Io, format!("Failed re-reading mountinfo: {e}"))
        })?;
        let entries = parse_mountinfo(&mountinfo)?;
        let matching: Vec<_> = entries
            .into_iter()
            .filter(|m| m.mountpoint == target_dir)
            .collect();
        if matching.len() != 1 {
            return Err(VelruError::new(
                ErrorCode::MountMismatch,
                format!(
                    "Expected 1 mount at {}, observed {}",
                    target_dir.display(),
                    matching.len()
                ),
            ));
        }
        let mounted = &matching[0];
        let devno: DevNo = mounted.devno;
        Ok(RawMountObservation {
            mountpoint: mounted.mountpoint.clone(),
            devno,
            fstype: mounted.fstype.clone(),
            writable: mounted.is_read_write(),
        })
    }

    fn unmount_data_partition(&self, target_dir: &Path) -> Result<(), VelruError> {
        verify_no_symlink_components(target_dir)?;
        let out = Command::new("/usr/bin/timeout")
            .args(["--kill-after=2s", "15s", "umount"])
            .arg(target_dir)
            .output()
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::CommandFailed,
                    format!("Failed spawning umount: {e}"),
                )
            })?;
        if !out.status.success() {
            if out.status.code() == Some(124) || out.status.code() == Some(137) {
                return Err(VelruError::new(
                    ErrorCode::CommandFailed,
                    format!(
                        "Timed out unmounting {} (USB writeback or busy files); check state before retrying.",
                        target_dir.display()
                    ),
                ));
            }
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(VelruError::new(
                ErrorCode::CommandFailed,
                format!("umount {} failed: {stderr}", target_dir.display()),
            ));
        }
        Ok(())
    }

    fn free_bytes(&self, mountpoint: &Path) -> Result<u64, VelruError> {
        let bytes = statvfs_available_bytes(mountpoint)?;
        if mountpoint == Path::new("/run/velru/data") {
            FREE_MIB.store(bytes / 1048576, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(bytes)
    }
}

// Populated only by the existing USB capacity probe. Health IPC never
// performs synchronous filesystem I/O against a potentially blocked drive.
pub(crate) static FREE_MIB: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(u64::MAX);
