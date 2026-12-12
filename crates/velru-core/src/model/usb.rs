//! Sealed USB provenance identity and mount capability types (`S-02`, §5.3).

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, VelruError};

/// Kernel block device major:minor pair (`dev_t` identity in sysfs and mountinfo).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DevNo {
    pub major: u32,
    pub minor: u32,
}

impl fmt::Display for DevNo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.major, self.minor)
    }
}

impl FromStr for DevNo {
    type Err = VelruError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        let (maj, min) = trimmed.split_once(':').ok_or_else(|| {
            VelruError::new(
                ErrorCode::Io,
                format!("Invalid major:minor device number: {trimmed:?}"),
            )
        })?;
        let major = maj.parse::<u32>().map_err(|_| {
            VelruError::new(ErrorCode::Io, format!("Invalid device major: {maj:?}"))
        })?;
        let minor = min.parse::<u32>().map_err(|_| {
            VelruError::new(ErrorCode::Io, format!("Invalid device minor: {min:?}"))
        })?;
        Ok(Self { major, minor })
    }
}

/// Provisioned identity marker stored on USB (`/state/usb-identity.json`).
/// Never used as sole proof of boot source (`S-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbIdentityMarker {
    pub schema_version: u32,
    pub marker_id: String,
    pub expected_part_uuid: Option<String>,
}

/// Verified provenance metadata binding a Ventoy boot USB disk, data partition, and mapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbIdentity {
    pub disk_kname: String,
    pub disk_devno: DevNo,
    pub data_part_kname: String,
    pub data_part_devno: DevNo,
    pub efi_part_kname: String,
    pub efi_part_devno: DevNo,
    pub dm_ventoy_part_devno: DevNo,
    pub dm_ventoy_iso_devno: Option<DevNo>,
    pub fstype: String,
    pub fs_uuid: Option<String>,
    pub part_uuid: Option<String>,
    pub transport: String,
    pub marker_id: Option<String>,
}

/// Capability token proving the boot USB data partition was unambiguously identified.
///
/// Private fields and non-public constructor enforce `S-02` / §5.3: frontends cannot
/// deserialize or construct this type without going through [`crate::policy::identify_boot_usb`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUsbSession {
    identity: UsbIdentity,
    mountpoint: Option<PathBuf>,
    generation: u64,
}

impl VerifiedUsbSession {
    /// Crate-private minting entry point invoked exclusively by verified provenance policy.
    pub(crate) fn new(identity: UsbIdentity, mountpoint: Option<PathBuf>, generation: u64) -> Self {
        Self {
            identity,
            mountpoint,
            generation,
        }
    }

    pub(crate) fn with_mountpoint(&self, mountpoint: PathBuf) -> Self {
        Self {
            identity: self.identity.clone(),
            mountpoint: Some(mountpoint),
            generation: self.generation.saturating_add(1),
        }
    }

    pub fn identity(&self) -> &UsbIdentity {
        &self.identity
    }

    pub fn mountpoint(&self) -> Option<&Path> {
        self.mountpoint.as_deref()
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }
}

/// Unverified mount result returned by a platform adapter; `velru-core` promotes it into
/// [`VerifiedMount`] only after revalidating device identity and mount options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawMountObservation {
    pub mountpoint: PathBuf,
    pub devno: DevNo,
    pub fstype: String,
    pub writable: bool,
}

/// Sealed capability representing a single verified mount of [`VerifiedUsbSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMount {
    mountpoint: PathBuf,
    devno: DevNo,
    fstype: String,
    writable: bool,
}

impl VerifiedMount {
    /// Promote an adapter observation only when its device number and target match `session`.
    pub(crate) fn verify_from(
        session: &VerifiedUsbSession,
        expected_target: &Path,
        obs: RawMountObservation,
        require_writable: bool,
    ) -> Result<Self, VelruError> {
        if obs.mountpoint != expected_target {
            return Err(VelruError::new(
                ErrorCode::MountMismatch,
                format!(
                    "Mounted path mismatch: expected {}, got {}",
                    expected_target.display(),
                    obs.mountpoint.display()
                ),
            ));
        }
        let id = session.identity();
        if obs.devno != id.data_part_devno && obs.devno != id.dm_ventoy_part_devno {
            return Err(VelruError::new(
                ErrorCode::MountMismatch,
                format!(
                    "Mounted device {} does not match verified USB data partition ({} / {})",
                    obs.devno, id.data_part_devno, id.dm_ventoy_part_devno
                ),
            ));
        }
        if require_writable && !obs.writable {
            return Err(VelruError::new(
                ErrorCode::UsbReadOnly,
                "Verified USB data partition mounted read-only",
            ));
        }
        Ok(Self {
            mountpoint: obs.mountpoint,
            devno: obs.devno,
            fstype: obs.fstype,
            writable: obs.writable,
        })
    }

    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    pub fn devno(&self) -> DevNo {
        self.devno
    }

    pub fn fstype(&self) -> &str {
        &self.fstype
    }

    pub fn is_writable(&self) -> bool {
        self.writable
    }
}
