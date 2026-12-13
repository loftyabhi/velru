//! Path containment, ASCII managed naming, case-collision, and protected-file guard (`P2-04`, `S-03`).

use std::collections::HashSet;
use std::path::PathBuf;

use crate::error::{ErrorCode, VelruError};
use crate::model::VerifiedUsbSession;

/// Default runtime mountpoint for the verified Ventoy data partition (§5.1).
pub const EXPECTED_DATA_MOUNTPOINT: &str = "/run/velru/data";

const MAX_REL_PATH_LEN: usize = 200;

const ALLOWED_TOP_DIRS: &[&str] = &[
    "bootable",
    "downloads",
    "imports",
    "state",
    "catalogue",
    "logs",
    "quarantine",
    "ventoy",
];

const WINDOWS_RESERVED_STEMS: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

const FORBIDDEN_CHARS: &[char] = &['\\', ':', '*', '?', '"', '<', '>', '|'];

/// Validate a relative managed path on the USB data partition (§5.1).
///
/// Rejects:
/// - empty/absolute paths or `..` / `.` segments
/// - non-ASCII characters, control characters, NUL bytes, Windows/exFAT forbidden characters
/// - trailing spaces/dots or Windows reserved device names (`CON`, `NUL`, `COM1`, ...)
/// - writes outside managed top-level directories
/// - writes to the protected launcher ISO (`/bootable/velru-launcher.iso`) or `VTOYEFI`
pub fn validate_managed_rel_path(rel: &str) -> Result<String, VelruError> {
    validate_managed_rel_path_inner(rel, true)
}

/// Validate a relative managed path strictly for read-only inspection (`file_exists` / `stream_sha256`),
/// allowing reads of the protected baseline launcher.
pub fn validate_readable_managed_rel_path(rel: &str) -> Result<String, VelruError> {
    validate_managed_rel_path_inner(rel, false)
}

/// Validate a user-staged local USB ISO path strictly under `imports/` or `downloads/` (`P9-02`).
pub fn validate_local_import_rel_path(rel: &str) -> Result<String, VelruError> {
    let clean = validate_managed_rel_path(rel)?;
    if !(clean.starts_with("imports/") || clean.starts_with("downloads/"))
        || !clean.to_ascii_lowercase().ends_with(".iso")
    {
        return Err(VelruError::new(
            ErrorCode::InvalidManagedPath,
            "Local ISO import path must end with `.iso` inside `imports/` or `downloads/`",
        ));
    }
    Ok(clean)
}

fn validate_managed_rel_path_inner(rel: &str, writable: bool) -> Result<String, VelruError> {
    if rel.is_empty() || rel.len() > MAX_REL_PATH_LEN {
        return Err(VelruError::new(
            ErrorCode::InvalidManagedPath,
            format!("Managed path length out of bounds (1..={MAX_REL_PATH_LEN})"),
        ));
    }
    if rel.starts_with('/') || rel.ends_with('/') {
        return Err(VelruError::new(
            ErrorCode::InvalidManagedPath,
            "Managed path must be relative with no leading or trailing slash",
        ));
    }
    if !rel.is_ascii() || rel.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(VelruError::new(
            ErrorCode::InvalidManagedPath,
            "Managed path must contain non-whitespace printable ASCII characters only",
        ));
    }
    if rel.chars().any(|c| FORBIDDEN_CHARS.contains(&c)) {
        return Err(VelruError::new(
            ErrorCode::InvalidManagedPath,
            "Managed path contains forbidden exFAT/Windows path characters",
        ));
    }

    let segments: Vec<&str> = rel.split('/').collect();
    if segments
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        return Err(VelruError::new(
            ErrorCode::InvalidManagedPath,
            "Managed path contains empty, '.', or '..' traversal segment",
        ));
    }

    for seg in &segments {
        if seg.ends_with(' ') || seg.ends_with('.') {
            return Err(VelruError::new(
                ErrorCode::InvalidManagedPath,
                format!("Path segment {seg:?} ends with space or dot"),
            ));
        }
        let stem = seg.split('.').next().unwrap_or("");
        if WINDOWS_RESERVED_STEMS
            .iter()
            .any(|res| res.eq_ignore_ascii_case(stem))
        {
            return Err(VelruError::new(
                ErrorCode::InvalidManagedPath,
                format!("Path segment {seg:?} uses a reserved device name"),
            ));
        }
    }

    let top = segments[0];
    if !ALLOWED_TOP_DIRS
        .iter()
        .any(|dir| dir.eq_ignore_ascii_case(top))
    {
        return Err(VelruError::new(
            ErrorCode::InvalidManagedPath,
            format!("Top-level directory {top:?} is outside Velru managed directories"),
        ));
    }

    let lower = rel.to_ascii_lowercase();
    if lower.contains("vtoyefi") {
        return Err(VelruError::new(
            ErrorCode::InvalidManagedPath,
            format!("Refusing access to protected path {rel:?}"),
        ));
    }
    if writable && lower == "bootable/velru-launcher.iso" {
        return Err(VelruError::new(
            ErrorCode::InvalidManagedPath,
            format!("Refusing write to protected path {rel:?}"),
        ));
    }
    if top.eq_ignore_ascii_case("bootable") && lower != "bootable/velru-launcher.iso" {
        let valid = match segments.as_slice() {
            ["bootable", "images", name] => name.ends_with(".iso"),
            ["bootable", "launchers", name] => name
                .strip_prefix("velru-launcher-")
                .and_then(|s| s.strip_suffix("-amd64.iso"))
                .is_some_and(|version| crate::release::numeric_version(version).is_ok()),
            _ => false,
        };
        if !valid {
            return Err(VelruError::new(
                ErrorCode::InvalidManagedPath,
                "Expected a managed image or versioned launcher inside bootable/",
            ));
        }
    }

    Ok(rel.to_string())
}

/// Reject case-insensitive filename collisions on case-insensitive exFAT (`§5.1`).
pub fn check_case_collision<'a>(
    existing_paths: impl IntoIterator<Item = &'a str>,
    candidate_rel: &str,
) -> Result<(), VelruError> {
    let normalized = candidate_rel.to_ascii_lowercase();
    let set: HashSet<String> = existing_paths
        .into_iter()
        .map(|p| p.to_ascii_lowercase())
        .collect();
    if set.contains(&normalized) {
        return Err(VelruError::new(
            ErrorCode::InvalidManagedPath,
            format!("Case-folding path collision for {candidate_rel:?}"),
        ));
    }
    Ok(())
}

/// Bind a validated relative path strictly inside a verified USB session's mount root (`P2-04`).
pub fn resolve_under_verified_root(
    session: &VerifiedUsbSession,
    rel: &str,
) -> Result<PathBuf, VelruError> {
    resolve_under_verified_root_mode(session, rel, true)
}

/// Bind a validated readable relative path strictly inside a verified USB session's mount root.
pub fn resolve_readable_under_verified_root(
    session: &VerifiedUsbSession,
    rel: &str,
) -> Result<PathBuf, VelruError> {
    resolve_under_verified_root_mode(session, rel, false)
}

fn resolve_under_verified_root_mode(
    session: &VerifiedUsbSession,
    rel: &str,
    writable: bool,
) -> Result<PathBuf, VelruError> {
    let mountpoint = session.mountpoint().ok_or_else(|| {
        VelruError::new(
            ErrorCode::MountMismatch,
            "Verified USB session does not currently have an active safe mountpoint",
        )
    })?;
    let clean = validate_managed_rel_path_inner(rel, writable)?;
    Ok(mountpoint.join(clean))
}
