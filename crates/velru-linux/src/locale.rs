//! Strict allowlisted language and keyboard layout application (`P9-04`).

use std::process::Command;

use velru_core::error::{ErrorCode, VelruError};

/// Map UI keyboard label strictly to an allowlisted XKB layout code (no shell interpolation).
pub fn xkb_layout_for_label(label: &str) -> Result<&'static str, VelruError> {
    match label.trim() {
        "English (US)" => Ok("us"),
        "English (UK)" => Ok("gb"),
        "German" => Ok("de"),
        "French" => Ok("fr"),
        "Hindi" => Ok("in"),
        other => Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Unsupported keyboard layout selection: {other:?}"),
        )),
    }
}

/// Map UI language label strictly to a BCP-47 / POSIX locale code (`P9-04`).
pub fn locale_for_language_label(label: &str) -> Result<&'static str, VelruError> {
    match label.trim() {
        "English" => Ok("en_US.UTF-8"),
        "Deutsch" => Ok("de_DE.UTF-8"),
        "Français" => Ok("fr_FR.UTF-8"),
        "हिन्दी" => Ok("hi_IN.UTF-8"),
        other => Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Unsupported UI language selection: {other:?}"),
        )),
    }
}

/// Apply an allowlisted keyboard layout to the current live X11 session via `setxkbmap`.
pub fn apply_live_keyboard_layout(label: &str) -> Result<&'static str, VelruError> {
    let layout = xkb_layout_for_label(label)?;
    match Command::new("setxkbmap").arg(layout).output() {
        Ok(out) if out.status.success() => Ok(layout),
        Ok(_) => Err(VelruError::new(
            ErrorCode::CommandFailed,
            format!("Failed applying keyboard layout `{layout}` via setxkbmap"),
        )),
        Err(err) => Err(VelruError::new(
            ErrorCode::CommandFailed,
            format!("setxkbmap unavailable on host: {err}"),
        )),
    }
}
