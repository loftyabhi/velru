//! Typed domain errors and machine-readable error codes matching TECHNICAL_ARCHITECTURE §10.3.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Machine-readable domain error categories for CLI, logs, and future GUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    UsbIdentityAmbiguous,
    UsbIdentityMissing,
    UsbRemoved,
    UsbReadOnly,
    InternalStoragePolicyFailed,
    MountMismatch,
    StorageFull,
    InvalidManagedPath,
    RecoveryRequired,
    NetworkOffline,
    TlsInvalid,
    HttpRangeInvalid,
    ImageHashMismatch,
    SignatureInvalid,
    BootConfigInvalid,
    CommitInterrupted,
    PolicyRejected,
    AcknowledgmentRequired,
    CommandFailed,
    Io,
}

/// Core domain error carrying a redacted user-safe message and recovery guidance.
#[derive(Debug, Clone, Error, PartialEq, Eq, Serialize, Deserialize)]
#[error("{code:?}: {message}")]
pub struct VelruError {
    pub code: ErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl VelruError {
    /// Construct a new domain error without an extra hint.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
        }
    }

    /// Attach a redacted, user-actionable hint.
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// Exit code used by the CLI so callers can distinguish safety/identity/verification failures cleanly.
    pub fn exit_code(&self) -> i32 {
        match self.code {
            ErrorCode::InternalStoragePolicyFailed => 2,
            ErrorCode::UsbIdentityAmbiguous
            | ErrorCode::UsbIdentityMissing
            | ErrorCode::UsbRemoved
            | ErrorCode::UsbReadOnly
            | ErrorCode::MountMismatch => 3,
            ErrorCode::InvalidManagedPath
            | ErrorCode::PolicyRejected
            | ErrorCode::AcknowledgmentRequired => 4,
            ErrorCode::StorageFull | ErrorCode::RecoveryRequired | ErrorCode::CommitInterrupted => {
                5
            }
            ErrorCode::ImageHashMismatch | ErrorCode::SignatureInvalid => 6,
            ErrorCode::NetworkOffline | ErrorCode::TlsInvalid | ErrorCode::HttpRangeInvalid => 7,
            ErrorCode::BootConfigInvalid | ErrorCode::CommandFailed | ErrorCode::Io => 1,
        }
    }
}
