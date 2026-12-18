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
    NetworkTimeout,
    StreamInterrupted,
    HttpError,
    TlsInvalid,
    HttpRangeInvalid,
    ImageHashMismatch,
    SignatureInvalid,
    BootConfigInvalid,
    CommitInterrupted,
    PolicyRejected,
    AcknowledgmentRequired,
    HelperBusy,
    CommandFailed,
    Io,
}

impl ErrorCode {
    /// Machine-readable SCREAMING_SNAKE_CASE code label safe for UI/IPC display.
    pub fn label(self) -> &'static str {
        match self {
            Self::UsbIdentityAmbiguous => "USB_IDENTITY_AMBIGUOUS",
            Self::UsbIdentityMissing => "USB_IDENTITY_MISSING",
            Self::UsbRemoved => "USB_REMOVED",
            Self::UsbReadOnly => "USB_READ_ONLY",
            Self::InternalStoragePolicyFailed => "INTERNAL_STORAGE_POLICY_FAILED",
            Self::MountMismatch => "MOUNT_MISMATCH",
            Self::StorageFull => "STORAGE_FULL",
            Self::InvalidManagedPath => "INVALID_MANAGED_PATH",
            Self::RecoveryRequired => "RECOVERY_REQUIRED",
            Self::NetworkOffline => "NETWORK_OFFLINE",
            Self::NetworkTimeout => "NETWORK_TIMEOUT",
            Self::StreamInterrupted => "STREAM_INTERRUPTED",
            Self::HttpError => "HTTP_ERROR",
            Self::TlsInvalid => "TLS_INVALID",
            Self::HttpRangeInvalid => "HTTP_RANGE_INVALID",
            Self::ImageHashMismatch => "IMAGE_HASH_MISMATCH",
            Self::SignatureInvalid => "SIGNATURE_INVALID",
            Self::BootConfigInvalid => "BOOT_CONFIG_INVALID",
            Self::CommitInterrupted => "COMMIT_INTERRUPTED",
            Self::PolicyRejected => "POLICY_REJECTED",
            Self::AcknowledgmentRequired => "ACKNOWLEDGMENT_REQUIRED",
            Self::HelperBusy => "HELPER_BUSY",
            Self::CommandFailed => "COMMAND_FAILED",
            Self::Io => "IO",
        }
    }

    /// Redacted, user-actionable explanation derived only from the typed error code.
    pub fn user_summary(self) -> &'static str {
        match self {
            Self::UsbIdentityAmbiguous => "Multiple removable USB drives matched the session.",
            Self::UsbIdentityMissing => "No verified Velru USB drive is currently connected.",
            Self::UsbRemoved => "The verified USB drive was disconnected during the operation.",
            Self::UsbReadOnly => "The USB data partition is mounted read-only or write-protected.",
            Self::InternalStoragePolicyFailed => "Blocked by internal disk safety policy.",
            Self::MountMismatch => {
                "USB data partition is not mounted at the expected managed path."
            }
            Self::StorageFull => "Not enough free space left on the USB data partition.",
            Self::InvalidManagedPath => "Invalid target filename or managed path on USB.",
            Self::RecoveryRequired => "USB state requires recovery cleanup before continuing.",
            Self::NetworkOffline => "Network unreachable or DNS lookup failed.",
            Self::NetworkTimeout => "Connection or stream read timed out.",
            Self::StreamInterrupted => {
                "Transfer stream closed prematurely before all bytes arrived."
            }
            Self::HttpError => "Mirror returned an unexpected HTTP error status.",
            Self::TlsInvalid => "TLS/HTTPS connection or certificate check failed.",
            Self::HttpRangeInvalid => "Mirror refused resume range or returned mismatched bytes.",
            Self::ImageHashMismatch => "Downloaded file SHA-256 did not match expected checksum.",
            Self::SignatureInvalid => "Publisher OpenPGP signature verification failed.",
            Self::BootConfigInvalid => "Ventoy boot entry update failed or was invalid.",
            Self::CommitInterrupted => "Publishing downloaded ISO to Ventoy was interrupted.",
            Self::PolicyRejected => "Download URL or redirect was rejected by safety policy.",
            Self::AcknowledgmentRequired => "Explicit verification acknowledgment is required.",
            Self::HelperBusy => "Helper busy. Retry when the current operation finishes.",
            Self::CommandFailed => "System helper command failed.",
            Self::Io => "USB storage read/write error.",
        }
    }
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
            ErrorCode::NetworkOffline
            | ErrorCode::NetworkTimeout
            | ErrorCode::StreamInterrupted
            | ErrorCode::HttpError
            | ErrorCode::TlsInvalid
            | ErrorCode::HttpRangeInvalid => 7,
            ErrorCode::HelperBusy => 75,
            ErrorCode::BootConfigInvalid | ErrorCode::CommandFailed | ErrorCode::Io => 1,
        }
    }
}
