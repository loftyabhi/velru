//! Normal OS/firmware reboot adapter (`P4-02`, §9.2).
//!
//! Invokes `systemctl reboot` (with fallback `/sbin/reboot`) directly via `Command`
//! with zero shell interpolation and never writes firmware `BootOrder` variables.

use std::process::Command;

use velru_core::error::{ErrorCode, VelruError};
use velru_core::ports::RebootPort;

/// Production Linux reboot adapter.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxRebootAdapter;

impl RebootPort for LinuxRebootAdapter {
    fn trigger_reboot(&self) -> Result<(), VelruError> {
        let systemctl = Command::new("systemctl").arg("reboot").status();
        match systemctl {
            Ok(st) if st.success() => return Ok(()),
            Ok(st) => {
                // Fall back cleanly if running under non-systemd init (e.g. minimal busybox initramfs).
                let fallback = Command::new("/sbin/reboot").status();
                match fallback {
                    Ok(fst) if fst.success() => return Ok(()),
                    Ok(fst) => {
                        return Err(VelruError::new(
                            ErrorCode::CommandFailed,
                            format!("Reboot command failed (systemctl={st}, /sbin/reboot={fst})"),
                        ));
                    }
                    Err(e) => {
                        return Err(VelruError::new(
                            ErrorCode::CommandFailed,
                            format!(
                                "systemctl reboot exited with {st} and /sbin/reboot failed: {e}"
                            ),
                        ));
                    }
                }
            }
            Err(_) => {}
        }

        let fallback = Command::new("/sbin/reboot").status().map_err(|e| {
            VelruError::new(
                ErrorCode::CommandFailed,
                format!("Failed invoking systemctl or /sbin/reboot: {e}"),
            )
        })?;
        if fallback.success() {
            Ok(())
        } else {
            Err(VelruError::new(
                ErrorCode::CommandFailed,
                format!("/sbin/reboot exited with {fallback}"),
            ))
        }
    }
}
