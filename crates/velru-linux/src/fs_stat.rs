//! Isolated `statvfs` FFI wrapper returning free bytes on a verified mountpoint.

#![allow(unsafe_code)]

use std::ffi::CString;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use velru_core::error::{ErrorCode, VelruError};

/// Return bytes available to unprivileged callers on the filesystem containing `path`.
pub fn statvfs_available_bytes(path: &Path) -> Result<u64, VelruError> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        VelruError::new(
            ErrorCode::InvalidManagedPath,
            "Path contains interior NUL byte",
        )
    })?;
    let mut stat = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `c_path` is a valid NUL-terminated C string and `stat.as_mut_ptr()` points
    // to valid aligned uninitialized `libc::statvfs` storage owned by this stack frame.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), stat.as_mut_ptr()) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(VelruError::new(
            ErrorCode::Io,
            format!("statvfs({}) failed: {err}", path.display()),
        ));
    }
    // SAFETY: `libc::statvfs` returned 0, guaranteeing `stat` was fully initialized.
    let st = unsafe { stat.assume_init() };
    let frag: u64 = st.f_frsize;
    let avail: u64 = st.f_bavail;
    Ok(frag.saturating_mul(avail))
}
