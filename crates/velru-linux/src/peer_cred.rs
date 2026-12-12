//! Isolated `SO_PEERCRED` FFI wrapper for Linux Unix-domain socket peer verification (`P6-01`, §12).

#![allow(unsafe_code)]

use std::mem::MaybeUninit;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;

use velru_core::error::{ErrorCode, VelruError};

/// Kernel-verified peer credentials (`SO_PEERCRED`) of a connected Unix socket client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// Query kernel-verified `SO_PEERCRED` for an active [`UnixStream`].
pub fn peer_credentials(stream: &UnixStream) -> Result<PeerCredentials, VelruError> {
    let mut ucred = MaybeUninit::<libc::ucred>::uninit();
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `stream.as_raw_fd()` is an open Unix domain socket fd, `ucred.as_mut_ptr()` points to
    // valid stack storage of size `len`, and `len` is initialized to `size_of::<libc::ucred>()`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            ucred.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
        let err = std::io::Error::last_os_error();
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("SO_PEERCRED inspection failed: {err}"),
        ));
    }
    // SAFETY: `getsockopt(SO_PEERCRED)` returned 0 and filled exact `size_of::<libc::ucred>()`.
    let cred = unsafe { ucred.assume_init() };
    Ok(PeerCredentials {
        pid: cred.pid,
        uid: cred.uid,
        gid: cred.gid,
    })
}

/// Return current process effective UID (`geteuid`) without shell commands.
pub fn current_effective_uid() -> u32 {
    // SAFETY: `geteuid()` takes no pointers and never fails on Linux.
    unsafe { libc::geteuid() }
}
