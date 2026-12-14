//! Unix-domain socket privileged helper server and non-root IPC client (`P6-01`, §12).
//!
//! Enforces socket permissions, `SO_PEERCRED` peer UID allowlisting, bounded 128 KiB framing,
//! socket I/O timeouts, single-flight request serialization, and redacted stderr logs.

use std::fs;
use std::os::unix::fs::{chown, FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use velru_core::error::{ErrorCode, VelruError};
use velru_core::ipc::{
    decode_helper_request, dispatch_helper_request_with_ports, read_framed_bytes,
    write_framed_json, HelperPayload, HelperRequest, HelperRequestEnvelope, HelperResponseEnvelope,
    HELPER_IPC_SCHEMA_VERSION,
};
use velru_core::ports::{DeviceProbe, DurableUsbStore, RebootPort, RecoveryStore, UsbMountPort};

use crate::gpgv::LinuxGpgvVerifier;
use crate::http::LinuxHttpAdapter;
use crate::peer_cred::peer_credentials;

/// Default privileged helper Unix socket path on live Velru runtime.
pub const DEFAULT_HELPER_SOCKET: &str = "/run/velru/helper.sock";

/// Listener configuration for the privileged helper daemon (`velrud`).
#[derive(Debug, Clone)]
pub struct HelperServerConfig {
    pub socket_path: PathBuf,
    pub allowed_uids: Vec<u32>,
    pub socket_gid: Option<u32>,
    pub socket_mode: u32,
    pub io_timeout: Duration,
    pub max_requests: Option<u64>,
}

/// Shared cooperative pause & progress controls between `LinuxHelperServer` and `LinuxDurableStore`.
#[derive(Debug, Clone, Default)]
pub struct TransferRuntimeControls {
    pub cancel_flag: Arc<AtomicBool>,
    pub progress_bytes: Arc<AtomicU64>,
}

impl Default for HelperServerConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_HELPER_SOCKET),
            allowed_uids: vec![0],
            socket_gid: None,
            socket_mode: 0o600,
            io_timeout: Duration::from_secs(30),
            max_requests: None,
        }
    }
}

/// Single-flight privileged helper Unix-socket server (`velrud`).
#[derive(Debug, Default)]
pub struct LinuxHelperServer;

impl LinuxHelperServer {
    pub fn bind_listener(config: &HelperServerConfig) -> Result<UnixListener, VelruError> {
        let parent = config.socket_path.parent().ok_or_else(|| {
            VelruError::new(
                ErrorCode::InvalidManagedPath,
                "Helper socket path missing parent directory",
            )
        })?;
        fs::create_dir_all(parent).map_err(|e| {
            VelruError::new(
                ErrorCode::Io,
                format!("Failed creating helper dir {}: {e}", parent.display()),
            )
        })?;
        let pmeta = fs::symlink_metadata(parent).map_err(|e| {
            VelruError::new(
                ErrorCode::Io,
                format!("Failed inspecting {}: {e}", parent.display()),
            )
        })?;
        if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
            return Err(VelruError::new(
                ErrorCode::InvalidManagedPath,
                format!("Refusing symlinked socket parent {}", parent.display()),
            ));
        }

        match fs::symlink_metadata(&config.socket_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                    return Err(VelruError::new(
                        ErrorCode::InvalidManagedPath,
                        format!(
                            "Existing non-socket path blocks binding {}",
                            config.socket_path.display()
                        ),
                    ));
                }
                fs::remove_file(&config.socket_path).map_err(|e| {
                    VelruError::new(ErrorCode::Io, format!("Failed removing stale socket: {e}"))
                })?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(VelruError::new(
                    ErrorCode::Io,
                    format!("Failed inspecting helper socket path: {e}"),
                ));
            }
        }

        let listener = UnixListener::bind(&config.socket_path).map_err(|e| {
            VelruError::new(
                ErrorCode::Io,
                format!(
                    "Failed binding helper socket {}: {e}",
                    config.socket_path.display()
                ),
            )
        })?;
        if let Some(gid) = config.socket_gid {
            chown(&config.socket_path, None, Some(gid)).map_err(|e| {
                VelruError::new(
                    ErrorCode::Io,
                    format!("Failed setting helper socket group {gid}: {e}"),
                )
            })?;
        }
        fs::set_permissions(
            &config.socket_path,
            fs::Permissions::from_mode(config.socket_mode),
        )
        .map_err(|e| {
            VelruError::new(
                ErrorCode::Io,
                format!("Failed setting helper socket permissions: {e}"),
            )
        })?;
        Ok(listener)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn serve_listener(
        listener: UnixListener,
        config: &HelperServerConfig,
        probe: &(dyn DeviceProbe + Sync),
        mounter: &(dyn UsbMountPort + Sync),
        scanner: &(dyn RecoveryStore + Sync),
        store: &(dyn DurableUsbStore + Sync),
        rebooter: &(dyn RebootPort + Sync),
    ) -> Result<(), VelruError> {
        Self::serve_listener_with_controls(
            listener,
            config,
            probe,
            mounter,
            scanner,
            store,
            rebooter,
            &TransferRuntimeControls::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn serve_listener_with_controls(
        listener: UnixListener,
        config: &HelperServerConfig,
        probe: &(dyn DeviceProbe + Sync),
        mounter: &(dyn UsbMountPort + Sync),
        scanner: &(dyn RecoveryStore + Sync),
        store: &(dyn DurableUsbStore + Sync),
        rebooter: &(dyn RebootPort + Sync),
        controls: &TransferRuntimeControls,
    ) -> Result<(), VelruError> {
        let single_flight = Mutex::new(());
        let mut handled: u64 = 0;

        std::thread::scope(|scope| {
            for conn in listener.incoming() {
                let mut stream = match conn {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("velrud: accept error: {e}");
                        continue;
                    }
                };

                handled = handled.saturating_add(1);
                let is_last = config.max_requests.is_some_and(|m| handled >= m);

                let single_flight_ref = &single_flight;
                scope.spawn(move || {
                    let _ = stream.set_read_timeout(Some(config.io_timeout));
                    let _ = stream.set_write_timeout(Some(config.io_timeout));

                    let cred = match peer_credentials(&stream) {
                        Ok(c) => c,
                        Err(err) => {
                            let _ = write_framed_json(
                                &mut stream,
                                &HelperResponseEnvelope::Err {
                                    schema_version: HELPER_IPC_SCHEMA_VERSION,
                                    error: err,
                                },
                            );
                            return;
                        }
                    };

                    if cred.uid != 0 && !config.allowed_uids.contains(&cred.uid) {
                        let err = VelruError::new(
                            ErrorCode::PolicyRejected,
                            format!("Peer uid {} is not authorized for velrud helper", cred.uid),
                        );
                        let _ = write_framed_json(
                            &mut stream,
                            &HelperResponseEnvelope::Err {
                                schema_version: HELPER_IPC_SCHEMA_VERSION,
                                error: err,
                            },
                        );
                        return;
                    }

                    let response = match read_framed_bytes(&mut stream)
                        .and_then(|raw| decode_helper_request(&raw))
                    {
                        Ok(env) => match &env.request {
                            HelperRequest::TransferProgress => HelperResponseEnvelope::Ok {
                                schema_version: HELPER_IPC_SCHEMA_VERSION,
                                payload: HelperPayload::Progress {
                                    written_bytes: controls.progress_bytes.load(Ordering::Relaxed),
                                },
                            },
                            HelperRequest::PauseActiveTransfer => {
                                controls.cancel_flag.store(true, Ordering::SeqCst);
                                HelperResponseEnvelope::Ok {
                                    schema_version: HELPER_IPC_SCHEMA_VERSION,
                                    payload: HelperPayload::Ack,
                                }
                            }
                            _ => {
                                let guard = if matches!(env.request, HelperRequest::SystemPower { .. } | HelperRequest::ConfirmReboot { .. }) {
                                    // A timed-out power request must not run later behind a transfer.
                                    single_flight_ref.try_lock().ok()
                                } else {
                                    single_flight_ref.lock().ok()
                                };
                                let Some(_guard) = guard else {
                                    let _ = write_framed_json(
                                        &mut stream,
                                        &HelperResponseEnvelope::Err {
                                            schema_version: HELPER_IPC_SCHEMA_VERSION,
                                            error: VelruError::new(
                                                ErrorCode::Io,
                                                "Helper busy or unavailable. Wait for USB operations to finish.",
                                            ),
                                        },
                                    );
                                    return;
                                };
                                if matches!(
                                    env.request,
                                    HelperRequest::StageLauncher { .. }
                                        | HelperRequest::TransferEmbeddedRelease { .. }
                                        | HelperRequest::ImportCustomUrl { .. }
                                ) {
                                    controls.cancel_flag.store(false, Ordering::SeqCst);
                                    controls.progress_bytes.store(0, Ordering::Relaxed);
                                }
                                let http = LinuxHttpAdapter::default();
                                let verifier = LinuxGpgvVerifier;
                                dispatch_helper_request_with_ports(
                                    &env,
                                    probe,
                                    mounter,
                                    scanner,
                                    store,
                                    rebooter,
                                    Some(&http),
                                    Some(&verifier),
                                )
                            }
                        },
                        Err(error) => HelperResponseEnvelope::Err {
                            schema_version: HELPER_IPC_SCHEMA_VERSION,
                            error,
                        },
                    };

                    let _ = write_framed_json(&mut stream, &response);
                });

                if is_last {
                    break;
                }
            }
        });
        Ok(())
    }
}

/// Non-root client calling `velrud` over a restricted local Unix domain socket (`P6-01`).
#[derive(Debug, Clone)]
pub struct LinuxHelperClient {
    socket_path: PathBuf,
    io_timeout: Duration,
}

impl LinuxHelperClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            io_timeout: Duration::from_secs(60),
        }
    }

    pub fn call(&self, request: HelperRequest) -> Result<HelperPayload, VelruError> {
        self.call_with_timeout(request, self.io_timeout)
    }

    pub fn call_with_timeout(
        &self,
        request: HelperRequest,
        io_timeout: Duration,
    ) -> Result<HelperPayload, VelruError> {
        let meta = fs::symlink_metadata(&self.socket_path).map_err(|e| {
            VelruError::new(
                ErrorCode::Io,
                format!(
                    "Helper socket {} unavailable: {e}",
                    self.socket_path.display()
                ),
            )
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(VelruError::new(
                ErrorCode::InvalidManagedPath,
                format!(
                    "Helper path {} is not a real Unix socket",
                    self.socket_path.display()
                ),
            ));
        }

        let mut stream = UnixStream::connect(&self.socket_path).map_err(|e| {
            VelruError::new(
                ErrorCode::Io,
                format!(
                    "Failed connecting to helper {}: {e}",
                    self.socket_path.display()
                ),
            )
        })?;
        // The live client authenticates the daemon as well as the daemon
        // authenticating the caller. Custom test sockets may be same-UID.
        let owner = peer_credentials(&stream)?.uid;
        if owner != 0
            && (self.socket_path == Path::new(DEFAULT_HELPER_SOCKET)
                || owner != crate::current_effective_uid())
        {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                "Untrusted helper peer",
            ));
        }
        let _ = stream.set_read_timeout(Some(io_timeout));
        let _ = stream.set_write_timeout(Some(io_timeout));

        let env = HelperRequestEnvelope {
            schema_version: HELPER_IPC_SCHEMA_VERSION,
            request,
        };
        write_framed_json(&mut stream, &env)?;
        let resp_bytes = read_framed_bytes(&mut stream)?;
        let resp: HelperResponseEnvelope = serde_json::from_slice(&resp_bytes).map_err(|e| {
            VelruError::new(ErrorCode::Io, format!("Invalid helper response JSON: {e}"))
        })?;
        match resp {
            HelperResponseEnvelope::Ok {
                schema_version,
                payload,
            } => {
                if schema_version != HELPER_IPC_SCHEMA_VERSION {
                    return Err(VelruError::new(
                        ErrorCode::PolicyRejected,
                        format!("Unexpected helper response schema_version {schema_version}"),
                    ));
                }
                Ok(payload)
            }
            HelperResponseEnvelope::Err { error, .. } => Err(error),
        }
    }
}

/// Inspect whether `socket_path` exists and is a genuine Unix socket.
pub fn is_helper_socket_ready(socket_path: &Path) -> bool {
    matches!(
        fs::symlink_metadata(socket_path),
        Ok(m) if !m.file_type().is_symlink() && m.file_type().is_socket()
    )
}
