//! Unix-domain socket privileged helper server and non-root IPC client (`P6-01`, §12).
//!
//! Enforces socket permissions, `SO_PEERCRED` peer UID allowlisting, bounded 128 KiB framing,
//! socket I/O timeouts, single-flight request serialization, and redacted stderr logs.

use nix::poll::{poll, PollFd, PollFlags};
use std::fs;
use std::os::fd::AsFd;
use std::os::unix::fs::{chown, FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use velru_core::app::{
    claim_next_queued_download, execute_claimed_queued_download, finish_queued_job_step,
};
use velru_core::download::{QueueMutation, TransferProgressSnapshot};
use velru_core::error::{ErrorCode, VelruError};
use velru_core::ipc::{
    decode_helper_request, dispatch_helper_request_with_observer, read_framed_bytes,
    write_framed_json, HelperPayload, HelperRequest, HelperRequestEnvelope, HelperResponseEnvelope,
    HELPER_IPC_SCHEMA_VERSION,
};
use velru_core::ports::{
    DeviceProbe, DurableUsbStore, HttpDownloadPort, RebootPort, RecoveryStore,
    SignatureVerifierPort, TransferProgressObserver, UsbMountPort,
};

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
    pub progress_snapshot: Arc<Mutex<TransferProgressSnapshot>>,
    power_submitted: Arc<AtomicBool>,
    pub heartbeat_ticks: Arc<AtomicU64>,
}

impl TransferProgressObserver for TransferRuntimeControls {
    fn update(&self, snapshot: TransferProgressSnapshot) {
        self.heartbeat_ticks.fetch_add(1, Ordering::Relaxed);
        self.progress_bytes
            .store(snapshot.live_bytes, Ordering::Relaxed);
        if let Ok(mut guard) = self.progress_snapshot.lock() {
            *guard = snapshot;
        }
    }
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
        let http = LinuxHttpAdapter::default();
        let verifier = LinuxGpgvVerifier;
        Self::serve_listener_with_ports(
            listener, config, probe, mounter, scanner, store, rebooter, controls, &http, &verifier,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn serve_listener_with_ports(
        listener: UnixListener,
        config: &HelperServerConfig,
        probe: &(dyn DeviceProbe + Sync),
        mounter: &(dyn UsbMountPort + Sync),
        scanner: &(dyn RecoveryStore + Sync),
        store: &(dyn DurableUsbStore + Sync),
        rebooter: &(dyn RebootPort + Sync),
        controls: &TransferRuntimeControls,
        http: &(dyn HttpDownloadPort + Sync),
        verifier: &(dyn SignatureVerifierPort + Sync),
    ) -> Result<(), VelruError> {
        let single_flight = Mutex::new(());
        // Only the claim owner may publish or retire the active ID. Progress
        // samples are advisory. The persisted queue is the only pause latch.
        let queue_mutex = Mutex::new(None::<String>);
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
                let queue_mutex_ref = &queue_mutex;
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

                    let arrived = std::time::Instant::now();
                    let response = match read_framed_bytes(&mut stream)
                        .and_then(|raw| decode_helper_request(&raw))
                    {
                        Ok(env) => match &env.request {
                            HelperRequest::TransferProgress => {
                                let snap = controls
                                    .progress_snapshot
                                    .lock()
                                    .ok()
                                    .map(|g| g.clone());
                                HelperResponseEnvelope::Ok {
                                    schema_version: HELPER_IPC_SCHEMA_VERSION,
                                    payload: HelperPayload::Progress {
                                        written_bytes: controls
                                            .progress_bytes
                                            .load(Ordering::Relaxed),
                                        snapshot: snap,
                                        heartbeat: controls
                                            .heartbeat_ticks
                                            .load(Ordering::Relaxed),
                                    },
                                }
                            }
                            HelperRequest::PauseActiveTransfer => {
                                controls.cancel_flag.store(true, Ordering::SeqCst);
                                HelperResponseEnvelope::Ok {
                                    schema_version: HELPER_IPC_SCHEMA_VERSION,
                                    payload: HelperPayload::Ack,
                                }
                            }
                            HelperRequest::QueueGet
                            | HelperRequest::QueueEnqueue { .. }
                            | HelperRequest::QueueEnqueueTimed { .. }
                            | HelperRequest::QueueReorder { .. }
                            | HelperRequest::QueueReorderTimed { .. }
                            | HelperRequest::QueueMutate { .. }
                            | HelperRequest::QueueMutateTimed { .. }
                            | HelperRequest::QueuePauseControl { .. } => {
                                let max_wait_ms = match &env.request {
                                    HelperRequest::QueueEnqueueTimed { max_wait_ms, .. }
                                    | HelperRequest::QueueReorderTimed { max_wait_ms, .. }
                                    | HelperRequest::QueueMutateTimed { max_wait_ms, .. }
                                    | HelperRequest::QueuePauseControl { max_wait_ms, .. } => {
                                        Some(*max_wait_ms)
                                    }
                                    _ => None,
                                };
                                let Ok(queue_guard) = queue_mutex_ref.lock() else {
                                    let _ = write_framed_json(
                                        &mut stream,
                                        &HelperResponseEnvelope::Err {
                                            schema_version: HELPER_IPC_SCHEMA_VERSION,
                                            error: VelruError::new(
                                                ErrorCode::Io,
                                                "Queue lock unavailable",
                                            ),
                                        },
                                    );
                                    return;
                                };
                                if let Some(limit_ms) = max_wait_ms {
                                    if arrived.elapsed().as_millis() >= u128::from(limit_ms) {
                                        let _ = write_framed_json(
                                            &mut stream,
                                            &HelperResponseEnvelope::Err {
                                                schema_version: HELPER_IPC_SCHEMA_VERSION,
                                                error: VelruError::new(
                                                    ErrorCode::NetworkTimeout,
                                                    "Queue operation timed out before executing",
                                                ),
                                            },
                                        );
                                        return;
                                    }
                                }
                                let expected = match &env.request {
                                    HelperRequest::QueuePauseControl { expected_job_id, .. } => Some(expected_job_id.as_deref()),
                                    HelperRequest::QueueMutate {action: QueueMutation::PauseQueue,..}
                                    | HelperRequest::QueueMutateTimed {action: QueueMutation::PauseQueue,..} => Some(None),
                                    _ => None,
                                };
                                let active = queue_guard.as_deref();
                                if expected.is_some_and(|id| id != active) {
                                    HelperResponseEnvelope::Err {
                                        schema_version: HELPER_IPC_SCHEMA_VERSION,
                                        error: VelruError::new(ErrorCode::PolicyRejected, "Queue job changed. Refresh before pausing."),
                                    }
                                } else {
                                    let mut resp = dispatch_helper_request_with_observer(
                                        &env, probe, mounter, scanner, store, rebooter,
                                        Some(http),Some(verifier),Some(controls),
                                    );
                                    if let HelperResponseEnvelope::Ok {payload: HelperPayload::Queue(queue), ..} = &mut resp {
                                        if let Some(job) = active {
                                            if expected.is_some() {
                                                // Cancel the stream only after the pause is durable.
                                                controls.cancel_flag.store(true,Ordering::SeqCst);
                                            } else if matches!(env.request,HelperRequest::QueueGet) {
                                                // A read outside a live claim treats Active as interrupted.
                                                if let Some(it) = queue.items.iter_mut().find(|it| it.job_id.as_deref()==Some(job) && it.status==velru_core::download::QueueItemStatus::Pending) {
                                                    it.status=velru_core::download::QueueItemStatus::Active;
                                                }
                                            }
                                        }
                                    }
                                    resp
                                }
                            }
                            HelperRequest::QueueRunNext => {
                                let Ok(_guard) = single_flight_ref.lock() else {
                                    let _ = write_framed_json(
                                        &mut stream,
                                        &HelperResponseEnvelope::Err {
                                            schema_version: HELPER_IPC_SCHEMA_VERSION,
                                            error: VelruError::new(
                                                ErrorCode::Io,
                                                "Helper busy or unavailable.",
                                            ),
                                        },
                                    );
                                    return;
                                };
                                let claim_res = {
                                    let Ok(mut active) = queue_mutex_ref.lock() else { return; };
                                    let result = claim_next_queued_download(probe,mounter,store,Some(controls));
                                    if let Ok(Some(claim)) = &result {
                                        controls.cancel_flag.store(false, Ordering::SeqCst);
                                        *active = Some(claim.job_id.clone());
                                    }
                                    result
                                };
                                match claim_res {
                                    Ok(Some(claim)) => {
                                        let step_res = execute_claimed_queued_download(
                                            probe,
                                            mounter,
                                            http,
                                            verifier,
                                            store,
                                            &claim,
                                            Some(controls),
                                        );
                                        let final_res = {
                                            let Ok(mut active) = queue_mutex_ref.lock() else { return; };
                                            *active = None;
                                            finish_queued_job_step(
                                                probe, mounter, store, &claim, step_res,
                                            )
                                        };
                                        match final_res {
                                            Ok((queue, job, receipt)) => HelperResponseEnvelope::Ok {
                                                schema_version: HELPER_IPC_SCHEMA_VERSION,
                                                payload: HelperPayload::QueueStep {
                                                    queue: Box::new(queue),
                                                    job: Some(Box::new(
                                                        velru_core::download::JobRecord {
                                                            strong_etag: None,
                                                            source_url_fetch: String::new(),
                                                            source_url_redacted: String::new(),
                                                            error_message: None,
                                                            ..job
                                                        },
                                                    )),
                                                    receipt: Some(Box::new(receipt)),
                                                },
                                            },
                                            Err(error) => HelperResponseEnvelope::Err {
                                                schema_version: HELPER_IPC_SCHEMA_VERSION,
                                                error,
                                            },
                                        }
                                    }
                                    Ok(None) => {
                                        let queue = velru_core::app::load_download_queue(
                                            probe, mounter, store,
                                        );
                                        match queue {
                                            Ok(q) => HelperResponseEnvelope::Ok {
                                                schema_version: HELPER_IPC_SCHEMA_VERSION,
                                                payload: HelperPayload::QueueStep {
                                                    queue: Box::new(q),
                                                    job: None,
                                                    receipt: None,
                                                },
                                            },
                                            Err(error) => HelperResponseEnvelope::Err {
                                                schema_version: HELPER_IPC_SCHEMA_VERSION,
                                                error,
                                            },
                                        }
                                    }
                                    Err(error) => HelperResponseEnvelope::Err {
                                        schema_version: HELPER_IPC_SCHEMA_VERSION,
                                        error,
                                    },
                                }
                            }
                            _ => {
                                let is_power_exec = matches!(
                                    env.request,
                                    HelperRequest::SystemPower { .. }
                                        | HelperRequest::SystemPowerTimed { .. }
                                        | HelperRequest::ConfirmReboot { .. }
                                        | HelperRequest::ConfirmRebootTimed { .. }
                                );
                                let max_wait_ms = match &env.request {
                                    HelperRequest::ConfirmRebootTimed { max_wait_ms, .. }
                                    | HelperRequest::SystemPowerTimed { max_wait_ms, .. } => {
                                        Some(*max_wait_ms)
                                    }
                                    _ => None,
                                };
                                let guard = if is_power_exec {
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
                                // Serialize metadata writes against unmount as well as streaming.
                                let _queue_power_guard = if is_power_exec {
                                    match queue_mutex_ref.try_lock() {
                                        Ok(g) => Some(g),
                                        Err(_) => {
                                            let _ = write_framed_json(&mut stream, &HelperResponseEnvelope::Err {
                                                schema_version: HELPER_IPC_SCHEMA_VERSION,
                                                error: VelruError::new(ErrorCode::Io,"USB queue is busy"),
                                            });
                                            return;
                                        }
                                    }
                                } else { None };
                                let power = PowerBoundary {
                                    inner: rebooter, stream: &stream, arrived, max_wait_ms,
                                    submitted: &controls.power_submitted,
                                };
                                if is_power_exec {
                                    if let Err(error)=power.check() {
                                        let _ = write_framed_json(&mut stream, &HelperResponseEnvelope::Err {
                                            schema_version: HELPER_IPC_SCHEMA_VERSION, error,
                                        });
                                        return;
                                    }
                                }
                                if matches!(
                                    env.request,
                                    HelperRequest::StageLauncher { .. }
                                        | HelperRequest::TransferEmbeddedRelease { .. }
                                        | HelperRequest::ResumeJob { .. }
                                        | HelperRequest::ImportCustomUrl { .. }
                                ) {
                                    controls.cancel_flag.store(false, Ordering::SeqCst);
                                    controls.progress_bytes.store(0, Ordering::Relaxed);
                                    if let Ok(mut guard) = controls.progress_snapshot.lock() {
                                        *guard = TransferProgressSnapshot::default();
                                    }
                                }
                                dispatch_helper_request_with_observer(
                                    &env,
                                    probe,
                                    mounter,
                                    scanner,
                                    store,
                                    &power,
                                    Some(http),
                                    Some(verifier),
                                    Some(controls),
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

// One Unix connection carries exactly one request. Closing that connection
// cancels only that request, including while core checks the media or unmounts.
struct PowerBoundary<'a> {
    inner: &'a dyn RebootPort,
    stream: &'a UnixStream,
    arrived: std::time::Instant,
    max_wait_ms: Option<u64>,
    submitted: &'a AtomicBool,
}

impl PowerBoundary<'_> {
    fn check(&self) -> Result<(), VelruError> {
        if self.submitted.load(Ordering::SeqCst) {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                "A power request has already been submitted",
            ));
        }
        let mut fds = [PollFd::new(self.stream.as_fd(), PollFlags::POLLIN)];
        if !matches!(poll(&mut fds, 0u16), Ok(0)) {
            return Err(VelruError::new(
                ErrorCode::CommitInterrupted,
                "Power request cancelled or caller disconnected",
            ));
        }
        if self
            .max_wait_ms
            .is_some_and(|ms| self.arrived.elapsed() >= Duration::from_millis(ms))
        {
            return Err(VelruError::new(
                ErrorCode::NetworkTimeout,
                "Power deadline expired before submission",
            ));
        }
        Ok(())
    }

    fn submit(&self, reboot: bool) -> Result<(), VelruError> {
        self.check()?;
        // Last reversible step. A lost systemd acknowledgement cannot safely
        // be retried, even if a different UI connects to this helper.
        if self.submitted.swap(true, Ordering::SeqCst) {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                "Duplicate power request",
            ));
        }
        if reboot {
            self.inner.trigger_reboot()
        } else {
            self.inner.trigger_poweroff()
        }
    }
}
impl RebootPort for PowerBoundary<'_> {
    fn trigger_reboot(&self) -> Result<(), VelruError> {
        self.submit(true)
    }
    fn trigger_poweroff(&self) -> Result<(), VelruError> {
        self.submit(false)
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
        self.call_cancellable(request, io_timeout, &AtomicBool::new(false))
    }

    pub fn call_cancellable(
        &self,
        mut request: HelperRequest,
        io_timeout: Duration,
        cancelled: &AtomicBool,
    ) -> Result<HelperPayload, VelruError> {
        let started = std::time::Instant::now();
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

        if cancelled.load(Ordering::SeqCst) {
            return Err(VelruError::new(
                ErrorCode::CommitInterrupted,
                "Request cancelled before submission",
            ));
        }
        if let HelperRequest::ConfirmRebootTimed { max_wait_ms, .. }
        | HelperRequest::SystemPowerTimed { max_wait_ms, .. } = &mut request
        {
            *max_wait_ms =
                (*max_wait_ms).min(io_timeout.saturating_sub(started.elapsed()).as_millis() as u64);
        }
        let env = HelperRequestEnvelope {
            schema_version: HELPER_IPC_SCHEMA_VERSION,
            request,
        };
        write_framed_json(&mut stream, &env)?;
        if matches!(
            env.request,
            HelperRequest::ConfirmRebootTimed { .. } | HelperRequest::SystemPowerTimed { .. }
        ) {
            loop {
                if cancelled.load(Ordering::SeqCst) {
                    return Err(VelruError::new(
                        ErrorCode::CommitInterrupted,
                        "Power request cancelled by caller",
                    ));
                }
                let remaining = io_timeout.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    return Err(VelruError::new(
                        ErrorCode::NetworkTimeout,
                        "Power acknowledgement timed out",
                    ));
                }
                let mut fds = [PollFd::new(stream.as_fd(), PollFlags::POLLIN)];
                match poll(&mut fds, remaining.as_millis().clamp(1, 20) as u16) {
                    Ok(0) | Err(nix::errno::Errno::EINTR) => continue,
                    Ok(_) => break,
                    Err(_) => {
                        return Err(VelruError::new(
                            ErrorCode::Io,
                            "Power acknowledgement unavailable",
                        ))
                    }
                }
            }
        }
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
