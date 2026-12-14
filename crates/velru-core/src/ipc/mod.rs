//! Narrow typed privileged-helper IPC protocol (`P6-01`, §12).
//!
//! Enforces strict schemas (`deny_unknown_fields`), bounded frame sizes, ID sanitization,
//! and independent re-verification of all policies (`S-01`–`S-09`) inside `dispatch_helper_request`.
//! Never exposes generic command execution, arbitrary paths, raw device names, or `verified=true` flags.

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::app::{
    cancel_job, execute_reboot_plan, execute_system_power, import_custom_url, import_local_iso,
    inspect_doctor, inspect_recovery, inspect_recovery_ephemeral, inspect_status,
    inspect_ventoy_status, list_jobs, list_library, list_local_import_isos,
    load_telemetry_usb_state, prepare_boot_plan, reconcile_usb_state, restore_ventoy_backup_cmd,
    save_telemetry_usb_queue, sync_ventoy_config_cmd, transfer_embedded_release,
    verify_published_image,
};
use crate::catalogue::{CatalogueFreshness, CompatibilityAssessment, ReleaseEntry};
use crate::download::JobRecord;
use crate::error::{ErrorCode, VelruError};
use crate::handoff::{BootPlan, BootPlanMode, VentoySyncReport};
use crate::library::ReconcileOutcome;
use crate::model::{DoctorReport, RecoveryReport, StatusReport};
use crate::policy::{validate_local_import_rel_path, validate_url, UrlPolicy};
use crate::ports::{
    DeviceProbe, DurableUsbStore, HttpDownloadPort, RebootPort, RecoveryStore,
    SignatureVerifierPort, UsbMountPort,
};
use crate::telemetry::{validate_telemetry_event_v2, TelemetryQueue, TelemetryUsbState};
use crate::verification::{is_valid_sha256_hex, ImageReceipt};

/// Wire schema version for privilege-separated helper IPC.
pub const HELPER_IPC_SCHEMA_VERSION: u32 = 1;

/// Maximum permitted serialized IPC request/response payload size (128 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 128 * 1024;

/// Maximum permitted identifier length (`image_id`, `job_id`, `plan_id`).
pub const MAX_IDENTIFIER_LEN: usize = 120;

/// Envelope sent from unprivileged frontend -> privileged helper daemon (`deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperRequestEnvelope {
    pub schema_version: u32,
    pub request: HelperRequest,
}

/// Strictly typed privileged operations supported by `velrud` (§12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperRequest {
    Status,
    Doctor,
    RecoveryStatus {
        mount: bool,
        read_write: bool,
    },
    RecoverySnapshot,
    RecoveryReconcile {
        mount: bool,
    },
    JobsList,
    StageLauncher {
        version: String,
    },
    CatalogueList,
    CatalogueSync,
    LibraryRemove {
        image_id: String,
    },
    LibraryList,
    LibraryVerify {
        image_id: String,
    },
    VentoyStatus,
    VentoySync,
    VentoyRestore,
    PrepareBootPlan {
        image_id: String,
        experimental_default: bool,
    },
    ConfirmReboot {
        plan_id: String,
        confirm: bool,
        dry_run: bool,
    },
    SystemPower {
        reboot: bool,
        confirm: bool,
    },
    TransferEmbeddedRelease {
        release_id: String,
        resume_job_id: Option<String>,
    },
    ImportCustomUrl {
        url: String,
        expected_sha256: Option<String>,
        acknowledge_unverified: bool,
    },
    CancelJob {
        job_id: String,
    },
    ListLocalIsos,
    ImportLocalIso {
        managed_rel_path: String,
        expected_sha256: Option<String>,
        acknowledge_unverified: bool,
    },
    TransferProgress,
    PauseActiveTransfer,
    TelemetryGet,
    TelemetrySet {
        enabled: bool,
    },
    TelemetryCommit {
        queue: TelemetryQueue,
    },
}

/// Response payload returned by the privileged helper on success.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum HelperPayload {
    Status(Box<StatusReport>),
    Doctor(Box<DoctorReport>),
    RecoveryStatus(Box<RecoveryReport>),
    RecoveryReconcile(Box<ReconcileOutcome>),
    JobsList(Vec<JobRecord>),
    CatalogueList(
        CatalogueFreshness,
        Vec<(ReleaseEntry, CompatibilityAssessment)>,
    ),
    CatalogueSynced(crate::catalogue::CatalogueRefreshReport),
    StagedLauncher(String),
    LibraryList(Vec<ImageReceipt>),
    LibraryVerify(Box<ImageReceipt>),
    VentoyStatus(Map<String, Value>),
    VentoyReport(VentoySyncReport),
    BootPlan(Box<BootPlan>),
    TransferResult {
        job: Box<JobRecord>,
        receipt: Box<ImageReceipt>,
    },
    Job(Box<JobRecord>),
    LocalIsos(Vec<String>),
    Progress {
        written_bytes: u64,
    },
    TelemetryState(Box<TelemetryUsbState>),
    Ack,
}

/// Envelope returned from privileged helper -> unprivileged frontend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HelperResponseEnvelope {
    Ok {
        schema_version: u32,
        payload: HelperPayload,
    },
    Err {
        schema_version: u32,
        error: VelruError,
    },
}

/// Validate a managed opaque identifier (`image_id`, `job_id`, `plan_id`) strictly.
pub fn validate_opaque_id(id: &str, label: &str) -> Result<(), VelruError> {
    if id.is_empty()
        || id.len() > MAX_IDENTIFIER_LEN
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || id.contains("..")
    {
        return Err(VelruError::new(
            ErrorCode::InvalidManagedPath,
            format!("Invalid {label} identifier"),
        ));
    }
    Ok(())
}

/// Validate inbound IPC envelope version and request parameters before running privileged work.
pub fn validate_helper_request(env: &HelperRequestEnvelope) -> Result<(), VelruError> {
    if env.schema_version != HELPER_IPC_SCHEMA_VERSION {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Unsupported IPC schema_version {}", env.schema_version),
        ));
    }
    match &env.request {
        HelperRequest::StageLauncher { version } => crate::release::validate_upgrade(version)?,
        HelperRequest::RecoveryStatus { mount, read_write } => {
            if *read_write && !*mount {
                return Err(VelruError::new(
                    ErrorCode::PolicyRejected,
                    "read_write requires mount=true",
                ));
            }
        }
        HelperRequest::LibraryRemove { image_id } | HelperRequest::LibraryVerify { image_id } => {
            validate_opaque_id(image_id, "image_id")?;
        }
        HelperRequest::PrepareBootPlan { image_id, .. } => {
            validate_opaque_id(image_id, "image_id")?;
        }
        HelperRequest::ConfirmReboot { plan_id, .. } => {
            validate_opaque_id(plan_id, "plan_id")?;
        }
        HelperRequest::TransferEmbeddedRelease {
            release_id,
            resume_job_id,
        } => {
            validate_opaque_id(release_id, "release_id")?;
            if let Some(job_id) = resume_job_id {
                validate_opaque_id(job_id, "resume_job_id")?;
            }
        }
        HelperRequest::ImportCustomUrl {
            url,
            expected_sha256,
            ..
        } => {
            if url.len() > 2048 {
                return Err(VelruError::new(
                    ErrorCode::PolicyRejected,
                    "URL exceeds maximum IPC length",
                ));
            }
            validate_url(url, &UrlPolicy::StrictPublicHttps)?;
            if let Some(sha) = expected_sha256 {
                let lower = sha.trim().to_ascii_lowercase();
                if !is_valid_sha256_hex(&lower) {
                    return Err(VelruError::new(
                        ErrorCode::PolicyRejected,
                        "Expected SHA-256 must be 64 hexadecimal characters",
                    ));
                }
            }
        }
        HelperRequest::CancelJob { job_id } => {
            validate_opaque_id(job_id, "job_id")?;
        }
        HelperRequest::ImportLocalIso {
            managed_rel_path,
            expected_sha256,
            ..
        } => {
            validate_local_import_rel_path(managed_rel_path)?;
            if let Some(sha) = expected_sha256 {
                let lower = sha.trim().to_ascii_lowercase();
                if !is_valid_sha256_hex(&lower) {
                    return Err(VelruError::new(
                        ErrorCode::PolicyRejected,
                        "Expected SHA-256 must be 64 hexadecimal characters",
                    ));
                }
            }
        }
        HelperRequest::Status
        | HelperRequest::Doctor
        | HelperRequest::RecoverySnapshot
        | HelperRequest::RecoveryReconcile { .. }
        | HelperRequest::SystemPower { .. }
        | HelperRequest::JobsList
        | HelperRequest::CatalogueList
        | HelperRequest::CatalogueSync
        | HelperRequest::LibraryList
        | HelperRequest::ListLocalIsos
        | HelperRequest::TransferProgress
        | HelperRequest::PauseActiveTransfer
        | HelperRequest::TelemetrySet { .. }
        | HelperRequest::TelemetryGet
        | HelperRequest::VentoyStatus
        | HelperRequest::VentoySync
        | HelperRequest::VentoyRestore => {}
        HelperRequest::TelemetryCommit { queue } => {
            for item in &queue.pending {
                validate_telemetry_event_v2(&item.event)?;
            }
        }
    }
    Ok(())
}

/// Reject any unknown or spoofed JSON keys explicitly (including unit enum variants where `serde(tag)` buffers).
fn reject_unknown_ipc_keys(raw: &[u8]) -> Result<(), VelruError> {
    let val: Value = serde_json::from_slice(raw).map_err(|e| {
        VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Malformed IPC JSON: {e}"),
        )
    })?;
    let top = val.as_object().ok_or_else(|| {
        VelruError::new(
            ErrorCode::PolicyRejected,
            "IPC envelope must be a JSON object",
        )
    })?;
    if !top.keys().all(|k| k == "schema_version" || k == "request") {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Disallowed unknown key in IPC envelope",
        ));
    }
    let req = top
        .get("request")
        .and_then(|v| v.as_object())
        .ok_or_else(|| {
            VelruError::new(ErrorCode::PolicyRejected, "IPC `request` must be an object")
        })?;
    let op = req
        .get("op")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VelruError::new(ErrorCode::PolicyRejected, "IPC request missing `op`"))?;
    let allowed: &[&str] = match op {
        "status"
        | "doctor"
        | "recovery_snapshot"
        | "jobs_list"
        | "catalogue_list"
        | "catalogue_sync"
        | "library_list"
        | "list_local_isos"
        | "transfer_progress"
        | "pause_active_transfer"
        | "telemetry_get"
        | "ventoy_status"
        | "ventoy_sync"
        | "ventoy_restore" => &["op"],
        "telemetry_set" => &["op", "enabled"],
        "telemetry_commit" => &["op", "queue"],
        "recovery_status" => &["op", "mount", "read_write"],
        "recovery_reconcile" => &["op", "mount"],
        "stage_launcher" => &["op", "version"],
        "library_remove" | "library_verify" => &["op", "image_id"],
        "prepare_boot_plan" => &["op", "image_id", "experimental_default"],
        "confirm_reboot" => &["op", "plan_id", "confirm", "dry_run"],
        "system_power" => &["op", "reboot", "confirm"],
        "transfer_embedded_release" => &["op", "release_id", "resume_job_id"],
        "import_custom_url" => &["op", "url", "expected_sha256", "acknowledge_unverified"],
        "import_local_iso" => &[
            "op",
            "managed_rel_path",
            "expected_sha256",
            "acknowledge_unverified",
        ],
        "cancel_job" => &["op", "job_id"],
        other => {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                format!("Unsupported IPC operation {other:?}"),
            ));
        }
    };
    if !req.keys().all(|k| allowed.contains(&k.as_str())) {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Disallowed parameter key for IPC operation {op:?}"),
        ));
    }
    Ok(())
}

/// Parse and validate raw JSON request bytes strictly within bounds.
pub fn decode_helper_request(raw: &[u8]) -> Result<HelperRequestEnvelope, VelruError> {
    if raw.is_empty() || raw.len() > MAX_IPC_FRAME_BYTES {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "IPC request frame size out of bounds",
        ));
    }
    reject_unknown_ipc_keys(raw)?;
    let env: HelperRequestEnvelope = serde_json::from_slice(raw).map_err(|e| {
        VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Malformed or disallowed IPC request: {e}"),
        )
    })?;
    validate_helper_request(&env)?;
    Ok(env)
}

/// Write a length-prefixed JSON frame (`[4-byte BE len][payload]`), enforcing `MAX_IPC_FRAME_BYTES`.
pub fn write_framed_json<T: Serialize>(
    writer: &mut dyn Write,
    value: &T,
) -> Result<(), VelruError> {
    let payload = serde_json::to_vec(value)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("IPC serialization failed: {e}")))?;
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "IPC frame exceeds MAX_IPC_FRAME_BYTES",
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| VelruError::new(ErrorCode::PolicyRejected, "IPC frame length overflow"))?;
    writer
        .write_all(&len.to_be_bytes())
        .and_then(|_| writer.write_all(&payload))
        .and_then(|_| writer.flush())
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("IPC write failed: {e}")))
}

/// Read a single length-prefixed JSON frame strictly bounded to `MAX_IPC_FRAME_BYTES`.
pub fn read_framed_bytes(reader: &mut dyn Read) -> Result<Vec<u8>, VelruError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("IPC header read failed: {e}")))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_IPC_FRAME_BYTES {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("IPC frame length {len} exceeds 1..={MAX_IPC_FRAME_BYTES} bound"),
        ));
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("IPC payload read failed: {e}")))?;
    Ok(buf)
}

fn redact_job_for_ipc(mut job: JobRecord) -> JobRecord {
    // Keep private resume material and untrusted raw error text on the USB.
    job.source_url_fetch.clear();
    job.source_url_redacted.clear();
    job.error_message = None;
    job.strong_etag = None;
    job
}

/// Execute a validated [`HelperRequestEnvelope`] inside the privileged helper boundary.
///
/// Re-verifies every hardware, safety, path, digest, and confirmation invariant cleanly without trusting client assertions.
pub fn dispatch_helper_request(
    env: &HelperRequestEnvelope,
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    scanner: &dyn RecoveryStore,
    store: &dyn DurableUsbStore,
    rebooter: &dyn RebootPort,
) -> HelperResponseEnvelope {
    dispatch_helper_request_with_ports(env, probe, mounter, scanner, store, rebooter, None, None)
}

/// Execute a validated [`HelperRequestEnvelope`] with optional HTTP and signature-verification ports.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_helper_request_with_ports(
    env: &HelperRequestEnvelope,
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    scanner: &dyn RecoveryStore,
    store: &dyn DurableUsbStore,
    rebooter: &dyn RebootPort,
    http: Option<&dyn HttpDownloadPort>,
    verifier: Option<&dyn SignatureVerifierPort>,
) -> HelperResponseEnvelope {
    if let Err(err) = validate_helper_request(env) {
        return HelperResponseEnvelope::Err {
            schema_version: HELPER_IPC_SCHEMA_VERSION,
            error: err,
        };
    }

    let result: Result<HelperPayload, VelruError> = match &env.request {
        HelperRequest::Status => {
            inspect_status(probe).map(|(r, _)| HelperPayload::Status(Box::new(r)))
        }
        HelperRequest::Doctor => inspect_doctor(probe).map(|r| HelperPayload::Doctor(Box::new(r))),
        HelperRequest::RecoveryStatus { mount, read_write } => {
            inspect_recovery(probe, mounter, scanner, *mount, *read_write)
                .map(|(r, _, _)| HelperPayload::RecoveryStatus(Box::new(r)))
        }
        HelperRequest::RecoverySnapshot => inspect_recovery_ephemeral(probe, mounter, scanner)
            .map(|r| HelperPayload::RecoveryStatus(Box::new(r))),
        HelperRequest::RecoveryReconcile { mount } => {
            reconcile_usb_state(probe, mounter, store, *mount)
                .map(|r| HelperPayload::RecoveryReconcile(Box::new(r)))
        }
        HelperRequest::JobsList => list_jobs(probe, mounter, store).map(|jobs| {
            HelperPayload::JobsList(jobs.into_iter().map(redact_job_for_ipc).collect())
        }),
        HelperRequest::CatalogueSync => match (http, verifier) {
            (Some(h), Some(v)) => crate::app::sync_catalogue(probe, mounter, h, v, store)
                .map(HelperPayload::CatalogueSynced),
            _ => Err(VelruError::new(
                ErrorCode::PolicyRejected,
                "Missing catalogue adapters",
            )),
        },
        HelperRequest::CatalogueList => verifier
            .ok_or_else(|| {
                VelruError::new(ErrorCode::PolicyRejected, "Catalogue verifier unavailable")
            })
            .and_then(|v| crate::app::runtime_catalogue(probe, mounter, store, v))
            .map(|(state, items)| HelperPayload::CatalogueList(state, items)),
        HelperRequest::LibraryRemove { image_id } => {
            crate::app::remove_library_image(probe, mounter, store, image_id)
                .map(|_| HelperPayload::Ack)
        }
        HelperRequest::StageLauncher { version } => match (http, verifier) {
            (Some(h), Some(v)) => {
                crate::release::stage_launcher(probe, mounter, store, h, v, version)
                    .map(HelperPayload::StagedLauncher)
            }
            _ => Err(VelruError::new(
                ErrorCode::PolicyRejected,
                "Missing update adapters",
            )),
        },
        HelperRequest::LibraryList => {
            list_library(probe, mounter, store).map(HelperPayload::LibraryList)
        }
        HelperRequest::LibraryVerify { image_id } => {
            verify_published_image(probe, mounter, store, image_id)
                .map(|r| HelperPayload::LibraryVerify(Box::new(r)))
        }
        HelperRequest::VentoyStatus => {
            inspect_ventoy_status(probe, mounter, store).map(HelperPayload::VentoyStatus)
        }
        HelperRequest::VentoySync => {
            sync_ventoy_config_cmd(probe, mounter, store, BootPlanMode::ManualGuided, None)
                .map(HelperPayload::VentoyReport)
        }
        HelperRequest::VentoyRestore => {
            restore_ventoy_backup_cmd(probe, mounter, store).map(HelperPayload::VentoyReport)
        }
        HelperRequest::PrepareBootPlan {
            image_id,
            experimental_default,
        } => {
            let mode = if *experimental_default {
                BootPlanMode::ExperimentalPersistentDefault
            } else {
                BootPlanMode::ManualGuided
            };
            prepare_boot_plan(probe, mounter, store, image_id, mode)
                .map(|p| HelperPayload::BootPlan(Box::new(p)))
        }
        HelperRequest::ConfirmReboot {
            plan_id,
            confirm,
            dry_run,
        } => execute_reboot_plan(probe, mounter, store, rebooter, plan_id, *confirm, *dry_run)
            .map(|p| HelperPayload::BootPlan(Box::new(p))),
        HelperRequest::SystemPower { reboot, confirm } => {
            execute_system_power(probe, mounter, rebooter, *reboot, *confirm)
                .map(|()| HelperPayload::Ack)
        }
        HelperRequest::TransferEmbeddedRelease {
            release_id,
            resume_job_id,
        } => match (http, verifier) {
            (Some(http_port), Some(sig_port)) => transfer_embedded_release(
                probe,
                mounter,
                http_port,
                sig_port,
                store,
                release_id,
                resume_job_id.as_deref(),
            )
            .map(|(job, receipt)| HelperPayload::TransferResult {
                job: Box::new(redact_job_for_ipc(job)),
                receipt: Box::new(receipt),
            }),
            _ => Err(VelruError::new(
                ErrorCode::PolicyRejected,
                "Transfer ports unavailable in this helper context",
            )),
        },
        HelperRequest::ImportCustomUrl {
            url,
            expected_sha256,
            acknowledge_unverified,
        } => match http {
            Some(http_port) => import_custom_url(
                probe,
                mounter,
                http_port,
                store,
                url,
                expected_sha256.as_deref(),
                *acknowledge_unverified,
                None,
            )
            .map(|(job, receipt)| HelperPayload::TransferResult {
                job: Box::new(redact_job_for_ipc(job)),
                receipt: Box::new(receipt),
            }),
            None => Err(VelruError::new(
                ErrorCode::PolicyRejected,
                "HTTP transfer port unavailable in this helper context",
            )),
        },
        HelperRequest::CancelJob { job_id } => cancel_job(probe, mounter, store, job_id)
            .map(|job| HelperPayload::Job(Box::new(redact_job_for_ipc(job)))),
        HelperRequest::ListLocalIsos => {
            list_local_import_isos(probe, mounter, store).map(HelperPayload::LocalIsos)
        }
        HelperRequest::ImportLocalIso {
            managed_rel_path,
            expected_sha256,
            acknowledge_unverified,
        } => import_local_iso(
            probe,
            mounter,
            store,
            managed_rel_path,
            expected_sha256.as_deref(),
            *acknowledge_unverified,
        )
        .map(|(job, receipt)| HelperPayload::TransferResult {
            job: Box::new(redact_job_for_ipc(job)),
            receipt: Box::new(receipt),
        }),
        HelperRequest::TransferProgress => Ok(HelperPayload::Progress { written_bytes: 0 }),
        HelperRequest::PauseActiveTransfer => Ok(HelperPayload::Ack),
        HelperRequest::TelemetrySet { enabled } => {
            crate::app::set_telemetry_preference(probe, mounter, store, *enabled)
                .map(|()| HelperPayload::Ack)
        }
        HelperRequest::TelemetryGet => load_telemetry_usb_state(probe, mounter, store)
            .map(|s| HelperPayload::TelemetryState(Box::new(s))),
        HelperRequest::TelemetryCommit { queue } => {
            save_telemetry_usb_queue(probe, mounter, store, queue.clone())
                .map(|()| HelperPayload::Ack)
        }
    };

    match result {
        Ok(payload) => HelperResponseEnvelope::Ok {
            schema_version: HELPER_IPC_SCHEMA_VERSION,
            payload,
        },
        Err(error) => HelperResponseEnvelope::Err {
            schema_version: HELPER_IPC_SCHEMA_VERSION,
            error,
        },
    }
}
