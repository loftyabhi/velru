//! Streaming download state machine and RFC 9110 Range/If-Range resume rules (`P3-02`, `P3-03`, §7).

use serde::{Deserialize, Serialize};

use crate::catalogue::CompatibilitySupport;
use crate::error::{ErrorCode, VelruError};
use crate::policy::url_policy::MAX_CUSTOM_IMAGE_BYTES;
use crate::verification::{TrustTier, VerificationMethod};

/// Download and commit job lifecycle (§7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Preflight,
    Downloading,
    Paused,
    Verifying,
    AwaitingAcknowledgement,
    Publishing,
    Recovering,
    Ready,
    Rejected,
    Failed,
}

/// Persisted download queue file path on verified USB (`#33`).
pub const DOWNLOAD_QUEUE_REL: &str = "state/queue.json";

/// Maximum bounded items allowed in the persistent USB download queue.
pub const MAX_DOWNLOAD_QUEUE_ITEMS: usize = 32;

/// Status of an entry inside [`DownloadQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueItemStatus {
    Pending,
    Active,
    Paused,
    Failed,
    Completed,
    Skipped,
}

/// Queue action applied via CLI, IPC, or UI (`#33`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueMutation {
    PauseQueue,
    ResumeQueue,
    RetryItem,
    SkipItem,
    RemoveKeepPartial,
    DiscardItem,
}

/// Single queued OS ISO transfer entry persisted on the verified USB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedDownloadItem {
    pub item_id: String,
    pub release_id: String,
    pub display_name: String,
    pub expected_size: Option<u64>,
    pub durable_offset: u64,
    pub job_id: Option<String>,
    pub status: QueueItemStatus,
    pub error_message: Option<String>,
    pub added_at_unix: u64,
}

/// Persistent sequential ISO download queue stored atomically at `/state/queue.json` (`#33`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadQueue {
    pub schema_version: u32,
    pub paused: bool,
    #[serde(default)]
    pub stop_reason: Option<String>,
    #[serde(default)]
    pub items: Vec<QueuedDownloadItem>,
}

impl Default for DownloadQueue {
    fn default() -> Self {
        Self {
            schema_version: 1,
            paused: false,
            stop_reason: None,
            items: Vec::new(),
        }
    }
}

impl DownloadQueue {
    /// Index of the next runnable entry when queue advancement is not paused.
    pub fn next_runnable_index(&self) -> Option<usize> {
        if self.paused {
            return None;
        }
        self.items.iter().position(|it| {
            matches!(
                it.status,
                QueueItemStatus::Pending | QueueItemStatus::Active
            )
        })
    }

    /// Remaining bytes needed to finish all non-terminal queued items.
    pub fn remaining_bytes(&self) -> u64 {
        self.items
            .iter()
            .filter(|it| {
                matches!(
                    it.status,
                    QueueItemStatus::Pending
                        | QueueItemStatus::Active
                        | QueueItemStatus::Paused
                        | QueueItemStatus::Failed
                )
            })
            .fold(0u64, |acc, it| {
                let rem = it
                    .expected_size
                    .unwrap_or(0)
                    .saturating_sub(it.durable_offset.min(it.expected_size.unwrap_or(0)));
                acc.saturating_add(rem)
            })
    }
}

/// Persisted download job state stored at `/state/jobs/<job-id>.json` (§7.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRecord {
    pub schema_version: u32,
    pub job_id: String,
    pub release_id: String,
    pub source_url_redacted: String,
    pub source_url_fetch: String,
    pub expected_size: Option<u64>,
    pub expected_sha256: Option<String>,
    pub strong_etag: Option<String>,
    pub durable_offset: u64,
    pub state: JobState,
    pub attempts: u32,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
    pub error_code: Option<ErrorCode>,
    pub error_message: Option<String>,
    pub staging_rel_path: String,
    pub generated_image_name: Option<String>,
    pub trust_tier: Option<TrustTier>,
    pub verification_method: VerificationMethod,
    pub signer_fingerprint: Option<String>,
    pub trusted_catalogue_version: Option<u64>,
    pub explicit_acknowledgement: bool,
    pub compatibility_evidence_ids: Vec<String>,
    #[serde(default)]
    pub secure_boot_support: Option<CompatibilitySupport>,
    #[serde(default)]
    pub restart_reason: Option<String>,
    #[serde(default)]
    pub has_strong_validator: bool,
    #[serde(default)]
    pub resolved_origin: Option<String>,
}

/// Fine-grained transfer execution stage reported by `velrud` to the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferStage {
    #[default]
    Idle,
    Preflight,
    Connecting,
    Downloading,
    Retrying,
    Verifying,
    Publishing,
    Paused,
    Failed,
    Ready,
}

/// Live transfer telemetry snapshot reported via `HelperRequest::TransferProgress`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TransferProgressSnapshot {
    pub job_id: Option<String>,
    pub attempt: u32,
    pub requested_offset: u64,
    pub accepted_offset: Option<u64>,
    pub live_bytes: u64,
    pub durable_bytes: u64,
    pub expected_total: Option<u64>,
    pub stage: TransferStage,
    pub restart_reason: Option<String>,
    pub active_source: Option<String>,
}

/// Return true if `code` is a transient network/transfer failure that may be retried or resumed.
pub fn is_transient_transfer_error(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::NetworkOffline
            | ErrorCode::NetworkTimeout
            | ErrorCode::StreamInterrupted
            | ErrorCode::HttpError
    )
}

/// Return true if `code` is eligible for automatic in-call retry with backoff.
pub fn is_auto_retryable_stream_error(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::NetworkTimeout | ErrorCode::StreamInterrupted
    )
}

/// Return true if an HTTP ETag is strong (non-empty and not weak `W/` per RFC 9110).
pub fn is_strong_etag(etag: &str) -> bool {
    let t = etag.trim();
    !t.is_empty() && !t.starts_with("W/") && !t.starts_with("w/")
}

/// Decision for whether a download can resume at a byte offset or must restart from 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumePlan {
    FreshStart,
    ResumeRange { offset: u64, if_range_etag: String },
}

/// Compute a safe HTTP resume plan using durable checkpoint, actual `.part` size, and strong ETag.
pub fn plan_resume(job: &JobRecord, on_disk_bytes: u64) -> ResumePlan {
    let safe_offset = on_disk_bytes.min(job.durable_offset);
    if safe_offset == 0 {
        return ResumePlan::FreshStart;
    }
    if let Some(exp) = job.expected_size {
        if safe_offset > exp {
            return ResumePlan::FreshStart;
        }
    }
    match job.strong_etag.as_deref() {
        Some(etag) if is_strong_etag(etag) => ResumePlan::ResumeRange {
            offset: safe_offset,
            if_range_etag: etag.to_string(),
        },
        _ => ResumePlan::FreshStart,
    }
}

/// Parsed HTTP `Content-Range` response header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentRange {
    Bytes {
        start: u64,
        end: u64,
        total: Option<u64>,
    },
    Unsatisfied {
        total: Option<u64>,
    },
}

/// Strictly parse RFC 9110 `Content-Range` header (`bytes a-b/c`, `bytes a-b/*`, `bytes */c`).
pub fn parse_content_range(raw: &str) -> Result<ContentRange, VelruError> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("bytes ")
        .or_else(|| trimmed.strip_prefix("BYTES "))
        .ok_or_else(|| {
            VelruError::new(
                ErrorCode::HttpRangeInvalid,
                format!("Unsupported Content-Range unit: {trimmed:?}"),
            )
        })?;
    let (range_part, total_part) = rest.split_once('/').ok_or_else(|| {
        VelruError::new(
            ErrorCode::HttpRangeInvalid,
            format!("Malformed Content-Range header: {trimmed:?}"),
        )
    })?;
    let total = if total_part.trim() == "*" {
        None
    } else {
        Some(total_part.trim().parse::<u64>().map_err(|_| {
            VelruError::new(ErrorCode::HttpRangeInvalid, "Invalid Content-Range total")
        })?)
    };

    if range_part.trim() == "*" {
        return Ok(ContentRange::Unsatisfied { total });
    }
    let (s_str, e_str) = range_part
        .split_once('-')
        .ok_or_else(|| VelruError::new(ErrorCode::HttpRangeInvalid, "Malformed byte-range span"))?;
    let start = s_str
        .trim()
        .parse::<u64>()
        .map_err(|_| VelruError::new(ErrorCode::HttpRangeInvalid, "Invalid Content-Range start"))?;
    let end = e_str
        .trim()
        .parse::<u64>()
        .map_err(|_| VelruError::new(ErrorCode::HttpRangeInvalid, "Invalid Content-Range end"))?;
    if end < start {
        return Err(VelruError::new(
            ErrorCode::HttpRangeInvalid,
            "Content-Range end precedes start",
        ));
    }
    if let Some(tot) = total {
        if end >= tot {
            return Err(VelruError::new(
                ErrorCode::HttpRangeInvalid,
                "Content-Range end exceeds representation total",
            ));
        }
    }
    Ok(ContentRange::Bytes { start, end, total })
}

/// Validated action determined from an HTTP response status & headers (§7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpResponseAction {
    /// Truncate `.part` to zero and write complete representation (covers fresh `200` and ignored-Range `200`).
    TruncateAndWriteFromZero {
        expected_total: Option<u64>,
        strong_etag: Option<String>,
    },
    /// Append cleanly starting at `offset` (`206 Partial Content` validated).
    AppendFromOffset {
        offset: u64,
        expected_total: Option<u64>,
        strong_etag: Option<String>,
    },
    /// `416` where on-disk bytes already equal expected representation size -> proceed straight to full-file SHA-256 verification.
    AlreadyCompleteVerify,
}

/// Evaluate HTTP status + range/validator headers strictly against RFC 9110 semantics (`P3-03`, §7.3).
pub fn evaluate_http_response(
    plan: &ResumePlan,
    status: u16,
    response_etag: Option<&str>,
    content_range_hdr: Option<&str>,
    content_length: Option<u64>,
    expected_size: Option<u64>,
    on_disk_bytes: u64,
) -> Result<HttpResponseAction, VelruError> {
    let strong_resp_etag = response_etag
        .filter(|e| is_strong_etag(e))
        .map(str::to_string);

    match status {
        200 => {
            if let Some(len) = content_length {
                if len > MAX_CUSTOM_IMAGE_BYTES {
                    return Err(VelruError::new(
                        ErrorCode::PolicyRejected,
                        format!("Response size {len} exceeds custom maximum"),
                    ));
                }
                if let Some(exp) = expected_size {
                    if len != exp {
                        return Err(VelruError::new(
                            ErrorCode::ImageHashMismatch,
                            format!("Content-Length {len} does not match expected {exp}"),
                        ));
                    }
                }
            }
            // Server returned full representation (`200` even if `Range` was sent) -> MUST truncate and restart, never append.
            Ok(HttpResponseAction::TruncateAndWriteFromZero {
                expected_total: content_length.or(expected_size),
                strong_etag: strong_resp_etag,
            })
        }
        206 => {
            let ResumePlan::ResumeRange {
                offset,
                if_range_etag,
            } = plan
            else {
                return Err(VelruError::new(
                    ErrorCode::HttpRangeInvalid,
                    "Received unexpected HTTP 206 for non-range request",
                ));
            };
            let resp_et = response_etag.ok_or_else(|| {
                VelruError::new(
                    ErrorCode::HttpRangeInvalid,
                    "HTTP 206 response missing ETag validator; refusing unsafe splice",
                )
            })?;
            if resp_et != if_range_etag {
                return Err(VelruError::new(
                    ErrorCode::HttpRangeInvalid,
                    "Response ETag changed during 206 resume; refusing corrupted splice",
                ));
            }
            let cr_raw = content_range_hdr.ok_or_else(|| {
                VelruError::new(
                    ErrorCode::HttpRangeInvalid,
                    "HTTP 206 response missing Content-Range header",
                )
            })?;
            let ContentRange::Bytes { start, end, total } = parse_content_range(cr_raw)? else {
                return Err(VelruError::new(
                    ErrorCode::HttpRangeInvalid,
                    "HTTP 206 returned unsatisfied Content-Range",
                ));
            };
            if start != *offset {
                return Err(VelruError::new(
                    ErrorCode::HttpRangeInvalid,
                    format!("HTTP 206 Content-Range start {start} != requested offset {offset}"),
                ));
            }
            let span_len = end - start + 1;
            if let Some(len) = content_length {
                if len != span_len {
                    return Err(VelruError::new(
                        ErrorCode::HttpRangeInvalid,
                        format!("HTTP 206 Content-Length {len} != span {span_len}"),
                    ));
                }
            }
            if let (Some(tot), Some(exp)) = (total, expected_size) {
                if tot != exp {
                    return Err(VelruError::new(
                        ErrorCode::HttpRangeInvalid,
                        format!("HTTP 206 total {tot} != expected size {exp}"),
                    ));
                }
            }
            Ok(HttpResponseAction::AppendFromOffset {
                offset: *offset,
                expected_total: total.or(expected_size),
                strong_etag: strong_resp_etag.or_else(|| Some(if_range_etag.clone())),
            })
        }
        416 => {
            let cr = content_range_hdr.map(parse_content_range).transpose()?;
            let complete_len = match (cr, expected_size) {
                (Some(ContentRange::Unsatisfied { total: Some(tot) }), Some(exp)) => {
                    tot == exp && on_disk_bytes == exp
                }
                (Some(ContentRange::Unsatisfied { total: Some(tot) }), None) => {
                    on_disk_bytes == tot && tot > 0
                }
                (None, Some(exp)) => on_disk_bytes == exp && exp > 0,
                _ => false,
            };
            if complete_len {
                Ok(HttpResponseAction::AlreadyCompleteVerify)
            } else {
                Err(VelruError::new(
                    ErrorCode::HttpRangeInvalid,
                    "HTTP 416 does not match complete expected length; restart download cleanly",
                ))
            }
        }
        other => Err(VelruError::new(
            ErrorCode::HttpError,
            format!("Unexpected HTTP status {other}"),
        )),
    }
}
