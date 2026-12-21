//! Durable publication transactions, crash reconciliation, and library revalidation (`P3-05`, `P3-06`, §8).

use serde::{Deserialize, Serialize};

use crate::catalogue::CompatibilitySupport;
use crate::download::{JobRecord, JobState};
use crate::error::{ErrorCode, VelruError};
use crate::model::{VerifiedMount, VerifiedUsbSession};
use crate::policy::path_guard::{check_case_collision, validate_managed_rel_path};
use crate::ports::DurableUsbStore;
use crate::verification::{ImageReceipt, TrustTier, VerificationMethod};

/// Progress stages inside an atomic publication intent (§8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublishPhase {
    Prepared,
    ImageMoved,
    ReceiptWritten,
    Committed,
}

/// Persisted publication intent stored under `/state/transactions/<tx-id>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishIntent {
    pub schema_version: u32,
    pub transaction_id: String,
    pub job_id: String,
    pub release_id: String,
    pub staging_rel_path: String,
    pub target_rel_path: String,
    pub receipt_rel_path: String,
    pub expected_sha256: String,
    pub expected_size: u64,
    pub trust_tier: TrustTier,
    pub verification_method: VerificationMethod,
    pub signer_fingerprint: Option<String>,
    pub trusted_catalogue_version: Option<u64>,
    pub explicit_acknowledgement: bool,
    pub compatibility_evidence_ids: Vec<String>,
    #[serde(default)]
    pub secure_boot_support: Option<CompatibilitySupport>,
    pub phase: PublishPhase,
    pub created_at_unix: u64,
}

/// Explicit fault-injection boundary points for crash-recovery testing (`P3-05`, `P5-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashInjectionPoint {
    None,
    AfterIntentPrepared,
    AfterImageMoved,
    AfterReceiptWritten,
}

/// Generate a safe ASCII managed image filename under `bootable/images/` (`§5.1`).
pub fn managed_image_filename(release_id: &str, sha256: &str) -> Result<String, VelruError> {
    let prefix: String = release_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(48)
        .collect();
    let short_hash: String = sha256.chars().take(12).collect();
    let name = format!("{prefix}-{short_hash}.iso");
    let rel = format!("bootable/images/{name}");
    validate_managed_rel_path(&rel)?;
    Ok(name)
}

/// Execute the crash-recoverable publication transaction protocol (§8.1).
pub fn publish_verified_image(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    job: &mut JobRecord,
    now_unix: u64,
    crash_at: CrashInjectionPoint,
) -> Result<ImageReceipt, VelruError> {
    if !mount.is_writable() {
        return Err(VelruError::new(
            ErrorCode::UsbReadOnly,
            "Verified USB mount is read-only; cannot publish image",
        ));
    }

    let trust = job.trust_tier.ok_or_else(|| {
        VelruError::new(
            ErrorCode::PolicyRejected,
            "Image cannot be published without a completed trust evaluation",
        )
    })?;
    match trust {
        TrustTier::PublisherVerified | TrustTier::CatalogueVerified => {}
        TrustTier::IntegrityChecked | TrustTier::Unverified => {
            if !job.explicit_acknowledgement {
                return Err(VelruError::new(
                    ErrorCode::AcknowledgmentRequired,
                    "Unverified/custom image requires explicit user acknowledgement before publication",
                ));
            }
        }
        TrustTier::Rejected => {
            return Err(VelruError::new(
                ErrorCode::ImageHashMismatch,
                "Rejected image cannot be published",
            ));
        }
    }

    // Rehash complete staged `.part` file on USB before committing (§8.1 step 2).
    let (actual_size, actual_sha256) =
        store.stream_sha256(session, mount, &job.staging_rel_path)?;
    if let Some(exp_sz) = job.expected_size {
        if actual_size != exp_sz {
            job.state = JobState::Rejected;
            let _ = persist_job(store, session, mount, job);
            return Err(VelruError::new(
                ErrorCode::ImageHashMismatch,
                format!("Staged byte count {actual_size} != expected {exp_sz}"),
            ));
        }
    }
    if let Some(exp_sha) = &job.expected_sha256 {
        if !actual_sha256.eq_ignore_ascii_case(exp_sha) {
            job.state = JobState::Rejected;
            let _ = persist_job(store, session, mount, job);
            return Err(VelruError::new(
                ErrorCode::ImageHashMismatch,
                "Staged SHA-256 digest mismatch during pre-commit verification",
            ));
        }
    }

    let generated_name = managed_image_filename(&job.release_id, &actual_sha256)?;
    let target_rel = format!("bootable/images/{generated_name}");
    let receipt_stem = generated_name.trim_end_matches(".iso");
    let receipt_rel = format!("state/receipts/{receipt_stem}.json");
    let tx_id = format!("tx-{}", job.job_id);
    let tx_rel = format!("state/transactions/{tx_id}.json");

    validate_managed_rel_path(&target_rel)?;
    validate_managed_rel_path(&receipt_rel)?;
    validate_managed_rel_path(&tx_rel)?;

    // Reject case-folding collisions or overwriting an existing distinct artifact (§8.1 step 3).
    let existing = store.list_managed_rel_paths(session, mount, "bootable/images")?;
    if existing.iter().any(|p| p == &target_rel) {
        let (_, cur_sha) = store.stream_sha256(session, mount, &target_rel)?;
        if cur_sha != actual_sha256 {
            return Err(VelruError::new(
                ErrorCode::InvalidManagedPath,
                format!("Refusing to overwrite differing existing artifact {target_rel}"),
            ));
        }
    } else {
        check_case_collision(existing.iter().map(String::as_str), &target_rel)?;
    }

    let mut intent = PublishIntent {
        schema_version: 1,
        transaction_id: tx_id.clone(),
        job_id: job.job_id.clone(),
        release_id: job.release_id.clone(),
        staging_rel_path: job.staging_rel_path.clone(),
        target_rel_path: target_rel.clone(),
        receipt_rel_path: receipt_rel.clone(),
        expected_sha256: actual_sha256.clone(),
        expected_size: actual_size,
        trust_tier: trust,
        verification_method: job.verification_method,
        signer_fingerprint: job.signer_fingerprint.clone(),
        trusted_catalogue_version: job.trusted_catalogue_version,
        explicit_acknowledgement: job.explicit_acknowledgement,
        compatibility_evidence_ids: job.compatibility_evidence_ids.clone(),
        secure_boot_support: job.secure_boot_support,
        phase: PublishPhase::Prepared,
        created_at_unix: now_unix,
    };

    job.state = JobState::Publishing;
    job.updated_at_unix = now_unix;
    persist_job(store, session, mount, job)?;

    let intent_bytes = serde_json::to_vec_pretty(&intent)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Serialize intent failed: {e}")))?;
    store.write_atomic_fsync(session, mount, &tx_rel, &intent_bytes)?;
    if crash_at == CrashInjectionPoint::AfterIntentPrepared {
        return Err(VelruError::new(
            ErrorCode::CommitInterrupted,
            "Crash simulated immediately after writing PublishIntent",
        ));
    }

    // Step 3: Move staged `.part` into `/bootable/images/<generated_name>` and sync directories.
    store.rename_and_sync(session, mount, &job.staging_rel_path, &target_rel)?;
    intent.phase = PublishPhase::ImageMoved;
    let moved_bytes = serde_json::to_vec_pretty(&intent)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Serialize intent failed: {e}")))?;
    store.write_atomic_fsync(session, mount, &tx_rel, &moved_bytes)?;
    if crash_at == CrashInjectionPoint::AfterImageMoved {
        return Err(VelruError::new(
            ErrorCode::CommitInterrupted,
            "Crash simulated immediately after moving image to library",
        ));
    }

    // Step 4: Write verification receipt.
    let receipt = build_receipt_from_intent(&intent, now_unix);
    let receipt_bytes = serde_json::to_vec_pretty(&receipt)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Serialize receipt failed: {e}")))?;
    store.write_atomic_fsync(session, mount, &receipt_rel, &receipt_bytes)?;
    intent.phase = PublishPhase::ReceiptWritten;
    let written_bytes = serde_json::to_vec_pretty(&intent)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Serialize intent failed: {e}")))?;
    store.write_atomic_fsync(session, mount, &tx_rel, &written_bytes)?;
    if crash_at == CrashInjectionPoint::AfterReceiptWritten {
        return Err(VelruError::new(
            ErrorCode::CommitInterrupted,
            "Crash simulated immediately after writing receipt",
        ));
    }

    // Step 6: Mark committed and mark job Ready.
    intent.phase = PublishPhase::Committed;
    let committed_bytes = serde_json::to_vec_pretty(&intent)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Serialize intent failed: {e}")))?;
    store.write_atomic_fsync(session, mount, &tx_rel, &committed_bytes)?;

    job.state = JobState::Ready;
    job.generated_image_name = Some(generated_name);
    job.updated_at_unix = now_unix;
    job.error_code = None;
    job.error_message = None;
    persist_job(store, session, mount, job)?;

    Ok(receipt)
}

fn build_receipt_from_intent(intent: &PublishIntent, verified_at_unix: u64) -> ImageReceipt {
    let generated_name = intent
        .target_rel_path
        .strip_prefix("bootable/images/")
        .unwrap_or(&intent.target_rel_path)
        .to_string();
    let image_id = generated_name.trim_end_matches(".iso").to_string();
    ImageReceipt {
        schema_version: 1,
        image_id,
        release_id: intent.release_id.clone(),
        generated_name,
        size_bytes: intent.expected_size,
        actual_sha256: intent.expected_sha256.clone(),
        trust_tier: intent.trust_tier,
        verification_method: intent.verification_method,
        signer_fingerprint: intent.signer_fingerprint.clone(),
        trusted_catalogue_version: intent.trusted_catalogue_version,
        verified_at_unix,
        explicit_acknowledgement: intent.explicit_acknowledgement,
        compatibility_evidence_ids: intent.compatibility_evidence_ids.clone(),
        secure_boot_support: intent.secure_boot_support,
    }
}

/// Persist a [`JobRecord`] atomically inside `/state/jobs/<job_id>.json`.
pub fn persist_job(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    job: &JobRecord,
) -> Result<(), VelruError> {
    let rel = format!("state/jobs/{}.json", job.job_id);
    validate_managed_rel_path(&rel)?;
    // Microsoft download URLs contain temporary authorization tokens. Keep
    // those in memory only, never in removable-drive checkpoint metadata.
    let mut public_job;
    let job = if job.release_id.starts_with("custom-url-")
        && url::Url::parse(&job.source_url_fetch).is_ok_and(|u| {
            u.query().is_some()
                && u.host_str().is_some_and(|h| {
                    h.ends_with(".microsoft.com")
                        || h == "software-download.microsoft.com.edgekey.net"
                })
        }) {
        public_job = job.clone();
        public_job.source_url_redacted = crate::policy::redact_url_for_log(&job.source_url_fetch);
        public_job.source_url_fetch.clear();
        public_job.error_message = None;
        &public_job
    } else {
        job
    };
    let bytes = serde_json::to_vec_pretty(job)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Serialize job failed: {e}")))?;
    store.write_atomic_fsync(session, mount, &rel, &bytes)
}

/// Summary of crash-recovery transaction reconciliation (§8.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileOutcome {
    pub completed: Vec<String>,
    pub quarantined: Vec<String>,
    pub pending_resumable: Vec<String>,
}

/// Reconcile any incomplete [`PublishIntent`] files under `/state/transactions/` (§8.1/§8.2).
pub fn reconcile_transactions(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    now_unix: u64,
) -> Result<ReconcileOutcome, VelruError> {
    let tx_files = store.list_managed_rel_paths(session, mount, "state/transactions")?;
    let mut outcome = ReconcileOutcome {
        completed: Vec::new(),
        quarantined: Vec::new(),
        pending_resumable: Vec::new(),
    };

    for tx_rel in tx_files {
        if !tx_rel.ends_with(".json") {
            continue;
        }
        let raw = store.read_bounded_file(session, mount, &tx_rel, 64 * 1024)?;
        let mut intent: PublishIntent = serde_json::from_slice(&raw).map_err(|e| {
            VelruError::new(
                ErrorCode::RecoveryRequired,
                format!("Corrupt transaction file {tx_rel}: {e}"),
            )
        })?;
        if intent.phase == PublishPhase::Committed {
            continue;
        }

        let job_rel = format!("state/jobs/{}.json", intent.job_id);
        let mut maybe_job: Option<JobRecord> = store
            .read_bounded_file(session, mount, &job_rel, 64 * 1024)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());

        match intent.phase {
            PublishPhase::Prepared => {
                // Rename hadn't completed yet (or crashed before rename). Check if target or staging has complete bytes.
                if store.file_exists(session, mount, &intent.target_rel_path)? {
                    // Rename happened right before intent phase update; validate target digest!
                    let (sz, sha) = store.stream_sha256(session, mount, &intent.target_rel_path)?;
                    if sz == intent.expected_size && sha == intent.expected_sha256 {
                        finish_reconcile_commit(
                            store,
                            session,
                            mount,
                            &tx_rel,
                            &mut intent,
                            maybe_job.as_mut(),
                            now_unix,
                        )?;
                        outcome.completed.push(intent.transaction_id);
                    } else {
                        quarantine_corrupt(
                            store,
                            session,
                            mount,
                            &tx_rel,
                            &mut intent,
                            maybe_job.as_mut(),
                            &mut outcome,
                        )?;
                    }
                } else {
                    // Safe pre-move state: staging `.part` stays untouched and resumable.
                    if let Some(job) = maybe_job.as_mut() {
                        if job.state == JobState::Publishing {
                            job.state = JobState::Paused;
                            job.updated_at_unix = now_unix;
                            persist_job(store, session, mount, job)?;
                        }
                    }
                    outcome.pending_resumable.push(intent.job_id);
                }
            }
            PublishPhase::ImageMoved => {
                let (sz, sha) = store.stream_sha256(session, mount, &intent.target_rel_path)?;
                if sz == intent.expected_size && sha == intent.expected_sha256 {
                    finish_reconcile_commit(
                        store,
                        session,
                        mount,
                        &tx_rel,
                        &mut intent,
                        maybe_job.as_mut(),
                        now_unix,
                    )?;
                    outcome.completed.push(intent.transaction_id);
                } else {
                    quarantine_corrupt(
                        store,
                        session,
                        mount,
                        &tx_rel,
                        &mut intent,
                        maybe_job.as_mut(),
                        &mut outcome,
                    )?;
                }
            }
            PublishPhase::ReceiptWritten => {
                let (sz, sha) = store.stream_sha256(session, mount, &intent.target_rel_path)?;
                if sz == intent.expected_size && sha == intent.expected_sha256 {
                    intent.phase = PublishPhase::Committed;
                    let bytes = serde_json::to_vec_pretty(&intent).map_err(|e| {
                        VelruError::new(ErrorCode::Io, format!("Serialize intent failed: {e}"))
                    })?;
                    store.write_atomic_fsync(session, mount, &tx_rel, &bytes)?;
                    if let Some(job) = maybe_job.as_mut() {
                        job.state = JobState::Ready;
                        job.updated_at_unix = now_unix;
                        persist_job(store, session, mount, job)?;
                    }
                    outcome.completed.push(intent.transaction_id);
                } else {
                    quarantine_corrupt(
                        store,
                        session,
                        mount,
                        &tx_rel,
                        &mut intent,
                        maybe_job.as_mut(),
                        &mut outcome,
                    )?;
                }
            }
            PublishPhase::Committed => {}
        }
    }

    Ok(outcome)
}

fn finish_reconcile_commit(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    tx_rel: &str,
    intent: &mut PublishIntent,
    maybe_job: Option<&mut JobRecord>,
    now_unix: u64,
) -> Result<(), VelruError> {
    let receipt = build_receipt_from_intent(intent, now_unix);
    let receipt_bytes = serde_json::to_vec_pretty(&receipt)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Serialize receipt failed: {e}")))?;
    store.write_atomic_fsync(session, mount, &intent.receipt_rel_path, &receipt_bytes)?;
    intent.phase = PublishPhase::Committed;
    let tx_bytes = serde_json::to_vec_pretty(intent)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Serialize intent failed: {e}")))?;
    store.write_atomic_fsync(session, mount, tx_rel, &tx_bytes)?;
    if let Some(job) = maybe_job {
        job.state = JobState::Ready;
        job.generated_image_name = Some(receipt.generated_name);
        job.updated_at_unix = now_unix;
        persist_job(store, session, mount, job)?;
    }
    Ok(())
}

fn quarantine_corrupt(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    tx_rel: &str,
    intent: &mut PublishIntent,
    maybe_job: Option<&mut JobRecord>,
    outcome: &mut ReconcileOutcome,
) -> Result<(), VelruError> {
    let bad_rel = format!("quarantine/{}.bad", intent.transaction_id);
    validate_managed_rel_path(&bad_rel)?;
    if store.file_exists(session, mount, &intent.target_rel_path)? {
        store.rename_and_sync(session, mount, &intent.target_rel_path, &bad_rel)?;
    }
    intent.phase = PublishPhase::Committed;
    let bytes = serde_json::to_vec_pretty(intent)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Serialize intent failed: {e}")))?;
    store.write_atomic_fsync(session, mount, tx_rel, &bytes)?;
    if let Some(job) = maybe_job {
        job.state = JobState::Rejected;
        job.error_code = Some(ErrorCode::ImageHashMismatch);
        job.error_message =
            Some("Recovered image failed integrity check and was quarantined".into());
        persist_job(store, session, mount, job)?;
    }
    outcome.quarantined.push(bad_rel);
    Ok(())
}

/// Re-read and rehash an already published library image on disk against its receipt (`velru library verify`).
pub fn verify_library_image(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    image_id: &str,
) -> Result<ImageReceipt, VelruError> {
    let clean_id = image_id.trim_end_matches(".iso");
    let receipt_rel = format!("state/receipts/{clean_id}.json");
    validate_managed_rel_path(&receipt_rel)?;
    let raw = store.read_bounded_file(session, mount, &receipt_rel, 64 * 1024)?;
    let receipt: ImageReceipt = serde_json::from_slice(&raw).map_err(|e| {
        VelruError::new(
            ErrorCode::RecoveryRequired,
            format!("Corrupt receipt {receipt_rel}: {e}"),
        )
    })?;
    if receipt.schema_version != 1
        || receipt.image_id != clean_id
        || receipt.generated_name != format!("{clean_id}.iso")
    {
        return Err(VelruError::new(
            ErrorCode::InvalidManagedPath,
            "Receipt does not match requested image",
        ));
    }
    let image_rel = format!("bootable/images/{}", receipt.generated_name);
    validate_managed_rel_path(&image_rel)?;
    let (sz, sha) = store.stream_sha256(session, mount, &image_rel)?;
    if sz != receipt.size_bytes || !sha.eq_ignore_ascii_case(&receipt.actual_sha256) {
        let bad_rel = format!("quarantine/{}.bad", clean_id);
        validate_managed_rel_path(&bad_rel)?;
        let _ = store.rename_and_sync(session, mount, &image_rel, &bad_rel);
        return Err(VelruError::new(
            ErrorCode::ImageHashMismatch,
            format!(
                "Library image {} failed SHA-256 verification on disk and was quarantined to {bad_rel}",
                receipt.generated_name
            ),
        ));
    }
    Ok(receipt)
}
