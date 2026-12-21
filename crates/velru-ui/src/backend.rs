use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::{Map, Value};
use velru_core::app::{inspect_doctor, list_active_catalogue};
use velru_core::catalogue::{CatalogueFreshness, CompatibilityAssessment, ReleaseEntry};
use velru_core::download::{
    DownloadQueue, JobRecord, QueueMutation, TransferProgressSnapshot, TransferStage,
};
use velru_core::error::{ErrorCode, VelruError};
use velru_core::handoff::BootPlan;
use velru_core::ipc::{HelperPayload, HelperRequest};
use velru_core::library::ReconcileOutcome;
use velru_core::model::{DoctorReport, NetworkStatusSummary, RecoveryReport};
use velru_core::telemetry::{TelemetryHardwareSummary, TelemetryQueue, TelemetryUsbState};
use velru_core::verification::ImageReceipt;
use velru_linux::{
    apply_live_keyboard_layout, collect_linux_hardware_summary, is_helper_socket_ready,
    LinuxDeviceProbe, LinuxDurableStore, LinuxHelperClient, LinuxMountAdapter, LinuxNetworkAdapter,
    DEFAULT_HELPER_SOCKET,
};

// Slow links may need several hours for a multi-GiB image. Keep the HTTP
// inactivity timeout, progress watchdog and control deadlines independent.
const TRANSFER_IO_TIMEOUT: Duration = Duration::from_secs(12 * 3600);
const FAST_CTRL_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct SystemSnapshot {
    pub doctor: DoctorReport,
    pub catalogue_freshness: CatalogueFreshness,
    pub catalogue: Vec<(ReleaseEntry, CompatibilityAssessment)>,
    pub helper_connected: bool,
    pub recovery: Option<RecoveryReport>,
    pub jobs: Vec<JobRecord>,
    pub queue: DownloadQueue,
    pub library: Vec<ImageReceipt>,
    pub ventoy_status: Option<Map<String, Value>>,
    pub network: Option<NetworkStatusSummary>,
    pub notice: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    Accepted,
    Duplicate,
    Retry,
    Rejected,
}

pub type CatalogueUpdate = (
    CatalogueFreshness,
    Vec<(ReleaseEntry, CompatibilityAssessment)>,
);

pub trait VelruBackend: Send + Sync {
    fn snapshot(&self) -> Result<SystemSnapshot, VelruError>;
    fn sync_catalogue(&self) -> Result<CatalogueUpdate, VelruError> {
        Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Catalogue refresh unavailable",
        ))
    }
    fn reconcile_usb(&self) -> Result<ReconcileOutcome, VelruError>;
    fn remove_image(&self, _image_id: &str) -> Result<(), VelruError> {
        Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Library removal unavailable",
        ))
    }
    fn verify_image(&self, image_id: &str) -> Result<ImageReceipt, VelruError>;
    fn prepare_boot_plan(
        &self,
        image_id: &str,
        experimental_default: bool,
    ) -> Result<BootPlan, VelruError>;
    fn prepare_boot_plan_with_timeout(
        &self,
        image_id: &str,
        experimental_default: bool,
        _timeout: Duration,
    ) -> Result<BootPlan, VelruError> {
        self.prepare_boot_plan(image_id, experimental_default)
    }
    fn confirm_reboot(&self, plan_id: &str, dry_run: bool) -> Result<BootPlan, VelruError>;
    fn confirm_reboot_with_timeout(
        &self,
        plan_id: &str,
        dry_run: bool,
        _timeout: Duration,
        _cancel: &AtomicBool,
    ) -> Result<BootPlan, VelruError> {
        self.confirm_reboot(plan_id, dry_run)
    }
    fn system_power(&self, _reboot: bool, _confirm: bool) -> Result<(), VelruError> {
        Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "System power control unavailable outside live runtime",
        ))
    }
    fn system_power_with_timeout(
        &self,
        reboot: bool,
        confirm: bool,
        _timeout: Duration,
        _cancel: &AtomicBool,
    ) -> Result<(), VelruError> {
        self.system_power(reboot, confirm)
    }
    fn transfer_embedded_release(
        &self,
        release_id: &str,
        resume_job_id: Option<&str>,
    ) -> Result<(JobRecord, ImageReceipt), VelruError>;
    fn resume_job(&self, _job_id: &str) -> Result<(JobRecord, ImageReceipt), VelruError> {
        Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Resume by job ID unavailable in this backend",
        ))
    }
    fn import_custom_url(
        &self,
        url: &str,
        expected_sha256: Option<&str>,
        acknowledge_unverified: bool,
    ) -> Result<(JobRecord, ImageReceipt), VelruError>;
    fn list_local_isos(&self) -> Result<Vec<String>, VelruError>;
    fn import_local_iso(
        &self,
        managed_rel_path: &str,
        expected_sha256: Option<&str>,
        acknowledge_unverified: bool,
    ) -> Result<(JobRecord, ImageReceipt), VelruError>;
    fn cancel_job(&self, job_id: &str) -> Result<JobRecord, VelruError>;
    fn transfer_progress(&self) -> Result<u64, VelruError>;
    fn transfer_progress_snapshot(&self) -> Result<TransferProgressSnapshot, VelruError> {
        let written = self.transfer_progress()?;
        Ok(TransferProgressSnapshot {
            live_bytes: written,
            stage: TransferStage::Downloading,
            ..TransferProgressSnapshot::default()
        })
    }
    fn queue_enqueue(&self, _release_id: &str) -> Result<DownloadQueue, VelruError> {
        Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Download queue unavailable in host preview",
        ))
    }
    fn queue_enqueue_with_timeout(
        &self,
        release_id: &str,
        _timeout: Duration,
    ) -> Result<DownloadQueue, VelruError> {
        self.queue_enqueue(release_id)
    }
    fn queue_reorder(&self, _item_id: &str, _move_up: bool) -> Result<DownloadQueue, VelruError> {
        Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Download queue unavailable in host preview",
        ))
    }
    fn queue_reorder_with_timeout(
        &self,
        item_id: &str,
        move_up: bool,
        _timeout: Duration,
    ) -> Result<DownloadQueue, VelruError> {
        self.queue_reorder(item_id, move_up)
    }
    fn queue_mutate(
        &self,
        _item_id: Option<&str>,
        _action: QueueMutation,
    ) -> Result<DownloadQueue, VelruError> {
        Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Download queue unavailable in host preview",
        ))
    }
    fn queue_mutate_with_timeout(
        &self,
        item_id: Option<&str>,
        action: QueueMutation,
        _timeout: Duration,
    ) -> Result<DownloadQueue, VelruError> {
        self.queue_mutate(item_id, action)
    }
    fn queue_pause_control(
        &self,
        _expected_job_id: Option<&str>,
        _timeout: Duration,
    ) -> Result<DownloadQueue, VelruError> {
        self.queue_mutate(None, QueueMutation::PauseQueue)
    }
    fn queue_run_next(
        &self,
    ) -> Result<(DownloadQueue, Option<(JobRecord, ImageReceipt)>), VelruError> {
        Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Download queue unavailable in host preview",
        ))
    }
    fn pause_active_transfer(&self) -> Result<(), VelruError>;
    fn network_status(&self) -> Result<NetworkStatusSummary, VelruError>;
    fn network_status_cancellable(
        &self,
        cancel: &AtomicBool,
    ) -> Result<NetworkStatusSummary, VelruError> {
        if cancel.load(Ordering::SeqCst) {
            return Err(VelruError::new(
                ErrorCode::CommitInterrupted,
                "Network scan cancelled",
            ));
        }
        self.network_status()
    }
    fn link_status(&self) -> Result<NetworkStatusSummary, VelruError> {
        self.network_status()
    }
    fn link_status_cancellable(
        &self,
        cancel: &AtomicBool,
    ) -> Result<NetworkStatusSummary, VelruError> {
        if cancel.load(Ordering::SeqCst) {
            return Err(VelruError::new(
                ErrorCode::CommitInterrupted,
                "Link check cancelled",
            ));
        }
        self.link_status()
    }
    fn connect_wifi(&self, ssid: &str, passphrase: String) -> Result<(), VelruError>;
    fn connect_wifi_cancellable(
        &self,
        ssid: &str,
        passphrase: String,
        cancel: &AtomicBool,
    ) -> Result<(), VelruError> {
        if cancel.load(Ordering::SeqCst) {
            return Err(VelruError::new(
                ErrorCode::CommitInterrupted,
                "Wi-Fi connect cancelled",
            ));
        }
        self.connect_wifi(ssid, passphrase)
    }
    fn disconnect_wifi_or_offline(&self) -> Result<(), VelruError>;
    fn apply_keyboard_layout(&self, label: &str) -> Result<String, VelruError>;
    fn send_telemetry(&self, _event: &velru_core::telemetry::TelemetryEventV2) -> Delivery {
        Delivery::Rejected
    }
    fn telemetry_state(&self) -> Result<TelemetryUsbState, VelruError> {
        Ok(TelemetryUsbState::default())
    }
    fn set_telemetry(&self, _enabled: bool) -> Result<(), VelruError> {
        Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Requires the verified live USB",
        ))
    }
    fn telemetry_commit(&self, _queue: TelemetryQueue) -> Result<(), VelruError> {
        Ok(())
    }
    fn hardware_summary(&self) -> TelemetryHardwareSummary {
        TelemetryHardwareSummary::default()
    }
}

#[derive(Debug, Clone)]
pub struct LiveBackend {
    helper_socket: PathBuf,
}

impl Default for LiveBackend {
    fn default() -> Self {
        Self::new(DEFAULT_HELPER_SOCKET)
    }
}

impl LiveBackend {
    pub fn new(helper_socket: impl Into<PathBuf>) -> Self {
        Self {
            helper_socket: helper_socket.into(),
        }
    }

    fn helper_client(&self) -> Option<LinuxHelperClient> {
        if is_helper_socket_ready(&self.helper_socket) {
            Some(LinuxHelperClient::new(&self.helper_socket))
        } else {
            None
        }
    }
}

impl VelruBackend for LiveBackend {
    fn sync_catalogue(&self) -> Result<CatalogueUpdate, VelruError> {
        let client = self
            .helper_client()
            .ok_or_else(|| VelruError::new(ErrorCode::Io, "USB helper unavailable"))?;
        let HelperPayload::CatalogueSynced(report) = client.call(HelperRequest::CatalogueSync)?
        else {
            return Err(VelruError::new(
                ErrorCode::Io,
                "Invalid catalogue sync reply",
            ));
        };
        match client.call(HelperRequest::CatalogueList)? {
            HelperPayload::CatalogueList(
                f @ CatalogueFreshness::Live {
                    catalogue_version, ..
                },
                items,
            ) if catalogue_version >= report.catalogue_version => {
                crate::clock::observe(report.display_date.as_deref());
                Ok((f, items))
            }
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "USB catalogue could not be verified",
            )),
        }
    }

    fn snapshot(&self) -> Result<SystemSnapshot, VelruError> {
        let probe = LinuxDeviceProbe;
        let mounter = LinuxMountAdapter;
        let store = LinuxDurableStore::default();

        if let Some(client) = self.helper_client() {
            // A busy helper is still authoritative. Never replace the last good
            // queue, library or checkpoints with an empty host snapshot.
            let started = std::time::Instant::now();
            let query = |req| {
                let remaining = Duration::from_secs(10).saturating_sub(started.elapsed());
                match client.call_with_timeout(req, remaining) {
                    Err(e)
                        if matches!(e.code, ErrorCode::HelperBusy | ErrorCode::NetworkTimeout) =>
                    {
                        Err(e)
                    }
                    result => Ok(result),
                }
            };
            if let Ok(HelperPayload::Doctor(doctor)) = query(HelperRequest::Doctor)? {
                let (catalogue_freshness, catalogue, notice) =
                    match query(HelperRequest::CatalogueList)? {
                        Ok(HelperPayload::CatalogueList(f, items)) => (f, items, None),
                        Ok(_) => {
                            return Err(VelruError::new(
                                ErrorCode::Io,
                                "Unexpected catalogue response",
                            ))
                        }
                        Err(e) => (
                            CatalogueFreshness::EmbeddedBaseline,
                            vec![],
                            Some(format!("Catalogue unavailable: {}", e.message)),
                        ),
                    };
                let recovery = match query(HelperRequest::RecoverySnapshot)? {
                    Ok(HelperPayload::RecoveryStatus(r)) => Some(*r),
                    _ => None,
                };
                let jobs = match query(HelperRequest::JobsList)? {
                    Ok(HelperPayload::JobsList(j)) => j,
                    _ => Vec::new(),
                };
                let library = match query(HelperRequest::LibraryList)? {
                    Ok(HelperPayload::LibraryList(l)) => l,
                    _ => Vec::new(),
                };
                let queue = match query(HelperRequest::QueueGet)? {
                    Ok(HelperPayload::Queue(q)) => *q,
                    _ => DownloadQueue::default(),
                };
                let ventoy_status = match query(HelperRequest::VentoyStatus)? {
                    Ok(HelperPayload::VentoyStatus(v)) => Some(v),
                    _ => None,
                };

                return Ok(SystemSnapshot {
                    doctor: *doctor,
                    catalogue_freshness,
                    catalogue,
                    helper_connected: true,
                    recovery,
                    jobs,
                    queue,
                    library,
                    ventoy_status,
                    network: None,
                    notice,
                });
            }
        }

        let (catalogue_freshness, catalogue) = list_active_catalogue(&probe, &mounter, &store)?;
        let doctor = inspect_doctor(&probe)?;
        Ok(SystemSnapshot {
            doctor,
            catalogue_freshness,
            catalogue,
            helper_connected: false,
            recovery: None,
            jobs: Vec::new(),
            queue: DownloadQueue::default(),
            library: Vec::new(),
            ventoy_status: None,
            network: None,
            notice: Some(
                "Privileged helper socket is inactive; running read-only host inspection."
                    .to_string(),
            ),
        })
    }

    fn reconcile_usb(&self) -> Result<ReconcileOutcome, VelruError> {
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable; USB reconciliation requires live runtime",
            )
        })?;
        match client.call(HelperRequest::RecoveryReconcile { mount: true })? {
            HelperPayload::RecoveryReconcile(outcome) => Ok(*outcome),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected helper payload for recovery reconcile",
            )),
        }
    }

    fn remove_image(&self, image_id: &str) -> Result<(), VelruError> {
        let client = self
            .helper_client()
            .ok_or_else(|| VelruError::new(ErrorCode::PolicyRejected, "USB helper unavailable"))?;
        match client.call(HelperRequest::LibraryRemove {
            image_id: image_id.into(),
        })? {
            HelperPayload::Ack => Ok(()),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected response to removal",
            )),
        }
    }
    fn verify_image(&self, image_id: &str) -> Result<ImageReceipt, VelruError> {
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable",
            )
        })?;
        match client.call_with_timeout(
            HelperRequest::LibraryVerify {
                image_id: image_id.to_string(),
            },
            TRANSFER_IO_TIMEOUT,
        )? {
            HelperPayload::LibraryVerify(receipt) => Ok(*receipt),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected helper payload for library verify",
            )),
        }
    }

    fn prepare_boot_plan(
        &self,
        image_id: &str,
        experimental_default: bool,
    ) -> Result<BootPlan, VelruError> {
        self.prepare_boot_plan_with_timeout(image_id, experimental_default, Duration::from_secs(35))
    }

    fn prepare_boot_plan_with_timeout(
        &self,
        image_id: &str,
        experimental_default: bool,
        timeout: Duration,
    ) -> Result<BootPlan, VelruError> {
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable; hand-off blocked outside live USB",
            )
        })?;
        match client.call_with_timeout(
            if experimental_default {
                HelperRequest::PrepareBootPlan {
                    image_id: image_id.to_string(),
                    experimental_default: true,
                }
            } else {
                HelperRequest::PrepareBootOnce {
                    image_id: image_id.to_string(),
                }
            },
            timeout,
        )? {
            HelperPayload::BootPlan(plan) => Ok(*plan),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected helper payload for prepare boot plan",
            )),
        }
    }

    fn confirm_reboot(&self, plan_id: &str, dry_run: bool) -> Result<BootPlan, VelruError> {
        self.confirm_reboot_with_timeout(
            plan_id,
            dry_run,
            Duration::from_secs(30),
            &AtomicBool::new(false),
        )
    }

    fn confirm_reboot_with_timeout(
        &self,
        plan_id: &str,
        dry_run: bool,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<BootPlan, VelruError> {
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable",
            )
        })?;
        let max_wait_ms = timeout.as_millis().clamp(1, u128::from(u64::MAX)) as u64;
        match client.call_cancellable(
            HelperRequest::ConfirmRebootTimed {
                plan_id: plan_id.to_string(),
                confirm: true,
                dry_run,
                max_wait_ms,
            },
            timeout,
            cancel,
        )? {
            HelperPayload::BootPlan(plan) => Ok(*plan),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected helper payload for confirm reboot",
            )),
        }
    }

    fn system_power(&self, reboot: bool, confirm: bool) -> Result<(), VelruError> {
        self.system_power_with_timeout(
            reboot,
            confirm,
            Duration::from_secs(30),
            &AtomicBool::new(false),
        )
    }

    fn system_power_with_timeout(
        &self,
        reboot: bool,
        confirm: bool,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<(), VelruError> {
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable",
            )
        })?;
        let max_wait_ms = timeout.as_millis().clamp(1, u128::from(u64::MAX)) as u64;
        match client.call_cancellable(
            HelperRequest::SystemPowerTimed {
                reboot,
                confirm,
                max_wait_ms,
            },
            timeout,
            cancel,
        )? {
            HelperPayload::Ack => Ok(()),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected helper payload for system power",
            )),
        }
    }

    fn transfer_embedded_release(
        &self,
        release_id: &str,
        resume_job_id: Option<&str>,
    ) -> Result<(JobRecord, ImageReceipt), VelruError> {
        self.run_transfer(HelperRequest::TransferEmbeddedRelease {
            release_id: release_id.to_string(),
            resume_job_id: resume_job_id.map(str::to_string),
        })
    }

    fn resume_job(&self, job_id: &str) -> Result<(JobRecord, ImageReceipt), VelruError> {
        self.run_transfer(HelperRequest::ResumeJob {
            job_id: job_id.to_string(),
        })
    }

    fn import_custom_url(
        &self,
        url: &str,
        expected_sha256: Option<&str>,
        acknowledge_unverified: bool,
    ) -> Result<(JobRecord, ImageReceipt), VelruError> {
        self.run_transfer(HelperRequest::ImportCustomUrl {
            url: url.to_string(),
            expected_sha256: expected_sha256.map(str::to_string),
            acknowledge_unverified,
        })
    }

    fn list_local_isos(&self) -> Result<Vec<String>, VelruError> {
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable",
            )
        })?;
        match client.call(HelperRequest::ListLocalIsos)? {
            HelperPayload::LocalIsos(items) => Ok(items),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected helper payload for list_local_isos",
            )),
        }
    }

    fn import_local_iso(
        &self,
        managed_rel_path: &str,
        expected_sha256: Option<&str>,
        acknowledge_unverified: bool,
    ) -> Result<(JobRecord, ImageReceipt), VelruError> {
        self.run_transfer(HelperRequest::ImportLocalIso {
            managed_rel_path: managed_rel_path.to_string(),
            expected_sha256: expected_sha256.map(str::to_string),
            acknowledge_unverified,
        })
    }

    fn cancel_job(&self, job_id: &str) -> Result<JobRecord, VelruError> {
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable",
            )
        })?;
        match client.call(HelperRequest::CancelJob {
            job_id: job_id.to_string(),
        })? {
            HelperPayload::Job(job) => Ok(*job),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected helper payload for cancel job",
            )),
        }
    }

    fn transfer_progress(&self) -> Result<u64, VelruError> {
        self.transfer_progress_snapshot().map(|s| s.live_bytes)
    }

    fn transfer_progress_snapshot(&self) -> Result<TransferProgressSnapshot, VelruError> {
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable",
            )
        })?;
        match client.call_with_timeout(HelperRequest::TransferProgress, FAST_CTRL_TIMEOUT)? {
            HelperPayload::Progress {
                written_bytes,
                snapshot,
                ..
            } => Ok(snapshot.unwrap_or_else(|| TransferProgressSnapshot {
                live_bytes: written_bytes,
                stage: TransferStage::Downloading,
                ..TransferProgressSnapshot::default()
            })),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected helper payload for transfer progress",
            )),
        }
    }

    fn pause_active_transfer(&self) -> Result<(), VelruError> {
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable",
            )
        })?;
        match client.call_with_timeout(HelperRequest::PauseActiveTransfer, FAST_CTRL_TIMEOUT)? {
            HelperPayload::Ack => Ok(()),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected helper payload for pause active transfer",
            )),
        }
    }

    fn network_status(&self) -> Result<NetworkStatusSummary, VelruError> {
        LinuxNetworkAdapter.scan_wifi()
    }
    fn network_status_cancellable(
        &self,
        cancel: &AtomicBool,
    ) -> Result<NetworkStatusSummary, VelruError> {
        LinuxNetworkAdapter.scan_wifi_cancellable(cancel)
    }
    fn link_status(&self) -> Result<NetworkStatusSummary, VelruError> {
        LinuxNetworkAdapter.status_and_scan()
    }
    fn link_status_cancellable(
        &self,
        cancel: &AtomicBool,
    ) -> Result<NetworkStatusSummary, VelruError> {
        LinuxNetworkAdapter.status_and_scan_cancellable(cancel)
    }

    fn connect_wifi(&self, ssid: &str, passphrase: String) -> Result<(), VelruError> {
        LinuxNetworkAdapter.connect_wifi(ssid, passphrase)
    }
    fn connect_wifi_cancellable(
        &self,
        ssid: &str,
        passphrase: String,
        cancel: &AtomicBool,
    ) -> Result<(), VelruError> {
        LinuxNetworkAdapter.connect_wifi_cancellable(ssid, passphrase, cancel)
    }

    fn disconnect_wifi_or_offline(&self) -> Result<(), VelruError> {
        LinuxNetworkAdapter.disconnect_wifi_or_offline()
    }

    fn apply_keyboard_layout(&self, label: &str) -> Result<String, VelruError> {
        apply_live_keyboard_layout(label).map(str::to_string)
    }

    fn send_telemetry(&self, event: &velru_core::telemetry::TelemetryEventV2) -> Delivery {
        use velru_core::telemetry::{validate_telemetry_event_v2, TELEMETRY_V2_URL};
        if validate_telemetry_event_v2(event).is_err() || event.source != "launcher" {
            return Delivery::Rejected;
        }
        let Ok(body) = serde_json::to_vec(event) else {
            return Delivery::Rejected;
        };
        match ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(Duration::from_secs(5))
            .build()
            .post(TELEMETRY_V2_URL)
            .set("Content-Type", "application/json")
            .set("User-Agent", "Velru")
            .send_bytes(&body)
        {
            Ok(r) if matches!(r.status(), 200 | 204) => Delivery::Accepted,
            Err(ureq::Error::Status(409, _)) => Delivery::Duplicate,
            Err(ureq::Error::Status(400 | 413 | 415, _)) => Delivery::Rejected,
            _ => Delivery::Retry,
        }
    }

    fn telemetry_state(&self) -> Result<TelemetryUsbState, VelruError> {
        let Some(client) = self.helper_client() else {
            return Ok(TelemetryUsbState::default());
        };
        match client.call(HelperRequest::TelemetryGet)? {
            HelperPayload::TelemetryState(s) => Ok(*s),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected helper payload for telemetry state",
            )),
        }
    }

    fn set_telemetry(&self, enabled: bool) -> Result<(), VelruError> {
        let client = self
            .helper_client()
            .ok_or_else(|| VelruError::new(ErrorCode::PolicyRejected, "Live helper unavailable"))?;
        match client.call(HelperRequest::TelemetrySet { enabled })? {
            HelperPayload::Ack => Ok(()),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Invalid preference response",
            )),
        }
    }

    fn telemetry_commit(&self, queue: TelemetryQueue) -> Result<(), VelruError> {
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable",
            )
        })?;
        match client.call(HelperRequest::TelemetryCommit { queue })? {
            HelperPayload::Ack => Ok(()),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected helper payload for telemetry commit",
            )),
        }
    }

    fn queue_enqueue(&self, release_id: &str) -> Result<DownloadQueue, VelruError> {
        self.queue_enqueue_with_timeout(release_id, Duration::from_secs(10))
    }

    fn queue_enqueue_with_timeout(
        &self,
        release_id: &str,
        timeout: Duration,
    ) -> Result<DownloadQueue, VelruError> {
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable",
            )
        })?;
        let max_wait_ms = timeout.as_millis().clamp(1, u128::from(u64::MAX)) as u64;
        match client.call_with_timeout(
            HelperRequest::QueueEnqueueTimed {
                release_id: release_id.to_string(),
                max_wait_ms,
            },
            timeout,
        )? {
            HelperPayload::Queue(q) => Ok(*q),
            _ => Err(VelruError::new(ErrorCode::Io, "Unexpected queue response")),
        }
    }

    fn queue_reorder(&self, item_id: &str, move_up: bool) -> Result<DownloadQueue, VelruError> {
        self.queue_reorder_with_timeout(item_id, move_up, Duration::from_secs(10))
    }

    fn queue_reorder_with_timeout(
        &self,
        item_id: &str,
        move_up: bool,
        timeout: Duration,
    ) -> Result<DownloadQueue, VelruError> {
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable",
            )
        })?;
        let max_wait_ms = timeout.as_millis().clamp(1, u128::from(u64::MAX)) as u64;
        match client.call_with_timeout(
            HelperRequest::QueueReorderTimed {
                item_id: item_id.to_string(),
                move_up,
                max_wait_ms,
            },
            timeout,
        )? {
            HelperPayload::Queue(q) => Ok(*q),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected queue reorder response",
            )),
        }
    }

    fn queue_mutate(
        &self,
        item_id: Option<&str>,
        action: QueueMutation,
    ) -> Result<DownloadQueue, VelruError> {
        self.queue_mutate_with_timeout(item_id, action, Duration::from_secs(10))
    }

    fn queue_mutate_with_timeout(
        &self,
        item_id: Option<&str>,
        action: QueueMutation,
        timeout: Duration,
    ) -> Result<DownloadQueue, VelruError> {
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable",
            )
        })?;
        let max_wait_ms = timeout.as_millis().clamp(1, u128::from(u64::MAX)) as u64;
        match client.call_with_timeout(
            HelperRequest::QueueMutateTimed {
                item_id: item_id.map(str::to_string),
                action,
                max_wait_ms,
            },
            timeout,
        )? {
            HelperPayload::Queue(q) => Ok(*q),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected queue mutate response",
            )),
        }
    }

    fn queue_pause_control(
        &self,
        expected_job_id: Option<&str>,
        timeout: Duration,
    ) -> Result<DownloadQueue, VelruError> {
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable",
            )
        })?;
        let max_wait_ms = timeout.as_millis().clamp(1, u128::from(u64::MAX)) as u64;
        match client.call_with_timeout(
            HelperRequest::QueuePauseControl {
                expected_job_id: expected_job_id.map(str::to_string),
                max_wait_ms,
            },
            timeout,
        )? {
            HelperPayload::Queue(q) => Ok(*q),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected queue pause response",
            )),
        }
    }

    fn queue_run_next(
        &self,
    ) -> Result<(DownloadQueue, Option<(JobRecord, ImageReceipt)>), VelruError> {
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable",
            )
        })?;
        match client.call_with_timeout(HelperRequest::QueueRunNext, TRANSFER_IO_TIMEOUT)? {
            HelperPayload::QueueStep {
                queue,
                job,
                receipt,
            } => Ok((*queue, job.zip(receipt).map(|(j, r)| (*j, *r)))),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected queue step response",
            )),
        }
    }

    fn hardware_summary(&self) -> TelemetryHardwareSummary {
        use velru_core::ports::DeviceProbe;
        let probe = LinuxDeviceProbe;
        let Ok(inv) = probe.inventory() else {
            return TelemetryHardwareSummary::default();
        };
        let usb = velru_core::app::inspect_status(&probe)
            .ok()
            .and_then(|(s, _)| s.verified_usb);
        collect_linux_hardware_summary(
            &inv,
            usb.as_ref().map(|u| u.disk_kname.as_str()),
            usb.as_ref()
                .and_then(|u| inv.blocks.iter().find(|b| b.devno == u.disk_devno))
                .map(|b| b.size_bytes),
        )
    }
}

impl LiveBackend {
    fn run_transfer(
        &self,
        request: HelperRequest,
    ) -> Result<(JobRecord, ImageReceipt), VelruError> {
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable",
            )
        })?;
        match client.call_with_timeout(request, TRANSFER_IO_TIMEOUT)? {
            HelperPayload::TransferResult { job, receipt } => Ok((*job, *receipt)),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected helper payload for transfer",
            )),
        }
    }
}
