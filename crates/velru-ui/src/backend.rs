use std::path::PathBuf;
use std::time::Duration;

use serde_json::{Map, Value};
use velru_core::app::{inspect_doctor, list_active_catalogue};
use velru_core::catalogue::{CatalogueFreshness, CompatibilityAssessment, ReleaseEntry};
use velru_core::download::JobRecord;
use velru_core::error::{ErrorCode, VelruError};
use velru_core::handoff::BootPlan;
use velru_core::ipc::{HelperPayload, HelperRequest};
use velru_core::library::ReconcileOutcome;
use velru_core::model::{DoctorReport, RecoveryReport};
use velru_core::verification::ImageReceipt;
use velru_linux::{
    is_helper_socket_ready, LinuxDeviceProbe, LinuxDurableStore, LinuxHelperClient,
    LinuxMountAdapter, DEFAULT_HELPER_SOCKET,
};

const TRANSFER_IO_TIMEOUT: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone)]
pub struct SystemSnapshot {
    pub doctor: DoctorReport,
    pub catalogue_freshness: CatalogueFreshness,
    pub catalogue: Vec<(ReleaseEntry, CompatibilityAssessment)>,
    pub helper_connected: bool,
    pub recovery: Option<RecoveryReport>,
    pub jobs: Vec<JobRecord>,
    pub library: Vec<ImageReceipt>,
    pub ventoy_status: Option<Map<String, Value>>,
    pub notice: Option<String>,
}

pub trait VelruBackend: Send + Sync {
    fn snapshot(&self) -> Result<SystemSnapshot, VelruError>;
    fn reconcile_usb(&self) -> Result<ReconcileOutcome, VelruError>;
    fn verify_image(&self, image_id: &str) -> Result<ImageReceipt, VelruError>;
    fn prepare_boot_plan(
        &self,
        image_id: &str,
        experimental_default: bool,
    ) -> Result<BootPlan, VelruError>;
    fn confirm_reboot(&self, plan_id: &str, dry_run: bool) -> Result<BootPlan, VelruError>;
    fn transfer_embedded_release(
        &self,
        release_id: &str,
        resume_job_id: Option<&str>,
    ) -> Result<(JobRecord, ImageReceipt), VelruError>;
    fn import_custom_url(
        &self,
        url: &str,
        expected_sha256: Option<&str>,
        acknowledge_unverified: bool,
    ) -> Result<(JobRecord, ImageReceipt), VelruError>;
    fn cancel_job(&self, job_id: &str) -> Result<JobRecord, VelruError>;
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
    fn snapshot(&self) -> Result<SystemSnapshot, VelruError> {
        let probe = LinuxDeviceProbe;
        let mounter = LinuxMountAdapter;
        let store = LinuxDurableStore::default();

        let (catalogue_freshness, catalogue) = list_active_catalogue(&probe, &mounter, &store)?;

        if let Some(client) = self.helper_client() {
            if let Ok(HelperPayload::Doctor(doctor)) = client.call(HelperRequest::Doctor) {
                let recovery = match client.call(HelperRequest::RecoveryStatus {
                    mount: false,
                    read_write: false,
                }) {
                    Ok(HelperPayload::RecoveryStatus(r)) => Some(*r),
                    _ => None,
                };
                let jobs = match client.call(HelperRequest::JobsList) {
                    Ok(HelperPayload::JobsList(j)) => j,
                    _ => Vec::new(),
                };
                let library = match client.call(HelperRequest::LibraryList) {
                    Ok(HelperPayload::LibraryList(l)) => l,
                    _ => Vec::new(),
                };
                let ventoy_status = match client.call(HelperRequest::VentoyStatus) {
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
                    library,
                    ventoy_status,
                    notice: None,
                });
            }
        }

        let doctor = inspect_doctor(&probe)?;
        Ok(SystemSnapshot {
            doctor,
            catalogue_freshness,
            catalogue,
            helper_connected: false,
            recovery: None,
            jobs: Vec::new(),
            library: Vec::new(),
            ventoy_status: None,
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

    fn verify_image(&self, image_id: &str) -> Result<ImageReceipt, VelruError> {
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable",
            )
        })?;
        match client.call(HelperRequest::LibraryVerify {
            image_id: image_id.to_string(),
        })? {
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
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable; hand-off blocked outside live USB",
            )
        })?;
        match client.call(HelperRequest::PrepareBootPlan {
            image_id: image_id.to_string(),
            experimental_default,
        })? {
            HelperPayload::BootPlan(plan) => Ok(*plan),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected helper payload for prepare boot plan",
            )),
        }
    }

    fn confirm_reboot(&self, plan_id: &str, dry_run: bool) -> Result<BootPlan, VelruError> {
        let client = self.helper_client().ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                "Privileged velrud helper unavailable",
            )
        })?;
        match client.call(HelperRequest::ConfirmReboot {
            plan_id: plan_id.to_string(),
            confirm: true,
            dry_run,
        })? {
            HelperPayload::BootPlan(plan) => Ok(*plan),
            _ => Err(VelruError::new(
                ErrorCode::Io,
                "Unexpected helper payload for confirm reboot",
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
