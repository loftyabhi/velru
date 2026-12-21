//! Application-level P2 and P3 workflows shared across CLI and future Slint UI.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use url::Url;

use crate::catalogue::live;
use crate::catalogue::signed::validate_trust_root_structure;
use crate::catalogue::{
    assess_compatibility, embedded_fixture_catalogue, inspect_cached_manifest_status,
    parse_and_validate_catalogue_manifest, parse_and_validate_trust_root, CatalogueFreshness,
    CatalogueRefreshReport, CatalogueTrustContext, CatalogueTrustRoot, CompatibilityAssessment,
    CompatibilitySupport, ReleaseEntry, CACHE_CATALOGUE_REL, CACHE_CATALOGUE_SIG_REL,
    CACHE_TRUST_ROOT_REL, CACHE_TRUST_ROOT_SIG_REL, MAX_CATALOGUE_MANIFEST_BYTES,
    MAX_TRUST_METADATA_BYTES,
};
use crate::download::{
    is_auto_retryable_stream_error, is_strong_etag, is_transient_transfer_error, plan_resume,
    DownloadQueue, JobRecord, JobState, QueueItemStatus, QueueMutation, QueuedDownloadItem,
    ResumePlan, TransferProgressSnapshot, TransferStage, DOWNLOAD_QUEUE_REL,
    MAX_DOWNLOAD_QUEUE_ITEMS,
};
use crate::error::{ErrorCode, VelruError};
use crate::handoff::{
    create_boot_plan, parse_and_validate_ventoy_json, prepare_for_reboot, restore_ventoy_backup,
    sync_ventoy_config, BootPlan, BootPlanMode, VentoySyncReport, VENTOY_CONFIG_REL_PATH,
};
use crate::library::{
    persist_job, publish_verified_image, reconcile_transactions, verify_library_image,
    CrashInjectionPoint, ReconcileOutcome,
};
use crate::model::{
    DoctorReport, RecoveryReport, RecoveryStatusKind, StatusReport, VerifiedMount,
    VerifiedUsbSession, REPORT_SCHEMA_VERSION,
};
use crate::policy::{
    build_doctor_report, evaluate_internal_safety, identify_boot_usb, origin_key,
    redact_url_for_log, revalidate_usb_session, validate_local_import_rel_path,
    validate_managed_rel_path, validate_url, UrlPolicy, DEFAULT_USB_RESERVE_BYTES,
    EXPECTED_DATA_MOUNTPOINT, MAX_CUSTOM_IMAGE_BYTES,
};
use crate::ports::{
    DeviceProbe, DownloadSink, DurableUsbStore, HttpDownloadPort, RebootPort, RecoveryStore,
    SignatureVerifierPort, TransferProgressObserver, UsbMountPort,
};
use crate::telemetry::{
    validate_telemetry_event_v2, TelemetryPreference, TelemetryQueue, TelemetryUsbState,
    MAX_QUEUE_EVENTS, MAX_SENT_MILESTONES, TELEMETRY_PREF_REL, TELEMETRY_QUEUE_REL,
};
use crate::verification::{
    is_valid_sha256_hex, parse_fedora_checksum_txt, parse_sha256sum_txt, ImageReceipt, TrustTier,
    VerificationMethod,
};

const MAX_METADATA_BYTES: usize = 256 * 1024;
const DEFAULT_MINT_KEYRING: &[u8] = include_bytes!("../../../catalogue/keys/linuxmint-signing.gpg");
const DEFAULT_UBUNTU_KEYRING: &[u8] =
    include_bytes!("../../../catalogue/keys/ubuntu-cdimage-signing.gpg");
const DEFAULT_FEDORA_44_KEYRING: &[u8] =
    include_bytes!("../../../catalogue/keys/fedora-44-signing.gpg");

fn default_keyring_for_release(release: &ReleaseEntry) -> &'static [u8] {
    match release.distribution.as_str() {
        "ubuntu" => DEFAULT_UBUNTU_KEYRING,
        "fedora" => DEFAULT_FEDORA_44_KEYRING,
        _ => DEFAULT_MINT_KEYRING,
    }
}

pub(crate) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Inspect system readiness, internal disk safety, and optional boot-USB identity (`velru status`).
pub fn inspect_status(
    probe: &dyn DeviceProbe,
) -> Result<(StatusReport, Option<VerifiedUsbSession>), VelruError> {
    let inventory = probe.inventory()?;
    let (session, usb_error) = match identify_boot_usb(&inventory) {
        Ok(s) => (Some(s), None),
        Err(err) => (None, Some(format!("{:?}: {}", err.code, err.message))),
    };
    let usb_identity = session.as_ref().map(|s| s.identity().clone());
    let usb_mountpoint = session
        .as_ref()
        .and_then(|s| s.mountpoint())
        .map(|p| p.to_string_lossy().into_owned());
    let preflight = evaluate_internal_safety(&inventory, usb_identity.as_ref());

    let report = StatusReport {
        schema_version: REPORT_SCHEMA_VERSION,
        architecture: inventory.architecture,
        firmware: inventory.firmware,
        secure_boot: inventory.secure_boot,
        boot_mode: inventory.boot_mode,
        memory: inventory.memory,
        preflight,
        verified_usb: usb_identity,
        usb_mountpoint,
        usb_error,
    };

    Ok((report, session))
}

/// Run redacted system diagnostics (`velru doctor`, `S-11`).
pub fn inspect_doctor(probe: &dyn DeviceProbe) -> Result<DoctorReport, VelruError> {
    let inventory = probe.inventory()?;
    let (session, usb_error) = match identify_boot_usb(&inventory) {
        Ok(s) => (Some(s), None),
        Err(err) => (None, Some(format!("{:?}: {}", err.code, err.message))),
    };
    let usb_identity = session.as_ref().map(|s| s.identity().clone());
    let usb_mountpoint = session
        .as_ref()
        .and_then(|s| s.mountpoint())
        .map(|p| p.to_string_lossy().into_owned());
    let preflight = evaluate_internal_safety(&inventory, usb_identity.as_ref());

    let status = StatusReport {
        schema_version: REPORT_SCHEMA_VERSION,
        architecture: inventory.architecture.clone(),
        firmware: inventory.firmware,
        secure_boot: inventory.secure_boot,
        boot_mode: inventory.boot_mode,
        memory: inventory.memory,
        preflight: preflight.clone(),
        verified_usb: usb_identity,
        usb_mountpoint,
        usb_error,
    };

    Ok(build_doctor_report(&inventory, status, &preflight))
}

/// Ensure internal safety and USB provenance and return an active [`VerifiedUsbSession`] + [`VerifiedMount`].
pub fn ensure_verified_usb_mount(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    mount_if_unmounted: bool,
    read_write_mount: bool,
) -> Result<(VerifiedUsbSession, VerifiedMount), VelruError> {
    let (session, mount, _) =
        ensure_verified_usb_mount_inner(probe, mounter, mount_if_unmounted, read_write_mount)?;
    Ok((session, mount))
}

fn ensure_verified_usb_mount_inner(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    mount_if_unmounted: bool,
    read_write_mount: bool,
) -> Result<(VerifiedUsbSession, VerifiedMount, bool), VelruError> {
    let inventory = probe.inventory()?;
    let session = identify_boot_usb(&inventory)?;
    let preflight = evaluate_internal_safety(&inventory, Some(session.identity()));
    if !preflight.safe_to_operate {
        let details = preflight
            .findings
            .iter()
            .map(|f| format!("{}: {}", f.summary, f.detail))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(VelruError::new(
            ErrorCode::InternalStoragePolicyFailed,
            format!("Internal disk safety policy failed: {details}"),
        )
        .with_hint(
            "Refusing USB mount or recovery while swaps/RAID/unexpected mounts are active",
        ));
    }

    let target = Path::new(EXPECTED_DATA_MOUNTPOINT);
    if let Some(existing_mp) = session.mountpoint() {
        let mount_entry = inventory
            .mounts
            .iter()
            .find(|m| m.mountpoint == existing_mp)
            .ok_or_else(|| {
                VelruError::new(
                    ErrorCode::MountMismatch,
                    "Verified USB mount disappeared during inspection",
                )
            })?;
        let obs = crate::model::RawMountObservation {
            mountpoint: mount_entry.mountpoint.clone(),
            devno: mount_entry.devno,
            fstype: mount_entry.fstype.clone(),
            writable: mount_entry.is_read_write(),
        };
        let vm = VerifiedMount::verify_from(&session, target, obs, read_write_mount)?;
        Ok((session, vm, false))
    } else if mount_if_unmounted {
        let fresh_inv = probe.inventory()?;
        let fresh_session = revalidate_usb_session(&session, &fresh_inv)?;
        let obs = mounter.mount_data_partition(&fresh_session, target, read_write_mount)?;
        let vm = VerifiedMount::verify_from(&fresh_session, target, obs, read_write_mount)?;
        let post_inv = probe.inventory()?;
        let bound_session = fresh_session.with_mountpoint(target.to_path_buf());
        let final_session = revalidate_usb_session(&bound_session, &post_inv)?;
        Ok((final_session, vm, true))
    } else {
        Err(VelruError::new(
            ErrorCode::MountMismatch,
            format!("Boot USB data partition is not mounted at {EXPECTED_DATA_MOUNTPOINT}"),
        )
        .with_hint("Run with `--mount` to establish a single verified mount after preflight"))
    }
}

/// Temporarily mount verified USB read-only for read inspection only if unmounted beforehand,
/// unmounting again on exit so subsequent writable operations never see a stale `ro` mount.
fn with_ephemeral_ro_mount<T>(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    f: impl FnOnce(&VerifiedUsbSession, &VerifiedMount) -> Result<T, VelruError>,
) -> Result<T, VelruError> {
    let (session, mount, newly_mounted) =
        ensure_verified_usb_mount_inner(probe, mounter, true, false)?;
    let res = f(&session, &mount);
    if newly_mounted {
        let _ = mounter.unmount_data_partition(mount.mountpoint());
    }
    res
}

fn build_recovery_report(
    active_session: &VerifiedUsbSession,
    verified_mount: &VerifiedMount,
    mounter: &dyn UsbMountPort,
    scanner: &dyn RecoveryStore,
) -> Result<RecoveryReport, VelruError> {
    let free_bytes = mounter.free_bytes(verified_mount.mountpoint()).ok();
    let scan = scanner.scan_recovery(active_session)?;

    let needs_attention = !scan.launcher_iso_present
        || scan.entries.iter().any(|e| {
            matches!(
                e.kind,
                RecoveryStatusKind::InvalidPartialMetadata
                    | RecoveryStatusKind::OrphanedDownload
                    | RecoveryStatusKind::QuarantinedArtifact
                    | RecoveryStatusKind::PendingTransaction
                    | RecoveryStatusKind::MissingLauncherIso
            )
        });

    Ok(RecoveryReport {
        schema_version: REPORT_SCHEMA_VERSION,
        usb_disk: active_session.identity().disk_kname.clone(),
        data_partition: active_session.identity().data_part_kname.clone(),
        mountpoint: verified_mount.mountpoint().to_string_lossy().into_owned(),
        launcher_iso_present: scan.launcher_iso_present,
        launcher_iso_bytes: scan.launcher_iso_bytes,
        free_bytes,
        baseline_backup_present: scan.baseline_backup_present,
        needs_attention,
        entries: scan.entries,
    })
}

/// Non-mutating recovery & USB capacity probe for live status snapshots: mounts the verified USB
/// read-only only if currently unmounted, then unmounts on exit so writable mounts are never blocked.
pub fn inspect_recovery_ephemeral(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    scanner: &dyn RecoveryStore,
) -> Result<RecoveryReport, VelruError> {
    with_ephemeral_ro_mount(probe, mounter, |active_session, verified_mount| {
        build_recovery_report(active_session, verified_mount, mounter, scanner)
    })
}

/// Verify internal safety and USB provenance, ensure a verified mount if requested,
/// and scan recovery state (`velru recovery status`).
pub fn inspect_recovery(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    scanner: &dyn RecoveryStore,
    mount_if_unmounted: bool,
    read_write_mount: bool,
) -> Result<(RecoveryReport, VerifiedUsbSession, VerifiedMount), VelruError> {
    let (active_session, verified_mount) =
        ensure_verified_usb_mount(probe, mounter, mount_if_unmounted, read_write_mount)?;
    let report = build_recovery_report(&active_session, &verified_mount, mounter, scanner)?;
    Ok((report, active_session, verified_mount))
}

/// List embedded fixture catalogue releases with live host compatibility assessments.
pub fn list_catalogue(
    probe: &dyn DeviceProbe,
) -> Result<Vec<(ReleaseEntry, CompatibilityAssessment)>, VelruError> {
    let inventory = probe.inventory()?;
    Ok(embedded_fixture_catalogue()
        .into_iter()
        .map(|entry| {
            let compat = assess_compatibility(&inventory, &entry);
            (entry, compat)
        })
        .collect())
}

/// Inspect active embedded baseline catalogue (`P3-01`).
///
/// Never reads unverified USB cache files without a cryptographic trust context;
/// use [`list_active_catalogue_verified`] when a [`CatalogueTrustContext`] is provisioned.
pub fn list_active_catalogue(
    probe: &dyn DeviceProbe,
    _mounter: &dyn UsbMountPort,
    _store: &dyn DurableUsbStore,
) -> Result<
    (
        CatalogueFreshness,
        Vec<(ReleaseEntry, CompatibilityAssessment)>,
    ),
    VelruError,
> {
    let inventory = probe.inventory()?;
    let items = embedded_fixture_catalogue()
        .into_iter()
        .map(|entry| {
            let compat = assess_compatibility(&inventory, &entry);
            (entry, compat)
        })
        .collect();
    Ok((CatalogueFreshness::EmbeddedBaseline, items))
}

/// Inspect active USB catalogue cache after reverifying its OpenPGP signatures against `trust`,
/// falling back to the embedded baseline only when no cached catalogue exists on USB (`P7-01`, §6.3).
pub fn list_active_catalogue_verified(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    verifier: &dyn SignatureVerifierPort,
    trust: &CatalogueTrustContext<'_>,
) -> Result<
    (
        CatalogueFreshness,
        Vec<(ReleaseEntry, CompatibilityAssessment)>,
    ),
    VelruError,
> {
    let inventory = probe.inventory()?;
    let cache = with_ephemeral_ro_mount(probe, mounter, |session, mount| {
        read_cached_catalogue(store, session, mount, verifier, trust, now_unix_secs())
    })?;
    let (freshness, releases) = cache.unwrap_or_else(|| {
        (
            CatalogueFreshness::EmbeddedBaseline,
            embedded_fixture_catalogue(),
        )
    });
    Ok((
        freshness,
        releases
            .into_iter()
            .map(|entry| {
                let compat = assess_compatibility(&inventory, &entry);
                (entry, compat)
            })
            .collect(),
    ))
}

pub fn runtime_catalogue(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    verifier: &dyn SignatureVerifierPort,
) -> Result<
    (
        CatalogueFreshness,
        Vec<(ReleaseEntry, CompatibilityAssessment)>,
    ),
    VelruError,
> {
    match crate::catalogue::signed::embedded_trust(verifier)? {
        Some(bundle) if inspect_status(probe)?.1.is_some() => list_active_catalogue_verified(
            probe,
            mounter,
            store,
            verifier,
            &CatalogueTrustContext::from_bundle(&bundle),
        ),
        _ => list_active_catalogue(probe, mounter, store),
    }
}

fn read_cached_catalogue(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    verifier: &dyn SignatureVerifierPort,
    trust: &CatalogueTrustContext<'_>,
    now_unix: u64,
) -> Result<Option<(CatalogueFreshness, Vec<ReleaseEntry>)>, VelruError> {
    // A Worker cache takes precedence over the legacy OpenPGP files.
    // Invalid/expired Worker data can never authorize a download.
    if store.file_exists(session, mount, live::CACHE)? {
        let cached = store
            .read_bounded_file(session, mount, live::CACHE, live::MAX_RESPONSE)
            .and_then(|bytes| live::verify(&bytes))
            .and_then(|(_, m)| {
                live::fresh(&m, now_unix)?;
                Ok(m)
            });
        return Ok(cached.ok().map(|m| {
            (
                CatalogueFreshness::Live {
                    catalogue_version: m.catalogue_version,
                    expires_at_unix: m.expires_at_unix,
                },
                m.releases,
            )
        }));
    }
    let root = verified_cached_root(store, session, mount, verifier, trust)?;
    Ok(
        verified_cached_manifest(store, session, mount, verifier, trust, &root, now_unix)?
            .map(|(m, f)| (f, m.releases)),
    )
}

pub(crate) fn verified_cached_root(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    verifier: &dyn SignatureVerifierPort,
    trust: &CatalogueTrustContext<'_>,
) -> Result<CatalogueTrustRoot, VelruError> {
    let mut active_root = trust.bootstrap_root.clone();
    if store.file_exists(session, mount, CACHE_TRUST_ROOT_REL)? {
        let raw_root = store.read_bounded_file(
            session,
            mount,
            CACHE_TRUST_ROOT_REL,
            MAX_TRUST_METADATA_BYTES,
        )?;
        let cached_root = validate_trust_root_structure(&raw_root, Some(trust.bootstrap_root))?;
        if cached_root != *trust.bootstrap_root {
            if !store.file_exists(session, mount, CACHE_TRUST_ROOT_SIG_REL)? {
                return Err(VelruError::new(
                    ErrorCode::SignatureInvalid,
                    "Cached rotated trust-root.json is missing detached trust-root.json.sig",
                ));
            }
            let raw_root_sig = store.read_bounded_file(
                session,
                mount,
                CACHE_TRUST_ROOT_SIG_REL,
                MAX_TRUST_METADATA_BYTES,
            )?;
            let root_pins: Vec<&str> = trust
                .bootstrap_root
                .root_key_fingerprints
                .iter()
                .map(String::as_str)
                .collect();
            verifier.verify_detached(&raw_root, &raw_root_sig, trust.root_keyring, &root_pins)?;
            active_root = cached_root;
        }
    }

    Ok(active_root)
}

fn verified_cached_manifest(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    verifier: &dyn SignatureVerifierPort,
    trust: &CatalogueTrustContext<'_>,
    active_root: &CatalogueTrustRoot,
    now_unix: u64,
) -> Result<
    Option<(
        crate::catalogue::SignedCatalogueManifest,
        CatalogueFreshness,
    )>,
    VelruError,
> {
    if !store.file_exists(session, mount, CACHE_CATALOGUE_REL)? {
        return Ok(None);
    }

    if !store.file_exists(session, mount, CACHE_CATALOGUE_SIG_REL)? {
        return Err(VelruError::new(
            ErrorCode::SignatureInvalid,
            "Cached catalogue.json is missing detached catalogue.json.sig",
        ));
    }
    let raw_cat = store.read_bounded_file(
        session,
        mount,
        CACHE_CATALOGUE_REL,
        MAX_CATALOGUE_MANIFEST_BYTES,
    )?;
    let raw_cat_sig = store.read_bounded_file(
        session,
        mount,
        CACHE_CATALOGUE_SIG_REL,
        MAX_TRUST_METADATA_BYTES,
    )?;
    let cat_pins: Vec<&str> = active_root
        .catalogue_key_fingerprints
        .iter()
        .map(String::as_str)
        .collect();
    verifier.verify_detached(&raw_cat, &raw_cat_sig, trust.catalogue_keyring, &cat_pins)?;

    let (manifest, freshness) = inspect_cached_manifest_status(&raw_cat, active_root, now_unix)?;
    Ok(Some((manifest, freshness)))
}

pub fn sync_catalogue(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    http: &dyn HttpDownloadPort,
    verifier: &dyn SignatureVerifierPort,
    store: &dyn DurableUsbStore,
) -> Result<CatalogueRefreshReport, VelruError> {
    let _ = verifier; // The Worker has a separate pinned Ed25519 key.
    let policy = UrlPolicy::CuratedMirrors {
        allowed_hosts: vec!["velru-telemetry.loftyabhi.site".into()],
    };
    let (bytes, display_date) =
        http.fetch_with_date(live::ENDPOINT, &policy, live::MAX_RESPONSE)?;
    let (envelope, m) = live::verify(&bytes)?;
    live::fresh(&m, now_unix_secs())?;
    let inventory = probe.inventory()?;
    // Never activate a catalogue that cannot be returned to the launcher.
    let items = m
        .releases
        .iter()
        .map(|r| (r, assess_compatibility(&inventory, r)))
        .collect::<Vec<_>>();
    if serde_json::to_vec(&items).map_or(true, |v| v.len() + 1024 > crate::ipc::MAX_IPC_FRAME_BYTES)
    {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Catalogue exceeds launcher response limit",
        ));
    }
    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    let mut write = true;
    if store.file_exists(&session, &mount, live::CACHE)? {
        let previous =
            store.read_bounded_file(&session, &mount, live::CACHE, live::MAX_RESPONSE)?;
        // An expired but authentic revision still sets the rollback floor.
        if let Ok((old, _)) = live::verify(&previous) {
            write = live::changed(&old, &envelope)?;
        }
    }
    if write {
        let compact = serde_json::to_vec(&envelope)
            .map_err(|_| VelruError::new(ErrorCode::Io, "Cannot encode live catalogue"))?;
        store.write_atomic_fsync(&session, &mount, live::CACHE, &compact)?;
    }
    Ok(CatalogueRefreshReport {
        display_date,
        catalogue_version: m.catalogue_version,
        root_version: 1,
        release_count: m.releases.len(),
        signer_fingerprint: format!("Ed25519:{}", live::KEY),
        expires_at_unix: m.expires_at_unix,
        rotated_trust_root: false,
    })
}

/// Fetch, cryptographically verify, enforce rollback/expiry/key-rotation, and atomically cache signed static catalogue metadata (`P7-01`, §6.3).
///
/// Prior valid cached metadata on USB is preserved untouched if any network, signature, expiry, or rollback check fails.
#[allow(clippy::too_many_arguments)]
pub fn refresh_signed_catalogue(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    http: &dyn HttpDownloadPort,
    verifier: &dyn SignatureVerifierPort,
    store: &dyn DurableUsbStore,
    bootstrap_root: &CatalogueTrustRoot,
    root_keyring: &[u8],
    catalogue_keyring: &[u8],
    catalogue_url: &str,
    catalogue_sig_url: &str,
    root_rotation: Option<(&str, &str)>,
    url_policy_override: Option<UrlPolicy>,
    now_unix_override: Option<u64>,
) -> Result<CatalogueRefreshReport, VelruError> {
    let now_unix = now_unix_override.unwrap_or_else(now_unix_secs);
    let policy = url_policy_override.unwrap_or(UrlPolicy::StrictPublicHttps);
    validate_url(catalogue_url, &policy)?;
    validate_url(catalogue_sig_url, &policy)?;
    if let Some((r_url, r_sig_url)) = root_rotation {
        validate_url(r_url, &policy)?;
        validate_url(r_sig_url, &policy)?;
    }

    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;

    let trust = CatalogueTrustContext {
        bootstrap_root,
        root_keyring,
        catalogue_keyring,
    };
    let mut active_root = verified_cached_root(store, &session, &mount, verifier, &trust)?;
    let cached = verified_cached_manifest(
        store,
        &session,
        &mount,
        verifier,
        &trust,
        &active_root,
        now_unix,
    )?;
    let min_cat_version = cached.as_ref().map_or(1, |(m, _)| m.catalogue_version);

    // Optional key rotation step: verify new trust-root signed by existing active root keys FIRST.
    let mut rotated_root_bytes: Option<(Vec<u8>, Vec<u8>)> = None;
    let mut rotated = false;
    if let Some((r_url, r_sig_url)) = root_rotation {
        let r_bytes = http.fetch_bounded_bytes(r_url, &policy, MAX_TRUST_METADATA_BYTES)?;
        let r_sig_bytes = http.fetch_bounded_bytes(r_sig_url, &policy, MAX_TRUST_METADATA_BYTES)?;
        let root_pins: Vec<&str> = active_root
            .root_key_fingerprints
            .iter()
            .map(String::as_str)
            .collect();
        let _ = verifier.verify_detached(&r_bytes, &r_sig_bytes, root_keyring, &root_pins)?;
        let new_root = parse_and_validate_trust_root(&r_bytes, Some(&active_root), now_unix)?;
        rotated = new_root.root_version > active_root.root_version
            || new_root.catalogue_key_fingerprints != active_root.catalogue_key_fingerprints;
        active_root = new_root;
        rotated_root_bytes = Some((r_bytes, r_sig_bytes));
    } else {
        // Confirm active trust root itself is not expired before accepting manifest updates under it.
        crate::catalogue::check_metadata_window(
            active_root.published_at_unix,
            active_root.expires_at_unix,
            now_unix,
            "catalogue trust-root",
        )?;
    }

    // Fetch & verify signed catalogue.json against active catalogue signing keys BEFORE mutating USB cache.
    let cat_bytes =
        http.fetch_bounded_bytes(catalogue_url, &policy, MAX_CATALOGUE_MANIFEST_BYTES)?;
    let cat_sig_bytes =
        http.fetch_bounded_bytes(catalogue_sig_url, &policy, MAX_TRUST_METADATA_BYTES)?;
    let cat_pins: Vec<&str> = active_root
        .catalogue_key_fingerprints
        .iter()
        .map(String::as_str)
        .collect();
    let sig_out =
        verifier.verify_detached(&cat_bytes, &cat_sig_bytes, catalogue_keyring, &cat_pins)?;
    let manifest = parse_and_validate_catalogue_manifest(&cat_bytes, min_cat_version, now_unix)?;

    if let Some((previous, _)) = cached {
        if previous.catalogue_version == manifest.catalogue_version && previous != manifest {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                "Changed catalogue requires a new version",
            ));
        }
    }
    // Each individual cache file is atomically replaced after all checks pass.
    if let Some((r_bytes, r_sig)) = rotated_root_bytes {
        store.write_atomic_fsync(&session, &mount, CACHE_TRUST_ROOT_REL, &r_bytes)?;
        store.write_atomic_fsync(&session, &mount, CACHE_TRUST_ROOT_SIG_REL, &r_sig)?;
    }
    store.write_atomic_fsync(&session, &mount, CACHE_CATALOGUE_REL, &cat_bytes)?;
    store.write_atomic_fsync(&session, &mount, CACHE_CATALOGUE_SIG_REL, &cat_sig_bytes)?;

    Ok(CatalogueRefreshReport {
        display_date: None,
        catalogue_version: manifest.catalogue_version,
        root_version: active_root.root_version,
        release_count: manifest.releases.len(),
        signer_fingerprint: sig_out.signer_fingerprint,
        expires_at_unix: manifest.expires_at_unix,
        rotated_trust_root: rotated,
    })
}

fn trusted_releases(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    verifier: &dyn SignatureVerifierPort,
    catalogue_trust: Option<&CatalogueTrustContext<'_>>,
) -> Result<Vec<ReleaseEntry>, VelruError> {
    let bundle = if catalogue_trust.is_none() {
        crate::catalogue::signed::embedded_trust(verifier)?
    } else {
        None
    };
    let embedded = bundle.as_ref().map(CatalogueTrustContext::from_bundle);
    let active_releases = match catalogue_trust.or(embedded.as_ref()) {
        Some(trust) => {
            match read_cached_catalogue(store, session, mount, verifier, trust, now_unix_secs())? {
                Some((CatalogueFreshness::Expired { reason, .. }, _)) => {
                    return Err(VelruError::new(
                        ErrorCode::PolicyRejected,
                        format!(
                            "Cached signed catalogue expired ({reason}); refresh catalogue metadata before starting a curated Smart download"
                        ),
                    ));
                }
                Some((
                    CatalogueFreshness::Fresh { .. } | CatalogueFreshness::Live { .. },
                    releases,
                )) => releases,
                Some((CatalogueFreshness::EmbeddedBaseline, releases)) => releases,
                None => embedded_fixture_catalogue(),
            }
        }
        None => embedded_fixture_catalogue(),
    };

    Ok(active_releases)
}

/// Execute curated catalogue download (`P3-02`, `P3-03`, `P3-04`, `P3-05`, `P7-01`).
#[allow(clippy::too_many_arguments)]
pub fn download_curated_release(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    http: &dyn HttpDownloadPort,
    verifier: &dyn SignatureVerifierPort,
    store: &dyn DurableUsbStore,
    release_id: &str,
    url_policy_override: Option<UrlPolicy>,
    keyring_override: Option<&[u8]>,
    catalogue_trust: Option<&CatalogueTrustContext<'_>>,
) -> Result<(JobRecord, ImageReceipt), VelruError> {
    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    let active_releases = trusted_releases(store, &session, &mount, verifier, catalogue_trust)?;
    let release = active_releases
        .into_iter()
        .find(|r| r.release_id == release_id)
        .ok_or_else(|| {
            VelruError::new(
                ErrorCode::PolicyRejected,
                format!("Unknown release_id {release_id:?} in curated catalogue"),
            )
        })?;
    download_release(
        probe,
        mounter,
        http,
        verifier,
        store,
        &session,
        &mount,
        release,
        url_policy_override,
        keyring_override,
        None,
    )
}

/// Resolve helper transfer IDs only against the authenticated cache or built-in catalogue.
pub fn transfer_embedded_release(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    http: &dyn HttpDownloadPort,
    verifier: &dyn SignatureVerifierPort,
    store: &dyn DurableUsbStore,
    release_id: &str,
    resume: Option<&str>,
) -> Result<(JobRecord, ImageReceipt), VelruError> {
    transfer_embedded_release_with_observer(
        probe, mounter, http, verifier, store, release_id, resume, None,
    )
}

/// Resolve helper transfer IDs and optionally emit fine-grained progress snapshots.
#[allow(clippy::too_many_arguments)]
pub fn transfer_embedded_release_with_observer(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    http: &dyn HttpDownloadPort,
    verifier: &dyn SignatureVerifierPort,
    store: &dyn DurableUsbStore,
    release_id: &str,
    resume: Option<&str>,
    observer: Option<&dyn TransferProgressObserver>,
) -> Result<(JobRecord, ImageReceipt), VelruError> {
    transfer_embedded_release_internal(
        probe, mounter, http, verifier, store, release_id, resume, None, observer,
    )
}

#[allow(clippy::too_many_arguments)]
fn transfer_embedded_release_internal(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    http: &dyn HttpDownloadPort,
    verifier: &dyn SignatureVerifierPort,
    store: &dyn DurableUsbStore,
    release_id: &str,
    resume: Option<&str>,
    preallocated_job_id: Option<&str>,
    observer: Option<&dyn TransferProgressObserver>,
) -> Result<(JobRecord, ImageReceipt), VelruError> {
    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    let release = trusted_releases(store, &session, &mount, verifier, None)?
        .into_iter()
        .find(|r| r.release_id == release_id)
        .ok_or_else(|| VelruError::new(ErrorCode::PolicyRejected, "Unknown curated release"))?;
    let prior = match resume {
        Some(id) => {
            let job = load_checkpoint(store, &session, &mount, id)?;
            let id_prefix = format!("{release_id}-");
            if job.state == JobState::Ready
                && job.job_id.starts_with(&id_prefix)
                && job.release_id == release_id
                && job.expected_sha256 == release.image.sha256
                && job.expected_size == release.image.size_bytes
            {
                return completed_job(store, &session, &mount, job);
            }
            if job.release_id != release_id
                || !job.job_id.starts_with(&id_prefix)
                || !matches!(
                    job.state,
                    JobState::Paused
                        | JobState::Verifying
                        | JobState::Failed
                        | JobState::Downloading
                        | JobState::Preflight
                )
            {
                return Err(VelruError::new(
                    ErrorCode::PolicyRejected,
                    "Cannot resume this checkpoint",
                ));
            }
            Some(job)
        }
        None => None,
    };
    download_release_with_observer(
        probe,
        mounter,
        http,
        verifier,
        store,
        &session,
        &mount,
        release,
        None,
        None,
        prior,
        preallocated_job_id,
        observer,
    )
}

fn load_checkpoint(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    id: &str,
) -> Result<JobRecord, VelruError> {
    crate::ipc::validate_opaque_id(id, "job_id")?;
    let path = format!("state/jobs/{id}.json");
    validate_managed_rel_path(&path)?;
    let bytes = store.read_bounded_file(session, mount, &path, 64 * 1024)?;
    let mut job: JobRecord = serde_json::from_slice(&bytes)
        .map_err(|_| VelruError::new(ErrorCode::RecoveryRequired, "Corrupt checkpoint"))?;
    if job.schema_version != 1
        || job.job_id != id
        || job.staging_rel_path != format!("downloads/{id}.part")
    {
        return Err(VelruError::new(
            ErrorCode::InvalidManagedPath,
            "Mismatched checkpoint identity or staging path",
        ));
    }
    // Never forward untrusted control characters into an If-Range header.
    job.strong_etag = job.strong_etag.filter(|e| {
        (2..=256).contains(&e.len())
            && e.starts_with('"')
            && e.ends_with('"')
            && e.as_bytes()[1..e.len() - 1]
                .iter()
                .all(|&b| b.is_ascii_graphic() && b != b'"')
    });
    Ok(job)
}

#[allow(clippy::too_many_arguments)]
fn download_release(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    http: &dyn HttpDownloadPort,
    verifier: &dyn SignatureVerifierPort,
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    release: ReleaseEntry,
    url_policy_override: Option<UrlPolicy>,
    keyring_override: Option<&[u8]>,
    prior: Option<JobRecord>,
) -> Result<(JobRecord, ImageReceipt), VelruError> {
    download_release_with_observer(
        probe,
        mounter,
        http,
        verifier,
        store,
        session,
        mount,
        release,
        url_policy_override,
        keyring_override,
        prior,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn download_release_with_observer(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    http: &dyn HttpDownloadPort,
    verifier: &dyn SignatureVerifierPort,
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    release: ReleaseEntry,
    url_policy_override: Option<UrlPolicy>,
    keyring_override: Option<&[u8]>,
    prior: Option<JobRecord>,
    preallocated_job_id: Option<&str>,
    observer: Option<&dyn TransferProgressObserver>,
) -> Result<(JobRecord, ImageReceipt), VelruError> {
    let policy = url_policy_override.unwrap_or_else(|| {
        let hosts = release
            .image
            .mirrors
            .iter()
            .filter_map(|m| {
                Url::parse(m)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_string))
            })
            .collect();
        UrlPolicy::CuratedMirrors {
            allowed_hosts: hosts,
        }
    });
    let ranked_mirrors = if prior.is_none() && release.image.mirrors.len() > 1 {
        http.rank_mirrors(&release.image.mirrors, &policy)
    } else {
        release.image.mirrors.clone()
    };
    let url = if let Some(saved) = &prior {
        release
            .image
            .mirrors
            .iter()
            .find(|url| saved.source_url_fetch == **url)
            .cloned()
            .ok_or_else(|| {
                VelruError::new(
                    ErrorCode::PolicyRejected,
                    "Checkpoint source URL is no longer in trusted catalogue mirrors",
                )
            })?
    } else {
        ranked_mirrors
            .first()
            .cloned()
            .ok_or_else(|| VelruError::new(ErrorCode::PolicyRejected, "No mirrors configured"))?
    };
    validate_url(&url, &policy)?;

    let mut expected_sha = release.image.sha256.clone();
    let signer_fp;
    let method = if release.publisher_verification.method == "openpgp-checksum-file"
        || release.publisher_verification.method == "openpgp-clearsigned-checksum"
    {
        let cs_url = release
            .publisher_verification
            .checksum_url
            .as_deref()
            .ok_or_else(|| VelruError::new(ErrorCode::SignatureInvalid, "Missing checksum_url"))?;
        let pin = release
            .publisher_verification
            .key_fingerprint
            .as_deref()
            .ok_or_else(|| {
                VelruError::new(ErrorCode::SignatureInvalid, "Missing pinned fingerprint")
            })?;

        let meta_policy = if matches!(policy, UrlPolicy::TestLoopbackOnly) {
            UrlPolicy::TestLoopbackOnly
        } else {
            UrlPolicy::StrictPublicHttps
        };
        let cs_bytes = http.fetch_bounded_bytes(cs_url, &meta_policy, MAX_METADATA_BYTES)?;
        let keyring = keyring_override.unwrap_or_else(|| default_keyring_for_release(&release));
        let (gpg_out, parsed_sha) = if release.publisher_verification.method
            == "openpgp-checksum-file"
        {
            let sig_url = release
                .publisher_verification
                .signature_url
                .as_deref()
                .ok_or_else(|| {
                    VelruError::new(ErrorCode::SignatureInvalid, "Missing signature_url")
                })?;
            let sig_bytes = http.fetch_bounded_bytes(sig_url, &meta_policy, MAX_METADATA_BYTES)?;
            let gpg_out = verifier.verify_detached(&cs_bytes, &sig_bytes, keyring, &[pin])?;
            let cs_text = std::str::from_utf8(&cs_bytes).map_err(|_| {
                VelruError::new(
                    ErrorCode::SignatureInvalid,
                    "Checksum file is not valid UTF-8",
                )
            })?;
            let sha = parse_sha256sum_txt(cs_text, &release.image.filename)?;
            (gpg_out, sha)
        } else {
            let gpg_out = verifier.verify_clearsigned(&cs_bytes, keyring, &[pin])?;
            let cs_text = std::str::from_utf8(&cs_bytes).map_err(|_| {
                VelruError::new(
                    ErrorCode::SignatureInvalid,
                    "Clearsigned checksum file is not valid UTF-8",
                )
            })?;
            let sha = parse_fedora_checksum_txt(cs_text, &release.image.filename)?;
            (gpg_out, sha)
        };
        if let Some(cat_sha) = &expected_sha {
            if !cat_sha.eq_ignore_ascii_case(&parsed_sha) {
                return Err(VelruError::new(
                    ErrorCode::SignatureInvalid,
                    "Signed publisher checksum disagrees with catalogue metadata digest",
                ));
            }
        }
        expected_sha = Some(parsed_sha);
        signer_fp = Some(gpg_out.signer_fingerprint);
        VerificationMethod::OpenPgpChecksumFile
    } else {
        signer_fp = release.publisher_verification.key_fingerprint.clone();
        VerificationMethod::TrustedCatalogueDigest
    };

    let expected_size = release.image.size_bytes;
    let mut offset = 0;
    let mut validator = None;
    let mut restart_reason = None;
    if let Some(old) = &prior {
        if old.source_url_fetch != url
            || old.expected_sha256 != expected_sha
            || old.expected_size != expected_size
        {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                "Checkpoint source or digest has changed",
            ));
        }
        if store.file_exists(session, mount, &old.staging_rel_path)? {
            let len = store.file_len(session, mount, &old.staging_rel_path)?;
            if Some(len) == expected_size && len == old.durable_offset && len > 0 {
                offset = len;
            } else {
                match plan_resume(old, len) {
                    ResumePlan::ResumeRange {
                        offset: safe,
                        if_range_etag,
                    } => {
                        offset = safe;
                        validator = Some(if_range_etag);
                    }
                    ResumePlan::FreshStart if old.durable_offset > 0 || len > 0 => {
                        restart_reason = Some(if old.strong_etag.is_none() {
                            "Missing strong ETag validator; restarting from 0".to_string()
                        } else {
                            "Staged partial size invalidated; restarting from 0".to_string()
                        });
                    }
                    ResumePlan::FreshStart => {}
                }
            }
        } else if old.durable_offset > 0 {
            restart_reason = Some("Partial staging file missing; restarting from 0".to_string());
        }
    }
    if let Some(sz) = expected_size {
        let free = mounter.free_bytes(mount.mountpoint())?;
        let needed = sz
            .saturating_sub(offset.min(sz))
            .saturating_add(DEFAULT_USB_RESERVE_BYTES);
        if free < needed {
            return Err(VelruError::new(
                ErrorCode::StorageFull,
                format!("Insufficient USB free space: need {needed} bytes, have {free}"),
            ));
        }
    }

    let now = now_unix_secs();
    let created = prior.as_ref().map_or(now, |j| j.created_at_unix);
    let job_id = if let Some(old) = &prior {
        old.job_id.clone()
    } else if let Some(pre_id) = preallocated_job_id {
        crate::ipc::validate_opaque_id(pre_id, "job_id")?;
        pre_id.to_string()
    } else {
        allocate_unique_job_id(store, session, mount, &release.release_id, created)?
    };
    let staging_rel = format!("downloads/{job_id}.part");
    validate_managed_rel_path(&staging_rel)?;

    let initial_origin = match &prior {
        Some(old) if old.durable_offset > 0 => old.resolved_origin.clone(),
        Some(old) => old.resolved_origin.clone().or_else(|| origin_key(&url)),
        None => origin_key(&url),
    };
    let mut job = JobRecord {
        schema_version: 1,
        job_id,
        release_id: release.release_id.clone(),
        source_url_redacted: redact_url_for_log(&url),
        source_url_fetch: url,
        expected_size,
        expected_sha256: expected_sha,
        strong_etag: validator.clone(),
        durable_offset: offset,
        state: JobState::Preflight,
        attempts: prior.as_ref().map_or(0, |j| j.attempts),
        created_at_unix: created,
        updated_at_unix: now,
        error_code: None,
        error_message: None,
        staging_rel_path: staging_rel,
        generated_image_name: None,
        trust_tier: Some(if crate::catalogue::live::extended(&release.distribution) {
            TrustTier::CatalogueVerified
        } else {
            TrustTier::PublisherVerified
        }),
        verification_method: method,
        signer_fingerprint: signer_fp,
        trusted_catalogue_version: Some(release.trusted_catalogue_version),
        explicit_acknowledgement: false,
        compatibility_evidence_ids: release.tested_compatibility.evidence_ids,
        secure_boot_support: Some(release.tested_compatibility.secure_boot_strict),
        restart_reason,
        has_strong_validator: validator.as_deref().is_some_and(is_strong_etag),
        resolved_origin: initial_origin,
    };
    persist_job(store, session, mount, &job)?;

    // Only try another reviewed mirror when no bytes were committed. A range
    // validator never crosses origins and a verification failure is terminal.
    let mut shared_retry_budget = MAX_AUTO_STREAM_RETRIES;
    let first = job.source_url_fetch.clone();
    let fallback_mirrors: Vec<String> =
        ranked_mirrors.into_iter().filter(|m| *m != first).collect();
    let mut result = execute_job_transfer_and_publish_with_budget(
        probe,
        mounter,
        store,
        http,
        session,
        mount,
        &mut job,
        &policy,
        observer,
        &mut shared_retry_budget,
        !fallback_mirrors.is_empty(),
    );
    for (idx, mirror) in fallback_mirrors.iter().enumerate() {
        let Err(ref err) = result else {
            break;
        };
        if !is_transient_transfer_error(err.code) || job.durable_offset != 0 {
            break;
        }
        validate_url(mirror, &policy)?;
        revalidate_usb_session(session, &probe.inventory()?)?;
        let prev_source = job.source_url_redacted.clone();
        let err_label = err.code.label();
        job.source_url_fetch = mirror.clone();
        job.source_url_redacted = redact_url_for_log(mirror);
        job.resolved_origin = origin_key(mirror);
        job.strong_etag = None;
        job.has_strong_validator = false;
        job.restart_reason = Some(format!(
            "Mirror {} failed ({}); switched to {}",
            prev_source,
            err_label,
            redact_url_for_log(mirror)
        ));
        job.error_code = None;
        job.error_message = None;
        let has_more_mirrors = idx + 1 < fallback_mirrors.len();
        result = execute_job_transfer_and_publish_with_budget(
            probe,
            mounter,
            store,
            http,
            session,
            mount,
            &mut job,
            &policy,
            observer,
            &mut shared_retry_budget,
            has_more_mirrors,
        );
    }
    result
}

/// Advanced custom URL import (`P3-06`).
#[allow(clippy::too_many_arguments)]
pub fn import_custom_url(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    http: &dyn HttpDownloadPort,
    store: &dyn DurableUsbStore,
    raw_url: &str,
    expected_sha256: Option<&str>,
    acknowledge_unverified: bool,
    url_policy_override: Option<UrlPolicy>,
) -> Result<(JobRecord, ImageReceipt), VelruError> {
    import_custom_url_with_observer(
        probe,
        mounter,
        http,
        store,
        raw_url,
        expected_sha256,
        acknowledge_unverified,
        url_policy_override,
        None,
    )
}

/// Advanced custom URL import with optional live progress observer.
#[allow(clippy::too_many_arguments)]
pub fn import_custom_url_with_observer(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    http: &dyn HttpDownloadPort,
    store: &dyn DurableUsbStore,
    raw_url: &str,
    expected_sha256: Option<&str>,
    acknowledge_unverified: bool,
    url_policy_override: Option<UrlPolicy>,
    observer: Option<&dyn TransferProgressObserver>,
) -> Result<(JobRecord, ImageReceipt), VelruError> {
    let policy = url_policy_override.unwrap_or(UrlPolicy::StrictPublicHttps);
    validate_url(raw_url, &policy)?;

    let clean_sha = match expected_sha256 {
        Some(s) => {
            let lower = s.trim().to_ascii_lowercase();
            if !is_valid_sha256_hex(&lower) {
                return Err(VelruError::new(
                    ErrorCode::PolicyRejected,
                    "Supplied --sha256 must be 64 hexadecimal characters",
                ));
            }
            Some(lower)
        }
        None => None,
    };

    if !acknowledge_unverified {
        return Err(VelruError::new(
            ErrorCode::AcknowledgmentRequired,
            "Advanced custom URL import has no independent publisher signature; pass explicit trust acknowledgement",
        )
        .with_hint("Use --acknowledge-unverified after reviewing provenance risks"));
    }

    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    let free = mounter.free_bytes(mount.mountpoint())?;
    if free <= DEFAULT_USB_RESERVE_BYTES {
        return Err(VelruError::new(
            ErrorCode::StorageFull,
            format!("USB free space ({free} bytes) is at or below safety reserve"),
        ));
    }

    let (trust_tier, method) = if clean_sha.is_some() {
        (TrustTier::IntegrityChecked, VerificationMethod::UserSha256)
    } else {
        (TrustTier::Unverified, VerificationMethod::None)
    };

    let now = now_unix_secs();
    let base = format!("custom-{now}");
    let job_id = if !store.file_exists(&session, &mount, &format!("state/jobs/{base}.json"))? {
        base
    } else {
        let mut chosen = None;
        for seq in 1..=99u32 {
            let candidate = format!("{base}-{seq}");
            if !store.file_exists(&session, &mount, &format!("state/jobs/{candidate}.json"))? {
                chosen = Some(candidate);
                break;
            }
        }
        chosen.ok_or_else(|| VelruError::new(ErrorCode::PolicyRejected, "Job ID already exists"))?
    };
    let staging_rel = format!("downloads/{job_id}.part");
    validate_managed_rel_path(&staging_rel)?;

    let mut job = JobRecord {
        schema_version: 1,
        job_id,
        release_id: format!("custom-url-{now}"),
        source_url_redacted: redact_url_for_log(raw_url),
        source_url_fetch: raw_url.to_string(),
        expected_size: None,
        expected_sha256: clean_sha,
        strong_etag: None,
        durable_offset: 0,
        state: JobState::Preflight,
        attempts: 0,
        created_at_unix: now,
        updated_at_unix: now,
        error_code: None,
        error_message: None,
        staging_rel_path: staging_rel,
        generated_image_name: None,
        trust_tier: Some(trust_tier),
        verification_method: method,
        signer_fingerprint: None,
        trusted_catalogue_version: None,
        explicit_acknowledgement: acknowledge_unverified,
        compatibility_evidence_ids: Vec::new(),
        secure_boot_support: Some(CompatibilitySupport::Untested),
        restart_reason: None,
        has_strong_validator: false,
        resolved_origin: origin_key(raw_url),
    };
    persist_job(store, &session, &mount, &job)?;

    execute_job_transfer_and_publish_with_observer(
        probe, mounter, store, http, &session, &mount, &mut job, &policy, observer,
    )
}

/// Resume an interrupted/paused download job (`velru jobs resume <job-id>`).
pub fn resume_job(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    http: &dyn HttpDownloadPort,
    verifier: &dyn SignatureVerifierPort,
    store: &dyn DurableUsbStore,
    job_id: &str,
    url_policy_override: Option<UrlPolicy>,
) -> Result<(JobRecord, ImageReceipt), VelruError> {
    resume_job_with_observer(
        probe,
        mounter,
        http,
        verifier,
        store,
        job_id,
        url_policy_override,
        None,
    )
}

/// Cross-check the exact job and registered receipt. A byte count alone is never completion.
pub fn matches_ready_receipt(job: &JobRecord, receipt: &ImageReceipt) -> bool {
    job.state == JobState::Ready
        && job.schema_version == 1
        && receipt.schema_version == 1
        && job.release_id == receipt.release_id
        && receipt.size_bytes > 0
        && job.durable_offset == receipt.size_bytes
        && job.expected_size.is_none_or(|n| n == receipt.size_bytes)
        && job.expected_sha256.as_ref() == Some(&receipt.actual_sha256)
        && is_valid_sha256_hex(&receipt.actual_sha256)
        && job.trust_tier == Some(receipt.trust_tier)
        && receipt.trust_tier != TrustTier::Rejected
        && job.verification_method == receipt.verification_method
        && job.trusted_catalogue_version == receipt.trusted_catalogue_version
        && job.signer_fingerprint == receipt.signer_fingerprint
        && job.secure_boot_support == receipt.secure_boot_support
        && job.compatibility_evidence_ids == receipt.compatibility_evidence_ids
        && job.explicit_acknowledgement == receipt.explicit_acknowledgement
        && job.generated_image_name.as_ref() == Some(&receipt.generated_name)
        && receipt.generated_name == format!("{}.iso", receipt.image_id)
        && crate::library::managed_image_filename(&job.release_id, &receipt.actual_sha256)
            .as_ref()
            .ok()
            == Some(&receipt.generated_name)
}

fn completed_job(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    job: JobRecord,
) -> Result<(JobRecord, ImageReceipt), VelruError> {
    let name = job
        .generated_image_name
        .as_deref()
        .and_then(|n| n.strip_suffix(".iso"))
        .ok_or_else(|| VelruError::new(ErrorCode::PolicyRejected, "Ready job missing ISO name"))?;
    let expected = crate::library::managed_image_filename(
        &job.release_id,
        job.expected_sha256.as_deref().unwrap_or_default(),
    )?;
    if job.generated_image_name.as_ref() != Some(&expected) {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Invalid Ready image name",
        ));
    }
    let receipt = verify_library_image(store, session, mount, name)?;
    if !matches_ready_receipt(&job, &receipt) {
        return Err(VelruError::new(
            ErrorCode::RecoveryRequired,
            "Receipt mismatch for Ready checkpoint",
        ));
    }
    Ok((job, receipt))
}

/// Resume an interrupted/paused download job with optional live progress observer.
#[allow(clippy::too_many_arguments)]
pub fn resume_job_with_observer(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    http: &dyn HttpDownloadPort,
    verifier: &dyn SignatureVerifierPort,
    store: &dyn DurableUsbStore,
    job_id: &str,
    url_policy_override: Option<UrlPolicy>,
    observer: Option<&dyn TransferProgressObserver>,
) -> Result<(JobRecord, ImageReceipt), VelruError> {
    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    let mut job = load_checkpoint(store, &session, &mount, job_id)?;
    if job.state == JobState::Ready
        && matches!(
            job.trust_tier,
            Some(TrustTier::PublisherVerified | TrustTier::CatalogueVerified)
        )
    {
        return transfer_embedded_release_with_observer(
            probe,
            mounter,
            http,
            verifier,
            store,
            &job.release_id,
            Some(job_id),
            observer,
        );
    }
    if !matches!(
        job.state,
        JobState::Paused
            | JobState::Failed
            | JobState::Downloading
            | JobState::Preflight
            | JobState::Verifying
    ) {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Cannot resume this job state",
        ));
    }
    if matches!(
        job.trust_tier,
        Some(TrustTier::PublisherVerified | TrustTier::CatalogueVerified)
    ) {
        return transfer_embedded_release_with_observer(
            probe,
            mounter,
            http,
            verifier,
            store,
            &job.release_id,
            Some(job_id),
            observer,
        );
    }
    if job.trust_tier == Some(TrustTier::Rejected) {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Cannot resume rejected custom checkpoint",
        ));
    }
    // Custom downloads remain separate from the curated namespace.
    let expected_prefix = format!("custom-{}", job.created_at_unix);
    let custom_id_ok = job.job_id == expected_prefix
        || job
            .job_id
            .strip_prefix(&format!("{expected_prefix}-"))
            .is_some_and(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()));
    if !custom_id_ok
        || job.release_id != format!("custom-url-{}", job.created_at_unix)
        || !job.explicit_acknowledgement
        || job.expected_size.is_some()
        || job.durable_offset > MAX_CUSTOM_IMAGE_BYTES
    {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Invalid custom checkpoint",
        ));
    }
    (job.trust_tier, job.verification_method) = match &job.expected_sha256 {
        Some(sha) if is_valid_sha256_hex(sha) => (
            Some(TrustTier::IntegrityChecked),
            VerificationMethod::UserSha256,
        ),
        None => (Some(TrustTier::Unverified), VerificationMethod::None),
        _ => {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                "Invalid custom digest",
            ))
        }
    };
    job.signer_fingerprint = None;
    job.trusted_catalogue_version = None;
    job.compatibility_evidence_ids.clear();
    job.secure_boot_support = Some(CompatibilitySupport::Untested);
    job.generated_image_name = None;
    if job.source_url_fetch.is_empty() {
        return Err(VelruError::new(ErrorCode::PolicyRejected,"Temporary download link discarded. Obtain a fresh Microsoft link to start a new download."));
    }
    job.source_url_redacted = redact_url_for_log(&job.source_url_fetch);
    let policy = url_policy_override.unwrap_or(UrlPolicy::StrictPublicHttps);
    validate_url(&job.source_url_fetch, &policy)?;

    execute_job_transfer_and_publish_with_observer(
        probe, mounter, store, http, &session, &mount, &mut job, &policy, observer,
    )
}

const MAX_AUTO_STREAM_RETRIES: u32 = 2;

struct DurableCheckpointSink<'a> {
    inner: Box<dyn DownloadSink>,
    store: &'a dyn DurableUsbStore,
    session: &'a VerifiedUsbSession,
    mount: &'a VerifiedMount,
    job: &'a mut JobRecord,
    observer: Option<&'a dyn TransferProgressObserver>,
    snapshot: TransferProgressSnapshot,
    response_accepted_this_attempt: bool,
}

impl DurableCheckpointSink<'_> {
    fn emit(&self) {
        if let Some(obs) = self.observer {
            obs.update(self.snapshot.clone());
        }
    }
}

impl DownloadSink for DurableCheckpointSink<'_> {
    fn prepare_fresh(&mut self) -> Result<(), VelruError> {
        // Invalidate stale offset & prior validator durably before truncating staged bytes,
        // without wiping a new response validator already accepted for this attempt.
        self.job.durable_offset = 0;
        if !self.response_accepted_this_attempt {
            self.job.strong_etag = None;
            self.job.has_strong_validator = false;
            self.job.resolved_origin = None;
        }
        self.job.updated_at_unix = now_unix_secs();
        persist_job(self.store, self.session, self.mount, self.job)?;
        self.snapshot.accepted_offset = Some(0);
        self.snapshot.live_bytes = 0;
        self.snapshot.durable_bytes = 0;
        self.emit();
        self.inner.prepare_fresh()
    }

    fn prepare_append(&mut self, offset: u64) -> Result<(), VelruError> {
        self.inner.prepare_append(offset)?;
        if self.job.durable_offset > offset {
            self.job.durable_offset = offset;
            self.job.updated_at_unix = now_unix_secs();
            persist_job(self.store, self.session, self.mount, self.job)?;
        }
        self.snapshot.accepted_offset = Some(offset);
        self.snapshot.live_bytes = offset;
        self.snapshot.durable_bytes = self.job.durable_offset;
        self.emit();
        Ok(())
    }

    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), VelruError> {
        self.inner.write_chunk(bytes)?;
        self.snapshot.live_bytes = self.snapshot.live_bytes.saturating_add(bytes.len() as u64);
        self.emit();
        Ok(())
    }

    fn flush_checkpoint(&mut self) -> Result<u64, VelruError> {
        // Preserve last proven metadata if data sync fails.
        let flushed = self.inner.flush_checkpoint()?;
        self.job.durable_offset = flushed;
        self.job.updated_at_unix = now_unix_secs();
        persist_job(self.store, self.session, self.mount, self.job)?;
        self.snapshot.live_bytes = flushed;
        self.snapshot.durable_bytes = flushed;
        self.emit();
        Ok(flushed)
    }

    fn is_cancelled(&self) -> bool {
        self.inner.is_cancelled()
    }

    fn on_response_accepted(
        &mut self,
        start_offset: u64,
        expected_total: Option<u64>,
        strong_etag: Option<&str>,
        restart_reason: Option<&str>,
        active_source: Option<&str>,
    ) -> Result<(), VelruError> {
        let next_origin = active_source.and_then(origin_key);
        if start_offset > 0 {
            match (self.job.resolved_origin.clone(), next_origin.clone()) {
                (Some(prev), Some(next)) if prev == next => {}
                (prev, next) => {
                    let prev_label = prev.as_deref().unwrap_or("<missing>");
                    let next_label = next.as_deref().unwrap_or("<missing>");
                    self.job.durable_offset = 0;
                    self.job.strong_etag = None;
                    self.job.has_strong_validator = false;
                    self.job.resolved_origin = None;
                    self.job.restart_reason = Some(format!(
                        "Redirect/origin validation rejected resume ({prev_label} -> {next_label}); restarted safely from 0"
                    ));
                    self.job.updated_at_unix = now_unix_secs();
                    persist_job(self.store, self.session, self.mount, self.job)?;
                    return Err(VelruError::new(
                        ErrorCode::HttpRangeInvalid,
                        format!(
                            "Mirror origin mismatch or missing prior origin ({prev_label} -> {next_label}); refusing range splice"
                        ),
                    ));
                }
            }
        }
        if let Some(org) = next_origin {
            self.job.resolved_origin = Some(org);
        }
        self.response_accepted_this_attempt = true;
        self.job.durable_offset = start_offset;
        self.job.strong_etag = strong_etag
            .filter(|e| is_strong_etag(e))
            .map(str::to_string);
        self.job.has_strong_validator = self.job.strong_etag.is_some();
        if let Some(reason) = restart_reason {
            self.job.restart_reason = Some(reason.to_string());
        }
        self.job.updated_at_unix = now_unix_secs();
        persist_job(self.store, self.session, self.mount, self.job)?;

        self.snapshot.accepted_offset = Some(start_offset);
        if let Some(total) = expected_total {
            self.snapshot.expected_total = Some(total);
        }
        self.snapshot.live_bytes = start_offset;
        self.snapshot.durable_bytes = start_offset;
        self.snapshot.stage = TransferStage::Downloading;
        if let Some(reason) = restart_reason {
            self.snapshot.restart_reason = Some(reason.to_string());
        }
        if let Some(src) = active_source {
            self.snapshot.active_source = Some(src.to_string());
        }
        self.emit();
        Ok(())
    }

    fn on_bytes_written(&mut self, total_written: u64) {
        self.snapshot.live_bytes = total_written;
        self.emit();
    }

    fn on_stage_change(&mut self, stage: TransferStage) {
        self.snapshot.stage = stage;
        self.emit();
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_job_transfer_and_publish_with_observer(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    http: &dyn HttpDownloadPort,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    job: &mut JobRecord,
    policy: &UrlPolicy,
    observer: Option<&dyn TransferProgressObserver>,
) -> Result<(JobRecord, ImageReceipt), VelruError> {
    let mut budget = MAX_AUTO_STREAM_RETRIES;
    execute_job_transfer_and_publish_with_budget(
        probe,
        mounter,
        store,
        http,
        session,
        mount,
        job,
        policy,
        observer,
        &mut budget,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_job_transfer_and_publish_with_budget(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    http: &dyn HttpDownloadPort,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    job: &mut JobRecord,
    policy: &UrlPolicy,
    observer: Option<&dyn TransferProgressObserver>,
    retry_budget: &mut u32,
    prefer_mirror_failover_at_zero: bool,
) -> Result<(JobRecord, ImageReceipt), VelruError> {
    let mut active_session = session.clone();
    let mut local_retries: u32 = 0;

    loop {
        let on_disk = if store.file_exists(&active_session, mount, &job.staging_rel_path)? {
            store.file_len(&active_session, mount, &job.staging_rel_path)?
        } else {
            0
        };
        if on_disk < job.durable_offset {
            job.durable_offset = on_disk;
            job.updated_at_unix = now_unix_secs();
            persist_job(store, &active_session, mount, job)?;
        }
        // A fully durable curated staging file needs verification, never Range: bytes=size-.
        if on_disk > 0
            && job.expected_size == Some(on_disk)
            && job.durable_offset == on_disk
            && job.expected_sha256.is_some()
        {
            active_session = revalidate_usb_session(&active_session, &probe.inventory()?)?;
            job.state = JobState::Verifying;
            persist_job(store, &active_session, mount, job)?;
            let mut snapshot = TransferProgressSnapshot {
                job_id: Some(job.job_id.clone()),
                stage: TransferStage::Verifying,
                live_bytes: on_disk,
                durable_bytes: on_disk,
                expected_total: Some(on_disk),
                attempt: job.attempts,
                ..Default::default()
            };
            if let Some(o) = observer {
                o.update(snapshot.clone())
            }
            let receipt = publish_verified_image(
                store,
                &active_session,
                mount,
                job,
                now_unix_secs(),
                CrashInjectionPoint::None,
            )?;
            snapshot.stage = TransferStage::Ready;
            if let Some(o) = observer {
                o.update(snapshot)
            }
            return Ok((job.clone(), receipt));
        }
        let plan = plan_resume(job, on_disk);
        let requested_offset = match &plan {
            ResumePlan::FreshStart => 0,
            ResumePlan::ResumeRange { offset, .. } => *offset,
        };
        if matches!(plan, ResumePlan::FreshStart)
            && job.durable_offset > 0
            && job.restart_reason.is_none()
        {
            job.restart_reason = Some(if job.strong_etag.is_none() {
                "Missing strong ETag validator; restarting from 0".to_string()
            } else {
                "Range resume unsafe; restarting from 0".to_string()
            });
        }
        job.state = JobState::Downloading;
        job.attempts = job.attempts.saturating_add(1);
        job.updated_at_unix = now_unix_secs();
        persist_job(store, &active_session, mount, job)?;

        let initial_snap = TransferProgressSnapshot {
            job_id: Some(job.job_id.clone()),
            attempt: job.attempts,
            requested_offset,
            accepted_offset: None,
            live_bytes: job.durable_offset,
            durable_bytes: job.durable_offset,
            expected_total: job.expected_size,
            stage: if local_retries > 0 {
                TransferStage::Retrying
            } else {
                TransferStage::Connecting
            },
            restart_reason: job.restart_reason.clone(),
            active_source: Some(job.source_url_redacted.clone()),
        };
        if let Some(obs) = observer {
            obs.update(initial_snap.clone());
        }

        // Existing staging bytes already occupy disk space. Reserve headroom
        // for receipts, checkpoints and the filesystem even without Content-Length.
        let max_total = mounter
            .free_bytes(mount.mountpoint())?
            .saturating_add(on_disk)
            .saturating_sub(DEFAULT_USB_RESERVE_BYTES)
            .min(MAX_CUSTOM_IMAGE_BYTES);
        let raw_sink = store.open_staging_sink(&active_session, mount, &job.staging_rel_path)?;
        let mut sink = DurableCheckpointSink {
            inner: raw_sink,
            store,
            session: &active_session,
            mount,
            job,
            observer,
            snapshot: initial_snap,
            response_accepted_this_attempt: false,
        };

        let source_url_fetch = sink.job.source_url_fetch.clone();
        let expected_size = sink.job.expected_size;
        let transfer = http.download_stream(
            &source_url_fetch,
            policy,
            &plan,
            expected_size,
            max_total,
            on_disk,
            &mut sink,
        ).map_err(|err| {
            if max_total < MAX_CUSTOM_IMAGE_BYTES && err.code==ErrorCode::PolicyRejected && err.message.starts_with("Download exceeded max cap") {
                VelruError::new(ErrorCode::StorageFull, "Not enough USB space for this image and the safety reserve. Free space in Library.")
            }else{err}
        });
        let mut snap = sink.snapshot.clone();
        let cancelled = sink.is_cancelled();
        drop(sink);

        match transfer {
            Ok(outcome) => {
                job.durable_offset = outcome.total_written_bytes;
                if let Some(et) = outcome.strong_etag.filter(|e| is_strong_etag(e)) {
                    job.strong_etag = Some(et);
                    job.has_strong_validator = true;
                }
                if !outcome.completed {
                    job.state = JobState::Paused;
                    job.updated_at_unix = now_unix_secs();
                    persist_job(store, &active_session, mount, job)?;
                    snap.stage = TransferStage::Paused;
                    snap.live_bytes = job.durable_offset;
                    snap.durable_bytes = job.durable_offset;
                    if let Some(obs) = observer {
                        obs.update(snap.clone());
                    }
                    return Err(VelruError::new(
                        ErrorCode::CommitInterrupted,
                        format!(
                            "Download {} paused/interrupted cleanly at {} bytes",
                            job.job_id, job.durable_offset
                        ),
                    ));
                }
                // Revalidate USB session immediately before cryptographic verification & commit.
                let fresh_inv = probe.inventory()?;
                active_session = revalidate_usb_session(&active_session, &fresh_inv)?;
                job.state = JobState::Verifying;
                persist_job(store, &active_session, mount, job)?;
                snap.stage = TransferStage::Verifying;
                snap.live_bytes = job.durable_offset;
                snap.durable_bytes = job.durable_offset;
                if let Some(obs) = observer {
                    obs.update(snap.clone());
                }

                let receipt = publish_verified_image(
                    store,
                    &active_session,
                    mount,
                    job,
                    now_unix_secs(),
                    CrashInjectionPoint::None,
                )?;
                snap.stage = TransferStage::Ready;
                if let Some(obs) = observer {
                    obs.update(snap);
                }
                return Ok((job.clone(), receipt));
            }
            Err(err) => {
                let fail_over_mirror_first =
                    prefer_mirror_failover_at_zero && job.durable_offset == 0;
                let can_retry = !cancelled
                    && !fail_over_mirror_first
                    && *retry_budget > 0
                    && is_auto_retryable_stream_error(err.code)
                    && (job.durable_offset == 0 || job.strong_etag.is_some());
                if can_retry {
                    *retry_budget = retry_budget.saturating_sub(1);
                    local_retries = local_retries.saturating_add(1);
                    snap.stage = TransferStage::Retrying;
                    if let Some(obs) = observer {
                        obs.update(snap.clone());
                    }
                    let backoff_ms = 250 * u64::from(local_retries);
                    let probe_sink =
                        store.open_staging_sink(&active_session, mount, &job.staging_rel_path)?;
                    let mut slept = 0u64;
                    while slept < backoff_ms {
                        if probe_sink.is_cancelled() {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        slept += 50;
                    }
                    if !probe_sink.is_cancelled() {
                        drop(probe_sink);
                        let fresh_inv = probe.inventory()?;
                        active_session = revalidate_usb_session(&active_session, &fresh_inv)?;
                        continue;
                    }
                }

                // Never fabricate durable_offset from file_len after an error: keep only
                // the offset durably persisted by DurableCheckpointSink.
                job.state = if is_transient_transfer_error(err.code)
                    || err.code == ErrorCode::HttpRangeInvalid
                {
                    JobState::Paused
                } else {
                    JobState::Failed
                };
                job.error_code = Some(err.code);
                job.error_message = Some(err.message.clone());
                job.has_strong_validator = job.strong_etag.as_deref().is_some_and(is_strong_etag);
                job.updated_at_unix = now_unix_secs();
                let _ = persist_job(store, &active_session, mount, job);
                snap.stage = if job.state == JobState::Paused {
                    TransferStage::Paused
                } else {
                    TransferStage::Failed
                };
                snap.durable_bytes = job.durable_offset;
                if let Some(obs) = observer {
                    obs.update(snap);
                }
                return Err(err);
            }
        }
    }
}

fn read_json_dir_entries<T: serde::de::DeserializeOwned>(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    dir_rel: &str,
) -> Result<Vec<T>, VelruError> {
    let paths = store.list_managed_rel_paths(session, mount, dir_rel)?;
    let mut out = Vec::new();
    for p in paths {
        if !p.ends_with(".json") {
            continue;
        }
        let bytes = store.read_bounded_file(session, mount, &p, 64 * 1024)?;
        if let Ok(item) = serde_json::from_slice::<T>(&bytes) {
            out.push(item);
        }
    }
    Ok(out)
}

/// List persisted jobs on the verified USB (`velru jobs list`).
pub fn list_jobs(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
) -> Result<Vec<JobRecord>, VelruError> {
    with_ephemeral_ro_mount(probe, mounter, |session, mount| {
        read_json_dir_entries(store, session, mount, "state/jobs")
    })
}

/// Cancel a paused/queued job and remove its staging `.part` file (`velru jobs cancel <job-id>`).
pub fn cancel_job(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    job_id: &str,
) -> Result<JobRecord, VelruError> {
    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    let mut job = load_checkpoint(store, &session, &mount, job_id)?;
    // A late cancel must never remove a committed image or trigger a long hash
    // on a short control request. Only verification/recovery can assert integrity.
    if job.state == JobState::Ready {
        return Ok(job);
    }
    if job.state == JobState::Publishing {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Cannot cancel job {} in state {:?}", job_id, job.state),
        ));
    }
    store.delete_managed_file(&session, &mount, &job.staging_rel_path)?;
    job.state = JobState::Failed;
    job.strong_etag = None;
    job.durable_offset = 0;
    job.error_code = Some(ErrorCode::PolicyRejected);
    job.error_message = Some("Cancelled by user".to_string());
    job.updated_at_unix = now_unix_secs();
    persist_job(store, &session, &mount, &job)?;
    Ok(job)
}

/// List published managed image receipts (`velru library list`).
pub fn list_library(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
) -> Result<Vec<ImageReceipt>, VelruError> {
    with_ephemeral_ro_mount(probe, mounter, |session, mount| {
        read_json_dir_entries(store, session, mount, "state/receipts")
    })
}

/// Delete only a receipt-bound ISO. Derive both paths locally, never from a client path.
pub fn remove_library_image(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    id: &str,
) -> Result<(), VelruError> {
    crate::ipc::validate_opaque_id(id, "image_id")?;
    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    let meta = format!("state/receipts/{id}.json");
    let bytes = store.read_bounded_file(&session, &mount, &meta, 64 * 1024)?;
    let rec: ImageReceipt = serde_json::from_slice(&bytes)
        .map_err(|_| VelruError::new(ErrorCode::RecoveryRequired, "Invalid receipt"))?;
    let name = crate::library::managed_image_filename(&rec.release_id, &rec.actual_sha256)?;
    if rec.schema_version != 1
        || rec.image_id != id
        || rec.generated_name != name
        || name != format!("{id}.iso")
        || !crate::verification::is_valid_sha256_hex(&rec.actual_sha256)
    {
        return Err(VelruError::new(
            ErrorCode::InvalidManagedPath,
            "Image ID does not match its managed receipt",
        ));
    }
    let image = format!("bootable/images/{name}");
    let session = revalidate_usb_session(&session, &probe.inventory()?)?;
    if store.file_exists(&session, &mount, &image)? {
        store.delete_managed_file(&session, &mount, &image)?;
    }
    store.delete_managed_file(&session, &mount, &meta)
}

/// List candidate user-staged `.iso` files under `/imports/` and `/downloads/` on verified USB (`P9-02`).
pub fn list_local_import_isos(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
) -> Result<Vec<String>, VelruError> {
    with_ephemeral_ro_mount(probe, mounter, |session, mount| {
        let mut out = Vec::new();
        for dir in ["imports", "downloads"] {
            for p in store.list_managed_rel_paths(session, mount, dir)? {
                if validate_local_import_rel_path(&p).is_ok() {
                    out.push(p);
                }
            }
        }
        out.sort();
        Ok(out)
    })
}

/// Verify and publish an already-staged local ISO on the verified USB (`P9-02`).
pub fn import_local_iso(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    managed_rel_path: &str,
    expected_sha256: Option<&str>,
    acknowledge_unverified: bool,
) -> Result<(JobRecord, ImageReceipt), VelruError> {
    if !acknowledge_unverified {
        return Err(VelruError::new(
            ErrorCode::AcknowledgmentRequired,
            "Local ISO import requires explicit acknowledgement before publication",
        ));
    }
    let clean_rel = validate_local_import_rel_path(managed_rel_path)?;
    let normalized_sha = if let Some(sha) = expected_sha256 {
        let lower = sha.trim().to_ascii_lowercase();
        if !is_valid_sha256_hex(&lower) {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                "Expected SHA-256 must be 64 hexadecimal characters",
            ));
        }
        Some(lower)
    } else {
        None
    };

    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    if !store.file_exists(&session, &mount, &clean_rel)? {
        return Err(VelruError::new(
            ErrorCode::Io,
            format!("Local ISO {clean_rel} does not exist on verified USB"),
        ));
    }
    let len = store.file_len(&session, &mount, &clean_rel)?;
    if len == 0 || len > MAX_CUSTOM_IMAGE_BYTES {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Local ISO size is empty or exceeds MAX_CUSTOM_IMAGE_BYTES",
        ));
    }

    let now = now_unix_secs();
    let job_id = format!("local-{now}");
    let (trust_tier, verification_method) = match &normalized_sha {
        Some(_) => (
            Some(TrustTier::IntegrityChecked),
            VerificationMethod::UserSha256,
        ),
        None => (Some(TrustTier::Unverified), VerificationMethod::None),
    };
    let mut job = JobRecord {
        schema_version: 1,
        job_id,
        release_id: format!("local-iso-{now}"),
        source_url_redacted: String::new(),
        source_url_fetch: String::new(),
        expected_size: Some(len),
        expected_sha256: normalized_sha,
        strong_etag: None,
        durable_offset: len,
        state: JobState::Verifying,
        attempts: 1,
        created_at_unix: now,
        updated_at_unix: now,
        error_code: None,
        error_message: None,
        staging_rel_path: clean_rel,
        generated_image_name: None,
        trust_tier,
        verification_method,
        signer_fingerprint: None,
        trusted_catalogue_version: None,
        explicit_acknowledgement: true,
        compatibility_evidence_ids: Vec::new(),
        secure_boot_support: Some(CompatibilitySupport::Untested),
        restart_reason: None,
        has_strong_validator: false,
        resolved_origin: None,
    };
    let receipt = publish_verified_image(
        store,
        &session,
        &mount,
        &mut job,
        now,
        CrashInjectionPoint::None,
    )?;
    Ok((job, receipt))
}

/// Rehash and verify a published image on USB (`velru library verify <image-id>`).
pub fn verify_published_image(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    image_id: &str,
) -> Result<ImageReceipt, VelruError> {
    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    verify_library_image(store, &session, &mount, image_id)
}

/// Reconcile incomplete commit transactions on the verified USB (`velru recovery reconcile`).
pub fn reconcile_usb_state(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    mount_if_unmounted: bool,
) -> Result<ReconcileOutcome, VelruError> {
    let (session, mount) = ensure_verified_usb_mount(probe, mounter, mount_if_unmounted, true)?;
    let outcome = reconcile_transactions(store, &session, &mount, now_unix_secs())?;
    if store.file_exists(&session, &mount, DOWNLOAD_QUEUE_REL)? {
        let mut queue = read_queue_on_mount(store, &session, &mount)?;
        let jobs: Vec<JobRecord> = read_json_dir_entries(store, &session, &mount, "state/jobs")?;
        let mut changed = false;
        for item in &mut queue.items {
            if item.status == QueueItemStatus::Active {
                item.status = QueueItemStatus::Pending;
                changed = true;
            }
            if let Some(jid) = &item.job_id {
                if let Some(j) = jobs
                    .iter()
                    .find(|j| j.job_id == *jid && j.release_id == item.release_id)
                {
                    if j.state == JobState::Ready
                        && !matches!(
                            item.status,
                            QueueItemStatus::Completed | QueueItemStatus::Skipped
                        )
                    {
                        let exact = load_checkpoint(store, &session, &mount, jid)?;
                        completed_job(store, &session, &mount, exact)?;
                        item.status = QueueItemStatus::Completed;
                        item.error_message = None;
                        changed = true;
                    }
                    if item.durable_offset != j.durable_offset {
                        item.durable_offset = j.durable_offset;
                        changed = true;
                    }
                }
            }
        }
        if changed {
            save_queue_on_mount(store, &session, &mount, &queue)?;
        }
    }
    Ok(outcome)
}

/// Read and strictly validate `/ventoy/ventoy.json` on the verified USB (`velru ventoy status`).
pub fn inspect_ventoy_status(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
) -> Result<serde_json::Map<String, serde_json::Value>, VelruError> {
    with_ephemeral_ro_mount(probe, mounter, |session, mount| {
        let raw = store.read_bounded_file(session, mount, VENTOY_CONFIG_REL_PATH, 64 * 1024)?;
        parse_and_validate_ventoy_json(&raw)
    })
}

/// Synchronize `/ventoy/ventoy.json` with backup and security invariants (`velru ventoy sync`).
pub fn sync_ventoy_config_cmd(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    mode: BootPlanMode,
    default_iso_menu_path: Option<&str>,
) -> Result<VentoySyncReport, VelruError> {
    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    sync_ventoy_config(store, &session, &mount, mode, default_iso_menu_path)
}

/// Restore `/ventoy/ventoy.json` from validated `/state/recovery/ventoy.last-good.json` (`velru ventoy restore`).
pub fn restore_ventoy_backup_cmd(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
) -> Result<VentoySyncReport, VelruError> {
    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    restore_ventoy_backup(store, &session, &mount)
}

/// Re-verify image + USB + firmware rules and persist a guided [`BootPlan`] (`velru prepare <image-id>`).
pub fn prepare_boot_plan(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    image_id: &str,
    mode: BootPlanMode,
) -> Result<BootPlan, VelruError> {
    let inv = probe.inventory()?;
    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    create_boot_plan(
        store,
        &session,
        &mount,
        image_id,
        inv.firmware,
        inv.secure_boot,
        mode,
        now_unix_secs(),
    )
}

/// Re-validate USB identity, transactions, SHA-256, and Ventoy config, then unmount USB and trigger reboot (`velru reboot <plan-id> --confirm`).
pub fn execute_reboot_plan(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    rebooter: &dyn RebootPort,
    plan_id: &str,
    confirm: bool,
    dry_run: bool,
) -> Result<BootPlan, VelruError> {
    if !confirm {
        return Err(VelruError::new(
            ErrorCode::AcknowledgmentRequired,
            "Reboot hand-off requires explicit --confirm",
        ));
    }
    let inv = probe.inventory()?;
    let current = (inv.firmware, inv.secure_boot);
    if dry_run {
        with_ephemeral_ro_mount(probe, mounter, |session, mount| {
            prepare_for_reboot(store, session, mount, plan_id, confirm, true, current)
        })
    } else {
        let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
        let plan = prepare_for_reboot(store, &session, &mount, plan_id, confirm, false, current)?;
        let result = mounter
            .unmount_data_partition(mount.mountpoint())
            .and_then(|_| rebooter.trigger_reboot());
        if let Err(error) = result {
            if plan.mode == BootPlanMode::BootOnce {
                // Cancellation can arrive during unmount. Never use an old mount
                // handle or clear a different stick after an unplug/replacement.
                let rollback = ensure_verified_usb_mount(probe, mounter, true, true).and_then(
                    |(current, verified)| {
                        if current.identity().part_uuid != session.identity().part_uuid
                            || current.identity().fs_uuid != session.identity().fs_uuid
                        {
                            return Err(VelruError::new(
                                ErrorCode::UsbIdentityAmbiguous,
                                "USB changed during restart",
                            ));
                        }
                        crate::handoff::once::disarm(store, &current, &verified)
                    },
                );
                if rollback.is_err() {
                    return Err(VelruError::new(ErrorCode::RecoveryRequired,"Restart failed and the installer ticket may still be active. Interrupt startup and choose Start Velru."));
                }
            }
            return Err(error);
        }
        Ok(plan)
    }
}

/// Safely unmount the managed USB data partition (if mounted) and trigger OS reboot or poweroff.
pub fn execute_system_power(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    rebooter: &dyn RebootPort,
    reboot: bool,
    confirm: bool,
) -> Result<(), VelruError> {
    if !confirm {
        return Err(VelruError::new(
            ErrorCode::AcknowledgmentRequired,
            "System power action requires explicit confirmation",
        ));
    }
    let inv = probe.inventory()?;
    let managed = Path::new(EXPECTED_DATA_MOUNTPOINT);
    if inv.mounts.iter().any(|m| m.mountpoint == managed) {
        // Never mount new media for shutdown. Re-probe and verify its device
        // number before attempting the normal (flushing) unmount.
        let (_, mount) = ensure_verified_usb_mount(probe, mounter, false, false)?;
        mounter.unmount_data_partition(mount.mountpoint())?;
    }
    if reboot {
        rebooter.trigger_reboot()
    } else {
        rebooter.trigger_poweroff()
    }
}

/// Read the verified USB's telemetry opt-in/out preference and pending dedup queue (`P17`).
pub fn load_telemetry_usb_state(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
) -> Result<TelemetryUsbState, VelruError> {
    with_ephemeral_ro_mount(probe, mounter, |session, mount| {
        let enabled = match store.file_exists(session, mount, TELEMETRY_PREF_REL)? {
            true => store
                .read_bounded_file(session, mount, TELEMETRY_PREF_REL, 4096)
                .ok()
                .and_then(|b| serde_json::from_slice::<TelemetryPreference>(&b).ok())
                .filter(|p| p.schema_version == 1)
                .is_some_and(|p| p.enabled),
            false => false,
        };
        if !enabled {
            return Ok(TelemetryUsbState {
                enabled: false,
                queue: TelemetryQueue::default(),
            });
        }
        let queue = match store.file_exists(session, mount, TELEMETRY_QUEUE_REL)? {
            true => store
                .read_bounded_file(session, mount, TELEMETRY_QUEUE_REL, 128 * 1024)
                .ok()
                .and_then(|b| serde_json::from_slice::<TelemetryQueue>(&b).ok())
                .filter(|q| {
                    q.schema_version == 1
                        && q.pending.len() <= MAX_QUEUE_EVENTS
                        && q.sent_milestones.len() <= MAX_SENT_MILESTONES
                        && q.pending
                            .iter()
                            .all(|item| validate_telemetry_event_v2(&item.event).is_ok())
                })
                .unwrap_or_default(),
            false => TelemetryQueue::default(),
        };
        Ok(TelemetryUsbState { enabled, queue })
    })
}

/// Only the verified boot USB may hold a persistent reporting preference.
/// Never resurrect a previous queue when consent is granted again.
pub fn set_telemetry_preference(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    enabled: bool,
) -> Result<(), VelruError> {
    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    let pref = TelemetryPreference {
        schema_version: 1,
        enabled,
        updated_at_unix: now_unix_secs(),
    };
    let bytes = serde_json::to_vec(&pref)
        .map_err(|_| VelruError::new(ErrorCode::Io, "Cannot encode reporting preference"))?;
    let clear = || -> Result<(), VelruError> {
        if store.file_exists(&session, &mount, TELEMETRY_QUEUE_REL)? {
            store.delete_managed_file(&session, &mount, TELEMETRY_QUEUE_REL)?;
        }
        Ok(())
    };
    if enabled {
        clear()?;
    }
    store.write_atomic_fsync(&session, &mount, TELEMETRY_PREF_REL, &bytes)?;
    if !enabled {
        clear()?;
    }
    Ok(())
}

/// Atomically persist the bounded telemetry queue onto the verified USB only when enabled (`P17`).
pub fn save_telemetry_usb_queue(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    mut queue: TelemetryQueue,
) -> Result<(), VelruError> {
    if queue.schema_version != 1 {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Invalid telemetry queue schema_version",
        ));
    }
    if queue.pending.len() > MAX_QUEUE_EVENTS || queue.sent_milestones.len() > MAX_SENT_MILESTONES {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Telemetry queue exceeds bounded capacity",
        ));
    }
    for item in &queue.pending {
        validate_telemetry_event_v2(&item.event)?;
    }

    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    let enabled = store.file_exists(&session, &mount, TELEMETRY_PREF_REL)?
        && store
            .read_bounded_file(&session, &mount, TELEMETRY_PREF_REL, 4096)
            .ok()
            .and_then(|b| serde_json::from_slice::<TelemetryPreference>(&b).ok())
            .filter(|p| p.schema_version == 1)
            .is_some_and(|p| p.enabled);
    if !enabled {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Telemetry storage refused because user opted out on this USB",
        ));
    }
    queue.schema_version = 1;
    let raw = serde_json::to_vec_pretty(&queue)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Telemetry encode failed: {e}")))?;
    if raw.len() > 128 * 1024 {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Serialized telemetry queue exceeds 128 KiB cap",
        ));
    }
    store.write_atomic_fsync(&session, &mount, TELEMETRY_QUEUE_REL, &raw)
}

fn read_queue_on_mount(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
) -> Result<DownloadQueue, VelruError> {
    if !store.file_exists(session, mount, DOWNLOAD_QUEUE_REL)? {
        return Ok(DownloadQueue::default());
    }
    let raw = store.read_bounded_file(session, mount, DOWNLOAD_QUEUE_REL, 64 * 1024)?;
    let queue: DownloadQueue = serde_json::from_slice(&raw).map_err(|e| {
        VelruError::new(
            ErrorCode::Io,
            format!("Corrupt download queue state {DOWNLOAD_QUEUE_REL}: {e}"),
        )
    })?;
    if queue.schema_version != 1 {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Unsupported download queue schema_version",
        ));
    }
    Ok(queue)
}

fn save_queue_on_mount(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    queue: &DownloadQueue,
) -> Result<(), VelruError> {
    let bytes = serde_json::to_vec_pretty(queue)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Encode queue failed: {e}")))?;
    if bytes.len() > 64 * 1024 {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Download queue exceeds 64 KiB cap",
        ));
    }
    store.write_atomic_fsync(session, mount, DOWNLOAD_QUEUE_REL, &bytes)
}

/// Inspect the persisted sequential download queue (`state/queue.json`), reconciling any
/// interrupted `Active` item back to `Pending` when queried outside an active transfer (`#33`).
pub fn load_download_queue(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
) -> Result<DownloadQueue, VelruError> {
    with_ephemeral_ro_mount(probe, mounter, |session, mount| {
        let mut q = read_queue_on_mount(store, session, mount)?;
        let jobs: Vec<JobRecord> = read_json_dir_entries(store, session, mount, "state/jobs")?;
        for item in &mut q.items {
            if item.status == QueueItemStatus::Active {
                item.status = QueueItemStatus::Pending;
            }
            if let Some(jid) = &item.job_id {
                if let Some(job) = jobs.iter().find(|j| j.job_id == *jid) {
                    item.durable_offset = job.durable_offset;
                }
            }
        }
        Ok(q)
    })
}

/// Append a curated catalogue release to the persistent sequential USB download queue after
/// validating duplicate guards and cumulative USB storage capacity (`#33`).
pub fn enqueue_download_item(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    verifier: &dyn SignatureVerifierPort,
    store: &dyn DurableUsbStore,
    release_id: &str,
) -> Result<DownloadQueue, VelruError> {
    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    let release = trusted_releases(store, &session, &mount, verifier, None)?
        .into_iter()
        .find(|r| r.release_id == release_id)
        .ok_or_else(|| VelruError::new(ErrorCode::PolicyRejected, "Unknown curated release"))?;

    let mut queue = read_queue_on_mount(store, &session, &mount)?;
    if queue.items.len() >= MAX_DOWNLOAD_QUEUE_ITEMS {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Download queue is full (max {MAX_DOWNLOAD_QUEUE_ITEMS} items)"),
        ));
    }
    if queue.items.iter().any(|it| {
        it.release_id == release_id
            && matches!(
                it.status,
                QueueItemStatus::Pending
                    | QueueItemStatus::Active
                    | QueueItemStatus::Paused
                    | QueueItemStatus::Failed
            )
    }) {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("{} is already queued", release.display_name),
        ));
    }

    let existing_receipts: Vec<ImageReceipt> =
        read_json_dir_entries(store, &session, &mount, "state/receipts")?;
    if existing_receipts.iter().any(|r| r.release_id == release_id) {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!(
                "{} is already verified in your USB library",
                release.display_name
            ),
        ));
    }

    // Account for cumulative queued remaining bytes + newly added release + USB reserve.
    let jobs: Vec<JobRecord> = read_json_dir_entries(store, &session, &mount, "state/jobs")?;
    for it in &mut queue.items {
        if let Some(jid) = &it.job_id {
            if let Some(j) = jobs.iter().find(|j| j.job_id == *jid) {
                it.durable_offset = j.durable_offset;
            }
        }
    }
    let prior_resumable = jobs
        .iter()
        .filter(|j| {
            j.release_id == release_id && matches!(j.state, JobState::Paused | JobState::Failed)
        })
        .max_by_key(|j| (j.durable_offset, j.updated_at_unix));
    let start_offset = prior_resumable.map_or(0, |j| j.durable_offset);
    let item_size = release.image.size_bytes;
    let new_remaining = item_size
        .unwrap_or(0)
        .saturating_sub(start_offset.min(item_size.unwrap_or(0)));
    let total_needed = queue
        .remaining_bytes()
        .saturating_add(new_remaining)
        .saturating_add(DEFAULT_USB_RESERVE_BYTES);
    let free = mounter.free_bytes(mount.mountpoint())?;
    if free < total_needed {
        return Err(VelruError::new(
            ErrorCode::StorageFull,
            format!(
                "Insufficient USB free space for queue: need {} GiB, have {:.2} GiB",
                total_needed / (1024 * 1024 * 1024),
                (free as f64) / (1024.0 * 1024.0 * 1024.0)
            ),
        ));
    }

    let now = now_unix_secs();
    let seq = queue.items.len() + 1;
    let mut item_id = format!("q-{}-{now}-{seq}", release.release_id);
    while queue.items.iter().any(|it| it.item_id == item_id) {
        item_id.push('x');
    }
    queue.items.push(QueuedDownloadItem {
        item_id,
        release_id: release.release_id,
        display_name: release.display_name,
        expected_size: item_size,
        durable_offset: start_offset,
        job_id: prior_resumable.map(|j| j.job_id.clone()),
        status: QueueItemStatus::Pending,
        error_message: None,
        added_at_unix: now,
    });
    save_queue_on_mount(store, &session, &mount, &queue)?;
    Ok(queue)
}

/// Reorder a queued item earlier (`move_up = true`) or later (`move_up = false`) cleanly (`#33`).
pub fn reorder_download_item(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    item_id: &str,
    move_up: bool,
) -> Result<DownloadQueue, VelruError> {
    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    let mut queue = read_queue_on_mount(store, &session, &mount)?;
    let idx = queue
        .items
        .iter()
        .position(|it| it.item_id == item_id)
        .ok_or_else(|| VelruError::new(ErrorCode::PolicyRejected, "Queue item not found"))?;
    if queue.items[idx].status == QueueItemStatus::Active {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Cannot reorder an actively downloading queue item",
        ));
    }
    let target_idx = if move_up {
        let mut t = idx;
        while t > 0 {
            t -= 1;
            if queue.items[t].status != QueueItemStatus::Active {
                break;
            }
        }
        t
    } else {
        let mut t = idx;
        while t + 1 < queue.items.len() {
            t += 1;
            if queue.items[t].status != QueueItemStatus::Active {
                break;
            }
        }
        t
    };
    if target_idx != idx && queue.items[target_idx].status != QueueItemStatus::Active {
        queue.items.swap(idx, target_idx);
        save_queue_on_mount(store, &session, &mount, &queue)?;
    }
    Ok(queue)
}

/// Apply pause/resume/retry/skip/remove/discard mutations to the persistent download queue (`#33`).
pub fn mutate_download_queue(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    item_id: Option<&str>,
    action: QueueMutation,
) -> Result<DownloadQueue, VelruError> {
    mutate_queue_checked(probe, mounter, store, item_id, action, None)
}

pub(crate) fn mutate_queue_checked(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    item_id: Option<&str>,
    action: QueueMutation,
    expected_job_id: Option<&str>,
) -> Result<DownloadQueue, VelruError> {
    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    let mut queue = read_queue_on_mount(store, &session, &mount)?;
    match action {
        QueueMutation::PauseQueue => {
            if let Some(id) = expected_job_id {
                let mut active = queue
                    .items
                    .iter()
                    .filter(|it| it.status == QueueItemStatus::Active);
                if active.next().and_then(|it| it.job_id.as_deref()) != Some(id)
                    || active.next().is_some()
                {
                    return Err(VelruError::new(
                        ErrorCode::PolicyRejected,
                        "Active queue checkpoint does not match pause request",
                    ));
                }
            }
            queue.paused = true;
            queue.stop_reason = Some("Paused by user".to_string());
            for it in &mut queue.items {
                if it.status == QueueItemStatus::Active {
                    it.status = QueueItemStatus::Paused;
                }
            }
        }
        QueueMutation::ResumeQueue => {
            queue.paused = false;
            queue.stop_reason = None;
            for it in &mut queue.items {
                if it.status == QueueItemStatus::Paused {
                    it.status = QueueItemStatus::Pending;
                    it.error_message = None;
                }
            }
        }
        QueueMutation::RetryItem => {
            let id = item_id.ok_or_else(|| {
                VelruError::new(ErrorCode::PolicyRejected, "Queue action requires item_id")
            })?;
            let it = queue
                .items
                .iter_mut()
                .find(|it| it.item_id == id)
                .ok_or_else(|| {
                    VelruError::new(ErrorCode::PolicyRejected, "Queue item not found")
                })?;
            it.status = QueueItemStatus::Pending;
            it.error_message = None;
            queue.paused = false;
            queue.stop_reason = None;
        }
        QueueMutation::SkipItem => {
            let id = item_id.ok_or_else(|| {
                VelruError::new(ErrorCode::PolicyRejected, "Queue action requires item_id")
            })?;
            let it = queue
                .items
                .iter_mut()
                .find(|it| it.item_id == id)
                .ok_or_else(|| {
                    VelruError::new(ErrorCode::PolicyRejected, "Queue item not found")
                })?;
            it.status = QueueItemStatus::Skipped;
            queue.stop_reason = None;
        }
        QueueMutation::RemoveKeepPartial => {
            let id = item_id.ok_or_else(|| {
                VelruError::new(ErrorCode::PolicyRejected, "Queue action requires item_id")
            })?;
            queue.items.retain(|it| it.item_id != id);
        }
        QueueMutation::DiscardItem => {
            let id = item_id.ok_or_else(|| {
                VelruError::new(ErrorCode::PolicyRejected, "Queue action requires item_id")
            })?;
            let maybe_job = queue
                .items
                .iter()
                .find(|it| it.item_id == id)
                .and_then(|it| it.job_id.clone());
            queue.items.retain(|it| it.item_id != id);
            if let Some(jid) = maybe_job {
                let job_rel = format!("state/jobs/{jid}.json");
                if let Ok(job) = load_checkpoint(store, &session, &mount, &jid) {
                    if store.file_exists(&session, &mount, &job.staging_rel_path)? {
                        store.delete_managed_file(&session, &mount, &job.staging_rel_path)?;
                    }
                    if store.file_exists(&session, &mount, &job_rel)? {
                        store.delete_managed_file(&session, &mount, &job_rel)?;
                    }
                }
            }
        }
    }
    save_queue_on_mount(store, &session, &mount, &queue)?;
    Ok(queue)
}

fn allocate_unique_job_id(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    release_id: &str,
    created: u64,
) -> Result<String, VelruError> {
    let base = format!("{release_id}-{created}");
    if !store.file_exists(session, mount, &format!("state/jobs/{base}.json"))? {
        return Ok(base);
    }
    for seq in 1..=99u32 {
        let candidate = format!("{base}-{seq}");
        if !store.file_exists(session, mount, &format!("state/jobs/{candidate}.json"))? {
            return Ok(candidate);
        }
    }
    Err(VelruError::new(
        ErrorCode::PolicyRejected,
        "Job ID already exists",
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedTransferClaim {
    pub usb: crate::model::UsbIdentity,
    pub item_id: String,
    pub release_id: String,
    pub job_id: String,
    pub has_existing_checkpoint: bool,
}

/// Claim the next runnable queued download atomically, binding/persisting an exact `job_id`
/// before any network transfer starts (`#33`/`#34`).
pub fn claim_next_queued_download(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    observer: Option<&dyn TransferProgressObserver>,
) -> Result<Option<QueuedTransferClaim>, VelruError> {
    let (session, mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    let mut queue = read_queue_on_mount(store, &session, &mount)?;
    let Some(idx) = queue.next_runnable_index() else {
        return Ok(None);
    };
    let item_id = queue.items[idx].item_id.clone();
    let release_id = queue.items[idx].release_id.clone();
    let expected_size = queue.items[idx].expected_size;

    let (exact_job_id, has_existing_checkpoint) = match queue.items[idx].job_id.clone() {
        Some(bound_id) => {
            crate::ipc::validate_opaque_id(&bound_id, "job_id")?;
            let meta_rel = format!("state/jobs/{bound_id}.json");
            let exists = store.file_exists(&session, &mount, &meta_rel)?;
            if exists {
                (bound_id, true)
            } else if queue.items[idx].status == QueueItemStatus::Pending
                && queue.items[idx].durable_offset == 0
            {
                (bound_id, false)
            } else {
                let msg = format!(
                    "Bound checkpoint job '{bound_id}' is missing; discard and re-queue to start fresh."
                );
                queue.items[idx].status = QueueItemStatus::Failed;
                queue.items[idx].error_message = Some(msg.clone());
                queue.paused = true;
                queue.stop_reason = Some(msg.clone());
                save_queue_on_mount(store, &session, &mount, &queue)?;
                return Err(VelruError::new(ErrorCode::RecoveryRequired, msg));
            }
        }
        None => (
            allocate_unique_job_id(store, &session, &mount, &release_id, now_unix_secs())?,
            false,
        ),
    };

    queue.items[idx].job_id = Some(exact_job_id.clone());
    queue.items[idx].status = QueueItemStatus::Active;
    queue.items[idx].error_message = None;
    queue.stop_reason = None;
    save_queue_on_mount(store, &session, &mount, &queue)?;

    if let Some(obs) = observer {
        obs.update(TransferProgressSnapshot {
            job_id: Some(exact_job_id.clone()),
            attempt: 1,
            expected_total: expected_size,
            stage: TransferStage::Preflight,
            ..TransferProgressSnapshot::default()
        });
    }

    Ok(Some(QueuedTransferClaim {
        usb: session.identity().clone(),
        item_id,
        release_id,
        job_id: exact_job_id,
        has_existing_checkpoint,
    }))
}

/// Execute the streaming HTTP + verification transfer for a previously claimed queue item.
#[allow(clippy::too_many_arguments)]
pub fn execute_claimed_queued_download(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    http: &dyn HttpDownloadPort,
    verifier: &dyn SignatureVerifierPort,
    store: &dyn DurableUsbStore,
    claim: &QueuedTransferClaim,
    observer: Option<&dyn TransferProgressObserver>,
) -> Result<(JobRecord, ImageReceipt), VelruError> {
    let resume = claim
        .has_existing_checkpoint
        .then_some(claim.job_id.as_str());
    let prealloc = (!claim.has_existing_checkpoint).then_some(claim.job_id.as_str());
    transfer_embedded_release_internal(
        probe,
        mounter,
        http,
        verifier,
        store,
        &claim.release_id,
        resume,
        prealloc,
        observer,
    )
}

/// Reconcile exact `claim.job_id` result back into `/state/queue.json`, preserving user pause
/// state and surfacing any failed queue write (`#33`/`#34`).
pub fn finish_queued_job_step(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    store: &dyn DurableUsbStore,
    claim: &QueuedTransferClaim,
    res: Result<(JobRecord, ImageReceipt), VelruError>,
) -> Result<(DownloadQueue, JobRecord, ImageReceipt), VelruError> {
    let (fresh_session, fresh_mount) = ensure_verified_usb_mount(probe, mounter, true, true)?;
    if fresh_session.identity() != &claim.usb {
        return Err(VelruError::new(
            ErrorCode::UsbRemoved,
            "USB identity changed during queue transfer",
        ));
    }
    let mut latest = read_queue_on_mount(store, &fresh_session, &fresh_mount)?;
    let cur_idx = latest.items.iter().position(|it| {
        it.item_id == claim.item_id
            && it.release_id == claim.release_id
            && it.job_id.as_deref() == Some(claim.job_id.as_str())
    });
    if cur_idx.is_none() {
        return Err(VelruError::new(
            ErrorCode::RecoveryRequired,
            "Queue claim changed during transfer",
        ));
    }
    if let Ok((job, receipt)) = &res {
        if job.job_id != claim.job_id
            || job.release_id != claim.release_id
            || !matches_ready_receipt(job, receipt)
        {
            return Err(VelruError::new(
                ErrorCode::RecoveryRequired,
                "Completion does not match queue claim",
            ));
        }
    }

    match res {
        Ok((job, receipt)) => {
            if let Some(i) = cur_idx {
                latest.items[i].status = QueueItemStatus::Completed;
                latest.items[i].job_id = Some(job.job_id.clone());
                latest.items[i].durable_offset = job.durable_offset;
                latest.items[i].error_message = None;
            }
            save_queue_on_mount(store, &fresh_session, &fresh_mount, &latest)?;
            Ok((latest, job, receipt))
        }
        Err(err) => {
            let jobs: Vec<JobRecord> =
                read_json_dir_entries(store, &fresh_session, &fresh_mount, "state/jobs")
                    .unwrap_or_default();
            // Look up ONLY the exact bound job_id — never fall back to a sibling job for the same release.
            let matching_job = jobs
                .iter()
                .find(|j| j.job_id == claim.job_id && j.release_id == claim.release_id);
            if let Some(i) = cur_idx {
                latest.items[i].status = if err.code == ErrorCode::CommitInterrupted {
                    QueueItemStatus::Paused
                } else {
                    QueueItemStatus::Failed
                };
                latest.items[i].job_id = Some(claim.job_id.clone());
                if let Some(mj) = matching_job {
                    latest.items[i].durable_offset = mj.durable_offset;
                }
                latest.items[i].error_message = Some(err.message.clone());
            }
            latest.paused = true;
            latest.stop_reason = Some(err.message.clone());
            if let Err(save_err) = save_queue_on_mount(store, &fresh_session, &fresh_mount, &latest)
            {
                return Err(VelruError::new(
                    ErrorCode::Io,
                    format!(
                        "{}; failed persisting queue state on USB: {}",
                        err.message, save_err.message
                    ),
                ));
            }
            Err(err)
        }
    }
}

/// Execute the next runnable item in the persisted sequential download queue (`#33`).
///
/// Only one item executes at a time. On error or user pause/cancel, the queue records the
/// checkpoint job ID + failure reason and pauses advancement cleanly.
#[allow(clippy::type_complexity)]
pub fn run_next_queued_download_with_observer(
    probe: &dyn DeviceProbe,
    mounter: &dyn UsbMountPort,
    http: &dyn HttpDownloadPort,
    verifier: &dyn SignatureVerifierPort,
    store: &dyn DurableUsbStore,
    observer: Option<&dyn TransferProgressObserver>,
) -> Result<Option<(DownloadQueue, JobRecord, ImageReceipt)>, VelruError> {
    let Some(claim) = claim_next_queued_download(probe, mounter, store, observer)? else {
        return Ok(None);
    };
    let res =
        execute_claimed_queued_download(probe, mounter, http, verifier, store, &claim, observer);
    finish_queued_job_step(probe, mounter, store, &claim, res).map(Some)
}
