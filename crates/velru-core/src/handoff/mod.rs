//! Ventoy configuration adapter (`P4-01`), guided boot plan (`P4-02`), and safe reboot hand-off (`§9`).

pub(crate) mod once;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::catalogue::{embedded_fixture_catalogue, CompatibilitySupport};
use crate::error::{ErrorCode, VelruError};
use crate::library::verify_library_image;
use crate::model::{FirmwareMode, SecureBootState, VerifiedMount, VerifiedUsbSession};
use crate::policy::path_guard::validate_managed_rel_path;
use crate::ports::DurableUsbStore;
use crate::verification::{receipt_secure_boot_support, TrustTier};

/// Baseline search root for Ventoy ISO discovery (§4.1 / §9.1).
pub const VELRU_SEARCH_ROOT: &str = "/bootable";
/// Immutable launcher path preserved in baseline configuration (§9.1).
pub const VELRU_LAUNCHER_ISO_MENU_PATH: &str = "/bootable/velru-launcher.iso";
/// Backup path for last known-good Ventoy config (§8.1).
pub const VENTOY_BACKUP_REL_PATH: &str = "state/recovery/ventoy.last-good.json";
/// Live Ventoy config path on data partition.
pub const VENTOY_CONFIG_REL_PATH: &str = "ventoy/ventoy.json";

/// Hand-off boot strategy (§9.2 / §9.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootPlanMode {
    /// Baseline safe flow: preserves launcher as Ventoy default; user selects target ISO manually.
    ManualGuided,
    /// Consume a ticket before opening the selected installer.
    BootOnce,
    /// P4-05 experiment only: sets `VTOY_DEFAULT_IMAGE` persistently (requires explicit consent and cleanup tracking).
    ExperimentalPersistentDefault,
}

/// Lifecycle state of a persisted [`BootPlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootPlanState {
    Ready,
    Executed,
    Cancelled,
}

/// Persisted installer hand-off plan stored under `/state/boot-plans/<plan_id>.json` (§9.2, §10.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootPlan {
    pub schema_version: u32,
    pub plan_id: String,
    pub image_id: String,
    pub release_id: String,
    pub generated_name: String,
    pub menu_entry_path: String,
    pub actual_sha256: String,
    pub size_bytes: u64,
    pub trust_tier: TrustTier,
    pub firmware: FirmwareMode,
    pub secure_boot: SecureBootState,
    pub usb_disk_kname: String,
    pub usb_part_uuid: Option<String>,
    pub mode: BootPlanMode,
    pub state: BootPlanState,
    pub created_at_unix: u64,
    pub instructions: Vec<String>,
}

/// Result of syncing `/ventoy/ventoy.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VentoySyncReport {
    pub backup_written: bool,
    pub config_written: bool,
    pub default_image: String,
    pub search_root: String,
    pub secure_boot_policy: String,
}

/// Parse `/ventoy/ventoy.json` and reject unsafe security overrides (`P4-01`, §9.1).
pub fn parse_and_validate_ventoy_json(raw: &[u8]) -> Result<Map<String, Value>, VelruError> {
    if raw.len() > 64 * 1024 {
        return Err(VelruError::new(
            ErrorCode::BootConfigInvalid,
            "ventoy.json exceeds 64 KiB bound",
        ));
    }
    let val: Value = serde_json::from_slice(raw).map_err(|e| {
        VelruError::new(
            ErrorCode::BootConfigInvalid,
            format!("Invalid ventoy.json JSON: {e}"),
        )
    })?;
    let obj = val.as_object().ok_or_else(|| {
        VelruError::new(
            ErrorCode::BootConfigInvalid,
            "ventoy.json root must be a JSON object",
        )
    })?;

    if let Some(control) = obj.get("control") {
        let arr = control.as_array().ok_or_else(|| {
            VelruError::new(
                ErrorCode::BootConfigInvalid,
                "ventoy.json `control` must be an array",
            )
        })?;
        for item in arr {
            let map = item.as_object().ok_or_else(|| {
                VelruError::new(
                    ErrorCode::BootConfigInvalid,
                    "ventoy.json `control` entries must be objects",
                )
            })?;
            for (k, v) in map {
                let s = v.as_str().ok_or_else(|| {
                    VelruError::new(
                        ErrorCode::BootConfigInvalid,
                        format!("ventoy.json control key {k:?} must have string value"),
                    )
                })?;
                if k == "VTOY_SECURE_BOOT_POLICY" && s != "1" {
                    return Err(VelruError::new(
                        ErrorCode::BootConfigInvalid,
                        format!("Unsafe VTOY_SECURE_BOOT_POLICY={s:?}; strict '1' required"),
                    ));
                }
                if matches!(
                    k.as_str(),
                    "VTOY_WIN11_BYPASS_CHECK" | "VTOY_WIN11_BYPASS_NRO"
                ) && s != "0"
                {
                    return Err(VelruError::new(
                        ErrorCode::BootConfigInvalid,
                        format!("Unsafe bypass {k}={s:?} is forbidden"),
                    ));
                }
                if k == "VTOY_DEFAULT_SEARCH_ROOT" && s != VELRU_SEARCH_ROOT {
                    return Err(VelruError::new(
                        ErrorCode::BootConfigInvalid,
                        format!(
                            "Unsupported VTOY_DEFAULT_SEARCH_ROOT={s:?}; expected {VELRU_SEARCH_ROOT:?}"
                        ),
                    ));
                }
            }
        }
    }

    Ok(obj.clone())
}

/// Build a hardened `ventoy.json` preserving unrelated top-level user sections (`theme`, etc.)
/// while enforcing strict security controls and keeping the launcher protected (§9.1).
pub fn build_managed_ventoy_config(
    existing: Option<&Map<String, Value>>,
    default_image_override: Option<&str>,
    menu_timeout_secs: Option<u32>,
) -> Result<Vec<u8>, VelruError> {
    let mut root = existing.cloned().unwrap_or_default();

    let default_image = match default_image_override {
        Some(path) => {
            if !path.starts_with("/bootable/") || path.contains("..") || !path.ends_with(".iso") {
                return Err(VelruError::new(
                    ErrorCode::BootConfigInvalid,
                    format!("Invalid VTOY_DEFAULT_IMAGE {path:?}"),
                ));
            }
            path.to_string()
        }
        None => VELRU_LAUNCHER_ISO_MENU_PATH.to_string(),
    };

    let timeout = menu_timeout_secs.unwrap_or(5).to_string();
    let control_entries = vec![
        serde_json::json!({ "VTOY_DEFAULT_SEARCH_ROOT": VELRU_SEARCH_ROOT }),
        serde_json::json!({ "VTOY_DEFAULT_IMAGE": default_image }),
        serde_json::json!({ "VTOY_MENU_TIMEOUT": timeout }),
        serde_json::json!({ "VTOY_SECONDARY_BOOT_MENU": "1" }),
        serde_json::json!({ "VTOY_SECONDARY_TIMEOUT": "1" }),
        serde_json::json!({ "VTOY_SECURE_BOOT_POLICY": "1" }),
        serde_json::json!({ "VTOY_WIN11_BYPASS_CHECK": "0" }),
        serde_json::json!({ "VTOY_WIN11_BYPASS_NRO": "0" }),
    ];
    root.insert("control".to_string(), Value::Array(control_entries));

    serde_json::to_vec_pretty(&Value::Object(root))
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Serialize ventoy.json failed: {e}")))
}

/// Inspect, validate, optionally back up, and update `/ventoy/ventoy.json` cleanly (`P4-01`).
pub fn sync_ventoy_config(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    mode: BootPlanMode,
    default_iso_menu_path: Option<&str>,
) -> Result<VentoySyncReport, VelruError> {
    // Baseline launcher ISO must always exist before updating Ventoy boot configuration (§8.1).
    if !store.file_exists(session, mount, "bootable/velru-launcher.iso")? {
        return Err(VelruError::new(
            ErrorCode::RecoveryRequired,
            "Cannot update Ventoy config: baseline bootable/velru-launcher.iso is missing",
        ));
    }

    let mut existing_map = if store.file_exists(session, mount, VENTOY_CONFIG_REL_PATH)? {
        let raw = store.read_bounded_file(session, mount, VENTOY_CONFIG_REL_PATH, 64 * 1024)?;
        let parsed = parse_and_validate_ventoy_json(&raw)?;
        // Save known-good baseline backup once if absent (§8.1).
        let backup_written = if !store.file_exists(session, mount, VENTOY_BACKUP_REL_PATH)? {
            store.write_atomic_fsync(session, mount, VENTOY_BACKUP_REL_PATH, &raw)?;
            true
        } else {
            false
        };
        (Some(parsed), backup_written)
    } else {
        (None, false)
    };

    let target_default = match mode {
        BootPlanMode::ManualGuided | BootPlanMode::BootOnce => VELRU_LAUNCHER_ISO_MENU_PATH,
        BootPlanMode::ExperimentalPersistentDefault => default_iso_menu_path.ok_or_else(|| {
            VelruError::new(
                ErrorCode::BootConfigInvalid,
                "ExperimentalPersistentDefault requires target ISO menu path",
            )
        })?,
    };

    // Update aliases during explicit manual sync only. Never write on discovery
    // or change one-time ticket routing. A filename does not confer trust.
    if mode == BootPlanMode::ManualGuided {
        let files = store.list_managed_rel_paths(session, mount, "bootable/images")?;
        for rel in files.iter().take(128) {
            let path = format!("/{rel}");
            if validate_managed_rel_path(rel).is_err() {
                continue;
            }
            if let Some((name, digest)) = path
                .strip_prefix("/bootable/images/")
                .and_then(|s| s.strip_suffix(".iso"))
                .and_then(|s| s.rsplit_once('-'))
            {
                if !name.is_empty()
                    && name.len() <= 48
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    && digest.len() == 12
                    && digest.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    let map = existing_map.0.get_or_insert_with(Map::new);
                    if let Some(items) = map
                        .entry("menu_alias")
                        .or_insert_with(|| serde_json::json!([]))
                        .as_array_mut()
                    {
                        if items.len() < 128 && !items.iter().any(|e| e["image"] == path) {
                            let label = if name.starts_with("custom-") || name.starts_with("local-")
                            {
                                "Imported ISO".into()
                            } else {
                                name.replace(['-', '_'], " ")
                            };
                            items.push(
                            serde_json::json!({"image":path,"alias":format!("{label} [{digest}]")}),
                        );
                        }
                    }
                }
            }
        }
    }
    let rendered =
        build_managed_ventoy_config(existing_map.0.as_ref(), Some(target_default), None)?;
    // Validate our own output strictly before touching USB.
    let _ = parse_and_validate_ventoy_json(&rendered)?;
    store.write_atomic_fsync(session, mount, VENTOY_CONFIG_REL_PATH, &rendered)?;

    Ok(VentoySyncReport {
        backup_written: existing_map.1,
        config_written: true,
        default_image: target_default.to_string(),
        search_root: VELRU_SEARCH_ROOT.to_string(),
        secure_boot_policy: "1".to_string(),
    })
}

/// Restore `/ventoy/ventoy.json` from validated `/state/recovery/ventoy.last-good.json` (`P5-01`, §8.1 / §9.1).
pub fn restore_ventoy_backup(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
) -> Result<VentoySyncReport, VelruError> {
    if !store.file_exists(session, mount, "bootable/velru-launcher.iso")? {
        return Err(VelruError::new(
            ErrorCode::RecoveryRequired,
            "Cannot restore Ventoy config: baseline bootable/velru-launcher.iso is missing",
        ));
    }
    if !store.file_exists(session, mount, VENTOY_BACKUP_REL_PATH)? {
        return Err(VelruError::new(
            ErrorCode::RecoveryRequired,
            "No /state/recovery/ventoy.last-good.json backup exists on verified USB",
        ));
    }

    let raw_backup = store.read_bounded_file(session, mount, VENTOY_BACKUP_REL_PATH, 64 * 1024)?;
    let parsed_backup = parse_and_validate_ventoy_json(&raw_backup)?;
    let hardened = build_managed_ventoy_config(
        Some(&parsed_backup),
        Some(VELRU_LAUNCHER_ISO_MENU_PATH),
        None,
    )?;
    let _ = parse_and_validate_ventoy_json(&hardened)?;
    store.write_atomic_fsync(session, mount, VENTOY_CONFIG_REL_PATH, &hardened)?;

    Ok(VentoySyncReport {
        backup_written: false,
        config_written: true,
        default_image: VELRU_LAUNCHER_ISO_MENU_PATH.to_string(),
        search_root: VELRU_SEARCH_ROOT.to_string(),
        secure_boot_policy: "1".to_string(),
    })
}

/// Create and persist a verified guided [`BootPlan`] (`P4-02`, §9.2 / §9.4).
#[allow(clippy::too_many_arguments)]
pub fn create_boot_plan(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    image_id: &str,
    firmware: FirmwareMode,
    secure_boot: SecureBootState,
    mode: BootPlanMode,
    now_unix: u64,
) -> Result<BootPlan, VelruError> {
    // 1. Re-verify image integrity on disk before creating a boot plan (§9.2).
    let receipt = verify_library_image(store, session, mount, image_id)?;

    // 2. Enforce §9.4 Secure Boot & custom-image boot eligibility rules.
    if mode == BootPlanMode::ExperimentalPersistentDefault
        && receipt.trust_tier != TrustTier::PublisherVerified
    {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Experimental default selection is forbidden for unverified/custom images (§9.3)",
        ));
    }
    if firmware == FirmwareMode::Uefi && secure_boot == SecureBootState::Unknown {
        return Err(VelruError::new(
            ErrorCode::BootConfigInvalid,
            "UEFI Secure Boot state is Unknown; refusing managed hand-off (§9.4)",
        ));
    }
    if secure_boot == SecureBootState::Enabled {
        if receipt.trust_tier != TrustTier::PublisherVerified {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                "Refusing managed hand-off for image without publisher signature verification while Secure Boot is enabled (§9.4 / S-06)",
            ));
        }
        let sb_support = receipt_secure_boot_support(&receipt, &embedded_fixture_catalogue());
        if sb_support != CompatibilitySupport::Supported {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                format!(
                    "Refusing managed hand-off while Secure Boot is enabled: Secure Boot compatibility is {:?} (publisher verification is separate from Secure Boot compatibility)",
                    sb_support
                ),
            ));
        }
    }

    if mode == BootPlanMode::BootOnce {
        once::check(store, session, mount, &receipt.generated_name)?;
    }
    let menu_entry_path = format!("/bootable/images/{}", receipt.generated_name);
    sync_ventoy_config(store, session, mount, mode, Some(&menu_entry_path))?;

    let plan_id = format!("plan-{}-{now_unix}", receipt.image_id);
    let plan_rel = format!("state/boot-plans/{plan_id}.json");
    validate_managed_rel_path(&plan_rel)?;

    let mut instructions = vec![
        format!("1. Keep USB disk {} connected throughout installation.", session.identity().disk_kname),
        format!("2. Confirm firmware boots Ventoy (secure_boot={secure_boot:?}, firmware={firmware:?})."),
    ];
    match mode {
        BootPlanMode::BootOnce => instructions.push(format!(
            "3. {} will start once. The following USB boot returns to Velru.",
            receipt.generated_name
        )),
        BootPlanMode::ManualGuided => {
            instructions.push(format!(
                "3. In Ventoy menu, manually select `{}` using the arrow keys to stop the launcher countdown.",
                receipt.generated_name
            ));
        }
        BootPlanMode::ExperimentalPersistentDefault => {
            instructions.push(format!(
                "3. Experimental persistent default set to `{}`; press launcher entry or reset ventoy.json to exit installer loop.",
                menu_entry_path
            ));
        }
    }
    instructions.push(
        "4. Inside the official installer, carefully select the destination disk and remove USB only when instructed."
            .to_string(),
    );

    let plan = BootPlan {
        schema_version: 1,
        plan_id,
        image_id: receipt.image_id,
        release_id: receipt.release_id,
        generated_name: receipt.generated_name,
        menu_entry_path,
        actual_sha256: receipt.actual_sha256,
        size_bytes: receipt.size_bytes,
        trust_tier: receipt.trust_tier,
        firmware,
        secure_boot,
        usb_disk_kname: session.identity().disk_kname.clone(),
        usb_part_uuid: session.identity().part_uuid.clone(),
        mode,
        state: BootPlanState::Ready,
        created_at_unix: now_unix,
        instructions,
    };

    let bytes = serde_json::to_vec_pretty(&plan)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Serialize BootPlan failed: {e}")))?;
    store.write_atomic_fsync(session, mount, &plan_rel, &bytes)?;

    Ok(plan)
}

/// Validate a [`BootPlan`] against live USB identity, pending transactions, and on-disk SHA-256 right before reboot (`P4-02`, §9.2).
///
/// When `dry_run` is false, persists `BootPlanState::Executed` durably before control returns for OS unmount+reboot.
pub fn prepare_for_reboot(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    plan_id: &str,
    confirm: bool,
    dry_run: bool,
    current: (FirmwareMode, SecureBootState),
) -> Result<BootPlan, VelruError> {
    if !confirm {
        return Err(VelruError::new(
            ErrorCode::AcknowledgmentRequired,
            "Reboot hand-off requires explicit --confirm",
        ));
    }

    let plan_rel = format!("state/boot-plans/{plan_id}.json");
    validate_managed_rel_path(&plan_rel)?;
    let raw = store.read_bounded_file(session, mount, &plan_rel, 64 * 1024)?;
    let mut plan: BootPlan = serde_json::from_slice(&raw).map_err(|e| {
        VelruError::new(
            ErrorCode::BootConfigInvalid,
            format!("Corrupt BootPlan {plan_rel}: {e}"),
        )
    })?;

    if plan.plan_id != plan_id
        || (plan.firmware, plan.secure_boot) != current
        || (plan.firmware == FirmwareMode::Uefi && plan.secure_boot == SecureBootState::Unknown)
    {
        return Err(VelruError::new(
            ErrorCode::BootConfigInvalid,
            "Boot environment changed. Prepare a new plan.",
        ));
    }
    if plan.state != BootPlanState::Ready {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("BootPlan {plan_id} is not Ready (state={:?})", plan.state),
        ));
    }
    if plan.usb_part_uuid != session.identity().part_uuid {
        return Err(VelruError::new(
            ErrorCode::UsbIdentityAmbiguous,
            "BootPlan PARTUUID does not match the currently verified USB session (§10.2)",
        ));
    }

    // Refuse reboot while any publish transaction is still incomplete.
    let tx_files = store.list_managed_rel_paths(session, mount, "state/transactions")?;
    for tx_rel in tx_files {
        if !tx_rel.ends_with(".json") {
            continue;
        }
        let tx_raw = store.read_bounded_file(session, mount, &tx_rel, 64 * 1024)?;
        if let Ok(intent) = serde_json::from_slice::<crate::library::PublishIntent>(&tx_raw) {
            if intent.phase != crate::library::PublishPhase::Committed {
                return Err(VelruError::new(
                    ErrorCode::CommitInterrupted,
                    format!(
                        "Refusing reboot while transaction {} is incomplete",
                        intent.transaction_id
                    ),
                ));
            }
        }
    }

    // Re-read & rehash the target ISO immediately before reboot (§9.2).
    let receipt = verify_library_image(store, session, mount, &plan.image_id)?;
    if plan.secure_boot == SecureBootState::Enabled
        && receipt_secure_boot_support(&receipt, &embedded_fixture_catalogue())
            != CompatibilitySupport::Supported
    {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "No strict Secure Boot evidence for this image",
        ));
    }
    if receipt.image_id != plan.image_id
        || receipt.generated_name != plan.generated_name
        || receipt.trust_tier != plan.trust_tier
        || receipt.actual_sha256 != plan.actual_sha256
    {
        return Err(VelruError::new(
            ErrorCode::ImageHashMismatch,
            "BootPlan SHA-256 differs from current library receipt",
        ));
    }

    // Validate `/ventoy/ventoy.json` before rebooting.
    let cfg_raw = store.read_bounded_file(session, mount, VENTOY_CONFIG_REL_PATH, 64 * 1024)?;
    let config = parse_and_validate_ventoy_json(&cfg_raw)?;
    if plan.mode == BootPlanMode::BootOnce {
        once::check(store, session, mount, &receipt.generated_name)?;
        if plan.size_bytes != receipt.size_bytes
            || plan.menu_entry_path != format!("/bootable/images/{}", receipt.generated_name)
        {
            return Err(VelruError::new(
                ErrorCode::BootConfigInvalid,
                "Installer path or size changed",
            ));
        }
    }

    if !dry_run {
        plan.state = BootPlanState::Executed;
        let updated = serde_json::to_vec_pretty(&plan).map_err(|e| {
            VelruError::new(ErrorCode::Io, format!("Serialize BootPlan failed: {e}"))
        })?;
        store.write_atomic_fsync(session, mount, &plan_rel, &updated)?;
        if plan.mode == BootPlanMode::BootOnce {
            once::arm(store, session, mount, &plan, config)?;
        }
    }

    Ok(plan)
}
