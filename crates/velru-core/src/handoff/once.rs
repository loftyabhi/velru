//! The launcher stays the default until the last atomic ticket replacement.
//! The Ventoy extension consumes a dedicated GRUB environment block before boot.
use super::*;
use sha2::{Digest, Sha256};

const MENU: &str = "ventoy/ventoy_grub.cfg";
const TICKET: &str = "ventoy/velru-once.env";
const OWNER: &[u8] = b"# Velru boot-once v1\n";
const TEMPLATE: &str = include_str!("once.cfg");

fn invalid(message: &str) -> VelruError {
    VelruError::new(ErrorCode::BootConfigInvalid, message)
}

fn volume(session: &VerifiedUsbSession) -> Result<String, VelruError> {
    let id = session.identity().fs_uuid.as_deref().unwrap_or_default();
    if id.len() != 9
        || !id.bytes().enumerate().all(|(i, c)| {
            if i == 4 {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
    {
        return Err(invalid(
            "One-time startup requires a verified exFAT volume ID",
        ));
    }
    Ok(id.to_ascii_uppercase())
}

pub(super) fn check(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    name: &str,
) -> Result<(), VelruError> {
    volume(session)?;
    if !name.ends_with(".iso")
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(invalid(
            "Unsupported installer filename for one-time startup",
        ));
    }
    if store.file_exists(session, mount, MENU)? {
        if !store
            .read_bounded_file(session, mount, MENU, 16384)?
            .starts_with(OWNER)
        {
            return Err(invalid(
                "A custom Ventoy F6 menu already exists. Use manual boot to preserve it.",
            ));
        }
    } else if store.file_exists(session, mount, TICKET)? {
        return Err(invalid("An unowned Ventoy environment file already exists"));
    }
    if store.file_exists(session, mount, VENTOY_CONFIG_REL_PATH)? {
        let cfg = parse_and_validate_ventoy_json(&store.read_bounded_file(
            session,
            mount,
            VENTOY_CONFIG_REL_PATH,
            65536,
        )?)?;
        if cfg.keys().any(|key| {
            key.starts_with("control_")
                || key.starts_with("custom_boot")
                || key.starts_with("password")
        }) {
            return Err(invalid(
                "Use manual boot with custom Ventoy controls, passwords or boot rules",
            ));
        }
    }
    Ok(())
}

pub(super) fn arm(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    plan: &BootPlan,
    mut config: Map<String, Value>,
) -> Result<(), VelruError> {
    let image = format!("/bootable/images/{}", plan.generated_name);
    if image != plan.menu_entry_path
        || !store.file_exists(session, mount, "bootable/velru-launcher.iso")?
    {
        return Err(invalid("Invalid one-time image or missing Velru launcher"));
    }
    let uuid = volume(session)?;
    let token = format!(
        "{:x}",
        Sha256::digest(format!(
            "{}|{}|{}|{}|{}",
            uuid, plan.plan_id, image, plan.actual_sha256, plan.size_bytes
        ))
    );
    let menu = TEMPLATE
        .replace("@TOKEN@", &token)
        .replace("@UUID@", &uuid)
        .replace("@IMAGE@", &image)
        .replace("@SIZE@", &plan.size_bytes.to_string());
    let mut ticket = format!("# GRUB Environment Block\nvelru_pending={token}\n").into_bytes();
    ticket.resize(1024, b'#');
    // Only the extension menu is persistent. An exhausted, missing or invalid
    // ticket always routes the first entry to the protected launcher.
    config.insert(
        "control".into(),
        serde_json::json!([
            {"VTOY_DEFAULT_SEARCH_ROOT":"/bootable"},
            {"VTOY_DEFAULT_IMAGE":"F6>0"},
            {"VTOY_MENU_TIMEOUT":"1"},
            {"VTOY_SECONDARY_BOOT_MENU":"0"},
            {"VTOY_SECURE_BOOT_POLICY":"1"},
            {"VTOY_WIN11_BYPASS_CHECK":"0"},
            {"VTOY_WIN11_BYPASS_NRO":"0"}
        ]),
    );
    let raw = serde_json::to_vec_pretty(&config)
        .map_err(|_| invalid("Cannot serialize one-time configuration"))?;
    parse_and_validate_ventoy_json(&raw)?;
    // Invalidate the old ticket before replacing a previous managed menu.
    disarm(store, session, mount)?;
    store.write_atomic_fsync(session, mount, MENU, menu.as_bytes())?;
    store.write_atomic_fsync(session, mount, VENTOY_CONFIG_REL_PATH, &raw)?;
    if store.read_bounded_file(session, mount, MENU, 16384)? != menu.as_bytes()
        || store.read_bounded_file(session, mount, VENTOY_CONFIG_REL_PATH, 65536)? != raw
    {
        return Err(invalid("One-time menu or configuration failed readback"));
    }
    if let Err(e) = store.write_atomic_fsync(session, mount, TICKET, &ticket) {
        disarm(store, session, mount)?;
        return Err(e);
    }
    Ok(())
}

pub(crate) fn disarm(
    store: &dyn DurableUsbStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
) -> Result<(), VelruError> {
    if store.file_exists(session, mount, TICKET)? {
        let mut spent = b"# GRUB Environment Block\nvelru_pending=spent\n".to_vec();
        spent.resize(1024, b'#');
        store.write_atomic_fsync(session, mount, TICKET, &spent)?;
    }
    Ok(())
}
