//! Security and safety policies for Velru: internal disk guard, USB provenance, path guard, URL policy, and log redaction.

pub mod diagnostics;
pub mod path_guard;
pub mod safety;
pub mod url_policy;
pub mod usb_identity;

pub use diagnostics::{build_doctor_report, redact_cmdline, redact_serial};
pub use path_guard::{
    check_case_collision, resolve_readable_under_verified_root, resolve_under_verified_root,
    validate_local_import_rel_path, validate_managed_rel_path, validate_readable_managed_rel_path,
    EXPECTED_DATA_MOUNTPOINT,
};
pub use safety::evaluate_internal_safety;
pub use url_policy::{
    origin_key, redact_url_for_log, validate_redirect_url, validate_resolved_ips, validate_url,
    validate_wifi_ssid, UrlPolicy, DEFAULT_USB_RESERVE_BYTES, MAX_CUSTOM_IMAGE_BYTES,
    MAX_HTTP_REDIRECTS,
};
pub use usb_identity::{identify_boot_usb, revalidate_usb_session};
