//! Security and safety policies for Velru: internal disk guard, USB provenance, path guard, and log redaction.

pub mod diagnostics;
pub mod path_guard;
pub mod safety;
pub mod usb_identity;

pub use diagnostics::{build_doctor_report, redact_cmdline, redact_serial};
pub use path_guard::{
    check_case_collision, resolve_under_verified_root, validate_managed_rel_path,
    EXPECTED_DATA_MOUNTPOINT,
};
pub use safety::evaluate_internal_safety;
pub use usb_identity::{identify_boot_usb, revalidate_usb_session};
