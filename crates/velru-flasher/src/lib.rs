//! One-click cross-platform Velru USB provisioner (`P8-02`).

slint::include_modules!();

#[forbid(unsafe_code)]
pub mod engine;
#[forbid(unsafe_code)]
pub mod platform;
