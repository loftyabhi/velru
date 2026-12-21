//! Native Slint GUI library for Velru (`P7-02`, ADR-016).
//!
//! Unprivileged desktop/live-session frontend connecting to `velru-core` domain logic
//! and `velru-linux` system inspection / `velrud` helper IPC.

slint::include_modules!();

#[forbid(unsafe_code)]
pub mod backend;
#[forbid(unsafe_code)]
pub mod clock;
#[forbid(unsafe_code)]
pub mod controller;
#[forbid(unsafe_code)]
mod health;
#[forbid(unsafe_code)]
mod reports;

pub use backend::{LiveBackend, SystemSnapshot, VelruBackend};
pub use controller::AppController;
