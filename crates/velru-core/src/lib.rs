//! Core domain models, safety/identity policies, verification, downloads, and OS ports.
//!
//! `velru-core` contains no Linux commands, no direct filesystem mutations, and no GUI logic.
//! Security-critical capabilities such as [`model::VerifiedUsbSession`] and
//! [`model::VerifiedMount`] have non-public constructors and cannot be deserialized from
//! external input.

#![forbid(unsafe_code)]

pub mod app;
pub mod catalogue;
pub mod download;
pub mod error;
pub mod handoff;
pub mod ipc;
pub mod library;
pub mod model;
pub mod policy;
pub mod ports;
pub mod release;
pub mod telemetry;
pub mod verification;
