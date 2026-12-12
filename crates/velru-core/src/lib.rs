//! Core domain models, safety/identity policies, and OS effect ports for Velru.
//!
//! `velru-core` contains no Linux commands, no direct filesystem mutations, and no GUI logic.
//! Security-critical capabilities such as [`model::VerifiedUsbSession`] and
//! [`model::VerifiedMount`] have non-public constructors and cannot be deserialized from
//! external input.

#![forbid(unsafe_code)]

pub mod app;
pub mod error;
pub mod model;
pub mod policy;
pub mod ports;
