//! `setjoin-asrbot`: the Meet captions room-bot sidecar. Contract: [DOX.md](../DOX.md).
#![deny(unsafe_code)]

pub mod config;
pub mod consent_gate;
pub mod control;
mod control_input;
pub mod funasr;
pub mod livekit;
pub mod lk_proto;
pub mod log;
pub mod opus;
pub mod recap_migration_wiring;
pub mod registry;
pub mod serve;
pub mod session;
pub mod vad;
pub mod worker;
pub mod wsdial;
