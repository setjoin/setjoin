//! N-API bindings wrapping guard-core + offline-core for the Electron main
//! process (ADR-013's N-API in-process default). These wrappers make the
//! guard-core/offline-core calls in the canonical order, preserving the exact
//! vault-locked-vs-unlocked semantics (some paths return `null`/`false`, others
//! throw "vault locked").
//!
//! The exported implementation lives in `../../native-shared/native_impl.rs`,
//! `include!`d verbatim so the `native-shared` host test lane exercises the
//! exact same boundary-delegation contract.
//!
//! State (unlocked vault, offline engine) is process-global — the Electron main
//! process is one long-lived Node process, so `vaultIsUnlocked()` sees state a
//! prior `vaultOpen()` set.

use napi_derive::napi;

pub mod dpv_delete_guard;

/// Rust-only Office admission. No change to the exported bridge.
pub mod native_handoff;

include!("../../native-shared/native_impl.rs");
