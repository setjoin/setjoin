//! Host-runnable test lane for the shared native shim implementation.
//!
//! `native_impl.rs` is the implementation `desktop-native` (napi-rs / Electron)
//! `include!`s.
//!
//! This crate `include!`s the SAME shared source and resolves `napi` /
//! `#[napi]` to the host-linkable desktop runtime (identical to
//! `desktop-native`'s choice), so
//!
//! ```text
//! cargo test --offline -p native-shared
//! ```
//!
//! executes the shared security surface's unit tests on the host with no
//! Electron build.
//!
//! Deliberately NOT a dependency of `desktop-native`: napi `#[napi]` registration
//! must live in the final cdylib, so it keeps its direct `include!`.
//! The host-side [`sync_fence`] guard is independent of the N-API exports in
//! `../../native-shared/native_impl.rs`.

#![forbid(unsafe_code)]

use napi_derive::napi;

pub mod sync_fence;

include!("../../native-shared/native_impl.rs");

// The executed boundary-delegation lane. A child module so the
// tests can construct the shared file's private Task structs; compiled only
// here, never by `desktop-native`, so its test target keeps its existing link
// behavior.
#[cfg(test)]
mod host_lane_tests;
