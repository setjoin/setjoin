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
//! This crate adds no code to that contract — it exists to execute it.
//! Edit the native contract and its tests in `../../native-shared/native_impl.rs` only.

use napi_derive::napi;

include!("../../native-shared/native_impl.rs");

// The executed boundary-delegation lane. A child module so the
// tests can construct the shared file's private Task structs; compiled only
// here, never by `desktop-native`, so its test target keeps its existing link
// behavior.
#[cfg(test)]
mod host_lane_tests;
