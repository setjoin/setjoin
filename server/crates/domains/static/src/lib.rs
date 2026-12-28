//! F20 Assist and F22 static/health/metrics/telemetry domain logic (#271).
//!
//! Pure documents and decisions live here; the HTTP framing, security headers
//! and routing live in the gateway adapter. The crate depends on no other
//! family crate (the executor is `setjoin-pg`'s). The Stage B asset guard
//! binds response policy to a checked file from an operator build.
#![forbid(unsafe_code)]

pub mod asset_guard;
pub mod assist;
pub mod downloads;
pub mod health;
pub mod metrics;
pub mod openapi;
pub mod pdfset_a11y_manifest;
pub mod sql;
pub mod telemetry;
pub mod website;
pub mod wellknown;
pub use sql::SQL_CONTRACTS;
