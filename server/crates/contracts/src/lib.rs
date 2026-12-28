//! RP02 selected contracts. Facts are trusted-store projections, never bearer authority.
//! No SQL, credentials, I/O, issuer, runtime, or cross-domain transaction implementation.
#![forbid(unsafe_code)]

pub mod authority;
pub mod command;
pub mod content;
pub mod envelope;
pub mod erp_contracts;
pub mod error;
pub mod ids;
#[cfg(feature = "json")]
pub mod json;

pub mod recording;

pub mod csv;
pub mod han;
#[cfg(test)]
mod tests;

pub mod go_quote;
pub mod go_time;
pub mod rfc3339;

#[cfg(test)]
mod proptest_test;
