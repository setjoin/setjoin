//! RP05 transaction lifecycle, ERP company scope and Stage B pool guards.
//! No database driver is linked here.
//!
//! This crate checks transitions, recovery obligations and supplied session and pool
//! observations. It cannot establish current entitlement, durable operation state, database role,
//! SQL ownership, a held lock, or actual connection cleanliness. The RP05 driver
//! must supply those facts from trusted reads while its transaction fences hold.
//! Client-provided keys and enum observations are never authorization evidence.
#![forbid(unsafe_code)]

pub mod erp_company_tx;
pub mod lifecycle;
pub mod pool_guard;

#[cfg(test)]
mod tests;
