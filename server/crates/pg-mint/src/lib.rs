//! Witness for the pg principal constructors. Only authz may issue principals
//! in production. Cargo dependency visibility keeps this value out of callers
//! even when another workspace dependency enables the pg `mint` feature.
#![forbid(unsafe_code)]

pub mod erp_scope_mint;
pub mod fixture_isolation;

pub struct MintAuthority(());

pub const AUTHORITY: MintAuthority = MintAuthority(());
