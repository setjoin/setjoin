//! F21 login/session/token service; family boundaries are in DOX.md.
#![forbid(unsafe_code)]
use serde_json::{json, Value};
use setjoin_pg::{AuthDb, StatementFailure};

/// Public org policy (no user data); frozen Go's pwhash.LoadPasswordPolicy query.
pub async fn password_policy(exec: &AuthDb) -> Result<Value, StatementFailure> {
    let rows = exec.read_contract(&crate::sql::LIB_L8, &[]).await?;
    let bad = || StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid password policy row".into(),
    };
    let r = rows.first().ok_or_else(bad)?;
    let min_length: i32 = r.try_get(0).map_err(|_| bad())?;
    let require_uppercase: bool = r.try_get(1).map_err(|_| bad())?;
    let require_lowercase: bool = r.try_get(2).map_err(|_| bad())?;
    let require_digit: bool = r.try_get(3).map_err(|_| bad())?;
    let require_special: bool = r.try_get(4).map_err(|_| bad())?;
    Ok(
        json!({"minLength":min_length,"maxBytes":72,"requireUppercase":require_uppercase,"requireLowercase":require_lowercase,"requireDigit":require_digit,"requireSpecial":require_special}),
    )
}
pub mod auth_profile_qualification_guard;
pub mod magic_link_token_guard;
pub mod passkey_aaguid_allow_guard;
pub mod passkey_challenge_ttl_guard;
pub mod recovery_code_rotate_guard;
pub mod session_revoke_epoch_guard;
pub mod sql;
pub mod totp_seed_provision_guard;
pub mod webauthn_signcount_guard;

/// Static typed SQL contract catalog for `setjoin-identity` (#546d).
pub const SQL_CONTRACTS: &[setjoin_sql_catalog::SqlContract] = sql::CONTRACTS;

pub mod login;

pub mod backup_code_consume_guard;
pub mod bootstrap;
pub mod device_reg_attest_guard;
pub mod device_trust;
pub mod impersonation;
pub mod issuance;

pub mod drive_token;
pub mod exchange_auth_profile;
pub mod fido2_attestation_fmt_guard;
pub mod session;

pub mod password;
pub mod password_reset_token_guard;

pub mod push;
pub mod totp;
pub mod totp_replay_window_guard;

pub mod push_delivery;

pub mod recovery;
pub mod recovery_email_verify_guard;

pub mod webauthn;
pub mod webauthn_sign_count_guard;

pub mod oauth_pkce_binding_guard;
pub mod oidc;
pub mod possession;

pub mod rp;
pub use rp::oidc_revocation_guard;

pub mod saml;
pub mod saml_acs;
mod sso_cache;

pub mod identity_links;

pub mod self_service;

pub mod guest_invite;
pub mod mfa_fido_backup_floor_guard;
pub mod mfa_fido_uv_floor_guard;
pub mod mfa_otp_drift_cap_guard;
pub mod mfa_push_number_match_guard;
pub mod mfa_recovery_code_cap_guard;
pub mod mfa_sms_otp_disable_guard;
pub mod mfa_totp_drift_window_guard;
pub mod mfa_webauthn_uv_floor_guard;
pub mod passkey_resident_cap_guard;
pub mod passkey_uv_required_guard;
pub mod password_hibp_k_anon_guard;
pub mod password_spray_bucket_guard;
pub mod password_spray_subnet_guard;
pub mod totp_backup_code_entropy_guard;
pub mod totp_recovery_rotate_guard;
pub mod totp_skew_replay_burn_guard;
pub mod webauthn_sign_count_clone_guard;

#[cfg(test)]
mod proptest_test;
