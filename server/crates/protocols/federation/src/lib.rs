//! Federation (s2s) peer protocol server and client.
pub mod db;
pub mod device_code_poll_cap_guard;
pub mod discover;
pub mod error;
pub mod flags;
pub mod log;
pub mod oauth_device_code_cap_guard;
pub mod oauth_dpop_proof_guard;
pub mod oauth_jar_request_guard;
pub mod oauth_pkce_downgrade_ban_guard;
pub mod oauth_refresh_rot_cap_guard;
pub mod oidc_backchannel_logout_guard;
pub mod oidc_discovery_pin_guard;
pub mod oidc_nonce_binding_guard;
pub mod oidc_nonce_replay_guard;
pub mod oidc_pkce_challenge_guard;
pub mod oidc_pkce_downgrade_guard;
pub mod receiver;
pub mod saml_assertion_window_guard;
pub mod saml_recipient_pin_guard;
pub mod saml_slo_logout_guard;
pub mod scim_webhook_hmac_guard;
pub mod sender;
pub mod service;
pub mod spam;
pub mod stream;
pub mod trust;
pub mod wire;

pub mod reap;

pub mod runtime;
pub mod saml_assertion_audi_pin_guard;
pub mod saml_authn_context_guard;
pub mod saml_slo_logout_pin_guard;
pub mod saml_xml_sig_wrap_guard;
pub mod ws_fed_realm_pin_guard;
