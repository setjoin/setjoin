//! Synthetic TLS and bearer metadata for request hosts in the router tests.
use super::ExchangeAuth;
use setjoin_contracts::authority::AuthorityKey;
use setjoin_identity::exchange_auth_profile::{
    AuthMechanism, AuthProfile, ClientEvidence, ExchangeProtocol, LivePrincipal, Transport,
    VerifiedSession,
};

pub fn bearer(
    protocol: ExchangeProtocol,
    tenant_id: i64,
    current: AuthorityKey,
    session_id: &str,
) -> ExchangeAuth<'_> {
    ExchangeAuth {
        profile: AuthProfile {
            tenant_enabled: true,
            protocol_enabled: true,
            oauth2_bearer: Some(ClientEvidence::default()),
            ..AuthProfile::disabled(tenant_id, protocol)
        },
        transport: Transport::VerifiedTls12OrLater,
        session: Some(VerifiedSession {
            tenant_id,
            user_id: current.actor,
            session_id,
            mechanism: AuthMechanism::OAuth2Bearer,
            token_issued_at: 100,
            expires_at: u64::MAX,
        }),
        live: Some((
            LivePrincipal {
                tenant_id,
                user_id: current.actor,
                session_id,
                protocol,
                account_enabled: true,
                protocol_enabled: true,
                conditional_access_blocked: false,
                session_revoked_at: None,
                password_changed_at: None,
                revocation_watermark: 0,
            },
            current,
        )),
        evict: Box::new(|| panic!("unexpected session eviction")),
    }
}
