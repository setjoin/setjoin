//! Exchange authentication policy and client qualification (#1552, Stage A of #1548).
//! The host selects the tenant and protocol from trusted routing, verifies
//! credentials (including expiry), and supplies fresh authority state on every
//! use. Cap waits at session expiry and recheck with fresh time and authority
//! state on each wake or heartbeat. A successful check covers one operation.
#![forbid(unsafe_code)]

use http::StatusCode;
use setjoin_contracts::ids::ActorId;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExchangeProtocol {
    Autodiscover,
    Ews,
    MapiHttp,
    Eas,
    Oab,
    Nspi,
    SmtpSubmission,
}

impl ExchangeProtocol {
    pub const ALL: [Self; 7] = [
        Self::Autodiscover,
        Self::Ews,
        Self::MapiHttp,
        Self::Eas,
        Self::Oab,
        Self::Nspi,
        Self::SmtpSubmission,
    ];
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthMechanism {
    OAuth2Bearer,
    BasicOverTls,
    NegotiateNtlm,
}

/// Only the trusted transport can attest to the negotiated TLS version.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Transport {
    #[default]
    PlaintextOrUnverified,
    VerifiedBelowTls12,
    VerifiedTls12OrLater,
}

/// Opaque reference to a client run. The caller verifies artifact provenance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvidenceRef<'a>(&'a str);

impl<'a> EvidenceRef<'a> {
    pub fn new(reference: &'a str) -> Option<Self> {
        (!reference.trim().is_empty()).then_some(Self(reference))
    }

    pub fn as_str(self) -> &'a str {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Qualification<'a> {
    Qualified(EvidenceRef<'a>),
    #[default]
    Untested,
    Unsupported,
}

/// Every allowed protocol/mechanism pair reports all four clients. The iOS
/// native Mail result is a separate compatibility probe (ARCH-048 §5).
/// Client claims and test outcomes never grant authentication privileges.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClientEvidence<'a> {
    pub outlook_2024_ltsc: Qualification<'a>,
    pub android_outlook: Qualification<'a>,
    pub ios_outlook: Qualification<'a>,
    pub ios_native_mail: Qualification<'a>,
}

/// One tenant's policy for one protocol. Each mechanism is denied unless
/// explicitly listed with its client evidence. Basic also needs tenant opt-in.
pub struct AuthProfile<'a> {
    pub tenant_id: i64,
    pub protocol: ExchangeProtocol,
    pub tenant_enabled: bool,
    pub protocol_enabled: bool,
    pub allow_legacy_basic: bool,
    pub oauth2_bearer: Option<ClientEvidence<'a>>,
    pub basic_over_tls: Option<ClientEvidence<'a>>,
    pub negotiate_ntlm: Option<ClientEvidence<'a>>,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub protocol: ExchangeProtocol,
    pub mechanism: AuthMechanism,
    pub transport: Transport,
}

/// For non-bearer mechanisms use the original session ID, issuance and
/// expiry. A replay or heartbeat cannot extend the verified lifetime.
/// All timestamps use Unix seconds.
#[derive(Clone, Copy)]
pub struct VerifiedSession<'a> {
    pub tenant_id: i64,
    pub user_id: ActorId,
    /// Verified token ID (jti) or server-issued session ID.
    pub session_id: &'a str,
    pub mechanism: AuthMechanism,
    pub token_issued_at: u64,
    pub expires_at: u64,
}

/// Read for this exact session and protocol. Supply no principal if any
/// required lookup fails. Optional timestamps mean confirmed absence only.
#[derive(Clone, Copy)]
pub struct LivePrincipal<'a> {
    pub tenant_id: i64,
    pub user_id: ActorId,
    /// ID returned by the live authority for the checked session.
    pub session_id: &'a str,
    pub protocol: ExchangeProtocol,
    pub account_enabled: bool,
    pub protocol_enabled: bool,
    pub conditional_access_blocked: bool,
    /// Revocation of this specific session is terminal.
    pub session_revoked_at: Option<u64>,
    pub password_changed_at: Option<u64>,
    /// Inclusive account-wide cutoff. Zero means no prior revocation.
    pub revocation_watermark: u64,
}

impl<'a> AuthProfile<'a> {
    pub fn disabled(tenant_id: i64, protocol: ExchangeProtocol) -> Self {
        Self {
            tenant_id,
            protocol,
            tenant_enabled: false,
            protocol_enabled: false,
            allow_legacy_basic: false,
            oauth2_bearer: None,
            basic_over_tls: None,
            negotiate_ntlm: None,
        }
    }

    pub fn evidence(&self, mechanism: AuthMechanism) -> Option<&ClientEvidence<'a>> {
        match mechanism {
            AuthMechanism::OAuth2Bearer => self.oauth2_bearer.as_ref(),
            AuthMechanism::BasicOverTls => self.basic_over_tls.as_ref(),
            AuthMechanism::NegotiateNtlm => self.negotiate_ntlm.as_ref(),
        }
    }

    /// Only account-independent route policy can produce 403. All credential
    /// and principal failures share 401, including an unavailable live read.
    pub fn authorize(
        &self,
        request: Request,
        session: Option<&VerifiedSession<'_>>,
        live: Option<&LivePrincipal<'_>>,
        now: u64,
    ) -> Result<(), StatusCode> {
        if self.tenant_id <= 0
            || !self.tenant_enabled
            || !self.protocol_enabled
            || self.protocol != request.protocol
            || request.transport != Transport::VerifiedTls12OrLater
            || self.evidence(request.mechanism).is_none()
            || (request.mechanism == AuthMechanism::BasicOverTls && !self.allow_legacy_basic)
        {
            return Err(StatusCode::FORBIDDEN);
        }

        let session = session.ok_or(StatusCode::UNAUTHORIZED)?;
        let live = live.ok_or(StatusCode::UNAUTHORIZED)?;
        if session.tenant_id != self.tenant_id
            || session.mechanism != request.mechanism
            || live.tenant_id != self.tenant_id
            || live.user_id != session.user_id
            || session.session_id.trim().is_empty()
            || live.session_id != session.session_id
            || live.protocol != request.protocol
            || !live.account_enabled
            || !live.protocol_enabled
            || live.conditional_access_blocked
            || live.session_revoked_at.is_some()
            || session.token_issued_at > now
            || now >= session.expires_at
            || session.token_issued_at <= live.revocation_watermark
            || live
                .password_changed_at
                .is_some_and(|at| session.token_issued_at <= at)
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::InvalidId;
    use AuthMechanism::{BasicOverTls, NegotiateNtlm, OAuth2Bearer};

    const NOW: u64 = 120;
    const ISSUED: u64 = 100;
    const EXPIRES: u64 = 150;
    const MECHANISMS: [AuthMechanism; 3] = [OAuth2Bearer, BasicOverTls, NegotiateNtlm];
    const UNAUTHORIZED: Result<(), StatusCode> = Err(StatusCode::UNAUTHORIZED);
    const FORBIDDEN: Result<(), StatusCode> = Err(StatusCode::FORBIDDEN);

    struct Fixture {
        profile: AuthProfile<'static>,
        request: Request,
        session: VerifiedSession<'static>,
        live: LivePrincipal<'static>,
    }

    impl Fixture {
        fn new(protocol: ExchangeProtocol, mechanism: AuthMechanism) -> Result<Self, InvalidId> {
            let user_id = ActorId::new(7)?;
            let session_id = "session-1";
            Ok(Self {
                profile: AuthProfile {
                    tenant_enabled: true,
                    protocol_enabled: true,
                    oauth2_bearer: Some(ClientEvidence::default()),
                    ..AuthProfile::disabled(1, protocol)
                },
                request: Request {
                    protocol,
                    mechanism,
                    transport: Transport::VerifiedTls12OrLater,
                },
                session: VerifiedSession {
                    tenant_id: 1,
                    user_id,
                    session_id,
                    mechanism,
                    token_issued_at: ISSUED,
                    expires_at: EXPIRES,
                },
                live: LivePrincipal {
                    tenant_id: 1,
                    user_id,
                    session_id,
                    protocol,
                    account_enabled: true,
                    protocol_enabled: true,
                    conditional_access_blocked: false,
                    session_revoked_at: None,
                    password_changed_at: None,
                    revocation_watermark: 0,
                },
            })
        }

        fn enabled(
            protocol: ExchangeProtocol,
            mechanism: AuthMechanism,
        ) -> Result<Self, InvalidId> {
            let mut f = Self::new(protocol, mechanism)?;
            f.profile.allow_legacy_basic = true;
            f.profile.basic_over_tls = Some(ClientEvidence::default());
            f.profile.negotiate_ntlm = Some(ClientEvidence::default());
            Ok(f)
        }

        fn check_at(&self, now: u64) -> Result<(), StatusCode> {
            self.profile
                .authorize(self.request, Some(&self.session), Some(&self.live), now)
        }

        fn check(&self) -> Result<(), StatusCode> {
            self.check_at(NOW)
        }
    }

    #[test]
    fn every_mechanism_requires_verified_tls12_before_authentication() -> Result<(), InvalidId> {
        for protocol in ExchangeProtocol::ALL {
            for mechanism in MECHANISMS {
                let mut f = Fixture::enabled(protocol, mechanism)?;
                assert_eq!(f.check(), Ok(()));
                for transport in [
                    Transport::PlaintextOrUnverified,
                    Transport::VerifiedBelowTls12,
                ] {
                    f.request.transport = transport;
                    assert_eq!(
                        f.check(),
                        FORBIDDEN,
                        "{protocol:?} {mechanism:?} {transport:?}"
                    );
                    assert_eq!(f.profile.authorize(f.request, None, None, NOW), FORBIDDEN);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn basic_requires_listing_and_tenant_opt_in() -> Result<(), InvalidId> {
        for protocol in ExchangeProtocol::ALL {
            let mut f = Fixture::new(protocol, BasicOverTls)?;
            f.profile.basic_over_tls = Some(ClientEvidence::default());
            assert_eq!(f.check(), FORBIDDEN);
            f.profile.allow_legacy_basic = true;
            assert_eq!(f.check(), Ok(()));
            f.profile.basic_over_tls = None;
            assert_eq!(f.check(), FORBIDDEN);
        }
        Ok(())
    }

    #[test]
    fn oauth_needs_an_enabled_tenant_protocol_and_explicit_mechanism() -> Result<(), InvalidId> {
        for protocol in ExchangeProtocol::ALL {
            let mut f = Fixture::new(protocol, OAuth2Bearer)?;
            assert_eq!(f.check(), Ok(()));
            f.profile.tenant_enabled = false;
            assert_eq!(f.check(), FORBIDDEN);
            f.profile.tenant_enabled = true;
            f.profile.protocol_enabled = false;
            assert_eq!(f.check(), FORBIDDEN);
            f.profile.protocol_enabled = true;
            f.profile.oauth2_bearer = None;
            assert_eq!(f.check(), FORBIDDEN);
        }
        Ok(())
    }

    #[test]
    fn mechanisms_cannot_substitute_for_one_another() -> Result<(), InvalidId> {
        let mut f = Fixture::new(ExchangeProtocol::MapiHttp, NegotiateNtlm)?;
        assert_eq!(f.check(), FORBIDDEN);
        f.profile.negotiate_ntlm = Some(ClientEvidence::default());
        assert_eq!(f.check(), Ok(()));
        f.session.mechanism = BasicOverTls;
        assert_eq!(f.check(), UNAUTHORIZED);
        Ok(())
    }

    #[test]
    fn live_denials_match_missing_accounts_on_every_protocol() -> Result<(), InvalidId> {
        for protocol in ExchangeProtocol::ALL {
            for mechanism in MECHANISMS {
                let mut f = Fixture::enabled(protocol, mechanism)?;
                assert_eq!(f.check(), Ok(()));

                let missing = f.profile.authorize(f.request, Some(&f.session), None, NOW);
                assert_eq!(missing, UNAUTHORIZED);
                assert_eq!(
                    f.profile.authorize(f.request, None, Some(&f.live), NOW),
                    missing
                );
                let live = f.live;
                for denied in [
                    LivePrincipal {
                        session_id: "session-2",
                        ..live
                    },
                    LivePrincipal {
                        account_enabled: false,
                        ..live
                    },
                    LivePrincipal {
                        protocol_enabled: false,
                        ..live
                    },
                    LivePrincipal {
                        conditional_access_blocked: true,
                        ..live
                    },
                    LivePrincipal {
                        session_revoked_at: Some(ISSUED - 1),
                        ..live
                    },
                    LivePrincipal {
                        session_revoked_at: Some(NOW),
                        ..live
                    },
                    LivePrincipal {
                        password_changed_at: Some(ISSUED),
                        ..live
                    },
                    LivePrincipal {
                        password_changed_at: Some(ISSUED + 1),
                        ..live
                    },
                    LivePrincipal {
                        revocation_watermark: ISSUED,
                        ..live
                    },
                    LivePrincipal {
                        revocation_watermark: ISSUED + 1,
                        ..live
                    },
                    LivePrincipal {
                        tenant_id: 2,
                        ..live
                    },
                    LivePrincipal {
                        user_id: ActorId::new(8)?,
                        ..live
                    },
                ] {
                    f.live = denied;
                    assert_eq!(f.check(), missing, "{protocol:?} {mechanism:?}");
                }
            }
        }
        Ok(())
    }

    #[test]
    fn matching_blank_session_ids_do_not_grant_access() -> Result<(), InvalidId> {
        let mut f = Fixture::new(ExchangeProtocol::Ews, OAuth2Bearer)?;
        for id in ["", "  "] {
            f.session.session_id = id;
            f.live.session_id = id;
            assert_eq!(f.check(), UNAUTHORIZED);
        }
        Ok(())
    }

    #[test]
    fn repeated_checks_deny_at_and_after_session_expiry() -> Result<(), InvalidId> {
        for protocol in ExchangeProtocol::ALL {
            for mechanism in MECHANISMS {
                let f = Fixture::enabled(protocol, mechanism)?;
                assert_eq!(f.check_at(EXPIRES - 1), Ok(()));
                assert_eq!(f.check_at(EXPIRES), UNAUTHORIZED);
                assert_eq!(f.check_at(EXPIRES + 1), UNAUTHORIZED);
            }
        }
        Ok(())
    }

    #[test]
    fn route_denial_is_independent_of_principal_presence() -> Result<(), InvalidId> {
        let f = Fixture::new(ExchangeProtocol::Autodiscover, BasicOverTls)?;
        assert_eq!(f.check(), FORBIDDEN);
        assert_eq!(f.profile.authorize(f.request, None, None, NOW), FORBIDDEN);
        Ok(())
    }

    #[test]
    fn tenant_and_protocol_must_match_the_selected_profile() -> Result<(), InvalidId> {
        let mut f = Fixture::new(ExchangeProtocol::Nspi, OAuth2Bearer)?;
        f.session.tenant_id = 2;
        assert_eq!(f.check(), UNAUTHORIZED);
        f.live.tenant_id = 2;
        assert_eq!(f.check(), UNAUTHORIZED);
        f.profile.tenant_id = 2;
        assert_eq!(f.check(), Ok(()));
        f.live.protocol = ExchangeProtocol::MapiHttp;
        assert_eq!(f.check(), UNAUTHORIZED);
        f.request.protocol = ExchangeProtocol::MapiHttp;
        assert_eq!(f.check(), FORBIDDEN);
        Ok(())
    }

    #[test]
    fn matching_invalid_tenant_ids_do_not_grant_access() -> Result<(), InvalidId> {
        let mut f = Fixture::new(ExchangeProtocol::Ews, OAuth2Bearer)?;
        for id in [0, -1] {
            f.profile.tenant_id = id;
            f.session.tenant_id = id;
            f.live.tenant_id = id;
            assert_eq!(f.check(), FORBIDDEN);
        }
        Ok(())
    }

    #[test]
    fn issuance_must_be_after_both_cutoffs_and_no_later_than_now() -> Result<(), InvalidId> {
        let mut f = Fixture::new(ExchangeProtocol::Eas, OAuth2Bearer)?;
        f.session.token_issued_at = 0;
        assert_eq!(f.check(), UNAUTHORIZED);
        f.live.revocation_watermark = ISSUED;
        f.live.password_changed_at = Some(ISSUED);
        f.session.token_issued_at = ISSUED + 1;
        assert_eq!(f.check(), Ok(()));
        f.session.token_issued_at = NOW;
        assert_eq!(f.check(), Ok(()));
        f.session.token_issued_at = NOW + 1;
        assert_eq!(f.check(), UNAUTHORIZED);
        Ok(())
    }

    #[test]
    fn client_qualification_is_explicit_and_scoped_to_the_mechanism() -> Result<(), &'static str> {
        use Qualification::{Qualified, Unsupported, Untested};

        let mut profile = AuthProfile::disabled(1, ExchangeProtocol::Ews);
        let baseline = ClientEvidence::default();
        assert_eq!(baseline.outlook_2024_ltsc, Untested);
        assert_eq!(baseline.android_outlook, Untested);
        assert_eq!(baseline.ios_outlook, Untested);
        assert_eq!(baseline.ios_native_mail, Untested);
        assert_eq!(EvidenceRef::new("  "), None);
        let reference = EvidenceRef::new("fixture/ews/oauth/ltsc").ok_or("missing evidence")?;
        assert_eq!(reference.as_str(), "fixture/ews/oauth/ltsc");
        let observed = ClientEvidence {
            outlook_2024_ltsc: Qualified(reference),
            ios_native_mail: Unsupported,
            ..baseline
        };
        profile.oauth2_bearer = Some(observed);
        profile.basic_over_tls = Some(baseline);
        assert_eq!(profile.evidence(OAuth2Bearer), Some(&observed));
        assert_eq!(profile.evidence(BasicOverTls), Some(&baseline));
        assert_eq!(profile.evidence(NegotiateNtlm), None);
        Ok(())
    }
}
