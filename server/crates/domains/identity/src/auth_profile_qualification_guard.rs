//! EX13-04 (#1552). Check one verified Exchange client session at a time.
//! The host verifies evidence provenance, selects the client from the trusted
//! run and serializes each check with the operation and durable revocation.
//! Client claims and qualification results alone confer no privileges.

use crate::exchange_auth_profile::{
    AuthProfile, ExchangeProtocol, LivePrincipal, Qualification, Request, VerifiedSession,
};
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_contracts::ids::Generation;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Client {
    Outlook2024Ltsc,
    AndroidOutlook,
    IosOutlook,
    IosMailProbe,
}

/// Keep qualification results internal. All authority failures look alike.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Rejected,
    Unqualified,
}

/// Independently resolve the issuance grant and the current target grant.
#[derive(Clone, Copy)]
pub struct MailboxGrant {
    pub tenant_id: i64,
    pub company_id: i64,
    pub key: AuthorityKey,
}

/// One fresh authority read for the operation's actual company and mailbox.
/// Supply no snapshot on missing, revoked or ambiguous grants or lookup failure.
pub struct Live<'a> {
    pub principal: LivePrincipal<'a>,
    pub grant: MailboxGrant,
    pub checked_at: u64,
}

/// Retain only the guard returned by the last successful check. Never rebuild
/// it from a retry or refresh. A lost or denied guard requires fresh sign-in.
pub struct AuthProfileQualificationGuard<'a> {
    client: Client,
    protocol: ExchangeProtocol,
    session: VerifiedSession<'a>,
    grant: MailboxGrant,
    last_check: u64,
}

impl<'a> AuthProfileQualificationGuard<'a> {
    /// Pin the original verified session and grant. Binding admits no operation.
    pub fn bind(
        client: Client,
        protocol: ExchangeProtocol,
        session: VerifiedSession<'a>,
        grant: MailboxGrant,
    ) -> Result<Self, Denial> {
        if grant.tenant_id <= 0
            || grant.tenant_id != session.tenant_id
            || grant.company_id <= 0
            || grant.key.actor != session.user_id
            || !matches!(grant.key.scope, ResourceScope::Mailbox(_))
            || grant.key.generation == Generation(0)
            || session.session_id.trim().is_empty()
            || session.token_issued_at == 0
            || session.token_issued_at >= session.expires_at
        {
            return Err(Denial::Rejected);
        }
        Ok(Self {
            client,
            protocol,
            session,
            grant,
            last_check: session.token_issued_at,
        })
    }

    /// Recheck on every operation, wake and heartbeat with trusted Unix seconds.
    /// Bound waits by the original expiry. Only success returns a continuation.
    pub fn check(
        self,
        profile: &AuthProfile<'_>,
        request: Request,
        live: Option<Live<'_>>,
        now: u64,
    ) -> Result<Self, Denial> {
        let live = live.ok_or(Denial::Rejected)?;
        if now < self.last_check
            || live.checked_at != now
            || request.protocol != self.protocol
            || live.grant.tenant_id != self.grant.tenant_id
            || live.grant.company_id != self.grant.company_id
            || self.grant.key.check_current(live.grant.key).is_err()
        {
            return Err(Denial::Rejected);
        }
        profile
            .authorize(request, Some(&self.session), Some(&live.principal), now)
            .map_err(|_| Denial::Rejected)?;

        let evidence = profile
            .evidence(request.mechanism)
            .ok_or(Denial::Unqualified)?;
        let outcome = match self.client {
            Client::Outlook2024Ltsc => evidence.outlook_2024_ltsc,
            Client::AndroidOutlook => evidence.android_outlook,
            Client::IosOutlook => evidence.ios_outlook,
            Client::IosMailProbe => evidence.ios_native_mail,
        };
        match outcome {
            Qualification::Qualified(_) => Ok(Self {
                last_check: now,
                ..self
            }),
            Qualification::Untested | Qualification::Unsupported => Err(Denial::Unqualified),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_auth_profile::{AuthMechanism, ClientEvidence, EvidenceRef, Transport};
    use setjoin_contracts::ids::{ActorId, InvalidId, MailboxId};

    const ISSUED: u64 = 100;
    const NOW: u64 = 120;
    const EXPIRES: u64 = 150;
    const CLIENTS: [Client; 4] = [
        Client::Outlook2024Ltsc,
        Client::AndroidOutlook,
        Client::IosOutlook,
        Client::IosMailProbe,
    ];

    struct Fixture {
        profile: AuthProfile<'static>,
        request: Request,
        session: VerifiedSession<'static>,
        grant: MailboxGrant,
        principal: LivePrincipal<'static>,
    }

    impl Fixture {
        fn new() -> Result<Self, InvalidId> {
            let user_id = ActorId::new(7)?;
            let protocol = ExchangeProtocol::Eas;
            let mechanism = AuthMechanism::OAuth2Bearer;
            let pass = Qualification::Qualified(EvidenceRef::new("run").ok_or(InvalidId)?);
            let evidence = ClientEvidence {
                outlook_2024_ltsc: pass,
                android_outlook: pass,
                ios_outlook: pass,
                ios_native_mail: pass,
            };
            Ok(Self {
                profile: AuthProfile {
                    tenant_enabled: true,
                    protocol_enabled: true,
                    oauth2_bearer: Some(evidence),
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
                    session_id: "session-a",
                    mechanism,
                    token_issued_at: ISSUED,
                    expires_at: EXPIRES,
                },
                grant: MailboxGrant {
                    tenant_id: 1,
                    company_id: 2,
                    key: AuthorityKey {
                        actor: user_id,
                        scope: ResourceScope::Mailbox(MailboxId::new(3)?),
                        generation: Generation(4),
                    },
                },
                principal: LivePrincipal {
                    tenant_id: 1,
                    user_id,
                    session_id: "session-a",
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

        fn live(&self, checked_at: u64) -> Live<'static> {
            Live {
                principal: self.principal,
                grant: self.grant,
                checked_at,
            }
        }

        fn bind(&self, client: Client) -> Result<AuthProfileQualificationGuard<'static>, Denial> {
            AuthProfileQualificationGuard::bind(
                client,
                self.request.protocol,
                self.session,
                self.grant,
            )
        }

        fn check(&self, client: Client) -> Result<(), Denial> {
            self.bind(client)?
                .check(&self.profile, self.request, Some(self.live(NOW)), NOW)
                .map(|_| ())
        }
    }

    #[test]
    fn each_client_and_probe_requires_its_own_evidence() -> Result<(), InvalidId> {
        for client in CLIENTS {
            let mut f = Fixture::new()?;
            for missing in [Qualification::Untested, Qualification::Unsupported] {
                let evidence = f.profile.oauth2_bearer.as_mut().ok_or(InvalidId)?;
                match client {
                    Client::Outlook2024Ltsc => evidence.outlook_2024_ltsc = missing,
                    Client::AndroidOutlook => evidence.android_outlook = missing,
                    Client::IosOutlook => evidence.ios_outlook = missing,
                    Client::IosMailProbe => evidence.ios_native_mail = missing,
                }
                for tested in CLIENTS {
                    let expected = if tested == client {
                        Err(Denial::Unqualified)
                    } else {
                        Ok(())
                    };
                    assert_eq!(f.check(tested), expected, "{client:?} {tested:?}");
                }
            }
        }
        Ok(())
    }

    #[test]
    fn mechanism_evidence_never_bypasses_transport_or_basic_opt_in() -> Result<(), InvalidId> {
        let mut f = Fixture::new()?;
        f.request.mechanism = AuthMechanism::BasicOverTls;
        f.session.mechanism = f.request.mechanism;
        f.profile.allow_legacy_basic = true;
        assert_eq!(f.check(Client::AndroidOutlook), Err(Denial::Rejected));
        f.profile.basic_over_tls = Some(ClientEvidence::default());
        assert_eq!(f.check(Client::AndroidOutlook), Err(Denial::Unqualified));
        f.profile.basic_over_tls = f.profile.oauth2_bearer;
        assert_eq!(f.check(Client::AndroidOutlook), Ok(()));
        f.profile.allow_legacy_basic = false;
        assert_eq!(f.check(Client::AndroidOutlook), Err(Denial::Rejected));
        f.profile.allow_legacy_basic = true;
        f.request.transport = Transport::VerifiedBelowTls12;
        assert_eq!(f.check(Client::AndroidOutlook), Err(Denial::Rejected));
        Ok(())
    }

    #[test]
    fn a_heartbeat_cannot_reuse_withdrawn_evidence() -> Result<(), InvalidId> {
        let mut f = Fixture::new()?;
        f.request.mechanism = AuthMechanism::NegotiateNtlm;
        f.session.mechanism = f.request.mechanism;
        f.profile.negotiate_ntlm = f.profile.oauth2_bearer;
        let first = f
            .bind(Client::Outlook2024Ltsc)
            .and_then(|guard| guard.check(&f.profile, f.request, Some(f.live(NOW)), NOW));
        assert!(first.is_ok());
        f.profile.negotiate_ntlm = Some(ClientEvidence::default());
        let next = first
            .and_then(|guard| guard.check(&f.profile, f.request, Some(f.live(NOW + 1)), NOW + 1));
        assert_eq!(next.err(), Some(Denial::Unqualified));
        f.principal.session_revoked_at = Some(NOW);
        assert_eq!(f.check(Client::Outlook2024Ltsc), Err(Denial::Rejected));
        Ok(())
    }

    #[test]
    fn invalid_issuance_cannot_bind() -> Result<(), InvalidId> {
        let mut f = Fixture::new()?;
        let original = f.grant;
        for id in [0, -1] {
            f.grant.company_id = id;
            assert_eq!(f.bind(Client::IosOutlook).err(), Some(Denial::Rejected));
            f.grant = original;
            f.grant.tenant_id = id;
            f.session.tenant_id = id;
            assert_eq!(f.bind(Client::IosOutlook).err(), Some(Denial::Rejected));
            f.grant = original;
            f.session.tenant_id = original.tenant_id;
        }
        let key = original.key;
        for invalid in [
            AuthorityKey {
                actor: ActorId::new(8)?,
                ..key
            },
            AuthorityKey {
                scope: ResourceScope::User(key.actor),
                ..key
            },
            AuthorityKey {
                generation: Generation(0),
                ..key
            },
        ] {
            f.grant.key = invalid;
            assert_eq!(f.bind(Client::IosOutlook).err(), Some(Denial::Rejected));
        }
        f.grant = original;
        let session = f.session;
        for invalid in [
            VerifiedSession {
                tenant_id: 2,
                ..session
            },
            VerifiedSession {
                session_id: "  ",
                ..session
            },
            VerifiedSession {
                token_issued_at: 0,
                ..session
            },
            VerifiedSession {
                expires_at: ISSUED,
                ..session
            },
        ] {
            f.session = invalid;
            assert_eq!(f.bind(Client::IosOutlook).err(), Some(Denial::Rejected));
        }
        Ok(())
    }

    #[test]
    fn foreign_stale_and_missing_grants_share_one_denial() -> Result<(), InvalidId> {
        let f = Fixture::new()?;
        let check = |live| {
            f.bind(Client::Outlook2024Ltsc)
                .and_then(|guard| guard.check(&f.profile, f.request, live, NOW))
                .err()
        };
        let denied = check(None);
        assert_eq!(denied, Some(Denial::Rejected));
        let grant = f.grant;
        let key = grant.key;
        for foreign in [
            MailboxGrant {
                tenant_id: 2,
                ..grant
            },
            MailboxGrant {
                company_id: 3,
                ..grant
            },
        ] {
            let mut live = f.live(NOW);
            live.grant = foreign;
            assert_eq!(check(Some(live)), denied);
        }
        for changed in [
            AuthorityKey {
                actor: ActorId::new(8)?,
                ..key
            },
            AuthorityKey {
                scope: ResourceScope::Mailbox(MailboxId::new(5)?),
                ..key
            },
            AuthorityKey {
                generation: Generation(3),
                ..key
            },
            AuthorityKey {
                generation: Generation(5),
                ..key
            },
        ] {
            let mut live = f.live(NOW);
            live.grant.key = changed;
            assert_eq!(check(Some(live)), denied);
        }
        Ok(())
    }

    #[test]
    fn a_heartbeat_rechecks_live_revocation_on_every_protocol() -> Result<(), InvalidId> {
        let mut f = Fixture::new()?;
        for protocol in ExchangeProtocol::ALL {
            f.profile.protocol = protocol;
            f.request.protocol = protocol;
            f.principal.protocol = protocol;
            let current = f.principal;
            let first = || {
                f.bind(Client::IosOutlook)?
                    .check(&f.profile, f.request, Some(f.live(NOW)), NOW)
            };
            assert!(first().is_ok());
            for principal in [
                LivePrincipal {
                    tenant_id: 2,
                    ..current
                },
                LivePrincipal {
                    user_id: ActorId::new(8)?,
                    ..current
                },
                LivePrincipal {
                    session_id: "session-b",
                    ..current
                },
                LivePrincipal {
                    session_revoked_at: Some(NOW),
                    ..current
                },
                LivePrincipal {
                    revocation_watermark: ISSUED,
                    ..current
                },
                LivePrincipal {
                    password_changed_at: Some(ISSUED),
                    ..current
                },
                LivePrincipal {
                    account_enabled: false,
                    ..current
                },
                LivePrincipal {
                    protocol_enabled: false,
                    ..current
                },
                LivePrincipal {
                    conditional_access_blocked: true,
                    ..current
                },
            ] {
                let live = Live {
                    principal,
                    ..f.live(NOW + 1)
                };
                let result = first()
                    .and_then(|guard| guard.check(&f.profile, f.request, Some(live), NOW + 1));
                assert_eq!(result.err(), Some(Denial::Rejected), "{protocol:?}");
            }
        }
        Ok(())
    }

    #[test]
    fn a_different_fully_enabled_protocol_cannot_resume_the_session() -> Result<(), InvalidId> {
        let mut f = Fixture::new()?;
        let bound = f.bind(Client::AndroidOutlook);
        f.profile.protocol = ExchangeProtocol::Ews;
        f.request.protocol = f.profile.protocol;
        f.principal.protocol = f.profile.protocol;
        assert_eq!(f.check(Client::AndroidOutlook), Ok(()));
        let result = bound.and_then(|g| g.check(&f.profile, f.request, Some(f.live(NOW)), NOW));
        assert_eq!(result.err(), Some(Denial::Rejected));
        Ok(())
    }

    #[test]
    fn rechecks_require_current_time_and_preserve_the_original_expiry() -> Result<(), InvalidId> {
        let mut f = Fixture::new()?;
        f.principal.revocation_watermark = ISSUED - 1;
        f.principal.password_changed_at = Some(ISSUED - 1);
        let recheck = |now, checked_at| {
            f.bind(Client::AndroidOutlook)?
                .check(&f.profile, f.request, Some(f.live(NOW)), NOW)?
                .check(&f.profile, f.request, Some(f.live(checked_at)), now)
                .map(|_| ())
        };
        assert_eq!(recheck(NOW, NOW), Ok(()));
        assert_eq!(recheck(EXPIRES - 1, EXPIRES - 1), Ok(()));
        for (now, checked_at) in [
            (NOW - 1, NOW - 1),
            (NOW, NOW - 1),
            (NOW, NOW + 1),
            (EXPIRES, EXPIRES),
            (u64::MAX, u64::MAX),
        ] {
            assert_eq!(recheck(now, checked_at), Err(Denial::Rejected));
        }
        Ok(())
    }
}
