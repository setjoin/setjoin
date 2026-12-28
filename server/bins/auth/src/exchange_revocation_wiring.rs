//! Exchange admission for one operation, wake or heartbeat (#1552, #1530).
//! The host verifies credentials and client provenance, serializes the check
//! and use with durable revocation, and checks device rights separately.
//! Keep denials internal. A missing or denied continuation ends the session.
#![forbid(unsafe_code)]

use setjoin_identity::auth_profile_qualification_guard::{AuthProfileQualificationGuard, Live};
pub use setjoin_identity::auth_profile_qualification_guard::{Client, Denial, MailboxGrant};
use setjoin_identity::exchange_auth_profile::{
    AuthMechanism, AuthProfile, ExchangeProtocol, Request, VerifiedSession,
};

const MAX_UNIX_SECONDS: u64 = 253_402_300_799;
pub const MAX_WATERMARK_TTL_SECS: u64 = 300;

/// Adapter for `setjoin_conditional_access::exchange_auth_revocation`.
/// Use the exact qualified client even when multiple clients share EAS policy.
#[derive(Clone, Copy)]
pub struct RevocationPolicy {
    pub tenant_id: i64,
    pub client: Client,
    pub block_legacy_auth: bool,
    /// Exclusive age limit for each feed, in 1..=300 seconds.
    pub watermark_ttl_secs: u64,
}

/// Resolve at issuance and again from the current authority. The opaque
/// handle is server assigned. Never shorten a token ID to construct it.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RevocationBinding {
    pub client: Client,
    pub session_handle: [u8; 16],
    pub ad_epoch: i64,
    pub token_epoch: i64,
}

/// One joined authority read for the same tenant, actor, session and route.
/// The identity check time covers the entire read. Pass `None` to `check` on
/// partial, ambiguous or failed resolution. Times are UTC Unix seconds.
pub struct LiveAuthority<'a> {
    pub identity: Live<'a>,
    pub binding: RevocationBinding,
    pub ad_enabled: bool,
    pub session_revoked: bool,
    /// Inclusive account cutoff. Zero means confirmed absence of revocation.
    pub revoked_through: u64,
    /// Complete-through times, independent of the account cutoff.
    pub ad_watermark_at: u64,
    pub token_watermark_at: u64,
}

/// The identity guard pins the mailbox grant, protocol, mechanism and lifetime.
/// Only a successful check returns the next guard.
pub struct ExchangeRevocationGuard<'a> {
    qualification: AuthProfileQualificationGuard<'a>,
    binding: RevocationBinding,
    issued_at: u64,
}

impl<'a> ExchangeRevocationGuard<'a> {
    /// Pin verified issuance state once. Binding alone admits no operation.
    pub fn bind(
        protocol: ExchangeProtocol,
        session: VerifiedSession<'a>,
        grant: MailboxGrant,
        binding: RevocationBinding,
    ) -> Result<Self, Denial> {
        use ExchangeProtocol::{Autodiscover, Eas, Ews, MapiHttp, Nspi, Oab};
        let supported = match binding.client {
            Client::Outlook2024Ltsc => {
                matches!(protocol, Autodiscover | MapiHttp | Ews | Nspi | Oab)
            }
            Client::AndroidOutlook | Client::IosOutlook | Client::IosMailProbe => {
                matches!(protocol, Autodiscover | Eas)
                    && session.mechanism != AuthMechanism::NegotiateNtlm
            }
        };
        if !supported
            || binding.session_handle == [0; 16]
            || !(1..i64::MAX).contains(&binding.ad_epoch)
            || !(1..i64::MAX).contains(&binding.token_epoch)
            || session.expires_at > MAX_UNIX_SECONDS
            || session.session_id.trim() != session.session_id
            || session.session_id.chars().any(char::is_control)
            || grant.key.generation.0 == u64::MAX
        {
            return Err(Denial::Rejected);
        }
        Ok(Self {
            qualification: AuthProfileQualificationGuard::bind(
                binding.client,
                protocol,
                session,
                grant,
            )?,
            binding,
            issued_at: session.token_issued_at,
        })
    }

    /// Recheck both policies with a single trusted UTC Unix second. The host
    /// must cap waits at the original expiry and retain only the returned guard.
    pub fn check(
        self,
        profile: &AuthProfile<'_>,
        policy: &RevocationPolicy,
        request: Request,
        live: Option<LiveAuthority<'_>>,
        now_utc: u64,
    ) -> Result<Self, Denial> {
        let live = live.ok_or(Denial::Rejected)?;
        if policy.tenant_id != profile.tenant_id
            || policy.client != self.binding.client
            || !(1..=MAX_WATERMARK_TTL_SECS).contains(&policy.watermark_ttl_secs)
            || (policy.block_legacy_auth && request.mechanism != AuthMechanism::OAuth2Bearer)
            || live.binding != self.binding
            || !live.ad_enabled
            || live.session_revoked
            || live.revoked_through >= self.issued_at
        {
            return Err(Denial::Rejected);
        }
        for watermark in [live.ad_watermark_at, live.token_watermark_at] {
            if watermark < self.issued_at
                || now_utc
                    .checked_sub(watermark)
                    .is_none_or(|age| age >= policy.watermark_ttl_secs)
            {
                return Err(Denial::Rejected);
            }
        }
        let qualification =
            self.qualification
                .check(profile, request, Some(live.identity), now_utc)?;
        Ok(Self {
            qualification,
            ..self
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
    use setjoin_contracts::ids::{ActorId, Generation, InvalidId, MailboxId};
    use setjoin_identity::exchange_auth_profile::{
        ClientEvidence, EvidenceRef, LivePrincipal, Qualification, Transport,
    };
    use AuthMechanism::{BasicOverTls, NegotiateNtlm, OAuth2Bearer};
    use Client::{AndroidOutlook, IosMailProbe, IosOutlook, Outlook2024Ltsc};
    use ExchangeProtocol::{Autodiscover, Eas, Ews, MapiHttp, Nspi, Oab};

    const ISSUED: u64 = 100;
    const NOW: u64 = 120;
    const EXPIRES: u64 = 150;

    struct Fixture {
        profile: AuthProfile<'static>,
        policy: RevocationPolicy,
        request: Request,
        session: VerifiedSession<'static>,
        grant: MailboxGrant,
        binding: RevocationBinding,
    }

    impl Fixture {
        fn new(
            client: Client,
            protocol: ExchangeProtocol,
            mechanism: AuthMechanism,
        ) -> Result<Self, InvalidId> {
            let actor = ActorId::new(7)?;
            let qualified =
                Qualification::Qualified(EvidenceRef::new("verified-run").ok_or(InvalidId)?);
            let evidence = Some(ClientEvidence {
                outlook_2024_ltsc: qualified,
                android_outlook: qualified,
                ios_outlook: qualified,
                ios_native_mail: qualified,
            });
            Ok(Self {
                profile: AuthProfile {
                    tenant_enabled: true,
                    protocol_enabled: true,
                    oauth2_bearer: evidence,
                    basic_over_tls: evidence,
                    negotiate_ntlm: evidence,
                    ..AuthProfile::disabled(1, protocol)
                },
                policy: RevocationPolicy {
                    tenant_id: 1,
                    client,
                    block_legacy_auth: true,
                    watermark_ttl_secs: 10,
                },
                request: Request {
                    protocol,
                    mechanism,
                    transport: Transport::VerifiedTls12OrLater,
                },
                session: VerifiedSession {
                    tenant_id: 1,
                    user_id: actor,
                    session_id: "session-a",
                    mechanism,
                    token_issued_at: ISSUED,
                    expires_at: EXPIRES,
                },
                grant: MailboxGrant {
                    tenant_id: 1,
                    company_id: 2,
                    key: AuthorityKey {
                        actor,
                        scope: ResourceScope::Mailbox(MailboxId::new(3)?),
                        generation: Generation(4),
                    },
                },
                binding: RevocationBinding {
                    client,
                    session_handle: [1; 16],
                    ad_epoch: 5,
                    token_epoch: 8,
                },
            })
        }

        fn live(&self, now: u64) -> LiveAuthority<'static> {
            LiveAuthority {
                identity: Live {
                    principal: LivePrincipal {
                        tenant_id: 1,
                        user_id: self.session.user_id,
                        session_id: "session-a",
                        protocol: self.request.protocol,
                        account_enabled: true,
                        protocol_enabled: true,
                        conditional_access_blocked: false,
                        session_revoked_at: None,
                        password_changed_at: None,
                        revocation_watermark: 0,
                    },
                    grant: self.grant,
                    checked_at: now,
                },
                binding: self.binding,
                ad_enabled: true,
                session_revoked: false,
                revoked_through: 0,
                ad_watermark_at: now,
                token_watermark_at: now,
            }
        }

        fn bind(&self) -> Result<ExchangeRevocationGuard<'static>, Denial> {
            ExchangeRevocationGuard::bind(
                self.request.protocol,
                self.session,
                self.grant,
                self.binding,
            )
        }

        fn first(&self) -> Result<ExchangeRevocationGuard<'static>, Denial> {
            self.bind()?.check(
                &self.profile,
                &self.policy,
                self.request,
                Some(self.live(NOW)),
                NOW,
            )
        }

        fn resume(&self, live: Option<LiveAuthority<'_>>, now: u64) -> Result<(), Denial> {
            self.first()?
                .check(&self.profile, &self.policy, self.request, live, now)
                .map(|_| ())
        }
    }

    #[test]
    fn qualification_cannot_expand_the_client_route_matrix() -> Result<(), InvalidId> {
        for client in [Outlook2024Ltsc, AndroidOutlook, IosOutlook, IosMailProbe] {
            for protocol in ExchangeProtocol::ALL {
                let f = Fixture::new(client, protocol, OAuth2Bearer)?;
                let allowed = if client == Outlook2024Ltsc {
                    [Autodiscover, MapiHttp, Ews, Nspi, Oab].contains(&protocol)
                } else {
                    [Autodiscover, Eas].contains(&protocol)
                };
                assert_eq!(f.first().is_ok(), allowed, "{client:?} {protocol:?}");
            }
        }
        Ok(())
    }

    #[test]
    fn legacy_requires_both_policies_and_verified_transport() -> Result<(), InvalidId> {
        let mut f = Fixture::new(AndroidOutlook, Eas, BasicOverTls)?;
        f.profile.allow_legacy_basic = true;
        assert_eq!(f.first().err(), Some(Denial::Rejected));
        f.policy.block_legacy_auth = false;
        assert!(f.first().is_ok());
        f.profile.allow_legacy_basic = false;
        assert_eq!(f.first().err(), Some(Denial::Rejected));
        f.profile.allow_legacy_basic = true;
        f.request.transport = Transport::VerifiedBelowTls12;
        assert_eq!(f.first().err(), Some(Denial::Rejected));

        let mut desktop = Fixture::new(Outlook2024Ltsc, MapiHttp, NegotiateNtlm)?;
        assert_eq!(desktop.first().err(), Some(Denial::Rejected));
        desktop.policy.block_legacy_auth = false;
        assert!(desktop.first().is_ok());
        let mut mobile = Fixture::new(IosOutlook, Autodiscover, NegotiateNtlm)?;
        mobile.policy.block_legacy_auth = false;
        assert_eq!(mobile.first().err(), Some(Denial::Rejected));
        Ok(())
    }

    #[test]
    fn heartbeat_requires_current_evidence_for_the_bound_client() -> Result<(), InvalidId> {
        let mut f = Fixture::new(IosOutlook, Eas, OAuth2Bearer)?;
        let first = f.first();
        assert!(first.is_ok());
        f.profile
            .oauth2_bearer
            .as_mut()
            .ok_or(InvalidId)?
            .ios_outlook = Qualification::Untested;
        let next = first.and_then(|guard| {
            guard.check(
                &f.profile,
                &f.policy,
                f.request,
                Some(f.live(NOW + 1)),
                NOW + 1,
            )
        });
        assert_eq!(next.err(), Some(Denial::Unqualified));
        Ok(())
    }

    #[test]
    fn invalid_issuance_and_foreign_policy_fail_closed() -> Result<(), InvalidId> {
        let mut f = Fixture::new(Outlook2024Ltsc, Ews, OAuth2Bearer)?;
        let original = f.binding;
        for invalid in [i64::MIN, -1, 0, i64::MAX] {
            f.binding = RevocationBinding {
                ad_epoch: invalid,
                ..original
            };
            assert_eq!(f.bind().err(), Some(Denial::Rejected));
            f.binding = RevocationBinding {
                token_epoch: invalid,
                ..original
            };
            assert_eq!(f.bind().err(), Some(Denial::Rejected));
        }
        f.binding = RevocationBinding {
            session_handle: [0; 16],
            ..original
        };
        assert_eq!(f.bind().err(), Some(Denial::Rejected));
        f.binding = original;
        let grant = f.grant;
        for generation in [0, u64::MAX] {
            f.grant.key.generation = Generation(generation);
            assert_eq!(f.bind().err(), Some(Denial::Rejected));
        }
        f.grant = grant;
        let session = f.session;
        for id in ["", " ", " session-a", "session-a\0"] {
            f.session.session_id = id;
            assert_eq!(f.bind().err(), Some(Denial::Rejected));
        }
        for expiry in [ISSUED, MAX_UNIX_SECONDS + 1, u64::MAX] {
            f.session = VerifiedSession {
                expires_at: expiry,
                ..session
            };
            assert_eq!(f.bind().err(), Some(Denial::Rejected));
        }
        f.session = session;
        let policy = f.policy;
        for ttl in [0, MAX_WATERMARK_TTL_SECS + 1, u64::MAX] {
            f.policy.watermark_ttl_secs = ttl;
            assert_eq!(f.first().err(), Some(Denial::Rejected));
        }
        f.policy = RevocationPolicy {
            tenant_id: 2,
            ..policy
        };
        assert_eq!(f.first().err(), Some(Denial::Rejected));
        f.policy = RevocationPolicy {
            client: IosOutlook,
            ..policy
        };
        assert_eq!(f.first().err(), Some(Denial::Rejected));
        Ok(())
    }

    #[test]
    fn heartbeat_cannot_switch_to_another_qualified_route_or_mechanism() -> Result<(), InvalidId> {
        for (protocol, mechanism) in [(Ews, OAuth2Bearer), (MapiHttp, NegotiateNtlm)] {
            let mut f = Fixture::new(Outlook2024Ltsc, MapiHttp, OAuth2Bearer)?;
            f.policy.block_legacy_auth = false;
            let first = f.first();
            assert!(first.is_ok());
            f.profile.protocol = protocol;
            f.request.protocol = protocol;
            f.request.mechanism = mechanism;
            let next = first.and_then(|guard| {
                guard.check(&f.profile, &f.policy, f.request, Some(f.live(NOW)), NOW)
            });
            assert_eq!(next.err(), Some(Denial::Rejected));
        }
        Ok(())
    }

    #[test]
    fn neither_feed_can_mask_the_other_or_predate_issuance() -> Result<(), InvalidId> {
        let mut f = Fixture::new(AndroidOutlook, Eas, OAuth2Bearer)?;
        for ad in [true, false] {
            for at in [0, NOW - 10, NOW - 9, NOW, NOW + 1, u64::MAX] {
                let mut live = f.live(NOW);
                if ad {
                    live.ad_watermark_at = at;
                } else {
                    live.token_watermark_at = at;
                }
                assert_eq!(
                    f.resume(Some(live), NOW).is_ok(),
                    (NOW - 9..=NOW).contains(&at)
                );
            }
        }
        f.policy.watermark_ttl_secs = MAX_WATERMARK_TTL_SECS;
        for at in [ISSUED - 1, ISSUED] {
            let mut live = f.live(NOW);
            live.ad_watermark_at = at;
            assert_eq!(f.resume(Some(live), NOW).is_ok(), at == ISSUED);
        }
        Ok(())
    }

    #[test]
    fn every_heartbeat_rechecks_revocation_and_scope() -> Result<(), InvalidId> {
        let f = Fixture::new(IosOutlook, Eas, OAuth2Bearer)?;
        let next = NOW + 1;
        let mut current = f.live(next);
        current.revoked_through = ISSUED - 1;
        assert_eq!(f.resume(Some(current), next), Ok(()));
        let changes: &[fn(&mut LiveAuthority<'_>)] = &[
            |l| l.binding.client = AndroidOutlook,
            |l| l.binding.session_handle = [2; 16],
            |l| l.binding.ad_epoch += 1,
            |l| l.binding.ad_epoch -= 1,
            |l| l.binding.token_epoch += 1,
            |l| l.binding.token_epoch -= 1,
            |l| l.ad_enabled = false,
            |l| l.session_revoked = true,
            |l| l.revoked_through = ISSUED,
            |l| l.revoked_through = u64::MAX,
            |l| l.identity.principal.session_id = "session-b",
            |l| l.identity.principal.tenant_id = 2,
            |l| l.identity.principal.protocol = Autodiscover,
            |l| l.identity.principal.conditional_access_blocked = true,
            |l| l.identity.principal.session_revoked_at = Some(NOW),
            |l| l.identity.principal.revocation_watermark = ISSUED,
            |l| l.identity.principal.password_changed_at = Some(ISSUED),
            |l| l.identity.grant.company_id = 3,
            |l| l.identity.grant.key.generation = Generation(5),
        ];
        for (case, change) in changes.iter().enumerate() {
            let mut live = f.live(next);
            change(&mut live);
            assert_eq!(
                f.resume(Some(live), next),
                Err(Denial::Rejected),
                "case {case}"
            );
        }
        Ok(())
    }

    #[test]
    fn current_reads_and_monotonic_time_cannot_extend_expiry() -> Result<(), InvalidId> {
        let f = Fixture::new(Outlook2024Ltsc, Nspi, OAuth2Bearer)?;
        assert_eq!(f.resume(None, NOW), Err(Denial::Rejected));
        for checked_at in [NOW - 1, NOW + 1] {
            let mut live = f.live(NOW);
            live.identity.checked_at = checked_at;
            assert_eq!(f.resume(Some(live), NOW), Err(Denial::Rejected));
        }
        for now in [0, NOW - 1, NOW, EXPIRES - 1, EXPIRES, u64::MAX] {
            assert_eq!(
                f.resume(Some(f.live(now)), now).is_ok(),
                (NOW..EXPIRES).contains(&now)
            );
        }
        Ok(())
    }
}
