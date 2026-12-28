//! Exchange admission from verified issuance through successive wakes (#1552, #1530).

use setjoin_auth::exchange_revocation_wiring::{
    Client, Denial, ExchangeRevocationGuard, LiveAuthority, MailboxGrant, RevocationBinding,
    RevocationPolicy, MAX_WATERMARK_TTL_SECS,
};
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_identity::auth_profile_qualification_guard::Live;
use setjoin_identity::exchange_auth_profile::{
    AuthMechanism, AuthProfile, ClientEvidence, EvidenceRef, ExchangeProtocol, LivePrincipal,
    Qualification, Request, Transport, VerifiedSession,
};

const ISSUED: u64 = 1_800_000_000;
const EXPIRES: u64 = ISSUED + 900;
const MAX_EXPIRY: u64 = 253_402_300_799;

struct Access<'a> {
    session: VerifiedSession<'a>,
    grant: MailboxGrant,
    binding: RevocationBinding,
    profile: AuthProfile<'static>,
    policy: RevocationPolicy,
    request: Request,
}

impl<'a> Access<'a> {
    fn mobile(session_id: &'a str) -> Self {
        let actor = ActorId::new(41).expect("actor");
        let protocol = ExchangeProtocol::Eas;
        let mechanism = AuthMechanism::OAuth2Bearer;
        let client = Client::IosOutlook;
        let qualified = Qualification::Qualified(EvidenceRef::new("mobile-run").expect("evidence"));
        Self {
            session: VerifiedSession {
                tenant_id: 17,
                user_id: actor,
                session_id,
                mechanism,
                token_issued_at: ISSUED,
                expires_at: EXPIRES,
            },
            grant: MailboxGrant {
                tenant_id: 17,
                company_id: 23,
                key: AuthorityKey {
                    actor,
                    scope: ResourceScope::Mailbox(MailboxId::new(52).expect("mailbox")),
                    generation: Generation(9),
                },
            },
            binding: RevocationBinding {
                client,
                session_handle: [7; 16],
                ad_epoch: 11,
                token_epoch: 13,
            },
            profile: AuthProfile {
                tenant_enabled: true,
                protocol_enabled: true,
                oauth2_bearer: Some(ClientEvidence {
                    ios_outlook: qualified,
                    android_outlook: qualified,
                    ..ClientEvidence::default()
                }),
                ..AuthProfile::disabled(17, protocol)
            },
            policy: RevocationPolicy {
                tenant_id: 17,
                client,
                block_legacy_auth: true,
                watermark_ttl_secs: 30,
            },
            request: Request {
                protocol,
                mechanism,
                transport: Transport::VerifiedTls12OrLater,
            },
        }
    }

    fn live(&self, now: u64) -> LiveAuthority<'a> {
        LiveAuthority {
            identity: Live {
                principal: LivePrincipal {
                    tenant_id: self.session.tenant_id,
                    user_id: self.session.user_id,
                    session_id: self.session.session_id,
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

    fn bind(&self) -> Result<ExchangeRevocationGuard<'a>, Denial> {
        ExchangeRevocationGuard::bind(
            self.request.protocol,
            self.session,
            self.grant,
            self.binding,
        )
    }

    fn check(
        &self,
        guard: ExchangeRevocationGuard<'a>,
        now: u64,
        live: LiveAuthority<'_>,
    ) -> Result<ExchangeRevocationGuard<'a>, Denial> {
        guard.check(&self.profile, &self.policy, self.request, Some(live), now)
    }

    fn open(&self) -> ExchangeRevocationGuard<'a> {
        let guard = self.bind().expect("verified issuance");
        let now = self.session.token_issued_at;
        self.check(guard, now, self.live(now))
            .expect("initial sync")
    }
}

#[test]
fn repeated_heartbeats_preserve_the_original_deadline() {
    let access = Access::mobile("inbox");
    let mut guard = access.open();
    for now in [ISSUED, ISSUED + 60, EXPIRES - 1] {
        let mut live = access.live(now);
        live.revoked_through = ISSUED - 1;
        live.identity.principal.revocation_watermark = ISSUED - 1;
        guard = access.check(guard, now, live).expect("fresh heartbeat");
    }
    assert_eq!(
        access.check(guard, EXPIRES, access.live(EXPIRES)).err(),
        Some(Denial::Rejected)
    );
}

#[test]
fn replaying_the_same_wakes_rejects_clock_rollback_deterministically() {
    let replay = || {
        let access = Access::mobile("clock");
        let mut guard = access.open();
        for now in [ISSUED + 10, ISSUED + 10, ISSUED + 40] {
            guard = access
                .check(guard, now, access.live(now))
                .expect("ordered wake");
        }
        let earlier = ISSUED + 39;
        access.check(guard, earlier, access.live(earlier)).err()
    };
    let outcome = replay();
    assert_eq!(outcome, Some(Denial::Rejected));
    assert_eq!(replay(), outcome);
}

#[test]
fn wake_requires_a_complete_snapshot_for_the_current_second() {
    let access = Access::mobile("wake");
    let now = ISSUED + 10;
    let mut stale = access.live(now);
    stale.identity.checked_at -= 1;
    for snapshot in [None, Some(stale)] {
        let result = access.open().check(
            &access.profile,
            &access.policy,
            access.request,
            snapshot,
            now,
        );
        assert_eq!(result.err(), Some(Denial::Rejected));
    }
}

#[test]
fn account_cutoff_ends_existing_access_but_allows_later_issuance() {
    let mut access = Access::mobile("before-reset");
    let guard = access.open();
    let mut reset = access.live(ISSUED + 1);
    reset.revoked_through = ISSUED;
    assert_eq!(
        access.check(guard, ISSUED + 1, reset).err(),
        Some(Denial::Rejected)
    );

    access.session.session_id = "after-reset";
    access.session.token_issued_at = ISSUED + 2;
    access.binding.session_handle = [8; 16];
    access.binding.token_epoch += 1;
    let mut guard = access.bind().expect("new sign-in");
    for now in [ISSUED + 2, ISSUED + 60] {
        let mut live = access.live(now);
        live.revoked_through = ISSUED;
        live.identity.principal.password_changed_at = Some(ISSUED);
        guard = access.check(guard, now, live).expect("post-reset sync");
    }
}

#[test]
fn grant_must_match_at_issuance_and_on_every_wake() {
    let mut access = Access::mobile("delegated");
    let original = access.grant;
    access.grant.tenant_id += 1;
    assert_eq!(access.bind().err(), Some(Denial::Rejected));
    access.grant = original;
    access.grant.key.scope = ResourceScope::User(original.key.actor);
    assert_eq!(access.bind().err(), Some(Denial::Rejected));
    access.grant = original;

    let now = ISSUED + 60;
    let changes: &[fn(&mut MailboxGrant)] = &[
        |g| g.tenant_id += 1,
        |g| g.company_id += 1,
        |g| g.key.actor = ActorId::new(42).expect("other actor"),
        |g| g.key.scope = ResourceScope::Mailbox(MailboxId::new(53).expect("other mailbox")),
        |g| g.key.generation.0 += 1,
    ];
    for (case, change) in changes.iter().enumerate() {
        let mut live = access.live(now);
        change(&mut live.identity.grant);
        assert_eq!(
            access.check(access.open(), now, live).err(),
            Some(Denial::Rejected),
            "grant change {case}"
        );
    }

    let guard = access.open();
    access.policy.tenant_id += 1;
    assert_eq!(
        access.check(guard, now, access.live(now)).err(),
        Some(Denial::Rejected)
    );
}

#[test]
fn blocking_legacy_auth_ends_an_already_qualified_sync() {
    let mut access = Access::mobile("legacy-sync");
    access.session.mechanism = AuthMechanism::BasicOverTls;
    access.request.mechanism = AuthMechanism::BasicOverTls;
    access.profile.basic_over_tls = access.profile.oauth2_bearer.take();
    access.profile.allow_legacy_basic = true;
    access.policy.block_legacy_auth = false;
    let guard = access.open();

    access.policy.block_legacy_auth = true;
    let now = ISSUED + 10;
    assert_eq!(
        access.check(guard, now, access.live(now)).err(),
        Some(Denial::Rejected)
    );
}

#[test]
fn revocation_and_expiry_take_precedence_over_lost_client_evidence() {
    let decision = |now, change: fn(&mut LiveAuthority<'_>)| {
        let mut access = Access::mobile("qualification");
        let guard = access.open();
        access
            .profile
            .oauth2_bearer
            .as_mut()
            .expect("bearer")
            .ios_outlook = Qualification::Untested;
        let mut live = access.live(now);
        change(&mut live);
        access.check(guard, now, live).err()
    };
    let before = EXPIRES - 1;
    assert_eq!(decision(before, |_| {}), Some(Denial::Unqualified));
    assert_eq!(decision(EXPIRES, |_| {}), Some(Denial::Rejected));
    assert_eq!(
        decision(before, |l| l.session_revoked = true),
        Some(Denial::Rejected)
    );
    assert_eq!(
        decision(before, |l| l.ad_enabled = false),
        Some(Denial::Rejected)
    );
    assert_eq!(
        decision(before, |live| {
            live.identity.principal.revocation_watermark = ISSUED;
        }),
        Some(Denial::Rejected)
    );
    assert_eq!(
        decision(before, |live| {
            live.identity.principal.session_revoked_at = Some(ISSUED);
        }),
        Some(Denial::Rejected)
    );
}

#[test]
fn neither_feed_can_cover_a_stale_future_or_preissuance_read() {
    assert_eq!(MAX_WATERMARK_TTL_SECS, 300);
    let mut access = Access::mobile("feed-refresh");
    access.policy.watermark_ttl_secs = MAX_WATERMARK_TTL_SECS;
    let last_fresh = ISSUED + MAX_WATERMARK_TTL_SECS - 1;
    for ad in [true, false] {
        for (now, at) in [
            (ISSUED + 1, ISSUED - 1),
            (last_fresh + 1, ISSUED),
            (last_fresh + 1, last_fresh + 2),
            (last_fresh + 1, u64::MAX),
        ] {
            let mut guard = access.open();
            if now > last_fresh {
                let mut live = access.live(last_fresh);
                live.ad_watermark_at = ISSUED;
                live.token_watermark_at = ISSUED;
                guard = access.check(guard, last_fresh, live).expect("within TTL");
            }
            let mut live = access.live(now);
            if ad {
                live.ad_watermark_at = at;
            } else {
                live.token_watermark_at = at;
            }
            assert_eq!(
                access.check(guard, now, live).err(),
                Some(Denial::Rejected),
                "ad={ad}, now={now}, watermark={at}"
            );
        }
    }
}

#[test]
fn long_session_ids_and_full_width_bindings_never_alias() {
    let prefix = "sync".repeat(256);
    let original = format!("{prefix}-a");
    let other = format!("{prefix}-b");
    for suffix in [" ", "\0tail"] {
        let invalid = format!("{original}{suffix}");
        assert_eq!(
            Access::mobile(&invalid).bind().err(),
            Some(Denial::Rejected)
        );
    }
    let access = Access::mobile(&original);
    let now = ISSUED + 1;
    let mut live = access.live(now);
    live.identity.principal.session_id = &other;
    assert_eq!(
        access.check(access.open(), now, live).err(),
        Some(Denial::Rejected)
    );

    let changes: &[fn(&mut LiveAuthority<'_>)] = &[
        |l| l.binding.session_handle[15] ^= 1,
        |l| l.binding.ad_epoch += 1_i64 << 32,
        |l| l.binding.token_epoch += 1_i64 << 32,
        |l| l.identity.grant.key.generation.0 += 1_u64 << 32,
        |l| l.binding.client = Client::AndroidOutlook,
    ];
    for (case, change) in changes.iter().enumerate() {
        let mut live = access.live(now);
        change(&mut live);
        assert_eq!(
            access.check(access.open(), now, live).err(),
            Some(Denial::Rejected),
            "binding change {case}"
        );
    }
}

#[test]
fn maximum_valid_values_do_not_wrap_or_admit_reserved_values() {
    let mut access = Access::mobile("limits");
    access.session.token_issued_at = MAX_EXPIRY - 2;
    access.session.expires_at = MAX_EXPIRY;
    access.binding.ad_epoch = i64::MAX - 1;
    access.binding.token_epoch = i64::MAX - 1;
    access.grant.key.generation = Generation(u64::MAX - 1);
    access.policy.watermark_ttl_secs = 1;
    let now = MAX_EXPIRY - 1;
    let guard = access
        .check(access.open(), now, access.live(now))
        .expect("last valid second");
    assert_eq!(
        access.check(guard, u64::MAX, access.live(u64::MAX)).err(),
        Some(Denial::Rejected)
    );

    for ttl in [0, MAX_WATERMARK_TTL_SECS + 1, u64::MAX] {
        let mut policy = access.policy;
        policy.watermark_ttl_secs = ttl;
        let result = access.open().check(
            &access.profile,
            &policy,
            access.request,
            Some(access.live(now)),
            now,
        );
        assert_eq!(result.err(), Some(Denial::Rejected), "ttl={ttl}");
    }
    let binding = access.binding;
    for epoch in [i64::MIN, 0, i64::MAX] {
        access.binding = RevocationBinding {
            ad_epoch: epoch,
            ..binding
        };
        assert_eq!(access.bind().err(), Some(Denial::Rejected));
        access.binding = RevocationBinding {
            token_epoch: epoch,
            ..binding
        };
        assert_eq!(access.bind().err(), Some(Denial::Rejected));
    }
    access.binding = binding;
    access.binding.session_handle = [0; 16];
    assert_eq!(access.bind().err(), Some(Denial::Rejected));
    access.binding = binding;
    access.grant.key.generation = Generation(u64::MAX);
    assert_eq!(access.bind().err(), Some(Denial::Rejected));
    access.grant.key.generation = Generation(1);
    for expiry in [MAX_EXPIRY + 1, u64::MAX] {
        access.session.expires_at = expiry;
        assert_eq!(access.bind().err(), Some(Denial::Rejected));
    }
}
