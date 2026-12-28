//! Exchange client qualification across sign-in, sync and subsequent heartbeats (#1552).

use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{ActorId, Generation, MailboxId},
};
use setjoin_identity::{
    auth_profile_qualification_guard::{
        AuthProfileQualificationGuard as Guard, Client, Denial, Live, MailboxGrant,
    },
    exchange_auth_profile::{
        AuthMechanism, AuthProfile, ClientEvidence, EvidenceRef, ExchangeProtocol, LivePrincipal,
        Qualification, Request, Transport, VerifiedSession,
    },
};

const ISSUED: u64 = 1_800_000_000;
const WAKE: u64 = ISSUED + 60;
const EXPIRES: u64 = ISSUED + 300;

struct SignIn<'a> {
    profile: AuthProfile<'static>,
    request: Request,
    session: VerifiedSession<'a>,
    grant: MailboxGrant,
    principal: LivePrincipal<'a>,
}

impl<'a> SignIn<'a> {
    fn new(session_id: &'a str) -> Self {
        let tenant_id = 11;
        let user_id = ActorId::new(22).expect("valid actor");
        let protocol = ExchangeProtocol::Eas;
        let mechanism = AuthMechanism::OAuth2Bearer;
        let qualified = Qualification::Qualified(EvidenceRef::new("mobile-run").expect("run ID"));
        Self {
            profile: AuthProfile {
                tenant_enabled: true,
                protocol_enabled: true,
                oauth2_bearer: Some(ClientEvidence {
                    android_outlook: qualified,
                    ios_outlook: qualified,
                    ..ClientEvidence::default()
                }),
                ..AuthProfile::disabled(tenant_id, protocol)
            },
            request: Request {
                protocol,
                mechanism,
                transport: Transport::VerifiedTls12OrLater,
            },
            session: VerifiedSession {
                tenant_id,
                user_id,
                session_id,
                mechanism,
                token_issued_at: ISSUED,
                expires_at: EXPIRES,
            },
            grant: MailboxGrant {
                tenant_id,
                company_id: 33,
                key: AuthorityKey {
                    actor: user_id,
                    scope: ResourceScope::Mailbox(MailboxId::new(44).expect("valid mailbox")),
                    generation: Generation(55),
                },
            },
            principal: LivePrincipal {
                tenant_id,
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
        }
    }

    fn live(&self, checked_at: u64) -> Live<'a> {
        Live {
            principal: self.principal,
            grant: self.grant,
            checked_at,
        }
    }

    fn bind(&self, client: Client) -> Result<Guard<'a>, Denial> {
        Guard::bind(client, self.request.protocol, self.session, self.grant)
    }

    fn check_at(&self, guard: Guard<'a>, now: u64) -> Result<Guard<'a>, Denial> {
        guard.check(&self.profile, self.request, Some(self.live(now)), now)
    }

    fn first_sync(&self, client: Client) -> Guard<'a> {
        let guard = self.bind(client).expect("valid issuance");
        self.check_at(guard, self.session.token_issued_at)
            .expect("qualified first sync")
    }
}

#[test]
fn mobile_clients_recheck_their_own_evidence_after_a_policy_update() {
    let mut sign_in = SignIn::new("mobile");
    let android = sign_in.first_sync(Client::AndroidOutlook);
    let ios = sign_in.first_sync(Client::IosOutlook);
    let probe = sign_in.bind(Client::IosMailProbe).expect("valid issuance");
    let mut evidence = sign_in.profile.oauth2_bearer.expect("listed");
    evidence.android_outlook = Qualification::Unsupported;
    evidence.ios_native_mail = evidence.ios_outlook;
    sign_in.profile.oauth2_bearer = Some(evidence);

    assert_eq!(
        sign_in.check_at(android, WAKE).err(),
        Some(Denial::Unqualified)
    );
    let ios = sign_in
        .check_at(ios, WAKE)
        .expect("iOS Outlook stays qualified");
    let probe = sign_in
        .check_at(probe, WAKE)
        .expect("native Mail now has evidence");

    evidence.ios_native_mail = Qualification::Untested;
    sign_in.profile.oauth2_bearer = Some(evidence);
    for (guard, expected) in [(ios, Ok(())), (probe, Err(Denial::Unqualified))] {
        assert_eq!(sign_in.check_at(guard, EXPIRES - 1).map(|_| ()), expected);
    }
}

#[test]
fn changing_to_another_enabled_route_requires_a_new_sign_in() {
    let mut sign_in = SignIn::new("desktop");
    let desktop = ClientEvidence {
        outlook_2024_ltsc: Qualification::Qualified(
            EvidenceRef::new("desktop-run").expect("run ID"),
        ),
        ..ClientEvidence::default()
    };
    sign_in.profile.oauth2_bearer = Some(desktop);
    sign_in.profile.negotiate_ntlm = Some(desktop);
    sign_in.profile.protocol = ExchangeProtocol::MapiHttp;
    sign_in.request.protocol = ExchangeProtocol::MapiHttp;
    sign_in.principal.protocol = ExchangeProtocol::MapiHttp;
    let client = Client::Outlook2024Ltsc;
    let bearer = sign_in.first_sync(client);
    sign_in.request.mechanism = AuthMechanism::NegotiateNtlm;
    assert_eq!(sign_in.check_at(bearer, WAKE).err(), Some(Denial::Rejected));

    sign_in.session.mechanism = AuthMechanism::NegotiateNtlm;
    let negotiated = sign_in.first_sync(client);
    sign_in.profile.protocol = ExchangeProtocol::Ews;
    sign_in.request.protocol = ExchangeProtocol::Ews;
    sign_in.principal.protocol = ExchangeProtocol::Ews;
    assert_eq!(
        sign_in.check_at(negotiated, WAKE).err(),
        Some(Denial::Rejected)
    );
    sign_in.first_sync(client);
}

#[test]
fn basic_requires_continued_opt_in_and_verified_transport_even_with_evidence() {
    let mut sign_in = SignIn::new("legacy-mobile");
    sign_in.session.mechanism = AuthMechanism::BasicOverTls;
    sign_in.request.mechanism = AuthMechanism::BasicOverTls;
    sign_in.profile.basic_over_tls = sign_in.profile.oauth2_bearer.take();
    sign_in.profile.allow_legacy_basic = true;
    let client = Client::IosOutlook;
    let transport = sign_in.first_sync(client);
    let policy = sign_in.first_sync(client);

    sign_in.request.transport = Transport::VerifiedBelowTls12;
    assert_eq!(
        sign_in.check_at(transport, WAKE).err(),
        Some(Denial::Rejected)
    );
    sign_in.request.transport = Transport::VerifiedTls12OrLater;
    sign_in.profile.allow_legacy_basic = false;
    assert_eq!(sign_in.check_at(policy, WAKE).err(), Some(Denial::Rejected));
}

#[test]
fn grants_cannot_cross_tenants_or_scopes_at_issuance_or_on_wake() {
    let mut sign_in = SignIn::new("mailbox");
    let client = Client::AndroidOutlook;
    let original = sign_in.grant;
    sign_in.grant.tenant_id = 12;
    assert_eq!(sign_in.bind(client).err(), Some(Denial::Rejected));
    sign_in.grant = original;
    sign_in.grant.key.scope = ResourceScope::User(original.key.actor);
    assert_eq!(sign_in.bind(client).err(), Some(Denial::Rejected));
    sign_in.grant = original;

    // Each replacement keeps the low 32 bits of the original identifier.
    let high = 1_i64 << 32;
    let mut foreign = sign_in.live(WAKE);
    foreign.grant.tenant_id += high;
    let mut company = sign_in.live(WAKE);
    company.grant.company_id += high;
    let mut actor = sign_in.live(WAKE);
    actor.grant.key.actor = ActorId::new(high + 22).expect("valid actor");
    let mut mailbox = sign_in.live(WAKE);
    mailbox.grant.key.scope =
        ResourceScope::Mailbox(MailboxId::new(high + 44).expect("valid mailbox"));
    let mut renewed = sign_in.live(WAKE);
    renewed.grant.key.generation = Generation((1_u64 << 32) + 55);
    let mut foreign_user = sign_in.live(WAKE);
    foreign_user.principal.tenant_id += high;
    for (case, live) in [
        ("tenant", foreign),
        ("company", company),
        ("actor", actor),
        ("mailbox", mailbox),
        ("generation", renewed),
        ("principal", foreign_user),
    ] {
        let guard = sign_in.first_sync(client);
        let result = guard.check(&sign_in.profile, sign_in.request, Some(live), WAKE);
        assert_eq!(result.err(), Some(Denial::Rejected), "{case}");
    }
}

#[test]
fn revocation_and_expiry_take_precedence_over_withdrawn_evidence() {
    let mut sign_in = SignIn::new("cutoffs");
    sign_in.principal.password_changed_at = Some(ISSUED - 1);
    sign_in.principal.revocation_watermark = ISSUED - 1;
    let withdrawn = AuthProfile {
        oauth2_bearer: Some(ClientEvidence::default()),
        ..sign_in.profile
    };
    let check = |now, live| {
        let guard = sign_in.first_sync(Client::IosOutlook);
        guard.check(&withdrawn, sign_in.request, live, now).err()
    };
    assert_eq!(
        check(EXPIRES - 1, Some(sign_in.live(EXPIRES - 1))),
        Some(Denial::Unqualified)
    );
    assert_eq!(
        check(EXPIRES, Some(sign_in.live(EXPIRES))),
        Some(Denial::Rejected)
    );
    assert_eq!(check(WAKE, None), Some(Denial::Rejected));
    let mut revoked = sign_in.live(WAKE);
    revoked.principal.session_revoked_at = Some(WAKE);
    let mut reset = sign_in.live(WAKE);
    reset.principal.password_changed_at = Some(ISSUED);
    let mut invalidated = sign_in.live(WAKE);
    invalidated.principal.revocation_watermark = ISSUED;
    for live in [revoked, reset, invalidated] {
        assert_eq!(check(WAKE, Some(live)), Some(Denial::Rejected));
    }
}

#[test]
fn identical_heartbeat_sequences_enforce_the_latest_successful_time() {
    let sign_in = SignIn::new("heartbeat");
    let replay = |now, checked_at| {
        let mut guard = sign_in.first_sync(Client::AndroidOutlook);
        for at in [WAKE, WAKE, EXPIRES - 1] {
            guard = sign_in
                .check_at(guard, at)
                .expect("fresh heartbeat within lifetime");
        }
        guard
            .check(
                &sign_in.profile,
                sign_in.request,
                Some(sign_in.live(checked_at)),
                now,
            )
            .map(|_| ())
    };
    let last = EXPIRES - 1;
    for (now, checked_at, expected) in [
        (last, last, Ok(())),
        (WAKE, WAKE, Err(Denial::Rejected)),
        (last, WAKE, Err(Denial::Rejected)),
        (last, EXPIRES, Err(Denial::Rejected)),
        (EXPIRES, EXPIRES, Err(Denial::Rejected)),
    ] {
        let first = replay(now, checked_at);
        assert_eq!(first, expected, "now={now}, checked_at={checked_at}");
        assert_eq!(replay(now, checked_at), first);
    }
}

#[test]
fn sync_continues_across_the_32_bit_timestamp_boundary() {
    let mut sign_in = SignIn::new("long-lived");
    let rollover = u64::from(u32::MAX) + 1;
    sign_in.session.token_issued_at = rollover - 1;
    sign_in.session.expires_at = rollover + 60;
    sign_in.grant.key.generation = Generation(rollover);
    let guard = sign_in.first_sync(Client::AndroidOutlook);
    let guard = sign_in.check_at(guard, rollover).expect("next second");
    let guard = sign_in
        .check_at(guard, rollover + 59)
        .expect("last valid second");
    assert_eq!(
        sign_in.check_at(guard, rollover + 60).err(),
        Some(Denial::Rejected)
    );
}

#[test]
fn final_representable_second_never_wraps_or_extends_the_session() {
    let mut sign_in = SignIn::new("limits");
    let client = Client::AndroidOutlook;
    sign_in.grant.key.generation = Generation(u64::MAX);
    sign_in.session.expires_at = u64::MAX;
    sign_in.session.token_issued_at = u64::MAX - 1;
    let guard = sign_in.first_sync(client);
    assert_eq!(
        sign_in.check_at(guard, u64::MAX).err(),
        Some(Denial::Rejected)
    );

    sign_in.session.token_issued_at = u64::MAX;
    for expiry in [u64::MAX, 0, 1] {
        sign_in.session.expires_at = expiry;
        assert_eq!(sign_in.bind(client).err(), Some(Denial::Rejected));
    }
}

#[test]
fn long_session_ids_must_match_through_the_last_byte() {
    let prefix = "s".repeat(4096);
    let original = format!("{prefix}a");
    let other = format!("{prefix}b");
    let sign_in = SignIn::new(&original);
    for replacement in [prefix.as_str(), other.as_str()] {
        let guard = sign_in.first_sync(Client::IosOutlook);
        let mut live = sign_in.live(WAKE);
        live.principal.session_id = replacement;
        let result = guard.check(&sign_in.profile, sign_in.request, Some(live), WAKE);
        assert_eq!(result.err(), Some(Denial::Rejected));
    }
}
