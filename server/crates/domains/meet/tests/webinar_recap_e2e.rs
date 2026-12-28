//! Registration and per-source recap decisions through the public Meet API.

use setjoin_meet::artifact_authz::{Permissions, SessionState};
use setjoin_meet::host_transfer_guard::Membership;
use setjoin_meet::webinar_recap_guard::{
    ArchiveItem, Binding, Principal, Purpose, ReadAction, RecapGrant, Role, Scope,
    Source::{self, Recording, Transcript},
    Token,
};
use setjoin_meet::webinar_recap_scope_guard::{
    Account, Denial, RegistrationGrant, RegistrationWindow, Scoped,
};
use Denial::{Forbidden, InvalidContext};

const ACCOUNT: Account = Account {
    mailbox_id: 11,
    company_id: 12,
};
const MEMBER: Binding = Binding {
    scope: Scope {
        tenant_id: 21,
        meeting_id: 22,
        owner_id: 23,
        generation: 4,
    },
    principal_id: 31,
    role: Role::Attendee,
};

struct Webinar {
    actor: Scoped<Principal>,
    window: Scoped<RegistrationWindow>,
    registration: Scoped<RegistrationGrant>,
    item: Scoped<ArchiveItem>,
    token: Scoped<Token>,
    grant: Scoped<RecapGrant>,
}

impl Webinar {
    fn new(account: Account, binding: Binding, source: Source) -> Self {
        let scope = binding.scope;
        Self {
            actor: Scoped {
                account,
                value: Principal {
                    binding,
                    membership: Membership::TenantMember,
                    state: SessionState::Active,
                },
            },
            window: Scoped {
                account,
                value: RegistrationWindow { scope, open: true },
            },
            registration: Scoped {
                account,
                value: RegistrationGrant {
                    binding,
                    state: SessionState::Active,
                    issued_at_secs: 100,
                    expires_at_secs: 200,
                },
            },
            item: Scoped {
                account,
                value: ArchiveItem {
                    scope,
                    source,
                    state: SessionState::Active,
                    tenant_recording_consent: true,
                },
            },
            token: Scoped {
                account,
                value: Token {
                    binding,
                    purpose: Purpose::Read(ReadAction::Recap, source),
                    revoked: false,
                    issued_at_secs: 300,
                    expires_at_secs: 400,
                },
            },
            grant: Scoped {
                account,
                value: RecapGrant {
                    binding,
                    source,
                    active: true,
                    permissions: Permissions {
                        recording_view: matches!(source, Recording(_)),
                        transcript_view: matches!(source, Transcript(_)),
                        ..Permissions::default()
                    },
                    recap: true,
                    search: false,
                },
            },
        }
    }

    fn register(&self, now: i64) -> Result<(), Denial> {
        self.actor
            .authorize_registration(&self.window, Some(&self.registration), now)
    }

    fn recap(&self, now: i64) -> Result<(), Denial> {
        self.actor
            .authorize_recap(&self.item, &self.token, Some(&self.grant), now)
    }
}

#[test]
fn registration_closes_before_recordings_and_transcripts_become_available() {
    for role in [Role::Attendee, Role::Presenter] {
        for source in [Recording(41), Transcript(41)] {
            let mut event = Webinar::new(ACCOUNT, Binding { role, ..MEMBER }, source);
            assert_eq!(event.register(100), Ok(()));
            event.window.value.open = false;
            assert_eq!(event.register(150), Err(Forbidden));
            assert_eq!(event.recap(299), Err(Forbidden));
            assert_eq!(event.recap(300), Ok(()));

            event.item.value.tenant_recording_consent = false;
            match source {
                Recording(_) => assert_eq!(event.recap(301), Err(Forbidden)),
                Transcript(_) => assert_eq!(event.recap(301), Ok(())),
            }
            event.item.value.tenant_recording_consent = true;
            event.item.value.state = SessionState::RetentionExpired;
            assert_eq!(event.recap(302), Err(Forbidden));
        }
    }
}

#[test]
fn registration_and_search_cannot_replace_current_recap_and_view_grants() {
    let mut event = Webinar::new(ACCOUNT, MEMBER, Transcript(42));
    let actor = &event.actor;
    assert_eq!(
        actor.authorize_registration(&event.window, None, 100),
        Err(Forbidden)
    );
    assert_eq!(event.register(100), Ok(()));
    assert_eq!(
        actor.authorize_recap(&event.item, &event.token, None, 300),
        Err(Forbidden)
    );

    event.grant.value.search = true;
    event.grant.value.recap = false;
    assert_eq!(event.recap(300), Err(Forbidden));
    event.grant.value.recap = true;
    event.token.value.purpose = Purpose::Read(ReadAction::Search, Transcript(42));
    assert_eq!(event.recap(301), Err(Forbidden));
    event.token.value.purpose = Purpose::Read(ReadAction::Recap, Transcript(42));
    assert_eq!(event.recap(302), Ok(()));

    event.grant.value.permissions.recording_view = true;
    event.grant.value.permissions.transcript_view = false;
    assert_eq!(event.recap(303), Err(Forbidden));
    event.grant.value.permissions.transcript_view = true;
    assert_eq!(event.recap(304), Ok(()));
    event.grant.value.active = false;
    assert_eq!(event.recap(305), Err(Forbidden));
}

#[test]
fn matching_low_bits_cannot_substitute_foreign_facts_or_stale_grants() {
    const HIGH_BIT: i64 = 1 << 32;
    let local = Webinar::new(ACCOUNT, MEMBER, Recording(41));
    let scope = MEMBER.scope;
    let mailbox = Account {
        mailbox_id: ACCOUNT.mailbox_id + HIGH_BIT,
        ..ACCOUNT
    };
    let company = Account {
        company_id: ACCOUNT.company_id + HIGH_BIT,
        ..ACCOUNT
    };
    let tenant = Scope {
        tenant_id: scope.tenant_id + HIGH_BIT,
        ..scope
    };
    let meeting = Scope {
        meeting_id: scope.meeting_id + HIGH_BIT,
        ..scope
    };
    let owner = Scope {
        owner_id: scope.owner_id + HIGH_BIT,
        ..scope
    };
    let generation = Scope {
        generation: scope.generation + HIGH_BIT,
        ..scope
    };
    for (account, scope) in [
        (mailbox, scope),
        (company, scope),
        (ACCOUNT, tenant),
        (ACCOUNT, meeting),
        (ACCOUNT, owner),
        (ACCOUNT, generation),
    ] {
        let other = Webinar::new(account, Binding { scope, ..MEMBER }, Recording(41));
        assert_eq!(other.register(100), Ok(()));
        assert_eq!(other.recap(300), Ok(()));
        let actor = &local.actor;
        for (window, grant) in [
            (&other.window, &local.registration),
            (&local.window, &other.registration),
        ] {
            assert_eq!(
                actor.authorize_registration(window, Some(grant), 100),
                Err(Forbidden)
            );
        }
        for (item, token, grant) in [
            (&other.item, &local.token, &local.grant),
            (&local.item, &other.token, &local.grant),
            (&local.item, &local.token, &other.grant),
        ] {
            assert_eq!(
                actor.authorize_recap(item, token, Some(grant), 300),
                Err(Forbidden)
            );
        }
        assert_eq!(local.register(100), Ok(()));
        assert_eq!(local.recap(300), Ok(()));
    }
}

#[test]
fn a_second_registrant_cannot_reuse_another_members_authority() {
    let first = Webinar::new(ACCOUNT, MEMBER, Recording(41));
    let second = Binding {
        principal_id: MEMBER.principal_id + (1_i64 << 32),
        ..MEMBER
    };
    let mut peer = Webinar::new(ACCOUNT, second, Recording(41));
    assert_eq!(first.register(100), Ok(()));
    assert_eq!(
        peer.actor
            .authorize_registration(&peer.window, Some(&first.registration), 101),
        Err(Forbidden)
    );
    assert_eq!(peer.register(101), Ok(()));
    assert_eq!(
        peer.actor
            .authorize_recap(&peer.item, &first.token, Some(&peer.grant), 300),
        Err(Forbidden)
    );
    assert_eq!(
        peer.actor
            .authorize_recap(&peer.item, &peer.token, Some(&first.grant), 300),
        Err(Forbidden)
    );
    assert_eq!(peer.recap(300), Ok(()));
    peer.actor.value.membership = Membership::External;
    assert_eq!(peer.recap(301), Err(Forbidden));
    assert_eq!(first.recap(301), Ok(()));
}

#[test]
fn regrant_requires_fresh_authority_even_for_the_same_presenter() {
    let presenter = Binding {
        role: Role::Presenter,
        ..MEMBER
    };
    let mut old = Webinar::new(ACCOUNT, presenter, Transcript(42));
    assert_eq!(old.register(100), Ok(()));
    assert_eq!(old.recap(300), Ok(()));
    old.actor.value.state = SessionState::Revoked;
    assert_eq!(old.recap(301), Err(Forbidden));

    let mut renewed = presenter;
    renewed.scope.generation += 1;
    let current = Webinar::new(ACCOUNT, renewed, Transcript(42));
    let actor = &current.actor;
    assert_eq!(
        actor.authorize_recap(&current.item, &old.token, Some(&current.grant), 302),
        Err(Forbidden)
    );
    assert_eq!(
        actor.authorize_recap(&current.item, &current.token, Some(&old.grant), 302),
        Err(Forbidden)
    );
    assert_eq!(current.recap(302), Ok(()));
}

#[test]
fn revocation_blocks_live_access_and_expiry_does_not_reveal_the_reason() {
    let mut event = Webinar::new(ACCOUNT, MEMBER, Recording(41));
    assert_eq!(event.register(199), Ok(()));
    event.registration.value.state = SessionState::Revoked;
    assert_eq!(event.register(199), Err(Forbidden));
    assert_eq!(event.register(200), Err(Forbidden));
    assert_eq!(event.recap(399), Ok(()));
    event.token.value.revoked = true;
    assert_eq!(event.recap(399), Err(Forbidden));
    assert_eq!(event.recap(400), Err(Forbidden));

    event.actor.value.binding.principal_id = 0;
    assert_eq!(event.register(200), Err(InvalidContext));
    assert_eq!(event.recap(400), Err(InvalidContext));
}

#[test]
fn half_open_intervals_never_wrap_or_clip_at_clock_limits() {
    let mut event = Webinar::new(ACCOUNT, MEMBER, Transcript(i64::MAX));
    let last = i64::MAX - 1;
    for (start, end, now, expected) in [
        (1, i64::MAX, i64::MIN, Err(Forbidden)),
        (1, i64::MAX, 1, Ok(())),
        (last, i64::MAX, last - 1, Err(Forbidden)),
        (last, i64::MAX, last, Ok(())),
        (last, i64::MAX, i64::MAX, Err(Forbidden)),
        (last, last, last, Err(Forbidden)),
        (i64::MAX, i64::MIN, i64::MAX, Err(Forbidden)),
        (i64::MIN, i64::MAX, 1, Err(Forbidden)),
        (0, i64::MAX, 1, Err(Forbidden)),
    ] {
        event.registration.value.issued_at_secs = start;
        event.registration.value.expires_at_secs = end;
        event.token.value.issued_at_secs = start;
        event.token.value.expires_at_secs = end;
        assert_eq!(
            event.register(now),
            expected,
            "registration {start}..{end} at {now}"
        );
        assert_eq!(event.recap(now), expected, "recap {start}..{end} at {now}");
    }
}

#[test]
fn mixed_recap_retries_preserve_every_decision_and_the_full_source_id() {
    let recording = Webinar::new(ACCOUNT, MEMBER, Recording(41));
    let transcript = Webinar::new(ACCOUNT, MEMBER, Transcript(41));
    let other = Webinar::new(ACCOUNT, MEMBER, Recording((1_i64 << 32) + 41));
    let actor = &recording.actor;
    let requests = [
        (&recording.item, &recording.token, &recording.grant),
        (&transcript.item, &recording.token, &transcript.grant),
        (&recording.item, &other.token, &recording.grant),
        (&recording.item, &recording.token, &other.grant),
        (&other.item, &other.token, &other.grant),
        (&transcript.item, &transcript.token, &transcript.grant),
    ];
    let replay = || {
        requests.map(|(item, token, grant)| actor.authorize_recap(item, token, Some(grant), 300))
    };
    let first = replay();
    assert_eq!(
        first,
        [
            Ok(()),
            Err(Forbidden),
            Err(Forbidden),
            Err(Forbidden),
            Ok(()),
            Ok(())
        ]
    );
    assert_eq!(replay(), first);
}
