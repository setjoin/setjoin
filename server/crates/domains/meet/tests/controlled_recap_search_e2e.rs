//! Controlled recap search (#1194) through Meet's per-source authorization boundary.

use setjoin_meet::artifact_authz::{Permissions, SessionState};
use setjoin_meet::host_transfer_guard::Membership;
use setjoin_meet::webinar_recap_guard::{
    ArchiveItem, Binding,
    Denial::{self, Forbidden, InvalidScope, InvalidToken},
    Principal, Purpose,
    ReadAction::{Recap, Search},
    RecapGrant, Role, Scope,
    Source::{self, Recording, Transcript},
    Token,
};
use setjoin_meet::webinar_recap_scope_guard::{Account, Denial as RecapDenial, Scoped};

const MEMBER: Binding = Binding {
    scope: Scope {
        tenant_id: 11,
        meeting_id: 12,
        owner_id: 13,
        generation: 14,
    },
    principal_id: 15,
    role: Role::Attendee,
};
const VIEWER: Principal = Principal {
    binding: MEMBER,
    membership: Membership::TenantMember,
    state: SessionState::Active,
};

struct Hit {
    item: ArchiveItem,
    token: Token,
    grant: RecapGrant,
}

impl Hit {
    fn new(binding: Binding, source: Source) -> Self {
        Self {
            item: ArchiveItem {
                scope: binding.scope,
                source,
                state: SessionState::Active,
                tenant_recording_consent: true,
            },
            token: Token {
                binding,
                purpose: Purpose::Read(Search, source),
                revoked: false,
                issued_at_secs: 100,
                expires_at_secs: 200,
            },
            grant: RecapGrant {
                binding,
                source,
                active: true,
                permissions: Permissions {
                    recording_view: matches!(source, Recording(_)),
                    transcript_view: matches!(source, Transcript(_)),
                    ..Permissions::default()
                },
                recap: false,
                search: true,
            },
        }
    }

    fn search(&self, viewer: &Principal, now: i64) -> Result<(), Denial> {
        self.item
            .authorize(viewer, &self.token, &self.grant, Search, now)
    }
}

#[test]
fn mixed_hits_recheck_consent_view_and_revocation_before_each_delivery() {
    let mut hits = [
        Hit::new(MEMBER, Recording(21)),
        Hit::new(MEMBER, Transcript(21)),
        Hit::new(MEMBER, Transcript(22)),
    ];
    let search = |hits: &[Hit; 3]| hits.each_ref().map(|hit| hit.search(&VIEWER, 150));
    assert_eq!(search(&hits), [Ok(()); 3]);

    hits[0].item.tenant_recording_consent = false;
    hits[1].item.tenant_recording_consent = false;
    hits[2].grant.active = false;
    assert_eq!(search(&hits), [Err(Forbidden), Ok(()), Err(Forbidden)]);

    hits[0].item.tenant_recording_consent = true;
    hits[1].grant.permissions.transcript_view = false;
    hits[1].grant.permissions.transcript_export = true;
    assert_eq!(search(&hits), [Ok(()), Err(Forbidden), Err(Forbidden)]);

    hits[0].grant.permissions.recording_view = false;
    hits[0].grant.permissions.recording_download = true;
    assert_eq!(search(&hits), [Err(Forbidden); 3]);
}

#[test]
fn search_and_scoped_retrieval_require_independent_purposes_and_grants() {
    let source = Transcript(21);
    let mut hit = Hit::new(MEMBER, source);
    assert_eq!(hit.search(&VIEWER, 100), Ok(()));
    hit.grant.recap = true;
    hit.grant.search = false;
    assert_eq!(hit.search(&VIEWER, 101), Err(Forbidden));
    hit.grant.search = true;
    hit.token.purpose = Purpose::Admission;
    assert_eq!(hit.search(&VIEWER, 102), Err(InvalidToken));
    hit.token.purpose = Purpose::Read(Recap, source);
    assert_eq!(hit.search(&VIEWER, 103), Err(InvalidToken));

    let account = Account {
        mailbox_id: 31,
        company_id: 32,
    };
    let viewer = Scoped {
        account,
        value: VIEWER,
    };
    let item = Scoped {
        account,
        value: hit.item,
    };
    let mut token = Scoped {
        account,
        value: hit.token,
    };
    let mut grant = Scoped {
        account,
        value: hit.grant,
    };
    let recap = |token: &Scoped<Token>, grant: &Scoped<RecapGrant>| {
        viewer.authorize_recap(&item, token, Some(grant), 103)
    };
    assert_eq!(recap(&token, &grant), Ok(()));
    grant.value.recap = false;
    assert_eq!(recap(&token, &grant), Err(RecapDenial::Forbidden));
    grant.value.recap = true;
    grant.account.company_id += 1;
    assert_eq!(recap(&token, &grant), Err(RecapDenial::Forbidden));
    grant.account = account;
    token.account.mailbox_id += 1;
    assert_eq!(recap(&token, &grant), Err(RecapDenial::Forbidden));
    token.account = account;
    token.value.purpose = Purpose::Read(Search, source);
    assert_eq!(recap(&token, &grant), Err(RecapDenial::Forbidden));
}

#[test]
fn search_token_and_grant_are_bound_to_source_kind_and_full_id() {
    let local = Hit::new(MEMBER, Transcript(21));
    for source in [Recording(21), Transcript((1_i64 << 32) + 21)] {
        let mut other = Hit::new(MEMBER, source);
        assert_eq!(other.search(&VIEWER, 150), Ok(()));
        other.grant.permissions.transcript_view = true;
        assert_eq!(
            local
                .item
                .authorize(&VIEWER, &other.token, &local.grant, Search, 150),
            Err(InvalidToken)
        );
        assert_eq!(
            local
                .item
                .authorize(&VIEWER, &local.token, &other.grant, Search, 150),
            Err(InvalidScope)
        );
        assert_eq!(local.search(&VIEWER, 150), Ok(()));
    }
}

#[test]
fn foreign_authority_cannot_be_spliced_into_an_otherwise_valid_hit() {
    let scope = MEMBER.scope;
    let mut other = [MEMBER; 5];
    other[0].scope.tenant_id += 1;
    other[1].scope.meeting_id += 1;
    other[2].scope.owner_id += 1;
    other[3].principal_id += 1;
    other[4].role = Role::Presenter;

    for binding in other {
        let peer = Principal { binding, ..VIEWER };
        let foreign = Hit::new(binding, Recording(21));
        assert_eq!(foreign.search(&peer, 150), Ok(()));
        assert_eq!(foreign.search(&VIEWER, 150), Err(InvalidScope));

        let mut local = Hit::new(MEMBER, Recording(21));
        local.token.binding = binding;
        assert_eq!(local.search(&VIEWER, 150), Err(InvalidScope));
        local.token.binding = MEMBER;
        local.grant.binding = binding;
        assert_eq!(local.search(&VIEWER, 150), Err(InvalidScope));
        if binding.scope != scope {
            local.grant.binding = MEMBER;
            local.item.scope = binding.scope;
            assert_eq!(local.search(&VIEWER, 150), Err(InvalidScope));
        }
    }
}

#[test]
fn retries_check_token_lifetime_membership_and_current_archive_state() {
    for source in [Recording(21), Transcript(21)] {
        let mut hit = Hit::new(MEMBER, source);
        assert_eq!(hit.search(&VIEWER, 99), Err(InvalidToken));
        assert_eq!(hit.search(&VIEWER, 100), Ok(()));
        assert_eq!(hit.search(&VIEWER, 199), Ok(()));
        assert_eq!(hit.search(&VIEWER, 200), Err(InvalidToken));

        for membership in [
            Membership::External,
            Membership::GuestAccount,
            Membership::Unverified,
        ] {
            let viewer = Principal {
                membership,
                ..VIEWER
            };
            assert_eq!(hit.search(&viewer, 199), Err(Forbidden), "{membership:?}");
        }
        let revoked = Principal {
            state: SessionState::Revoked,
            ..VIEWER
        };
        assert_eq!(hit.search(&revoked, 199), Err(Forbidden));
        for state in [
            SessionState::Revoked,
            SessionState::OnHold,
            SessionState::Deleted,
            SessionState::RetentionExpired,
        ] {
            hit.item.state = state;
            assert_eq!(hit.search(&VIEWER, 199), Err(Forbidden), "{state:?}");
        }
        hit.item.state = SessionState::Active;
        assert_eq!(hit.search(&VIEWER, 199), Ok(()));
        hit.token.revoked = true;
        assert_eq!(hit.search(&VIEWER, 199), Err(InvalidToken));
    }
}

#[test]
fn regrant_rejects_each_stale_fact_from_the_previous_generation() {
    let old = Hit::new(MEMBER, Transcript(21));
    assert_eq!(old.search(&VIEWER, 150), Ok(()));
    let revoked = Principal {
        state: SessionState::Revoked,
        ..VIEWER
    };
    assert_eq!(old.search(&revoked, 151), Err(Forbidden));

    let mut current = VIEWER;
    current.binding.scope.generation += 1;
    let fresh = Hit::new(current.binding, Transcript(21));
    assert_eq!(old.search(&current, 152), Err(InvalidScope));
    for (item, token, grant) in [
        (&old.item, &fresh.token, &fresh.grant),
        (&fresh.item, &old.token, &fresh.grant),
        (&fresh.item, &fresh.token, &old.grant),
    ] {
        assert_eq!(
            item.authorize(&current, token, grant, Search, 152),
            Err(InvalidScope)
        );
    }
    assert_eq!(fresh.search(&current, 152), Ok(()));
}
