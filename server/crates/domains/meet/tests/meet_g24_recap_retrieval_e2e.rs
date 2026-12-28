//! G24 (#1194) checks a search hit and the subsequent recap read against
//! the same current archive facts, with independent tokens for each operation.

use setjoin_meet::artifact_authz::{Permissions, SessionState};
use setjoin_meet::host_transfer_guard::Membership;
use setjoin_meet::webinar_recap_guard::{
    ArchiveItem, Binding, Denial as SearchDenial, Principal, Purpose,
    ReadAction::{Recap, Search},
    RecapGrant, Role, Scope,
    Source::{self, Recording, Transcript},
    Token,
};
use setjoin_meet::webinar_recap_scope_guard::{Account, Denial as RecapDenial, Scoped};

const ACCOUNT: Account = Account {
    mailbox_id: 11,
    company_id: 12,
};
const MEMBER: Binding = Binding {
    scope: Scope {
        tenant_id: 21,
        meeting_id: 22,
        owner_id: 23,
        generation: 24,
    },
    principal_id: 31,
    role: Role::Attendee,
};

fn scoped<T>(value: T) -> Scoped<T> {
    Scoped {
        account: ACCOUNT,
        value,
    }
}

struct Hit {
    viewer: Scoped<Principal>,
    item: Scoped<ArchiveItem>,
    search_token: Scoped<Token>,
    recap_token: Scoped<Token>,
    grant: Scoped<RecapGrant>,
}

impl Hit {
    fn new(binding: Binding, source: Source) -> Self {
        Self {
            viewer: scoped(Principal {
                binding,
                membership: Membership::TenantMember,
                state: SessionState::Active,
            }),
            item: scoped(ArchiveItem {
                scope: binding.scope,
                source,
                state: SessionState::Active,
                tenant_recording_consent: true,
            }),
            search_token: scoped(Token {
                binding,
                purpose: Purpose::Read(Search, source),
                revoked: false,
                issued_at_secs: 100,
                expires_at_secs: 120,
            }),
            recap_token: scoped(Token {
                binding,
                purpose: Purpose::Read(Recap, source),
                revoked: false,
                issued_at_secs: 110,
                expires_at_secs: 130,
            }),
            grant: scoped(RecapGrant {
                binding,
                source,
                active: true,
                permissions: Permissions {
                    recording_view: matches!(source, Recording(_)),
                    transcript_view: matches!(source, Transcript(_)),
                    ..Permissions::default()
                },
                search: true,
                recap: true,
            }),
        }
    }

    fn search(&self, now: i64) -> Result<(), SearchDenial> {
        self.item.value.authorize(
            &self.viewer.value,
            &self.search_token.value,
            &self.grant.value,
            Search,
            now,
        )
    }

    fn recap(&self, now: i64) -> Result<(), RecapDenial> {
        self.viewer
            .authorize_recap(&self.item, &self.recap_token, Some(&self.grant), now)
    }
}

#[test]
fn search_and_retrieval_have_independent_token_windows_and_revocation() {
    for source in [Recording(41), Transcript(41)] {
        let hit = Hit::new(MEMBER, source);
        assert_eq!(hit.search(100), Ok(()));
        assert_eq!(hit.recap(109), Err(RecapDenial::Forbidden));
        assert_eq!(hit.recap(110), Ok(()));
        assert_eq!(hit.search(119), Ok(()));
        assert_eq!(hit.search(120), Err(SearchDenial::InvalidToken));
        assert_eq!(hit.recap(129), Ok(()));
        assert_eq!(hit.recap(130), Err(RecapDenial::Forbidden));

        let mut revoked_search = Hit::new(MEMBER, source);
        revoked_search.search_token.value.revoked = true;
        assert_eq!(revoked_search.search(115), Err(SearchDenial::InvalidToken));
        assert_eq!(revoked_search.recap(115), Ok(()));
        let mut revoked_recap = Hit::new(MEMBER, source);
        revoked_recap.recap_token.value.revoked = true;
        assert_eq!(revoked_recap.search(115), Ok(()));
        assert_eq!(revoked_recap.recap(115), Err(RecapDenial::Forbidden));
    }
}

#[test]
fn neither_operation_can_borrow_the_other_token_or_grant() {
    let mut hit = Hit::new(MEMBER, Transcript(41));
    assert_eq!(hit.search(110), Ok(()));
    assert_eq!(hit.recap(110), Ok(()));
    std::mem::swap(&mut hit.search_token, &mut hit.recap_token);
    assert_eq!(hit.search(111), Err(SearchDenial::InvalidToken));
    assert_eq!(hit.recap(111), Err(RecapDenial::Forbidden));
    std::mem::swap(&mut hit.search_token, &mut hit.recap_token);

    hit.grant.value.recap = false;
    assert_eq!(hit.search(112), Ok(()));
    assert_eq!(hit.recap(112), Err(RecapDenial::Forbidden));
    hit.grant.value.recap = true;
    hit.grant.value.search = false;
    assert_eq!(hit.search(113), Err(SearchDenial::Forbidden));
    assert_eq!(hit.recap(113), Ok(()));
    assert_eq!(
        hit.viewer
            .authorize_recap(&hit.item, &hit.recap_token, None, 114),
        Err(RecapDenial::Forbidden)
    );
}

#[test]
fn mixed_hits_recheck_each_source_between_search_and_retrieval() {
    let mut hits = [
        Hit::new(MEMBER, Recording(41)),
        Hit::new(MEMBER, Transcript(41)),
        Hit::new(MEMBER, Transcript(42)),
        Hit::new(MEMBER, Recording(42)),
    ];
    assert_eq!(hits.each_ref().map(|hit| hit.search(100)), [Ok(()); 4]);

    for hit in &mut hits {
        hit.item.value.tenant_recording_consent = false;
    }
    hits[2].item.value.state = SessionState::OnHold;
    let denied = Err(RecapDenial::Forbidden);
    assert_eq!(
        hits.each_ref().map(|hit| hit.recap(110)),
        [denied, Ok(()), denied, denied]
    );

    hits[0].item.value.tenant_recording_consent = true;
    hits[1].grant.value.active = false;
    hits[2].item.value.state = SessionState::Active;
    hits[3].item.value.tenant_recording_consent = true;
    hits[3].grant.value.permissions.recording_view = false;
    hits[3].grant.value.permissions.recording_download = true;
    assert_eq!(
        hits.each_ref().map(|hit| hit.recap(111)),
        [Ok(()), denied, Ok(()), denied]
    );
    let hidden = Err(SearchDenial::Forbidden);
    assert_eq!(
        hits.each_ref().map(|hit| hit.search(112)),
        [Ok(()), hidden, Ok(()), hidden]
    );
}

#[test]
fn an_earlier_hit_cannot_outlive_membership_or_retention() {
    for source in [Recording(41), Transcript(41)] {
        let mut hit = Hit::new(MEMBER, source);
        assert_eq!(hit.search(100), Ok(()));
        assert_eq!(hit.recap(110), Ok(()));

        hit.viewer.value.membership = Membership::External;
        assert_eq!(hit.recap(111), Err(RecapDenial::Forbidden));
        assert_eq!(hit.search(111), Err(SearchDenial::Forbidden));

        let mut retained = Hit::new(MEMBER, source);
        assert_eq!(retained.search(100), Ok(()));
        retained.item.value.state = SessionState::RetentionExpired;
        assert_eq!(retained.recap(110), Err(RecapDenial::Forbidden));
        assert_eq!(retained.search(110), Err(SearchDenial::Forbidden));
    }
}

#[test]
fn source_mismatches_have_precise_search_errors_but_one_retrieval_denial() {
    let hit = Hit::new(MEMBER, Transcript(41));
    assert_eq!(hit.search(110), Ok(()));
    assert_eq!(hit.recap(110), Ok(()));
    for source in [Recording(41), Transcript((1_i64 << 32) + 41)] {
        let mut other = Hit::new(MEMBER, source);
        // A borrowed grant would pass the view check for either artifact.
        other.grant.value.permissions.recording_view = true;
        other.grant.value.permissions.transcript_view = true;
        assert_eq!(other.search(110), Ok(()));
        assert_eq!(other.recap(110), Ok(()));

        for (search_token, recap_token, grant, reason) in [
            (
                &other.search_token,
                &other.recap_token,
                &hit.grant,
                SearchDenial::InvalidToken,
            ),
            (
                &hit.search_token,
                &hit.recap_token,
                &other.grant,
                SearchDenial::InvalidScope,
            ),
        ] {
            assert_eq!(
                hit.item.value.authorize(
                    &hit.viewer.value,
                    &search_token.value,
                    &grant.value,
                    Search,
                    111,
                ),
                Err(reason)
            );
            assert_eq!(
                hit.viewer
                    .authorize_recap(&hit.item, recap_token, Some(grant), 111),
                Err(RecapDenial::Forbidden)
            );
        }
    }
}

#[test]
fn a_matching_meeting_and_source_cannot_replace_the_verified_account() {
    let hit = Hit::new(MEMBER, Recording(41));
    assert_eq!(hit.search(100), Ok(()));
    assert_eq!(hit.recap(110), Ok(()));
    for account in [
        Account {
            mailbox_id: 51,
            ..ACCOUNT
        },
        Account {
            company_id: 52,
            ..ACCOUNT
        },
    ] {
        let mut other = Hit::new(MEMBER, Recording(41));
        other.viewer.account = account;
        other.item.account = account;
        other.search_token.account = account;
        other.recap_token.account = account;
        other.grant.account = account;
        assert_eq!(other.recap(111), Ok(()));
        assert_eq!(
            hit.viewer
                .authorize_recap(&other.item, &other.recap_token, Some(&other.grant), 111),
            Err(RecapDenial::Forbidden)
        );
    }
}

#[test]
fn ownership_transfer_invalidates_the_old_hit_even_for_the_new_organizer() {
    let old = Hit::new(MEMBER, Transcript(41));
    assert_eq!(old.search(100), Ok(()));
    assert_eq!(old.recap(110), Ok(()));

    let mut successor = MEMBER;
    successor.scope.owner_id = MEMBER.principal_id;
    successor.scope.generation += 1;
    let unassigned = Hit::new(successor, Transcript(41));
    assert_eq!(unassigned.search(111), Err(SearchDenial::Forbidden));
    assert_eq!(unassigned.recap(111), Err(RecapDenial::Forbidden));

    successor.role = Role::Organizer;
    let mut current = Hit::new(successor, Transcript(41));
    assert_eq!(current.search(112), Ok(()));
    assert_eq!(current.recap(112), Ok(()));
    assert_eq!(
        old.item.value.authorize(
            &current.viewer.value,
            &old.search_token.value,
            &old.grant.value,
            Search,
            112,
        ),
        Err(SearchDenial::InvalidScope)
    );
    assert_eq!(
        current
            .viewer
            .authorize_recap(&old.item, &old.recap_token, Some(&old.grant), 112),
        Err(RecapDenial::Forbidden)
    );

    current.grant.value.permissions.transcript_view = false;
    current.grant.value.permissions.transcript_export = true;
    assert_eq!(current.search(113), Err(SearchDenial::Forbidden));
    assert_eq!(current.recap(113), Err(RecapDenial::Forbidden));
}
