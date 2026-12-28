//! Controlled registration and recap retrieval (#1198, #1194).
//! Resolve each input independently from verified claims or committed facts.
//! Recheck at registration or delivery, serialized with revocation. Advance
//! the meeting generation when a binding changes, including after regrant.

use crate::artifact_authz::SessionState;
use crate::host_transfer_guard::Membership;
use crate::webinar_recap_guard::{
    ArchiveItem, Binding, Principal, ReadAction, RecapGrant, Role, Scope, Token,
};

/// Additional boundaries within a Stage B tenant.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Account {
    pub mailbox_id: i64,
    pub company_id: i64,
}

/// Resolve the account from each fact's own authority, never from the request.
pub struct Scoped<T> {
    pub account: Account,
    pub value: T,
}

/// Current webinar configuration. Closing or cancelling registration clears `open`.
pub struct RegistrationWindow {
    pub scope: Scope,
    pub open: bool,
}

/// Permission to submit one member's registration. Resolve state on every
/// attempt. Use server Unix seconds for both boundaries and the check.
pub struct RegistrationGrant {
    pub binding: Binding,
    pub state: SessionState,
    pub issued_at_secs: i64,
    pub expires_at_secs: i64,
}

/// Only malformed caller context is distinguished. Missing, foreign and
/// revoked resources all produce the same refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidContext,
    Forbidden,
}

impl<T> Scoped<T> {
    fn for_account(&self, account: Account) -> Result<&T, Denial> {
        (self.account == account)
            .then_some(&self.value)
            .ok_or(Denial::Forbidden)
    }
}

impl Scoped<Principal> {
    fn check_context(&self) -> Result<(), Denial> {
        let actor = &self.value;
        let scope = actor.binding.scope;
        if self.account.mailbox_id <= 0
            || self.account.company_id <= 0
            || scope.tenant_id <= 0
            || scope.meeting_id <= 0
            || scope.owner_id <= 0
            || scope.generation <= 0
            || actor.binding.principal_id <= 0
        {
            return Err(Denial::InvalidContext);
        }
        if actor.membership != Membership::TenantMember || actor.state != SessionState::Active {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Submit only for the authenticated registrant. The host manages the
    /// event separately. Stage A still owns approval, duplicates and seating.
    pub fn authorize_registration(
        &self,
        window: &Scoped<RegistrationWindow>,
        grant: Option<&Scoped<RegistrationGrant>>,
        now_secs: i64,
    ) -> Result<(), Denial> {
        self.check_context()?;
        let window = window.for_account(self.account)?;
        let grant = grant.ok_or(Denial::Forbidden)?.for_account(self.account)?;
        let actor = self.value.binding;
        if window.scope != actor.scope
            || grant.binding != actor
            || actor.principal_id == actor.scope.owner_id
            || !matches!(actor.role, Role::Attendee | Role::Presenter)
            || !window.open
            || grant.state != SessionState::Active
            || grant.issued_at_secs <= 0
            || !(grant.issued_at_secs..grant.expires_at_secs).contains(&now_secs)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Check each recording or transcript before exposing any recap content.
    /// Search rights alone cannot authorize retrieval.
    pub fn authorize_recap(
        &self,
        item: &Scoped<ArchiveItem>,
        token: &Scoped<Token>,
        grant: Option<&Scoped<RecapGrant>>,
        now_secs: i64,
    ) -> Result<(), Denial> {
        self.check_context()?;
        let item = item.for_account(self.account)?;
        let token = token.for_account(self.account)?;
        let grant = grant.ok_or(Denial::Forbidden)?.for_account(self.account)?;
        item.authorize(&self.value, token, grant, ReadAction::Recap, now_secs)
            .map_err(|_| Denial::Forbidden)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifact_authz::Permissions;
    use crate::webinar_recap_guard::{Purpose, Source};
    use Denial::{Forbidden, InvalidContext};
    use Source::{Recording, Transcript};

    const MEETING: Scope = Scope {
        tenant_id: 1,
        meeting_id: 2,
        owner_id: 3,
        generation: 4,
    };
    const MEMBER: Binding = Binding {
        scope: MEETING,
        principal_id: 5,
        role: Role::Attendee,
    };
    const ACCOUNT: Account = Account {
        mailbox_id: 6,
        company_id: 7,
    };
    const INACTIVE: [SessionState; 4] = [
        SessionState::Revoked,
        SessionState::Deleted,
        SessionState::OnHold,
        SessionState::RetentionExpired,
    ];

    struct Facts {
        actor: Scoped<Principal>,
        window: Scoped<RegistrationWindow>,
        registration: Scoped<RegistrationGrant>,
        item: Scoped<ArchiveItem>,
        token: Scoped<Token>,
        grant: Scoped<RecapGrant>,
    }

    impl Account {
        fn scoped<T>(self, value: T) -> Scoped<T> {
            Scoped {
                account: self,
                value,
            }
        }
    }

    fn facts(binding: Binding, source: Source) -> Facts {
        facts_in(ACCOUNT, binding, source)
    }

    fn facts_in(account: Account, binding: Binding, source: Source) -> Facts {
        let scope = binding.scope;
        Facts {
            actor: account.scoped(Principal {
                binding,
                membership: Membership::TenantMember,
                state: SessionState::Active,
            }),
            window: account.scoped(RegistrationWindow { scope, open: true }),
            registration: account.scoped(RegistrationGrant {
                binding,
                state: SessionState::Active,
                issued_at_secs: 100,
                expires_at_secs: 200,
            }),
            item: account.scoped(ArchiveItem {
                scope,
                source,
                state: SessionState::Active,
                tenant_recording_consent: true,
            }),
            token: account.scoped(Token {
                binding,
                purpose: Purpose::Read(ReadAction::Recap, source),
                revoked: false,
                issued_at_secs: 100,
                expires_at_secs: 200,
            }),
            grant: account.scoped(RecapGrant {
                binding,
                source,
                active: true,
                permissions: Permissions {
                    recording_view: true,
                    transcript_view: true,
                    ..Permissions::default()
                },
                recap: true,
                search: false,
            }),
        }
    }

    impl Facts {
        fn register(&self, now: i64) -> Result<(), Denial> {
            self.actor
                .authorize_registration(&self.window, Some(&self.registration), now)
        }

        fn recap(&self, now: i64) -> Result<(), Denial> {
            self.actor
                .authorize_recap(&self.item, &self.token, Some(&self.grant), now)
        }

        fn check_both(&self, now: i64, expected: Result<(), Denial>) {
            assert_eq!(self.register(now), expected);
            assert_eq!(self.recap(now), expected);
        }
    }

    #[test]
    fn both_operations_require_a_live_half_open_interval() {
        for source in [Recording(8), Transcript(8)] {
            let mut f = facts(MEMBER, source);
            for now in [100, 199] {
                f.check_both(now, Ok(()));
            }
            for now in [i64::MIN, 99, 200, i64::MAX] {
                f.check_both(now, Err(Forbidden));
            }
            for (start, end) in [(-1, 200), (0, 200), (100, 100), (100, 99)] {
                f.registration.value.issued_at_secs = start;
                f.registration.value.expires_at_secs = end;
                f.token.value.issued_at_secs = start;
                f.token.value.expires_at_secs = end;
                f.check_both(100, Err(Forbidden));
            }
        }
    }

    fn changed_accounts(id: i64) -> [Account; 2] {
        [
            Account {
                mailbox_id: id,
                ..ACCOUNT
            },
            Account {
                company_id: id,
                ..ACCOUNT
            },
        ]
    }

    #[test]
    fn each_fact_must_belong_to_the_verified_mailbox_and_company() {
        for account in changed_accounts(9) {
            let f = facts(MEMBER, Transcript(8));
            let actor = &f.actor;
            let foreign = facts_in(account, MEMBER, Transcript(8));
            foreign.check_both(100, Ok(()));
            assert_eq!(
                actor.authorize_registration(&foreign.window, Some(&f.registration), 100),
                Err(Forbidden)
            );
            assert_eq!(
                actor.authorize_registration(&f.window, Some(&foreign.registration), 100),
                Err(Forbidden)
            );
            for (target, claims, acl) in [
                (&foreign.item, &f.token, &f.grant),
                (&f.item, &foreign.token, &f.grant),
                (&f.item, &f.token, &foreign.grant),
            ] {
                assert_eq!(
                    actor.authorize_recap(target, claims, Some(acl), 100),
                    Err(Forbidden)
                );
            }
        }
    }

    fn changed_scopes(id: i64) -> [Scope; 4] {
        [
            Scope {
                tenant_id: id,
                ..MEETING
            },
            Scope {
                meeting_id: id,
                ..MEETING
            },
            Scope {
                owner_id: id,
                ..MEETING
            },
            Scope {
                generation: id,
                ..MEETING
            },
        ]
    }

    #[test]
    fn matching_invalid_identifiers_never_establish_authority() {
        for id in [i64::MIN, -1, 0] {
            for scope in changed_scopes(id) {
                let f = facts(Binding { scope, ..MEMBER }, Transcript(8));
                f.check_both(100, Err(InvalidContext));
            }
            let actor = Binding {
                principal_id: id,
                ..MEMBER
            };
            facts(actor, Recording(8)).check_both(100, Err(InvalidContext));
            for source in [Recording(id), Transcript(id)] {
                assert_eq!(facts(MEMBER, source).recap(100), Err(Forbidden));
            }
            for account in changed_accounts(id) {
                facts_in(account, MEMBER, Transcript(8)).check_both(100, Err(InvalidContext));
            }
        }
    }

    #[test]
    fn meeting_and_generation_must_match_on_targets_and_grants() {
        for scope in changed_scopes(9) {
            let mut f = facts(MEMBER, Recording(8));
            f.window.value.scope = scope;
            f.item.value.scope = scope;
            f.check_both(100, Err(Forbidden));

            let mut f = facts(MEMBER, Recording(8));
            f.registration.value.binding.scope = scope;
            f.grant.value.binding.scope = scope;
            f.check_both(100, Err(Forbidden));
            f.grant.value.binding = MEMBER;
            f.token.value.binding.scope = scope;
            assert_eq!(f.recap(100), Err(Forbidden));
        }
    }

    #[test]
    fn neither_role_nor_principal_can_be_substituted() {
        for binding in [
            Binding {
                principal_id: 9,
                ..MEMBER
            },
            Binding {
                role: Role::Presenter,
                ..MEMBER
            },
        ] {
            let mut f = facts(MEMBER, Recording(8));
            f.actor.value.binding = binding;
            f.check_both(100, Err(Forbidden));
        }
    }

    #[test]
    fn registration_is_for_non_owners_only_and_does_not_control_recap() {
        let presenter = Binding {
            role: Role::Presenter,
            ..MEMBER
        };
        facts(presenter, Transcript(8)).check_both(100, Ok(()));
        let owner = Binding {
            principal_id: MEETING.owner_id,
            ..MEMBER
        };
        let organizer = Binding {
            role: Role::Organizer,
            ..MEMBER
        };
        for binding in [owner, organizer] {
            facts(binding, Transcript(8)).check_both(100, Err(Forbidden));
        }
        let host = facts(
            Binding {
                role: Role::Organizer,
                ..owner
            },
            Transcript(8),
        );
        assert_eq!(host.register(100), Err(Forbidden));
        assert_eq!(host.recap(100), Ok(()));

        let mut f = facts(MEMBER, Transcript(8));
        f.window.value.open = false;
        assert_eq!(f.register(100), Err(Forbidden));
        assert_eq!(f.recap(100), Ok(()));
    }

    #[test]
    fn membership_and_session_are_rechecked_after_success() {
        let mut f = facts(MEMBER, Recording(8));
        f.check_both(100, Ok(()));
        for membership in [
            Membership::GuestAccount,
            Membership::External,
            Membership::Unverified,
        ] {
            f.actor.value.membership = membership;
            f.check_both(101, Err(Forbidden));
        }
        f.actor.value.membership = Membership::TenantMember;
        for state in INACTIVE {
            f.actor.value.state = state;
            f.check_both(101, Err(Forbidden));
        }
    }

    #[test]
    fn missing_or_revoked_authority_has_one_opaque_outcome() {
        let mut f = facts(MEMBER, Transcript(8));
        f.check_both(100, Ok(()));
        assert_eq!(
            f.actor.authorize_registration(&f.window, None, 101),
            Err(Forbidden)
        );
        assert_eq!(
            f.actor.authorize_recap(&f.item, &f.token, None, 101),
            Err(Forbidden)
        );
        for state in INACTIVE {
            f.registration.value.state = state;
            f.item.value.state = state;
            f.check_both(101, Err(Forbidden));
        }
        f.item.value.state = SessionState::Active;
        f.token.value.revoked = true;
        assert_eq!(f.recap(101), Err(Forbidden));
        f.token.value.revoked = false;
        f.grant.value.active = false;
        assert_eq!(f.recap(101), Err(Forbidden));
        assert_eq!(format!("{Forbidden:?}"), "Forbidden");
    }

    #[test]
    fn recap_requires_the_exact_source_purpose_view_and_consent() {
        let mut f = facts(MEMBER, Recording(8));
        for purpose in [
            Purpose::Admission,
            Purpose::Read(ReadAction::Search, Recording(8)),
            Purpose::Read(ReadAction::Recap, Transcript(8)),
            Purpose::Read(ReadAction::Recap, Recording(9)),
        ] {
            f.token.value.purpose = purpose;
            assert_eq!(f.recap(100), Err(Forbidden));
        }
        f.token.value.purpose = Purpose::Read(ReadAction::Recap, Recording(8));
        f.grant.value.search = true;
        f.grant.value.recap = false;
        assert_eq!(f.recap(100), Err(Forbidden));
        f.grant.value.recap = true;
        f.grant.value.permissions.recording_view = false;
        assert_eq!(f.recap(100), Err(Forbidden));
        f.grant.value.permissions.recording_view = true;
        f.item.value.tenant_recording_consent = false;
        assert_eq!(f.recap(100), Err(Forbidden));
        assert_eq!(f.register(100), Ok(()));
    }
}
