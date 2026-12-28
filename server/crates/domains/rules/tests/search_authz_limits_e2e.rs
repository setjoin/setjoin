//! ActiveSync Search must authorize the caller before validating limits and
//! authorize the complete bounded result set before disclosing overflow.

use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_rules::eas_push_search_scope_guard::MAX_RESULTS;

#[path = "../../../http-wire/src/wbxml.rs"]
mod wbxml;
#[path = "../../../http-wire/src/eas_search.rs"]
mod wire;

// As in eas_push_search_e2e, replace only the database-minted principals.
// The production guard and mailbox authority still make all decisions.
extern crate self as setjoin_authz;
#[path = "../src/eas_push_search_scope_guard.rs"]
mod guard;

mod principals {
    extern crate setjoin_authz as authz;
    pub use self::authz::principals::{DelegatePermission, MailboxAuthority};
    use super::{guard::Binding, ActorId, Generation, MailboxId};

    pub struct UserPrincipal(pub Binding);
    pub struct MailboxPrincipal(pub Binding, pub MailboxAuthority);

    impl UserPrincipal {
        pub fn domain_id(&self) -> Option<i64> {
            Some(self.0.tenant_id)
        }
        pub fn user(&self) -> ActorId {
            self.0.actor
        }
        pub fn generation(&self) -> Generation {
            self.0.authorization
        }
        pub fn is_guest(&self) -> bool {
            false
        }
        pub fn impersonator(&self) -> Option<ActorId> {
            None
        }
        pub fn agent_grant_id(&self) -> Option<&str> {
            None
        }
    }

    impl MailboxPrincipal {
        pub fn actor(&self) -> ActorId {
            self.0.actor
        }
        pub fn mailbox(&self) -> MailboxId {
            self.0.mailbox_id
        }
        pub fn generation(&self) -> Generation {
            self.0.authorization
        }
        pub fn authority(&self) -> &MailboxAuthority {
            &self.1
        }
        pub fn impersonator(&self) -> Option<ActorId> {
            None
        }
        pub fn agent_grant_id(&self) -> Option<&str> {
            None
        }
    }
}

use guard::{
    Access, Binding, Command, Denial, Grant, Guard, Partnership, SearchScope, Source, Target,
};
use principals::{DelegatePermission, MailboxAuthority, MailboxPrincipal, UserPrincipal};

fn binding() -> Binding {
    Binding {
        tenant_id: 1,
        company_id: 2,
        mailbox_id: MailboxId::new(3).unwrap(),
        actor: ActorId::new(4).unwrap(),
        device_id: 5,
        enrollment: Generation(6),
        authorization: Generation(7),
    }
}

// WBXML Search/Store with one Mailbox FreeText and a single interior result.
fn request(text: &str) -> Vec<u8> {
    let mut bytes = b"\x03\x01\x6a\0\0\x0f\x45\x47\x48\x03Mailbox\0\x01\x49\x59\x03".to_vec();
    bytes.extend_from_slice(text.as_bytes());
    bytes.extend_from_slice(b"\0\x01\x01\x4a\x4b\x03");
    bytes.extend_from_slice(b"49-49\0\x01\x01\x01\x01");
    bytes
}

fn scope(b: Binding) -> wire::MailboxScope {
    wire::MailboxScope {
        tenant_id: b.tenant_id,
        mailbox_id: b.mailbox_id.get(),
    }
}

const PAGE: wire::SearchRange = wire::SearchRange { start: 49, end: 49 };

fn search<'a>(
    scope: SearchScope<'a>,
    text: &'a str,
    page: wire::SearchRange,
    rows: &'a [Grant<Source<'a>>],
) -> Command<'a> {
    Command::MailboxSearch {
        scope,
        text,
        start: page.start,
        end: page.end,
        rows,
    }
}

#[test]
fn every_match_including_the_overflow_row_requires_current_authorization() {
    let b = binding();
    let owner = MailboxPrincipal(b, MailboxAuthority::Owner);
    let access = Access::for_user(&UserPrincipal(b), &owner).unwrap();
    let mut guard = Guard::new(b).unwrap();
    let live = Partnership::Active(b);
    let bytes = request("budget");
    let decoded = wire::decode_scoped(&bytes, scope(b), None).unwrap();
    let wire::Query::Mailbox {
        expression: wire::MailboxQuery::FreeText(text),
        ..
    } = decoded.query()
    else {
        panic!("expected mailbox FreeText");
    };
    assert_eq!(decoded.range(), PAGE);
    let mut check = |rows: &[Grant<Source<'_>>]| {
        guard.check(
            live,
            &access,
            search(SearchScope::Mailbox, text, decoded.range(), rows),
        )
    };
    assert_eq!(check(&[]), Ok(()));

    let ids: Vec<_> = (0..=MAX_RESULTS).map(|i| format!("item-{i}")).collect();
    let mut rows: Vec<_> = ids
        .iter()
        .map(|id| Grant {
            binding: b,
            resource: Some(Source {
                folder_id: "inbox",
                item_id: id,
            }),
        })
        .collect();
    assert_eq!(check(&rows[..MAX_RESULTS]), Ok(()));
    assert_eq!(check(&rows), Err(Denial::TooManyResults));
    for index in 0..=MAX_RESULTS {
        let original = rows[index];
        rows[index].binding.authorization = Generation(6);
        assert_eq!(check(&rows), Err(Denial::Forbidden), "stale row {index}");
        rows[index] = original;
        rows[index].resource = None;
        assert_eq!(check(&rows), Err(Denial::Forbidden), "revoked row {index}");
        if index < MAX_RESULTS {
            assert_eq!(
                check(&rows[..MAX_RESULTS]),
                Err(Denial::Forbidden),
                "revoked row {index} without overflow"
            );
        }
        rows[index] = original;
    }
    assert_eq!(check(&rows), Err(Denial::TooManyResults));
}

#[test]
fn collection_revocation_between_lookup_and_disclosure_masks_overflow() {
    let b = binding();
    let owner = MailboxPrincipal(b, MailboxAuthority::Owner);
    let access = Access::for_user(&UserPrincipal(b), &owner).unwrap();
    let mut guard = Guard::new(b).unwrap();
    let mut folder = Target {
        requested: "inbox",
        grant: Grant {
            binding: b,
            resource: Some("inbox"),
        },
    };
    let hit = Grant {
        binding: b,
        resource: Some(Source {
            folder_id: "inbox",
            item_id: "item",
        }),
    };
    let rows = [hit; MAX_RESULTS + 1];
    let mut check = |folder, rows: &[Grant<Source<'_>>]| {
        guard.check(
            Partnership::Active(b),
            &access,
            search(SearchScope::Collection(folder), "budget", PAGE, rows),
        )
    };
    assert_eq!(check(folder, &[]), Ok(()));
    assert_eq!(check(folder, &rows), Err(Denial::TooManyResults));
    for resource in [None, Some("archive")] {
        folder.grant.resource = resource;
        assert_eq!(check(folder, &rows), Err(Denial::Forbidden));
        assert_eq!(check(folder, &rows[..MAX_RESULTS]), Err(Denial::Forbidden));
    }
}

#[test]
fn oversized_literals_fail_closed_without_disclosing_limits_to_nonowners() {
    let b = binding();
    let live = Partnership::Active(b);
    let owner = MailboxPrincipal(b, MailboxAuthority::Owner);
    let delegate = MailboxPrincipal(
        b,
        MailboxAuthority::Delegated([DelegatePermission::FullAccess].into()),
    );
    let user = UserPrincipal(b);
    let access = Access::for_user(&user, &owner).unwrap();
    let delegated = Access::for_user(&user, &delegate).unwrap();
    let mut guard = Guard::new(b).unwrap();

    // A trailing space still costs a byte. Non-ASCII whitespace separates
    // repeated terms even when the entire literal fits in the byte budget.
    let bytes = "\u{e9}".repeat(512);
    let terms = ["a"; 32].join("\u{2003}");
    for (valid, oversized) in [
        (&bytes, format!("{bytes} ")),
        (&terms, format!("{terms}\u{2003}a")),
    ] {
        let accepted = search(SearchScope::Mailbox, valid, PAGE, &[]);
        let rejected = search(SearchScope::Mailbox, &oversized, PAGE, &[]);
        let boundary = request(valid);
        let decoded = wire::decode_scoped(&boundary, scope(b), None).unwrap();
        assert_eq!(
            decoded.query(),
            &wire::Query::Mailbox {
                scope: scope(b),
                expression: wire::MailboxQuery::FreeText(valid),
            }
        );
        let encoded = request(&oversized);
        assert_eq!(wire::decode(&encoded, None), Err(wire::Error::InvalidScope));
        assert_eq!(
            wire::decode_scoped(&encoded, scope(b), None),
            Err(wire::Error::QueryTooLarge)
        );
        assert_eq!(guard.check(live, &access, accepted), Ok(()));
        assert_eq!(
            guard.check(live, &delegated, rejected),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            guard.check(live, &access, rejected),
            Err(Denial::InvalidSearch)
        );
        assert_eq!(guard.check(live, &access, accepted), Ok(()));
    }
}
