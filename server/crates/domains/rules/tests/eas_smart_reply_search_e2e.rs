//! ActiveSync mailbox Search through disclosure and subsequent smart mail admission.

use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_rules::eas_push_search_scope_guard::MAX_RESULTS;

// Exercise the production codecs without adding HTTP dependencies to the domain.
#[path = "../../../http-wire/src/wbxml.rs"]
mod wbxml;
#[path = "../../../http-wire/src/eas_search.rs"]
mod wire;

// As in eas_push_search_e2e, substitute only the database-minted identities.
// The guard still calls the real mailbox authority methods.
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
    Access, Binding, Command, Denial, Grant, Guard, MailCommand, Partnership, SearchScope, Source,
    Target,
};
use principals::{DelegatePermission, MailboxAuthority, MailboxPrincipal, UserPrincipal};

const FORBIDDEN: Result<(), Denial> = Err(Denial::Forbidden);
const HIT: Source<'static> = Source {
    folder_id: "inbox",
    item_id: "report-42",
};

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

fn target<T: Copy>(binding: Binding, requested: T) -> Target<T> {
    Target {
        requested,
        grant: Grant {
            binding,
            resource: Some(requested),
        },
    }
}

fn session(
    mailbox: &MailboxPrincipal,
) -> impl for<'a> FnMut(Command<'a>) -> Result<(), Denial> + '_ {
    let b = mailbox.0;
    let access = Access::for_user(&UserPrincipal(b), mailbox).unwrap();
    let mut guard = Guard::new(b).unwrap();
    move |command: Command<'_>| guard.check(Partnership::Active(b), &access, command)
}

// WBXML page 15, Search/Store with a single FreeText and inclusive Range.
fn request(text: &str, range: &str) -> Vec<u8> {
    let mut bytes = b"\x03\x01\x6a\0\0\x0f\x45\x47\x48\x03Mailbox\0\x01\x49\x59\x03".to_vec();
    bytes.extend_from_slice(text.as_bytes());
    bytes.extend_from_slice(b"\0\x01\x01\x4a\x4b\x03");
    bytes.extend_from_slice(range.as_bytes());
    bytes.extend_from_slice(b"\0\x01\x01\x01\x01");
    bytes
}

fn preflight(text: &str, start: u32, end: u32) -> Command<'_> {
    Command::MailboxSearch {
        scope: SearchScope::Mailbox,
        text,
        start,
        end,
        rows: &[],
    }
}

#[test]
fn wire_and_mailbox_admission_agree_on_literal_and_inclusive_range_bounds() {
    let b = binding();
    let owner = MailboxPrincipal(b, MailboxAuthority::Owner);
    let mut check = session(&owner);
    let scope = wire::MailboxScope {
        tenant_id: b.tenant_id,
        mailbox_id: b.mailbox_id.get(),
    };
    // 31 short terms and one multibyte term reach both limits together.
    let full = format!("{}{}", "a ".repeat(31), "é".repeat(481));
    assert_eq!(full.len(), 1024);
    for (range, start, end) in [
        ("0-99", 0, 99),
        ("99-99", 99, 99),
        ("99-100", 99, 100),
        ("100-100", 100, 100),
        ("100-199", 100, 199),
    ] {
        let bytes = request(&full, range);
        let decoded = wire::decode_scoped(&bytes, scope, None).unwrap();
        let wire::Query::Mailbox {
            scope: actual,
            expression: wire::MailboxQuery::FreeText(text),
        } = decoded.query()
        else {
            panic!("expected a mailbox literal");
        };
        assert_eq!(*actual, scope);
        assert_eq!(*text, full.as_str());
        let page = decoded.range();
        assert_eq!(page, wire::SearchRange { start, end });
        assert_eq!(check(preflight(text, page.start, page.end)), Ok(()));
    }
    for (text, reason) in [
        (format!("{full}x"), wire::Error::QueryTooLarge),
        (["a"; 33].join(" "), wire::Error::QueryTooLarge),
        ("report%".into(), wire::Error::InvalidQuery),
        ("report ...".into(), wire::Error::InvalidQuery),
    ] {
        assert_eq!(
            wire::decode_scoped(&request(&text, "0-0"), scope, None),
            Err(reason)
        );
        assert_eq!(check(preflight(&text, 0, 0)), Err(Denial::InvalidSearch));
    }
    for (start, end) in [(99, 98), (0, 100), (100, 200), (0, u32::MAX)] {
        let bytes = request("report", &format!("{start}-{end}"));
        assert_eq!(
            wire::decode_scoped(&bytes, scope, None),
            Err(wire::Error::InvalidRange)
        );
        assert_eq!(
            check(preflight("report", start, end)),
            Err(Denial::InvalidSearch)
        );
    }
}

fn last_page<'a>(scope: SearchScope<'a>, rows: &'a [Grant<Source<'a>>]) -> Command<'a> {
    Command::MailboxSearch {
        scope,
        text: "report",
        start: 99,
        end: 99,
        rows,
    }
}

#[test]
fn collection_authorization_precedes_paging_and_the_overflow_error() {
    let b = binding();
    let owner = MailboxPrincipal(b, MailboxAuthority::Owner);
    let mut check = session(&owner);
    let scope = SearchScope::Collection(target(b, HIT.folder_id));
    let hit = target(b, HIT).grant;
    let mut rows = [hit; MAX_RESULTS + 1];
    assert_eq!(check(last_page(scope, &[])), Ok(()));
    assert_eq!(check(last_page(scope, &rows[..100])), Ok(()));
    assert_eq!(check(last_page(scope, &rows)), Err(Denial::TooManyResults));

    let other_mailbox = Binding {
        mailbox_id: MailboxId::new(8).unwrap(),
        ..b
    };
    let moved = Source {
        folder_id: "archive",
        ..HIT
    };
    for index in [0, 99, 100] {
        for denied in [
            Grant {
                resource: None,
                ..hit
            },
            target(other_mailbox, HIT).grant,
        ] {
            rows[index] = denied;
            assert_eq!(check(last_page(scope, &rows)), FORBIDDEN, "row {index}");
            assert_eq!(
                check(last_page(SearchScope::Mailbox, &rows)),
                FORBIDDEN,
                "row {index}"
            );
        }
        // A move within the same mailbox only invalidates collection membership.
        rows[index] = target(b, moved).grant;
        assert_eq!(check(last_page(scope, &rows)), FORBIDDEN, "row {index}");
        assert_eq!(
            check(last_page(SearchScope::Mailbox, &rows)),
            Err(Denial::TooManyResults)
        );
        rows[index] = hit;
    }
}

#[test]
fn only_send_as_delegates_can_submit_smart_mail_and_none_can_probe_search_limits() {
    use DelegatePermission::{FullAccess, Read, SendAs, SendOnBehalf};
    let b = binding();
    let sender = target(b, "team@example.test");
    let source = target(b, HIT);
    let overflow = [source.grant; MAX_RESULTS + 1];
    for (authority, expected) in [
        (MailboxAuthority::Delegated([SendAs].into()), Ok(())),
        (MailboxAuthority::Delegated([Read].into()), FORBIDDEN),
        (MailboxAuthority::Delegated([FullAccess].into()), FORBIDDEN),
        (
            MailboxAuthority::Delegated([SendOnBehalf].into()),
            FORBIDDEN,
        ),
        (
            MailboxAuthority::Delegated([FullAccess, SendOnBehalf].into()),
            FORBIDDEN,
        ),
    ] {
        let delegate = MailboxPrincipal(b, authority);
        let mut check = session(&delegate);
        assert_eq!(check(last_page(SearchScope::Mailbox, &overflow)), FORBIDDEN);
        assert_eq!(check(preflight("report*", 0, 100)), FORBIDDEN);
        for command in [
            MailCommand::SmartReply(source),
            MailCommand::SmartForward(source),
        ] {
            assert_eq!(
                check(Command::Mail { sender, command }),
                expected,
                "{:?}",
                delegate.1
            );
        }
    }
}

#[test]
fn a_disclosed_hit_never_substitutes_for_current_source_or_sender_grants() {
    let b = binding();
    let owner = MailboxPrincipal(b, MailboxAuthority::Owner);
    let mut check = session(&owner);
    let sender = target(b, "team@example.test");
    let earlier = Source {
        item_id: "report-41",
        ..HIT
    };
    let mut rows = [target(b, earlier).grant; MAX_RESULTS];
    rows[99] = target(b, HIT).grant;
    assert_eq!(check(preflight("report", 99, 99)), Ok(()));
    assert_eq!(check(last_page(SearchScope::Mailbox, &rows)), Ok(()));
    let source = Target {
        requested: rows[99].resource.unwrap(),
        grant: target(b, HIT).grant,
    };

    let stale = Binding {
        authorization: Generation(6),
        ..b
    };
    let mut verify = |sender, source, expected| {
        for command in [
            MailCommand::SmartReply(source),
            MailCommand::SmartForward(source),
        ] {
            assert_eq!(check(Command::Mail { sender, command }), expected);
        }
    };
    verify(sender, source, Ok(()));
    for resource in [
        None,
        Some(Source {
            folder_id: "archive",
            ..HIT
        }),
        Some(Source {
            item_id: "report-43",
            ..HIT
        }),
    ] {
        let mut changed = source;
        changed.grant.resource = resource;
        verify(sender, changed, FORBIDDEN);
    }
    verify(sender, target(stale, HIT), FORBIDDEN);
    verify(target(stale, sender.requested), source, FORBIDDEN);
    let mut revoked = sender;
    revoked.grant.resource = None;
    verify(revoked, source, FORBIDDEN);
    verify(
        Target {
            requested: "alias@example.test",
            ..sender
        },
        source,
        FORBIDDEN,
    );
    verify(target(b, "Team <team@example.test>"), source, FORBIDDEN);
    verify(sender, source, Ok(()));
}
