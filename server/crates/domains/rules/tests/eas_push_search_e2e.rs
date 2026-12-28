//! ActiveSync partnership lifetime and command admission across delivery boundaries.

use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_rules::eas_push_search_scope_guard as api;

fn partnership() -> api::Binding {
    api::Binding {
        tenant_id: 11,
        company_id: 12,
        mailbox_id: MailboxId::new(13).unwrap(),
        actor: ActorId::new(14).unwrap(),
        device_id: 15,
        enrollment: Generation(2),
        authorization: Generation(3),
    }
}

#[test]
fn incomplete_enrollment_cannot_open_a_partnership() {
    let b = partnership();
    for invalid in [
        api::Binding { tenant_id: 0, ..b },
        api::Binding {
            company_id: -1,
            ..b
        },
        api::Binding { device_id: 0, ..b },
        api::Binding {
            enrollment: Generation(0),
            ..b
        },
        api::Binding {
            authorization: Generation(0),
            ..b
        },
    ] {
        assert!(matches!(
            api::Guard::new(invalid),
            Err(api::Denial::Forbidden)
        ));
    }
}

#[test]
fn idle_revocation_or_scope_change_requires_a_fresh_guard() {
    use api::{
        Binding, Denial, Guard,
        Partnership::{Active, Revoked},
    };

    let b = partnership();
    for change in [
        Revoked,
        Active(Binding { tenant_id: 21, ..b }),
        Active(Binding {
            company_id: 22,
            ..b
        }),
        Active(Binding {
            mailbox_id: MailboxId::new(23).unwrap(),
            ..b
        }),
        Active(Binding {
            actor: ActorId::new(24).unwrap(),
            ..b
        }),
        Active(Binding { device_id: 25, ..b }),
        Active(Binding {
            enrollment: Generation(3),
            ..b
        }),
        Active(Binding {
            authorization: Generation(4),
            ..b
        }),
    ] {
        let mut pending = Guard::new(b).unwrap();
        assert_eq!(pending.observe(Active(b)), Ok(()));
        assert_eq!(pending.observe(change), Err(Denial::Forbidden));
        assert_eq!(pending.observe(Active(b)), Err(Denial::Forbidden));
        if let Active(current) = change {
            let mut replacement = Guard::new(current).unwrap();
            assert_eq!(replacement.observe(change), Ok(()));
            assert_eq!(pending.observe(change), Err(Denial::Forbidden));
        }
    }
}

// Access requires sealed, database-minted principals. As in guest_invite_expiry_e2e,
// compile the guard against fixture identities, retaining the real authority checks.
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

fn owner() -> MailboxPrincipal {
    let b = partnership();
    MailboxPrincipal(
        Binding {
            tenant_id: b.tenant_id,
            company_id: b.company_id,
            mailbox_id: b.mailbox_id,
            actor: b.actor,
            device_id: b.device_id,
            enrollment: b.enrollment,
            authorization: b.authorization,
        },
        MailboxAuthority::Owner,
    )
}

fn session(
    mailbox: &MailboxPrincipal,
) -> impl for<'a> FnMut(Command<'a>) -> Result<(), Denial> + '_ {
    let b = mailbox.0;
    let access = Access::for_user(&UserPrincipal(b), mailbox).unwrap();
    let mut guard = Guard::new(b).unwrap();
    move |cmd: Command<'_>| guard.check(Partnership::Active(b), &access, cmd)
}

fn grant<T>(binding: Binding, resource: T) -> Grant<T> {
    Grant {
        binding,
        resource: Some(resource),
    }
}

fn target<T: Copy>(binding: Binding, requested: T) -> Target<T> {
    Target {
        requested,
        grant: grant(binding, requested),
    }
}

fn ping<'a>(heartbeat_seconds: u32, folders: &'a [Target<&'a str>]) -> Command<'a> {
    Command::Ping {
        heartbeat_seconds,
        folders,
    }
}

fn search<'a>(scope: SearchScope<'a>, rows: &'a [Grant<Source<'a>>]) -> Command<'a> {
    Command::MailboxSearch {
        scope,
        text: "project brief",
        start: 0,
        end: 0,
        rows,
    }
}

const BRIEF: Source<'static> = Source {
    folder_id: "inbox",
    item_id: "brief-7",
};
const FORBIDDEN: Result<(), Denial> = Err(Denial::Forbidden);

#[test]
fn ping_to_search_to_smart_mail_rechecks_source_and_sender_at_submission() {
    let mailbox = owner();
    let b = mailbox.0;
    let mut check = session(&mailbox);
    let inbox = target(b, "inbox");
    let folders = [inbox, target(b, "sent")];
    let scope = SearchScope::Collection(inbox);
    let hits = [grant(b, BRIEF)];
    assert_eq!(check(ping(300, &folders)), Ok(()));
    assert_eq!(check(search(scope, &[])), Ok(()));
    assert_eq!(check(search(scope, &hits)), Ok(()));

    let sender = target(b, "editor@example.test");
    let mut source = Target {
        requested: BRIEF,
        grant: hits[0],
    };
    let mail = |command| Command::Mail { sender, command };
    assert_eq!(check(mail(MailCommand::SmartReply(source))), Ok(()));
    source.grant.resource = Some(Source {
        folder_id: "archive",
        ..BRIEF
    });
    assert_eq!(check(mail(MailCommand::SmartForward(source))), FORBIDDEN);
    source.grant.resource = None;
    assert_eq!(check(mail(MailCommand::SmartReply(source))), FORBIDDEN);
    let mut alias = sender;
    alias.requested = "team@example.test";
    assert_eq!(
        check(Command::Mail {
            sender: alias,
            command: MailCommand::SendMail
        }),
        FORBIDDEN
    );
    assert_eq!(check(mail(MailCommand::SendMail)), Ok(()));
}

#[test]
fn send_as_does_not_extend_to_watches_or_search() {
    let b = owner().0;
    for (permission, expected) in [
        (DelegatePermission::SendAs, Ok(())),
        (DelegatePermission::SendOnBehalf, FORBIDDEN),
    ] {
        let delegate = MailboxPrincipal(b, MailboxAuthority::Delegated([permission].into()));
        let folders = [target(b, "inbox")];
        let mut check = session(&delegate);
        let forward = Command::Mail {
            sender: target(b, "editor@example.test"),
            command: MailCommand::SmartForward(target(b, BRIEF)),
        };
        assert_eq!(check(forward), expected);
        assert_eq!(check(ping(300, &folders)), FORBIDDEN);
        assert_eq!(check(search(SearchScope::Mailbox, &[])), FORBIDDEN);
    }
}

#[test]
fn foreign_tenant_and_out_of_collection_hits_fail_even_outside_the_page() {
    let mailbox = owner();
    let b = mailbox.0;
    let foreign = Binding { tenant_id: 21, ..b };
    let access = Access::for_user(&UserPrincipal(b), &mailbox).unwrap();
    let other = Access::for_user(&UserPrincipal(foreign), &mailbox).unwrap();
    let mut guard = Guard::new(b).unwrap();
    let live = Partnership::Active(b);
    let scope = SearchScope::Collection(target(b, "inbox"));
    let foreign_scope = SearchScope::Collection(target(foreign, "inbox"));
    let mut rows = [grant(b, BRIEF), grant(foreign, BRIEF)];
    assert_eq!(guard.check(live, &other, search(scope, &[])), FORBIDDEN);
    assert_eq!(
        guard.check(live, &access, search(foreign_scope, &[])),
        FORBIDDEN
    );
    assert_eq!(guard.check(live, &access, search(scope, &[])), Ok(()));
    assert_eq!(
        guard.check(live, &access, search(SearchScope::Mailbox, &rows)),
        FORBIDDEN
    );
    rows[1] = grant(
        b,
        Source {
            folder_id: "archive",
            ..BRIEF
        },
    );
    assert_eq!(guard.check(live, &access, search(scope, &rows)), FORBIDDEN);
    assert_eq!(
        guard.check(live, &access, search(SearchScope::Mailbox, &rows)),
        Ok(())
    );
}

#[test]
fn revocation_and_expired_generations_precede_validation_and_disclosure() {
    let mailbox = owner();
    let b = mailbox.0;
    let renewed = Binding {
        authorization: Generation(4),
        ..b
    };
    assert!(matches!(
        Access::for_user(&UserPrincipal(renewed), &mailbox),
        Err(Denial::Forbidden)
    ));
    let access = Access::for_user(&UserPrincipal(b), &mailbox).unwrap();
    let live = Partnership::Active(b);
    let folders = [target(b, "inbox")];
    let rows = [grant(b, BRIEF); api::MAX_RESULTS + 1];
    let overflow = search(SearchScope::Mailbox, &rows);
    // The host signals expiry by replacing live evidence. The guard has no clock.
    for change in [
        Partnership::Revoked,
        Partnership::Active(renewed),
        Partnership::Active(Binding {
            enrollment: Generation(3),
            ..b
        }),
    ] {
        for pending in [ping(0, &[]), overflow] {
            let mut guard = Guard::new(b).unwrap();
            assert_eq!(guard.check(live, &access, ping(300, &folders)), Ok(()));
            assert_eq!(
                guard.check(live, &access, search(SearchScope::Mailbox, &[])),
                Ok(())
            );
            assert_eq!(guard.check(change, &access, pending), FORBIDDEN);
            assert_eq!(guard.check(live, &access, ping(300, &folders)), FORBIDDEN);
            assert_eq!(guard.check(live, &access, overflow), FORBIDDEN);
        }
    }
}

#[test]
fn heartbeat_retries_preserve_every_raw_watch() {
    let mailbox = owner();
    let b = mailbox.0;
    let mut check = session(&mailbox);
    let mut folders = [target(b, "inbox"); api::MAX_FOLDERS + 1];
    for (seconds, retry_seconds) in [
        (api::MIN_HEARTBEAT_SECONDS - 1, api::MIN_HEARTBEAT_SECONDS),
        (api::MAX_HEARTBEAT_SECONDS + 1, api::MAX_HEARTBEAT_SECONDS),
        (u32::MAX, api::MAX_HEARTBEAT_SECONDS),
    ] {
        let full = &folders[..api::MAX_FOLDERS];
        assert_eq!(
            check(ping(seconds, full)),
            Err(Denial::InvalidHeartbeat { retry_seconds })
        );
        assert_eq!(check(ping(retry_seconds, full)), Ok(()));
        assert_eq!(
            check(ping(retry_seconds, &folders)),
            Err(Denial::InvalidFolders)
        );
    }
    folders[api::MAX_FOLDERS - 1].grant.resource = None;
    assert_eq!(check(ping(300, &folders[..api::MAX_FOLDERS])), FORBIDDEN);
}

#[test]
fn one_row_page_never_hides_overflow_or_a_revoked_last_match() {
    let mailbox = owner();
    let b = mailbox.0;
    let mut check = session(&mailbox);
    let scope = SearchScope::Collection(target(b, "inbox"));
    let ids: Vec<_> = (0..=api::MAX_RESULTS)
        .map(|i| format!("brief-{i}"))
        .collect();
    let mut rows: Vec<_> = ids
        .iter()
        .map(|id| {
            grant(
                b,
                Source {
                    item_id: id,
                    ..BRIEF
                },
            )
        })
        .collect();
    for _ in 0..2 {
        assert_eq!(check(search(scope, &rows[..api::MAX_RESULTS])), Ok(()));
        assert_eq!(check(search(scope, &rows)), Err(Denial::TooManyResults));
        let last = rows[api::MAX_RESULTS].resource.take();
        assert_eq!(check(search(scope, &rows)), FORBIDDEN);
        rows[api::MAX_RESULTS].resource = last;
        rows.reverse();
    }
}

#[test]
fn literal_and_inclusive_page_limits_reject_instead_of_clipping() {
    let mailbox = owner();
    let mut check = session(&mailbox);
    let mut query = |text: &str, start, end| {
        check(Command::MailboxSearch {
            scope: SearchScope::Mailbox,
            text,
            start,
            end,
            rows: &[],
        })
    };
    let last = u32::try_from(api::MAX_RESULTS - 1).unwrap();
    let bytes = "é".repeat(512);
    let terms = ["brief"; 32].join(" ");
    for _ in 0..2 {
        assert_eq!(query(&bytes, 0, last), Ok(()));
        assert_eq!(query(&terms, last, last), Ok(()));
        assert_eq!(
            query(&format!("{bytes}x"), 0, last),
            Err(Denial::InvalidSearch)
        );
        assert_eq!(
            query(&format!("{terms} x"), 0, last),
            Err(Denial::InvalidSearch)
        );
        for (start, end) in [(1, 0), (0, last + 1), (0, u32::MAX)] {
            assert_eq!(query("brief", start, end), Err(Denial::InvalidSearch));
        }
        assert_eq!(query("brief*", 0, last), Err(Denial::InvalidSearch));
    }
}
