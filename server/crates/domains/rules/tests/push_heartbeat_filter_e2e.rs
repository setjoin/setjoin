//! ActiveSync Ping from folder admission through one-shot Direct Push delivery.

use setjoin_contracts::ids::{ActorId, Generation, MailboxId};

// The dispatcher imports only the heartbeat limits from eas_ping. Use the
// rules profile here so the domain test needs no async transport dependency.
use setjoin_rules::eas_push_search_scope_guard as eas_ping;
#[path = "../../../push/src/exchange_wakeup.rs"]
mod wakeup;

// As in eas_push_search_e2e, supply fixture identities for the sealed
// principals and keep the production scope guard and mailbox authority.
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

use guard::{Access, Binding, Command, Denial, Grant, Guard, Partnership, Target};
use principals::{MailboxAuthority, MailboxPrincipal, UserPrincipal};
use wakeup::{Delivery, Device, Dispatch, Dispatcher, Enqueued, Error, Protocol, Session, Wakeup};

fn owner() -> MailboxPrincipal {
    MailboxPrincipal(
        Binding {
            tenant_id: 11,
            company_id: 12,
            mailbox_id: MailboxId::new(13).unwrap(),
            actor: ActorId::new(14).unwrap(),
            device_id: 15,
            enrollment: Generation(2),
            authorization: Generation(3),
        },
        MailboxAuthority::Owner,
    )
}

fn session(b: Binding) -> Session {
    Session {
        device: Device {
            tenant_id: b.tenant_id,
            actor_id: b.actor.get(),
            mailbox_id: b.mailbox_id.get(),
            device_id: b.device_id,
            protocol: Protocol::EasDirectPush,
        },
        generation: b.authorization.0,
    }
}

fn folder(binding: Binding, requested: &str) -> Target<&str> {
    Target {
        requested,
        grant: Grant {
            binding,
            resource: Some(requested),
        },
    }
}

fn ping<'a>(heartbeat_seconds: u32, folders: &'a [Target<&'a str>]) -> Command<'a> {
    Command::Ping {
        heartbeat_seconds,
        folders,
    }
}

// Record the actual delivery independently of the dispatcher's return value.
fn dispatch(
    queue: &mut Dispatcher,
    session: Session,
    now: i64,
    recheck: impl FnOnce() -> Result<(), Denial>,
) -> (Option<Dispatch>, Option<Wakeup>) {
    let mut sent = None;
    let result = queue
        .dispatch_next(
            now,
            |device| {
                assert_eq!(device, session.device);
                recheck().ok()?;
                Some(session)
            },
            |recipient, wakeup| {
                assert_eq!(recipient, session);
                sent = Some(wakeup);
                Delivery::Delivered
            },
        )
        .unwrap();
    (result, sent)
}

#[test]
fn corrected_heartbeats_expire_once_at_the_inclusive_deadline() {
    let mailbox = owner();
    let b = mailbox.0;
    let access = Access::for_user(&UserPrincipal(b), &mailbox).unwrap();
    let mut guard = Guard::new(b).unwrap();
    let folders = [folder(b, "inbox")];
    let mut check = |seconds| guard.check(Partnership::Active(b), &access, ping(seconds, &folders));
    let session = session(b);
    for (seconds, retry_seconds) in [(0, 60), (59, 60), (3541, 3540), (u32::MAX, 3540)] {
        assert_eq!(
            check(seconds),
            Err(Denial::InvalidHeartbeat { retry_seconds })
        );
        assert_eq!(check(retry_seconds), Ok(()));
        let mut queue = Dispatcher::new(1).unwrap();
        let deadline = queue.arm(session, retry_seconds, 100).unwrap();
        assert_eq!(deadline, 100 + i64::from(retry_seconds));
        assert_eq!(
            dispatch(&mut queue, session, deadline - 1, || check(retry_seconds)),
            (None, None)
        );
        assert_eq!(
            queue.enqueue(session, deadline),
            Err(Error::HeartbeatElapsed)
        );
        assert_eq!(
            dispatch(&mut queue, session, deadline, || check(retry_seconds)),
            (
                Some(Dispatch::Delivered(Wakeup::Heartbeat)),
                Some(Wakeup::Heartbeat)
            )
        );
        assert_eq!(queue.next_due_utc(), None);
        assert_eq!(
            dispatch(&mut queue, session, deadline + 1, || check(retry_seconds)),
            (None, None)
        );
    }
}

#[test]
fn raw_filter_limits_apply_before_deduplication_and_count_utf8_bytes() {
    let mailbox = owner();
    let b = mailbox.0;
    let access = Access::for_user(&UserPrincipal(b), &mailbox).unwrap();
    let mut guard = Guard::new(b).unwrap();
    let mut check =
        |folders: &[Target<&str>]| guard.check(Partnership::Active(b), &access, ping(60, folders));
    let inbox = folder(b, "inbox");
    let max_id = "é".repeat(128);
    let too_long = format!("{max_id}x");
    assert_eq!(check(&[]), Err(Denial::InvalidFolders));
    assert_eq!(check(&[folder(b, &max_id)]), Ok(()));
    for id in ["", "0", " inbox", "in\0box", too_long.as_str()] {
        assert_eq!(check(&[inbox, folder(b, id)]), Err(Denial::InvalidFolders));
    }

    let mut filters = [inbox; 101];
    assert_eq!(check(&filters), Err(Denial::InvalidFolders));
    assert_eq!(check(&filters[..100]), Ok(()));
    filters[99].grant.resource = None;
    assert_eq!(check(&filters[..100]), Err(Denial::Forbidden));
    filters[99].grant.resource = Some("archive");
    assert_eq!(check(&filters[..100]), Err(Denial::Forbidden));
    filters[99] = folder(Binding { device_id: 16, ..b }, "inbox");
    assert_eq!(check(&filters[..100]), Err(Denial::Forbidden));
    assert_eq!(check(&[inbox]), Ok(()));
}

#[test]
fn revocation_at_wake_suppresses_both_changes_and_heartbeats() {
    let mailbox = owner();
    let b = mailbox.0;
    let access = Access::for_user(&UserPrincipal(b), &mailbox).unwrap();
    let live = Partnership::Active(b);
    let folders = [folder(b, "inbox"), folder(b, "archive")];
    let request = ping(60, &folders);
    let session = session(b);
    for now in [1, 60] {
        let mut guard = Guard::new(b).unwrap();
        assert_eq!(guard.check(live, &access, request), Ok(()));
        let mut queue = Dispatcher::new(1).unwrap();
        assert_eq!(queue.arm(session, 60, 0), Ok(60));
        if now == 1 {
            assert_eq!(queue.enqueue(session, now), Ok(Enqueued::Changed));
        }
        assert_eq!(
            dispatch(&mut queue, session, now, || {
                guard.check(Partnership::Revoked, &access, request)
            }),
            (Some(Dispatch::Suppressed), None)
        );
        assert_eq!(guard.check(live, &access, request), Err(Denial::Forbidden));
        assert_eq!(queue.next_due_utc(), None);
        assert_eq!(queue.arm(session, 60, now), Err(Error::Revoked));
    }
}

#[test]
fn idle_revocation_cancels_the_wait_before_a_new_generation_can_deliver() {
    let mailbox = owner();
    let b = mailbox.0;
    let access = Access::for_user(&UserPrincipal(b), &mailbox).unwrap();
    let mut guard = Guard::new(b).unwrap();
    let folders = [folder(b, "inbox")];
    let request = ping(60, &folders);
    let mut queue = Dispatcher::new(1).unwrap();
    assert_eq!(
        guard.check(Partnership::Active(b), &access, request),
        Ok(())
    );
    assert_eq!(queue.arm(session(b), 60, 0), Ok(60));
    assert_eq!(queue.next_due_utc(), Some(60));

    // The host feeds the committed revocation without waiting for a folder change.
    assert_eq!(guard.observe(Partnership::Revoked), Err(Denial::Forbidden));
    queue.revoke(session(b)).unwrap();
    assert_eq!(queue.next_due_utc(), None);
    assert_eq!(queue.enqueue(session(b), 1), Err(Error::Revoked));
    assert_eq!(
        guard.check(Partnership::Active(b), &access, request),
        Err(Denial::Forbidden)
    );

    let renewed = Binding {
        authorization: Generation(4),
        ..b
    };
    let mailbox = MailboxPrincipal(renewed, MailboxAuthority::Owner);
    let access = Access::for_user(&UserPrincipal(renewed), &mailbox).unwrap();
    let live = Partnership::Active(renewed);
    let mut fresh = Guard::new(renewed).unwrap();
    assert_eq!(fresh.check(live, &access, request), Err(Denial::Forbidden));
    let folders = [folder(renewed, "inbox")];
    let request = ping(60, &folders);
    assert_eq!(fresh.check(live, &access, request), Ok(()));
    assert_eq!(queue.arm(session(renewed), 60, 1), Ok(61));
    assert_eq!(queue.revoke(session(b)), Err(Error::StaleSession));
    assert_eq!(queue.enqueue(session(renewed), 2), Ok(Enqueued::Changed));
    assert_eq!(
        dispatch(&mut queue, session(renewed), 2, || {
            fresh.check(live, &access, request)
        }),
        (
            Some(Dispatch::Delivered(Wakeup::Changed)),
            Some(Wakeup::Changed)
        )
    );
    assert_eq!(queue.next_due_utc(), None);
}
