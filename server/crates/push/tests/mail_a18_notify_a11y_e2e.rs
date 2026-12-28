//! A18 (#984) at the push boundary. Wakeups signal sync without carrying
//! visual or spoken mail previews.

use setjoin_push::eas_ping::{Access, Binding, Completion, Denial, Guard, Subscription};
use setjoin_push::exchange_wakeup::{
    Delivery, Device, Dispatch, Dispatcher, Enqueued, Error, Protocol, Session, Wakeup,
};
use std::time::{Duration, Instant};

const PHONE: Session = Session {
    device: Device {
        tenant_id: 11,
        actor_id: 22,
        mailbox_id: 33,
        device_id: 44,
        protocol: Protocol::EasDirectPush,
    },
    generation: 7,
};
const TABLET: Session = Session {
    device: Device {
        device_id: 55,
        ..PHONE.device
    },
    ..PHONE
};

// Check the actual recipient and payload independently of the dispatch result.
fn attempt(
    queue: &mut Dispatcher,
    now: i64,
    live: Session,
    payload: Wakeup,
    outcome: Delivery,
) -> Result<Option<Dispatch>, Error> {
    let mut checked = None;
    let mut sent = None;
    let result = queue.dispatch_next(
        now,
        |device| {
            checked = Some(device);
            Some(live)
        },
        |recipient, wakeup| {
            sent = Some((recipient, wakeup));
            outcome
        },
    )?;
    assert_eq!(checked, Some(live.device));
    assert_eq!(sent, Some((live, payload)));
    Ok(result)
}

#[test]
fn duplicate_hints_wake_each_target_once_and_leave_an_idle_device_quiet() -> Result<(), Error> {
    let desktop = Session {
        device: Device {
            device_id: 66,
            protocol: Protocol::MapiIcs,
            ..PHONE.device
        },
        ..PHONE
    };
    let mut queue = Dispatcher::new(3)?;
    for session in [desktop, PHONE, TABLET] {
        queue.arm(session, 60, 0)?;
    }
    for session in [PHONE, TABLET] {
        assert_eq!(queue.enqueue(session, 1)?, Enqueued::Changed);
        assert_eq!(queue.enqueue(session, 1)?, Enqueued::Coalesced);
    }
    for session in [PHONE, TABLET] {
        assert_eq!(
            attempt(&mut queue, 1, session, Wakeup::Changed, Delivery::Delivered)?,
            Some(Dispatch::Delivered(Wakeup::Changed))
        );
        assert_eq!(queue.enqueue(session, 1), Err(Error::NotWaiting));
    }
    assert_eq!(queue.next_due_utc(), Some(60));
    assert_eq!(
        attempt(
            &mut queue,
            60,
            desktop,
            Wakeup::Heartbeat,
            Delivery::Delivered
        )?,
        Some(Dispatch::Delivered(Wakeup::Heartbeat))
    );
    assert_eq!(queue.next_due_utc(), None);
    Ok(())
}

#[test]
fn revoking_the_phone_suppresses_its_queued_change_but_preserves_the_tablet_ping() {
    let owner = Access {
        tenant_id: PHONE.device.tenant_id,
        owner_id: PHONE.device.actor_id,
        mailbox_id: PHONE.device.mailbox_id,
        auth_generation: Some(3),
    };
    let mut guard = Guard::new(owner).unwrap();
    let mut queue = Dispatcher::new(2).unwrap();
    let start = Instant::now();
    let [(phone, phone_wait), (tablet, tablet_wait)] = [PHONE, TABLET].map(|session| {
        let binding = Binding {
            access: owner,
            device_id: session.device.device_id,
            enrollment_generation: 2,
        };
        let inbox = Subscription {
            binding,
            folder_id: "inbox",
        };
        let wait = guard.admit(binding, 60, &[inbox, inbox], start).unwrap();
        assert_eq!(wait.folders(), ["inbox"]);
        assert_eq!(
            format!("{binding:?} {inbox:?} {wait:?} {session:?}"),
            "Binding([redacted]) Subscription([redacted]) Waiter([redacted]) Session([redacted])"
        );
        queue.arm(session, 60, 0).unwrap();
        (binding, wait)
    });
    for session in [PHONE, TABLET] {
        assert_eq!(queue.enqueue(session, 1), Ok(Enqueued::Changed));
    }

    guard.refresh_binding(phone, true).unwrap();
    assert!(phone_wait.revocation().has_changed().is_err());
    assert!(tablet_wait.revocation().has_changed().is_ok());

    let now = start + Duration::from_secs(1);
    let mut checks = Vec::new();
    let mut sent = Vec::new();
    for (session, binding, waiter, expected) in [
        (PHONE, phone, phone_wait, Dispatch::Suppressed),
        (
            TABLET,
            tablet,
            tablet_wait,
            Dispatch::Delivered(Wakeup::Changed),
        ),
    ] {
        let result = queue.dispatch_next(
            1,
            |device| {
                assert_eq!(device, session.device);
                let check = guard.finish(&waiter, binding, now);
                checks.push(check);
                check.ok().map(|_| session)
            },
            |recipient, wakeup| {
                sent.push((recipient, wakeup));
                Delivery::Delivered
            },
        );
        assert_eq!(result, Ok(Some(expected)));
    }
    assert_eq!(
        checks,
        [Err(Denial::Unauthorized), Ok(Completion::BeforeDeadline)]
    );
    assert_eq!(sent, [(TABLET, Wakeup::Changed)]);
    assert_eq!(queue.arm(PHONE, 60, 2), Err(Error::Revoked));
    assert_eq!(queue.next_due_utc(), None);
}

#[test]
fn retry_rechecks_authority_even_after_a_duplicate_hint() -> Result<(), Error> {
    let replacement = Session {
        generation: PHONE.generation + 1,
        ..PHONE
    };
    for evidence in [None, Some(TABLET), Some(replacement)] {
        let mut queue = Dispatcher::new(2)?;
        queue.arm(PHONE, 60, 0)?;
        queue.arm(TABLET, 60, 0)?;
        queue.enqueue(PHONE, 1)?;
        assert_eq!(
            attempt(&mut queue, 1, PHONE, Wakeup::Changed, Delivery::Retry)?,
            Some(Dispatch::RetryAt(2))
        );
        assert_eq!(queue.enqueue(PHONE, 1)?, Enqueued::Coalesced);
        assert_eq!(queue.next_due_utc(), Some(2));
        queue.enqueue(TABLET, 2)?;
        let mut rechecked = None;
        assert_eq!(
            queue.dispatch_next(
                2,
                |device| {
                    rechecked = Some(device);
                    evidence
                },
                |_, _| panic!("retry reached the sender without matching live authority"),
            )?,
            Some(Dispatch::Suppressed)
        );
        assert_eq!(rechecked, Some(PHONE.device));
        assert_eq!(queue.enqueue(PHONE, 2), Err(Error::Revoked));
        assert_eq!(
            attempt(&mut queue, 2, TABLET, Wakeup::Changed, Delivery::Delivered)?,
            Some(Dispatch::Delivered(Wakeup::Changed))
        );
        assert_eq!(queue.next_due_utc(), None);
    }
    Ok(())
}

#[test]
fn sender_revocation_blocks_replay_and_renewal_starts_quiet() -> Result<(), Error> {
    let mut queue = Dispatcher::new(1)?;
    queue.arm(PHONE, 60, 0)?;
    queue.enqueue(PHONE, 1)?;
    assert_eq!(
        attempt(&mut queue, 1, PHONE, Wakeup::Changed, Delivery::Revoked)?,
        Some(Dispatch::Suppressed)
    );
    assert_eq!(queue.next_due_utc(), None);
    assert_eq!(queue.arm(PHONE, 60, 2), Err(Error::Revoked));
    let renewed = Session {
        generation: PHONE.generation + 1,
        ..PHONE
    };
    queue.arm(renewed, 60, 2)?;
    assert_eq!(queue.revoke(PHONE), Err(Error::StaleSession));
    assert_eq!(queue.enqueue(PHONE, 3), Err(Error::StaleSession));
    assert_eq!(queue.next_due_utc(), Some(62));
    assert_eq!(
        attempt(
            &mut queue,
            62,
            renewed,
            Wakeup::Heartbeat,
            Delivery::Delivered
        )?,
        Some(Dispatch::Delivered(Wakeup::Heartbeat))
    );
    assert_eq!(queue.next_due_utc(), None);
    Ok(())
}
