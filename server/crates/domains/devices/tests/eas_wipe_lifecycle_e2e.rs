//! ActiveSync partnership lifecycle through the public Provision and planning APIs (#1559).

use setjoin_contracts::ids::Generation;
use setjoin_devices::eas_partnership_wipe_engine::{
    plan, Binding, Checkpoint, Denial, Event, Grant, Live, Outcome,
};
use setjoin_http_wire::eas_policy::Disposition;
use setjoin_http_wire::eas_provision::{
    parse_policy_key, Error, PartnershipState as State, PolicyKey, PolicyStatus, Request,
};
use setjoin_http_wire::eas_smart_reply_mime::Owner;

type Row = Checkpoint<'static>;

const OWNER: Owner = Owner {
    tenant_id: 11,
    user_id: 22,
    mailbox_id: 33,
};
const TARGET: Binding<'static> = Binding {
    owner: OWNER,
    company_id: 44,
    device_id: "FieldPhone7",
    enrollment_generation: Generation(5),
    revocation_generation: Generation(6),
};
const DEVICE: Live<'static> = Live {
    binding: TARGET,
    policy_version: 7,
    revoked: false,
    grant: Grant::Device(Disposition::Allow),
};
const ADMIN: Live<'static> = Live {
    grant: Grant::AdminWipe,
    ..DEVICE
};
const CONFIRM: Live<'static> = Live {
    grant: Grant::ConfirmExecution,
    ..DEVICE
};

fn provision(request: Request) -> Event {
    let bytes = request.encode().unwrap();
    let decoded = Request::decode(&bytes).unwrap();
    assert_eq!(decoded, request);
    Event::Provision(decoded)
}

fn wipe_ack(success: bool) -> Event {
    provision(Request::AckRemoteWipe { success })
}

#[track_caller]
fn step(saved: Row, live: Live<'static>, event: Event, expected: Outcome) -> Row {
    let result = plan(Some(saved), Some(live), event).unwrap();
    assert_eq!(result.outcome, expected, "{event:?}");
    assert!(result.next.binding == saved.binding);

    // A retry before commit must reproduce the full proposed row, including delivery evidence.
    let retry = plan(Some(saved), Some(live), event).unwrap();
    assert_eq!(retry.outcome, result.outcome);
    assert!(
        retry.next == result.next,
        "non-deterministic plan for {event:?}"
    );
    result.next
}

#[track_caller]
fn reject(saved: Row, live: Live<'static>, event: Event, expected: Denial) {
    assert_eq!(
        plan(Some(saved), Some(live), event).err(),
        Some(expected),
        "{event:?}"
    );
}

fn enroll(device: Live<'static>, floor: u32) -> Row {
    let registrar = Live {
        grant: Grant::Enroll(PolicyKey(floor)),
        ..device
    };
    let result = plan(None, Some(registrar), Event::Enroll).unwrap();
    assert_eq!(result.outcome, Outcome::Recorded);
    assert!(result.next.binding == device.binding);
    assert_eq!(result.next.policy_version, device.policy_version);
    assert_eq!(result.next.state, State::Unprovisioned);
    assert_eq!(result.next.last_issued, PolicyKey(floor));
    assert!(!result.next.has_been_active && !result.next.wipe_delivered);
    result.next
}

fn activate(row: Row, device: Live<'static>, offer: u32, final_key: u32) -> Row {
    let request = provision(Request::RequestPolicy);
    let offered = Outcome::PolicyOffer(PolicyKey(offer));
    let pending = step(row, device, request, offered);
    assert_eq!(pending.state, State::ProvisionPending);
    assert_eq!(pending.last_issued, PolicyKey(offer));
    assert!(step(pending, device, request, offered) == pending);
    let temporary_key = Event::Authorize(Some(pending.last_issued));
    reject(pending, device, temporary_key, Denial::InvalidKey);
    let ack = provision(Request::AckPolicy(PolicyKey(offer), PolicyStatus::Applied));
    let active = step(
        pending,
        device,
        ack,
        Outcome::Provisioned(PolicyKey(final_key)),
    );
    assert_eq!(active.state, State::Active);
    assert!(active.has_been_active);
    assert_eq!(active.last_issued, PolicyKey(final_key));
    reject(active, device, temporary_key, Denial::InvalidKey);
    let data = Event::Authorize(Some(active.last_issued));
    assert!(step(active, device, data, Outcome::Authorized) == active);
    active
}

fn active_phone() -> Row {
    activate(enroll(DEVICE, 0), DEVICE, 1, 2)
}

fn arm(row: Row) -> Row {
    let pending = step(row, ADMIN, Event::RequestWipe, Outcome::Recorded);
    assert_eq!(pending.state, State::WipePending);
    assert!(!pending.wipe_delivered);
    pending
}

#[test]
fn wipe_needs_committed_delivery_positive_ack_and_independent_confirmation() {
    let active = active_phone();
    reject(active, DEVICE, Event::RequestWipe, Denial::Forbidden);
    let pending = arm(active);
    let poll = provision(Request::RequestPolicy);
    let delivered = step(pending, DEVICE, poll, Outcome::RemoteWipe);
    assert!(delivered.wipe_delivered);
    assert_eq!(delivered.state, State::WipePending);

    // Losing the delivery commit leaves only the original pending row to resume from.
    assert!(step(pending, DEVICE, wipe_ack(true), Outcome::RemoteWipe) == delivered);
    assert!(step(delivered, DEVICE, wipe_ack(false), Outcome::RemoteWipe) == delivered);
    reject(
        delivered,
        CONFIRM,
        Event::CompleteWipe,
        Denial::InvalidTransition,
    );
    let acked = step(delivered, DEVICE, wipe_ack(true), Outcome::WipeAcked);
    assert_eq!(acked.state, State::WipeAcknowledged);
    assert!(!acked.wipe_delivered);
    reject(acked, ADMIN, Event::CompleteWipe, Denial::InvalidTransition);
    let wiped = step(acked, CONFIRM, Event::CompleteWipe, Outcome::Recorded);
    assert_eq!(wiped.state, State::Wiped);
    reject(
        wiped,
        CONFIRM,
        Event::CompleteWipe,
        Denial::InvalidTransition,
    );

    for row in [pending, delivered, acked, wiped] {
        assert_eq!(row.last_issued, active.last_issued);
        assert_eq!(row.policy_version, active.policy_version);
        assert!(row.has_been_active);
        let data = Event::Authorize(Some(active.last_issued));
        reject(row, DEVICE, data, Denial::InvalidTransition);
        reject(row, ADMIN, Event::RequestWipe, Denial::InvalidTransition);
    }
    for row in [acked, wiped] {
        reject(row, DEVICE, wipe_ack(true), Denial::InvalidTransition);
        reject(row, DEVICE, poll, Denial::InvalidTransition);
    }
}

#[test]
fn matching_keys_and_keyless_acks_cannot_cross_partnership_boundaries() {
    let active = active_phone();
    let delivered = step(
        arm(active),
        DEVICE,
        provision(Request::RequestPolicy),
        Outcome::RemoteWipe,
    );
    let acked = step(delivered, DEVICE, wipe_ack(true), Outcome::WipeAcked);
    for binding in [
        Binding {
            owner: Owner {
                tenant_id: 12,
                ..OWNER
            },
            ..TARGET
        },
        Binding {
            owner: Owner {
                user_id: 23,
                ..OWNER
            },
            ..TARGET
        },
        Binding {
            owner: Owner {
                mailbox_id: 34,
                ..OWNER
            },
            ..TARGET
        },
        Binding {
            company_id: 45,
            ..TARGET
        },
        Binding {
            device_id: "fieldPhone7",
            ..TARGET
        },
        Binding {
            enrollment_generation: Generation(6),
            ..TARGET
        },
        Binding {
            revocation_generation: Generation(7),
            ..TARGET
        },
    ] {
        for (row, live, event) in [
            (active, DEVICE, Event::Authorize(Some(active.last_issued))),
            (active, ADMIN, Event::RequestWipe),
            (delivered, DEVICE, wipe_ack(true)),
            (acked, CONFIRM, Event::CompleteWipe),
        ] {
            reject(row, Live { binding, ..live }, event, Denial::Forbidden);
        }
    }
}

#[test]
fn expired_or_revoked_authority_precedes_stale_policy_and_retry_limit_wipe() {
    let active = active_phone();
    let retry_limit = Live {
        grant: Grant::Device(Disposition::RemoteWipe),
        ..DEVICE
    };
    let missing_key = Event::Authorize(None);
    reject(active, DEVICE, missing_key, Denial::InvalidKey);
    let pending = step(active, retry_limit, missing_key, Outcome::Denied);
    assert!(pending == arm(active));
    let delivered = step(pending, DEVICE, wipe_ack(true), Outcome::RemoteWipe);
    let acked = step(delivered, DEVICE, wipe_ack(true), Outcome::WipeAcked);
    for (row, live, event) in [
        (active, retry_limit, missing_key),
        (active, ADMIN, Event::RequestWipe),
        (delivered, DEVICE, wipe_ack(true)),
        (acked, CONFIRM, Event::CompleteWipe),
    ] {
        // Model an expired grant as absent authority at the host boundary.
        assert_eq!(plan(Some(row), None, event).err(), Some(Denial::Forbidden));
        let older = Live {
            policy_version: 6,
            ..live
        };
        reject(row, older, event, Denial::StalePolicy);
        for grant in [live, older] {
            reject(
                row,
                Live {
                    revoked: true,
                    ..grant
                },
                event,
                Denial::Forbidden,
            );
        }
    }
}

#[test]
fn invalid_delivery_evidence_blocks_wipe_requests_and_acknowledgements() {
    let active = active_phone();
    let invalid = Row {
        wipe_delivered: true,
        ..active
    };
    reject(
        invalid,
        ADMIN,
        Event::RequestWipe,
        Denial::InvalidCheckpoint,
    );
    reject(invalid, DEVICE, wipe_ack(true), Denial::InvalidCheckpoint);
    let revoked = Live {
        revoked: true,
        ..ADMIN
    };
    reject(invalid, revoked, Event::RequestWipe, Denial::Forbidden);
    let pending = arm(active);
    let delivered = step(pending, DEVICE, wipe_ack(true), Outcome::RemoteWipe);
    assert_eq!(delivered.state, State::WipePending);
    assert!(delivered.wipe_delivered);
}

#[test]
fn policy_rotation_retires_old_keys_without_cancelling_a_wipe() {
    let active = active_phone();
    let data = Event::Authorize(Some(active.last_issued));
    let newer = Live {
        policy_version: u64::MAX,
        ..DEVICE
    };
    let replace = Live {
        grant: Grant::ReplacePolicy,
        ..newer
    };
    reject(active, newer, data, Denial::StalePolicy);
    let reset = step(active, replace, Event::ReplacePolicy, Outcome::Recorded);
    assert_eq!(reset.policy_version, u64::MAX);
    assert_eq!(reset.state, State::Unprovisioned);
    assert!(reset.has_been_active);
    assert_eq!(reset.last_issued, active.last_issued);
    reject(reset, newer, data, Denial::InvalidKey);
    let renewed = activate(reset, newer, 3, 4);
    reject(renewed, newer, data, Denial::InvalidKey);
    reject(renewed, DEVICE, data, Denial::StalePolicy);

    // A wipe committed before rotation wins over replacement and still reaches the device.
    let pending = arm(active);
    reject(
        pending,
        replace,
        Event::ReplacePolicy,
        Denial::InvalidTransition,
    );
    let delivered = step(
        pending,
        newer,
        provision(Request::RequestPolicy),
        Outcome::RemoteWipe,
    );
    let acked = step(delivered, newer, wipe_ack(true), Outcome::WipeAcked);
    assert_eq!(acked.policy_version, active.policy_version);
    assert_eq!(acked.state, State::WipeAcknowledged);
}

#[test]
fn key_space_requires_a_complete_pair_and_exhaustion_preserves_wipe_access() {
    let request = provision(Request::RequestPolicy);
    for floor in [u32::MAX - 1, u32::MAX] {
        reject(enroll(DEVICE, floor), DEVICE, request, Denial::KeyExhausted);
    }
    let last = activate(enroll(DEVICE, u32::MAX - 2), DEVICE, u32::MAX - 1, u32::MAX);
    assert_eq!(parse_policy_key("4294967295"), Ok(last.last_issued));
    assert_eq!(parse_policy_key("4294967296"), Err(Error::InvalidPolicyKey));
    reject(last, DEVICE, request, Denial::KeyExhausted);
    let delivered = step(arm(last), DEVICE, request, Outcome::RemoteWipe);
    let acked = step(delivered, DEVICE, wipe_ack(true), Outcome::WipeAcked);
    let wiped = step(acked, CONFIRM, Event::CompleteWipe, Outcome::Recorded);
    assert_eq!(wiped.last_issued, PolicyKey(u32::MAX));
    assert_eq!(wiped.state, State::Wiped);
}

#[test]
fn device_ids_are_checked_in_full_without_prefix_truncation() {
    const FULL: &str = "0123456789ABCDEF0123456789ABCDEF";
    let device = |device_id| Live {
        binding: Binding {
            device_id,
            ..TARGET
        },
        ..DEVICE
    };
    let short = enroll(device("A"), 0);
    assert_eq!(short.binding.device_id, "A");
    let active = activate(enroll(device(FULL), 0), device(FULL), 1, 2);
    assert_eq!(active.binding.device_id, FULL);
    let data = Event::Authorize(Some(active.last_issued));
    let different_suffix = device("0123456789ABCDEF0123456789ABCDEG");
    reject(active, different_suffix, data, Denial::Forbidden);
    for id in ["", "A ", "0123456789ABCDEF0123456789ABCDEFG"] {
        let registrar = Live {
            grant: Grant::Enroll(PolicyKey(0)),
            ..device(id)
        };
        assert_eq!(
            plan(None, Some(registrar), Event::Enroll).err(),
            Some(Denial::Forbidden)
        );
        reject(active, device(id), data, Denial::Forbidden);
    }
}
