//! Two ActiveSync partnerships for one mailbox, with independent PolicyKey counters.

use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_devices::eas_partnership_wipe_engine::{
    plan, Binding, Checkpoint, Denial, Event, Grant, Live, Outcome,
};
use setjoin_devices::eas_policykey_guard::{Denial as KeyError, Invalidation, PolicyKeyGuard};
use setjoin_devices::exchange_mobile_policy::Enrollment;
use setjoin_devices::remote_wipe_ledger::Binding as EnrollmentBinding;
use setjoin_http_wire::eas_policy::Disposition;
use setjoin_http_wire::eas_provision::{
    PartnershipState as State, PolicyKey, PolicyStatus, Request, Response,
};
use setjoin_http_wire::eas_smart_reply_mime::Owner;

type Row = Checkpoint<'static>;

const PHONE: Live<'static> = Live {
    binding: Binding {
        owner: Owner {
            tenant_id: 11,
            user_id: 22,
            mailbox_id: 33,
        },
        company_id: 44,
        device_id: "MobileA",
        enrollment_generation: Generation(1),
        revocation_generation: Generation(1),
    },
    policy_version: 7,
    revoked: false,
    grant: Grant::Device(Disposition::Allow),
};
// Only the case-sensitive device ID distinguishes these live grants.
const PEER: Live<'static> = Live {
    binding: Binding {
        device_id: "Mobilea",
        ..PHONE.binding
    },
    ..PHONE
};

fn with_grant(device: Live<'static>, grant: Grant) -> Live<'static> {
    Live { grant, ..device }
}

fn provision(request: Request) -> Event {
    let decoded = Request::decode(&request.encode().unwrap()).unwrap();
    assert_eq!(decoded, request);
    Event::Provision(decoded)
}

fn applied(key: PolicyKey) -> Event {
    provision(Request::AckPolicy(key, PolicyStatus::Applied))
}

#[track_caller]
fn step(row: Row, live: Live<'static>, event: Event, expected: Outcome) -> Row {
    let result = plan(Some(row), Some(live), event).unwrap();
    assert_eq!(result.outcome, expected, "{event:?}");
    assert!(result.next.binding == row.binding);
    result.next
}

#[track_caller]
fn reject(row: Row, live: Live<'static>, event: Event, expected: Denial) {
    assert_eq!(
        plan(Some(row), Some(live), event).err(),
        Some(expected),
        "{event:?}"
    );
}

fn enroll(device: Live<'static>) -> Row {
    let registrar = with_grant(device, Grant::Enroll(PolicyKey(0)));
    let result = plan(None, Some(registrar), Event::Enroll).unwrap();
    assert_eq!(result.outcome, Outcome::Recorded);
    assert!(result.next.binding == device.binding);
    assert_eq!(result.next.state, State::Unprovisioned);
    assert_eq!(result.next.policy_version, device.policy_version);
    result.next
}

fn offer(row: Row, device: Live<'static>, key: PolicyKey) -> Row {
    let poll = provision(Request::RequestPolicy);
    let pending = step(row, device, poll, Outcome::PolicyOffer(key));
    assert_eq!(pending.state, State::ProvisionPending);
    assert_eq!(pending.last_issued, key);
    pending
}

fn activate(pending: Row, device: Live<'static>, key: PolicyKey) -> Row {
    let ack = applied(pending.last_issued);
    let active = step(pending, device, ack, Outcome::Provisioned(key));
    assert_eq!(active.state, State::Active);
    assert_eq!(active.last_issued, key);
    assert!(active.has_been_active);
    assert_access(active, device, key);
    active
}

#[track_caller]
fn assert_access(row: Row, device: Live<'static>, key: PolicyKey) {
    let data = Event::Authorize(Some(key));
    assert!(step(row, device, data, Outcome::Authorized) == row);
}

fn active_pair() -> (Row, Row) {
    let phone = offer(enroll(PHONE), PHONE, PolicyKey(1));
    let peer = offer(enroll(PEER), PEER, PolicyKey(1));
    reject(phone, PEER, applied(peer.last_issued), Denial::Forbidden);
    (
        activate(phone, PHONE, PolicyKey(2)),
        activate(peer, PEER, PolicyKey(2)),
    )
}

#[test]
fn matching_keys_do_not_transfer_authority_and_rotation_retires_only_one_key() {
    let (phone, peer) = active_pair();
    let old = Event::Authorize(Some(PolicyKey(2)));
    reject(phone, PEER, old, Denial::Forbidden);
    reject(peer, PHONE, old, Denial::Forbidden);

    let renewed = Live {
        policy_version: 8,
        ..PHONE
    };
    let replace = with_grant(renewed, Grant::ReplacePolicy);
    reject(peer, replace, Event::ReplacePolicy, Denial::Forbidden);
    reject(phone, renewed, old, Denial::StalePolicy);
    let reset = step(phone, replace, Event::ReplacePolicy, Outcome::Recorded);
    assert_eq!(reset.state, State::Unprovisioned);
    assert_eq!(reset.policy_version, renewed.policy_version);
    assert_eq!(reset.last_issued, phone.last_issued);
    assert!(reset.has_been_active);
    reject(reset, renewed, old, Denial::InvalidKey);
    assert_access(peer, PEER, PolicyKey(2));

    let pending = offer(reset, renewed, PolicyKey(3));
    reject(pending, renewed, applied(PolicyKey(1)), Denial::InvalidKey);
    let rotated = activate(pending, renewed, PolicyKey(4));
    reject(rotated, renewed, old, Denial::InvalidKey);
    let current = Event::Authorize(Some(rotated.last_issued));
    reject(rotated, PHONE, current, Denial::StalePolicy);
    reject(peer, PEER, current, Denial::InvalidKey);
    assert_access(peer, PEER, PolicyKey(2));
}

fn arm(row: Row, device: Live<'static>) -> Row {
    let admin = with_grant(device, Grant::AdminWipe);
    let pending = step(row, admin, Event::RequestWipe, Outcome::Recorded);
    assert_eq!(pending.state, State::WipePending);
    assert!(!pending.wipe_delivered);
    pending
}

fn complete(row: Row, device: Live<'static>) -> Row {
    let confirm = with_grant(device, Grant::ConfirmExecution);
    let wiped = step(row, confirm, Event::CompleteWipe, Outcome::Recorded);
    assert_eq!(wiped.state, State::Wiped);
    wiped
}

fn admission(row: Row, device_id: i64) -> (EnrollmentBinding, PolicyKeyGuard) {
    let owner = row.binding.owner;
    let actor = ActorId::new(owner.user_id).unwrap();
    let generation = row.binding.enrollment_generation.0;
    let binding = EnrollmentBinding {
        tenant_id: owner.tenant_id,
        enrollment: Enrollment::new(actor, device_id, generation).unwrap(),
    };
    let mut keys = PolicyKeyGuard::new(binding, None).unwrap();
    let response = Response::Provisioned(row.last_issued);
    keys.rotate(binding, response, 10, 0).unwrap();
    (binding, keys)
}

#[test]
fn targeted_wipe_closes_only_its_own_work_while_peer_renews() {
    let (phone, peer) = active_pair();
    let (a, mut phone_keys) = admission(phone, 101);
    let (b, mut peer_keys) = admission(peer, 102);
    let phone_work = phone_keys.begin(a, phone.last_issued, 11).unwrap();
    let peer_work = peer_keys.begin(b, peer.last_issued, 11).unwrap();
    let misrouted = phone_keys.begin(a, phone.last_issued, 11).unwrap();
    assert_eq!(
        peer_keys.finish(b, misrouted, 11),
        Err(KeyError::WrongBinding)
    );
    let admin = with_grant(PHONE, Grant::AdminWipe);
    reject(peer, admin, Event::RequestWipe, Denial::Forbidden);
    assert_eq!(
        peer_keys.invalidate(a, Invalidation::Wipe),
        Err(KeyError::WrongBinding)
    );

    let pending = arm(phone, PHONE);
    phone_keys.invalidate(a, Invalidation::Wipe).unwrap();
    assert_eq!(phone_keys.finish(a, phone_work, 12), Err(KeyError::Closed));
    assert_access(peer, PEER, peer.last_issued);

    // The same Provision poll delivers a wipe to one device and an offer to the other.
    let poll = provision(Request::RequestPolicy);
    let delivered = step(pending, PHONE, poll, Outcome::RemoteWipe);
    assert!(delivered.wipe_delivered);
    let renewal = offer(peer, PEER, PolicyKey(3));
    let receipt = provision(Request::AckRemoteWipe { success: true });
    reject(delivered, PEER, receipt, Denial::Forbidden);
    reject(renewal, PEER, receipt, Denial::InvalidTransition);
    let acked = step(delivered, PHONE, receipt, Outcome::WipeAcked);
    assert_eq!(acked.state, State::WipeAcknowledged);
    assert!(!acked.wipe_delivered);

    let renewed = activate(renewal, PEER, PolicyKey(4));
    let response = Response::Provisioned(renewed.last_issued);
    peer_keys.rotate(b, response, 13, 5).unwrap();
    assert_eq!(peer_keys.finish(b, peer_work, 14), Ok(()));
    assert_eq!(
        peer_keys.begin(b, peer.last_issued, 14).err(),
        Some(KeyError::StaleKey)
    );
    let wiped = complete(acked, PHONE);
    for row in [pending, delivered, acked, wiped] {
        assert_eq!(row.last_issued, phone.last_issued);
        let data = Event::Authorize(Some(phone.last_issued));
        reject(row, PHONE, data, Denial::InvalidTransition);
    }
    assert_eq!(
        phone_keys.begin(a, phone.last_issued, 15).err(),
        Some(KeyError::Closed)
    );
    assert_access(renewed, PEER, renewed.last_issued);
    let fresh = peer_keys.begin(b, renewed.last_issued, 15).unwrap();
    assert_eq!(peer_keys.finish(b, fresh, 16), Ok(()));
}

#[test]
fn simultaneous_wipes_require_delivery_and_confirmation_per_device() {
    let (phone, peer) = active_pair();
    let phone = arm(phone, PHONE);
    let peer = arm(peer, PEER);
    let poll = provision(Request::RequestPolicy);
    let phone = step(phone, PHONE, poll, Outcome::RemoteWipe);
    let receipt = provision(Request::AckRemoteWipe { success: true });

    // The peer has never received its directive. Its first ACK can only trigger delivery.
    reject(phone, PEER, receipt, Denial::Forbidden);
    let peer = step(peer, PEER, receipt, Outcome::RemoteWipe);
    assert_eq!(peer.state, State::WipePending);
    assert!(peer.wipe_delivered);
    let phone = step(phone, PHONE, receipt, Outcome::WipeAcked);
    let confirm = with_grant(PEER, Grant::ConfirmExecution);
    reject(phone, confirm, Event::CompleteWipe, Denial::Forbidden);
    reject(
        peer,
        confirm,
        Event::CompleteWipe,
        Denial::InvalidTransition,
    );
    let phone = complete(phone, PHONE);

    let failed = provision(Request::AckRemoteWipe { success: false });
    assert!(step(peer, PEER, failed, Outcome::RemoteWipe) == peer);
    let peer = step(peer, PEER, receipt, Outcome::WipeAcked);
    reject(phone, PHONE, receipt, Denial::InvalidTransition);
    complete(peer, PEER);
}
