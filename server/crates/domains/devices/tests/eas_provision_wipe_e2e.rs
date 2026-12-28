//! Exercise the wire Provisioner with the enrollment guards and committed wipe history.

use setjoin_contracts::ids::{ActorId, OperationId};
use setjoin_devices::{
    eas_policy_ack_guard as ack,
    eas_policykey_guard::{Denial as KeyError, Invalidation, PolicyKeyGuard},
    eas_wipe_command_guard as command,
    exchange_mobile_policy::{Enrollment, State, WipeLevel},
    remote_wipe_ledger::{self as ledger, AuditSummary, Binding, LedgerStore, Record, StoreError},
};
use setjoin_http_wire::{
    eas_policy::{
        DevicePolicy, DeviceState, PinEvidence, ProvisionDoc, Software, Version, VersionRule,
    },
    eas_provision::{
        parse_policy_key, Error, PartnershipState, PolicyKey, PolicyStatus, Provisioner, Request,
        Response,
    },
    eas_sync::RemoteWipe,
};
use std::num::NonZeroU32;

const RULE: VersionRule<'static> = VersionRule {
    id: "mobile",
    minimum: Version([2, 0, 0, 0]),
    allowed_versions: None,
};
const POLICY: DevicePolicy<'static> = DevicePolicy {
    provision: ProvisionDoc {
        min_pin_length: 6,
        allow_simple_pin: false,
        alphanumeric_min_groups: Some(2),
        pin_expiration_days: 90,
        max_failed_attempts: 5,
        require_device_encryption: true,
        max_inactivity_seconds: 300,
    },
    operating_systems: &[RULE],
    applications: &[RULE],
};
const SOFTWARE: Software<'static> = Software {
    id: RULE.id,
    version: "2.1",
};
const HEALTHY: DeviceState<'static> = DeviceState {
    pin: Some(PinEvidence {
        length: 8,
        simple: false,
        alphanumeric: true,
        character_groups: 2,
        age_days: 1,
    }),
    failed_attempts: Some(0),
    encrypted: Some(true),
    inactivity_lock_seconds: Some(60),
    os: SOFTWARE,
    app: SOFTWARE,
};

fn device(tenant_id: i64) -> ack::Device {
    ack::Device {
        binding: Binding {
            tenant_id,
            enrollment: Enrollment::new(ActorId::new(21).unwrap(), 31, 1).unwrap(),
        },
        state: Some(State::Allowed),
        remote_wipe: RemoteWipe::None,
    }
}

fn request(value: Request) -> Request {
    let decoded = Request::decode(&value.encode().unwrap()).unwrap();
    assert_eq!(decoded, value);
    decoded
}

fn response(value: Response) -> Response {
    let decoded = Response::decode(&value.encode().unwrap()).unwrap();
    assert_eq!(decoded, value);
    decoded
}

struct Exchange {
    live: ack::Device,
    wire: Provisioner<'static>,
    offers: ack::Guard,
    keys: PolicyKeyGuard,
}

impl Exchange {
    fn new(live: ack::Device) -> Self {
        Self {
            live,
            wire: Provisioner::new(POLICY).unwrap(),
            offers: ack::Guard::new(live.binding, 30, None).unwrap(),
            keys: PolicyKeyGuard::new(live.binding, None).unwrap(),
        }
    }

    fn offer(&mut self, now: i64) -> ack::Issued {
        let poll = request(Request::RequestPolicy);
        let offer = response(self.wire.handle(poll, &HEALTHY).unwrap());
        let issued = self.offers.issue(self.live, offer, now).unwrap();
        assert_eq!(
            self.wire.partnership_state(),
            PartnershipState::ProvisionPending
        );
        assert_eq!(
            self.wire.verify(issued.key, &HEALTHY),
            Err(Error::InvalidPolicyKey)
        );
        assert_eq!(
            self.keys.rotate(self.live.binding, offer, now, 0),
            Err(KeyError::InvalidKey)
        );
        issued
    }

    fn accept(&mut self, issued: ack::Issued, now: i64) -> PolicyKey {
        let echo = request(Request::AckPolicy(issued.key, PolicyStatus::Applied));
        self.offers
            .acknowledge(self.live, issued, echo, now)
            .unwrap();
        let reply = response(self.wire.handle(echo, &HEALTHY).unwrap());
        let key = PolicyKey(issued.key.0 + 1);
        assert_eq!(reply, Response::Provisioned(key));
        self.keys.rotate(self.live.binding, reply, now, 5).unwrap();
        assert_eq!(self.wire.verify(key, &HEALTHY), Ok(()));
        assert_eq!(
            self.offers.acknowledge(self.live, issued, echo, now),
            Err(ack::Denial::Replay)
        );
        key
    }

    fn activate(&mut self) -> PolicyKey {
        let first = self.offer(10);
        self.accept(first, 11)
    }
}

#[test]
fn renewal_allows_only_previously_admitted_work_until_the_exclusive_deadline() {
    let live = device(1);
    let binding = live.binding;
    let mut session = Exchange::new(live);
    let first = session.offer(10);
    assert_eq!(first.key, PolicyKey(1));
    let wrong = request(Request::AckPolicy(PolicyKey(2), PolicyStatus::Applied));
    assert_eq!(
        session.offers.acknowledge(live, first, wrong, 11),
        Err(ack::Denial::WrongKey)
    );
    let old = session.accept(first, 12);
    assert_eq!(parse_policy_key("2"), Ok(old));
    assert_eq!(
        session.keys.begin(binding, first.key, 12).err(),
        Some(KeyError::StaleKey)
    );
    let early = session.keys.begin(binding, old, 13).unwrap();
    let late = session.keys.begin(binding, old, 13).unwrap();

    let renewal = session.offer(14);
    let current = session.accept(renewal, 15);
    assert_eq!(current, PolicyKey(4));
    assert_eq!(
        session.wire.verify(old, &HEALTHY),
        Err(Error::InvalidPolicyKey)
    );
    assert_eq!(
        session.keys.begin(binding, old, 16).err(),
        Some(KeyError::StaleKey)
    );
    assert_eq!(session.keys.finish(binding, early, 19), Ok(()));
    assert_eq!(
        session.keys.finish(binding, late, 20),
        Err(KeyError::StaleKey)
    );
    let fresh = session.keys.begin(binding, current, 20).unwrap();
    assert_eq!(session.keys.finish(binding, fresh, 21), Ok(()));
}

#[test]
fn partial_application_spends_the_offer_and_blocks_a_corrected_echo() {
    let live = device(1);
    let mut session = Exchange::new(live);
    let issued = session.offer(10);
    let partial = request(Request::AckPolicy(
        issued.key,
        PolicyStatus::PartiallyApplied,
    ));
    assert_eq!(
        session.offers.acknowledge(live, issued, partial, 11),
        Err(ack::Denial::NotApplied)
    );
    assert_eq!(session.wire.handle(partial, &HEALTHY), Err(Error::Denied));
    assert_eq!(session.wire.partnership_state(), PartnershipState::Blocked);
    let corrected = request(Request::AckPolicy(issued.key, PolicyStatus::Applied));
    assert_eq!(
        session.offers.acknowledge(live, issued, corrected, 12),
        Err(ack::Denial::Replay)
    );
    assert_eq!(session.wire.handle(corrected, &HEALTHY), Err(Error::Denied));
    assert_eq!(
        session.keys.begin(live.binding, PolicyKey(2), 12).err(),
        Some(KeyError::ProvisionRequired)
    );
}

#[test]
fn guard_restart_retains_issuance_floors_but_discards_unfinished_negotiation() {
    let live = device(1);
    let mut session = Exchange::new(live);
    let old = session.activate();
    let pending = session.offer(12);
    let echo = request(Request::AckPolicy(pending.key, PolicyStatus::Applied));

    // Restart both admission guards while the issuer still has the pending offer.
    session.offers = ack::Guard::new(live.binding, 30, Some(pending)).unwrap();
    session.keys = PolicyKeyGuard::new(live.binding, NonZeroU32::new(pending.key.0)).unwrap();
    assert_eq!(
        session.offers.acknowledge(live, pending, echo, 13),
        Err(ack::Denial::NoChallenge)
    );
    let retry = session
        .wire
        .handle(request(Request::RequestPolicy), &HEALTHY)
        .unwrap();
    assert_eq!(retry, Response::PolicyOffer(pending.key, POLICY.provision));
    assert_eq!(
        session.offers.issue(live, retry, 13).err(),
        Some(ack::Denial::InvalidOffer)
    );
    assert_eq!(
        session
            .keys
            .rotate(live.binding, Response::Provisioned(old), 13, 0),
        Err(KeyError::StaleKey)
    );
    assert_eq!(
        session.keys.begin(live.binding, old, 13).err(),
        Some(KeyError::ProvisionRequired)
    );

    let mut tighter = POLICY;
    tighter.provision.min_pin_length = 8;
    session.wire.replace_policy(tighter).unwrap();
    let fresh = session.offer(14);
    assert_eq!(fresh.generation, pending.generation + 1);
    assert_eq!(fresh.key.0, pending.key.0 + 1);
    assert_eq!(
        session.offers.acknowledge(live, pending, echo, 15),
        Err(ack::Denial::WrongGeneration)
    );
    let current = session.accept(fresh, 16);
    let work = session.keys.begin(live.binding, current, 17).unwrap();
    assert_eq!(session.keys.finish(live.binding, work, 18), Ok(()));
}

#[test]
fn retry_limit_preempts_renewal_and_closes_in_flight_work() {
    let live = device(1);
    let mut session = Exchange::new(live);
    let key = session.activate();
    let work = session.keys.begin(live.binding, key, 12).unwrap();
    let renewal = session.offer(13);
    let limit = DeviceState {
        failed_attempts: Some(POLICY.provision.max_failed_attempts),
        ..HEALTHY
    };
    let echo = request(Request::AckPolicy(renewal.key, PolicyStatus::Applied));
    let directive = response(session.wire.handle(echo, &limit).unwrap());
    assert_eq!(directive, Response::RemoteWipe);
    assert_eq!(
        session.offers.issue(live, directive, 14).err(),
        Some(ack::Denial::WipeFenced)
    );
    assert_eq!(
        session.keys.rotate(live.binding, directive, 14, 5),
        Err(KeyError::Closed)
    );
    assert_eq!(
        session.keys.finish(live.binding, work, 15),
        Err(KeyError::Closed)
    );
    assert_eq!(
        session.offers.acknowledge(live, renewal, echo, 15),
        Err(ack::Denial::WipeFenced)
    );
    assert_eq!(session.wire.verify(key, &HEALTHY), Err(Error::WipePending));
}

// Start at an already committed administrative request. Only the rows survive a restart.
struct History {
    rows: Vec<(Record, AuditSummary)>,
    lose_reply: bool,
}

impl History {
    fn issued(binding: Binding) -> Self {
        let record = Record {
            wipe: ledger::Wipe {
                binding,
                generation: 1,
                operation: OperationId([7; 16]),
                level: WipeLevel::Device,
            },
            issued_by: ActorId::new(41).unwrap(),
            issued_at: 13,
            pending_at: None,
            ack: None,
            execution: None,
            cancellation: None,
        };
        let audit = record.audit_summary().unwrap();
        assert_eq!(audit.state, ledger::State::Issued);
        Self {
            rows: vec![(record, audit)],
            lose_reply: false,
        }
    }
}

impl LedgerStore for History {
    fn latest(&mut self, binding: Binding) -> Result<Option<Record>, StoreError> {
        Ok(self.rows.last().map(|(row, _)| {
            assert!(row.wipe.binding == binding);
            *row
        }))
    }

    fn compare_and_append(
        &mut self,
        expected: Option<&Record>,
        next: &Record,
        audit: AuditSummary,
    ) -> Result<(), StoreError> {
        if self.rows.last().map(|(row, _)| row) != expected {
            return Err(StoreError::Conflict);
        }
        self.rows.push((*next, audit));
        if self.lose_reply {
            return Err(StoreError::UnknownCommit);
        }
        Ok(())
    }
}

fn check_recovered_fence(row: Record, live: ack::Device, last: ack::Issued) {
    let remote_wipe = match row.audit_summary().unwrap().state {
        ledger::State::Pending => RemoteWipe::Pending,
        ledger::State::Acked => RemoteWipe::Acked,
        ledger::State::Wiped => RemoteWipe::Wiped,
        other => panic!("unexpected recovery state {other:?}"),
    };
    let saved = ack::Device {
        binding: row.wipe.binding,
        remote_wipe,
        ..live
    };
    let mut guard = command::Guard::new(live.binding).unwrap();
    guard.observe(saved).unwrap();
    assert!(guard.is_fenced());
    let mut offers = ack::Guard::new(live.binding, 30, Some(last)).unwrap();
    assert_eq!(offers.invalidate(saved, 24), Err(ack::Denial::WipeFenced));

    // A stale healthy projection cannot recreate a delivery or revive provisioning.
    assert_eq!(guard.deliver(live, 25).err(), Some(command::Denial::Fenced));
    let retry = Response::PolicyOffer(PolicyKey(last.key.0 + 2), POLICY.provision);
    assert_eq!(
        offers.issue(live, retry, 25).err(),
        Some(ack::Denial::WipeFenced)
    );
}

#[test]
fn wipe_receipt_survives_lost_commit_reply_and_needs_separate_execution_evidence() {
    use ledger::{apply, Denial, Event, Outcome, State as Phase};

    let live = device(1);
    let binding = live.binding;
    let mut session = Exchange::new(live);
    let offer = session.offer(10);
    let key = session.accept(offer, 11);
    let work = session.keys.begin(binding, key, 12).unwrap();
    let mut store = History::issued(binding);
    let wipe = store.rows[0].0.wipe;
    let audit = |state| AuditSummary {
        level: WipeLevel::Device,
        state,
    };
    session.wire.request_wipe();
    session
        .keys
        .invalidate(binding, Invalidation::Wipe)
        .unwrap();
    assert_eq!(
        session.keys.finish(binding, work, 13),
        Err(KeyError::Closed)
    );
    assert_eq!(session.wire.verify(key, &HEALTHY), Err(Error::WipePending));

    let positive = request(Request::AckRemoteWipe { success: true });
    let negative = request(Request::AckRemoteWipe { success: false });
    // An unsolicited success gets the first delivery. A failed receipt gets it again.
    assert_eq!(
        response(session.wire.handle(positive, &HEALTHY).unwrap()),
        Response::RemoteWipe
    );
    assert_eq!(
        apply(&mut store, binding, wipe, Event::Pending, 14),
        Ok(Outcome::Appended(audit(Phase::Pending)))
    );
    assert_eq!(
        response(session.wire.handle(negative, &HEALTHY).unwrap()),
        Response::RemoteWipe
    );
    assert_eq!(session.wire.complete_wipe(), Err(Error::InvalidTransition));
    let execute = || Event::ConfirmExecution {
        ack_sha256: [1; 32],
        execution_sha256: [2; 32],
    };
    assert_eq!(
        apply(&mut store, binding, wipe, execute(), 15),
        Err(Denial::InvalidTransition)
    );
    assert_eq!(store.rows.len(), 2);
    check_recovered_fence(store.rows[1].0, live, offer);

    let receipt = response(session.wire.handle(positive, &HEALTHY).unwrap());
    assert_eq!(receipt, Response::WipeAcked);
    assert_eq!(
        session.wire.partnership_state(),
        PartnershipState::WipeAcknowledged
    );
    // Model independently validated command-bound evidence alongside the wire status.
    let acknowledge = || Event::Acknowledge {
        ack_sha256: [1; 32],
    };
    store.lose_reply = true;
    assert_eq!(
        apply(&mut store, binding, wipe, acknowledge(), 16),
        Err(Denial::Storage(StoreError::UnknownCommit))
    );
    let mut recovered = History {
        rows: store.rows,
        lose_reply: false,
    };
    assert_eq!(
        apply(&mut recovered, binding, wipe, acknowledge(), 17),
        Ok(Outcome::Replay(audit(Phase::Acked)))
    );
    assert_eq!(recovered.rows.len(), 3);
    let acked = recovered.rows[2].0;
    assert_eq!(acked.ack.unwrap().at, 16);
    assert!(acked.execution.is_none());
    check_recovered_fence(acked, live, offer);
    let unrelated = Event::ConfirmExecution {
        ack_sha256: [3; 32],
        execution_sha256: [2; 32],
    };
    assert_eq!(
        apply(&mut recovered, binding, wipe, unrelated, 18),
        Err(Denial::ConflictingReplay)
    );
    assert_eq!(
        apply(&mut recovered, binding, wipe, execute(), 19),
        Ok(Outcome::Appended(audit(Phase::Wiped)))
    );
    session.wire.complete_wipe().unwrap();
    assert_eq!(session.wire.partnership_state(), PartnershipState::Wiped);
    assert_eq!(session.wire.replace_policy(POLICY), Err(Error::WipeAcked));
    assert_eq!(
        session.keys.begin(binding, key, 20).err(),
        Some(KeyError::Closed)
    );
    assert_eq!(
        apply(&mut recovered, binding, wipe, execute(), 20),
        Ok(Outcome::Replay(audit(Phase::Wiped)))
    );
    assert_eq!(recovered.rows.len(), 4);
    let (wiped, summary) = recovered.rows[3];
    assert_eq!(summary, audit(Phase::Wiped));
    assert!(wiped.ack == acked.ack);
    assert_eq!(wiped.execution.unwrap().at, 19);
    check_recovered_fence(wiped, live, offer);
}

#[test]
fn identical_enrollments_and_keys_in_distinct_tenants_cannot_exchange_authority() {
    let a = device(1);
    let b = device(2);
    let mut first = Exchange::new(a);
    let mut second = Exchange::new(b);
    let left = first.offer(10);
    let right = second.offer(10);
    assert_eq!(left.key, right.key);
    assert_eq!(left.generation, right.generation);
    let echo = request(Request::AckPolicy(left.key, PolicyStatus::Applied));
    assert_eq!(
        second.offers.acknowledge(b, left, echo, 11),
        Err(ack::Denial::BindingMismatch)
    );
    assert_eq!(
        ack::Guard::new(b.binding, 30, Some(left)).err(),
        Some(ack::Denial::BindingMismatch)
    );
    let key = first.accept(left, 12);
    assert_eq!(second.accept(right, 12), key);
    assert_eq!(
        second.keys.begin(a.binding, key, 12).err(),
        Some(KeyError::WrongBinding)
    );
    let work = first.keys.begin(a.binding, key, 12).unwrap();
    assert_eq!(
        second.keys.finish(b.binding, work, 12),
        Err(KeyError::WrongBinding)
    );
    assert_eq!(
        second.keys.invalidate(a.binding, Invalidation::Wipe),
        Err(KeyError::WrongBinding)
    );

    let mut store = History::issued(a.binding);
    let wipe = store.rows[0].0.wipe;
    ledger::apply(&mut store, a.binding, wipe, ledger::Event::Pending, 14).unwrap();
    let receipt = ledger::Event::Acknowledge {
        ack_sha256: [1; 32],
    };
    assert_eq!(
        ledger::apply(&mut store, b.binding, wipe, receipt, 15),
        Err(ledger::Denial::WrongBinding)
    );
    assert_eq!(store.rows.len(), 2);
    assert!(store.rows[1].0.ack.is_none());
    let own = second.keys.begin(b.binding, key, 16).unwrap();
    assert_eq!(second.keys.finish(b.binding, own, 17), Ok(()));
}
