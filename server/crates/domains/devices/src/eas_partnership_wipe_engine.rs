//! Pure ActiveSync partnership transitions (#1559). Resolve the live grant and
//! device independently of the request. Use only committed rows as input.
//! Serialize with revocation through publication. Recheck the grant and policy
//! and compare the entire previous row atomically when committing the plan.
//! Discard the result on conflict, encoding failure or uncertain commit.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::Generation;
use setjoin_http_wire::eas_policy::Disposition;
use setjoin_http_wire::eas_provision::{PartnershipState, PolicyKey, PolicyStatus, Request};
use setjoin_http_wire::eas_smart_reply_mime::Owner;
use PartnershipState::*;

/// The owner includes tenant, user and mailbox. Device IDs are case sensitive.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub owner: Owner,
    pub company_id: i64,
    pub device_id: &'a str,
    pub enrollment_generation: Generation,
    pub revocation_generation: Generation,
}

impl Binding<'_> {
    fn valid(self) -> bool {
        self.owner.tenant_id > 0
            && self.owner.user_id > 0
            && self.owner.mailbox_id > 0
            && self.company_id > 0
            && self.enrollment_generation != Generation(0)
            && self.revocation_generation != Generation(0)
            && (1..=32).contains(&self.device_id.len())
            && self.device_id.bytes().all(|b| b.is_ascii_alphanumeric())
    }
}

/// Server-resolved authority for this exact target. Only a new enrollment
/// may supply an initial issuance floor (zero for a fresh key namespace).
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Grant {
    Enroll(PolicyKey),
    Device(Disposition),
    ReplacePolicy,
    AdminWipe,
    ConfirmExecution,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub policy_version: u64,
    pub revoked: bool,
    pub grant: Grant,
}

/// Persist all fields together. A key alone never identifies a partnership.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Checkpoint<'a> {
    pub binding: Binding<'a>,
    pub policy_version: u64,
    pub state: PartnershipState,
    pub last_issued: PolicyKey,
    pub has_been_active: bool,
    pub wipe_delivered: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    Enroll,
    ReplacePolicy,
    Provision(Request),
    Authorize(Option<PolicyKey>),
    RequestWipe,
    CompleteWipe,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Recorded,
    PolicyOffer(PolicyKey),
    Provisioned(PolicyKey),
    Authorized,
    Denied,
    RemoteWipe,
    WipeAcked,
}

/// Commit even a Denied outcome. Only Authorized admits a data command.
#[must_use]
pub struct Plan<'a> {
    pub next: Checkpoint<'a>,
    pub outcome: Outcome,
}

/// No proposed change. Missing, revoked and foreign targets are indistinguishable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidCheckpoint,
    InvalidTransition,
    StalePolicy,
    InvalidKey,
    KeyExhausted,
}

/// Enroll requires an atomic insert into a known vacant slot. A failed read
/// must never be interpreted as permission to enroll.
pub fn plan<'a>(
    saved: Option<Checkpoint<'a>>,
    live: Option<Live<'a>>,
    event: Event,
) -> Result<Plan<'a>, Denial> {
    let live = live.ok_or(Denial::Forbidden)?;
    if live.revoked || !live.binding.valid() || live.policy_version == 0 {
        return Err(Denial::Forbidden);
    }
    let Some(mut next) = saved else {
        let (Grant::Enroll(floor), Event::Enroll) = (live.grant, event) else {
            return Err(Denial::Forbidden);
        };
        return Ok(Plan {
            next: Checkpoint {
                binding: live.binding,
                policy_version: live.policy_version,
                state: Unprovisioned,
                last_issued: floor,
                has_been_active: false,
                wipe_delivered: false,
            },
            outcome: Outcome::Recorded,
        });
    };
    if next.binding != live.binding {
        return Err(Denial::Forbidden);
    }
    next.validate()?;
    if live.policy_version < next.policy_version {
        return Err(Denial::StalePolicy);
    }
    let outcome = match (live.grant, event) {
        (Grant::ConfirmExecution, Event::CompleteWipe) if next.state == WipeAcknowledged => {
            next.state = Wiped;
            Outcome::Recorded
        }
        (Grant::Device(_), Event::Provision(request)) if next.state == WipePending => {
            next.deliver(request)
        }
        _ if matches!(next.state, WipePending | WipeAcknowledged | Wiped) => {
            return Err(Denial::InvalidTransition);
        }
        (Grant::AdminWipe, Event::RequestWipe) => {
            if !next.has_been_active && !matches!(next.state, Quarantined | Blocked) {
                return Err(Denial::InvalidTransition);
            }
            next.state = WipePending;
            Outcome::Recorded
        }
        (Grant::ReplacePolicy, Event::ReplacePolicy) => {
            if live.policy_version == next.policy_version {
                return Err(Denial::StalePolicy);
            }
            next.policy_version = live.policy_version;
            next.state = Unprovisioned;
            Outcome::Recorded
        }
        (Grant::Device(disposition), Event::Provision(_) | Event::Authorize(_)) => {
            if live.policy_version != next.policy_version {
                return Err(Denial::StalePolicy);
            }
            next.device(event, disposition)?
        }
        _ => return Err(Denial::Forbidden),
    };
    Ok(Plan { next, outcome })
}

impl Checkpoint<'_> {
    fn validate(self) -> Result<(), Denial> {
        let last = self.last_issued.0;
        // Before first activation a denial can only follow a temporary offer.
        let requires_offer = self.state == ProvisionPending
            || (!self.has_been_active && matches!(self.state, Blocked | Quarantined));
        if self.policy_version == 0
            || (self.wipe_delivered && self.state != WipePending)
            || (self.has_been_active && last < 2)
            || (self.state == Active && !self.has_been_active)
            || (requires_offer && !(1..u32::MAX).contains(&last))
            || (self.state == ProvisionPending && self.has_been_active && last < 3)
        {
            return Err(Denial::InvalidCheckpoint);
        }
        Ok(())
    }

    // A wire ACK carries no key. Only a prior committed delivery on this
    // enrollment makes it meaningful. Early and negative ACKs get the directive.
    fn deliver(&mut self, request: Request) -> Outcome {
        if self.wipe_delivered && matches!(request, Request::AckRemoteWipe { success: true }) {
            self.state = WipeAcknowledged;
            self.wipe_delivered = false;
            Outcome::WipeAcked
        } else {
            self.wipe_delivered = true;
            Outcome::RemoteWipe
        }
    }

    fn issue(&mut self) -> Result<PolicyKey, Denial> {
        let key = self
            .last_issued
            .0
            .checked_add(1)
            .ok_or(Denial::KeyExhausted)?;
        self.last_issued = PolicyKey(key);
        Ok(self.last_issued)
    }

    fn device(&mut self, event: Event, disposition: Disposition) -> Result<Outcome, Denial> {
        // Trusted retry-limit evidence preempts even a missing or stale key.
        let denial = match disposition {
            Disposition::RemoteWipe => {
                self.state = WipePending;
                return Ok(match event {
                    Event::Provision(request) => self.deliver(request),
                    _ => Outcome::Denied,
                });
            }
            Disposition::Quarantine => Some(Quarantined),
            Disposition::Block => Some(Blocked),
            Disposition::Allow => None,
        };
        if matches!(self.state, Quarantined | Blocked) {
            return Err(Denial::InvalidTransition);
        }
        match event {
            Event::Provision(Request::RequestPolicy) => {
                if self.state != ProvisionPending {
                    // Reserve space for the final key before issuing an offer.
                    self.last_issued
                        .0
                        .checked_add(2)
                        .ok_or(Denial::KeyExhausted)?;
                    self.issue()?;
                    self.state = ProvisionPending;
                }
                return Ok(Outcome::PolicyOffer(self.last_issued));
            }
            Event::Provision(Request::AckPolicy(key, status)) => {
                if self.state != ProvisionPending || key != self.last_issued {
                    return Err(Denial::InvalidKey);
                }
                if status != PolicyStatus::Applied {
                    self.state = Blocked;
                    return Ok(Outcome::Denied);
                }
            }
            Event::Authorize(key) => {
                if self.state != Active || key != Some(self.last_issued) {
                    return Err(Denial::InvalidKey);
                }
            }
            _ => return Err(Denial::InvalidTransition),
        }
        if let Some(state) = denial {
            self.state = state;
            return Ok(Outcome::Denied);
        }
        if self.state == Active {
            return Ok(Outcome::Authorized);
        }
        let key = self.issue()?;
        self.state = Active;
        self.has_been_active = true;
        Ok(Outcome::Provisioned(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Event::{Authorize, CompleteWipe, Enroll, Provision, ReplacePolicy, RequestWipe};
    use PolicyStatus::Applied;
    use Request::{AckPolicy, AckRemoteWipe, RequestPolicy};

    type Row = Checkpoint<'static>;
    const DEVICE: Grant = Grant::Device(Disposition::Allow);
    const OFFER: Event = Provision(RequestPolicy);
    const ACK: Event = Provision(AckRemoteWipe { success: true });
    const OWNER: Owner = Owner {
        tenant_id: 1,
        user_id: 2,
        mailbox_id: 3,
    };
    const BINDING: Binding<'static> = Binding {
        owner: OWNER,
        company_id: 4,
        device_id: "Phone5",
        enrollment_generation: Generation(6),
        revocation_generation: Generation(7),
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        policy_version: 8,
        revoked: false,
        grant: DEVICE,
    };

    fn enroll(floor: u32) -> Row {
        let live = Live {
            grant: Grant::Enroll(PolicyKey(floor)),
            ..LIVE
        };
        let result = plan(None, Some(live), Enroll).unwrap();
        assert_eq!(result.outcome, Outcome::Recorded);
        assert_eq!(result.next.state, Unprovisioned);
        assert_eq!(result.next.last_issued, PolicyKey(floor));
        result.next
    }

    fn run(row: Row, grant: Grant, event: Event) -> Result<Plan<'static>, Denial> {
        let live = Live {
            grant,
            policy_version: row.policy_version,
            ..LIVE
        };
        plan(Some(row), Some(live), event)
    }

    fn step(row: Row, grant: Grant, event: Event, expected: Outcome) -> Row {
        let result = run(row, grant, event).unwrap();
        assert_eq!(result.outcome, expected);
        assert!(result.next.binding == row.binding);
        assert!(result.next.last_issued.0 >= row.last_issued.0);
        result.next.validate().unwrap();
        result.next
    }

    fn offer(row: Row) -> Row {
        let next = step(
            row,
            DEVICE,
            OFFER,
            Outcome::PolicyOffer(PolicyKey(row.last_issued.0 + 1)),
        );
        assert_eq!(next.state, ProvisionPending);
        next
    }

    fn activate(row: Row) -> Row {
        let ack = Provision(AckPolicy(row.last_issued, Applied));
        let next = step(
            row,
            DEVICE,
            ack,
            Outcome::Provisioned(PolicyKey(row.last_issued.0 + 1)),
        );
        assert_eq!(next.state, Active);
        assert!(next.has_been_active);
        next
    }

    fn arm(row: Row) -> Row {
        let pending = step(row, Grant::AdminWipe, RequestWipe, Outcome::Recorded);
        assert_eq!(pending.state, WipePending);
        assert!(!pending.wipe_delivered);
        pending
    }

    fn changed(edit: impl FnOnce(&mut Binding<'static>)) -> Binding<'static> {
        let mut binding = BINDING;
        edit(&mut binding);
        binding
    }

    #[test]
    fn missing_revoked_and_foreign_grants_fail_identically_even_on_keyless_ack() {
        let active = activate(offer(enroll(0)));
        let delivered = step(arm(active), DEVICE, OFFER, Outcome::RemoteWipe);
        let check = |live| {
            let data = Authorize(Some(active.last_issued));
            for (row, event) in [(active, data), (active, OFFER), (delivered, ACK)] {
                assert_eq!(plan(Some(row), live, event).err(), Some(Denial::Forbidden));
            }
        };
        check(None);
        check(Some(Live {
            revoked: true,
            ..LIVE
        }));
        for binding in [
            changed(|b| b.owner.tenant_id = 9),
            changed(|b| b.owner.user_id = 9),
            changed(|b| b.owner.mailbox_id = 9),
            changed(|b| b.company_id = 9),
            changed(|b| b.device_id = "phone5"),
            changed(|b| b.enrollment_generation = Generation(9)),
            changed(|b| b.revocation_generation = Generation(9)),
        ] {
            check(Some(Live { binding, ..LIVE }));
        }
        assert_eq!(plan(None, Some(LIVE), OFFER).err(), Some(Denial::Forbidden));
        assert_eq!(
            plan(None, Some(LIVE), Enroll).err(),
            Some(Denial::Forbidden)
        );
        assert!(run(delivered, Grant::Enroll(PolicyKey(0)), Enroll).is_err());
    }

    #[test]
    fn invalid_identity_or_policy_cannot_create_a_row() {
        let new = Live {
            grant: Grant::Enroll(PolicyKey(0)),
            ..LIVE
        };
        let reject = |live| {
            assert_eq!(
                plan(None, Some(live), Enroll).err(),
                Some(Denial::Forbidden)
            );
        };
        reject(Live {
            policy_version: 0,
            ..new
        });
        reject(Live {
            revoked: true,
            ..new
        });
        for binding in [
            changed(|b| b.owner.tenant_id = 0),
            changed(|b| b.owner.user_id = -1),
            changed(|b| b.owner.mailbox_id = 0),
            changed(|b| b.company_id = 0),
            changed(|b| b.enrollment_generation = Generation(0)),
            changed(|b| b.revocation_generation = Generation(0)),
            changed(|b| b.device_id = ""),
            changed(|b| b.device_id = "a-b"),
            changed(|b| b.device_id = "é"),
            changed(|b| b.device_id = "123456789012345678901234567890123"),
        ] {
            reject(Live { binding, ..new });
        }
    }

    #[test]
    fn malformed_checkpoints_never_resume() {
        let row = enroll(0);
        let reject = |invalid| {
            assert_eq!(
                plan(Some(invalid), Some(LIVE), OFFER).err(),
                Some(Denial::InvalidCheckpoint)
            );
        };
        reject(Row {
            wipe_delivered: true,
            ..row
        });
        reject(Row {
            policy_version: 0,
            ..row
        });
        for (state, last, has_been_active) in [
            (Active, 0, true),
            (Active, 2, false),
            (ProvisionPending, 0, false),
            (ProvisionPending, u32::MAX, false),
            (Unprovisioned, 1, true),
            (ProvisionPending, 2, true),
        ] {
            reject(Row {
                state,
                last_issued: PolicyKey(last),
                has_been_active,
                ..row
            });
        }
    }

    #[test]
    fn admin_wipe_requires_a_possible_key_history_for_denied_devices() {
        for state in [Blocked, Quarantined] {
            for floor in [0, u32::MAX] {
                let invalid = Row {
                    state,
                    ..enroll(floor)
                };
                assert_eq!(
                    run(invalid, Grant::AdminWipe, RequestWipe).err(),
                    Some(Denial::InvalidCheckpoint)
                );
            }
            // A previously active device can be denied on its last final key.
            let active = activate(offer(enroll(u32::MAX - 2)));
            arm(Row { state, ..active });
        }
    }

    #[test]
    fn only_the_pending_offer_replays_and_only_the_final_key_admits_data() {
        let pending = offer(enroll(40));
        assert!(step(pending, DEVICE, OFFER, Outcome::PolicyOffer(PolicyKey(41))) == pending);
        assert!(run(pending, DEVICE, Authorize(Some(pending.last_issued))).is_err());
        for key in [0, 40, 42, u32::MAX] {
            let ack = Provision(AckPolicy(PolicyKey(key), Applied));
            assert_eq!(run(pending, DEVICE, ack).err(), Some(Denial::InvalidKey));
        }
        let active = activate(pending);
        assert_eq!(active.last_issued, PolicyKey(42));
        let data = Authorize(Some(active.last_issued));
        assert!(step(active, DEVICE, data, Outcome::Authorized) == active);
        for key in [
            None,
            Some(PolicyKey(0)),
            Some(PolicyKey(41)),
            Some(PolicyKey(43)),
        ] {
            assert_eq!(
                run(active, DEVICE, Authorize(key)).err(),
                Some(Denial::InvalidKey)
            );
        }
        let replay = Provision(AckPolicy(pending.last_issued, Applied));
        assert!(run(active, DEVICE, replay).is_err());
        assert!(run(active, DEVICE, ACK).is_err());
        let renewed = offer(active);
        assert!(run(renewed, DEVICE, data).is_err());
        assert!(run(renewed, DEVICE, replay).is_err());
        assert_eq!(activate(renewed).last_issued, PolicyKey(44));
    }

    #[test]
    fn reserve_the_entire_pair_without_wrapping_or_losing_wipe_access() {
        let last = activate(offer(enroll(u32::MAX - 2)));
        assert_eq!(last.last_issued, PolicyKey(u32::MAX));
        for row in [enroll(u32::MAX - 1), last] {
            assert_eq!(run(row, DEVICE, OFFER).err(), Some(Denial::KeyExhausted));
        }
        assert_eq!(arm(last).last_issued, last.last_issued);
    }

    #[test]
    fn policy_change_retires_keys_but_preserves_the_floor_and_wipe_eligibility() {
        let first = offer(enroll(0));
        for row in [enroll(0), first] {
            assert!(run(row, Grant::AdminWipe, RequestWipe).is_err());
        }
        let active = activate(first);
        let newer = Live {
            policy_version: 9,
            ..LIVE
        };
        let admin = Live {
            grant: Grant::ReplacePolicy,
            ..newer
        };
        for version in [7, 8] {
            let stale = Live {
                policy_version: version,
                ..admin
            };
            assert_eq!(
                plan(Some(active), Some(stale), ReplacePolicy).err(),
                Some(Denial::StalePolicy)
            );
        }
        let data = Authorize(Some(active.last_issued));
        assert_eq!(
            plan(Some(active), Some(newer), data).err(),
            Some(Denial::StalePolicy)
        );
        for row in [first, active, offer(active)] {
            let reset = plan(Some(row), Some(admin), ReplacePolicy).unwrap().next;
            assert_eq!(reset.policy_version, 9);
            assert_eq!(reset.state, Unprovisioned);
            assert_eq!(reset.last_issued, row.last_issued);
            assert_eq!(reset.has_been_active, row.has_been_active);
            assert!(run(reset, DEVICE, data).is_err());
            let renewed = offer(reset);
            let stale = Provision(AckPolicy(row.last_issued, Applied));
            assert!(run(renewed, DEVICE, stale).is_err());
            if row.has_been_active {
                arm(reset);
                arm(renewed);
            } else {
                assert!(run(renewed, Grant::AdminWipe, RequestWipe).is_err());
            }
        }
    }

    #[test]
    fn unsuccessful_policy_acks_and_live_denials_stay_closed_but_wipeable() {
        let pending = offer(enroll(0));
        for status in [
            PolicyStatus::NotApplied,
            PolicyStatus::PartiallyApplied,
            PolicyStatus::ExternallyManaged,
        ] {
            let ack = Provision(AckPolicy(pending.last_issued, status));
            let blocked = step(pending, DEVICE, ack, Outcome::Denied);
            assert_eq!(blocked.state, Blocked);
            assert_eq!(blocked.last_issued, pending.last_issued);
            arm(blocked);
        }
        let active = activate(pending);
        let ack = Provision(AckPolicy(pending.last_issued, Applied));
        let data = Authorize(Some(active.last_issued));
        for (disposition, expected) in [
            (Disposition::Quarantine, Quarantined),
            (Disposition::Block, Blocked),
        ] {
            for (row, event) in [(pending, ack), (active, data)] {
                let denied = step(row, Grant::Device(disposition), event, Outcome::Denied);
                assert_eq!(denied.state, expected);
                assert!(run(denied, DEVICE, OFFER).is_err());
                assert!(run(denied, DEVICE, data).is_err());
                arm(denied);
            }
        }
    }

    #[test]
    fn retry_limit_preempts_bad_keys_and_never_consumes_an_unsolicited_ack() {
        let wipe = Grant::Device(Disposition::RemoteWipe);
        let initial = enroll(0);
        for row in [initial, offer(initial), activate(offer(initial))] {
            let pending = step(row, wipe, Authorize(None), Outcome::Denied);
            assert_eq!(pending.state, WipePending);
            assert!(!pending.wipe_delivered);
            let delivered = step(row, wipe, ACK, Outcome::RemoteWipe);
            assert!(delivered.wipe_delivered);
            assert_eq!(delivered.state, WipePending);
        }
    }

    #[test]
    fn wipe_requires_committed_delivery_success_and_independent_confirmation() {
        let active = activate(offer(enroll(0)));
        assert!(run(active, DEVICE, RequestWipe).is_err());
        assert!(run(active, Grant::AdminWipe, OFFER).is_err());
        assert!(run(active, Grant::ConfirmExecution, CompleteWipe).is_err());
        let pending = arm(active);
        let delivered = step(pending, DEVICE, OFFER, Outcome::RemoteWipe);
        // If delivery did not commit, a positive ACK still gets the directive.
        assert!(step(pending, DEVICE, ACK, Outcome::RemoteWipe) == delivered);
        let failed = Provision(AckRemoteWipe { success: false });
        assert!(step(delivered, DEVICE, failed, Outcome::RemoteWipe) == delivered);
        assert!(run(delivered, Grant::ConfirmExecution, CompleteWipe).is_err());
        let newer = Live {
            policy_version: 9,
            ..LIVE
        };
        let acked = plan(Some(delivered), Some(newer), ACK).unwrap();
        assert_eq!(acked.outcome, Outcome::WipeAcked);
        assert_eq!(acked.next.state, WipeAcknowledged);
        assert!(!acked.next.wipe_delivered);
        assert!(run(acked.next, DEVICE, CompleteWipe).is_err());
        let wiped = step(
            acked.next,
            Grant::ConfirmExecution,
            CompleteWipe,
            Outcome::Recorded,
        );
        assert_eq!(wiped.state, Wiped);
        assert!(run(wiped, Grant::ConfirmExecution, CompleteWipe).is_err());
        for row in [pending, delivered, acked.next, wiped] {
            assert_eq!(row.last_issued, active.last_issued);
            assert!(run(row, DEVICE, Authorize(Some(active.last_issued))).is_err());
            assert!(run(row, Grant::AdminWipe, RequestWipe).is_err());
            let policy = Live {
                grant: Grant::ReplacePolicy,
                ..newer
            };
            assert!(plan(Some(row), Some(policy), ReplacePolicy).is_err());
        }
        for row in [acked.next, wiped] {
            assert!(run(row, DEVICE, ACK).is_err());
            assert!(run(row, DEVICE, OFFER).is_err());
        }
    }
}
