//! In-memory preflight for one notice per custodian in a case generation.
//! Serialize the guard under the case lock, including denials. Persist fences,
//! policy and clock advances across retries. Commit admitted transitions with
//! their audit, operation consumption and delivery intents. Never reset the
//! guard on uncertain commit or use notice expiry to release a hold.
//!
//! A compliance writer records evidence obtained independently from the
//! authenticated custodian or delivery service. A digest alone proves no
//! identity. Supply trusted UTC Unix seconds and never log the inputs.
#![forbid(unsafe_code)]

pub use crate::compliance_search_term_cap_guard::{Binding, State};
use crate::ediscovery_hold_cap_guard::MAX_CUSTODIANS;
use crate::hold_notice_ack_guard::{MAX_ESCALATION_SECONDS, MAX_REMINDERS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation, OperationId};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::{BTreeSet, HashMap};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const OPERATION_TTL_SECS: i64 = 300;
const MAX_OPERATIONS: usize = 4096;
const WRITE: &str = "compliance.write";

// Exact security column of admin-identity's private roles::PERM_CLASSES,
// including shared grants. The catalog parity test detects drift.
const PERM_CLASSES: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    WRITE,
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

#[derive(Clone, Copy)]
pub struct Policy {
    /// Exactly one approved template. Rotation requires a new generation.
    pub notice_template_digest: Digest,
    pub max_ack_ttl_secs: i64,
    pub require_explicit_ack: bool,
    pub min_reminder_interval_secs: i64,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_ESCALATION_SECONDS).contains(&self.max_ack_ttl_secs)
            || !(1..=MAX_ESCALATION_SECONDS).contains(&self.min_reminder_interval_secs)
            || nonzero(self.notice_template_digest).is_err()
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        // Different singleton template allowlists have no intersection.
        if nonzero(self.notice_template_digest)? != nonzero(live.notice_template_digest)? {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            max_ack_ttl_secs: self.max_ack_ttl_secs.min(live.max_ack_ttl_secs),
            require_explicit_ack: self.require_explicit_ack || live.require_explicit_ack,
            min_reminder_interval_secs: self
                .min_reminder_interval_secs
                .max(live.min_reminder_interval_secs),
            ..self
        })
    }
}

/// Trusted evidence for the locked case. Forward positive fences even on
/// partial reads. Legal hold here is an independent preservation order.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: Option<State>,
    pub policy: Option<Policy>,
    /// Current active case assignment resolved by the server.
    pub custodian_id: Option<i64>,
    /// Server-issued operation for this custodian and original issue time,
    /// inseparable across retries. Operations expire after five minutes.
    pub operation: OperationId,
    pub operation_issued_at: i64,
    /// Independently authenticated SHA-256 seal of the receipt. See Receipt.
    pub ack_receipt_seal: Option<Digest>,
}

/// Seal the domain tag b"setjoin/compliance/hold-notice/v1\0", tenant, case,
/// generation, custodian, original issue time, original deadline, template
/// digest, acknowledgement time, explicit flag (one byte, 0 or 1), and digest
/// of the exact receipt bytes. Integers are big-endian 64-bit values.
#[derive(Clone, Copy)]
pub struct Receipt {
    pub acknowledged_at: i64,
    pub explicit: bool,
    pub digest: Digest,
}

#[derive(Clone, Copy)]
pub enum Action {
    /// The exclusive acknowledgement deadline is measured from issuance.
    Issue {
        ack_ttl_secs: i64,
    },
    /// One-based, with no skipped or repeated ordinals.
    Remind {
        ordinal: u8,
    },
    Acknowledge(Receipt),
    /// At or after the deadline only escalation is admissible.
    Escalate,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub custodian_id: i64,
    pub notice_template_digest: Digest,
    pub action: Action,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub enum Decision {
    Issued,
    Reminded,
    Acknowledged,
    Escalated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    IncompleteEvidence,
    InvalidPolicy,
    InvalidClock,
    InvalidOperation,
    InvalidCustodian,
    InvalidTtl,
    PinMismatch,
    ExplicitAckRequired,
    InvalidReceipt,
    InvalidReminder,
    NotDue,
    EscalationRequired,
    MissingNotice,
    Replay,
    Capacity,
}

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        // An unrelated unconfined role must never widen an OU-only grant.
        if !self.direct
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > PERM_CLASSES.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !PERM_CLASSES.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn authorize(tenant: i64, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<(), Denial> {
    Access {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        domain: user.domain_id(),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        global: admin.global_any(PERM_CLASSES),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant)
}

fn nonzero(digest: Digest) -> Result<CtOutput<Sha256>, Denial> {
    let pin = CtOutput::<Sha256>::new(digest.0.into());
    if pin == CtOutput::new([0; 32].into()) {
        return Err(Denial::PinMismatch);
    }
    Ok(pin)
}

#[derive(Clone, Copy)]
struct Notice {
    issued_at: i64,
    original_deadline: i64,
    last_send: i64,
    reminders: u8,
}

#[derive(Clone, Copy)]
enum Entry {
    Pending(Notice),
    Acknowledged,
    Escalated,
}

impl Notice {
    fn verify_receipt(
        self,
        request: Request,
        receipt: Receipt,
        seal: Option<Digest>,
        now: i64,
        policy: Policy,
    ) -> Result<(), Denial> {
        if !(self.issued_at..=now).contains(&receipt.acknowledged_at) {
            return Err(Denial::InvalidReceipt);
        }
        let expected = nonzero(seal.ok_or(Denial::IncompleteEvidence)?)?;
        let digest = nonzero(receipt.digest)?;
        let binding = request.binding;
        let hash = Sha256::new()
            .chain_update(b"setjoin/compliance/hold-notice/v1\0")
            .chain_update(binding.tenant_id.to_be_bytes())
            .chain_update(binding.case_id.to_be_bytes())
            .chain_update(binding.generation.0.to_be_bytes())
            .chain_update(request.custodian_id.to_be_bytes())
            .chain_update(self.issued_at.to_be_bytes())
            .chain_update(self.original_deadline.to_be_bytes())
            .chain_update(request.notice_template_digest.0)
            .chain_update(receipt.acknowledged_at.to_be_bytes())
            .chain_update([u8::from(receipt.explicit)])
            .chain_update(digest.into_bytes())
            .finalize();
        if expected != CtOutput::new(hash) {
            return Err(Denial::PinMismatch);
        }
        if policy.require_explicit_ack && !receipt.explicit {
            return Err(Denial::ExplicitAckRequired);
        }
        Ok(())
    }

    fn transition(
        mut self,
        request: Request,
        seal: Option<Digest>,
        now: i64,
        policy: Policy,
    ) -> Result<(Entry, Decision), Denial> {
        // Apply every tightening to outstanding notices from their original
        // issue time. Even a late reminder can never restart the SLA.
        let deadline = self
            .issued_at
            .checked_add(policy.max_ack_ttl_secs)
            .ok_or(Denial::InvalidClock)?
            .min(self.original_deadline);
        match request.action {
            Action::Issue { .. } => Err(Denial::Replay),
            Action::Escalate if now >= deadline => Ok((Entry::Escalated, Decision::Escalated)),
            Action::Escalate => Err(Denial::NotDue),
            _ if now >= deadline => Err(Denial::EscalationRequired),
            Action::Remind { ordinal } => {
                if ordinal > MAX_REMINDERS || self.reminders.checked_add(1) != Some(ordinal) {
                    return Err(Denial::InvalidReminder);
                }
                let due = self
                    .last_send
                    .checked_add(policy.min_reminder_interval_secs)
                    .ok_or(Denial::InvalidClock)?;
                if now < due {
                    return Err(Denial::NotDue);
                }
                self.reminders = ordinal;
                self.last_send = now;
                Ok((Entry::Pending(self), Decision::Reminded))
            }
            Action::Acknowledge(receipt) => {
                self.verify_receipt(request, receipt, seal, now, policy)?;
                Ok((Entry::Acknowledged, Decision::Acknowledged))
            }
        }
    }
}

pub struct ComplianceHoldNoticePinGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    custodians: HashMap<i64, Entry>,
    consumed: HashMap<(i64, [u8; 16]), i64>,
}

impl ComplianceHoldNoticePinGuard {
    /// Initialize a fresh generation with an independently approved template.
    pub fn new(binding: Binding, initial: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.case_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        initial.validate()?;
        Ok(Self {
            binding,
            terminal: None,
            held_floor: initial,
            last_now: 0,
            custodians: HashMap::new(),
            consumed: HashMap::new(),
        })
    }

    /// Clockless, idempotent observation. Clearance grants no write authority.
    pub fn observe(&mut self, live: &Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold == Some(true), Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == Some(State::Compromised), Denial::Compromised),
            (live.state == Some(State::Revoked), Denial::Revoked),
            (live.state == Some(State::Disabled), Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live,
        request: Request,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.check(live, request, now, |tenant| {
            authorize(tenant, user, admin)
        })
    }

    fn check(
        &mut self,
        live: &Live,
        request: Request,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Decision, Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        if live.state == Some(State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        if live.state != Some(State::Active)
            || live.legal_hold != Some(false)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::IncompleteEvidence);
        }
        let floor = self
            .held_floor
            .intersect(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        // Retain valid tightenings even on a denied action. Advance the
        // clock before eviction so rollback cannot revive a consumed key.
        self.held_floor = floor;
        self.last_now = now;
        self.consumed.retain(|_, end| *end > now);

        let id = request.custodian_id;
        if id <= 0 || live.custodian_id != Some(id) {
            return Err(Denial::InvalidCustodian);
        }
        if nonzero(request.notice_template_digest)? != nonzero(floor.notice_template_digest)? {
            return Err(Denial::PinMismatch);
        }
        // Internal eviction times may exceed the last representable UTC
        // instant. Escalation must still work at that instant.
        let expires = live
            .operation_issued_at
            .checked_add(OPERATION_TTL_SECS)
            .ok_or(Denial::InvalidOperation)?;
        if live.operation.0 == [0; 16]
            || live.operation_issued_at < 0
            || !(live.operation_issued_at..expires).contains(&now)
        {
            return Err(Denial::InvalidOperation);
        }
        let key = (id, live.operation.0);
        if self.consumed.contains_key(&key) {
            return Err(Denial::Replay);
        }
        let (next, decision) = match self.custodians.get(&id) {
            Some(Entry::Acknowledged | Entry::Escalated) => return Err(Denial::Replay),
            Some(Entry::Pending(notice)) => {
                notice.transition(request, live.ack_receipt_seal, now, floor)?
            }
            None => {
                let Action::Issue { ack_ttl_secs } = request.action else {
                    return Err(Denial::MissingNotice);
                };
                if !(1..=floor.max_ack_ttl_secs).contains(&ack_ttl_secs) {
                    return Err(Denial::InvalidTtl);
                }
                let original_deadline = now
                    .checked_add(ack_ttl_secs)
                    .filter(|&end| end <= MAX_UNIX_SECONDS)
                    .ok_or(Denial::InvalidClock)?;
                if self.custodians.len() >= MAX_CUSTODIANS {
                    return Err(Denial::Capacity);
                }
                let notice = Notice {
                    issued_at: now,
                    original_deadline,
                    last_send: now,
                    reminders: 0,
                };
                (Entry::Pending(notice), Decision::Issued)
            }
        };
        if self.consumed.len() >= MAX_OPERATIONS {
            return Err(Denial::Capacity);
        }
        self.consumed.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.custodians
            .try_reserve(1)
            .map_err(|_| Denial::Capacity)?;
        self.consumed.insert(key, expires);
        self.custodians.insert(id, next);
        Ok(decision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Decision::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        case_id: 11,
        generation: Generation(13),
    };
    const POLICY: Policy = Policy {
        notice_template_digest: Digest([3; 32]),
        max_ack_ttl_secs: 100,
        require_explicit_ack: false,
        min_reminder_interval_secs: 5,
    };
    const STRICT: Policy = Policy {
        max_ack_ttl_secs: 20,
        require_explicit_ack: true,
        min_reminder_interval_secs: 10,
        ..POLICY
    };
    const LIVE: Live = Live {
        binding: BINDING,
        legal_hold: Some(false),
        immutable: Some(false),
        locked: Some(false),
        state: Some(State::Active),
        policy: Some(POLICY),
        custodian_id: Some(17),
        operation: OperationId([1; 16]),
        operation_issued_at: 0,
        ack_receipt_seal: None,
    };
    const ISSUE: Request = Request {
        binding: BINDING,
        custodian_id: 17,
        notice_template_digest: POLICY.notice_template_digest,
        action: Action::Issue { ack_ttl_secs: 100 },
    };
    const ACK: Receipt = Receipt {
        acknowledged_at: 12,
        explicit: true,
        digest: Digest([4; 32]),
    };

    fn guard() -> ComplianceHoldNoticePinGuard {
        ComplianceHoldNoticePinGuard::new(BINDING, POLICY).unwrap()
    }

    fn run(
        g: &mut ComplianceHoldNoticePinGuard,
        live: Live,
        request: Request,
        now: i64,
    ) -> Result<Decision, Denial> {
        g.check(&live, request, now, |binding| {
            assert!(binding == BINDING);
            Ok(())
        })
    }

    fn issued() -> ComplianceHoldNoticePinGuard {
        let mut g = guard();
        assert_eq!(run(&mut g, LIVE, ISSUE, 0), Ok(Issued));
        g
    }

    fn op(id: u8) -> Live {
        Live {
            operation: OperationId([id; 16]),
            ..LIVE
        }
    }

    fn action(action: Action) -> Request {
        Request { action, ..ISSUE }
    }

    // Independent SHA-256 vectors for the original notice and receipt above.
    fn sealed(explicit: bool) -> Live {
        let hex = if explicit {
            "b9fdc00d71312a81ab5d87a54b377f28c7a9dc5a90716751d13ac99ab6cc8a22"
        } else {
            "7fe292ae8ae83c39bf33633250ef3fcb8edb7fa5e603f064085923abc9c0de9c"
        };
        Live {
            ack_receipt_seal: Some(Digest::from_hex(hex).unwrap()),
            ..op(4)
        }
    }

    #[test]
    fn foreign_bindings_neither_observe_nor_disclose_state() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                case_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                ComplianceHoldNoticePinGuard::new(binding, POLICY),
                Err(BindingMismatch)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                case_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(14),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let terminal = Live {
                legal_hold: Some(true),
                ..LIVE
            };
            let foreign = Request { binding, ..ISSUE };
            for live in [
                terminal,
                Live {
                    state: Some(State::Quarantined),
                    ..LIVE
                },
            ] {
                assert_eq!(
                    g.check(&live, foreign, 0, |_| unreachable!()),
                    Err(BindingMismatch)
                );
                assert_eq!(g.observe(&Live { binding, ..live }), Err(BindingMismatch));
            }
            assert_eq!(g.observe(&LIVE), Ok(()));
            assert_eq!(g.observe(&terminal), Err(LegalHold));
            assert_eq!(
                g.check(&LIVE, foreign, 0, |_| unreachable!()),
                Err(BindingMismatch)
            );
            assert_eq!(
                run(&mut g, Live { binding, ..LIVE }, ISSUE, 0),
                Err(BindingMismatch)
            );
        }
    }

    #[test]
    fn partial_clockless_evidence_only_strengthens_fences() {
        let mut g = guard();
        let partial = Live {
            policy: None,
            state: None,
            ..LIVE
        };
        for (live, reason) in [
            (
                Live {
                    state: Some(State::Disabled),
                    ..partial
                },
                Disabled,
            ),
            (
                Live {
                    state: Some(State::Revoked),
                    ..partial
                },
                Revoked,
            ),
            (
                Live {
                    state: Some(State::Compromised),
                    ..partial
                },
                Compromised,
            ),
            (
                Live {
                    locked: Some(true),
                    ..partial
                },
                Locked,
            ),
            (
                Live {
                    immutable: Some(true),
                    ..partial
                },
                Immutable,
            ),
            (
                Live {
                    legal_hold: Some(true),
                    immutable: Some(true),
                    ..partial
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.check(&live, ISSUE, i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(&LIVE), Err(reason));
            assert_eq!(
                g.observe(&Live {
                    state: Some(State::Disabled),
                    ..LIVE
                }),
                Err(reason)
            );
        }
    }

    #[test]
    fn authorize_before_transient_facts_clock_and_replay() {
        let mut g = issued();
        let quarantined = Live {
            state: Some(State::Quarantined),
            ..LIVE
        };
        for live in [
            quarantined,
            Live {
                policy: None,
                ..LIVE
            },
            Live {
                state: None,
                ..LIVE
            },
            Live {
                custodian_id: None,
                ..LIVE
            },
            Live {
                policy: Some(STRICT),
                ..LIVE
            },
        ] {
            for now in [1, i64::MAX] {
                assert_eq!(
                    g.check(&live, ISSUE, now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(run(&mut g, quarantined, ISSUE, 1), Err(Quarantined));
        for live in [
            Live {
                legal_hold: None,
                ..LIVE
            },
            Live {
                immutable: None,
                ..LIVE
            },
            Live {
                locked: None,
                ..LIVE
            },
            Live {
                state: None,
                ..LIVE
            },
        ] {
            assert_eq!(run(&mut g, live, ISSUE, 1), Err(IncompleteEvidence));
        }
        assert_eq!(g.last_now, 0);
        assert_eq!(g.held_floor.max_ack_ttl_secs, 100);
        assert_eq!(
            run(&mut g, op(2), action(Action::Remind { ordinal: 1 }), 5),
            Ok(Reminded)
        );
    }

    #[test]
    fn stale_policy_cannot_relax_existing_or_future_notices_even_after_denial() {
        let mut g = issued();
        let remind = action(Action::Remind { ordinal: 1 });
        let strict = Live {
            policy: Some(STRICT),
            ..op(2)
        };
        assert_eq!(run(&mut g, strict, remind, 5), Err(NotDue));
        assert_eq!(run(&mut g, op(2), remind, 9), Err(NotDue));
        assert_eq!(run(&mut g, op(2), remind, 10), Ok(Reminded));
        let implicit = action(Action::Acknowledge(Receipt {
            explicit: false,
            ..ACK
        }));
        assert_eq!(
            run(&mut g, sealed(false), implicit, 12),
            Err(ExplicitAckRequired)
        );
        let other = Live {
            custodian_id: Some(18),
            ..LIVE
        };
        assert_eq!(
            run(
                &mut g,
                other,
                Request {
                    custodian_id: 18,
                    ..ISSUE
                },
                13
            ),
            Err(InvalidTtl)
        );
        assert_eq!(
            run(&mut g, op(3), action(Action::Escalate), 19),
            Err(NotDue)
        );
        assert_eq!(
            run(&mut g, sealed(true), action(Action::Acknowledge(ACK)), 20),
            Err(EscalationRequired)
        );
        assert_eq!(
            run(&mut g, op(3), action(Action::Escalate), 20),
            Ok(Escalated)
        );
        assert_eq!(
            run(&mut g, op(4), action(Action::Escalate), 21),
            Err(Replay)
        );
    }

    #[test]
    fn disjoint_or_invalid_policy_never_changes_floor_clock_or_replay_history() {
        let mut g = issued();
        let disjoint = Policy {
            notice_template_digest: Digest([5; 32]),
            ..STRICT
        };
        assert_eq!(disjoint.validate(), Ok(()));
        for policy in [
            None,
            Some(disjoint),
            Some(Policy {
                notice_template_digest: Digest([0; 32]),
                ..STRICT
            }),
            Some(Policy {
                max_ack_ttl_secs: 0,
                ..STRICT
            }),
            Some(Policy {
                max_ack_ttl_secs: i64::MAX,
                ..STRICT
            }),
            Some(Policy {
                min_reminder_interval_secs: -1,
                ..STRICT
            }),
        ] {
            assert_eq!(
                run(&mut g, Live { policy, ..LIVE }, ISSUE, 301),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                run(
                    &mut g,
                    Live {
                        policy: Some(STRICT),
                        ..LIVE
                    },
                    ISSUE,
                    now
                ),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.last_now, 0);
        assert_eq!(g.consumed.len(), 1);
        assert_eq!(g.held_floor.max_ack_ttl_secs, 100);
        assert_eq!(g.held_floor.min_reminder_interval_secs, 5);
        assert!(!g.held_floor.require_explicit_ack);
        assert_eq!(
            run(
                &mut g,
                sealed(false),
                action(Action::Acknowledge(Receipt {
                    explicit: false,
                    ..ACK
                })),
                12
            ),
            Ok(Acknowledged)
        );
    }

    #[test]
    fn zero_changed_and_transplanted_pins_never_acknowledge() {
        let zero = Digest([0; 32]);
        assert!(matches!(
            ComplianceHoldNoticePinGuard::new(
                BINDING,
                Policy {
                    notice_template_digest: zero,
                    ..POLICY
                }
            ),
            Err(InvalidPolicy)
        ));
        let mut g = guard();
        for notice_template_digest in [zero, Digest([9; 32])] {
            assert_eq!(
                run(
                    &mut g,
                    LIVE,
                    Request {
                        notice_template_digest,
                        ..ISSUE
                    },
                    0
                ),
                Err(PinMismatch)
            );
        }
        assert_eq!(run(&mut g, LIVE, ISSUE, 0), Ok(Issued));
        let other = Live {
            custodian_id: Some(18),
            ..LIVE
        };
        assert_eq!(
            run(
                &mut g,
                other,
                Request {
                    custodian_id: 18,
                    ..ISSUE
                },
                0
            ),
            Ok(Issued)
        );
        let ack = action(Action::Acknowledge(ACK));
        assert_eq!(run(&mut g, op(4), ack, 12), Err(IncompleteEvidence));
        for digest in [zero, Digest([6; 32])] {
            assert_eq!(
                run(
                    &mut g,
                    Live {
                        ack_receipt_seal: Some(digest),
                        ..op(4)
                    },
                    ack,
                    12
                ),
                Err(PinMismatch)
            );
            assert_eq!(
                run(
                    &mut g,
                    sealed(true),
                    action(Action::Acknowledge(Receipt { digest, ..ACK })),
                    12
                ),
                Err(PinMismatch)
            );
        }
        assert_eq!(run(&mut g, sealed(false), ack, 12), Err(PinMismatch));
        assert_eq!(
            run(
                &mut g,
                Live {
                    custodian_id: Some(18),
                    ..sealed(true)
                },
                Request {
                    custodian_id: 18,
                    ..ack
                },
                12
            ),
            Err(PinMismatch)
        );
        for acknowledged_at in [-1, 13] {
            let request = action(Action::Acknowledge(Receipt {
                acknowledged_at,
                ..ACK
            }));
            assert_eq!(run(&mut g, sealed(true), request, 12), Err(InvalidReceipt));
        }
        assert_eq!(
            run(
                &mut g,
                Live {
                    policy: Some(STRICT),
                    ..sealed(true)
                },
                ack,
                12
            ),
            Ok(Acknowledged)
        );
        assert_eq!(run(&mut g, op(5), ack, 13), Err(Replay));
        assert_eq!(run(&mut g, op(6), ISSUE, 14), Err(Replay));
    }

    #[test]
    fn reminders_are_contiguous_spaced_and_never_extend_the_original_deadline() {
        let mut g = issued();
        let remind = |ordinal| action(Action::Remind { ordinal });
        for ordinal in [0, 2, u8::MAX] {
            assert_eq!(run(&mut g, op(2), remind(ordinal), 5), Err(InvalidReminder));
        }
        assert_eq!(run(&mut g, op(2), remind(1), 90), Ok(Reminded));
        assert_eq!(run(&mut g, op(3), remind(1), 94), Err(InvalidReminder));
        assert_eq!(run(&mut g, op(3), remind(2), 94), Err(NotDue));
        assert_eq!(run(&mut g, op(3), remind(2), 95), Ok(Reminded));
        assert_eq!(run(&mut g, op(4), ISSUE, 99), Err(Replay));
        assert_eq!(run(&mut g, op(4), remind(3), 100), Err(EscalationRequired));
        assert_eq!(
            run(&mut g, op(4), action(Action::Escalate), 100),
            Ok(Escalated)
        );
        assert_eq!(run(&mut g, op(5), remind(3), 101), Err(Replay));
    }

    #[test]
    fn reminder_limit_and_last_utc_second_still_allow_escalation() {
        let start = MAX_UNIX_SECONDS - 100;
        let live = Live {
            operation_issued_at: start,
            policy: Some(Policy {
                min_reminder_interval_secs: 1,
                ..POLICY
            }),
            ..LIVE
        };
        let mut g = ComplianceHoldNoticePinGuard::new(BINDING, live.policy.unwrap()).unwrap();
        assert_eq!(run(&mut g, live, ISSUE, start), Ok(Issued));
        for ordinal in 1..=MAX_REMINDERS {
            let next = Live {
                operation: OperationId([ordinal + 1; 16]),
                ..live
            };
            let request = action(Action::Remind { ordinal });
            assert_eq!(
                run(&mut g, next, request, start + i64::from(ordinal)),
                Ok(Reminded)
            );
        }
        let last = Live {
            operation: OperationId([255; 16]),
            operation_issued_at: MAX_UNIX_SECONDS - 1,
            ..live
        };
        let extra = action(Action::Remind {
            ordinal: MAX_REMINDERS + 1,
        });
        assert_eq!(
            run(&mut g, last, extra, MAX_UNIX_SECONDS - 1),
            Err(InvalidReminder)
        );
        assert_eq!(
            run(&mut g, last, action(Action::Escalate), MAX_UNIX_SECONDS),
            Ok(Escalated)
        );
    }

    #[test]
    fn replay_is_per_custodian_and_expiry_cannot_reopen_the_notice() {
        let mut g = issued();
        let remind = action(Action::Remind { ordinal: 1 });
        assert_eq!(run(&mut g, LIVE, remind, 5), Err(Replay));
        let other = Live {
            custodian_id: Some(18),
            ..LIVE
        };
        let issue = Request {
            custodian_id: 18,
            ..ISSUE
        };
        assert_eq!(run(&mut g, other, issue, 5), Ok(Issued));
        assert_eq!(run(&mut g, op(2), remind, 5), Ok(Reminded));
        assert_eq!(g.consumed.len(), 3);
        assert_eq!(
            run(&mut g, LIVE, ISSUE, OPERATION_TTL_SECS),
            Err(InvalidOperation)
        );
        assert!(g.consumed.is_empty());
        assert_eq!(run(&mut g, LIVE, ISSUE, 6), Err(InvalidClock));
        let fresh = Live {
            operation_issued_at: OPERATION_TTL_SECS,
            ..op(3)
        };
        assert_eq!(run(&mut g, fresh, ISSUE, OPERATION_TTL_SECS), Err(Replay));
        assert_eq!(
            run(&mut g, fresh, action(Action::Escalate), OPERATION_TTL_SECS),
            Ok(Escalated)
        );
    }

    #[test]
    fn invalid_inventory_operations_and_ttl_cannot_create_notices() {
        let mut g = guard();
        for custodian_id in [None, Some(0), Some(18)] {
            assert_eq!(
                run(
                    &mut g,
                    Live {
                        custodian_id,
                        ..LIVE
                    },
                    ISSUE,
                    0
                ),
                Err(InvalidCustodian)
            );
        }
        for live in [
            op(0),
            Live {
                operation_issued_at: -1,
                ..LIVE
            },
            Live {
                operation_issued_at: 1,
                ..LIVE
            },
            Live {
                operation_issued_at: i64::MAX,
                ..LIVE
            },
        ] {
            assert_eq!(run(&mut g, live, ISSUE, 0), Err(InvalidOperation));
        }
        for ack_ttl_secs in [-1, 0, 101, i64::MAX] {
            assert_eq!(
                run(&mut g, LIVE, action(Action::Issue { ack_ttl_secs }), 0),
                Err(InvalidTtl)
            );
        }
        assert_eq!(
            run(&mut g, LIVE, action(Action::Escalate), 0),
            Err(MissingNotice)
        );
        let live = Live {
            operation_issued_at: MAX_UNIX_SECONDS - OPERATION_TTL_SECS,
            ..LIVE
        };
        assert_eq!(
            run(&mut g, live, ISSUE, MAX_UNIX_SECONDS - 1),
            Err(InvalidClock)
        );
        assert!(g.custodians.is_empty());
        assert!(g.consumed.is_empty());
    }

    #[test]
    fn capacity_never_evicts_a_custodian_or_partially_applies_a_reminder() {
        let mut g = issued();
        for n in 1..MAX_OPERATIONS {
            g.consumed
                .insert((17, u128::try_from(n).unwrap().to_be_bytes()), 6);
        }
        let remind = action(Action::Remind { ordinal: 1 });
        assert_eq!(run(&mut g, op(2), remind, 5), Err(Capacity));
        assert_eq!(run(&mut g, op(2), remind, 6), Ok(Reminded));
        for n in 1..MAX_CUSTODIANS {
            g.custodians
                .insert(100 + i64::try_from(n).unwrap(), Entry::Acknowledged);
        }
        let other = Live {
            custodian_id: Some(18),
            ..op(3)
        };
        assert_eq!(
            run(
                &mut g,
                other,
                Request {
                    custodian_id: 18,
                    ..ISSUE
                },
                6
            ),
            Err(Capacity)
        );
        assert_eq!(
            run(&mut g, op(3), action(Action::Remind { ordinal: 2 }), 11),
            Ok(Reminded)
        );
    }

    #[test]
    fn security_permission_subset_matches_the_catalog_exactly() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let expected: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|name| name == "security"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, PERM_CLASSES.iter().copied().collect());
        assert_eq!(expected.len(), PERM_CLASSES.len());
    }

    #[test]
    fn only_direct_single_role_security_writers_in_this_generation_qualify() {
        let classes = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let all = PERM_CLASSES.iter().copied().map(str::to_owned).collect();
        let session = (ActorId::new(1).unwrap(), BINDING.generation);
        let access = Access {
            user: session,
            admin: session,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &all,
        };
        assert_eq!(access.require_direct_user(BINDING.tenant_id), Ok(()));
        let other_gen = (session.0, Generation(12));
        assert_eq!(
            Access {
                user: other_gen,
                admin: other_gen,
                ..access
            }
            .require_direct_user(BINDING.tenant_id),
            Ok(())
        );
        let zero_gen = (session.0, Generation(0));
        for bad in [
            Access {
                direct: false,
                ..access
            },
            Access {
                admin: (ActorId::new(2).unwrap(), session.1),
                ..access
            },
            Access {
                admin: other_gen,
                ..access
            },
            Access {
                user: zero_gen,
                admin: zero_gen,
                ..access
            },
            Access {
                domain: None,
                ..access
            },
            Access {
                domain: Some(8),
                ..access
            },
            Access {
                admin_scope: None,
                ..access
            },
            Access {
                admin_scope: Some(8),
                ..access
            },
            Access { roles: 0, ..access },
            Access { roles: 2, ..access },
            Access {
                global: true,
                ..access
            },
            Access {
                unconfined: false,
                ..access
            },
            Access {
                classes: None,
                ..access
            },
            Access {
                classes: Some(&mixed),
                ..access
            },
        ] {
            assert_eq!(bad.require_direct_user(BINDING.tenant_id), Err(Forbidden));
        }
        let allowed = |keys: &[&str]| {
            let permissions = keys.iter().copied().map(str::to_owned).collect();
            Access {
                permissions: &permissions,
                ..access
            }
            .require_direct_user(BINDING.tenant_id)
            .is_ok()
        };
        assert!(allowed(&[WRITE]));
        assert!(!allowed(&["compliance.read"]));
        for key in [
            "users.impersonate",
            "audit.export",
            "compliance.write.extra",
        ] {
            assert!(!allowed(&[WRITE, key]));
        }
        for suffix in [
            '\u{c}',
            '\u{a0}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(!allowed(&[WRITE, &format!("compliance.read{suffix}")]));
        }
    }
}
