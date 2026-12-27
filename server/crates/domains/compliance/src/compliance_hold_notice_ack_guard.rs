//! Case-scoped preflight for issued legal-hold notices. Serialize one guard
//! per generation under the case lock. Supply the complete committed roster,
//! trusted UTC Unix seconds and independently authenticated receipt evidence.
//! A compliance writer records the custodian's action and cannot waive it.
//!
//! Retain fences, policy, clock and roster across denials. Persist accepted
//! transitions, replay keys, delivery intents and audit together. Never reset
//! on uncertain commit. An overdue notice needs separate escalation. Closure
//! eligibility alone grants no authority to release a hold. Log only outcomes.
#![forbid(unsafe_code)]

pub use crate::compliance_edisc_hold_sync_guard::{Binding, State};
use crate::ediscovery_hold_cap_guard::MAX_CUSTODIANS;
use crate::hold_notice_ack_guard::{MAX_ESCALATION_SECONDS, MAX_REMINDERS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation, OperationId};
use sha2::{digest::CtOutput, Sha256};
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
pub enum Channel {
    Email,
    Portal,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub max_ack_ttl_secs: i64,
    pub min_reminder_interval_secs: i64,
    /// Zero disables reminders. Acknowledgments remain mandatory.
    pub max_reminders: u8,
    pub allow_email: bool,
    pub allow_portal: bool,
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        if !(1..=MAX_ESCALATION_SECONDS).contains(&self.max_ack_ttl_secs)
            || !(1..=MAX_ESCALATION_SECONDS).contains(&self.min_reminder_interval_secs)
            || self.max_reminders > MAX_REMINDERS
            || !(self.allow_email || self.allow_portal)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_ack_ttl_secs: self.max_ack_ttl_secs.min(live.max_ack_ttl_secs),
            min_reminder_interval_secs: self
                .min_reminder_interval_secs
                .max(live.min_reminder_interval_secs),
            max_reminders: self.max_reminders.min(live.max_reminders),
            allow_email: self.allow_email && live.allow_email,
            allow_portal: self.allow_portal && live.allow_portal,
        }
        .validate()
    }

    fn require_channel(self, channel: Channel) -> Result<(), Denial> {
        match channel {
            Channel::Email if self.allow_email => Ok(()),
            Channel::Portal if self.allow_portal => Ok(()),
            _ => Err(Denial::ChannelDenied),
        }
    }
}

/// One immutable issuance per custodian in this generation.
#[derive(Clone, Copy)]
pub struct Notice {
    pub binding: Binding,
    pub custodian_id: i64,
    pub issued_at: i64,
    /// Exclusive. Policy can shorten this deadline from the original issuance.
    pub deadline_at: i64,
    /// SHA-256 of the exact text delivered to this custodian.
    pub notice_text_digest: Digest,
}

/// Resolve from the authenticated custodian's receipt, never from admin input.
#[derive(Clone, Copy)]
pub struct Receipt {
    pub binding: Binding,
    pub custodian_id: i64,
    pub notice_text_digest: Digest,
    pub channel: Channel,
    pub acknowledged_at: i64,
    pub explicit: bool,
}

/// Forward positive fences even on partial reads. Legal hold here denotes
/// an independent preservation order that prevents changing this case.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: Option<State>,
    pub policy: Option<Policy>,
    /// Complete server inventory in strictly increasing custodian ID order.
    pub notices: Option<&'a [Notice]>,
    pub receipt: Option<Receipt>,
    /// Server-issued per target, inseparable from the original timestamp.
    pub operation: OperationId,
    pub operation_issued_at: i64,
}

#[derive(Clone, Copy)]
pub enum Action {
    Remind {
        custodian_id: i64,
        channel: Channel,
        notice_text_digest: Digest,
        ordinal: u8,
    },
    Acknowledge {
        custodian_id: i64,
    },
    Waive,
    /// Admit one closure attempt only after every custodian has acknowledged.
    CloseHold,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub action: Action,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub enum Decision {
    Reminded,
    Acknowledged,
    ClosureEligible,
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
    InvalidInventory,
    InvalidCustodian,
    PinMismatch,
    InvalidReceipt,
    ChannelDenied,
    InvalidReminder,
    ReminderCap,
    NotDue,
    WaiverForbidden,
    Pending,
    Overdue,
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

struct Entry {
    notice: Notice,
    last_send: i64,
    reminders: u8,
    acknowledged: bool,
}

impl Entry {
    fn overdue(&self, now: i64, policy: Policy) -> Result<bool, Denial> {
        // Neither a reminder nor a later policy can restart the clock.
        let end = self
            .notice
            .issued_at
            .checked_add(policy.max_ack_ttl_secs)
            .ok_or(Denial::InvalidClock)?;
        Ok(now >= end.min(self.notice.deadline_at))
    }

    fn require_pin(&self, digest: Digest) -> Result<(), Denial> {
        if nonzero(self.notice.notice_text_digest)? != nonzero(digest)? {
            return Err(Denial::PinMismatch);
        }
        Ok(())
    }

    fn remind(&mut self, ordinal: u8, now: i64, policy: Policy) -> Result<Decision, Denial> {
        if self.reminders >= policy.max_reminders {
            return Err(Denial::ReminderCap);
        }
        if self.reminders.checked_add(1) != Some(ordinal) {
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
        Ok(Decision::Reminded)
    }

    fn acknowledge(
        &mut self,
        live: &Live<'_>,
        now: i64,
        policy: Policy,
    ) -> Result<Decision, Denial> {
        let receipt = live.receipt.ok_or(Denial::IncompleteEvidence)?;
        if receipt.binding != live.binding
            || receipt.custodian_id != self.notice.custodian_id
            || !receipt.explicit
            || !(self.notice.issued_at..=now).contains(&receipt.acknowledged_at)
        {
            return Err(Denial::InvalidReceipt);
        }
        policy.require_channel(receipt.channel)?;
        self.require_pin(receipt.notice_text_digest)?;
        self.acknowledged = true;
        Ok(Decision::Acknowledged)
    }
}

pub struct ComplianceHoldNoticeAckGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    roster: Vec<Entry>,
    consumed: HashMap<(Option<i64>, [u8; 16]), i64>,
    closed: bool,
}

impl ComplianceHoldNoticeAckGuard {
    /// Start before the first acknowledgment or reminder for a fresh generation.
    pub fn new(binding: Binding, initial: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.case_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: initial.validate()?,
            last_now: 0,
            roster: Vec::new(),
            consumed: HashMap::new(),
            closed: false,
        })
    }

    /// Clockless, idempotent observation. Clearance grants no write authority.
    pub fn observe(&mut self, live: &Live<'_>) -> Result<(), Denial> {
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
        live: &Live<'_>,
        request: Request,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.check(live, request, now, |tenant| authorize(tenant, user, admin))
    }

    fn check(
        &mut self,
        live: &Live<'_>,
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

        if self.closed {
            return Err(Denial::Replay);
        }
        self.pin_roster(live.notices.ok_or(Denial::IncompleteEvidence)?, now)?;
        let target = match request.action {
            Action::Waive | Action::CloseHold => None,
            Action::Remind { custodian_id, .. } | Action::Acknowledge { custodian_id } => {
                Some(custodian_id)
            }
        };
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
        let key = (target, live.operation.0);
        if self.consumed.contains_key(&key) {
            return Err(Denial::Replay);
        }
        // No fallible allocation after advancing any custodian's state.
        if self.consumed.len() >= MAX_OPERATIONS {
            return Err(Denial::Capacity);
        }
        self.consumed.try_reserve(1).map_err(|_| Denial::Capacity)?;
        let decision = match request.action {
            Action::Remind {
                custodian_id,
                channel,
                notice_text_digest,
                ordinal,
            } => {
                floor.require_channel(channel)?;
                let entry = self.pending(custodian_id, now)?;
                entry.require_pin(notice_text_digest)?;
                entry.remind(ordinal, now, floor)?
            }
            Action::Acknowledge { custodian_id } => self
                .pending(custodian_id, now)?
                .acknowledge(live, now, floor)?,
            Action::CloseHold => {
                let mut pending = false;
                for entry in self.roster.iter().filter(|entry| !entry.acknowledged) {
                    if entry.overdue(now, floor)? {
                        return Err(Denial::Overdue);
                    }
                    pending = true;
                }
                if pending {
                    return Err(Denial::Pending);
                }
                self.closed = true;
                Decision::ClosureEligible
            }
            Action::Waive => return Err(Denial::WaiverForbidden),
        };
        self.consumed.insert(key, expires);
        Ok(decision)
    }

    fn pending(&mut self, id: i64, now: i64) -> Result<&mut Entry, Denial> {
        let index = self
            .roster
            .binary_search_by_key(&id, |e| e.notice.custodian_id)
            .map_err(|_| Denial::InvalidCustodian)?;
        let entry = self.roster.get_mut(index).ok_or(Denial::InvalidCustodian)?;
        if entry.acknowledged {
            return Err(Denial::Replay);
        }
        if entry.overdue(now, self.held_floor)? {
            return Err(Denial::Overdue);
        }
        Ok(entry)
    }

    fn pin_roster(&mut self, notices: &[Notice], now: i64) -> Result<(), Denial> {
        if notices.is_empty() || notices.len() > MAX_CUSTODIANS {
            return Err(Denial::InvalidInventory);
        }
        if !self.roster.is_empty() {
            if notices.len() != self.roster.len() {
                return Err(Denial::InvalidInventory);
            }
            for (entry, live) in self.roster.iter().zip(notices) {
                if live.binding != self.binding
                    || entry.notice.custodian_id != live.custodian_id
                    || entry.notice.issued_at != live.issued_at
                    || entry.notice.deadline_at != live.deadline_at
                {
                    return Err(Denial::InvalidInventory);
                }
                entry.require_pin(live.notice_text_digest)?;
            }
            return Ok(());
        }

        let mut previous = 0;
        for notice in notices {
            if notice.binding != self.binding
                || notice.custodian_id <= previous
                || !(0..=now).contains(&notice.issued_at)
                || notice.deadline_at <= notice.issued_at
                || notice.deadline_at > MAX_UNIX_SECONDS
            {
                return Err(Denial::InvalidInventory);
            }
            nonzero(notice.notice_text_digest)?;
            previous = notice.custodian_id;
        }
        self.roster
            .try_reserve(notices.len())
            .map_err(|_| Denial::Capacity)?;
        self.roster.extend(notices.iter().map(|&notice| Entry {
            notice,
            last_send: notice.issued_at,
            reminders: 0,
            acknowledged: false,
        }));
        Ok(())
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
        max_ack_ttl_secs: 600,
        min_reminder_interval_secs: 5,
        max_reminders: 2,
        allow_email: true,
        allow_portal: true,
    };
    const STRICT: Policy = Policy {
        max_ack_ttl_secs: 20,
        min_reminder_interval_secs: 10,
        max_reminders: 1,
        allow_email: false,
        ..POLICY
    };
    const FIRST: Notice = Notice {
        binding: BINDING,
        custodian_id: 17,
        issued_at: 0,
        deadline_at: 700,
        notice_text_digest: Digest([3; 32]),
    };
    const SECOND: Notice = Notice {
        custodian_id: 18,
        deadline_at: 50,
        notice_text_digest: Digest([4; 32]),
        ..FIRST
    };
    const RECEIPT: Receipt = Receipt {
        binding: BINDING,
        custodian_id: FIRST.custodian_id,
        notice_text_digest: FIRST.notice_text_digest,
        channel: Channel::Portal,
        acknowledged_at: 0,
        explicit: true,
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        legal_hold: Some(false),
        immutable: Some(false),
        locked: Some(false),
        state: Some(State::Active),
        policy: Some(POLICY),
        notices: Some(&[FIRST, SECOND]),
        receipt: Some(RECEIPT),
        operation: OperationId([1; 16]),
        operation_issued_at: 0,
    };
    const ACK: Action = Action::Acknowledge {
        custodian_id: FIRST.custodian_id,
    };
    const CLOSE: Action = Action::CloseHold;

    fn guard() -> ComplianceHoldNoticeAckGuard {
        ComplianceHoldNoticeAckGuard::new(BINDING, POLICY).unwrap()
    }

    fn op(id: u8) -> Live<'static> {
        Live {
            operation: OperationId([id; 16]),
            ..LIVE
        }
    }

    fn remind(notice: Notice, ordinal: u8) -> Action {
        Action::Remind {
            custodian_id: notice.custodian_id,
            notice_text_digest: notice.notice_text_digest,
            channel: Channel::Portal,
            ordinal,
        }
    }

    fn run(
        g: &mut ComplianceHoldNoticeAckGuard,
        live: Live<'_>,
        action: Action,
        now: i64,
    ) -> Result<Decision, Denial> {
        g.check(
            &live,
            Request {
                binding: BINDING,
                action,
            },
            now,
            |tenant| {
                assert_eq!(tenant, BINDING.tenant_id);
                Ok(())
            },
        )
    }

    #[test]
    fn foreign_binding_cannot_set_or_disclose_fences() {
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
                ComplianceHoldNoticeAckGuard::new(binding, POLICY),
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
            let foreign = Request {
                binding,
                action: ACK,
            };
            let terminal = Live {
                legal_hold: Some(true),
                ..LIVE
            };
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
                run(&mut g, Live { binding, ..LIVE }, ACK, 0),
                Err(BindingMismatch)
            );
        }
    }

    #[test]
    fn partial_clockless_terminal_evidence_only_strengthens() {
        let mut g = guard();
        let partial = Live {
            policy: None,
            notices: None,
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
                g.check(
                    &live,
                    Request {
                        binding: BINDING,
                        action: CLOSE
                    },
                    i64::MAX,
                    |_| unreachable!()
                ),
                Err(reason)
            );
            assert_eq!(g.observe(&LIVE), Err(reason));
        }
        assert_eq!(
            g.observe(&Live {
                state: Some(State::Revoked),
                ..LIVE
            }),
            Err(LegalHold)
        );
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_and_inventory() {
        let mut g = guard();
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
                notices: None,
                ..LIVE
            },
            Live {
                policy: Some(STRICT),
                ..LIVE
            },
        ] {
            for now in [10, i64::MAX] {
                assert_eq!(
                    g.check(
                        &live,
                        Request {
                            binding: BINDING,
                            action: ACK
                        },
                        now,
                        |_| Err(Forbidden)
                    ),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(run(&mut g, quarantined, ACK, 10), Err(Quarantined));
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
            assert_eq!(run(&mut g, live, ACK, 10), Err(IncompleteEvidence));
        }
        assert!(g.held_floor == POLICY);
        assert!(g.roster.is_empty());
        assert_eq!(run(&mut g, LIVE, ACK, 0), Ok(Acknowledged));
    }

    #[test]
    fn denied_action_tightens_every_floor_even_when_live_rolls_back() {
        let mut g = guard();
        let strict = Live {
            policy: Some(STRICT),
            ..LIVE
        };
        assert_eq!(run(&mut g, strict, remind(FIRST, 1), 5), Err(NotDue));
        assert_eq!(run(&mut g, LIVE, remind(FIRST, 1), 9), Err(NotDue));
        let email = Action::Remind {
            custodian_id: 17,
            notice_text_digest: FIRST.notice_text_digest,
            channel: Channel::Email,
            ordinal: 1,
        };
        assert_eq!(run(&mut g, LIVE, email, 10), Err(ChannelDenied));
        assert_eq!(run(&mut g, LIVE, remind(FIRST, 1), 10), Ok(Reminded));
        assert_eq!(run(&mut g, op(2), remind(FIRST, 2), 19), Err(ReminderCap));
        let receipt = Receipt {
            channel: Channel::Email,
            ..RECEIPT
        };
        assert_eq!(
            run(
                &mut g,
                Live {
                    receipt: Some(receipt),
                    ..op(2)
                },
                ACK,
                19
            ),
            Err(ChannelDenied)
        );
        assert_eq!(run(&mut g, op(2), ACK, 20), Err(Overdue));
        assert_eq!(run(&mut g, LIVE, CLOSE, 20), Err(Overdue));
        assert!(g.held_floor == STRICT);
    }

    #[test]
    fn disjoint_intersection_or_invalid_input_preserves_floor_clock_and_replays() {
        let mut g = guard();
        let portal = Policy {
            allow_email: false,
            ..POLICY
        };
        let email = Policy {
            allow_email: true,
            allow_portal: false,
            ..STRICT
        };
        assert!(email.validate().is_ok());
        assert_eq!(
            run(
                &mut g,
                Live {
                    policy: Some(portal),
                    ..LIVE
                },
                remind(FIRST, 1),
                5
            ),
            Ok(Reminded)
        );
        for policy in [
            None,
            Some(email),
            Some(Policy {
                allow_portal: false,
                ..STRICT
            }),
            Some(Policy {
                max_ack_ttl_secs: i64::MAX,
                ..STRICT
            }),
            Some(Policy {
                max_ack_ttl_secs: 0,
                ..STRICT
            }),
            Some(Policy {
                min_reminder_interval_secs: -1,
                ..STRICT
            }),
            Some(Policy {
                max_reminders: u8::MAX,
                ..STRICT
            }),
        ] {
            assert_eq!(
                run(&mut g, Live { policy, ..LIVE }, CLOSE, 301),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 4, i64::MAX] {
            assert_eq!(
                run(
                    &mut g,
                    Live {
                        policy: Some(STRICT),
                        ..LIVE
                    },
                    CLOSE,
                    now
                ),
                Err(InvalidClock)
            );
        }
        assert!(g.held_floor == portal);
        assert_eq!(g.last_now, 5);
        assert_eq!(run(&mut g, LIVE, remind(FIRST, 2), 10), Err(Replay));
        assert_eq!(run(&mut g, op(2), remind(FIRST, 2), 10), Ok(Reminded));
    }

    #[test]
    fn only_an_explicit_matching_authenticated_receipt_can_acknowledge() {
        let mut g = guard();
        assert_eq!(
            run(
                &mut g,
                Live {
                    receipt: None,
                    ..LIVE
                },
                ACK,
                1
            ),
            Err(IncompleteEvidence)
        );
        for receipt in [
            Receipt {
                binding: Binding {
                    case_id: 12,
                    ..BINDING
                },
                ..RECEIPT
            },
            Receipt {
                custodian_id: 18,
                ..RECEIPT
            },
            Receipt {
                explicit: false,
                ..RECEIPT
            },
            Receipt {
                acknowledged_at: -1,
                ..RECEIPT
            },
            Receipt {
                acknowledged_at: 2,
                ..RECEIPT
            },
        ] {
            assert_eq!(
                run(
                    &mut g,
                    Live {
                        receipt: Some(receipt),
                        ..LIVE
                    },
                    ACK,
                    1
                ),
                Err(InvalidReceipt)
            );
        }
        for notice_text_digest in [Digest([0; 32]), SECOND.notice_text_digest] {
            let receipt = Receipt {
                notice_text_digest,
                ..RECEIPT
            };
            assert_eq!(
                run(
                    &mut g,
                    Live {
                        receipt: Some(receipt),
                        ..LIVE
                    },
                    ACK,
                    5
                ),
                Err(PinMismatch)
            );
            let changed = Notice {
                notice_text_digest,
                ..FIRST
            };
            assert_eq!(run(&mut g, LIVE, remind(changed, 1), 5), Err(PinMismatch));
        }
        assert!(g.consumed.is_empty());
        assert_eq!(run(&mut g, LIVE, ACK, 5), Ok(Acknowledged));
        assert_eq!(run(&mut g, op(2), ACK, 5), Err(Replay));
        assert_eq!(run(&mut g, op(2), remind(FIRST, 1), 5), Err(Replay));
    }

    #[test]
    fn no_waiver_or_closure_with_outstanding_notices() {
        let mut g = guard();
        assert_eq!(run(&mut g, LIVE, Action::Waive, 0), Err(WaiverForbidden));
        assert_eq!(run(&mut g, LIVE, CLOSE, 49), Err(Pending));
        // The second custodian is overdue while the first is still pending.
        assert_eq!(run(&mut g, LIVE, CLOSE, 50), Err(Overdue));
        assert_eq!(run(&mut g, LIVE, remind(SECOND, 1), 50), Err(Overdue));
        assert_eq!(run(&mut g, LIVE, ACK, 50), Ok(Acknowledged));
        assert_eq!(run(&mut g, LIVE, CLOSE, 50), Err(Overdue));
        assert_eq!(run(&mut g, LIVE, Action::Waive, 50), Err(WaiverForbidden));
        assert_eq!(run(&mut g, LIVE, CLOSE, 49), Err(InvalidClock));
    }

    #[test]
    fn only_the_complete_pinned_roster_can_close_once() {
        let mut g = guard();
        let second = Action::Acknowledge { custodian_id: 18 };
        let receipt = Receipt {
            custodian_id: 18,
            notice_text_digest: SECOND.notice_text_digest,
            acknowledged_at: 49,
            ..RECEIPT
        };
        assert_eq!(run(&mut g, LIVE, ACK, 0), Ok(Acknowledged));
        assert_eq!(
            run(
                &mut g,
                Live {
                    notices: Some(&[FIRST]),
                    ..LIVE
                },
                CLOSE,
                0
            ),
            Err(InvalidInventory)
        );
        assert_eq!(run(&mut g, LIVE, CLOSE, 0), Err(Pending));
        assert_eq!(
            run(
                &mut g,
                Live {
                    receipt: Some(receipt),
                    ..LIVE
                },
                second,
                49
            ),
            Ok(Acknowledged)
        );
        assert_eq!(run(&mut g, LIVE, CLOSE, 50), Ok(ClosureEligible));
        assert_eq!(run(&mut g, op(2), CLOSE, 51), Err(Replay));
    }

    #[test]
    fn invalid_rosters_are_atomic_and_cannot_reset_a_notice() {
        let mut g = guard();
        let large = vec![FIRST; MAX_CUSTODIANS + 1];
        let foreign = Notice {
            binding: Binding {
                generation: Generation(14),
                ..BINDING
            },
            ..SECOND
        };
        assert_eq!(
            run(
                &mut g,
                Live {
                    notices: None,
                    ..LIVE
                },
                CLOSE,
                0
            ),
            Err(IncompleteEvidence)
        );
        for notices in [
            &[] as &[Notice],
            &large,
            &[FIRST, FIRST],
            &[SECOND, FIRST],
            &[FIRST, foreign],
            &[Notice {
                custodian_id: 0,
                ..FIRST
            }],
            &[Notice {
                issued_at: -1,
                ..FIRST
            }],
            &[Notice {
                issued_at: 1,
                ..FIRST
            }],
            &[Notice {
                deadline_at: 0,
                ..FIRST
            }],
            &[Notice {
                deadline_at: i64::MAX,
                ..FIRST
            }],
        ] {
            assert_eq!(
                run(
                    &mut g,
                    Live {
                        notices: Some(notices),
                        ..LIVE
                    },
                    CLOSE,
                    0
                ),
                Err(InvalidInventory)
            );
        }
        let zero = Notice {
            notice_text_digest: Digest([0; 32]),
            ..SECOND
        };
        assert_eq!(
            run(
                &mut g,
                Live {
                    notices: Some(&[FIRST, zero]),
                    ..LIVE
                },
                CLOSE,
                0
            ),
            Err(PinMismatch)
        );
        assert!(g.roster.is_empty());
        assert_eq!(run(&mut g, LIVE, remind(FIRST, 1), 5), Ok(Reminded));
        for changed in [
            foreign,
            Notice {
                custodian_id: 19,
                ..SECOND
            },
            Notice {
                issued_at: 1,
                ..SECOND
            },
            Notice {
                deadline_at: 51,
                ..SECOND
            },
        ] {
            assert_eq!(
                run(
                    &mut g,
                    Live {
                        notices: Some(&[FIRST, changed]),
                        ..LIVE
                    },
                    CLOSE,
                    5
                ),
                Err(InvalidInventory)
            );
        }
        let changed = Notice {
            notice_text_digest: FIRST.notice_text_digest,
            ..SECOND
        };
        assert_eq!(
            run(
                &mut g,
                Live {
                    notices: Some(&[FIRST, changed]),
                    ..LIVE
                },
                CLOSE,
                5
            ),
            Err(PinMismatch)
        );
        assert_eq!(
            run(&mut g, op(2), remind(FIRST, 1), 10),
            Err(InvalidReminder)
        );
    }

    #[test]
    fn zero_reminder_cap_never_waives_acknowledgment() {
        let mut g = guard();
        let disabled = Live {
            policy: Some(Policy {
                max_reminders: 0,
                ..POLICY
            }),
            ..LIVE
        };
        assert_eq!(run(&mut g, disabled, remind(FIRST, 1), 5), Err(ReminderCap));
        assert_eq!(run(&mut g, LIVE, remind(SECOND, 1), 5), Err(ReminderCap));
        assert_eq!(run(&mut g, LIVE, CLOSE, 5), Err(Pending));
        assert_eq!(run(&mut g, LIVE, ACK, 5), Ok(Acknowledged));
    }

    #[test]
    fn reminder_retries_are_per_custodian_and_never_reset_the_deadline() {
        let mut g = guard();
        assert_eq!(
            run(&mut g, LIVE, Action::Acknowledge { custodian_id: 19 }, 0),
            Err(InvalidCustodian)
        );
        for ordinal in [0, 2, u8::MAX] {
            assert_eq!(
                run(&mut g, LIVE, remind(FIRST, ordinal), 5),
                Err(InvalidReminder)
            );
        }
        assert_eq!(run(&mut g, LIVE, remind(FIRST, 1), 7), Ok(Reminded));
        assert_eq!(run(&mut g, LIVE, remind(SECOND, 1), 7), Ok(Reminded));
        assert_eq!(run(&mut g, op(2), remind(FIRST, 2), 11), Err(NotDue));
        assert_eq!(run(&mut g, LIVE, remind(FIRST, 2), 12), Err(Replay));
        assert_eq!(run(&mut g, op(2), remind(FIRST, 2), 12), Ok(Reminded));
        assert_eq!(run(&mut g, op(3), remind(FIRST, 3), 17), Err(ReminderCap));
        assert_eq!(run(&mut g, op(3), remind(SECOND, 2), 50), Err(Overdue));
    }

    #[test]
    fn full_cache_is_fail_closed_and_expiry_reclaims_only_stale_entries() {
        let mut g = guard();
        for live in [
            op(0),
            Live {
                operation_issued_at: -1,
                ..LIVE
            },
            Live {
                operation_issued_at: 6,
                ..LIVE
            },
            Live {
                operation_issued_at: i64::MAX,
                ..LIVE
            },
        ] {
            assert_eq!(
                run(&mut g, live, remind(FIRST, 1), 5),
                Err(InvalidOperation)
            );
        }
        assert_eq!(run(&mut g, LIVE, remind(FIRST, 1), 5), Ok(Reminded));
        for id in 1..MAX_OPERATIONS {
            g.consumed.insert((None, (id as u128).to_be_bytes()), 301);
        }
        assert_eq!(run(&mut g, op(2), remind(FIRST, 2), 299), Err(Capacity));
        assert_eq!(
            run(&mut g, LIVE, remind(FIRST, 2), 300),
            Err(InvalidOperation)
        );
        let fresh = Live {
            operation_issued_at: 300,
            ..op(2)
        };
        assert_eq!(run(&mut g, fresh, remind(FIRST, 2), 300), Ok(Reminded));
        assert_eq!(g.consumed.len(), MAX_OPERATIONS);
        assert_eq!(run(&mut g, fresh, ACK, 301), Err(Replay));
        assert_eq!(g.consumed.len(), 1);
        assert_eq!(run(&mut g, op(3), ACK, 299), Err(InvalidClock));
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
    fn only_direct_single_role_security_writers_with_matching_sessions_qualify() {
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
