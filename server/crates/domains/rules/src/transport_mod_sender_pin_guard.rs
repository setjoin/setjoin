//! Offline transport moderation. Serialize one Guard per original binding with
//! one TenantQueue across all rulesets in the tenant. Persist decisions, fences
//! and clock continuity with the delivery transaction. Never recreate an old
//! binding on retry. Only a successful release admits a single handoff.
//!
//! Use trusted envelope identities, the original submission time (Unix seconds)
//! and server-computed SHA-256 of the exact body reviewed or being handed off.
//! Never source these from headers, request identity fields or a previous vote.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MessageId};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

pub const MAX_PENDING: usize = 4_096;
pub const MAX_MODERATORS: usize = 64;
pub const MAX_TIMEOUT_SECONDS: i64 = 30 * 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub message_id: MessageId,
    pub ruleset_id: i64,
    /// Ruleset revision, independent of moderator session generations.
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Message {
    pub binding: Binding,
    pub sender: ActorId,
    pub body_sha256: [u8; 32],
}

/// The complete tenant directory expansion in stable order. Roster changes
/// require a new generation. The sender never counts toward possible quorum.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub moderators: &'a [ActorId],
    pub quorum: usize,
    pub timeout_seconds: i64,
}

impl Policy<'_> {
    // Call only after checking the roster bound and uniqueness.
    fn reachable(self, sender: ActorId) -> bool {
        let eligible = self.moderators.iter().filter(|&&id| id != sender).count();
        (1..=eligible).contains(&self.quorum)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Enabled,
    Quarantined,
    Disabled,
    Revoked,
    Wiped,
    Cloned,
    Replay,
}

/// Supply known fences even when grants or the rest of the read are unavailable.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub state: Option<State>,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub policy: Option<Policy<'a>>,
}

#[derive(Clone, Copy)]
pub enum Vote {
    Approve,
    Reject,
}

#[derive(Clone, Copy)]
pub struct Ballot {
    pub reviewed: Message,
    pub vote: Vote,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Pending,
    /// Informational only. The transport must still call Guard::release.
    QuorumReached,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidClock,
    InvalidPolicy,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Wiped,
    Cloned,
    Replay,
    Disabled,
    NotEnabled,
    Forbidden,
    Sender,
    PinMismatch,
    PendingLimit,
    AlreadyPending,
    NotPending,
    DuplicateVote,
    QuorumRequired,
    Rejected,
    Expired,
    Released,
    Capacity,
}

// System column of admin-identity's private PERM_CLASSES. The parity test
// includes shared reads and fails on drift in either direction.
const SYSTEM_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.create",
    "users.delete",
    "domains.read",
    "domains.write",
    "queue.read",
    "queue.write",
    "backup.read",
    "backup.write",
    "system.config",
    "system.upgrade",
    "mail.pipeline",
    "mail.offline_policy",
    "reports.read",
    "exchange.assessment.read",
    "exchange.assessment.run",
    "exchange.assessment.delete",
];

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    sod: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<ActorId, Denial> {
        let [permission] = PIPELINE;
        let expected = "system";
        if self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || !self.direct
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.sod.is_none()
            || self.sod.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            // An unrelated unrestricted assignment cannot widen an OU-only grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&PIPELINE))
        {
            return Err(Denial::Forbidden);
        }
        Ok(self.user.0)
    }
}

struct Slot {
    binding: Binding,
    deadline: i64,
}

/// The tenant limit is fixed independently of any individual rule. Slots
/// include messages awaiting handoff after quorum. No terminal history here.
pub struct TenantQueue {
    tenant_id: i64,
    max_pending: usize,
    slots: Vec<Slot>,
    last_now: i64,
}

impl TenantQueue {
    pub fn new(tenant_id: i64, max_pending: usize) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidBinding);
        }
        if !(1..=MAX_PENDING).contains(&max_pending) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            max_pending,
            slots: Vec::new(),
            last_now: 0,
        })
    }

    fn reserve(&mut self, binding: Binding, deadline: i64) -> Result<(), Denial> {
        // A dormant expired guard can no longer pass the shared clock check.
        self.slots.retain(|slot| slot.deadline > self.last_now);
        if self.slots.iter().any(|slot| slot.binding == binding) {
            return Err(Denial::AlreadyPending);
        }
        if self.slots.len() >= self.max_pending {
            return Err(Denial::PendingLimit);
        }
        self.slots.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.slots.push(Slot { binding, deadline });
        Ok(())
    }
}

fn digest(bytes: [u8; 32]) -> CtOutput<Sha256> {
    CtOutput::new(bytes.into())
}

pub struct Guard<'a> {
    ceiling: Policy<'a>,
    sender: ActorId,
    pin: CtOutput<Sha256>,
    submitted_at: i64,
    deadline: i64,
    quorum: usize,
    pending: bool,
    approvals: Vec<ActorId>,
    terminal: Option<Denial>,
}

impl<'a> Guard<'a> {
    pub fn new(original: Message, ceiling: Policy<'a>, submitted_at: i64) -> Result<Self, Denial> {
        let binding = original.binding;
        if binding.tenant_id <= 0 || binding.ruleset_id <= 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&submitted_at) {
            return Err(Denial::InvalidClock);
        }
        if ceiling.binding != binding
            || !(1..=MAX_MODERATORS).contains(&ceiling.moderators.len())
            || !(1..=MAX_TIMEOUT_SECONDS).contains(&ceiling.timeout_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        let deadline = submitted_at
            .checked_add(ceiling.timeout_seconds)
            .filter(|&end| end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        let pin = digest(original.body_sha256);
        if pin == digest([0; 32]) {
            return Err(Denial::PinMismatch);
        }
        let mut remaining = ceiling.moderators;
        while let Some((actor, rest)) = remaining.split_first() {
            if rest.contains(actor) {
                return Err(Denial::InvalidPolicy);
            }
            remaining = rest;
        }
        if !ceiling.reachable(original.sender) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            ceiling,
            sender: original.sender,
            pin,
            submitted_at,
            deadline,
            quorum: ceiling.quorum,
            pending: false,
            approvals: Vec::new(),
            terminal: None,
        })
    }

    fn finish(&mut self, queue: &mut TenantQueue, reason: Denial) {
        self.terminal = Some(reason);
        if self.pending {
            // The queue may already have reclaimed this expired reservation.
            queue.slots.retain(|slot| {
                slot.binding != self.ceiling.binding || slot.deadline != self.deadline
            });
            self.pending = false;
        }
    }

    /// Clockless and independent of grants. A matching stop survives even
    /// a misrouted operation. Stronger evidence can supersede a prior stop.
    pub fn observe(&mut self, queue: &mut TenantQueue, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.ceiling.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.state == Some(State::Revoked), Denial::Revoked),
            (live.state == Some(State::Wiped), Denial::Wiped),
            (live.state == Some(State::Cloned), Denial::Cloned),
            (live.state == Some(State::Replay), Denial::Replay),
            (live.state == Some(State::Disabled), Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                break;
            }
        }
        if queue.tenant_id != live.binding.tenant_id {
            return Err(Denial::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            self.finish(queue, reason);
            return Err(reason);
        }
        Ok(())
    }

    fn begin(
        &mut self,
        queue: &mut TenantQueue,
        live: &Snapshot<'_>,
        binding: Binding,
        now: i64,
    ) -> Result<(), Denial> {
        let observation = self.observe(queue, live);
        if binding != self.ceiling.binding {
            return Err(Denial::InvalidBinding);
        }
        observation?;
        if !(self.submitted_at..=MAX_UNIX_SECONDS).contains(&now) || now < queue.last_now {
            return Err(Denial::InvalidClock);
        }
        Ok(())
    }

    // Validate the entire snapshot before committing either a clock or a
    // tightening. A stale policy can never extend time or reduce quorum.
    fn refresh(
        &mut self,
        queue: &mut TenantQueue,
        live: &Snapshot<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let update = self.refresh_policy(queue, live, now);
        if now >= self.deadline {
            self.finish(queue, Denial::Expired);
            return Err(Denial::Expired);
        }
        update
    }

    fn refresh_policy(
        &mut self,
        queue: &mut TenantQueue,
        live: &Snapshot<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if live.state != Some(State::Enabled) {
            return Err(Denial::NotEnabled);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.ceiling.binding
            || policy.moderators != self.ceiling.moderators
            || !(1..=self.ceiling.timeout_seconds).contains(&policy.timeout_seconds)
            || policy.quorum < self.ceiling.quorum
            || !policy.reachable(self.sender)
        {
            return Err(Denial::InvalidPolicy);
        }
        let deadline = self
            .submitted_at
            .checked_add(policy.timeout_seconds)
            .ok_or(Denial::InvalidPolicy)?;
        let deadline = self.deadline.min(deadline);
        if self.pending {
            let slot = queue
                .slots
                .iter_mut()
                .find(|slot| slot.binding == live.binding && slot.deadline == self.deadline)
                .ok_or(Denial::NotPending)?;
            slot.deadline = deadline;
        }
        self.deadline = deadline;
        self.quorum = self.quorum.max(policy.quorum);
        queue.last_now = now;
        Ok(())
    }

    /// Trusted transport ingress. Retries cannot restart the timeout.
    pub fn enqueue(
        &mut self,
        queue: &mut TenantQueue,
        live: &Snapshot<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.begin(queue, live, live.binding, now)?;
        self.refresh(queue, live, now)?;
        if self.pending {
            return Err(Denial::AlreadyPending);
        }
        queue.reserve(live.binding, self.deadline)?;
        self.pending = true;
        Ok(())
    }

    fn matches(&self, message: Message) -> bool {
        let actual = digest(message.body_sha256);
        message.sender == self.sender && (actual != digest([0; 32])) & (actual == self.pin)
    }

    /// Require fresh sealed principals from the same moderator admission.
    pub fn vote(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        queue: &mut TenantQueue,
        live: &Snapshot<'_>,
        ballot: Ballot,
        now: i64,
    ) -> Result<Outcome, Denial> {
        self.cast(queue, live, ballot, now, |tenant| {
            Access {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant, |wanted| admin.global_any(wanted))
        })
    }

    fn cast(
        &mut self,
        queue: &mut TenantQueue,
        live: &Snapshot<'_>,
        ballot: Ballot,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<ActorId, Denial>,
    ) -> Result<Outcome, Denial> {
        self.begin(queue, live, ballot.reviewed.binding, now)?;
        let actor = authorize(live.binding.tenant_id)?;
        if actor == self.sender {
            return Err(Denial::Sender);
        }
        if !self.ceiling.moderators.contains(&actor) {
            return Err(Denial::Forbidden);
        }
        if !self.pending {
            return Err(Denial::NotPending);
        }
        self.refresh(queue, live, now)?;
        if !self.matches(ballot.reviewed) {
            return Err(Denial::PinMismatch);
        }
        if self.approvals.contains(&actor) {
            return Err(Denial::DuplicateVote);
        }
        if matches!(ballot.vote, Vote::Reject) {
            self.finish(queue, Denial::Rejected);
            return Ok(Outcome::Rejected);
        }
        self.approvals
            .try_reserve(1)
            .map_err(|_| Denial::Capacity)?;
        self.approvals.push(actor);
        if self.approvals.len() >= self.quorum {
            Ok(Outcome::QuorumReached)
        } else {
            Ok(Outcome::Pending)
        }
    }

    /// Verify the actual outgoing message under the delivery lock. A changed
    /// envelope or body permanently disqualifies this binding.
    pub fn release(
        &mut self,
        queue: &mut TenantQueue,
        live: &Snapshot<'_>,
        outgoing: Message,
        now: i64,
    ) -> Result<(), Denial> {
        self.begin(queue, live, outgoing.binding, now)?;
        if !self.pending {
            return Err(Denial::NotPending);
        }
        self.refresh(queue, live, now)?;
        if !self.matches(outgoing) {
            self.finish(queue, Denial::PinMismatch);
            return Err(Denial::PinMismatch);
        }
        if self.approvals.len() < self.quorum {
            return Err(Denial::QuorumRequired);
        }
        self.finish(queue, Denial::Released);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    fn actor(value: i64) -> ActorId {
        ActorId::new(value).unwrap()
    }

    fn roster() -> [ActorId; 4] {
        [actor(1), actor(2), actor(3), actor(4)]
    }

    fn message(id: i64) -> Message {
        Message {
            binding: Binding {
                tenant_id: 7,
                message_id: MessageId::new(id).unwrap(),
                ruleset_id: 8,
                generation: Generation(9),
            },
            sender: actor(1),
            body_sha256: [37; 32],
        }
    }

    fn snapshot(message: Message, moderators: &[ActorId]) -> Snapshot<'_> {
        Snapshot {
            binding: message.binding,
            state: Some(State::Enabled),
            legal_hold: false,
            immutable: false,
            locked: false,
            policy: Some(Policy {
                binding: message.binding,
                moderators,
                quorum: 2,
                timeout_seconds: 10,
            }),
        }
    }

    fn queued<'a>(queue: &mut TenantQueue, live: Snapshot<'a>) -> Guard<'a> {
        let original = message(live.binding.message_id.get());
        let mut guard = Guard::new(original, live.policy.unwrap(), 10).unwrap();
        guard.enqueue(queue, &live, 10).unwrap();
        guard
    }

    fn approval(reviewed: Message) -> Ballot {
        Ballot {
            reviewed,
            vote: Vote::Approve,
        }
    }

    fn approve(
        guard: &mut Guard<'_>,
        queue: &mut TenantQueue,
        live: &Snapshot<'_>,
        voter: i64,
        now: i64,
    ) -> Result<Outcome, Denial> {
        let ballot = approval(message(live.binding.message_id.get()));
        guard.cast(queue, live, ballot, now, |tenant| {
            assert_eq!(tenant, 7);
            Ok(actor(voter))
        })
    }

    #[test]
    fn only_distinct_designated_non_senders_reach_quorum_and_release_once() -> Result<(), Denial> {
        let members = roster();
        let live = snapshot(message(1), &members);
        let mut queue = TenantQueue::new(7, 1)?;
        let mut guard = queued(&mut queue, live);
        for (voter, reason) in [(1, Sender), (5, Forbidden)] {
            assert_eq!(
                approve(&mut guard, &mut queue, &live, voter, 19),
                Err(reason)
            );
        }
        assert_eq!(queue.last_now, 10);
        assert_eq!(
            approve(&mut guard, &mut queue, &live, 2, 11),
            Ok(Outcome::Pending)
        );
        assert_eq!(
            approve(&mut guard, &mut queue, &live, 2, 12),
            Err(DuplicateVote)
        );
        assert_eq!(
            guard.release(&mut queue, &live, message(1), 12),
            Err(QuorumRequired)
        );
        assert_eq!(
            approve(&mut guard, &mut queue, &live, 3, 13),
            Ok(Outcome::QuorumReached)
        );
        assert_eq!(queue.slots.len(), 1);
        guard.release(&mut queue, &live, message(1), 14)?;
        assert!(queue.slots.is_empty());
        assert_eq!(
            guard.release(&mut queue, &live, message(1), -1),
            Err(Released)
        );
        assert_eq!(guard.enqueue(&mut queue, &live, 15), Err(Released));
        Ok(())
    }

    #[test]
    fn pin_covers_sender_and_all_body_bytes_during_review_and_handoff() -> Result<(), Denial> {
        let members = roster();
        let original = message(1);
        let live = snapshot(original, &members);
        let mut last_byte = original.body_sha256;
        last_byte[31] ^= 1;
        for changed in [
            Message {
                sender: actor(5),
                ..original
            },
            Message {
                body_sha256: [0; 32],
                ..original
            },
            Message {
                body_sha256: last_byte,
                ..original
            },
        ] {
            let mut queue = TenantQueue::new(7, 1)?;
            let mut guard = queued(&mut queue, live);
            assert_eq!(
                guard.cast(&mut queue, &live, approval(changed), 10, |_| Ok(actor(2))),
                Err(PinMismatch)
            );
            assert!(guard.approvals.is_empty());
            assert_eq!(
                approve(&mut guard, &mut queue, &live, 2, 10)?,
                Outcome::Pending
            );
            assert_eq!(
                approve(&mut guard, &mut queue, &live, 3, 11)?,
                Outcome::QuorumReached
            );
            assert_eq!(
                guard.release(&mut queue, &live, changed, 12),
                Err(PinMismatch)
            );
            assert_eq!(
                guard.release(&mut queue, &live, original, 13),
                Err(PinMismatch)
            );
            assert!(queue.slots.is_empty());
        }
        assert_eq!(
            Guard::new(
                Message {
                    body_sha256: [0; 32],
                    ..original
                },
                live.policy.unwrap(),
                0
            )
            .err(),
            Some(PinMismatch)
        );
        Ok(())
    }

    #[test]
    fn a_moderator_veto_and_deadline_both_stop_handoff_even_after_quorum() -> Result<(), Denial> {
        let members = roster();
        let live = snapshot(message(1), &members);
        for reason in [Rejected, Expired] {
            let mut queue = TenantQueue::new(7, 1)?;
            let mut guard = queued(&mut queue, live);
            assert_eq!(
                approve(&mut guard, &mut queue, &live, 2, 18)?,
                Outcome::Pending
            );
            assert_eq!(
                approve(&mut guard, &mut queue, &live, 3, 19)?,
                Outcome::QuorumReached
            );
            if reason == Rejected {
                let veto = Ballot {
                    reviewed: message(1),
                    vote: Vote::Reject,
                };
                assert_eq!(
                    guard.cast(&mut queue, &live, veto, 19, |_| Ok(actor(4))),
                    Ok(Outcome::Rejected)
                );
            }
            assert_eq!(
                guard.release(&mut queue, &live, message(1), 20),
                Err(reason)
            );
            assert_eq!(approve(&mut guard, &mut queue, &live, 4, 19), Err(reason));
            assert!(queue.slots.is_empty());
        }
        let mut queue = TenantQueue::new(7, 1)?;
        let mut guard = queued(&mut queue, live);
        assert_eq!(guard.enqueue(&mut queue, &live, 19), Err(AlreadyPending));
        assert_eq!(approve(&mut guard, &mut queue, &live, 2, 20), Err(Expired));
        assert_eq!(
            guard.release(&mut queue, &live, message(1), 19),
            Err(Expired)
        );
        Ok(())
    }

    #[test]
    fn invalid_binding_limits_deadlines_and_impossible_rosters_fail_closed() {
        let members = roster();
        let original = message(1);
        let binding = original.binding;
        let policy = snapshot(original, &members).policy.unwrap();
        for binding in [
            Binding {
                tenant_id: 0,
                ..binding
            },
            Binding {
                ruleset_id: -1,
                ..binding
            },
            Binding {
                generation: Generation(0),
                ..binding
            },
        ] {
            assert_eq!(
                Guard::new(
                    Message {
                        binding,
                        ..original
                    },
                    policy,
                    0
                )
                .err(),
                Some(InvalidBinding)
            );
        }
        for time in [-1, MAX_UNIX_SECONDS, i64::MAX] {
            assert_eq!(Guard::new(original, policy, time).err(), Some(InvalidClock));
        }
        for bad in [
            Policy {
                moderators: &[],
                ..policy
            },
            Policy {
                moderators: &[actor(2), actor(2)],
                ..policy
            },
            Policy {
                moderators: &[actor(1), actor(2)],
                ..policy
            },
            Policy {
                moderators: &[actor(2); MAX_MODERATORS + 1],
                ..policy
            },
            Policy {
                quorum: 0,
                ..policy
            },
            Policy {
                quorum: usize::MAX,
                ..policy
            },
            Policy {
                timeout_seconds: 0,
                ..policy
            },
            Policy {
                timeout_seconds: MAX_TIMEOUT_SECONDS + 1,
                ..policy
            },
        ] {
            assert_eq!(Guard::new(original, bad, 0).err(), Some(InvalidPolicy));
        }
        assert_eq!(TenantQueue::new(0, 1).err(), Some(InvalidBinding));
        for limit in [0, MAX_PENDING + 1, usize::MAX] {
            assert_eq!(TenantQueue::new(7, limit).err(), Some(InvalidPolicy));
        }
        assert!(TenantQueue::new(7, MAX_PENDING).is_ok());
    }

    #[test]
    fn binding_precedes_fences_and_matching_fences_precede_every_other_check() -> Result<(), Denial>
    {
        let members = roster();
        let original = message(1);
        let binding = original.binding;
        let live = snapshot(original, &members);
        let foreign = [
            Binding {
                tenant_id: 8,
                ..binding
            },
            message(2).binding,
            Binding {
                ruleset_id: 9,
                ..binding
            },
            Binding {
                generation: Generation(10),
                ..binding
            },
        ];
        let mut queue = TenantQueue::new(7, 1)?;
        let mut guard = queued(&mut queue, live);
        for other in foreign {
            let wrong = Snapshot {
                binding: other,
                legal_hold: true,
                ..live
            };
            assert_eq!(guard.observe(&mut queue, &wrong), Err(InvalidBinding));
            let ballot = approval(Message {
                binding: other,
                ..original
            });
            assert_eq!(
                guard.cast(&mut queue, &live, ballot, 11, |_| unreachable!()),
                Err(InvalidBinding)
            );
        }
        let revoked = Snapshot {
            state: Some(State::Revoked),
            policy: None,
            ..live
        };
        assert_eq!(
            guard.cast(
                &mut queue,
                &revoked,
                approval(original),
                -1,
                |_| unreachable!()
            ),
            Err(Revoked)
        );
        assert!(queue.slots.is_empty());
        assert_eq!(
            guard.release(&mut queue, &live, original, i64::MAX),
            Err(Revoked)
        );
        for (stronger, reason) in [
            (
                Snapshot {
                    locked: true,
                    ..revoked
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: true,
                    ..revoked
                },
                Immutable,
            ),
            (
                Snapshot {
                    legal_hold: true,
                    ..revoked
                },
                LegalHold,
            ),
        ] {
            assert_eq!(guard.observe(&mut queue, &stronger), Err(reason));
            assert_eq!(guard.observe(&mut queue, &live), Err(reason));
        }
        for other in foreign {
            let wrong = Snapshot {
                binding: other,
                ..live
            };
            assert_eq!(guard.observe(&mut queue, &wrong), Err(InvalidBinding));
            assert_eq!(
                guard.release(
                    &mut queue,
                    &live,
                    Message {
                        binding: other,
                        ..original
                    },
                    -1
                ),
                Err(InvalidBinding)
            );
        }
        assert_eq!(queue.last_now, 10);
        Ok(())
    }

    #[test]
    fn terminal_events_are_local_and_quarantine_is_reversible() -> Result<(), Denial> {
        let members = roster();
        let live = snapshot(message(1), &members);
        let second = snapshot(message(2), &members);
        for (state, reason) in [
            (State::Wiped, Wiped),
            (State::Cloned, Cloned),
            (State::Replay, Replay),
            (State::Disabled, Disabled),
        ] {
            let mut queue = TenantQueue::new(7, 2)?;
            let mut guard = queued(&mut queue, live);
            let mut other = queued(&mut queue, second);
            let stop = Snapshot {
                state: Some(state),
                ..live
            };
            assert_eq!(
                guard.release(&mut queue, &stop, message(2), -1),
                Err(InvalidBinding)
            );
            assert_eq!(guard.enqueue(&mut queue, &live, 10), Err(reason));
            assert_eq!(queue.slots.len(), 1);
            for state in [Some(State::Quarantined), None] {
                let paused = Snapshot { state, ..second };
                assert_eq!(
                    approve(&mut other, &mut queue, &paused, 2, 19),
                    Err(NotEnabled)
                );
            }
            assert_eq!(
                approve(&mut other, &mut queue, &second, 2, 11)?,
                Outcome::Pending
            );
        }
        let mut queue = TenantQueue::new(7, 1)?;
        let mut guard = Guard::new(message(1), live.policy.unwrap(), 10)?;
        let held = Snapshot {
            legal_hold: true,
            state: Some(State::Revoked),
            policy: None,
            ..live
        };
        assert_eq!(guard.enqueue(&mut queue, &held, i64::MAX), Err(LegalHold));
        assert_eq!(guard.enqueue(&mut queue, &live, 10), Err(LegalHold));
        assert!(queue.slots.is_empty());
        Ok(())
    }

    #[test]
    fn invalid_clock_and_policy_cannot_poison_valid_tightenings() -> Result<(), Denial> {
        let members = roster();
        let live = snapshot(message(1), &members);
        let policy = live.policy.unwrap();
        let mut queue = TenantQueue::new(7, 1)?;
        let mut guard = queued(&mut queue, live);
        let strict = Snapshot {
            policy: Some(Policy {
                quorum: 3,
                timeout_seconds: 6,
                ..policy
            }),
            ..live
        };
        for now in [-1, 9, i64::MAX] {
            assert_eq!(
                guard.cast(
                    &mut queue,
                    &strict,
                    approval(message(1)),
                    now,
                    |_| unreachable!()
                ),
                Err(InvalidClock)
            );
        }
        let replaced = [actor(2), actor(3), actor(5)];
        for policy in [
            None,
            Some(Policy {
                binding: message(2).binding,
                ..policy
            }),
            Some(Policy {
                moderators: &replaced,
                ..policy
            }),
            Some(Policy {
                quorum: 1,
                timeout_seconds: 1,
                ..policy
            }),
            Some(Policy {
                quorum: 4,
                timeout_seconds: 1,
                ..policy
            }),
            Some(Policy {
                quorum: 3,
                timeout_seconds: 11,
                ..policy
            }),
            Some(Policy {
                timeout_seconds: 0,
                ..policy
            }),
        ] {
            let bad = Snapshot { policy, ..live };
            assert_eq!(
                approve(&mut guard, &mut queue, &bad, 2, 19),
                Err(InvalidPolicy)
            );
        }
        assert_eq!((queue.last_now, guard.quorum, guard.deadline), (10, 2, 20));
        assert_eq!(
            approve(&mut guard, &mut queue, &strict, 2, 11)?,
            Outcome::Pending
        );
        assert_eq!(
            approve(&mut guard, &mut queue, &live, 3, 12)?,
            Outcome::Pending
        );
        assert_eq!(
            guard.release(&mut queue, &live, message(1), 11),
            Err(InvalidClock)
        );
        assert_eq!(
            guard.release(&mut queue, &live, message(1), 15),
            Err(QuorumRequired)
        );
        assert_eq!(approve(&mut guard, &mut queue, &live, 4, 16), Err(Expired));
        Ok(())
    }

    #[test]
    fn a_shorter_live_timeout_expires_from_submission_and_frees_the_slot() -> Result<(), Denial> {
        let members = roster();
        let live = snapshot(message(1), &members);
        let mut queue = TenantQueue::new(7, 1)?;
        let mut guard = queued(&mut queue, live);
        let mut duplicate = Guard::new(message(1), live.policy.unwrap(), 10)?;
        assert_eq!(
            duplicate.enqueue(&mut queue, &live, 11),
            Err(AlreadyPending)
        );
        assert_eq!(
            guard.cast(&mut queue, &live, approval(message(1)), 19, |_| Err(
                Forbidden
            )),
            Err(Forbidden)
        );
        let mut missing = TenantQueue::new(7, 1)?;
        let short = Snapshot {
            policy: Some(Policy {
                timeout_seconds: 2,
                ..live.policy.unwrap()
            }),
            ..live
        };
        assert_eq!(
            approve(&mut guard, &mut missing, &short, 2, 12),
            Err(NotPending)
        );
        assert_eq!(
            (guard.deadline, missing.last_now, queue.last_now),
            (20, 0, 11)
        );
        assert_eq!(approve(&mut guard, &mut queue, &short, 2, 12), Err(Expired));
        assert_eq!(
            guard.release(&mut queue, &live, message(1), 12),
            Err(Expired)
        );
        assert!(queue.slots.is_empty());
        Ok(())
    }

    #[test]
    fn expiry_prevents_backdated_handoff_of_another_pending_message() -> Result<(), Denial> {
        let members = roster();
        let first = snapshot(message(1), &members);
        let second = snapshot(message(2), &members);
        let mut queue = TenantQueue::new(7, 2)?;
        let mut one = queued(&mut queue, first);
        let mut two = queued(&mut queue, second);
        assert_eq!(
            approve(&mut two, &mut queue, &second, 2, 18)?,
            Outcome::Pending
        );
        assert_eq!(
            approve(&mut two, &mut queue, &second, 3, 19)?,
            Outcome::QuorumReached
        );
        assert_eq!(
            one.release(&mut queue, &first, message(1), 20),
            Err(Expired)
        );
        assert_eq!(
            two.release(&mut queue, &second, message(2), 19),
            Err(InvalidClock)
        );
        assert_eq!(
            two.release(&mut queue, &second, message(2), 20),
            Err(Expired)
        );
        assert!(queue.slots.is_empty());
        Ok(())
    }

    #[test]
    fn tenant_capacity_is_shared_across_rules_and_reclaims_expired_items() -> Result<(), Denial> {
        let members = roster();
        let live = snapshot(message(1), &members);
        let mut queue = TenantQueue::new(7, 1)?;
        let mut other = TenantQueue::new(8, 1)?;
        let mut first = queued(&mut queue, live);
        let mut second = message(2);
        second.binding.ruleset_id = 12;
        let next = snapshot(second, &members);
        let mut guard = Guard::new(second, next.policy.unwrap(), 11)?;
        assert_eq!(guard.enqueue(&mut other, &next, 19), Err(InvalidBinding));
        assert!(other.slots.is_empty());
        assert_eq!(other.last_now, 0);
        assert_eq!(guard.enqueue(&mut queue, &next, 19), Err(PendingLimit));
        assert_eq!(
            guard.release(&mut queue, &next, second, 19),
            Err(NotPending)
        );
        guard.enqueue(&mut queue, &next, 20)?;
        assert_eq!(queue.slots.len(), 1);
        assert_eq!(
            first.release(&mut queue, &live, message(1), 19),
            Err(InvalidClock)
        );
        assert_eq!(
            first.release(&mut queue, &live, message(1), 20),
            Err(Expired)
        );
        assert_eq!(queue.slots.len(), 1);
        assert_eq!(
            guard.release(&mut queue, &next, second, 20),
            Err(QuorumRequired)
        );
        Ok(())
    }

    #[test]
    fn system_permissions_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let system: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(system, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn moderator_needs_direct_same_tenant_pipeline_grant_with_enforced_system_sod() {
        let user = (actor(2), Generation(3));
        let classes = BTreeSet::from(["system".to_owned()]);
        let permissions = BTreeSet::from(["mail.pipeline".to_owned(), "users.read".to_owned()]);
        let access = Access {
            user,
            admin: user,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            sod: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(
            access.require_direct_user(7, |_| unreachable!()),
            Ok(actor(2))
        );
        let zero = (actor(2), Generation(0));
        let mixed = BTreeSet::from(["system".to_owned(), "security".to_owned()]);
        let wrong = BTreeSet::from(["audit".to_owned()]);
        for invalid in [
            Access {
                user: zero,
                admin: zero,
                ..access
            },
            Access {
                admin: (actor(3), user.1),
                ..access
            },
            Access {
                admin: (user.0, Generation(4)),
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
                admin_scope: Some(8),
                ..access
            },
            Access {
                direct: false,
                ..access
            },
            Access {
                unconfined: false,
                ..access
            },
            Access { roles: 0, ..access },
            Access {
                sod: None,
                ..access
            },
            Access {
                sod: Some(&mixed),
                ..access
            },
            Access {
                sod: Some(&wrong),
                ..access
            },
            Access {
                permissions: &BTreeSet::from(["users.read".to_owned()]),
                ..access
            },
        ] {
            assert_eq!(
                invalid.require_direct_user(7, |_| unreachable!()),
                Err(Forbidden)
            );
        }
        for key in [
            "users.impersonate",
            "mail.pipeline.extra",
            "mail.security",
            "*",
        ] {
            let extra = BTreeSet::from(["mail.pipeline".to_owned(), key.to_owned()]);
            let bad = Access {
                permissions: &extra,
                ..access
            };
            assert_eq!(bad.require_direct_user(7, |_| true), Err(Forbidden));
        }
        for scoped in [
            Access { roles: 2, ..access },
            Access {
                admin_scope: None,
                ..access
            },
        ] {
            assert_eq!(scoped.require_direct_user(7, |_| false), Err(Forbidden));
            assert_eq!(
                scoped.require_direct_user(7, |p| p == ["mail.pipeline"]),
                Ok(actor(2))
            );
        }
    }
}
