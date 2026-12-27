//! Batch admission for one supervision policy generation. Serialize with the
//! tenant queue and supply fresh server-resolved envelopes, assignments and
//! open work. Recheck durable uniqueness, controls and grants at enqueue and
//! commit the selected reviews and audit together. No message access is granted.
//!
//! Keep one guard across actors and denials. Restore the strongest floor and
//! terminal evidence before reuse. The local replay window cannot replace
//! durable deduplication. Only fixed denial codes are suitable for diagnostics.
#![forbid(unsafe_code)]

use crate::supervision_queue_cap::Candidate;
use crate::supervision_workflow::{ReviewKey, Roster, MAX_RECIPIENTS, MAX_REVIEWERS, MAX_REVIEWS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};

pub const MAX_BPS: u16 = 10_000;
pub const REPLAY_SECONDS: i64 = 86_400;
pub const MAX_REPLAYS: usize = 10_000;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_ACTIVE_ROLES: usize = 256;
const WRITE: &str = "compliance.write";

// Security column of admin-identity's private PERM_CLASSES, including
// shared reads. The catalog parity test detects drift.
const SECURITY_PERMISSIONS: &[&str] = &[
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub policy_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub min_sample_bps: u16,
    pub mandatory: bool,
    pub reviewer_quorum: usize,
    /// Open messages for this policy across all mailboxes.
    pub max_queued: usize,
    /// Candidates examined, including sampling misses.
    pub max_batch: usize,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if self.min_sample_bps > MAX_BPS
            || (self.mandatory && self.min_sample_bps == 0)
            || !(1..=MAX_REVIEWERS).contains(&self.reviewer_quorum)
            || !(1..=MAX_REVIEWS).contains(&self.max_queued)
            || !(1..=MAX_REVIEWS).contains(&self.max_batch)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Compromised,
    Revoked,
    Disabled,
}

/// Trusted snapshot for this binding. Missing policy or queue evidence
/// blocks admission independently of any terminal evidence.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub state: State,
    pub policy: Option<Policy>,
    /// Complete tenant inventory including escalations and other policies.
    pub pending: Option<&'a [ReviewKey]>,
}

#[derive(Clone, Copy)]
pub struct Review<'a> {
    /// Canonical transport identities, including expanded and blind recipients.
    pub candidate: Candidate<'a>,
    /// All proposed assignees, independently authorized for this policy and
    /// message. Every assignee must be eligible even when quorum is exceeded.
    pub assignees: Roster<'a>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub sample_bps: u16,
    pub batch: &'a [Review<'a>],
}

/// One selection flag per input in order. Never log the selection mask.
#[must_use]
pub struct Admission {
    pub selected: Vec<bool>,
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
    InvalidPolicy,
    InvalidClock,
    InvalidSampleRate,
    SampleFloor,
    InvalidInventory,
    InvalidMessage,
    InvalidQuorum,
    IneligibleReviewer,
    BatchLimit,
    QueueFull,
    Replay,
    Capacity,
}

struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn require_direct_user(
        &self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        if !self.direct
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.user.1 != binding.generation
            || self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || !(1..=MAX_ACTIVE_ROLES).contains(&self.roles)
            || self.classes.is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            // Only a single unconfined tenant role can prove a local write.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[WRITE]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn authorize(user: &UserPrincipal, admin: &AdminPrincipal, binding: Binding) -> Result<(), Denial> {
    Writer {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        domain: user.domain_id(),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        admin_scope: admin.enforced_domain_scope(),
        unconfined: admin.is_unconfined(),
        roles: admin.role_group_ids().len(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(binding, |wanted| admin.global_any(wanted))
}

// Preserve supervision_policy's v1 percent bucket. The next two decimal
// digits refine it without moving a hit when the rate increases.
fn sampled(key: ReviewKey, bps: u16) -> Result<bool, Denial> {
    let digest = Sha256::new()
        .chain_update(b"setjoin/supervision/v1")
        .chain_update(key.policy_id.to_be_bytes())
        .chain_update(key.message_id.to_be_bytes())
        .finalize();
    if CtOutput::<Sha256>::new(digest) == CtOutput::new([0; 32].into()) {
        return Err(Denial::InvalidMessage);
    }
    let [a, b, c, d, e, f, g, h, ..] = <[u8; 32]>::from(digest);
    let prefix = u64::from_be_bytes([a, b, c, d, e, f, g, h]);
    let rate = u64::from(bps);
    Ok((prefix % 100, (prefix / 100) % 100) < (rate / 100, rate % 100))
}

impl Review<'_> {
    fn validate(
        self,
        binding: Binding,
        quorum: usize,
        reviewers: &mut HashSet<i64>,
    ) -> Result<(), Denial> {
        let item = self.candidate;
        let key = item.key;
        if key.tenant_id != binding.tenant_id
            || key.policy_id != binding.policy_id
            || self.assignees.tenant_id != binding.tenant_id
        {
            return Err(Denial::BindingMismatch);
        }
        if key.message_id <= 0
            || key.mailbox_id <= 0
            || item.author_user_id <= 0
            || item.owner_user_id <= 0
            || !(1..=MAX_RECIPIENTS).contains(&item.recipient_user_ids.len())
        {
            return Err(Denial::InvalidMessage);
        }
        let roster = self.assignees.reviewers;
        if !(quorum..=MAX_REVIEWERS).contains(&roster.len()) {
            return Err(Denial::InvalidQuorum);
        }
        reviewers.clear();
        reviewers
            .try_reserve(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for reviewer in roster {
            let id = reviewer.user_id;
            if id <= 0
                || !reviewer.active
                || reviewer.conflict_of_interest
                || id == item.author_user_id
                || id == item.owner_user_id
            {
                return Err(Denial::IneligibleReviewer);
            }
            if !reviewers.insert(id) {
                return Err(Denial::InvalidQuorum);
            }
        }
        for id in item.recipient_user_ids {
            if *id <= 0 {
                return Err(Denial::InvalidMessage);
            }
            if reviewers.contains(id) {
                return Err(Denial::IneligibleReviewer);
            }
        }
        Ok(())
    }
}

pub struct ComplianceSupervisionSampleGuard {
    binding: Binding,
    baseline: Policy,
    held_floor: u16,
    last_now: i64,
    terminal: Option<Denial>,
    // Tenant, policy and generation are fixed. Scope each expiry by mailbox
    // and message, independently of the requesting actor and roster.
    replays: HashMap<(i64, i64), i64>,
}

impl ComplianceSupervisionSampleGuard {
    /// Seed with independently approved minimums, ceilings and UTC watermark.
    /// A mandatory policy must specify a positive minimum. The floor can
    /// increase within this generation, even when a batch is denied.
    pub fn new(binding: Binding, baseline: Policy, last_now: i64) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.policy_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        baseline.validate()?;
        expiry(last_now)?;
        Ok(Self {
            binding,
            baseline,
            held_floor: baseline.min_sample_bps,
            last_now,
            terminal: None,
            replays: HashMap::new(),
        })
    }

    /// Clockless terminal evidence only. A higher priority fence can supersede
    /// a previous one. A clear observation never releases a fence.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.state == State::Compromised, Denial::Compromised),
            (live.state == State::Revoked, Denial::Revoked),
            (live.state == State::Disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh sealed principals and trusted UTC Unix seconds under lock.
    /// A successful check reserves selected keys for one day. Misses consume
    /// no replay slots and can be reconsidered if the sampling rate rises.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.check_with(live, request, now, |binding| {
            authorize(user, admin, binding)
        })
    }

    fn check_with(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<Admission, Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        authorize(self.binding)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate()?;
        if policy.max_queued > self.baseline.max_queued
            || policy.max_batch > self.baseline.max_batch
            || policy.reviewer_quorum < self.baseline.reviewer_quorum
        {
            return Err(Denial::InvalidPolicy);
        }
        let expires_at = expiry(now)?;
        if now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        // A verified tightening survives rejected proposals. Never learn
        // a floor from the requested rate or an invalid policy or clock.
        self.held_floor = self.held_floor.max(policy.min_sample_bps);
        if request.sample_bps > MAX_BPS {
            return Err(Denial::InvalidSampleRate);
        }
        if request.sample_bps < self.held_floor {
            return Err(Denial::SampleFloor);
        }
        if !(1..=policy.max_batch).contains(&request.batch.len()) {
            return Err(Denial::BatchLimit);
        }
        let pending = live.pending.ok_or(Denial::InvalidInventory)?;
        let admission = self.plan(policy, pending, request, now)?;
        let added = admission.selected.iter().filter(|&&hit| hit).count();
        let active = self.replays.values().filter(|&&end| end > now).count();
        if active.checked_add(added).is_none_or(|n| n > MAX_REPLAYS) {
            return Err(Denial::Capacity);
        }
        // Reserve before reclaiming. If admission fails, an earlier timestamp
        // is still admissible and those entries may still be live.
        self.replays
            .try_reserve(added)
            .map_err(|_| Denial::Capacity)?;
        self.replays.retain(|_, end| *end > now);
        for (review, &hit) in request.batch.iter().zip(&admission.selected) {
            if hit {
                let key = review.candidate.key;
                self.replays
                    .insert((key.mailbox_id, key.message_id), expires_at);
            }
        }
        self.last_now = now;
        Ok(admission)
    }

    fn plan(
        &self,
        policy: Policy,
        pending: &[ReviewKey],
        request: Request<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        if pending.len() > MAX_REVIEWS {
            return Err(Denial::QueueFull);
        }
        let mut seen = HashSet::new();
        let count = pending
            .len()
            .checked_add(request.batch.len())
            .ok_or(Denial::Capacity)?;
        seen.try_reserve(count).map_err(|_| Denial::Capacity)?;
        let mut queued = 0usize;
        for key in pending {
            if key.tenant_id != self.binding.tenant_id
                || key.policy_id <= 0
                || key.mailbox_id <= 0
                || key.message_id <= 0
                || !seen.insert((key.policy_id, key.mailbox_id, key.message_id))
            {
                return Err(Denial::InvalidInventory);
            }
            if key.policy_id == self.binding.policy_id {
                queued = queued.checked_add(1).ok_or(Denial::QueueFull)?;
            }
        }

        let mut reviewers = HashSet::new();
        let mut selected = Vec::new();
        selected
            .try_reserve(request.batch.len())
            .map_err(|_| Denial::Capacity)?;
        let mut tenant_depth = pending.len();
        for review in request.batch {
            review.validate(self.binding, policy.reviewer_quorum, &mut reviewers)?;
            let key = review.candidate.key;
            if !seen.insert((key.policy_id, key.mailbox_id, key.message_id))
                || self
                    .replays
                    .get(&(key.mailbox_id, key.message_id))
                    .is_some_and(|&end| end > now)
            {
                return Err(Denial::Replay);
            }
            let hit = sampled(key, request.sample_bps)?;
            selected.push(hit);
            if hit {
                queued = queued.checked_add(1).ok_or(Denial::QueueFull)?;
                tenant_depth = tenant_depth.checked_add(1).ok_or(Denial::QueueFull)?;
            }
        }
        if queued > policy.max_queued || tenant_depth > MAX_REVIEWS {
            return Err(Denial::QueueFull);
        }
        Ok(Admission { selected })
    }
}

fn expiry(now: i64) -> Result<i64, Denial> {
    if now < 0 {
        return Err(Denial::InvalidClock);
    }
    now.checked_add(REPLAY_SECONDS)
        .filter(|&end| end <= MAX_UNIX_SECONDS)
        .ok_or(Denial::InvalidClock)
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;
    use crate::supervision_policy::Reviewer;

    type Guard = ComplianceSupervisionSampleGuard;

    const BINDING: Binding = Binding {
        tenant_id: 11,
        policy_id: 7,
        generation: Generation(3),
    };
    const POLICY: Policy = Policy {
        min_sample_bps: 0,
        mandatory: false,
        reviewer_quorum: 2,
        max_queued: 3,
        max_batch: 4,
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        legal_hold: false,
        immutable: false,
        locked: false,
        state: State::Active,
        policy: Some(POLICY),
        pending: Some(&[]),
    };
    const KEY: ReviewKey = ReviewKey {
        tenant_id: 11,
        policy_id: 7,
        mailbox_id: 5,
        message_id: 42,
    };
    const FIRST: Reviewer = Reviewer {
        user_id: 101,
        active: true,
        conflict_of_interest: false,
    };
    const SECOND: Reviewer = Reviewer {
        user_id: 102,
        ..FIRST
    };
    const REVIEW: Review<'static> = Review {
        candidate: Candidate {
            key: KEY,
            owner_user_id: 1,
            author_user_id: 2,
            recipient_user_ids: &[3, 4],
        },
        assignees: Roster {
            tenant_id: 11,
            reviewers: &[FIRST, SECOND],
        },
    };
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        sample_bps: MAX_BPS,
        batch: &[REVIEW],
    };

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY, 0).unwrap()
    }

    fn message(id: i64) -> Review<'static> {
        let mut review = REVIEW;
        review.candidate.key.message_id = id;
        review
    }

    fn run(
        g: &mut Guard,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Vec<bool>, Denial> {
        g.check_with(live, request, now, |_| Ok(()))
            .map(|a| a.selected)
    }

    #[test]
    fn rejects_invalid_and_foreign_bindings_before_observation() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                policy_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::new(binding, POLICY, 0),
                Err(BindingMismatch)
            ));
        }
        let held = Live {
            legal_hold: true,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 12,
                ..BINDING
            },
            Binding {
                policy_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Request { binding, ..REQUEST };
            let wrong_live = Live { binding, ..held };
            assert_eq!(g.observe(wrong_live), Err(BindingMismatch));
            assert_eq!(run(&mut g, held, foreign, 0), Err(BindingMismatch));
            assert_eq!(run(&mut g, LIVE, REQUEST, 0), Ok(vec![true]));
            assert_eq!(g.observe(held), Err(LegalHold));
            assert_eq!(run(&mut g, LIVE, foreign, 0), Err(BindingMismatch));
            assert_eq!(run(&mut g, wrong_live, REQUEST, 0), Err(BindingMismatch));
            assert_eq!(g.observe(wrong_live), Err(BindingMismatch));
        }
    }

    #[test]
    fn clockless_terminal_evidence_only_strengthens_even_without_authority() {
        let mut g = guard();
        let missing = Live {
            policy: None,
            pending: None,
            ..LIVE
        };
        for (live, expected) in [
            (
                Live {
                    state: State::Disabled,
                    ..missing
                },
                Disabled,
            ),
            (
                Live {
                    state: State::Revoked,
                    ..missing
                },
                Revoked,
            ),
            (
                Live {
                    state: State::Compromised,
                    ..missing
                },
                Compromised,
            ),
            (
                Live {
                    locked: true,
                    ..missing
                },
                Locked,
            ),
            (
                Live {
                    immutable: true,
                    locked: true,
                    ..missing
                },
                Immutable,
            ),
            (
                Live {
                    legal_hold: true,
                    state: State::Revoked,
                    ..missing
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.check_with(live, REQUEST, -1, |_| unreachable!()).err(),
                Some(expected)
            );
            assert_eq!(g.observe(LIVE), Err(expected));
        }
        assert_eq!(
            g.observe(Live {
                state: State::Revoked,
                ..LIVE
            }),
            Err(LegalHold)
        );
        assert_eq!((g.last_now, g.held_floor), (0, 0));
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_batch() {
        let mut g = guard();
        let quarantined = Live {
            state: State::Quarantined,
            ..LIVE
        };
        for live in [
            quarantined,
            Live {
                policy: None,
                ..LIVE
            },
            Live {
                pending: None,
                ..LIVE
            },
            Live {
                policy: Some(Policy {
                    min_sample_bps: 9999,
                    ..POLICY
                }),
                ..LIVE
            },
        ] {
            for now in [1, i64::MAX] {
                for request in [
                    REQUEST,
                    Request {
                        batch: &[],
                        ..REQUEST
                    },
                ] {
                    assert_eq!(
                        g.check_with(live, request, now, |_| Err(Forbidden)).err(),
                        Some(Forbidden)
                    );
                }
            }
        }
        assert_eq!((g.last_now, g.held_floor), (0, 0));
        assert_eq!(g.observe(quarantined), Ok(()));
        assert_eq!(run(&mut g, quarantined, REQUEST, 1), Err(Quarantined));
        assert_eq!(run(&mut g, LIVE, REQUEST, 0), Ok(vec![true]));
    }

    #[test]
    fn invalid_policy_or_clock_cannot_poison_either_watermark() {
        let mut g = guard();
        let high = Policy {
            min_sample_bps: MAX_BPS,
            mandatory: true,
            ..POLICY
        };
        for invalid in [
            Policy {
                min_sample_bps: 0,
                ..high
            },
            Policy {
                min_sample_bps: 10_001,
                ..high
            },
            Policy {
                max_batch: 0,
                ..high
            },
            Policy {
                max_batch: 5,
                ..high
            },
            Policy {
                max_queued: 0,
                ..high
            },
            Policy {
                max_queued: 4,
                ..high
            },
            Policy {
                reviewer_quorum: 1,
                ..high
            },
            Policy {
                reviewer_quorum: usize::MAX,
                ..high
            },
        ] {
            assert_eq!(
                run(
                    &mut g,
                    Live {
                        policy: Some(invalid),
                        ..LIVE
                    },
                    REQUEST,
                    500
                ),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX, MAX_UNIX_SECONDS] {
            assert!(matches!(
                Guard::new(BINDING, POLICY, now),
                Err(InvalidClock)
            ));
            assert_eq!(
                run(
                    &mut g,
                    Live {
                        policy: Some(high),
                        ..LIVE
                    },
                    REQUEST,
                    now
                ),
                Err(InvalidClock)
            );
        }
        assert_eq!((g.last_now, g.held_floor), (0, 0));
        assert_eq!(run(&mut g, LIVE, REQUEST, 5), Ok(vec![true]));
        assert_eq!(
            run(
                &mut g,
                Live {
                    policy: Some(high),
                    ..LIVE
                },
                REQUEST,
                4
            ),
            Err(InvalidClock)
        );
        assert_eq!((g.last_now, g.held_floor), (5, 0));
    }

    #[test]
    fn only_valid_authoritative_floor_tightening_survives_denial() {
        let mandatory = Policy {
            min_sample_bps: 1,
            mandatory: true,
            ..POLICY
        };
        let mut g = Guard::new(BINDING, mandatory, 0).unwrap();
        let rate = |sample_bps| Request {
            sample_bps,
            ..REQUEST
        };
        assert_eq!(run(&mut g, LIVE, rate(0), 0), Err(SampleFloor));
        let strict = Live {
            policy: Some(Policy {
                min_sample_bps: 123,
                ..mandatory
            }),
            ..LIVE
        };
        assert_eq!(run(&mut g, strict, rate(122), 0), Err(SampleFloor));
        assert_eq!(run(&mut g, LIVE, rate(1), 0), Err(SampleFloor));
        assert_eq!(run(&mut g, LIVE, rate(10_001), 0), Err(InvalidSampleRate));
        assert_eq!(run(&mut g, LIVE, rate(123), 0), Ok(vec![false]));
        assert_eq!(run(&mut g, LIVE, REQUEST, 0), Ok(vec![true]));
        assert_eq!(g.held_floor, 123);
    }

    #[test]
    fn exact_basis_points_refine_the_supervision_v1_cutoff() {
        // Existing v1 vector (7, 42) has SHA-256 prefix 5919a09f6414f5d9.
        for rate in 0..=MAX_BPS {
            assert_eq!(sampled(KEY, rate), Ok(rate > 8521));
        }
        let batch = [REVIEW, message(43)];
        for (sample_bps, expected) in [
            (0, vec![false, false]),
            (7900, vec![false, true]),
            (MAX_BPS, vec![true, true]),
        ] {
            let request = Request {
                sample_bps,
                batch: &batch,
                ..REQUEST
            };
            assert_eq!(run(&mut guard(), LIVE, request, 0), Ok(expected));
        }
    }

    #[test]
    fn every_assignee_is_distinct_eligible_and_independent_even_on_a_miss() {
        let check = |reviewers: &[Reviewer]| {
            let review = Review {
                assignees: Roster {
                    reviewers,
                    ..REVIEW.assignees
                },
                ..REVIEW
            };
            run(
                &mut guard(),
                LIVE,
                Request {
                    batch: &[review],
                    sample_bps: 0,
                    ..REQUEST
                },
                0,
            )
        };
        for roster in [
            &[][..],
            &[FIRST],
            &[FIRST, FIRST],
            &[FIRST; MAX_REVIEWERS + 1],
        ] {
            assert_eq!(check(roster), Err(InvalidQuorum));
        }
        for id in [0, 1, 2, 3, 4] {
            assert_eq!(
                check(&[
                    FIRST,
                    SECOND,
                    Reviewer {
                        user_id: id,
                        ..FIRST
                    }
                ]),
                Err(IneligibleReviewer)
            );
        }
        for reviewer in [
            Reviewer {
                active: false,
                ..FIRST
            },
            Reviewer {
                conflict_of_interest: true,
                ..FIRST
            },
        ] {
            assert_eq!(check(&[reviewer, SECOND]), Err(IneligibleReviewer));
        }
        assert_eq!(check(&[FIRST, SECOND]), Ok(vec![false]));
    }

    #[test]
    fn malformed_envelopes_and_foreign_rosters_fail_the_whole_batch() {
        let mut g = guard();
        let mut second = message(43);
        for ids in [&[][..], &[4, 0], &[4; MAX_RECIPIENTS + 1]] {
            second.candidate.recipient_user_ids = ids;
            assert_eq!(
                run(
                    &mut g,
                    LIVE,
                    Request {
                        batch: &[REVIEW, second],
                        ..REQUEST
                    },
                    0
                ),
                Err(InvalidMessage)
            );
        }
        second = message(43);
        second.assignees.tenant_id = 12;
        assert_eq!(
            run(
                &mut g,
                LIVE,
                Request {
                    batch: &[REVIEW, second],
                    ..REQUEST
                },
                0
            ),
            Err(BindingMismatch)
        );
        assert!(g.replays.is_empty());
        assert_eq!(run(&mut g, LIVE, REQUEST, 0), Ok(vec![true]));
    }

    #[test]
    fn policy_and_tenant_caps_never_truncate_or_partially_charge() {
        let mut g = guard();
        for batch in [&[][..], &[REVIEW; 5]] {
            assert_eq!(
                run(&mut g, LIVE, Request { batch, ..REQUEST }, 0),
                Err(BatchLimit)
            );
        }
        let batch = [REVIEW, message(43), message(44)];
        let request = Request {
            batch: &batch,
            ..REQUEST
        };
        let open = ReviewKey {
            message_id: 45,
            ..KEY
        };
        assert_eq!(
            run(
                &mut g,
                Live {
                    pending: Some(&[open]),
                    ..LIVE
                },
                request,
                0
            ),
            Err(QueueFull)
        );
        assert_eq!(
            run(
                &mut g,
                Live {
                    pending: Some(&[open, open]),
                    ..LIVE
                },
                request,
                0
            ),
            Err(InvalidInventory)
        );
        assert_eq!(
            run(
                &mut g,
                Live {
                    pending: None,
                    ..LIVE
                },
                request,
                0
            ),
            Err(InvalidInventory)
        );
        let mut pending = Vec::new();
        for id in 1..=MAX_REVIEWS {
            pending.push(ReviewKey {
                policy_id: 8,
                message_id: i64::try_from(id).unwrap(),
                ..KEY
            });
        }
        assert_eq!(
            run(
                &mut g,
                Live {
                    pending: Some(&pending),
                    ..LIVE
                },
                request,
                0
            ),
            Err(QueueFull)
        );
        assert!(g.replays.is_empty());
        pending.truncate(MAX_REVIEWS - 3);
        assert_eq!(
            run(
                &mut g,
                Live {
                    pending: Some(&pending),
                    ..LIVE
                },
                request,
                0
            ),
            Ok(vec![true; 3])
        );
    }

    #[test]
    fn replays_are_per_key_and_pending_work_outlives_the_window() {
        let mut g = guard();
        let duplicate = Request {
            batch: &[REVIEW, REVIEW],
            ..REQUEST
        };
        assert_eq!(run(&mut g, LIVE, duplicate, 0), Err(Replay));
        assert_eq!(run(&mut g, LIVE, REQUEST, 0), Ok(vec![true]));
        let mut other = REVIEW;
        other.candidate.key.mailbox_id = 6;
        let second = Request {
            batch: &[other],
            ..REQUEST
        };
        assert_eq!(run(&mut g, LIVE, second, 1), Ok(vec![true]));
        assert_eq!(run(&mut g, LIVE, REQUEST, REPLAY_SECONDS - 1), Err(Replay));
        assert_eq!(
            run(
                &mut g,
                Live {
                    pending: Some(&[KEY]),
                    ..LIVE
                },
                REQUEST,
                REPLAY_SECONDS
            ),
            Err(Replay)
        );
        assert_eq!(run(&mut g, LIVE, REQUEST, REPLAY_SECONDS), Ok(vec![true]));
        assert_eq!(run(&mut g, LIVE, second, REPLAY_SECONDS), Err(Replay));
        assert_eq!(
            run(&mut g, LIVE, second, REPLAY_SECONDS + 1),
            Ok(vec![true])
        );
    }

    #[test]
    fn failed_reservation_preserves_entries_until_successful_expiry() {
        let mut g = guard();
        for id in 1..=MAX_REPLAYS {
            g.replays.insert(
                (9, i64::try_from(id).unwrap()),
                if id == 1 { 10 } else { 20 },
            );
        }
        let batch = [REVIEW, message(43)];
        assert_eq!(
            run(
                &mut g,
                LIVE,
                Request {
                    batch: &batch,
                    ..REQUEST
                },
                10
            ),
            Err(Capacity)
        );
        assert_eq!(g.replays.len(), MAX_REPLAYS);
        assert_eq!(run(&mut g, LIVE, REQUEST, 9), Err(Capacity));
        assert_eq!(run(&mut g, LIVE, REQUEST, 10), Ok(vec![true]));
        assert_eq!(g.replays.len(), MAX_REPLAYS);
        assert!(!g.replays.contains_key(&(9, 1)));
    }

    #[test]
    fn security_subset_matches_canonical_perm_classes() {
        let (_, table) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = table.split_once("];").unwrap();
        let canonical: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|c| c == "security"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(canonical, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn sealed_writer_requires_one_enforced_class_and_the_exact_write_grant() {
        let id = ActorId::new(15).unwrap();
        let session = (id, BINDING.generation);
        let grants = BTreeSet::from([WRITE.to_owned()]);
        let security = BTreeSet::from(["security".to_owned()]);
        let writer = Writer {
            user: session,
            admin: session,
            domain: Some(11),
            direct: true,
            admin_scope: None,
            unconfined: true,
            roles: 1,
            classes: Some(&security),
            permissions: &grants,
        };
        let verify = |w: &Writer<'_>| w.require_direct_user(BINDING, |wanted| wanted == [WRITE]);
        assert_eq!(verify(&writer), Ok(()));
        let local = Writer {
            admin_scope: Some(11),
            ..writer
        };
        assert_eq!(local.require_direct_user(BINDING, |_| false), Ok(()));
        assert_eq!(
            writer.require_direct_user(BINDING, |_| false),
            Err(Forbidden)
        );
        let mixed = Writer { roles: 2, ..local };
        assert_eq!(
            mixed.require_direct_user(BINDING, |_| false),
            Err(Forbidden)
        );
        let stale = (id, Generation(2));
        for invalid in [
            Writer {
                user: stale,
                admin: stale,
                ..writer
            },
            Writer {
                admin: stale,
                ..writer
            },
            Writer {
                admin: (ActorId::new(16).unwrap(), BINDING.generation),
                ..writer
            },
            Writer {
                direct: false,
                ..writer
            },
            Writer {
                domain: None,
                ..writer
            },
            Writer {
                domain: Some(12),
                ..writer
            },
            Writer {
                admin_scope: Some(12),
                ..writer
            },
            Writer {
                unconfined: false,
                ..writer
            },
            Writer { roles: 0, ..writer },
            Writer {
                classes: None,
                ..writer
            },
        ] {
            assert_eq!(verify(&invalid), Err(Forbidden));
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["audit".to_owned()]),
            BTreeSet::from(["security".to_owned(), "audit".to_owned()]),
        ] {
            assert_eq!(
                verify(&Writer {
                    classes: Some(&classes),
                    ..writer
                }),
                Err(Forbidden)
            );
        }
        for extra in [
            "users.impersonate",
            "users.create",
            "audit.read",
            "compliance.write.extra",
            "*",
        ] {
            let permissions = BTreeSet::from([WRITE.to_owned(), extra.to_owned()]);
            assert_eq!(
                verify(&Writer {
                    permissions: &permissions,
                    ..writer
                }),
                Err(Forbidden)
            );
        }
        let mut all: BTreeSet<_> = SECURITY_PERMISSIONS
            .iter()
            .map(|p| (*p).to_owned())
            .collect();
        assert_eq!(
            verify(&Writer {
                permissions: &all,
                ..writer
            }),
            Ok(())
        );
        all.remove(WRITE);
        assert_eq!(
            verify(&Writer {
                permissions: &all,
                ..writer
            }),
            Err(Forbidden)
        );
    }
}
