//! In-memory disposition preflight for one batch generation. Serialize checks
//! across actors and retain this guard across denials. Recheck the exact batch,
//! holds, grants and durable operation history under the writer's lock. Commit
//! disposition, approval consumption and audit together. Restore durable fences,
//! clock and policy on restart. Never retry an uncertain write here.
//!
//! Supply only server-resolved evidence and independently authenticated votes.
//! A digest binds a vote to its proposal. It cannot authenticate the voter.
//! Expose a uniform refusal outside the trust boundary.
#![forbid(unsafe_code)]

use crate::disposition_review_flow::MAX_REVIEWERS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId, MessageId, OperationId};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};

pub const MAX_BATCH: usize = 4_096;
pub const MAX_OPERATIONS: usize = 4_096;
pub const MAX_TTL_SECONDS: i64 = 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WRITE: &str = "compliance.write";

// Exact Security column of admin-identity's private PERM_CLASSES. The parity
// test includes permissions shared with other classes.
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
    pub batch_id: i64,
    /// Identifies the immutable batch revision, independent of login sessions.
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub max_batch: usize,
    /// At least two independent reviewers, excluding the writer and owners.
    pub min_approvers: usize,
    pub max_approvers: usize,
    /// All votes expire together at issued_at + this lifetime (exclusive).
    pub approval_ttl_seconds: i64,
    pub allow_archive: bool,
    pub allow_permanent_delete: bool,
    pub require_archive_quorum: bool,
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        if !(1..=MAX_BATCH).contains(&self.max_batch)
            || !(2..=self.max_approvers).contains(&self.min_approvers)
            || self.max_approvers > MAX_REVIEWERS
            || !(1..=MAX_TTL_SECONDS).contains(&self.approval_ttl_seconds)
            || !(self.allow_archive || self.allow_permanent_delete)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_batch: self.max_batch.min(live.max_batch),
            min_approvers: self.min_approvers.max(live.min_approvers),
            max_approvers: self.max_approvers.min(live.max_approvers),
            approval_ttl_seconds: self.approval_ttl_seconds.min(live.approval_ttl_seconds),
            allow_archive: self.allow_archive && live.allow_archive,
            allow_permanent_delete: self.allow_permanent_delete && live.allow_permanent_delete,
            require_archive_quorum: self.require_archive_quorum || live.require_archive_quorum,
        }
        .validate()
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

/// Resolved from the batch under lock. Include every applicable litigation,
/// mailbox and search hold. Unknown coverage must be None.
#[derive(Clone, Copy)]
pub struct Item {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub message_id: MessageId,
    pub owner: ActorId,
    pub retain_until: i64,
    pub active_legal_hold: Option<bool>,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    /// Report any known batch hold even on incomplete or oversized reads.
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub policy: Option<Policy>,
    /// Complete ordered inventory and its independently verified count.
    pub items: Option<&'a [Item]>,
    pub item_count: usize,
    /// Unique, server-assigned review operation with a fixed UTC issue time.
    pub operation: OperationId,
    pub issued_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Archive,
    PermanentlyDelete,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub action: Action,
}

/// Read the affirmative proof from the review record and resolve both
/// principals afresh from that reviewer's own session.
pub struct Approval<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub proof: Digest,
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
    InvalidOperation,
    IncompleteEvidence,
    ActionForbidden,
    BatchLimit,
    InvalidInventory,
    RetentionActive,
    ApproverLimit,
    QuorumRequired,
    SelfApproval,
    DuplicateReviewer,
    InvalidProof,
    Replay,
    Capacity,
}

type Session = (ActorId, Generation);

#[derive(Clone, Copy)]
struct Access<'a> {
    user: Session,
    admin: Session,
    direct: bool,
    domain: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Access<'a> {
    fn sealed(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            domain: user.domain_id(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn require_direct_user(self, tenant: i64) -> Result<Session, Denial> {
        // An unconfined assignment must not widen another role's OU grant.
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
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(self.user)
    }
}

struct Review {
    writer: Session,
    votes: Vec<(Session, Digest)>,
}

fn authorize<'a>(
    tenant: i64,
    writer: Access<'_>,
    approvals: impl ExactSizeIterator<Item = (Access<'a>, Digest)>,
) -> Result<Review, Denial> {
    let writer = writer.require_direct_user(tenant)?;
    if approvals.len() > MAX_REVIEWERS {
        return Err(Denial::ApproverLimit);
    }
    let mut votes = Vec::new();
    votes
        .try_reserve(approvals.len())
        .map_err(|_| Denial::Capacity)?;
    for (access, proof) in approvals {
        votes.push((access.require_direct_user(tenant)?, proof));
    }
    Ok(Review { writer, votes })
}

// All fields are fixed width, integers big-endian. Hash the complete ordered
// proposal once, then bind each proof to a separate authenticated session.
fn proposal(
    live: &Live<'_>,
    action: Action,
    (writer, generation): Session,
    items: &[Item],
) -> Sha256 {
    let action_code = match action {
        Action::Archive => 1,
        Action::PermanentlyDelete => 2,
    };
    let mut hash = Sha256::new()
        .chain_update(b"setjoin/compliance/disposition/v1\0")
        .chain_update(live.binding.tenant_id.to_be_bytes())
        .chain_update(live.binding.batch_id.to_be_bytes())
        .chain_update(live.binding.generation.0.to_be_bytes())
        .chain_update(live.operation.0)
        .chain_update(live.issued_at.to_be_bytes())
        .chain_update([action_code])
        .chain_update(writer.get().to_be_bytes())
        .chain_update(generation.0.to_be_bytes());
    for item in items {
        hash.update(item.mailbox_id.get().to_be_bytes());
        hash.update(item.message_id.get().to_be_bytes());
        hash.update(item.owner.get().to_be_bytes());
        hash.update(item.retain_until.to_be_bytes());
    }
    hash
}

fn reviewer_proof(proposal: &Sha256, (actor, generation): Session) -> CtOutput<Sha256> {
    CtOutput::new(
        proposal
            .clone()
            .chain_update(actor.get().to_be_bytes())
            .chain_update(generation.0.to_be_bytes())
            .finalize(),
    )
}

impl Review {
    fn verify(
        &self,
        live: &Live<'_>,
        action: Action,
        policy: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        let quorum = match action {
            Action::Archive if policy.allow_archive => policy.require_archive_quorum,
            Action::PermanentlyDelete if policy.allow_permanent_delete => true,
            _ => return Err(Denial::ActionForbidden),
        };
        if self.votes.len() > policy.max_approvers {
            return Err(Denial::ApproverLimit);
        }
        let mut reviewers = HashSet::new();
        reviewers
            .try_reserve(self.votes.len())
            .map_err(|_| Denial::Capacity)?;
        for &((actor, _), _) in &self.votes {
            if actor == self.writer.0 {
                return Err(Denial::SelfApproval);
            }
            if !reviewers.insert(actor) {
                return Err(Denial::DuplicateReviewer);
            }
        }

        let items = live.items.ok_or(Denial::IncompleteEvidence)?;
        if !(1..=policy.max_batch).contains(&items.len()) {
            return Err(Denial::BatchLimit);
        }
        if items.len() != live.item_count {
            return Err(Denial::InvalidInventory);
        }
        let mut seen = HashSet::new();
        seen.try_reserve(items.len())
            .map_err(|_| Denial::Capacity)?;
        for item in items {
            if item.tenant_id != live.binding.tenant_id
                || !seen.insert((item.mailbox_id, item.message_id))
                || !(0..=MAX_UNIX_SECONDS).contains(&item.retain_until)
            {
                return Err(Denial::InvalidInventory);
            }
            if item.active_legal_hold != Some(false) {
                return Err(Denial::IncompleteEvidence);
            }
            if now < item.retain_until {
                return Err(Denial::RetentionActive);
            }
            if reviewers.contains(&item.owner) {
                return Err(Denial::SelfApproval);
            }
        }
        if quorum && reviewers.len() < policy.min_approvers {
            return Err(Denial::QuorumRequired);
        }
        let proposal = proposal(live, action, self.writer, items);
        for &(session, digest) in &self.votes {
            let supplied = CtOutput::<Sha256>::new(digest.0.into());
            if (supplied == CtOutput::new([0; 32].into()))
                | (supplied != reviewer_proof(&proposal, session))
            {
                return Err(Denial::InvalidProof);
            }
        }
        Ok(())
    }
}

pub struct ComplianceDispositionQuorumGuard {
    binding: Binding,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    consumed: HashMap<[u8; 16], i64>,
}

impl ComplianceDispositionQuorumGuard {
    /// Seed from a trusted policy and UTC watermark for this binding.
    pub fn new(binding: Binding, baseline: Policy, last_now: i64) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.batch_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&last_now) {
            return Err(Denial::InvalidClock);
        }
        Ok(Self {
            binding,
            held_floor: baseline.validate()?,
            terminal: None,
            last_now,
            consumed: HashMap::new(),
        })
    }

    /// Clockless terminal evidence only. Scan only matching hold flags, even
    /// on partial reads. A clear observation never releases a known fence.
    pub fn observe(&mut self, live: &Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        let held = live.legal_hold == Some(true)
            || live.items.is_some_and(|items| {
                items.iter().take(MAX_BATCH).any(|item| {
                    item.tenant_id == self.binding.tenant_id && item.active_legal_hold == Some(true)
                })
            });
        for (present, reason) in [
            (held, Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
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

    /// A successful preflight consumes this operation for the entire binding.
    /// Use the verified requester's principals, never a proxy for the writer.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live<'_>,
        request: Request,
        approvals: &[Approval<'_>],
        now: i64,
    ) -> Result<Action, Denial> {
        self.check(live, request, now, |tenant| {
            authorize(
                tenant,
                Access::sealed(user, admin),
                approvals
                    .iter()
                    .map(|a| (Access::sealed(a.user, a.admin), a.proof)),
            )
        })
    }

    fn check(
        &mut self,
        live: &Live<'_>,
        request: Request,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<Review, Denial>,
    ) -> Result<Action, Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        let review = authorize(self.binding.tenant_id)?;
        let floor = self
            .held_floor
            .intersect(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let expires = live
            .issued_at
            .checked_add(floor.approval_ttl_seconds)
            .filter(|&end| live.issued_at >= 0 && end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidOperation)?;
        // Preserve verified restrictions across refused proposals. Invalid
        // clocks and empty intersections cannot advance either watermark.
        self.held_floor = floor;
        self.last_now = now;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        if live.legal_hold.is_none() || live.immutable.is_none() || live.locked.is_none() {
            return Err(Denial::IncompleteEvidence);
        }
        if live.operation.0 == [0; 16] || !(live.issued_at..expires).contains(&now) {
            return Err(Denial::InvalidOperation);
        }
        review.verify(live, request.action, floor, now)?;
        self.consume(live.operation, expires, now)?;
        Ok(request.action)
    }

    fn consume(&mut self, operation: OperationId, expires: i64, now: i64) -> Result<(), Denial> {
        if self
            .consumed
            .get(&operation.0)
            .is_some_and(|&end| end > now)
        {
            return Err(Denial::Replay);
        }
        self.consumed.retain(|_, end| *end > now);
        if self.consumed.len() >= MAX_OPERATIONS {
            return Err(Denial::Capacity);
        }
        self.consumed.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.consumed.insert(operation.0, expires);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::{Archive, PermanentlyDelete};
    use ComplianceDispositionQuorumGuard as Guard;
    use Denial::*;

    const KEY: Binding = Binding {
        tenant_id: 7,
        batch_id: 11,
        generation: Generation(3),
    };
    const BASE: Policy = Policy {
        max_batch: 4,
        min_approvers: 2,
        max_approvers: 4,
        approval_ttl_seconds: 60,
        allow_archive: true,
        allow_permanent_delete: true,
        require_archive_quorum: false,
    };
    const DELETE: Request = Request {
        binding: KEY,
        action: PermanentlyDelete,
    };
    const MOVE: Request = Request {
        binding: KEY,
        action: Archive,
    };

    fn session(id: i64) -> Session {
        (ActorId::new(id).unwrap(), Generation(5))
    }

    fn item(id: i64) -> Item {
        Item {
            tenant_id: KEY.tenant_id,
            mailbox_id: MailboxId::new(17).unwrap(),
            message_id: MessageId::new(id).unwrap(),
            owner: session(19).0,
            retain_until: 10,
            active_legal_hold: Some(false),
        }
    }

    fn live(items: &[Item]) -> Live<'_> {
        Live {
            binding: KEY,
            state: State::Active,
            legal_hold: Some(false),
            immutable: Some(false),
            locked: Some(false),
            policy: Some(BASE),
            items: Some(items),
            item_count: items.len(),
            operation: OperationId([1; 16]),
            issued_at: 10,
        }
    }

    fn guard() -> Guard {
        Guard::new(KEY, BASE, 0).unwrap()
    }

    fn review(live: &Live<'_>, action: Action, ids: &[i64]) -> Review {
        let writer = session(1);
        let pin = proposal(live, action, writer, live.items.unwrap_or_default());
        let votes = ids
            .iter()
            .map(|&id| {
                let signer = session(id);
                let proof = reviewer_proof(&pin, signer);
                (signer, Digest(proof.into_bytes().into()))
            })
            .collect();
        Review { writer, votes }
    }

    fn run(
        g: &mut Guard,
        live: &Live<'_>,
        request: Request,
        ids: &[i64],
        now: i64,
    ) -> Result<Action, Denial> {
        g.check(live, request, now, |_| {
            Ok(review(live, request.action, ids))
        })
    }

    #[test]
    fn rejects_invalid_seeds_and_clocks() {
        for key in [
            Binding {
                tenant_id: 0,
                ..KEY
            },
            Binding {
                batch_id: -1,
                ..KEY
            },
            Binding {
                generation: Generation(0),
                ..KEY
            },
        ] {
            assert_eq!(Guard::new(key, BASE, 0).err(), Some(BindingMismatch));
        }
        let mut g = guard();
        let items = [item(1)];
        let tighter = Live {
            policy: Some(Policy {
                max_batch: 1,
                ..BASE
            }),
            ..live(&items)
        };
        for now in [-1, i64::MAX] {
            assert_eq!(Guard::new(KEY, BASE, now).err(), Some(InvalidClock));
            assert_eq!(run(&mut g, &tighter, MOVE, &[], now), Err(InvalidClock));
            assert!(g.held_floor == BASE);
            assert_eq!(g.last_now, 0);
        }
        let overflow = Live {
            issued_at: i64::MAX,
            ..tighter
        };
        assert_eq!(run(&mut g, &overflow, MOVE, &[], 10), Err(InvalidOperation));
        assert!(g.held_floor == BASE);
        assert_eq!(g.last_now, 0);
        let start = Live {
            issued_at: 0,
            ..live(&items)
        };
        assert_eq!(run(&mut g, &start, MOVE, &[], 0), Err(RetentionActive));
        assert_eq!(run(&mut g, &start, MOVE, &[], 10), Ok(Archive));
        assert_eq!(run(&mut g, &tighter, MOVE, &[], 9), Err(InvalidClock));
        assert!(g.held_floor == BASE);
    }

    #[test]
    fn binding_precedes_all_observation_and_disclosure() {
        let mut g = guard();
        let clean = live(&[]);
        let held = Live {
            legal_hold: Some(true),
            ..clean
        };
        let quarantine = Live {
            state: State::Quarantined,
            ..clean
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding {
                batch_id: 12,
                ..KEY
            },
            Binding {
                generation: Generation(4),
                ..KEY
            },
        ] {
            let foreign = Request { binding, ..DELETE };
            for evidence in [held, quarantine] {
                assert_eq!(
                    g.check(&evidence, foreign, 0, |_| unreachable!()),
                    Err(BindingMismatch)
                );
            }
            let wrong = Live { binding, ..held };
            assert_eq!(g.observe(&wrong), Err(BindingMismatch));
            assert_eq!(
                g.check(&wrong, DELETE, 0, |_| unreachable!()),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(&clean), Ok(()));
        }
        assert_eq!(g.observe(&held), Err(LegalHold));
        let foreign = Binding {
            batch_id: 12,
            ..KEY
        };
        assert_eq!(
            g.observe(&Live {
                binding: foreign,
                ..clean
            }),
            Err(BindingMismatch)
        );
        assert_eq!(
            g.check(
                &clean,
                Request {
                    binding: foreign,
                    ..DELETE
                },
                0,
                |_| unreachable!()
            ),
            Err(BindingMismatch)
        );
    }

    #[test]
    fn clockless_fences_upgrade_and_a_single_held_item_vetoes_every_action() {
        let mut g = guard();
        let clear = live(&[]);
        let partial = Live {
            policy: None,
            ..clear
        };
        let items = [
            item(1),
            Item {
                active_legal_hold: Some(true),
                ..item(2)
            },
        ];
        for (evidence, reason) in [
            (
                Live {
                    state: State::Disabled,
                    ..partial
                },
                Disabled,
            ),
            (
                Live {
                    state: State::Revoked,
                    ..partial
                },
                Revoked,
            ),
            (
                Live {
                    state: State::Compromised,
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
                    items: Some(&items),
                    immutable: Some(true),
                    ..partial
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.observe(&evidence), Err(reason));
            assert_eq!(g.observe(&clear), Err(reason));
        }
        for request in [DELETE, MOVE] {
            let mut fresh = guard();
            assert_eq!(
                fresh.check(&live(&items), request, i64::MAX, |_| unreachable!()),
                Err(LegalHold)
            );
            assert_eq!(fresh.observe(&clear), Err(LegalHold));
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_inventory() {
        let mut g = guard();
        let quarantined = Live {
            state: State::Quarantined,
            ..live(&[])
        };
        let invalid = Live {
            policy: None,
            items: None,
            item_count: usize::MAX,
            ..live(&[])
        };
        for evidence in [quarantined, invalid, live(&[])] {
            assert_eq!(
                g.check(&evidence, DELETE, i64::MAX, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(g.last_now, 0);
        assert_eq!(run(&mut g, &quarantined, MOVE, &[], 10), Err(Quarantined));
        assert_eq!(g.observe(&live(&[])), Ok(()));
        assert_eq!(run(&mut g, &live(&[item(1)]), MOVE, &[], 10), Ok(Archive));
    }

    #[test]
    fn permission_subset_matches_the_complete_security_column() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: Vec<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS);
    }

    #[test]
    fn every_signer_requires_a_single_direct_tenant_security_grant() {
        let permissions = SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        let valid = Access {
            user: session(1),
            admin: session(1),
            direct: true,
            domain: Some(7),
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&BTreeSet::from(["security".into()])),
            permissions: &permissions,
        };
        assert_eq!(valid.require_direct_user(7), Ok(session(1)));
        let zero = (session(1).0, Generation(0));
        for bad in [
            Access {
                direct: false,
                ..valid
            },
            Access {
                user: zero,
                admin: zero,
                ..valid
            },
            Access {
                admin: session(2),
                ..valid
            },
            Access {
                domain: None,
                ..valid
            },
            Access {
                domain: Some(8),
                ..valid
            },
            Access {
                admin_scope: None,
                ..valid
            },
            Access {
                admin_scope: Some(8),
                ..valid
            },
            Access { roles: 0, ..valid },
            Access { roles: 2, ..valid },
            Access {
                unconfined: false,
                ..valid
            },
            Access {
                global: true,
                ..valid
            },
            Access {
                classes: None,
                ..valid
            },
            Access {
                classes: Some(&BTreeSet::from(["audit".into()])),
                ..valid
            },
            Access {
                classes: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..valid
            },
            Access {
                permissions: &BTreeSet::from(["compliance.read".into()]),
                ..valid
            },
        ] {
            assert_eq!(bad.require_direct_user(7), Err(Forbidden));
            assert_eq!(
                authorize(7, valid, [(bad, Digest([1; 32]))].into_iter()).err(),
                Some(Forbidden)
            );
        }
        for extra in [
            "users.impersonate",
            "audit.read",
            "compliance.write.extra",
            "compliance.*",
        ] {
            let perms = BTreeSet::from([WRITE.into(), extra.into()]);
            assert_eq!(
                Access {
                    permissions: &perms,
                    ..valid
                }
                .require_direct_user(7),
                Err(Forbidden)
            );
        }
        let too_many = std::iter::repeat_n((valid, Digest([1; 32])), MAX_REVIEWERS + 1);
        assert_eq!(authorize(7, valid, too_many).err(), Some(ApproverLimit));
    }

    #[test]
    fn stale_looser_snapshots_cannot_reopen_any_limit_even_after_denial() {
        let items = [item(1), item(2)];
        let mut g = guard();
        let tight = Policy {
            max_batch: 1,
            min_approvers: 3,
            max_approvers: 3,
            approval_ttl_seconds: 5,
            allow_archive: true,
            allow_permanent_delete: false,
            require_archive_quorum: true,
        };
        let limited = Live {
            policy: Some(tight),
            ..live(&items)
        };
        assert_eq!(
            run(&mut g, &limited, DELETE, &[2, 3, 4], 10),
            Err(ActionForbidden)
        );
        assert_eq!(
            run(&mut g, &live(&items), MOVE, &[2, 3, 4], 10),
            Err(BatchLimit)
        );
        let small = [item(1)];
        let stale = live(&small);
        assert_eq!(
            run(&mut g, &stale, DELETE, &[2, 3, 4], 10),
            Err(ActionForbidden)
        );
        assert_eq!(run(&mut g, &stale, MOVE, &[2, 3], 10), Err(QuorumRequired));
        assert_eq!(
            run(&mut g, &stale, MOVE, &[2, 3, 4, 5], 10),
            Err(ApproverLimit)
        );
        assert_eq!(run(&mut g, &stale, MOVE, &[2, 3, 4], 14), Ok(Archive));
        assert_eq!(
            run(&mut g, &stale, MOVE, &[2, 3, 4], 15),
            Err(InvalidOperation)
        );
        assert!(g.held_floor == tight);

        let mut g = guard();
        let strict = Live {
            policy: Some(Policy {
                min_approvers: 3,
                allow_archive: false,
                ..BASE
            }),
            ..stale
        };
        assert_eq!(
            run(&mut g, &strict, DELETE, &[2, 3], 10),
            Err(QuorumRequired)
        );
        assert_eq!(run(&mut g, &stale, MOVE, &[], 10), Err(ActionForbidden));
        assert_eq!(
            run(&mut g, &stale, DELETE, &[2, 3], 10),
            Err(QuorumRequired)
        );
        assert_eq!(
            run(&mut g, &stale, DELETE, &[2, 3, 4], 10),
            Ok(PermanentlyDelete)
        );
    }

    #[test]
    fn invalid_or_disjoint_policy_is_atomic_even_after_replay_expiry() {
        let mut g = guard();
        let items = [item(1)];
        let floor = Policy {
            allow_archive: false,
            min_approvers: 3,
            ..BASE
        };
        let valid = Live {
            policy: Some(floor),
            ..live(&items)
        };
        assert_eq!(
            run(&mut g, &valid, DELETE, &[2, 3, 4], 10),
            Ok(PermanentlyDelete)
        );
        let before = g.consumed.clone();
        let archive_only = Policy {
            allow_permanent_delete: false,
            max_batch: 1,
            ..BASE
        };
        let two_only = Policy {
            max_approvers: 2,
            ..BASE
        };
        assert!(archive_only.validate().is_ok() && two_only.validate().is_ok());
        for policy in [
            None,
            Some(archive_only),
            Some(two_only),
            Some(Policy {
                allow_archive: false,
                allow_permanent_delete: false,
                ..BASE
            }),
            Some(Policy {
                max_batch: MAX_BATCH + 1,
                ..BASE
            }),
            Some(Policy {
                min_approvers: 1,
                ..BASE
            }),
            Some(Policy {
                max_approvers: MAX_REVIEWERS + 1,
                ..BASE
            }),
            Some(Policy {
                approval_ttl_seconds: i64::MAX,
                ..BASE
            }),
            Some(Policy {
                approval_ttl_seconds: 0,
                ..BASE
            }),
        ] {
            let bad = Live { policy, ..valid };
            assert_eq!(run(&mut g, &bad, DELETE, &[], 90), Err(InvalidPolicy));
            assert!(g.held_floor == floor && g.consumed == before);
            assert_eq!(g.last_now, 10);
        }
        assert_eq!(run(&mut g, &valid, DELETE, &[2, 3, 4], 10), Err(Replay));
    }

    #[test]
    fn independent_reviewers_exclude_writer_and_all_owners_across_sessions() {
        let items = [
            item(1),
            Item {
                owner: session(8).0,
                ..item(2)
            },
        ];
        let live = live(&items);
        let mut g = guard();
        for (ids, denial) in [
            (&[][..], QuorumRequired),
            (&[2][..], QuorumRequired),
            (&[1, 2][..], SelfApproval),
            (&[2, 8][..], SelfApproval),
            (&[19, 2][..], SelfApproval),
            (&[2, 3, 2][..], DuplicateReviewer),
        ] {
            assert_eq!(run(&mut g, &live, DELETE, ids, 10), Err(denial));
        }
        for (ids, denial) in [([1, 2], SelfApproval), ([2, 2], DuplicateReviewer)] {
            let mut votes = review(&live, PermanentlyDelete, &ids);
            votes.votes[0].0 = (session(ids[0]).0, Generation(9));
            assert_eq!(g.check(&live, DELETE, 10, |_| Ok(votes)), Err(denial));
        }
        assert!(g.consumed.is_empty());
        assert_eq!(
            run(&mut g, &live, DELETE, &[2, 3], 10),
            Ok(PermanentlyDelete)
        );
    }

    #[test]
    fn every_proof_is_nonzero_distinct_and_bound_to_the_exact_proposal() {
        let mut g = guard();
        let items = [item(1), item(2)];
        let current = live(&items);
        let sign = || review(&current, PermanentlyDelete, &[2, 3, 4]);
        let mut zero = sign();
        zero.votes[2].1 = Digest([0; 32]);
        let mut copied = sign();
        copied.votes[1].1 = copied.votes[0].1;
        let mut changed_writer = sign();
        changed_writer.writer = session(9);
        let mut changed_reviewer = sign();
        changed_reviewer.votes[0].0 = (session(2).0, Generation(6));
        for votes in [zero, copied, changed_writer, changed_reviewer] {
            assert_eq!(
                g.check(&current, DELETE, 10, |_| Ok(votes)),
                Err(InvalidProof)
            );
        }
        let changed = [item(1), item(3)];
        for evidence in [
            live(&changed),
            Live {
                issued_at: 9,
                ..current
            },
            Live {
                operation: OperationId([2; 16]),
                ..current
            },
        ] {
            assert_eq!(
                g.check(&evidence, DELETE, 10, |_| Ok(sign())),
                Err(InvalidProof)
            );
        }
        assert_eq!(
            g.check(&current, MOVE, 10, |_| Ok(sign())),
            Err(InvalidProof)
        );
        assert_eq!(
            g.check(&current, DELETE, 10, |_| Ok(sign())),
            Ok(PermanentlyDelete)
        );
    }

    #[test]
    fn fresh_bindings_cannot_reuse_approvals_from_another_batch_revision() {
        let items = [item(1)];
        let original = live(&items);
        for binding in [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding {
                batch_id: 12,
                ..KEY
            },
            Binding {
                generation: Generation(4),
                ..KEY
            },
        ] {
            let mut g = Guard::new(binding, BASE, 0).unwrap();
            let other = [Item {
                tenant_id: binding.tenant_id,
                ..item(1)
            }];
            let current = Live {
                binding,
                ..live(&other)
            };
            let request = Request { binding, ..DELETE };
            assert_eq!(
                g.check(&current, request, 10, |_| Ok(review(
                    &original,
                    PermanentlyDelete,
                    &[2, 3]
                ))),
                Err(InvalidProof)
            );
            assert_eq!(
                run(&mut g, &current, request, &[2, 3], 10),
                Ok(PermanentlyDelete)
            );
        }
    }

    #[test]
    fn incomplete_foreign_duplicate_or_unexpired_inventory_fails_closed() {
        let mut g = guard();
        let items = [item(1)];
        let clean = live(&items);
        for evidence in [
            Live {
                legal_hold: None,
                ..clean
            },
            Live {
                immutable: None,
                ..clean
            },
            Live {
                locked: None,
                ..clean
            },
            Live {
                items: None,
                ..clean
            },
            live(&[Item {
                active_legal_hold: None,
                ..item(1)
            }]),
        ] {
            assert_eq!(
                run(&mut g, &evidence, MOVE, &[], 10),
                Err(IncompleteEvidence)
            );
        }
        for evidence in [
            Live {
                item_count: 2,
                ..clean
            },
            live(&[item(1), item(1)]),
            live(&[Item {
                tenant_id: 8,
                active_legal_hold: Some(true),
                ..item(1)
            }]),
            live(&[Item {
                retain_until: -1,
                ..item(1)
            }]),
        ] {
            assert_eq!(run(&mut g, &evidence, MOVE, &[], 10), Err(InvalidInventory));
        }
        let future = [
            item(1),
            Item {
                retain_until: 11,
                ..item(2)
            },
        ];
        assert_eq!(
            run(&mut g, &live(&future), DELETE, &[2, 3], 10),
            Err(RetentionActive)
        );
        assert_eq!(run(&mut g, &live(&[]), MOVE, &[], 10), Err(BatchLimit));
        assert_eq!(
            run(&mut g, &live(&[item(1); 5]), MOVE, &[], 10),
            Err(BatchLimit)
        );
        assert_eq!(run(&mut g, &clean, MOVE, &[], 10), Ok(Archive));
    }

    #[test]
    fn replay_is_per_operation_and_full_cache_reclaims_only_expired_keys() {
        let mut g = guard();
        let items = [item(1)];
        let first = live(&items);
        for invalid in [
            Live {
                operation: OperationId([0; 16]),
                ..first
            },
            Live {
                issued_at: -1,
                ..first
            },
            Live {
                issued_at: 11,
                ..first
            },
            Live {
                issued_at: i64::MAX,
                ..first
            },
        ] {
            assert_eq!(run(&mut g, &invalid, MOVE, &[], 10), Err(InvalidOperation));
        }
        let second = Live {
            operation: OperationId([2; 16]),
            issued_at: 11,
            ..first
        };
        assert_eq!(
            run(&mut g, &first, DELETE, &[2, 3], 10),
            Ok(PermanentlyDelete)
        );
        assert_eq!(run(&mut g, &first, MOVE, &[], 10), Err(Replay));
        assert_eq!(run(&mut g, &second, MOVE, &[], 11), Ok(Archive));
        for i in 2..MAX_OPERATIONS {
            g.consumed.insert((i as u128).to_be_bytes(), 100);
        }
        let third = Live {
            operation: OperationId([3; 16]),
            issued_at: 69,
            ..first
        };
        assert_eq!(run(&mut g, &third, MOVE, &[], 69), Err(Capacity));
        assert_eq!(run(&mut g, &third, MOVE, &[], 70), Ok(Archive));
        assert_eq!(g.consumed.len(), MAX_OPERATIONS);
        assert!(!g.consumed.contains_key(&first.operation.0));
        assert_eq!(run(&mut g, &second, MOVE, &[], 70), Err(Replay));
        assert_eq!(run(&mut g, &first, DELETE, &[2, 3], 69), Err(InvalidClock));
    }
}
