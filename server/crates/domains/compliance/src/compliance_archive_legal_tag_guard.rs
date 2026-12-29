//! In-memory preflight for one archive generation. Serialize all writers on
//! this binding, including moves and archived copies. Retain the guard across
//! denials. Restore the durable clock, inherited holds, revision and fences on
//! restart. Never use a new guard to retry an uncertain write.
//!
//! The writer must recheck grants and the complete snapshot under lock, then
//! commit the exact proposed inventory, revision increment, votes and audit
//! together. Resolve live evidence and both votes independently of the request.
//! No case text, tag names, tokens or message contents enter this module.
#![forbid(unsafe_code)]

use crate::hold_scope_resolver::MAX_HOLDS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WRITE: &str = "compliance.write";

// Security column of admin-identity's private PERM_CLASSES, including shared
// reads. The catalog parity test checks the entire column.
const SECURITY: &[&str] = &[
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

/// Archive generation is independent of either custodian's session.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub archive_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub tenant_id: i64,
    pub max_tags: usize,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    /// Monotone version of the entire snapshot, including source and policy.
    pub revision: u64,
    pub max_tags: usize,
}

/// End is exclusive, in UTC Unix seconds. An indefinite hold has no sentinel
/// timestamp and is stronger than every finite term.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Term {
    Until(i64),
    Indefinite,
}

#[derive(Clone, Copy)]
pub struct Tag {
    pub tag_id: i64,
    pub case_id: i64,
    pub term: Term,
}

impl Tag {
    fn key(&self) -> (i64, i64) {
        (self.tag_id, self.case_id)
    }

    fn active(&self, now: i64) -> bool {
        self.term > Term::Until(now)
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

/// Server-resolved evidence for this binding. Legal hold here is an
/// independent archive-wide veto. Supply known fences even on partial reads.
/// Both inventories are complete and tenant-scoped. Use Some(&[]) only for
/// verified absence, including when there is no parent.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: State,
    pub policy: Option<Policy>,
    pub current: Option<&'a [Tag]>,
    pub parent: Option<&'a [Tag]>,
}

#[derive(Clone, Copy)]
pub enum Action {
    Edit,
    Move,
    Archive,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub revision: u64,
    pub action: Action,
    /// Complete post-image, including all inherited holds.
    pub proposed: &'a [Tag],
}

pub struct Custodian<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

/// Both pins must come from independently authenticated affirmative votes.
/// A digest binds the votes to the proposal. Each session authenticates its vote.
pub struct Quorum<'a> {
    pub second: Custodian<'a>,
    pub approval: Approval,
}

#[derive(Clone, Copy)]
pub struct Approval {
    pub issued_at: i64,
    pub expires_at: i64,
    pub writer_pin: Digest,
    pub second_pin: Digest,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub enum Decision {
    Preserved,
    ReleaseApproved,
}

/// Internal diagnostics only. Present a uniform refusal to clients.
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
    InvalidTime,
    InvalidInventory,
    TagLimit,
    Capacity,
    StaleRevision,
    InheritanceRequired,
    QuorumRequired,
    InvalidApproval,
}

type Session = (ActorId, Generation);

struct Authority<'a> {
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

impl Authority<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<Session, Denial> {
        // Role IDs are deduplicated across assignments. Also reject a global
        // grant on the same role as a tenant-scoped OU assignment.
        if !self.direct
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(self.user)
    }
}

impl Custodian<'_> {
    fn authorize(self, tenant: i64) -> Result<Session, Denial> {
        let Self { user, admin } = self;
        Authority {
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
        .require_direct_user(tenant)
    }
}

struct Votes {
    writer: Session,
    second: Session,
    approval: Approval,
}

fn inventory(tags: &[Tag], cap: usize) -> Result<Vec<Tag>, Denial> {
    if tags.len() > cap {
        return Err(Denial::TagLimit);
    }
    let mut sorted = Vec::new();
    sorted
        .try_reserve(tags.len())
        .map_err(|_| Denial::Capacity)?;
    for &tag in tags {
        if tag.tag_id <= 0
            || tag.case_id <= 0
            || matches!(tag.term, Term::Until(end) if !(1..=MAX_UNIX_SECONDS).contains(&end))
        {
            return Err(Denial::InvalidInventory);
        }
        sorted.push(tag);
    }
    sorted.sort_unstable_by_key(Tag::key);
    if sorted
        .windows(2)
        .any(|pair| matches!(pair, [a, b] if a.key() == b.key()))
    {
        return Err(Denial::InvalidInventory);
    }
    Ok(sorted)
}

fn covers(sorted: &[Tag], required: &[Tag], now: i64) -> bool {
    required.iter().filter(|t| t.active(now)).all(|tag| {
        sorted
            .binary_search_by_key(&tag.key(), Tag::key)
            .ok()
            .and_then(|i| sorted.get(i))
            .is_some_and(|other| other.term >= tag.term)
    })
}

impl Votes {
    // SHA-256, domain separated, integers big endian. Canonical inventories
    // use a u64 count and (tag, case, end) triples, zero meaning indefinite.
    fn pin(
        &self,
        policy: Policy,
        action: Action,
        sets: [&[Tag]; 3],
    ) -> Result<CtOutput<Sha256>, Denial> {
        let b = policy.binding;
        let cap = u64::try_from(policy.max_tags).map_err(|_| Denial::InvalidPolicy)?;
        let mut hash = Sha256::new()
            .chain_update(b"setjoin/compliance/archive-legal-tag/v1\0")
            .chain_update(b.tenant_id.to_be_bytes())
            .chain_update(b.archive_id.to_be_bytes())
            .chain_update(b.generation.0.to_be_bytes())
            .chain_update(policy.revision.to_be_bytes())
            .chain_update(cap.to_be_bytes())
            .chain_update([match action {
                Action::Edit => 1,
                Action::Move => 2,
                Action::Archive => 3,
            }]);
        for (actor, generation) in [self.writer, self.second] {
            hash.update(actor.get().to_be_bytes());
            hash.update(generation.0.to_be_bytes());
        }
        hash.update(self.approval.issued_at.to_be_bytes());
        hash.update(self.approval.expires_at.to_be_bytes());
        for tags in sets {
            let len = u64::try_from(tags.len()).map_err(|_| Denial::TagLimit)?;
            hash.update(len.to_be_bytes());
            for tag in tags {
                hash.update(tag.tag_id.to_be_bytes());
                hash.update(tag.case_id.to_be_bytes());
                let end = match tag.term {
                    Term::Until(end) => end,
                    Term::Indefinite => 0,
                };
                hash.update(end.to_be_bytes());
            }
        }
        Ok(CtOutput::new(hash.finalize()))
    }

    fn verify(
        &self,
        policy: Policy,
        action: Action,
        sets: [&[Tag]; 3],
        now: i64,
    ) -> Result<(), Denial> {
        let a = self.approval;
        if a.issued_at < 0
            || !(a.issued_at..a.expires_at).contains(&now)
            || a.expires_at > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidApproval);
        }
        let expected = self.pin(policy, action, sets)?;
        let zero = CtOutput::<Sha256>::new([0; 32].into());
        let first = CtOutput::new(a.writer_pin.0.into());
        let second = CtOutput::new(a.second_pin.0.into());
        if (first == zero) | (second == zero) | (first != expected) | (second != expected) {
            return Err(Denial::InvalidApproval);
        }
        Ok(())
    }
}

pub struct ComplianceArchiveLegalTagGuard {
    binding: Binding,
    ceiling: usize,
    terminal: Option<Denial>,
    last_now: i64,
    min_revision: u64,
    held_floor: Vec<Tag>,
    current_floor: Vec<Tag>,
}

impl ComplianceArchiveLegalTagGuard {
    /// Start with an independently verified tenant ceiling. The first live
    /// snapshot must include the full durable history of active holds.
    pub fn new(binding: Binding, limits: Limits) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.tenant_id != limits.tenant_id
            || binding.archive_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::BindingMismatch);
        }
        if !(1..=MAX_HOLDS).contains(&limits.max_tags) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            ceiling: limits.max_tags,
            terminal: None,
            last_now: 0,
            min_revision: 1,
            held_floor: Vec::new(),
            current_floor: Vec::new(),
        })
    }

    /// Clockless observation of terminal evidence only. Success grants no access.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold == Some(true), Denial::LegalHold),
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

    /// Resolve both custodians afresh from their own authenticated sessions.
    /// The clock is a trusted UTC second sampled under the archive lock.
    pub fn evaluate(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        writer: Custodian<'_>,
        quorum: Option<Quorum<'_>>,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.check(live, request, now, |tenant| {
            let writer = writer.authorize(tenant)?;
            quorum
                .map(|q| {
                    Ok(Votes {
                        writer,
                        second: q.second.authorize(tenant)?,
                        approval: q.approval,
                    })
                })
                .transpose()
        })
    }

    fn check(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<Option<Votes>, Denial>,
    ) -> Result<Decision, Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        let votes = authorize(self.binding.tenant_id)?;
        if votes.as_ref().is_some_and(|v| v.writer.0 == v.second.0) {
            return Err(Denial::Forbidden);
        }
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        if live.legal_hold.is_none() || live.immutable.is_none() || live.locked.is_none() {
            return Err(Denial::IncompleteEvidence);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.binding
            || !(1..=self.ceiling).contains(&policy.max_tags)
            || policy.revision == 0
        {
            return Err(Denial::InvalidPolicy);
        }
        let next = policy
            .revision
            .checked_add(1)
            .ok_or(Denial::InvalidPolicy)?;
        if policy.revision < self.min_revision {
            return Err(Denial::StaleRevision);
        }
        let cap = policy.max_tags;
        let current = inventory(live.current.ok_or(Denial::IncompleteEvidence)?, cap)?;
        let parent = inventory(live.parent.ok_or(Denial::IncompleteEvidence)?, cap)?;
        if !covers(&current, &self.current_floor, now) {
            return Err(Denial::StaleRevision);
        }

        // Retain stronger verified evidence even on a denied proposal. Advance
        // time with expiry reclamation so rollback cannot revive a spent vote.
        self.inherit(&parent, now)?;
        self.current_floor = current;
        self.min_revision = policy.revision;
        self.last_now = now;

        if self.held_floor.len() > cap {
            return Err(Denial::TagLimit);
        }
        if request.revision != policy.revision {
            return Err(Denial::StaleRevision);
        }
        let proposed = inventory(request.proposed, cap)?;
        if !covers(&proposed, &self.held_floor, now) {
            return Err(Denial::InheritanceRequired);
        }
        let release = !covers(&proposed, &self.current_floor, now);
        if release && !matches!(request.action, Action::Edit) {
            return Err(Denial::InheritanceRequired);
        }
        if let Some(votes) = votes {
            votes.verify(
                policy,
                request.action,
                [&self.current_floor, &parent, &proposed],
                now,
            )?;
        } else if release {
            return Err(Denial::QuorumRequired);
        }

        // Each successful write consumes exactly this archive revision. No
        // shared replay cache, eviction of other bindings or unbounded log.
        self.current_floor = proposed;
        self.min_revision = next;
        Ok(if release {
            Decision::ReleaseApproved
        } else {
            Decision::Preserved
        })
    }

    fn inherit(&mut self, parent: &[Tag], now: i64) -> Result<(), Denial> {
        // Combine at most two bounded inventories. Keep the strongest active
        // term per (tag, case), even after the source is moved away.
        let count = self
            .held_floor
            .len()
            .checked_add(parent.len())
            .ok_or(Denial::Capacity)?;
        let mut floor = Vec::new();
        floor.try_reserve(count).map_err(|_| Denial::Capacity)?;
        floor.extend(
            self.held_floor
                .iter()
                .chain(parent)
                .filter(|t| t.active(now))
                .copied(),
        );
        floor.sort_unstable_by_key(|t| (t.key(), std::cmp::Reverse(t.term)));
        floor.dedup_by_key(|t| t.key());
        // Keep one more than the ceiling, longest terms first. Until that
        // extra hold expires every proposal is blocked, and by then all
        // omitted terms have expired too.
        if floor.len() > self.ceiling + 1 {
            floor.sort_unstable_by_key(|t| std::cmp::Reverse(t.term));
            floor.truncate(self.ceiling + 1);
        }
        self.held_floor = floor;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;

    type Guard = ComplianceArchiveLegalTagGuard;
    const BINDING: Binding = Binding {
        tenant_id: 7,
        archive_id: 11,
        generation: Generation(3),
    };
    const LIMITS: Limits = Limits {
        tenant_id: 7,
        max_tags: 2,
    };
    const POLICY: Policy = Policy {
        binding: BINDING,
        revision: 1,
        max_tags: 2,
    };
    const HOLD: Tag = Tag {
        tag_id: 19,
        case_id: 23,
        term: Term::Until(100),
    };
    const OTHER: Tag = Tag {
        tag_id: 29,
        case_id: 31,
        term: Term::Indefinite,
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        legal_hold: Some(false),
        immutable: Some(false),
        locked: Some(false),
        state: State::Active,
        policy: Some(POLICY),
        current: Some(&[HOLD]),
        parent: Some(&[]),
    };
    const DETACH: Request<'static> = Request {
        binding: BINDING,
        revision: 1,
        action: Action::Edit,
        proposed: &[],
    };

    fn guard() -> Guard {
        Guard::new(BINDING, LIMITS).unwrap()
    }

    fn session(id: i64, generation: u64) -> Session {
        (ActorId::new(id).unwrap(), Generation(generation))
    }

    fn votes() -> Votes {
        // Independent SHA-256 vector for LIVE -> DETACH.
        let pin =
            Digest::from_hex("e5e195c36aecafa8eb36e04f0acf26a809fea8a1ec7484b20a8c0c4a8fa0418d")
                .unwrap();
        Votes {
            writer: session(13, 4),
            second: session(17, 5),
            approval: Approval {
                issued_at: 10,
                expires_at: 50,
                writer_pin: pin,
                second_pin: pin,
            },
        }
    }

    fn single(_: i64) -> Result<Option<Votes>, Denial> {
        Ok(None)
    }

    fn dual(_: i64) -> Result<Option<Votes>, Denial> {
        Ok(Some(votes()))
    }

    #[test]
    fn bindings_precede_observation_and_never_probe_or_set_foreign_latches() {
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                archive_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let held = Live {
                legal_hold: Some(true),
                ..LIVE
            };
            let foreign = Request { binding, ..DETACH };
            assert_eq!(g.check(held, foreign, -1, single), Err(BindingMismatch));
            assert_eq!(g.observe(Live { binding, ..held }), Err(BindingMismatch));
            assert_eq!(g.observe(LIVE), Ok(()));
            let q = Live {
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(g.check(q, foreign, 1, single), Err(BindingMismatch));
            assert_eq!(g.observe(held), Err(LegalHold));
            assert_eq!(g.check(LIVE, foreign, 1, single), Err(BindingMismatch));
            assert_eq!(
                g.check(Live { binding, ..LIVE }, DETACH, 1, single),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(Live { binding, ..LIVE }), Err(BindingMismatch));
        }
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                archive_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(Guard::new(binding, LIMITS).err(), Some(BindingMismatch));
        }
    }

    #[test]
    fn terminal_priority_survives_clear_reads_missing_grants_and_partial_evidence() {
        let mut g = guard();
        let partial = Live {
            policy: None,
            current: None,
            immutable: None,
            ..LIVE
        };
        for (live, denial) in [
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
                    legal_hold: Some(true),
                    immutable: Some(true),
                    state: State::Revoked,
                    ..partial
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.check(live, DETACH, i64::MAX, |_| Err(Forbidden)),
                Err(denial)
            );
            assert_eq!(g.observe(LIVE), Err(denial));
            assert_eq!(g.check(LIVE, DETACH, 10, dual), Err(denial));
        }
        assert_eq!(guard().observe(LIVE), Ok(()));
    }

    #[test]
    fn authorization_precedes_all_nonterminal_evidence() {
        let mut g = guard();
        let q = Live {
            state: State::Quarantined,
            ..LIVE
        };
        let same_person = || {
            Ok(Some(Votes {
                second: session(13, 5),
                ..votes()
            }))
        };
        for live in [
            q,
            LIVE,
            Live {
                policy: None,
                ..LIVE
            },
            Live {
                locked: None,
                ..LIVE
            },
            Live {
                parent: Some(&[OTHER]),
                current: Some(&[HOLD, HOLD, HOLD]),
                ..LIVE
            },
        ] {
            assert_eq!(
                g.check(live, DETACH, -1, |_| Err(Forbidden)),
                Err(Forbidden)
            );
            assert_eq!(g.check(live, DETACH, 10, |_| same_person()), Err(Forbidden));
        }
        assert_eq!(g.observe(q), Ok(()));
        assert_eq!(g.check(q, DETACH, 10, single), Err(Quarantined));
        assert_eq!(g.last_now, 0);
        assert!(g.held_floor.is_empty() && g.current_floor.is_empty());
        assert_eq!(g.check(LIVE, DETACH, 0, single), Err(QuorumRequired));
    }

    #[test]
    fn invalid_clocks_policies_and_inventories_cannot_raise_floors() {
        let mut g = guard();
        let stronger = Live {
            parent: Some(&[OTHER]),
            ..LIVE
        };
        for max_tags in [0, MAX_HOLDS + 1, usize::MAX] {
            assert_eq!(
                Guard::new(BINDING, Limits { max_tags, ..LIMITS }).err(),
                Some(InvalidPolicy)
            );
        }
        for policy in [
            None,
            Some(Policy {
                max_tags: 0,
                ..POLICY
            }),
            Some(Policy {
                max_tags: 3,
                ..POLICY
            }),
            Some(Policy {
                revision: 0,
                ..POLICY
            }),
            Some(Policy {
                revision: u64::MAX,
                ..POLICY
            }),
            Some(Policy {
                binding: Binding {
                    archive_id: 12,
                    ..BINDING
                },
                ..POLICY
            }),
        ] {
            assert_eq!(
                g.check(Live { policy, ..stronger }, DETACH, 40, single),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(g.check(stronger, DETACH, now, single), Err(InvalidTime));
        }
        for live in [
            Live {
                current: None,
                ..stronger
            },
            Live {
                parent: None,
                ..stronger
            },
            Live {
                legal_hold: None,
                ..stronger
            },
            Live {
                immutable: None,
                ..stronger
            },
            Live {
                locked: None,
                ..stronger
            },
        ] {
            assert_eq!(g.check(live, DETACH, 40, single), Err(IncompleteEvidence));
        }
        for tag in [
            Tag { tag_id: 0, ..HOLD },
            Tag {
                case_id: -1,
                ..HOLD
            },
            Tag {
                term: Term::Until(0),
                ..HOLD
            },
            Tag {
                term: Term::Until(i64::MAX),
                ..HOLD
            },
            HOLD,
        ] {
            let tags = [HOLD, tag];
            assert_eq!(
                g.check(
                    Live {
                        current: Some(&tags),
                        ..stronger
                    },
                    DETACH,
                    40,
                    single
                ),
                Err(InvalidInventory)
            );
            assert_eq!(
                g.check(
                    Live {
                        parent: Some(&tags),
                        ..LIVE
                    },
                    DETACH,
                    40,
                    single
                ),
                Err(InvalidInventory)
            );
        }
        assert_eq!((g.last_now, g.min_revision), (0, 1));
        assert!(g.held_floor.is_empty() && g.current_floor.is_empty());
        assert_eq!(
            g.check(LIVE, DETACH, 10, dual),
            Ok(Decision::ReleaseApproved)
        );
    }

    #[test]
    fn moves_and_archives_preserve_each_case_and_the_strongest_parent_term() {
        let longer = Tag {
            term: Term::Until(150),
            ..HOLD
        };
        let replacement = Tag {
            case_id: 24,
            ..longer
        };
        for action in [Action::Move, Action::Archive] {
            let mut g = guard();
            let source = [OTHER, longer];
            let live = Live {
                parent: Some(&source),
                ..LIVE
            };
            let request = Request { action, ..DETACH };
            assert_eq!(g.check(live, request, 10, dual), Err(InheritanceRequired));
            for proposed in [
                [HOLD, OTHER],
                [replacement, OTHER],
                [
                    longer,
                    Tag {
                        term: Term::Until(MAX_UNIX_SECONDS),
                        ..OTHER
                    },
                ],
            ] {
                // A stale source read cannot make an inherited obligation disappear.
                let stale = Live {
                    parent: Some(&[HOLD]),
                    ..LIVE
                };
                assert_eq!(
                    g.check(
                        stale,
                        Request {
                            proposed: &proposed,
                            ..request
                        },
                        10,
                        single
                    ),
                    Err(InheritanceRequired)
                );
            }
            assert_eq!(g.check(LIVE, DETACH, 11, dual), Err(InheritanceRequired));
            assert_eq!(
                g.check(
                    LIVE,
                    Request {
                        proposed: &source,
                        ..request
                    },
                    11,
                    single
                ),
                Ok(Decision::Preserved)
            );
            let next = Live {
                policy: Some(Policy {
                    revision: 2,
                    ..POLICY
                }),
                ..LIVE
            };
            assert_eq!(
                g.check(
                    next,
                    Request {
                        revision: 2,
                        ..DETACH
                    },
                    11,
                    dual
                ),
                Err(StaleRevision)
            );
        }
    }

    #[test]
    fn cap_is_inclusive_and_expiry_reclaims_only_its_own_key() {
        let mut g = guard();
        let live = Live {
            parent: Some(&[HOLD, OTHER]),
            ..LIVE
        };
        let third = Tag {
            tag_id: 41,
            ..OTHER
        };
        let one = [third];
        let next = Live {
            parent: Some(&one),
            ..LIVE
        };
        let too_many = [HOLD, OTHER, third];
        assert_eq!(
            g.check(
                live,
                Request {
                    proposed: &too_many,
                    ..DETACH
                },
                1,
                single
            ),
            Err(TagLimit)
        );
        let incoming = [
            Tag {
                tag_id: 37,
                term: Term::Until(99),
                ..HOLD
            },
            third,
        ];
        let overflow = Live {
            parent: Some(&incoming),
            ..LIVE
        };
        assert_eq!(g.check(overflow, DETACH, 98, single), Err(TagLimit));
        assert_eq!(g.held_floor.len(), LIMITS.max_tags + 1);
        assert_eq!(g.check(LIVE, DETACH, 99, single), Err(TagLimit));
        assert_eq!(g.check(next, DETACH, 99, single), Err(TagLimit));
        assert_eq!(g.check(LIVE, DETACH, 98, single), Err(InvalidTime));
        assert_eq!(
            g.check(
                LIVE,
                Request {
                    proposed: &[OTHER],
                    ..DETACH
                },
                100,
                single
            ),
            Err(InheritanceRequired)
        );
        assert_eq!(g.check(next, DETACH, 100, single), Err(InheritanceRequired));
        assert_eq!(g.check(next, DETACH, 99, single), Err(InvalidTime));
        let exact = [OTHER, third];
        assert_eq!(
            g.check(
                next,
                Request {
                    proposed: &exact,
                    ..DETACH
                },
                100,
                single
            ),
            Ok(Decision::Preserved)
        );
        assert_eq!(g.held_floor.len(), 2);
        for live in [
            Live {
                current: Some(&too_many),
                ..LIVE
            },
            Live {
                parent: Some(&too_many),
                ..LIVE
            },
        ] {
            assert_eq!(guard().check(live, DETACH, 100, single), Err(TagLimit));
        }
    }

    #[test]
    fn only_dual_custody_can_reduce_an_active_local_hold() {
        let shorter = [Tag {
            term: Term::Until(80),
            ..HOLD
        }];
        let request = Request {
            proposed: &shorter,
            ..DETACH
        };
        for change in [DETACH, request] {
            let mut g = guard();
            assert_eq!(g.check(LIVE, change, 10, single), Err(QuorumRequired));
            let missing = Live {
                current: Some(&[]),
                ..LIVE
            };
            assert_eq!(g.check(missing, change, 10, single), Err(StaleRevision));
            for action in [Action::Move, Action::Archive] {
                assert_eq!(
                    g.check(LIVE, Request { action, ..change }, 10, dual),
                    Err(InheritanceRequired)
                );
            }
        }
        let mut g = guard();
        assert_eq!(g.check(LIVE, request, 10, dual), Err(InvalidApproval));
        let mut approved = votes();
        let pin = Digest(
            approved
                .pin(POLICY, Action::Edit, [&[HOLD], &[], &shorter])
                .unwrap()
                .into_bytes()
                .into(),
        );
        approved.approval.writer_pin = pin;
        approved.approval.second_pin = pin;
        assert_eq!(
            g.check(LIVE, request, 10, |_| Ok(Some(approved))),
            Ok(Decision::ReleaseApproved)
        );
        let next = Live {
            current: Some(&shorter),
            policy: Some(Policy {
                revision: 2,
                ..POLICY
            }),
            ..LIVE
        };
        let request = Request {
            revision: 2,
            ..DETACH
        };
        assert_eq!(g.check(next, request, 79, single), Err(QuorumRequired));
        assert_eq!(g.check(next, request, 80, single), Ok(Decision::Preserved));
        let indefinite = Live {
            current: Some(&[OTHER]),
            ..LIVE
        };
        assert_eq!(
            guard().check(indefinite, DETACH, MAX_UNIX_SECONDS, single),
            Err(QuorumRequired)
        );
    }

    #[test]
    fn approved_release_consumes_one_revision_without_leaking_identifiers() {
        let mut g = guard();
        assert_eq!(
            format!("{:?}", g.check(LIVE, DETACH, 10, single)),
            "Err(QuorumRequired)"
        );
        assert_eq!(
            format!("{:?}", g.check(LIVE, DETACH, 10, dual)),
            "Ok(ReleaseApproved)"
        );
        assert_eq!(g.check(LIVE, DETACH, 10, dual), Err(StaleRevision));
        let next = Live {
            policy: Some(Policy {
                revision: 2,
                ..POLICY
            }),
            ..LIVE
        };
        assert_eq!(
            g.check(
                next,
                Request {
                    revision: 2,
                    ..DETACH
                },
                10,
                dual
            ),
            Err(InvalidApproval)
        );
        assert_eq!(
            guard().check(LIVE, DETACH, 49, dual),
            Ok(Decision::ReleaseApproved)
        );
    }

    #[test]
    fn another_archive_cannot_reuse_votes_or_advance_this_archives_clock() {
        let binding = Binding {
            archive_id: 12,
            ..BINDING
        };
        let mut other = Guard::new(binding, LIMITS).unwrap();
        let live = Live {
            binding,
            policy: Some(Policy { binding, ..POLICY }),
            ..LIVE
        };
        let request = Request { binding, ..DETACH };
        let mut g = guard();
        assert_eq!(other.check(live, request, 40, dual), Err(InvalidApproval));
        assert_eq!(
            other.check(live, request, 100, single),
            Ok(Decision::Preserved)
        );
        assert_eq!(
            g.check(LIVE, DETACH, 10, dual),
            Ok(Decision::ReleaseApproved)
        );
    }

    #[test]
    fn both_pins_cover_the_complete_snapshot_action_sessions_and_window() {
        for now in [9, 50, 51] {
            assert_eq!(guard().check(LIVE, DETACH, now, dual), Err(InvalidApproval));
        }
        for pin in [Digest([0; 32]), Digest([1; 32])] {
            for first in [true, false] {
                let mut v = votes();
                if first {
                    v.approval.writer_pin = pin
                } else {
                    v.approval.second_pin = pin
                }
                assert_eq!(
                    guard().check(LIVE, DETACH, 11, |_| Ok(Some(v))),
                    Err(InvalidApproval)
                );
            }
        }
        for v in [
            Votes {
                writer: session(13, 6),
                ..votes()
            },
            Votes {
                second: session(18, 5),
                ..votes()
            },
            Votes {
                approval: Approval {
                    expires_at: 51,
                    ..votes().approval
                },
                ..votes()
            },
        ] {
            assert_eq!(
                guard().check(LIVE, DETACH, 11, |_| Ok(Some(v))),
                Err(InvalidApproval)
            );
        }
        let expired = [Tag {
            term: Term::Until(10),
            ..HOLD
        }];
        for live in [
            Live {
                current: Some(&[OTHER]),
                ..LIVE
            },
            Live {
                parent: Some(&expired),
                ..LIVE
            },
            Live {
                policy: Some(Policy {
                    max_tags: 1,
                    ..POLICY
                }),
                ..LIVE
            },
        ] {
            assert_eq!(guard().check(live, DETACH, 11, dual), Err(InvalidApproval));
        }
        for action in [Action::Archive, Action::Move] {
            assert_eq!(
                votes().verify(POLICY, action, [&[HOLD], &[], &[]], 11),
                Err(InvalidApproval)
            );
        }
    }

    #[test]
    fn permissions_match_the_exact_security_column() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let keys: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|s| s == "security"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(keys, SECURITY.iter().copied().collect());
        assert_eq!(keys.len(), SECURITY.len());
    }

    #[test]
    fn require_same_direct_session_one_tenant_role_and_enforced_security_class() {
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from([WRITE.to_owned()]);
        let valid = || Authority {
            user: session(13, 4),
            admin: session(13, 4),
            direct: true,
            domain: Some(7),
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &permissions,
        };
        let all = SECURITY.iter().map(|s| s.to_string()).collect();
        assert_eq!(valid().require_direct_user(7), Ok(session(13, 4)));
        assert_eq!(
            Authority {
                permissions: &all,
                ..valid()
            }
            .require_direct_user(7),
            Ok(session(13, 4))
        );
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let wrong = BTreeSet::from(["system".into()]);
        for invalid in [
            Authority {
                direct: false,
                ..valid()
            },
            Authority {
                admin: session(14, 4),
                ..valid()
            },
            Authority {
                admin: session(13, 3),
                ..valid()
            },
            Authority {
                user: session(13, 0),
                admin: session(13, 0),
                ..valid()
            },
            Authority {
                domain: None,
                ..valid()
            },
            Authority {
                domain: Some(8),
                ..valid()
            },
            Authority {
                admin_scope: None,
                ..valid()
            },
            Authority {
                admin_scope: Some(8),
                ..valid()
            },
            Authority {
                roles: 0,
                ..valid()
            },
            Authority {
                roles: 2,
                ..valid()
            },
            Authority {
                unconfined: false,
                ..valid()
            },
            Authority {
                global: true,
                ..valid()
            },
            Authority {
                classes: None,
                ..valid()
            },
            Authority {
                classes: Some(&mixed),
                ..valid()
            },
            Authority {
                classes: Some(&wrong),
                ..valid()
            },
        ] {
            assert_eq!(invalid.require_direct_user(7), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "audit.export",
            "domains.write",
            "compliance.write.more",
        ] {
            let mixed = BTreeSet::from([WRITE.to_owned(), extra.to_owned()]);
            assert_eq!(
                Authority {
                    permissions: &mixed,
                    ..valid()
                }
                .require_direct_user(7),
                Err(Forbidden)
            );
        }
        let read = BTreeSet::from(["compliance.read".into()]);
        assert_eq!(
            Authority {
                permissions: &read,
                ..valid()
            }
            .require_direct_user(7),
            Err(Forbidden)
        );
    }
}
