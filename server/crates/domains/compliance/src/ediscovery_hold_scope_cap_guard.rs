//! One-shot preflight for a case's complete custodian scope. Under the case
//! lock, pin the verified inventory at its authenticated hold audit checkpoint.
//! Every scope change must advance that checkpoint. Commit the exact change,
//! request consumption and audit together. Reconcile uncertain outcomes before
//! creating another guard. Persist fences across refusals and restore them on
//! restart. Only aggregate admissions and fieldless denials are for logging.
#![forbid(unsafe_code)]

pub use crate::custodian_hold_matrix::{Custodian, MAX_ROWS as MAX_CUSTODIANS};
use crate::hold_audit_chain::{Checkpoint, HoldAuditChain, Scope};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashSet};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WRITE: &str = "compliance.write";
const APPROVE: &str = "audit.export";

// Exact projections of admin-identity's private roles::PERM_CLASSES.
// The catalog parity test covers both columns, including shared reads.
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
const AUDIT: &[&str] = &[
    "users.read",
    "compliance.read",
    "audit.read",
    APPROVE,
    "mam.read",
    "exchange.assessment.read",
    "exchange.assessment.attest",
    "exchange.assessment.audit",
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub case_id: i64,
    pub actor_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_custodians: usize,
    /// Absolute UTC Unix seconds. Applies to any removal, including swaps.
    pub release_not_before: i64,
}

impl Policy {
    fn validate(self, tenant: i64, max_count: usize, max_time: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || !(1..=max_count).contains(&self.max_custodians)
            || !(0..=max_time).contains(&self.release_not_before)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Trusted case pre-image. Empty coverage means initial placement.
pub struct Case<'a> {
    pub creator: ActorId,
    pub custodians: &'a [Custodian],
    pub checkpoint: Checkpoint,
    pub held_floor: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    /// Includes a confirmed credential clone or wipe.
    Revoked,
}

/// Trusted observations independent of the proposed change. Legal hold is an
/// additional preservation order. Missing or partial evidence must be None.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub state: State,
    pub replayed: bool,
    pub policy: Option<Policy>,
    /// Current authenticated head under the case lock.
    pub audit: Option<Checkpoint>,
    /// Directory grants covering both the existing and proposed scope.
    pub granted: Option<&'a [Custodian]>,
}

#[derive(Clone, Copy)]
pub enum Change<'a> {
    /// Complete, nonempty replacement. Omitting an existing custodian is a reduction.
    Set(&'a [Custodian]),
    Release,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub request_id: i64,
    /// Pin the history itself, including forks at the same sequence.
    pub audit: Checkpoint,
    pub change: Change<'a>,
}

/// Live principals resolved from one authenticated session.
pub struct Signer<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

/// Independently verified audit signature for this exact request and revision.
pub struct Approval<'a> {
    pub signer: Signer<'a>,
    pub approved: Request<'a>,
    pub approved_at: i64,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Admission {
    pub before: usize,
    pub after: usize,
    pub released: bool,
    pub next_audit_sequence: i64,
    pub held_floor: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Replay,
    Quarantined,
    InvalidTime,
    Forbidden,
    InvalidPolicy,
    AuditMismatch,
    InvalidRequest,
    InvalidCustodians,
    CustodianLimit,
    InvalidApproval,
    TooEarly,
    AllocationFailed,
}

type Session = (ActorId, Generation);

#[derive(Clone, Copy)]
enum Role {
    Security,
    Audit,
}

struct Authority<'a> {
    user: Session,
    admin: Session,
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn require_direct_user(
        &self,
        binding: Binding,
        role: Role,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<ActorId, Denial> {
        let tenant = binding.tenant_id;
        let admin_scope = self.admin_scope;
        let (permission, expected, allowed) = match role {
            Role::Security => (WRITE, "security", SECURITY),
            Role::Audit => (APPROVE, "audit", AUDIT),
        };
        if !self.direct
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || (matches!(role, Role::Security)
                && self.user != (binding.actor_id, binding.generation))
            || admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > allowed.len()
            || !self.permissions.contains(permission)
            || self
                .permissions
                .iter()
                .any(|p| !allowed.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        // Organization-wide only. A different global role cannot broaden
        // an OU-confined grant, even when the domain matches.
        if admin_scope.is_some() || !global_any(&[permission]) {
            return Err(Denial::Forbidden);
        }
        Ok(self.user.0)
    }
}

impl Signer<'_> {
    fn verify(self, binding: Binding, role: Role) -> Result<ActorId, Denial> {
        let Self { user, admin } = self;
        Authority {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
        .require_direct_user(binding, role, |wanted| admin.global_any(wanted))
    }
}

fn ids(tenant: i64, rows: &[Custodian]) -> Result<HashSet<i64>, Denial> {
    if rows.len() > MAX_CUSTODIANS {
        return Err(Denial::CustodianLimit);
    }
    let mut result = HashSet::new();
    result
        .try_reserve(rows.len())
        .map_err(|_| Denial::AllocationFailed)?;
    for row in rows {
        if row.tenant_id != tenant || row.custodian_id <= 0 || !result.insert(row.custodian_id) {
            return Err(Denial::InvalidCustodians);
        }
    }
    Ok(result)
}

struct Vote<'a> {
    actor: ActorId,
    approved: Request<'a>,
    approved_at: i64,
}

// HoldAuditChain::resume rejects zero digests on the pinned head.
fn same_checkpoint(a: Checkpoint, b: Checkpoint) -> bool {
    a.scope == b.scope
        && a.sequence == b.sequence
        && a.occurred_at_unix_seconds == b.occurred_at_unix_seconds
        && CtOutput::<Sha256>::new(a.digest.0.into()) == CtOutput::new(b.digest.0.into())
}

impl Request<'_> {
    // Compare only after the requested scope has passed the length bound.
    fn matches(self, approved: Request<'_>) -> bool {
        self.binding == approved.binding
            && self.request_id == approved.request_id
            && same_checkpoint(self.audit, approved.audit)
            && match (self.change, approved.change) {
                (Change::Release, Change::Release) => true,
                (Change::Set(a), Change::Set(b)) => {
                    a.len() == b.len()
                        && a.iter().zip(b).all(|(x, y)| {
                            x.tenant_id == y.tenant_id && x.custodian_id == y.custodian_id
                        })
                }
                _ => false,
            }
    }
}

pub struct HoldScopeCapGuard {
    binding: Binding,
    ceiling: Policy,
    creator: ActorId,
    original: HashSet<i64>,
    checkpoint: Checkpoint,
    terminal: Option<Denial>,
    held_floor: i64,
    last_now: i64,
}

impl HoldScopeCapGuard {
    /// Pin the tenant ceiling independently of the live policy. A lower cap
    /// never truncates the pre-image used to detect removals.
    pub fn new(binding: Binding, ceiling: Policy, case: Case<'_>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.case_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        ceiling.validate(binding.tenant_id, MAX_CUSTODIANS, MAX_UNIX_SECONDS)?;
        if !(0..=ceiling.release_not_before).contains(&case.held_floor) {
            return Err(Denial::InvalidPolicy);
        }
        let scope = Scope {
            tenant_id: binding.tenant_id,
            case_id: binding.case_id,
        };
        HoldAuditChain::resume(scope, case.checkpoint).map_err(|_| Denial::AuditMismatch)?;
        if case.checkpoint.sequence == 0 && !case.custodians.is_empty() {
            return Err(Denial::AuditMismatch);
        }
        Ok(Self {
            binding,
            ceiling,
            creator: case.creator,
            original: ids(binding.tenant_id, case.custodians)?,
            checkpoint: case.checkpoint,
            terminal: None,
            held_floor: case.held_floor,
            last_now: case.checkpoint.occurred_at_unix_seconds,
        })
    }

    /// Clockless, including on refused writes. A stronger reason supersedes
    /// a weaker one. Clear snapshots and quarantine cannot reset a fence.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.state == State::Revoked, Denial::Revoked),
            (live.replayed, Denial::Replay),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// The Security writer signs at now (UTC Unix seconds). For a reduction
    /// neither that writer nor the independent Audit signer may be the creator.
    pub fn evaluate(
        &mut self,
        writer: Signer<'_>,
        live: Live<'_>,
        request: Request<'_>,
        approval: Option<Approval<'_>>,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.check(live, request, now, |binding| {
            writer.verify(binding, Role::Security)?;
            approval
                .map(|a| {
                    Ok(Vote {
                        actor: a.signer.verify(binding, Role::Audit)?,
                        approved: a.approved,
                        approved_at: a.approved_at,
                    })
                })
                .transpose()
        })
    }

    fn check<'a>(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<Option<Vote<'a>>, Denial>,
    ) -> Result<Admission, Denial> {
        // Stale proposals cannot hide independently observed evidence or
        // learn the denial reason for another binding.
        let matches = request.binding == self.binding;
        let observed = self.observe(live);
        if !matches {
            return Err(Denial::BindingMismatch);
        }
        observed?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let next_audit_sequence = self
            .checkpoint
            .sequence
            .checked_add(1)
            .ok_or(Denial::AuditMismatch)?;
        let vote = authorize(self.binding)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(
            self.binding.tenant_id,
            self.ceiling.max_custodians,
            self.ceiling.release_not_before,
        )?;
        if policy.release_not_before < self.held_floor {
            return Err(Denial::InvalidPolicy);
        }
        let head = live.audit.ok_or(Denial::AuditMismatch)?;
        if !same_checkpoint(self.checkpoint, head) || !same_checkpoint(head, request.audit) {
            return Err(Denial::AuditMismatch);
        }
        if request.request_id <= 0 {
            return Err(Denial::InvalidRequest);
        }
        let rows = match request.change {
            Change::Set([]) => return Err(Denial::InvalidRequest),
            Change::Set(rows) => rows,
            Change::Release if self.original.is_empty() => return Err(Denial::InvalidRequest),
            Change::Release => &[],
        };
        if rows.len() > policy.max_custodians {
            return Err(Denial::CustodianLimit);
        }
        let writer = self.binding.actor_id;
        if self.original.is_empty() && writer != self.creator {
            return Err(Denial::Forbidden);
        }
        if let Some(v) = &vote {
            if writer == self.creator
                || v.actor == writer
                || v.actor == self.creator
                || !(self.checkpoint.occurred_at_unix_seconds..=now).contains(&v.approved_at)
                || !request.matches(v.approved)
            {
                return Err(Denial::InvalidApproval);
            }
        }
        let granted = live.granted.ok_or(Denial::Forbidden)?;
        if rows.len() > granted.len() || self.original.len() > granted.len() {
            return Err(Denial::Forbidden);
        }
        let allowed = ids(self.binding.tenant_id, granted)?;
        let next = ids(self.binding.tenant_id, rows)?;
        if !self.original.is_subset(&allowed) || !next.is_subset(&allowed) {
            return Err(Denial::Forbidden);
        }
        if next == self.original {
            return Err(Denial::InvalidRequest);
        }
        let removes = !self.original.is_subset(&next);
        if removes != vote.is_some() {
            return Err(Denial::InvalidApproval);
        }
        // A verified stronger deadline survives an early release attempt.
        self.held_floor = policy.release_not_before;
        self.last_now = now;
        if removes && now < self.held_floor {
            return Err(Denial::TooEarly);
        }
        self.terminal = Some(Denial::Replay);
        Ok(Admission {
            before: self.original.len(),
            after: next.len(),
            released: matches!(request.change, Change::Release),
            next_audit_sequence,
            held_floor: self.held_floor,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;
    use setjoin_contracts::ids::Digest;

    const A: Custodian = Custodian {
        tenant_id: 7,
        custodian_id: 101,
    };
    const B: Custodian = Custodian {
        custodian_id: 102,
        ..A
    };
    const C: Custodian = Custodian {
        custodian_id: 103,
        ..A
    };
    const FOREIGN: Custodian = Custodian { tenant_id: 8, ..C };
    const ADD: Change<'static> = Change::Set(&[A, B, C]);
    const SWAP: Change<'static> = Change::Set(&[A, C]);
    const SHRINK: Change<'static> = Change::Set(&[B]);
    const HEAD: Checkpoint = Checkpoint {
        scope: Scope {
            tenant_id: 7,
            case_id: 19,
        },
        sequence: 8,
        occurred_at_unix_seconds: 5,
        digest: Digest([1; 32]),
    };
    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_custodians: 3,
        release_not_before: 10,
    };
    const CEILING: Policy = Policy {
        release_not_before: 100,
        ..POLICY
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            case_id: 19,
            actor_id: actor(2),
            generation: Generation(3),
        }
    }

    fn case() -> Case<'static> {
        Case {
            creator: actor(1),
            custodians: &[A, B],
            checkpoint: HEAD,
            held_floor: 6,
        }
    }

    fn guard() -> HoldScopeCapGuard {
        HoldScopeCapGuard::new(binding(), CEILING, case()).unwrap()
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            legal_hold: false,
            immutable: false,
            locked: false,
            state: State::Active,
            replayed: false,
            policy: Some(POLICY),
            granted: Some(&[A, B, C]),
            audit: Some(HEAD),
        }
    }

    fn request(change: Change<'_>) -> Request<'_> {
        Request {
            binding: binding(),
            request_id: 31,
            audit: HEAD,
            change,
        }
    }

    fn vote(approved: Request<'_>) -> Vote<'_> {
        Vote {
            actor: actor(3),
            approved,
            approved_at: 7,
        }
    }

    fn run(
        g: &mut HoldScopeCapGuard,
        l: Live<'_>,
        change: Change<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        g.check(l, request(change), now, |_| Ok(None))
    }

    fn reduce(
        g: &mut HoldScopeCapGuard,
        l: Live<'_>,
        change: Change<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        let req = request(change);
        g.check(l, req, now, |_| Ok(Some(vote(req))))
    }

    #[test]
    fn both_roles_match_the_canonical_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        for (class, allowed) in [("security", SECURITY), ("audit", AUDIT)] {
            let expected: BTreeSet<_> = table
                .lines()
                .filter_map(|line| line.split_once(", &["))
                .filter(|(_, classes)| classes.split('"').any(|name| name == class))
                .map(|(key, _)| key.split('"').nth(1).unwrap())
                .collect();
            assert_eq!(expected, allowed.iter().copied().collect());
        }
    }

    #[test]
    fn requires_direct_bound_sessions_and_the_exact_global_grant_on_each_signer() {
        let session = (actor(2), Generation(3));
        for (role, class, permission, other) in [
            (Role::Security, "security", WRITE, APPROVE),
            (Role::Audit, "audit", APPROVE, WRITE),
        ] {
            let classes = BTreeSet::from([class.to_owned()]);
            let permissions = BTreeSet::from([permission.to_owned(), "users.read".into()]);
            let auth = Authority {
                user: session,
                admin: session,
                domain: Some(7),
                direct: true,
                admin_scope: None,
                roles: 2,
                unconfined: true,
                classes: Some(&classes),
                permissions: &permissions,
            };
            let check = |a: &Authority<'_>| {
                a.require_direct_user(binding(), role, |keys| keys == [permission])
            };
            assert_eq!(check(&auth), Ok(session.0));
            assert_eq!(
                auth.require_direct_user(binding(), role, |keys| keys == ["users.read"]),
                Err(Forbidden)
            );
            let zero = (session.0, Generation(0));
            for invalid in [
                Authority {
                    direct: false,
                    ..auth
                },
                Authority {
                    user: zero,
                    admin: zero,
                    ..auth
                },
                Authority {
                    admin: (actor(4), session.1),
                    ..auth
                },
                Authority {
                    admin: (session.0, Generation(4)),
                    ..auth
                },
                Authority {
                    domain: None,
                    ..auth
                },
                Authority {
                    domain: Some(8),
                    ..auth
                },
                Authority {
                    admin_scope: Some(7),
                    ..auth
                },
                Authority {
                    admin_scope: Some(8),
                    ..auth
                },
                Authority { roles: 0, ..auth },
                Authority {
                    unconfined: false,
                    ..auth
                },
                Authority {
                    classes: None,
                    ..auth
                },
            ] {
                assert_eq!(check(&invalid), Err(Forbidden));
            }
            for invalid in [
                BTreeSet::new(),
                BTreeSet::from(["audit".into(), "security".into()]),
                BTreeSet::from([format!("{class}.extra")]),
                BTreeSet::from(["system".into()]),
            ] {
                assert_eq!(
                    check(&Authority {
                        classes: Some(&invalid),
                        ..auth
                    }),
                    Err(Forbidden)
                );
            }
            for extra in [
                "users.impersonate",
                "users.create",
                "audit.read.extra",
                "compliance.write.extra",
                other,
                "*",
            ] {
                let invalid = BTreeSet::from([permission.to_owned(), extra.to_owned()]);
                assert_eq!(
                    check(&Authority {
                        permissions: &invalid,
                        ..auth
                    }),
                    Err(Forbidden)
                );
            }
            let shared = BTreeSet::from(["users.read".into()]);
            assert_eq!(
                check(&Authority {
                    permissions: &shared,
                    ..auth
                }),
                Err(Forbidden)
            );
            if matches!(role, Role::Security) {
                for stale in [(actor(3), session.1), (session.0, Generation(4))] {
                    assert_eq!(
                        check(&Authority {
                            user: stale,
                            admin: stale,
                            ..auth
                        }),
                        Err(Forbidden)
                    );
                }
            }
        }
    }

    #[test]
    fn binding_precedes_existing_fences_and_foreign_evidence_never_latches() {
        for invalid in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                case_id: -1,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert_eq!(
                HoldScopeCapGuard::new(invalid, CEILING, case()).err(),
                Some(BindingMismatch)
            );
        }
        for foreign in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                case_id: 20,
                ..binding()
            },
            Binding {
                actor_id: actor(4),
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
        ] {
            let mut g = guard();
            let evidence = Live {
                binding: foreign,
                legal_hold: true,
                ..live()
            };
            assert_eq!(g.observe(evidence), Err(BindingMismatch));
            assert_eq!(g.observe(live()), Ok(()));
            let stale = Request {
                binding: foreign,
                ..request(ADD)
            };
            let locked = Live {
                locked: true,
                ..live()
            };
            assert_eq!(
                g.check(locked, stale, -1, |_| Err(Forbidden)),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(evidence), Err(BindingMismatch));
            assert_eq!(g.observe(live()), Err(Locked));
        }
    }

    #[test]
    fn terminal_priority_precedes_clock_policy_quarantine_and_authorization() {
        let mut g = guard();
        let replay = Live {
            replayed: true,
            policy: None,
            ..live()
        };
        let revoked = Live {
            state: State::Revoked,
            ..replay
        };
        let locked = Live {
            locked: true,
            ..revoked
        };
        let immutable = Live {
            immutable: true,
            ..locked
        };
        let held = Live {
            legal_hold: true,
            ..immutable
        };
        let quarantine = Live {
            state: State::Quarantined,
            ..live()
        };
        assert_eq!(run(&mut g, quarantine, ADD, 9), Err(Quarantined));
        assert_eq!(g.observe(live()), Ok(()));
        for (snapshot, reason) in [
            (replay, Replay),
            (revoked, Revoked),
            (locked, Locked),
            (immutable, Immutable),
            (held, LegalHold),
        ] {
            assert_eq!(
                g.check(snapshot, request(ADD), -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(live()), Err(reason));
            assert_eq!(run(&mut g, quarantine, ADD, i64::MAX), Err(reason));
            assert_eq!(guard().observe(snapshot), Err(reason));
        }
        assert_eq!(g.observe(revoked), Err(LegalHold));
        assert_eq!((g.held_floor, g.last_now), (6, 5));
    }

    #[test]
    fn invalid_policy_or_time_never_changes_the_deadline_or_clock() {
        let mut g = guard();
        for cap in [0, MAX_CUSTODIANS + 1, usize::MAX] {
            let ceiling = Policy {
                max_custodians: cap,
                ..CEILING
            };
            assert_eq!(
                HoldScopeCapGuard::new(binding(), ceiling, case()).err(),
                Some(InvalidPolicy)
            );
        }
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..POLICY
            }),
            Some(Policy {
                max_custodians: 0,
                ..POLICY
            }),
            Some(Policy {
                max_custodians: 4,
                ..CEILING
            }),
            Some(Policy {
                max_custodians: usize::MAX,
                ..POLICY
            }),
            Some(Policy {
                release_not_before: -1,
                ..POLICY
            }),
            Some(Policy {
                release_not_before: 101,
                ..POLICY
            }),
            Some(Policy {
                release_not_before: i64::MAX,
                ..POLICY
            }),
        ] {
            assert_eq!(
                run(&mut g, Live { policy, ..live() }, ADD, MAX_UNIX_SECONDS),
                Err(InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, 4, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(run(&mut g, live(), ADD, now), Err(InvalidTime));
        }
        assert_eq!(
            g.check(live(), request(ADD), 99, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!((g.held_floor, g.last_now), (6, 5));
        let stronger = Live {
            policy: Some(CEILING),
            ..live()
        };
        assert_eq!(reduce(&mut g, stronger, SHRINK, 20), Err(TooEarly));
        assert_eq!(reduce(&mut g, stronger, SHRINK, 19), Err(InvalidTime));
        assert_eq!(reduce(&mut g, live(), SHRINK, 101), Err(InvalidPolicy));
        assert_eq!((g.held_floor, g.last_now), (100, 20));
        assert!(reduce(&mut g, stronger, SHRINK, 100).is_ok());
    }

    #[test]
    fn audit_must_be_current_complete_and_able_to_advance() {
        let mut g = guard();
        for audit in [
            None,
            Some(Checkpoint {
                scope: Scope {
                    case_id: 20,
                    ..HEAD.scope
                },
                ..HEAD
            }),
            Some(Checkpoint {
                scope: Scope {
                    tenant_id: 8,
                    ..HEAD.scope
                },
                ..HEAD
            }),
            Some(Checkpoint {
                sequence: 7,
                ..HEAD
            }),
            Some(Checkpoint {
                occurred_at_unix_seconds: 6,
                ..HEAD
            }),
            Some(Checkpoint {
                digest: Digest([0; 32]),
                ..HEAD
            }),
            Some(Checkpoint {
                digest: Digest([2; 32]),
                ..HEAD
            }),
        ] {
            assert_eq!(
                run(&mut g, Live { audit, ..live() }, ADD, 99),
                Err(AuditMismatch)
            );
        }
        let bad = Case {
            checkpoint: Checkpoint {
                digest: Digest([0; 32]),
                ..HEAD
            },
            ..case()
        };
        assert_eq!(
            HoldScopeCapGuard::new(binding(), CEILING, bad).err(),
            Some(AuditMismatch)
        );
        assert_eq!(
            g.check(
                live(),
                Request {
                    audit: Checkpoint {
                        sequence: 7,
                        ..HEAD
                    },
                    ..request(ADD)
                },
                99,
                |_| Ok(None)
            ),
            Err(AuditMismatch)
        );
        assert_eq!((g.held_floor, g.last_now), (6, 5));
        let checkpoint = Checkpoint {
            sequence: i64::MAX,
            ..HEAD
        };
        let mut full = HoldScopeCapGuard::new(
            binding(),
            CEILING,
            Case {
                checkpoint,
                ..case()
            },
        )
        .unwrap();
        assert_eq!(
            full.check(
                Live {
                    audit: Some(checkpoint),
                    ..live()
                },
                Request {
                    audit: checkpoint,
                    ..request(ADD)
                },
                10,
                |_| unreachable!()
            ),
            Err(AuditMismatch)
        );
    }

    #[test]
    fn inclusive_case_cap_complete_grants_and_isolated_replay() {
        let mut g = guard();
        let tight = Live {
            policy: Some(Policy {
                max_custodians: 2,
                ..POLICY
            }),
            ..live()
        };
        assert_eq!(run(&mut g, tight, ADD, 10), Err(CustodianLimit));
        for granted in [
            None,
            Some(&[A, B][..]),
            Some(&[
                A,
                B,
                Custodian {
                    custodian_id: 104,
                    ..C
                },
            ]),
        ] {
            assert_eq!(
                run(&mut g, Live { granted, ..live() }, ADD, 10),
                Err(Forbidden)
            );
        }
        assert_eq!(
            reduce(
                &mut g,
                Live {
                    granted: Some(&[A, C]),
                    ..live()
                },
                Change::Release,
                10
            ),
            Err(Forbidden)
        );
        let admission = run(&mut g, live(), ADD, 5).unwrap();
        assert_eq!(
            admission,
            Admission {
                before: 2,
                after: 3,
                released: false,
                next_audit_sequence: 9,
                held_floor: 10
            }
        );
        assert_eq!(format!("{admission:?}"), "Admission { before: 2, after: 3, released: false, next_audit_sequence: 9, held_floor: 10 }");
        assert_eq!(run(&mut g, live(), ADD, -1), Err(Replay));
        let other = Binding {
            case_id: 20,
            ..binding()
        };
        let checkpoint = Checkpoint {
            scope: Scope {
                case_id: 20,
                ..HEAD.scope
            },
            ..HEAD
        };
        let mut second = HoldScopeCapGuard::new(
            other,
            CEILING,
            Case {
                checkpoint,
                ..case()
            },
        )
        .unwrap();
        let snapshot = Live {
            binding: other,
            audit: Some(checkpoint),
            ..live()
        };
        assert_eq!(g.observe(snapshot), Err(BindingMismatch));
        assert!(second
            .check(
                snapshot,
                Request {
                    binding: other,
                    audit: checkpoint,
                    ..request(ADD)
                },
                10,
                |_| Ok(None)
            )
            .is_ok());
    }

    #[test]
    fn rejects_bad_rows_in_every_scope_without_consuming_the_request() {
        let mut g = guard();
        let invalid = Custodian {
            custodian_id: 0,
            ..A
        };
        for rows in [&[A, B, FOREIGN], &[A, B, A], &[A, B, invalid]] {
            assert_eq!(
                HoldScopeCapGuard::new(
                    binding(),
                    CEILING,
                    Case {
                        custodians: rows,
                        ..case()
                    }
                )
                .err(),
                Some(InvalidCustodians)
            );
            assert_eq!(
                run(
                    &mut g,
                    Live {
                        granted: Some(rows),
                        ..live()
                    },
                    ADD,
                    10
                ),
                Err(InvalidCustodians)
            );
            assert_eq!(
                run(&mut g, live(), Change::Set(rows), 10),
                Err(InvalidCustodians)
            );
        }
        let oversized = vec![A; MAX_CUSTODIANS + 1];
        assert_eq!(ids(7, &oversized).err(), Some(CustodianLimit));
        assert_eq!(
            run(&mut g, live(), Change::Set(&oversized), 10),
            Err(CustodianLimit)
        );
        assert_eq!(
            run(&mut g, live(), Change::Set(&[]), 10),
            Err(InvalidRequest)
        );
        assert_eq!(
            run(&mut g, live(), Change::Set(&[B, A]), 10),
            Err(InvalidRequest)
        );
        assert_eq!(
            g.check(
                live(),
                Request {
                    request_id: 0,
                    ..request(ADD)
                },
                10,
                |_| Ok(None)
            ),
            Err(InvalidRequest)
        );
        assert!(run(&mut g, live(), ADD, 10).is_ok());
    }

    #[test]
    fn initial_placement_uses_the_creator_and_allows_unix_epoch() {
        let checkpoint = HoldAuditChain::new(HEAD.scope).unwrap().checkpoint();
        let initial = Case {
            creator: binding().actor_id,
            custodians: &[],
            checkpoint,
            held_floor: 0,
        };
        let snapshot = Live {
            audit: Some(checkpoint),
            ..live()
        };
        let req = Request {
            audit: checkpoint,
            ..request(ADD)
        };
        let mut other = HoldScopeCapGuard::new(
            binding(),
            CEILING,
            Case {
                creator: actor(4),
                ..initial
            },
        )
        .unwrap();
        assert_eq!(other.check(snapshot, req, 0, |_| Ok(None)), Err(Forbidden));
        let mut g = HoldScopeCapGuard::new(binding(), CEILING, initial).unwrap();
        assert_eq!(
            g.check(
                snapshot,
                Request {
                    change: Change::Release,
                    ..req
                },
                0,
                |_| Ok(None)
            ),
            Err(InvalidRequest)
        );
        assert_eq!(g.check(snapshot, req, 0, |_| Ok(None)).unwrap().after, 3);
    }

    #[test]
    fn every_removal_needs_independent_quorum_on_the_exact_change() {
        let larger_swap = Change::Set(&[
            A,
            C,
            Custodian {
                custodian_id: 104,
                ..A
            },
        ]);
        let expanded = Live {
            granted: Some(&[
                A,
                B,
                C,
                Custodian {
                    custodian_id: 104,
                    ..A
                },
            ]),
            ..live()
        };
        for change in [SHRINK, SWAP, larger_swap, Change::Release] {
            let req = request(change);
            let mut g = guard();
            assert_eq!(run(&mut g, expanded, change, 10), Err(InvalidApproval));
            let mut creator = HoldScopeCapGuard::new(
                binding(),
                CEILING,
                Case {
                    creator: binding().actor_id,
                    ..case()
                },
            )
            .unwrap();
            assert_eq!(
                reduce(&mut creator, expanded, change, 10),
                Err(InvalidApproval)
            );
            for invalid in [
                Vote {
                    actor: actor(1),
                    ..vote(req)
                },
                Vote {
                    actor: actor(2),
                    ..vote(req)
                },
                Vote {
                    approved_at: 4,
                    ..vote(req)
                },
                Vote {
                    approved_at: 11,
                    ..vote(req)
                },
                vote(Request {
                    request_id: 32,
                    ..req
                }),
                vote(Request {
                    audit: Checkpoint {
                        sequence: 7,
                        ..HEAD
                    },
                    ..req
                }),
                vote(Request {
                    audit: Checkpoint {
                        digest: Digest([2; 32]),
                        ..HEAD
                    },
                    ..req
                }),
                vote(Request {
                    binding: Binding {
                        actor_id: actor(4),
                        ..binding()
                    },
                    ..req
                }),
                vote(request(Change::Set(&[A]))),
                vote(request(ADD)),
            ] {
                assert_eq!(
                    g.check(expanded, req, 10, |_| Ok(Some(invalid))),
                    Err(InvalidApproval)
                );
            }
            assert_eq!(reduce(&mut g, expanded, change, 9), Err(TooEarly));
            let result = reduce(&mut g, expanded, change, 10).unwrap();
            assert_eq!(result.released, matches!(change, Change::Release));
            assert_eq!(
                result.after,
                match change {
                    Change::Set(rows) => rows.len(),
                    Change::Release => 0,
                }
            );
            assert_eq!(reduce(&mut g, expanded, change, 10), Err(Replay));
        }
    }
}
