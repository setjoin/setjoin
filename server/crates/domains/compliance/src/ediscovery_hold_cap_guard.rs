//! Preflight for one revision of a case's legal hold. Keep the guard under
//! the case lock across refusals. Restore durable fences on restart. Recheck
//! grants and complete inventory, consume the request and commit the change
//! and audit together. On uncertain commit retain protection and reconcile.
//! Only aggregate receipts and fieldless denials are suitable for logging.
#![forbid(unsafe_code)]

use crate::custodian_hold_matrix::{Custodian, MAX_ROWS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};

pub const MAX_CASES: usize = MAX_ROWS;
pub const MAX_CUSTODIANS: usize = MAX_ROWS;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Server-owned identity. Advance generation on each scope change. Preserve
/// placement, release deadline and protection across revisions.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub case_id: i64,
    pub hold_id: i64,
    pub generation: Generation,
    pub creator: ActorId,
    pub placed_at: i64,
    pub release_not_before: i64,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_cases: usize,
    /// Count every assignment, including repeated custodians across cases.
    pub max_custodians: usize,
}

/// Complete, directory-resolved coverage, including pending holds.
#[derive(Clone, Copy)]
pub struct Case<'a> {
    pub tenant_id: i64,
    pub case_id: i64,
    pub custodians: &'a [Custodian],
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub active_hold: bool,
    pub immutable: bool,
    pub revoked: bool,
    pub policy: Policy,
    /// None for missing or incomplete tenant inventory.
    pub cases: Option<&'a [Case<'a>]>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Reduction {
    DropCustodian(i64),
    Release,
}

/// A server-issued request covers the exact revision and effect.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Request {
    pub binding: Binding,
    pub request_id: i64,
    pub reduction: Reduction,
}

#[derive(Clone, Copy)]
pub enum Change<'a> {
    /// Strictly additive, including initial placement. Never a replacement.
    Add(&'a [Custodian]),
    Reduce(Request),
}

/// Independently verified audit vote with fresh principals resolved from
/// the authenticated approval record. All times are UTC Unix seconds.
pub struct Approval<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub approved: Request,
    pub approved_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Revoked,
    Replay,
    InvalidTime,
    InvalidPolicy,
    InvalidInventory,
    InvalidCustodians,
    InvalidApproval,
    CaseLimit,
    CustodianLimit,
    AllocationFailed,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    pub cases: usize,
    pub tenant_custodians: usize,
    pub case_custodians: usize,
    pub released: bool,
}

#[derive(Clone, Copy)]
enum Role {
    Security,
    Audit,
}

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    tenant: i64,
    guest: bool,
    impersonator: Option<ActorId>,
    agent: Option<&str>,
) -> Result<(), Denial> {
    if user != admin
        || user.1 == Generation(0)
        || tenant <= 0
        || domain != Some(tenant)
        || guest
        || impersonator.is_some()
        || agent.is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

impl Role {
    fn authorize(
        self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        tenant: i64,
    ) -> Result<ActorId, Denial> {
        require_direct_user(
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            user.domain_id(),
            tenant,
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )?;
        let admin_scope = admin.enforced_domain_scope();
        if admin_scope.is_some_and(|id| id != tenant)
            || admin.role_group_ids().is_empty()
            || !admin.is_unconfined()
        {
            return Err(Denial::Forbidden);
        }
        self.require_global(
            admin_scope,
            admin.sod_enforced().then(|| admin.active_sod_classes()),
            |wanted| admin.global_any(wanted),
        )?;
        Ok(user.user())
    }

    fn require_global(
        self,
        scope: Option<i64>,
        classes: Option<&BTreeSet<String>>,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let (permission, class) = match self {
            Self::Security => ("compliance.write", "security"),
            Self::Audit => ("audit.export", "audit"),
        };
        // Organization-wide only. A second unrestricted role must never
        // widen an OU-only grant on the permission being checked.
        if scope.is_some()
            || !classes.is_some_and(|set| set.len() == 1 && set.contains(class))
            || !global_any(&[permission])
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Vote {
    actor: ActorId,
    approved: Request,
    approved_at: i64,
}

fn custodian_ids(tenant: i64, rows: &[Custodian]) -> Result<HashSet<i64>, Denial> {
    if rows.len() > MAX_CUSTODIANS {
        return Err(Denial::CustodianLimit);
    }
    let mut ids = HashSet::new();
    ids.try_reserve(rows.len())
        .map_err(|_| Denial::AllocationFailed)?;
    for row in rows {
        if row.tenant_id != tenant || row.custodian_id <= 0 || !ids.insert(row.custodian_id) {
            return Err(Denial::InvalidCustodians);
        }
    }
    Ok(ids)
}

pub struct HoldGuard {
    binding: Binding,
    original: HashSet<i64>,
    active: bool,
    immutable: bool,
    revoked: bool,
    spent: bool,
    last_now: i64,
}

impl HoldGuard {
    /// Pin independently verified coverage. Empty means initial placement.
    pub fn new(binding: Binding, original: &[Custodian]) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.case_id <= 0
            || binding.hold_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&binding.placed_at)
            || !(binding.placed_at..=MAX_UNIX_SECONDS).contains(&binding.release_not_before)
        {
            return Err(Denial::InvalidTime);
        }
        Ok(Self {
            binding,
            original: custodian_ids(binding.tenant_id, original)?,
            active: false,
            immutable: false,
            revoked: false,
            spent: false,
            last_now: binding.placed_at,
        })
    }

    /// Latch trusted evidence independently of authorization, time and policy.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.active |= live.active_hold;
        self.immutable |= live.immutable;
        self.revoked |= live.revoked;
        Ok(())
    }

    /// The direct security writer signs the exact change at now. Reductions
    /// require a separate audit signature for that same change.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        change: Change<'_>,
        approval: Option<Approval<'_>>,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.check(live, change, now, || {
            let tenant = live.binding.tenant_id;
            let writer = Role::Security.authorize(user, admin, tenant)?;
            let vote = match approval {
                Some(a) => Some(Vote {
                    actor: Role::Audit.authorize(a.user, a.admin, tenant)?,
                    approved: a.approved,
                    approved_at: a.approved_at,
                }),
                None => None,
            };
            Ok((writer, vote))
        })
    }

    fn check(
        &mut self,
        live: Live<'_>,
        change: Change<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(ActorId, Option<Vote>), Denial>,
    ) -> Result<Admission, Denial> {
        self.observe(live)?;
        if self.immutable {
            return Err(Denial::Immutable);
        }
        if self.active && (!live.active_hold || self.revoked || self.original.is_empty()) {
            return Err(Denial::LegalHold);
        }
        if self.revoked {
            return Err(Denial::Revoked);
        }
        if self.spent {
            return Err(Denial::Replay);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let (writer, vote) = authorize()?;
        match (change, vote) {
            (Change::Add(_), None) => {
                if self.original.is_empty() && writer != self.binding.creator {
                    return Err(Denial::Forbidden);
                }
            }
            (Change::Reduce(request), Some(vote)) => {
                if request.binding != self.binding
                    || request.request_id <= 0
                    || request != vote.approved
                    || vote.actor == writer
                    || vote.actor == self.binding.creator
                    || writer == self.binding.creator
                    || !(self.binding.placed_at..=now).contains(&vote.approved_at)
                {
                    return Err(Denial::InvalidApproval);
                }
                if !self.active {
                    return Err(Denial::LegalHold);
                }
            }
            _ => return Err(Denial::InvalidApproval),
        }
        let policy = live.policy;
        if policy.tenant_id != self.binding.tenant_id
            || !(1..=MAX_CASES).contains(&policy.max_cases)
            || !(1..=MAX_CUSTODIANS).contains(&policy.max_custodians)
        {
            return Err(Denial::InvalidPolicy);
        }
        let cases = live.cases.ok_or(Denial::InvalidInventory)?;
        let admission = self.project(cases, policy, change)?;
        // Only a verified inventory and in-range policy can advance time.
        // Remember a valid observation even when the release is premature.
        self.last_now = now;
        if matches!(change, Change::Reduce(_)) && now < self.binding.release_not_before {
            return Err(Denial::LegalHold);
        }
        self.spent = true;
        Ok(admission)
    }

    fn project(
        &self,
        cases: &[Case<'_>],
        policy: Policy,
        change: Change<'_>,
    ) -> Result<Admission, Denial> {
        if cases.len() > policy.max_cases {
            return Err(Denial::CaseLimit);
        }
        let tenant = self.binding.tenant_id;
        let mut seen = HashSet::new();
        seen.try_reserve(cases.len())
            .map_err(|_| Denial::AllocationFailed)?;
        let mut total = 0usize;
        for case in cases {
            if case.tenant_id != tenant || case.case_id <= 0 || !seen.insert(case.case_id) {
                return Err(Denial::InvalidInventory);
            }
            total = total
                .checked_add(case.custodians.len())
                .filter(|&n| n <= policy.max_custodians)
                .ok_or(Denial::CustodianLimit)?;
            let ids = custodian_ids(tenant, case.custodians)?;
            if case.case_id == self.binding.case_id && ids != self.original {
                return Err(Denial::LegalHold);
            }
        }
        let missing = !seen.contains(&self.binding.case_id);
        if missing && !self.original.is_empty() {
            return Err(Denial::LegalHold);
        }
        let count = cases
            .len()
            .checked_add(usize::from(missing))
            .filter(|&n| n <= policy.max_cases)
            .ok_or(Denial::CaseLimit)?;
        let current = self.original.len();
        let (next, released) = match change {
            Change::Add(rows) => {
                let ids = custodian_ids(tenant, rows)?;
                if ids.is_empty() || !ids.is_disjoint(&self.original) {
                    return Err(Denial::InvalidCustodians);
                }
                (
                    current
                        .checked_add(ids.len())
                        .ok_or(Denial::CustodianLimit)?,
                    false,
                )
            }
            Change::Reduce(request) => match request.reduction {
                Reduction::DropCustodian(id) => {
                    // Dropping the final custodian would silently release the hold.
                    if id <= 0 || current <= 1 || !self.original.contains(&id) {
                        return Err(Denial::InvalidCustodians);
                    }
                    (
                        current.checked_sub(1).ok_or(Denial::InvalidCustodians)?,
                        false,
                    )
                }
                Reduction::Release => (0, true),
            },
        };
        let tenant_custodians = total
            .checked_sub(current)
            .and_then(|n| n.checked_add(next))
            .filter(|&n| n <= policy.max_custodians)
            .ok_or(Denial::CustodianLimit)?;
        Ok(Admission {
            cases: count,
            tenant_custodians,
            case_custodians: next,
            released,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;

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
    const CASE: Case<'static> = Case {
        tenant_id: 7,
        case_id: 11,
        custodians: &[A, B],
    };
    const OTHER: Case<'static> = Case {
        case_id: 12,
        custodians: &[A],
        ..CASE
    };
    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_cases: 2,
        max_custodians: 4,
    };
    const ADD: Change<'static> = Change::Add(&[C]);

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            case_id: 11,
            hold_id: 21,
            generation: Generation(3),
            creator: actor(1),
            placed_at: 5,
            release_not_before: 10,
        }
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            active_hold: true,
            immutable: false,
            revoked: false,
            policy: POLICY,
            cases: Some(&[CASE, OTHER]),
        }
    }

    fn guard() -> HoldGuard {
        HoldGuard::new(binding(), CASE.custodians).unwrap()
    }

    fn request(reduction: Reduction) -> Request {
        Request {
            binding: binding(),
            request_id: 31,
            reduction,
        }
    }

    fn vote(approved: Request) -> Vote {
        Vote {
            actor: actor(2),
            approved,
            approved_at: 8,
        }
    }

    fn add(g: &mut HoldGuard, snapshot: Live<'_>, now: i64) -> Result<Admission, Denial> {
        g.check(snapshot, ADD, now, || Ok((actor(1), None)))
    }

    fn reduce(
        g: &mut HoldGuard,
        snapshot: Live<'_>,
        request: Request,
        now: i64,
    ) -> Result<Admission, Denial> {
        g.check(snapshot, Change::Reduce(request), now, || {
            Ok((actor(3), Some(vote(request))))
        })
    }

    #[test]
    fn only_direct_same_session_users_in_the_sealed_tenant() {
        let user = (actor(1), Generation(1));
        let check = |admin, domain, guest, impersonator, grant| {
            require_direct_user(user, admin, domain, 7, guest, impersonator, grant)
        };
        assert_eq!(check(user, Some(7), false, None, None), Ok(()));
        for domain in [None, Some(0), Some(8)] {
            assert_eq!(check(user, domain, false, None, None), Err(Forbidden));
        }
        for admin in [(actor(2), user.1), (user.0, Generation(2))] {
            assert_eq!(check(admin, Some(7), false, None, None), Err(Forbidden));
        }
        for (guest, impersonator, grant) in [
            (true, None, None),
            (false, Some(actor(2)), None),
            (false, None, Some("")),
        ] {
            assert_eq!(
                check(user, Some(7), guest, impersonator, grant),
                Err(Forbidden)
            );
        }
        let zero = (user.0, Generation(0));
        assert_eq!(
            require_direct_user(zero, zero, Some(7), 7, false, None, None),
            Err(Forbidden)
        );
        assert_eq!(
            HoldGuard::new(
                Binding {
                    generation: Generation(0),
                    ..binding()
                },
                &[]
            )
            .err(),
            Some(Forbidden)
        );
    }

    #[test]
    fn exact_enforced_class_and_permission_on_an_unrestricted_assignment() {
        for (role, permission, class) in [
            (Role::Audit, "audit.export", "audit"),
            (Role::Security, "compliance.write", "security"),
        ] {
            let valid = BTreeSet::from([class.to_owned()]);
            let global = |wanted: &[&str]| wanted == [permission];
            assert_eq!(role.require_global(None, Some(&valid), global), Ok(()));
            assert_eq!(role.require_global(None, None, global), Err(Forbidden));
            for scope in [Some(7), Some(8)] {
                assert_eq!(
                    role.require_global(scope, Some(&valid), global),
                    Err(Forbidden)
                );
            }
            // The required grant is OU-confined while a different role is global.
            assert_eq!(
                role.require_global(None, Some(&valid), |p| p == ["users.create"]),
                Err(Forbidden)
            );
            for classes in [
                BTreeSet::new(),
                BTreeSet::from(["system".into()]),
                BTreeSet::from([match role {
                    Role::Security => "audit".into(),
                    Role::Audit => "security".into(),
                }]),
                BTreeSet::from(["audit".into(), "security".into()]),
                BTreeSet::from([class.to_uppercase()]),
            ] {
                assert_eq!(
                    role.require_global(None, Some(&classes), global),
                    Err(Forbidden)
                );
            }
        }
    }

    #[test]
    fn binding_precedes_latches_and_denied_calls_still_preserve_evidence() {
        let mut g = guard();
        let invalid = Live {
            policy: Policy {
                max_cases: 0,
                ..POLICY
            },
            cases: None,
            ..live()
        };
        assert_eq!(g.check(invalid, ADD, 10, || Err(Forbidden)), Err(Forbidden));
        let clear = Live {
            active_hold: false,
            ..live()
        };
        assert_eq!(add(&mut g, clear, -1), Err(LegalHold));
        assert_eq!(g.last_now, 5);

        let locked = Live {
            immutable: true,
            revoked: true,
            ..invalid
        };
        for wrong in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                case_id: 12,
                ..binding()
            },
            Binding {
                hold_id: 22,
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
            Binding {
                release_not_before: 5,
                ..binding()
            },
        ] {
            let foreign = Live {
                binding: wrong,
                ..locked
            };
            assert_eq!(g.observe(foreign), Err(Forbidden));
            assert!(!g.immutable && !g.revoked);
        }
        assert_eq!(g.check(locked, ADD, -1, || Err(Forbidden)), Err(Immutable));
        assert_eq!(add(&mut g, clear, -1), Err(Immutable));
        assert_eq!(
            reduce(&mut g, live(), request(Reduction::Release), 10),
            Err(Immutable)
        );
        assert_eq!(
            add(
                &mut g,
                Live {
                    binding: Binding {
                        tenant_id: 8,
                        ..binding()
                    },
                    ..clear
                },
                -1
            ),
            Err(Forbidden)
        );
    }

    #[test]
    fn observation_is_independent_and_protection_precedes_revocation() {
        let mut g = guard();
        g.observe(Live {
            active_hold: false,
            revoked: true,
            ..live()
        })
        .unwrap();
        assert_eq!(
            add(
                &mut g,
                Live {
                    active_hold: false,
                    ..live()
                },
                -1
            ),
            Err(Revoked)
        );
        assert_eq!(add(&mut g, live(), -1), Err(LegalHold));
        let mut other = guard();
        assert_eq!(
            add(
                &mut other,
                Live {
                    revoked: true,
                    ..live()
                },
                -1
            ),
            Err(LegalHold)
        );
        assert_eq!(add(&mut other, live(), 10), Err(LegalHold));
    }

    #[test]
    fn invalid_limits_cannot_advance_time_or_disable_protection() {
        for policy in [
            Policy {
                tenant_id: 8,
                ..POLICY
            },
            Policy {
                max_cases: 0,
                ..POLICY
            },
            Policy {
                max_cases: MAX_CASES + 1,
                ..POLICY
            },
            Policy {
                max_custodians: 0,
                ..POLICY
            },
            Policy {
                max_custodians: usize::MAX,
                ..POLICY
            },
        ] {
            let mut g = guard();
            assert_eq!(
                add(&mut g, Live { policy, ..live() }, MAX_UNIX_SECONDS),
                Err(InvalidPolicy)
            );
            assert_eq!(
                add(
                    &mut g,
                    Live {
                        active_hold: false,
                        ..live()
                    },
                    10
                ),
                Err(LegalHold)
            );
            assert!(add(&mut g, live(), 10).is_ok());
        }
        for now in [i64::MIN, -1, 4, MAX_UNIX_SECONDS + 1] {
            assert_eq!(add(&mut guard(), live(), now), Err(InvalidTime));
        }
    }

    #[test]
    fn inclusive_caps_charge_new_cases_and_all_custodian_assignments() {
        assert_eq!(
            add(&mut guard(), live(), 10),
            Ok(Admission {
                cases: 2,
                tenant_custodians: 4,
                case_custodians: 3,
                released: false,
            })
        );
        let full = Live {
            policy: Policy {
                max_custodians: 3,
                ..POLICY
            },
            ..live()
        };
        assert_eq!(add(&mut guard(), full, 10), Err(CustodianLimit));
        let mut new = HoldGuard::new(binding(), &[]).unwrap();
        let placement = Live {
            active_hold: false,
            cases: Some(&[OTHER]),
            ..live()
        };
        assert_eq!(
            new.check(placement, ADD, 10, || Ok((actor(2), None))),
            Err(Forbidden)
        );
        assert_eq!(
            add(
                &mut new,
                Live {
                    policy: Policy {
                        max_cases: 1,
                        ..POLICY
                    },
                    ..placement
                },
                10
            ),
            Err(CaseLimit)
        );
        assert_eq!(
            add(&mut new, placement, 10),
            Ok(Admission {
                cases: 2,
                tenant_custodians: 2,
                case_custodians: 1,
                released: false,
            })
        );
        assert_eq!(add(&mut new, placement, -1), Err(Replay));
        let too_many = vec![A; MAX_CUSTODIANS + 1];
        assert_eq!(
            HoldGuard::new(binding(), &too_many).err(),
            Some(CustodianLimit)
        );
        let cases = vec![CASE; MAX_CASES + 1];
        assert_eq!(
            add(
                &mut guard(),
                Live {
                    cases: Some(&cases),
                    ..live()
                },
                10
            ),
            Err(CaseLimit)
        );
    }

    #[test]
    fn incomplete_inventory_and_silent_swaps_cannot_narrow_coverage() {
        let swapped = Case {
            custodians: &[A, C],
            ..CASE
        };
        let partial = Case {
            custodians: &[B],
            ..CASE
        };
        for cases in [&[OTHER][..], &[swapped, OTHER], &[partial, OTHER]] {
            let snapshot = Live {
                cases: Some(cases),
                ..live()
            };
            assert_eq!(add(&mut guard(), snapshot, 10), Err(LegalHold));
            assert_eq!(
                reduce(&mut guard(), snapshot, request(Reduction::Release), 10),
                Err(LegalHold)
            );
        }
        assert_eq!(
            add(
                &mut guard(),
                Live {
                    cases: None,
                    ..live()
                },
                10
            ),
            Err(InvalidInventory)
        );
        for other in [
            CASE,
            Case {
                tenant_id: 8,
                ..OTHER
            },
            Case {
                case_id: 0,
                ..OTHER
            },
        ] {
            let snapshot = Live {
                cases: Some(&[CASE, other]),
                ..live()
            };
            let mut g = guard();
            assert_eq!(
                add(&mut g, snapshot, MAX_UNIX_SECONDS),
                Err(InvalidInventory)
            );
            assert!(add(&mut g, live(), 10).is_ok());
        }
        let foreign = Custodian { tenant_id: 8, ..C };
        for rows in [
            &[][..],
            &[A],
            &[C, C],
            &[foreign],
            &[Custodian {
                custodian_id: 0,
                ..C
            }],
        ] {
            assert_eq!(
                guard().check(live(), Change::Add(rows), 10, || Ok((actor(1), None))),
                Err(InvalidCustodians)
            );
        }
    }

    #[test]
    fn reductions_need_two_independent_votes_on_the_exact_request() {
        for effect in [Reduction::Release, Reduction::DropCustodian(101)] {
            let req = request(effect);
            let change = Change::Reduce(req);
            let mut g = guard();
            let wrong = match effect {
                Reduction::Release => Reduction::DropCustodian(101),
                Reduction::DropCustodian(_) => Reduction::DropCustodian(102),
            };
            for (writer, audit) in [
                (3, None),
                (1, Some(vote(req))),
                (2, Some(vote(req))),
                (
                    3,
                    Some(Vote {
                        actor: actor(1),
                        ..vote(req)
                    }),
                ),
                (
                    3,
                    Some(Vote {
                        approved_at: 4,
                        ..vote(req)
                    }),
                ),
                (
                    3,
                    Some(Vote {
                        approved_at: 11,
                        ..vote(req)
                    }),
                ),
                (3, Some(vote(request(wrong)))),
                (
                    3,
                    Some(vote(Request {
                        request_id: 32,
                        ..req
                    })),
                ),
                (
                    3,
                    Some(vote(Request {
                        binding: Binding {
                            hold_id: 22,
                            ..binding()
                        },
                        ..req
                    })),
                ),
            ] {
                assert_eq!(
                    g.check(live(), change, 10, || Ok((actor(writer), audit))),
                    Err(InvalidApproval)
                );
            }
            assert_eq!(
                reduce(
                    &mut g,
                    live(),
                    Request {
                        request_id: 0,
                        ..req
                    },
                    10
                ),
                Err(InvalidApproval)
            );
            assert_eq!(reduce(&mut g, live(), req, 9), Err(LegalHold));
            assert_eq!(reduce(&mut g, live(), req, 8), Err(InvalidTime));
            let result = reduce(&mut g, live(), req, 10).unwrap();
            assert_eq!(result.released, effect == Reduction::Release);
            assert_eq!(result.case_custodians, usize::from(!result.released));
            assert_eq!(
                result.tenant_custodians,
                if result.released { 1 } else { 2 }
            );
            assert_eq!(reduce(&mut g, live(), req, 10), Err(Replay));
        }
    }

    #[test]
    fn a_spent_hold_cannot_block_another_case_in_the_same_tenant() {
        let mut first = guard();
        let second_binding = Binding {
            case_id: OTHER.case_id,
            hold_id: 22,
            ..binding()
        };
        let mut second = HoldGuard::new(second_binding, OTHER.custodians).unwrap();
        let other = Live {
            binding: second_binding,
            ..live()
        };
        assert!(add(&mut first, live(), 10).is_ok());
        assert_eq!(add(&mut first, live(), -1), Err(Replay));
        assert_eq!(add(&mut first, other, -1), Err(Forbidden));
        assert_eq!(add(&mut second, live(), -1), Err(Forbidden));
        assert!(add(&mut second, other, 10).is_ok());
    }

    #[test]
    fn no_last_custodian_drop_or_release_of_inactive_hold() {
        let mut g = HoldGuard::new(binding(), &[A]).unwrap();
        let single = Live {
            cases: Some(&[Case {
                custodians: &[A],
                ..CASE
            }]),
            ..live()
        };
        let release = request(Reduction::Release);
        assert_eq!(
            reduce(
                &mut g,
                Live {
                    active_hold: false,
                    ..single
                },
                release,
                10
            ),
            Err(LegalHold)
        );
        assert_eq!(
            reduce(&mut g, single, request(Reduction::DropCustodian(101)), 12),
            Err(InvalidCustodians)
        );
        assert!(reduce(&mut g, single, release, 11).unwrap().released);
    }
}
