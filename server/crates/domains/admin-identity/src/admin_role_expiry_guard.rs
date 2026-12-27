//! One tenant-local JIT assignment. Serialize operations per binding, persist
//! terminal results (including denials) and never reuse an assignment ID.
//! Supply authoritative live state and Unix seconds on every use. The writer
//! owns role eligibility, target protection, approval consumption and audit.
//! No ticket, reason, email or credential enters the guard.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

pub const MAX_TTL_SECS: i64 = 8 * 60 * 60;
pub const MAX_RENEWALS: u32 = 3;

const MANAGE: &str = "identity.write";
const APPROVE: &str = "approvals.manage";

/// Server-resolved, tenant-scoped role and recipient. A new assignment
/// requires a new ID even for the same recipient and role.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub assignment_id: i64,
    pub role_id: i64,
    pub recipient: ActorId,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ttl_secs: i64,
    /// Zero disables renewal.
    pub max_renewals: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Eligible,
    Expired,
    Revoked,
}

/// Trusted assignment evidence only. Never deserialize this from a request.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    pub policy: Policy,
}

/// Immutable decision payload. The server-issued request ID binds the role
/// snapshot and justification in the approval store. TTL starts at issue,
/// so replaying a delayed decision cannot move its exclusive deadline.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Proposal {
    pub binding: Binding,
    pub request_id: i64,
    pub requester: ActorId,
    /// Zero for the initial grant, then consecutive numbers starting at one.
    pub renewal: u32,
    pub issued_at: i64,
    pub ttl_secs: i64,
}

/// A verified affirmative decision and fresh principals from that signer's session.
pub struct Decision<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub proposal: Proposal,
}

pub struct Authorization<'a> {
    pub recipient: &'a UserPrincipal,
    pub request: Decision<'a>,
    pub approvals: [Decision<'a>; 2],
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditDescriptor {
    Granted,
    Renewed,
    Revoked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    RequestMismatch,
    SelfApproval,
    DuplicateApproval,
    InvalidTime,
    InvalidPolicy,
    InvalidTtl,
    RenewalLimit,
    Expired,
    Revoked,
}

type Identity = (ActorId, Generation);

fn require_direct_user(
    tenant: i64,
    domain: Option<i64>,
    identity: Identity,
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<Identity, Denial> {
    if tenant <= 0
        || domain != Some(tenant)
        || identity.1 == Generation(0)
        || guest
        || impersonator.is_some()
        || agent_grant.is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(identity)
}

fn direct(tenant: i64, user: &UserPrincipal) -> Result<Identity, Denial> {
    require_direct_user(
        tenant,
        user.domain_id(),
        (user.user(), user.generation()),
        user.is_guest(),
        user.impersonator(),
        user.agent_grant_id(),
    )
}

struct Authority<'a> {
    identity: Identity,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    enforced_classes: Option<&'a BTreeSet<String>>,
}

impl Authority<'_> {
    fn check(
        &self,
        tenant: i64,
        user: Identity,
        permission: &str,
        has: impl FnOnce(&str) -> bool,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        // With multiple roles the permission union can mix an OU-only
        // permission with an unrelated unrestricted role.
        if user != self.identity
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self
                .enforced_classes
                .is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
            || !has(permission)
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[permission]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn administrator(
    tenant: i64,
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    permission: &str,
) -> Result<ActorId, Denial> {
    let identity = direct(tenant, user)?;
    Authority {
        identity: (admin.actor(), admin.generation()),
        admin_scope: admin.enforced_domain_scope(),
        unconfined: admin.is_unconfined(),
        roles: admin.role_group_ids().len(),
        enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
    }
    .check(
        tenant,
        identity,
        permission,
        |key| admin.has_permission(key),
        |keys| admin.global_any(keys),
    )?;
    Ok(identity.0)
}

struct Vote {
    actor: ActorId,
    sod_enforced: bool,
    proposal: Proposal,
}

impl Decision<'_> {
    fn verify(self, tenant: i64, permission: &str) -> Result<Vote, Denial> {
        Ok(Vote {
            actor: administrator(tenant, self.user, self.admin, permission)?,
            sod_enforced: self.admin.sod_enforced(),
            proposal: self.proposal,
        })
    }
}

fn check_votes(request: Vote, [first, second]: [Vote; 2]) -> Result<(), Denial> {
    let proposal = request.proposal;
    if request.actor != proposal.requester || request.actor == proposal.binding.recipient {
        return Err(Denial::Forbidden);
    }
    for vote in [&first, &second] {
        if vote.actor == request.actor || vote.actor == proposal.binding.recipient {
            return Err(Denial::SelfApproval);
        }
        if vote.sod_enforced != request.sod_enforced || vote.proposal != proposal {
            return Err(Denial::RequestMismatch);
        }
    }
    if first.actor == second.actor {
        return Err(Denial::DuplicateApproval);
    }
    Ok(())
}

impl Authorization<'_> {
    fn verify(self, binding: Binding) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        if direct(tenant, self.recipient)?.0 != binding.recipient {
            return Err(Denial::Forbidden);
        }
        let [first, second] = self.approvals;
        check_votes(
            self.request.verify(tenant, MANAGE)?,
            [
                first.verify(tenant, APPROVE)?,
                second.verify(tenant, APPROVE)?,
            ],
        )
    }
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_TTL_SECS).contains(&self.max_ttl_secs) || self.max_renewals > MAX_RENEWALS {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

impl Proposal {
    fn deadline(self, live: Live, renewal: u32, now: i64) -> Result<i64, Denial> {
        if self.binding != live.binding || self.request_id <= 0 || self.renewal != renewal {
            return Err(Denial::RequestMismatch);
        }
        if !(1..=live.policy.max_ttl_secs).contains(&self.ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        let deadline = self
            .issued_at
            .checked_add(self.ttl_secs)
            .ok_or(Denial::InvalidTime)?;
        if self.issued_at < 0 || !(self.issued_at..deadline).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        Ok(deadline)
    }
}

/// Fixed-size and deliberately non-cloneable. Only a successful check
/// authorizes use of the specific assignment at the supplied instant.
pub struct Guard {
    binding: Binding,
    ceiling: Policy,
    renewals: u32,
    issued_at: i64,
    deadline: i64,
    last_seen: i64,
    status: Status,
}

impl Status {
    fn eligible(self) -> Result<(), Denial> {
        match self {
            Self::Eligible => Ok(()),
            Self::Expired => Err(Denial::Expired),
            Self::Revoked => Err(Denial::Revoked),
        }
    }
}

impl Guard {
    pub fn grant(
        live: Live,
        authorization: Authorization<'_>,
        now: i64,
    ) -> Result<(Self, AuditDescriptor), Denial> {
        Self::open(live, authorization.request.proposal, now, || {
            authorization.verify(live.binding)
        })
    }

    fn open(
        live: Live,
        proposal: Proposal,
        now: i64,
        verify: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<(Self, AuditDescriptor), Denial> {
        let binding = live.binding;
        if binding.tenant_id <= 0 || binding.assignment_id <= 0 || binding.role_id <= 0 {
            return Err(Denial::Forbidden);
        }
        live.status.eligible()?;
        live.policy.validate()?;
        let deadline = proposal.deadline(live, 0, now)?;
        verify()?;
        let guard = Self {
            binding,
            ceiling: live.policy,
            renewals: 0,
            issued_at: proposal.issued_at,
            deadline,
            last_seen: now,
            status: Status::Eligible,
        };
        Ok((guard, AuditDescriptor::Granted))
    }

    pub fn deadline(&self) -> i64 {
        self.deadline
    }

    fn match_binding(&self, binding: Binding) -> Result<(), Denial> {
        if self.binding != binding {
            return Err(Denial::Forbidden);
        }
        self.status.eligible()
    }

    /// Process trusted evidence even when there is no usable clock or
    /// policy. The first terminal observation wins, including on renewal.
    fn observe(&mut self, live: Live, now: i64) -> Result<(), Denial> {
        self.match_binding(live.binding)?;
        if live.status != Status::Eligible {
            self.status = live.status;
        } else if now >= self.deadline {
            self.status = Status::Expired;
        }
        self.status.eligible()?;
        if now < self.last_seen {
            return Err(Denial::InvalidTime);
        }
        live.policy.validate()?;
        // An earlier valid live horizon also closes the assignment. An
        // invalid policy must never write a new deadline or watermark.
        let elapsed = now.checked_sub(self.issued_at).ok_or(Denial::InvalidTime)?;
        if elapsed >= live.policy.max_ttl_secs {
            self.status = Status::Expired;
            return Err(Denial::Expired);
        }
        if self.renewals > live.policy.max_renewals {
            return Err(Denial::RenewalLimit);
        }
        Ok(())
    }

    /// Timer and committed status updates. Success here grants no access.
    pub fn refresh(&mut self, live: Live, now: i64) -> Result<(), Denial> {
        self.observe(live, now)?;
        self.last_seen = now;
        Ok(())
    }

    pub fn check(&mut self, live: Live, user: &UserPrincipal, now: i64) -> Result<(), Denial> {
        self.observe(live, now)?;
        if direct(self.binding.tenant_id, user)?.0 != self.binding.recipient {
            return Err(Denial::Forbidden);
        }
        self.last_seen = now;
        Ok(())
    }

    /// A renewal needs two new decisions. Its TTL runs from the new issue
    /// time, never from the previous deadline. Neither ceiling may be raised.
    pub fn renew(
        &mut self,
        live: Live,
        authorization: Authorization<'_>,
        now: i64,
    ) -> Result<AuditDescriptor, Denial> {
        self.extend(live, authorization.request.proposal, now, || {
            authorization.verify(live.binding)
        })
    }

    fn extend(
        &mut self,
        live: Live,
        proposal: Proposal,
        now: i64,
        verify: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<AuditDescriptor, Denial> {
        self.observe(live, now)?;
        let next = self.renewals.checked_add(1).ok_or(Denial::RenewalLimit)?;
        if next > self.ceiling.max_renewals || next > live.policy.max_renewals {
            return Err(Denial::RenewalLimit);
        }
        let deadline = proposal.deadline(live, next, now)?;
        if proposal.ttl_secs > self.ceiling.max_ttl_secs || deadline <= self.deadline {
            return Err(Denial::InvalidTtl);
        }
        if proposal.issued_at <= self.issued_at {
            return Err(Denial::InvalidTime);
        }
        verify()?;
        self.renewals = next;
        self.issued_at = proposal.issued_at;
        self.deadline = deadline;
        self.last_seen = now;
        Ok(AuditDescriptor::Renewed)
    }

    /// Administrative cancellation needs no clock or policy. For a committed
    /// external revocation pass Status::Revoked to refresh instead.
    pub fn revoke(
        &mut self,
        binding: Binding,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
    ) -> Result<AuditDescriptor, Denial> {
        self.match_binding(binding)?;
        administrator(binding.tenant_id, user, admin, MANAGE)?;
        self.status = Status::Revoked;
        Ok(AuditDescriptor::Revoked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(value: i64) -> ActorId {
        ActorId::new(value).unwrap()
    }

    fn live() -> Live {
        Live {
            binding: Binding {
                tenant_id: 7,
                assignment_id: 11,
                role_id: 12,
                recipient: id(1),
            },
            status: Status::Eligible,
            policy: Policy {
                max_ttl_secs: 20,
                max_renewals: 2,
            },
        }
    }

    fn proposal(renewal: u32, issued_at: i64) -> Proposal {
        Proposal {
            binding: live().binding,
            request_id: 100 + i64::from(renewal),
            requester: id(2),
            renewal,
            issued_at,
            ttl_secs: 10,
        }
    }

    fn vote(actor: i64, proposal: Proposal) -> Vote {
        Vote {
            actor: id(actor),
            sod_enforced: true,
            proposal,
        }
    }

    fn approved(p: Proposal) -> Result<(), Denial> {
        check_votes(vote(2, p), [vote(3, p), vote(4, p)])
    }

    fn active() -> Guard {
        let p = proposal(0, 0);
        let (guard, event) = Guard::open(live(), p, 0, || approved(p)).unwrap();
        assert_eq!(event, AuditDescriptor::Granted);
        guard
    }

    #[test]
    fn only_direct_tenant_users_with_nonzero_generation() {
        let identity = (id(1), Generation(9));
        assert_eq!(
            require_direct_user(7, Some(7), identity, false, None, None),
            Ok(identity)
        );
        for (domain, identity, guest, impersonator, agent) in [
            (None, identity, false, None, None),
            (Some(8), identity, false, None, None),
            (Some(7), (id(1), Generation(0)), false, None, None),
            (Some(7), identity, true, None, None),
            (Some(7), identity, false, Some(id(2)), None),
            (Some(7), identity, false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(7, domain, identity, guest, impersonator, agent),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            require_direct_user(0, Some(0), identity, false, None, None),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn exact_permission_scope_and_security_class_for_each_action() {
        let identity = (id(2), Generation(1));
        let security = BTreeSet::from(["security".to_owned()]);
        let base = Authority {
            identity,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            enforced_classes: Some(&security),
        };
        for (required, exact) in [(MANAGE, "identity.write"), (APPROVE, "approvals.manage")] {
            let has = |key: &str| key == exact;
            assert_eq!(
                base.check(7, identity, required, has, |_| unreachable!()),
                Ok(())
            );
            assert_eq!(
                base.check(
                    7,
                    identity,
                    required,
                    |key| key == "approvals.view",
                    |_| true
                ),
                Err(Denial::Forbidden)
            );
            for invalid in [
                Authority {
                    identity: (id(3), Generation(1)),
                    ..base
                },
                Authority {
                    identity: (id(2), Generation(2)),
                    ..base
                },
                Authority {
                    identity: (id(2), Generation(0)),
                    ..base
                },
                Authority {
                    admin_scope: Some(8),
                    ..base
                },
                Authority {
                    unconfined: false,
                    ..base
                },
                Authority { roles: 0, ..base },
            ] {
                assert_eq!(
                    invalid.check(
                        7,
                        identity,
                        required,
                        |_| unreachable!(),
                        |_| unreachable!()
                    ),
                    Err(Denial::Forbidden)
                );
            }
            for classes in [
                BTreeSet::new(),
                BTreeSet::from(["audit".into()]),
                BTreeSet::from(["system".into()]),
                BTreeSet::from(["security".into(), "audit".into()]),
            ] {
                let wrong = Authority {
                    enforced_classes: Some(&classes),
                    ..base
                };
                assert_eq!(
                    wrong.check(7, identity, required, has, |_| true),
                    Err(Denial::Forbidden)
                );
            }
            for admin_scope in [None, Some(7)] {
                let mixed = Authority {
                    roles: 2,
                    admin_scope,
                    ..base
                };
                assert_eq!(
                    mixed.check(7, identity, required, has, |keys| keys == [exact]),
                    Ok(())
                );
                assert_eq!(
                    mixed.check(7, identity, required, has, |keys| keys == ["users.read"]),
                    Err(Denial::Forbidden)
                );
            }
        }
    }

    #[test]
    fn requester_recipient_and_both_approvers_must_be_distinct() {
        let p = proposal(0, 0);
        assert_eq!(approved(p), Ok(()));
        let check = |first, second| check_votes(vote(2, p), [vote(first, p), vote(second, p)]);
        for actor in [1, 2] {
            assert_eq!(check(actor, 4), Err(Denial::SelfApproval));
            assert_eq!(check(3, actor), Err(Denial::SelfApproval));
        }
        assert_eq!(check(3, 3), Err(Denial::DuplicateApproval));
        assert_eq!(
            check_votes(vote(5, p), [vote(3, p), vote(4, p)]),
            Err(Denial::Forbidden)
        );
        let own = Proposal {
            requester: id(1),
            ..p
        };
        assert_eq!(
            check_votes(vote(1, own), [vote(3, own), vote(4, own)]),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn votes_are_bound_to_one_request_and_sod_mode() {
        let p = proposal(0, 0);
        let b = p.binding;
        for other in [
            Proposal {
                binding: Binding { tenant_id: 8, ..b },
                ..p
            },
            Proposal {
                binding: Binding { role_id: 13, ..b },
                ..p
            },
            Proposal {
                binding: Binding {
                    recipient: id(5),
                    ..b
                },
                ..p
            },
            Proposal {
                binding: Binding {
                    assignment_id: 12,
                    ..b
                },
                ..p
            },
            Proposal {
                request_id: 99,
                ..p
            },
            Proposal {
                requester: id(5),
                ..p
            },
            Proposal { renewal: 1, ..p },
            Proposal { issued_at: 1, ..p },
            Proposal { ttl_secs: 11, ..p },
        ] {
            for (first, second) in [(p, other), (other, p)] {
                assert_eq!(
                    check_votes(vote(2, p), [vote(3, first), vote(4, second)]),
                    Err(Denial::RequestMismatch)
                );
            }
        }
        let mixed = Vote {
            sod_enforced: false,
            ..vote(4, p)
        };
        assert_eq!(
            check_votes(vote(2, p), [vote(3, p), mixed]),
            Err(Denial::RequestMismatch)
        );
    }

    #[test]
    fn grants_require_an_eligible_matching_assignment_and_positive_ids() {
        let l = live();
        let b = l.binding;
        let p = proposal(0, 0);
        let denied = |live, proposal| Guard::open(live, proposal, 0, || unreachable!()).err();
        for binding in [
            Binding { tenant_id: 0, ..b },
            Binding { role_id: -1, ..b },
            Binding {
                assignment_id: 0,
                ..b
            },
        ] {
            assert_eq!(
                denied(Live { binding, ..l }, Proposal { binding, ..p }),
                Some(Denial::Forbidden)
            );
        }
        let foreign = Binding { tenant_id: 8, ..b };
        for other in [
            Proposal {
                binding: foreign,
                ..p
            },
            Proposal { request_id: 0, ..p },
            proposal(1, 0),
        ] {
            assert_eq!(denied(l, other), Some(Denial::RequestMismatch));
        }
        for (status, expected) in [
            (Status::Expired, Denial::Expired),
            (Status::Revoked, Denial::Revoked),
        ] {
            assert_eq!(denied(Live { status, ..l }, p), Some(expected));
        }
    }

    #[test]
    fn reject_invalid_policy_and_time_before_authorization() {
        let p = proposal(0, 0);
        let l = live();
        let policy = l.policy;
        let denied =
            |live, proposal, now| Guard::open(live, proposal, now, || unreachable!()).err();
        for policy in [
            Policy {
                max_ttl_secs: -1,
                ..policy
            },
            Policy {
                max_ttl_secs: 0,
                ..policy
            },
            Policy {
                max_ttl_secs: MAX_TTL_SECS + 1,
                ..policy
            },
            Policy {
                max_renewals: MAX_RENEWALS + 1,
                ..policy
            },
        ] {
            assert_eq!(
                denied(Live { policy, ..l }, p, 0),
                Some(Denial::InvalidPolicy)
            );
        }
        for ttl_secs in [i64::MIN, 0, 21, i64::MAX] {
            assert_eq!(
                denied(l, Proposal { ttl_secs, ..p }, 0),
                Some(Denial::InvalidTtl)
            );
        }
        for (issued_at, now) in [
            (-1, 0),
            (0, -1),
            (1, 0),
            (0, 10),
            (i64::MAX - 9, i64::MAX - 9),
        ] {
            assert_eq!(
                denied(l, proposal(0, issued_at), now),
                Some(Denial::InvalidTime)
            );
        }
        let policy = Policy {
            max_ttl_secs: MAX_TTL_SECS,
            max_renewals: MAX_RENEWALS,
        };
        let p = Proposal {
            ttl_secs: MAX_TTL_SECS,
            ..p
        };
        let (g, _) = Guard::open(Live { policy, ..l }, p, 1, || approved(p)).unwrap();
        assert_eq!(g.deadline(), MAX_TTL_SECS);
    }

    #[test]
    fn failed_or_replayed_renewals_never_extend_or_consume_a_slot() {
        let mut guard = active();
        let p = proposal(1, 7);
        let mut wider = live();
        wider.policy.max_ttl_secs = MAX_TTL_SECS;
        wider.policy.max_renewals = MAX_RENEWALS;
        assert_eq!(
            guard.extend(wider, Proposal { ttl_secs: 21, ..p }, 7, || unreachable!()),
            Err(Denial::InvalidTtl)
        );
        assert_eq!(
            guard.extend(live(), p, 7, || Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.deadline(), 10);
        assert_eq!(
            guard.extend(live(), p, 8, || approved(p)),
            Ok(AuditDescriptor::Renewed)
        );
        assert_eq!(guard.deadline(), 17);
        assert_eq!(
            guard.extend(live(), p, 9, || unreachable!()),
            Err(Denial::RequestMismatch)
        );
        let next = proposal(2, 15);
        assert_eq!(
            guard.extend(live(), next, 15, || approved(next)),
            Ok(AuditDescriptor::Renewed)
        );
        assert_eq!(
            guard.extend(wider, proposal(3, 20), 20, || unreachable!()),
            Err(Denial::RenewalLimit)
        );
        assert_eq!(guard.deadline(), 25);
    }

    #[test]
    fn zero_renewals_at_grant_cannot_be_relaxed_by_live_policy() {
        let mut l = live();
        l.policy.max_renewals = 0;
        let p = proposal(0, 0);
        let (mut g, _) = Guard::open(l, p, 0, || approved(p)).unwrap();
        assert_eq!(
            g.extend(live(), proposal(1, 9), 9, || unreachable!()),
            Err(Denial::RenewalLimit)
        );
        assert_eq!(g.refresh(live(), 9), Ok(()));
        assert_eq!(g.refresh(live(), 10), Err(Denial::Expired));
    }

    #[test]
    fn live_cap_and_checked_arithmetic_never_poison_state() {
        let mut l = live();
        l.policy.max_renewals = 0;
        let mut g = active();
        assert_eq!(
            g.extend(l, proposal(1, 9), 9, || unreachable!()),
            Err(Denial::RenewalLimit)
        );
        assert_eq!(g.refresh(live(), 5), Ok(()));
        assert_eq!(g.refresh(live(), 4), Err(Denial::InvalidTime));
        l.policy.max_ttl_secs = 0;
        assert_eq!(g.refresh(l, 9), Err(Denial::InvalidPolicy));
        assert_eq!(g.refresh(live(), 6), Ok(()));

        let start = i64::MAX - 10;
        let p = proposal(0, start);
        let (mut g, _) = Guard::open(live(), p, start, || approved(p)).unwrap();
        assert_eq!(
            g.extend(live(), proposal(1, start + 1), start + 1, || unreachable!()),
            Err(Denial::InvalidTime)
        );
        assert_eq!(g.refresh(live(), start), Ok(()));
        assert_eq!(g.refresh(live(), i64::MAX), Err(Denial::Expired));
    }

    #[test]
    fn foreign_evidence_cannot_revoke_or_expire_a_local_assignment() {
        let mut g = active();
        let b = live().binding;
        for binding in [
            Binding { tenant_id: 8, ..b },
            Binding {
                recipient: id(6),
                ..b
            },
            Binding {
                assignment_id: 15,
                ..b
            },
            Binding { role_id: 13, ..b },
        ] {
            for status in [Status::Eligible, Status::Revoked, Status::Expired] {
                let foreign = Live {
                    binding,
                    status,
                    ..live()
                };
                assert_eq!(g.refresh(foreign, i64::MAX), Err(Denial::Forbidden));
            }
        }
        assert_eq!(g.refresh(live(), 1), Ok(()));
    }

    #[test]
    fn first_terminal_observation_wins_even_with_bad_time_and_policy() {
        for (status, expected) in [
            (Status::Revoked, Denial::Revoked),
            (Status::Expired, Denial::Expired),
        ] {
            for now in [i64::MIN, -1, 0, i64::MAX] {
                let mut g = active();
                let mut l = Live { status, ..live() };
                l.policy.max_ttl_secs = 0;
                assert_eq!(
                    g.extend(l, proposal(0, 0), now, || unreachable!()),
                    Err(expected)
                );
                for status in [Status::Eligible, Status::Expired, Status::Revoked] {
                    assert_eq!(g.refresh(Live { status, ..live() }, -1), Err(expected));
                }
                assert_eq!(g.refresh(live(), 2), Err(expected));
            }
        }
    }

    #[test]
    fn deadline_precedes_policy_renewal_cap_and_invalid_proposals() {
        let mut g = active();
        let mut l = live();
        l.policy.max_ttl_secs = i64::MAX;
        l.policy.max_renewals = 0;
        assert_eq!(
            g.extend(l, proposal(0, -1), 10, || unreachable!()),
            Err(Denial::Expired)
        );
        assert_eq!(g.refresh(live(), 9), Err(Denial::Expired));
        let mut g = active();
        l.policy.max_ttl_secs = 5;
        assert_eq!(g.refresh(l, 5), Err(Denial::Expired));
        assert_eq!(g.refresh(live(), 4), Err(Denial::Expired));
    }
}
