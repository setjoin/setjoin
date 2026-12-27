//! Preflight the complete replacement exclusion list under the publication lock.
//! Keep one guard per tenant and ruleset generation, restoring durable fences
//! and limits before use. A denial leaves journaling enabled for every target.
//! The caller owns directory resolution, independent approval records, durable
//! audit and atomic publication. Never apply a prefix or merge several checks.
//! Recheck protections before using an exclusion and on directory changes.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
pub use crate::encrypt_policy_gate::MAX_RECIPIENTS as MAX_EXCLUSIONS;
pub use crate::journal_recipient_fence_guard::Mailbox;
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const COMPLIANCE: &str = "compliance.write";

// The two applicable columns of admin-identity's private roles::PERM_CLASSES.
// The parity test covers shared reads and the entire set of additional grants.
const SYSTEM: &[&str] = &[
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
const SECURITY: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    COMPLIANCE,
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
    pub ruleset_id: i64,
    /// Ruleset revision, independent of the two session generations.
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_exclusions: usize,
}

impl Policy {
    fn validate(self, ceiling: usize) -> Result<usize, Denial> {
        if !(1..=ceiling).contains(&self.max_exclusions) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self.max_exclusions)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
    Wiped,
    Cloned,
    Replay,
}

#[derive(Clone, Copy)]
pub struct Protection {
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
}

/// Fresh directory evidence for one independently approved primary mailbox.
#[derive(Clone, Copy)]
pub struct Target<'a> {
    pub mailbox: Mailbox<'a>,
    pub protection: Protection,
}

/// Load from the trusted approval record for this revision. Resolve every
/// approved ID and address again, preserving order. Supply None on uncertainty.
#[derive(Clone, Copy)]
pub struct Approval<'a> {
    binding: Binding,
    writer: Session,
    approver: Session,
    targets: &'a [Target<'a>],
}

impl<'a> Approval<'a> {
    /// Bound the clockless scan independently of the effective policy. On
    /// overflow, report known protections via Snapshot even without approval.
    pub fn new(
        binding: Binding,
        writer: (ActorId, Generation),
        approver: (ActorId, Generation),
        targets: &'a [Target<'a>],
    ) -> Result<Self, Denial> {
        if targets.len() > MAX_EXCLUSIONS {
            return Err(Denial::ExclusionLimit);
        }
        Ok(Self {
            binding,
            writer,
            approver,
            targets,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    /// Ruleset and any known target protections. Report independently even
    /// when the approval is missing, oversized or only partially resolved.
    pub protection: Protection,
    pub state: State,
    pub policy: Option<Policy>,
    pub approval: Option<Approval<'a>>,
}

#[derive(Clone, Copy)]
pub struct Proposal<'a> {
    pub binding: Binding,
    pub exclusions: &'a [Mailbox<'a>],
}

/// Fresh sealed principals from one direct session.
pub struct Signer<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Wiped,
    Cloned,
    Replay,
    Quarantined,
    InvalidClock,
    Forbidden,
    InvalidPolicy,
    InvalidScope,
    ExclusionLimit,
    Capacity,
}

#[derive(Clone, Copy)]
enum Role {
    Writer,
    Approver,
}

type Session = (ActorId, Generation);

#[derive(Clone, Copy)]
struct Access<'a> {
    user: Session,
    admin: Session,
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Signer<'_> {
    fn verify(self, tenant: i64, role: Role) -> Result<Session, Denial> {
        let Self { user, admin } = self;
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
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
        .require_direct_user(tenant, role, |wanted| admin.global_any(wanted))
    }
}

impl Access<'_> {
    fn require_direct_user(
        self,
        tenant: i64,
        role: Role,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<Session, Denial> {
        let [pipeline] = PIPELINE;
        let (permission, expected, allowed) = match role {
            Role::Writer => (pipeline, "system", SYSTEM),
            Role::Approver => (COMPLIANCE, "security", SECURITY),
        };
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > allowed.len()
            || !self.permissions.contains(permission)
            || self.permissions.iter().any(|p| !allowed.contains(&p.as_str()))
            // A second unconfined role cannot widen an OU-only write grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[permission]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(self.user)
    }
}

pub struct Guard {
    binding: Binding,
    ceiling: usize,
    held_floor: usize,
    terminal: Option<Denial>,
    last_now: i64,
}

impl Guard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.ruleset_id <= 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        let ceiling = ceiling.validate(MAX_EXCLUSIONS)?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Clockless. Even a failed request can reveal a stronger terminal fence.
    /// Only the matching generation may install or inspect one.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let mut protection = live.protection;
        if let Some(approval) = live.approval.filter(|a| a.binding == self.binding) {
            for target in approval.targets {
                if target.mailbox.tenant_id == self.binding.tenant_id
                    && target.mailbox.mailbox_id > 0
                {
                    protection.legal_hold |= target.protection.legal_hold;
                    protection.immutable |= target.protection.immutable;
                    protection.locked |= target.protection.locked;
                }
            }
        }
        for (present, reason) in [
            (protection.legal_hold, Denial::LegalHold),
            (protection.immutable, Denial::Immutable),
            (protection.locked, Denial::Locked),
            (live.state == State::Revoked, Denial::Revoked),
            (live.state == State::Wiped, Denial::Wiped),
            (live.state == State::Cloned, Denial::Cloned),
            (live.state == State::Replay, Denial::Replay),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Validate both sessions against the independently approved scope at
    /// trusted Unix time. Success covers only this complete replacement.
    pub fn check(
        &mut self,
        writer: Signer<'_>,
        approver: Signer<'_>,
        live: &Snapshot<'_>,
        proposal: Proposal<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, proposal, now, |tenant| {
            Ok((
                writer.verify(tenant, Role::Writer)?,
                approver.verify(tenant, Role::Approver)?,
            ))
        })
    }

    fn check_with(
        &mut self,
        live: &Snapshot<'_>,
        proposal: Proposal<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(Session, Session), Denial>,
    ) -> Result<(), Denial> {
        // Observe matching server evidence even on a misrouted request,
        // without disclosing this guard's latch to that request.
        let observation = self.observe(live);
        if proposal.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        observation?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let (writer, approver) = authorize(self.binding.tenant_id)?;
        let approval = live.approval.ok_or(Denial::Forbidden)?;
        if approval.binding != self.binding
            || writer.0 == approver.0
            || writer != approval.writer
            || approver != approval.approver
        {
            return Err(Denial::Forbidden);
        }
        let limit = live
            .policy
            .ok_or(Denial::InvalidPolicy)?
            .validate(self.ceiling)?;
        if proposal.exclusions.len() > self.ceiling {
            return Err(Denial::ExclusionLimit);
        }
        let effective = self.held_floor.min(limit);
        let result = proposal.validate(approval.targets, effective);
        // A valid tightening survives even an over-limit proposal. Malformed
        // scopes and allocation failures cannot advance the trusted clock.
        if result.is_ok() || result == Err(Denial::ExclusionLimit) {
            self.held_floor = effective;
            self.last_now = now;
        }
        result
    }
}

impl Proposal<'_> {
    fn validate(self, targets: &[Target<'_>], limit: usize) -> Result<(), Denial> {
        let count = self.exclusions.len();
        let tenant = self.binding.tenant_id;
        if count == 0
            || count != targets.len()
            || self.exclusions.iter().zip(targets).any(|(entry, target)| {
                let approved = target.mailbox;
                entry.tenant_id != tenant
                    || approved.tenant_id != tenant
                    || entry.mailbox_id <= 0
                    || entry.mailbox_id != approved.mailbox_id
                    || entry.address.len() > 254
                    || approved.address.len() > 254
                    || !entry.address.eq_ignore_ascii_case(approved.address)
            })
        {
            return Err(Denial::InvalidScope);
        }
        if count > limit {
            return Err(Denial::ExclusionLimit);
        }
        let mut ids = HashSet::new();
        let mut addresses = HashSet::new();
        ids.try_reserve(count).map_err(|_| Denial::Capacity)?;
        addresses.try_reserve(count).map_err(|_| Denial::Capacity)?;
        for entry in self.exclusions {
            let address = canonical(tenant, entry.address)?;
            if !ids.insert(entry.mailbox_id) || !addresses.insert(address) {
                return Err(Denial::InvalidScope);
            }
        }
        Ok(())
    }
}

// Exact ASCII primary addresses only. No wildcards, whitespace, controls,
// Unicode invisibles, display names, quoting or pattern interpretation.
fn canonical(tenant: i64, address: &str) -> Result<String, Denial> {
    let (local, domain) = address.split_once('@').ok_or(Denial::InvalidScope)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+-_".contains(&b))
        })
    {
        return Err(Denial::InvalidScope);
    }
    // Shared DNS validation excludes numeric hosts, including alternate IPv4
    // spellings, before authz's special-host parser (url::Host::parse).
    DomainPolicy::new(tenant, &[DomainRule::Exact(domain)], &[], &[])
        .map_err(|_| Denial::InvalidScope)?;
    let mut key = String::new();
    key.try_reserve_exact(address.len())
        .map_err(|_| Denial::Capacity)?;
    key.push_str(address);
    key.make_ascii_lowercase();
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        ruleset_id: 42,
        generation: Generation(3),
    };
    const POLICY: Policy = Policy { max_exclusions: 2 };
    const CLEAR: Protection = Protection {
        legal_hold: false,
        immutable: false,
        locked: false,
    };
    const FIRST: Mailbox<'static> = Mailbox {
        tenant_id: 7,
        mailbox_id: 11,
        address: "Ops+Test@Example.test",
    };
    const SECOND: Mailbox<'static> = Mailbox {
        tenant_id: 7,
        mailbox_id: 12,
        address: "other@example.test",
    };
    const PROPOSAL: Proposal<'static> = Proposal {
        binding: BINDING,
        exclusions: &[FIRST, SECOND],
    };
    const FIRST_TARGET: Target<'static> = Target {
        mailbox: Mailbox {
            address: "ops+test@EXAMPLE.TEST",
            ..FIRST
        },
        protection: CLEAR,
    };
    const SECOND_TARGET: Target<'static> = Target {
        mailbox: SECOND,
        protection: CLEAR,
    };

    fn sessions() -> (Session, Session) {
        (
            (ActorId::new(1).unwrap(), Generation(5)),
            (ActorId::new(2).unwrap(), Generation(6)),
        )
    }

    fn live() -> Snapshot<'static> {
        let (writer, approver) = sessions();
        Snapshot {
            binding: BINDING,
            protection: CLEAR,
            state: State::Active,
            policy: Some(POLICY),
            approval: Some(Approval {
                binding: BINDING,
                writer,
                approver,
                targets: &[FIRST_TARGET, SECOND_TARGET],
            }),
        }
    }

    fn check(guard: &mut Guard, snapshot: &Snapshot<'_>, now: i64) -> Result<(), Denial> {
        guard.check_with(snapshot, PROPOSAL, now, |_| Ok(sessions()))
    }

    #[test]
    fn every_binding_component_is_required_and_isolates_latches() -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                ruleset_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::new(binding, POLICY),
                Err(Denial::InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                ruleset_id: 43,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut guard = Guard::new(BINDING, POLICY)?;
            let revoked = Snapshot {
                state: State::Revoked,
                ..live()
            };
            let foreign = Snapshot { binding, ..revoked };
            assert_eq!(guard.observe(&foreign), Err(Denial::InvalidBinding));
            check(&mut guard, &live(), 0)?;
            let wrong = Proposal {
                binding,
                ..PROPOSAL
            };
            assert_eq!(
                guard.check_with(&revoked, wrong, -1, |_| unreachable!()),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(guard.observe(&foreign), Err(Denial::InvalidBinding));
            assert_eq!(guard.observe(&live()), Err(Denial::Revoked));
            assert_eq!(
                guard.check_with(&live(), wrong, 1, |_| unreachable!()),
                Err(Denial::InvalidBinding)
            );
        }
        Ok(())
    }

    #[test]
    fn terminal_evidence_survives_missing_policy_bad_clock_and_quarantine() -> Result<(), Denial> {
        for (state, reason) in [
            (State::Revoked, Denial::Revoked),
            (State::Wiped, Denial::Wiped),
            (State::Cloned, Denial::Cloned),
            (State::Replay, Denial::Replay),
        ] {
            let mut guard = Guard::new(BINDING, POLICY)?;
            let snapshot = Snapshot {
                state,
                policy: None,
                approval: None,
                ..live()
            };
            assert_eq!(
                guard.check_with(&snapshot, PROPOSAL, i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            let quarantine = Snapshot {
                state: State::Quarantined,
                ..live()
            };
            assert_eq!(check(&mut guard, &quarantine, -1), Err(reason));
            assert_eq!(guard.observe(&live()), Err(reason));
        }
        let mut guard = Guard::new(BINDING, POLICY)?;
        let quarantine = Snapshot {
            state: State::Quarantined,
            ..live()
        };
        guard.observe(&quarantine)?;
        assert_eq!(check(&mut guard, &quarantine, 7), Err(Denial::Quarantined));
        check(&mut guard, &live(), 0)
    }

    #[test]
    fn protected_mailboxes_upgrade_even_an_existing_revocation() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, POLICY)?;
        let revoked = Snapshot {
            state: State::Revoked,
            ..live()
        };
        assert_eq!(guard.observe(&revoked), Err(Denial::Revoked));
        for (immutable, legal_hold, reason) in [
            (false, false, Denial::Locked),
            (true, false, Denial::Immutable),
            (true, true, Denial::LegalHold),
        ] {
            let targets = [
                Target {
                    protection: Protection {
                        locked: true,
                        immutable,
                        ..CLEAR
                    },
                    ..FIRST_TARGET
                },
                Target {
                    protection: Protection {
                        legal_hold,
                        ..CLEAR
                    },
                    ..SECOND_TARGET
                },
            ];
            let snapshot = Snapshot {
                approval: Some(Approval {
                    targets: &targets,
                    ..revoked.approval.unwrap()
                }),
                policy: None,
                ..revoked
            };
            let mut fresh = Guard::new(BINDING, POLICY)?;
            for current in [&mut fresh, &mut guard] {
                assert_eq!(
                    current.check_with(&snapshot, PROPOSAL, -1, |_| unreachable!()),
                    Err(reason)
                );
                assert_eq!(check(current, &live(), 1), Err(reason));
            }
        }
        assert_eq!(guard.observe(&revoked), Err(Denial::LegalHold));
        let partial = Snapshot {
            protection: Protection {
                legal_hold: true,
                ..CLEAR
            },
            approval: None,
            ..revoked
        };
        assert_eq!(
            Guard::new(BINDING, POLICY)?.observe(&partial),
            Err(Denial::LegalHold)
        );
        Ok(())
    }

    #[test]
    fn approval_is_bounded_and_the_final_target_can_fence_the_generation() -> Result<(), Denial> {
        let (writer, approver) = sessions();
        let oversized = vec![FIRST_TARGET; MAX_EXCLUSIONS + 1];
        assert!(matches!(
            Approval::new(BINDING, writer, approver, &oversized),
            Err(Denial::ExclusionLimit)
        ));
        let mut targets = vec![FIRST_TARGET; MAX_EXCLUSIONS];
        targets.last_mut().unwrap().protection.legal_hold = true;
        let snapshot = Snapshot {
            approval: Some(Approval::new(BINDING, writer, approver, &targets)?),
            ..live()
        };
        let mut guard = Guard::new(BINDING, POLICY)?;
        assert_eq!(guard.observe(&snapshot), Err(Denial::LegalHold));
        assert_eq!(check(&mut guard, &live(), 0), Err(Denial::LegalHold));
        Ok(())
    }

    #[test]
    fn foreign_target_evidence_cannot_fence_or_advance_the_clock() -> Result<(), Denial> {
        let (writer, approver) = sessions();
        let targets = [
            FIRST_TARGET,
            Target {
                mailbox: Mailbox {
                    tenant_id: 8,
                    ..SECOND
                },
                protection: Protection {
                    legal_hold: true,
                    ..CLEAR
                },
            },
        ];
        let snapshot = Snapshot {
            approval: Some(Approval::new(BINDING, writer, approver, &targets)?),
            policy: Some(Policy { max_exclusions: 1 }),
            ..live()
        };
        let mut guard = Guard::new(BINDING, POLICY)?;
        assert_eq!(check(&mut guard, &snapshot, 99), Err(Denial::InvalidScope));
        check(&mut guard, &live(), 0)
    }

    #[test]
    fn bad_policy_or_clock_cannot_poison_retries_or_relax_a_valid_cap() -> Result<(), Denial> {
        for max_exclusions in [0, MAX_EXCLUSIONS + 1, usize::MAX] {
            assert!(matches!(
                Guard::new(BINDING, Policy { max_exclusions }),
                Err(Denial::InvalidPolicy)
            ));
        }
        let mut guard = Guard::new(BINDING, POLICY)?;
        check(&mut guard, &live(), 0)?;
        let tighter = Snapshot {
            policy: Some(Policy { max_exclusions: 1 }),
            ..live()
        };
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.check_with(&tighter, PROPOSAL, now, |_| unreachable!()),
                Err(Denial::InvalidClock)
            );
        }
        for policy in [
            None,
            Some(Policy { max_exclusions: 0 }),
            Some(Policy { max_exclusions: 3 }),
            Some(Policy {
                max_exclusions: usize::MAX,
            }),
        ] {
            assert_eq!(
                check(&mut guard, &Snapshot { policy, ..live() }, 99),
                Err(Denial::InvalidPolicy)
            );
        }
        check(&mut guard, &live(), 1)?;
        assert_eq!(check(&mut guard, &live(), 0), Err(Denial::InvalidClock));
        assert_eq!(check(&mut guard, &tighter, 2), Err(Denial::ExclusionLimit));
        assert_eq!(check(&mut guard, &live(), 3), Err(Denial::ExclusionLimit));
        let single = Snapshot {
            approval: Some(Approval {
                targets: &[FIRST_TARGET],
                ..live().approval.unwrap()
            }),
            ..live()
        };
        let one = Proposal {
            exclusions: &[FIRST],
            ..PROPOSAL
        };
        guard.check_with(&single, one, 3, |_| Ok(sessions()))
    }

    #[test]
    fn two_independent_live_sessions_must_match_the_record() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, POLICY)?;
        let (writer, approver) = sessions();
        let wrong = (writer.0, approver.1);
        let tighter = Snapshot {
            policy: Some(Policy { max_exclusions: 1 }),
            ..live()
        };
        for pair in [
            (writer, wrong),
            (approver, writer),
            (wrong, approver),
            (writer, (approver.0, Generation(7))),
        ] {
            assert_eq!(
                guard.check_with(&tighter, PROPOSAL, 99, |_| Ok(pair)),
                Err(Denial::Forbidden)
            );
        }
        let approval = live().approval.unwrap();
        let same_actor = Snapshot {
            approval: Some(Approval {
                approver: wrong,
                ..approval
            }),
            ..tighter
        };
        assert_eq!(
            guard.check_with(&same_actor, PROPOSAL, 99, |_| Ok((writer, wrong))),
            Err(Denial::Forbidden)
        );
        let stale = Binding {
            generation: Generation(2),
            ..BINDING
        };
        for approval in [
            None,
            Some(Approval {
                binding: stale,
                ..approval
            }),
        ] {
            assert_eq!(
                check(
                    &mut guard,
                    &Snapshot {
                        approval,
                        ..tighter
                    },
                    99
                ),
                Err(Denial::Forbidden)
            );
        }
        check(&mut guard, &live(), 0)
    }

    #[test]
    fn scope_must_be_exact_complete_and_unique() -> Result<(), Denial> {
        let targets = [FIRST_TARGET, SECOND_TARGET];
        for entry in [
            Mailbox {
                tenant_id: 8,
                ..FIRST
            },
            Mailbox {
                mailbox_id: 0,
                ..FIRST
            },
            Mailbox {
                mailbox_id: 15,
                ..FIRST
            },
            Mailbox {
                address: "replacement@example.test",
                ..FIRST
            },
        ] {
            let proposal = Proposal {
                exclusions: &[entry, SECOND],
                ..PROPOSAL
            };
            assert_eq!(proposal.validate(&targets, 2), Err(Denial::InvalidScope));
        }
        for entry in [
            Mailbox {
                mailbox_id: FIRST.mailbox_id,
                ..SECOND
            },
            Mailbox {
                address: FIRST_TARGET.mailbox.address,
                ..SECOND
            },
            Mailbox {
                tenant_id: 8,
                ..SECOND
            },
            Mailbox {
                mailbox_id: -1,
                ..SECOND
            },
        ] {
            let proposal = Proposal {
                exclusions: &[FIRST, entry],
                ..PROPOSAL
            };
            let matching = [
                FIRST_TARGET,
                Target {
                    mailbox: entry,
                    ..SECOND_TARGET
                },
            ];
            assert_eq!(proposal.validate(&matching, 2), Err(Denial::InvalidScope));
        }
        let empty = Proposal {
            exclusions: &[],
            ..PROPOSAL
        };
        assert_eq!(empty.validate(&[], 2), Err(Denial::InvalidScope));
        assert_eq!(
            PROPOSAL.validate(&[FIRST_TARGET], 2),
            Err(Denial::InvalidScope)
        );
        let too_many = vec![FIRST; MAX_EXCLUSIONS + 1];
        let oversized = Proposal {
            exclusions: &too_many,
            ..PROPOSAL
        };
        assert_eq!(
            Guard::new(BINDING, POLICY)?.check_with(&live(), oversized, 99, |_| Ok(sessions())),
            Err(Denial::ExclusionLimit)
        );
        PROPOSAL.validate(&targets, 2)
    }

    #[test]
    fn no_patterns_display_names_numeric_hosts_or_invisible_characters() {
        let invalid = |address: &str| {
            let entry = Mailbox { address, ..FIRST };
            let proposal = Proposal {
                exclusions: &[entry],
                ..PROPOSAL
            };
            let targets = [Target {
                mailbox: entry,
                ..FIRST_TARGET
            }];
            assert_eq!(proposal.validate(&targets, 1), Err(Denial::InvalidScope));
        };
        for address in [
            "",
            " ",
            "*",
            "*@example.test",
            "ops?@example.test",
            "a%@example.test",
            "a@*.test",
            "a@exa*mple.test",
            "a@127.1",
            "a@0x7f.1",
            "a@0177.0.0.1",
            "a@2130706433",
            "a@192.0.2.1",
            "a@foo.0x01",
            "a@-bad.test",
            "a@xn--.test",
            "a@[::1]",
            "a..b@example.test",
            "a@b@example.test",
            "a@b.test,c@b.test",
            "<a@example.test>",
            " a@example.test",
            "a@example.test ",
        ] {
            invalid(address);
        }
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            invalid(&format!("a{c}b@example.test"));
            invalid(&format!("ab@exa{c}mple.test"));
        }
        invalid(&format!("{}@example.test", "a".repeat(65)));
        invalid(&"a".repeat(255));
    }

    #[test]
    fn grant_lists_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        for (expected, allowed) in [("system", SYSTEM), ("security", SECURITY)] {
            let canonical: BTreeSet<_> = table
                .lines()
                .filter_map(|line| line.split_once(", &["))
                .filter(|(_, classes)| classes.split('"').any(|class| class == expected))
                .map(|(name, _)| name.split('"').nth(1).unwrap())
                .collect();
            assert_eq!(canonical, allowed.iter().copied().collect());
        }
    }

    #[test]
    fn both_signers_require_direct_tenant_scoped_exact_sod_grants() {
        let set = |values: &[&str]| {
            values
                .iter()
                .map(|s| s.to_string())
                .collect::<BTreeSet<_>>()
        };
        let (writer, approver) = sessions();
        for (role, session, class, permission) in [
            (Role::Writer, writer, "system", "mail.pipeline"),
            (Role::Approver, approver, "security", "compliance.write"),
        ] {
            let classes = set(&[class]);
            let access = Access {
                user: session,
                admin: session,
                direct: true,
                domain: Some(7),
                admin_scope: Some(7),
                unconfined: true,
                roles: 1,
                classes: Some(&classes),
                permissions: &set(&[permission, "users.read"]),
            };
            let zero = (session.0, Generation(0));
            let global = |wanted: &[&str]| wanted == [permission];
            let verify = |a: Access<'_>| a.require_direct_user(7, role, global);
            assert_eq!(verify(access), Ok(session));
            for bad in [
                Access {
                    user: zero,
                    admin: zero,
                    ..access
                },
                Access {
                    admin: (session.0, Generation(8)),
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
                    direct: false,
                    ..access
                },
                Access {
                    admin_scope: Some(8),
                    ..access
                },
                Access {
                    unconfined: false,
                    ..access
                },
                Access { roles: 0, ..access },
                Access {
                    classes: None,
                    ..access
                },
                Access {
                    classes: Some(&set(&[])),
                    ..access
                },
                Access {
                    classes: Some(&set(&["audit"])),
                    ..access
                },
                Access {
                    classes: Some(&set(&[class, "audit"])),
                    ..access
                },
                Access {
                    permissions: &set(&["users.read"]),
                    ..access
                },
            ] {
                assert_eq!(verify(bad), Err(Denial::Forbidden));
            }
            for extra in [
                "users.impersonate",
                "mail.pipeline.extra",
                "compliance.write.extra",
                "audit.export",
                "*",
            ] {
                let permissions = set(&[permission, extra]);
                assert_eq!(
                    verify(Access {
                        permissions: &permissions,
                        ..access
                    }),
                    Err(Denial::Forbidden)
                );
            }
            for mixed in [
                Access { roles: 2, ..access },
                Access {
                    admin_scope: None,
                    ..access
                },
            ] {
                assert_eq!(verify(mixed), Ok(session));
                assert_eq!(
                    mixed.require_direct_user(7, role, |wanted| wanted.contains(&"users.read")),
                    Err(Denial::Forbidden)
                );
            }
        }
    }

    #[test]
    fn diagnostics_are_content_free() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, POLICY)?;
        let entry = Mailbox {
            address: "private-rule@example.test",
            ..FIRST
        };
        let proposal = Proposal {
            exclusions: &[entry, SECOND],
            ..PROPOSAL
        };
        let result = guard.check_with(&live(), proposal, 0, |_| Ok(sessions()));
        assert_eq!(format!("{result:?}"), "Err(InvalidScope)");
        Ok(())
    }
}
