//! Litigation-hold Recoverable Items preflight. Keep one guard per mailbox
//! generation across refusals and restore its durable history on restart.
//! Under the mailbox write lock, include outstanding allocations in usage,
//! recheck the exact operation and commit the reservation and audit together.
//! On denial retain the source and every version. Never credit a future purge.
//! Only the fieldless outcomes are suitable for internal diagnostics.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_QUOTA_BYTES: u64 = i64::MAX as u64;
const WRITE: &str = "compliance.write";

// Security column of admin-identity's private roles::PERM_CLASSES. The
// catalog parity test includes shared reads and checks every exact key.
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
    pub mailbox_id: MailboxId,
    /// Server-owned mailbox incarnation, independent of administrator sessions.
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    /// Reaching this threshold blocks ordinary growth. Held copies may use
    /// the reserve until the inclusive combined hard limit is reached.
    pub quota_bytes: u64,
    /// Additional provisioned capacity exclusively for version preservation.
    pub reserve_bytes: u64,
}

#[derive(Clone, Copy)]
pub struct Usage {
    /// Committed logical bytes of protected versions, including surviving holds.
    pub held_bytes: u64,
    /// Count each committed version once, with at least one byte per version.
    pub held_versions: u64,
    /// Other Recoverable Items bytes plus all pending reservations. A pending
    /// copy consumes space without raising the committed preservation floor.
    pub other_bytes: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    /// Confirmed live reach for this mailbox and operation.
    Active,
    Quarantined,
    Unavailable,
    /// Includes a terminal wipe, clone or replay of this binding.
    Revoked,
}

/// Trusted facts for one binding. Forward positive fences even on partial
/// reads. A legal hold fencing the operation is distinct from the inventory
/// of retained versions, which can outlive the hold.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub policy: Option<Policy>,
    pub usage: Option<Usage>,
}

#[derive(Clone, Copy)]
pub enum Operation {
    ReserveHeld {
        bytes: u64,
    },
    ReserveOther {
        bytes: u64,
    },
    /// Includes dropping the pre-edit version to make room for its replacement.
    EvictHeld,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub enum Decision {
    AdmitReservation,
    AdmitAndAlertReserveInUse,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    InvalidTime,
    Unavailable,
    InvalidPolicy,
    InvalidUsage,
    InvalidSize,
    HeldVersionLoss,
    /// Alert the operator and block the originating write, including edits.
    QuotaExhausted,
}

struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        &self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let expected = "security";
        let admin_scope = self.admin_scope;
        if !self.direct
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            // An unrelated unconfined role cannot widen an OU-only grant.
            || ((self.roles > 1 || admin_scope.is_none()) && !global_any(&[WRITE]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct LitigationHoldQuotaGuard {
    binding: Binding,
    ceiling_bytes: u64,
    terminal: Option<Denial>,
    held_floor: u64,
    version_floor: u64,
    last_now: i64,
}

impl LitigationHoldQuotaGuard {
    /// Pin the independently provisioned ceiling for this mailbox. Both
    /// the ordinary tier and the protected reserve must be positive.
    pub fn new(binding: Binding, ceiling_bytes: u64) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        if !(2..=MAX_QUOTA_BYTES).contains(&ceiling_bytes) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            ceiling_bytes,
            terminal: None,
            held_floor: 0,
            version_floor: 0,
            last_now: 0,
        })
    }

    /// Clockless, session-independent observation. Only a stronger matching
    /// fence can replace a prior one. Clearance confers no write authority.
    pub fn observe(&mut self, live: &Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        for (present, reason) in [
            (live.legal_hold == Some(true), Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == State::Revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh sealed principals and trusted UTC Unix seconds. A successful
    /// projection applies only to this locked snapshot and exact write.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live,
        operation: Operation,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.check(live, operation, now, |tenant| {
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
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant, |wanted| admin.global_any(wanted))
        })
    }

    fn check(
        &mut self,
        live: &Live,
        operation: Operation,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Decision, Denial> {
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if live.state != State::Active
            || live.legal_hold != Some(false)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.binding || policy.quota_bytes == 0 || policy.reserve_bytes == 0 {
            return Err(Denial::InvalidPolicy);
        }
        let hard_limit = policy
            .quota_bytes
            .checked_add(policy.reserve_bytes)
            .filter(|limit| *limit <= self.ceiling_bytes)
            .ok_or(Denial::InvalidPolicy)?;

        let usage = live.usage.ok_or(Denial::Unavailable)?;
        let used = usage
            .held_bytes
            .checked_add(usage.other_bytes)
            .filter(|total| *total <= MAX_QUOTA_BYTES)
            .ok_or(Denial::InvalidUsage)?;
        if usage.held_versions > usage.held_bytes
            || (usage.held_versions == 0 && usage.held_bytes != 0)
        {
            return Err(Denial::InvalidUsage);
        }
        let projection = operation.try_reserve(used)?;
        if usage.held_bytes < self.held_floor || usage.held_versions < self.version_floor {
            return Err(Denial::HeldVersionLoss);
        }
        // Record the verified pre-image even on exhaustion or an attempted
        // eviction. An uncommitted projection can never increase the floor.
        self.held_floor = usage.held_bytes;
        self.version_floor = usage.held_versions;
        self.last_now = now;
        let projected = projection.ok_or(Denial::HeldVersionLoss)?;
        if projected >= hard_limit
            || (projected >= policy.quota_bytes
                && matches!(operation, Operation::ReserveOther { .. }))
        {
            return Err(Denial::QuotaExhausted);
        }
        if projected >= policy.quota_bytes {
            Ok(Decision::AdmitAndAlertReserveInUse)
        } else {
            Ok(Decision::AdmitReservation)
        }
    }
}

impl Operation {
    /// Eviction never creates quota credit or a reservable projection.
    fn try_reserve(self, used: u64) -> Result<Option<u64>, Denial> {
        let bytes = match self {
            Self::EvictHeld => return Ok(None),
            Self::ReserveHeld { bytes } | Self::ReserveOther { bytes } => bytes,
        };
        if !(1..=MAX_QUOTA_BYTES).contains(&bytes) {
            return Err(Denial::InvalidSize);
        }
        let projected = used.checked_add(bytes).ok_or(Denial::InvalidSize)?;
        Ok(Some(projected))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Decision::*;
    use Denial::*;
    use Operation::*;

    const COPY: Operation = ReserveHeld { bytes: 1 };
    const USAGE: Usage = Usage {
        held_bytes: 30,
        held_versions: 3,
        other_bytes: 60,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(11).unwrap(),
            generation: Generation(17),
        }
    }

    fn policy() -> Policy {
        Policy {
            binding: binding(),
            quota_bytes: 100,
            reserve_bytes: 20,
        }
    }

    fn live() -> Live {
        Live {
            binding: binding(),
            state: State::Active,
            legal_hold: Some(false),
            immutable: Some(false),
            locked: Some(false),
            policy: Some(policy()),
            usage: Some(USAGE),
        }
    }

    fn guard() -> LitigationHoldQuotaGuard {
        LitigationHoldQuotaGuard::new(binding(), 120).unwrap()
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 7);
        Ok(())
    }

    fn unexpected(_: i64) -> Result<(), Denial> {
        panic!("authorization reached before preflight checks")
    }

    #[test]
    fn only_held_copies_can_use_the_reserve_and_neither_tier_can_fill_up() {
        let mut g = guard();
        for (operation, result) in [
            (ReserveOther { bytes: 9 }, Ok(AdmitReservation)),
            (ReserveOther { bytes: 10 }, Err(QuotaExhausted)),
            (ReserveHeld { bytes: 10 }, Ok(AdmitAndAlertReserveInUse)),
            (ReserveHeld { bytes: 29 }, Ok(AdmitAndAlertReserveInUse)),
            (ReserveHeld { bytes: 30 }, Err(QuotaExhausted)),
            (ReserveHeld { bytes: 31 }, Err(QuotaExhausted)),
            (EvictHeld, Err(HeldVersionLoss)),
        ] {
            assert_eq!(g.check(&live(), operation, 0, allow), result);
        }
        assert_eq!((g.held_floor, g.version_floor), (30, 3));
    }

    #[test]
    fn outstanding_reservations_spend_space_without_becoming_held_versions() {
        let mut g = guard();
        let mut l = live();
        l.usage = Some(Usage {
            held_bytes: 0,
            held_versions: 0,
            other_bytes: 119,
        });
        assert_eq!(g.check(&l, COPY, 0, allow), Err(QuotaExhausted));
        assert_eq!((g.held_floor, g.version_floor), (0, 0));
        l.usage = Some(Usage {
            held_bytes: 0,
            held_versions: 0,
            other_bytes: 0,
        });
        assert_eq!(g.check(&l, COPY, 1, allow), Ok(AdmitReservation));
        assert_eq!((g.held_floor, g.version_floor), (0, 0));
    }

    #[test]
    fn valid_usage_survives_refusals_and_rejects_loss_even_if_bytes_increase() {
        let mut g = guard();
        let mut l = live();
        l.usage = Some(Usage {
            held_bytes: 61,
            ..USAGE
        });
        assert_eq!(g.check(&l, COPY, 10, allow), Err(QuotaExhausted));
        assert_eq!((g.held_floor, g.last_now), (61, 10));
        assert_eq!(
            g.check(&live(), COPY, 9, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(g.check(&live(), COPY, 9, allow), Err(InvalidTime));
        assert_eq!(g.check(&live(), COPY, 11, allow), Err(HeldVersionLoss));
        l.usage = Some(Usage {
            held_bytes: 70,
            held_versions: 2,
            other_bytes: 0,
        });
        assert_eq!(g.check(&l, COPY, 12, allow), Err(HeldVersionLoss));
        assert_eq!((g.held_floor, g.version_floor, g.last_now), (61, 3, 10));
        l.usage = Some(Usage {
            held_bytes: 62,
            held_versions: 4,
            other_bytes: 0,
        });
        assert_eq!(g.check(&l, EvictHeld, 13, allow), Err(HeldVersionLoss));
        assert_eq!((g.held_floor, g.version_floor, g.last_now), (62, 4, 13));
        assert_eq!(g.check(&l, COPY, 13, allow), Ok(AdmitReservation));
    }

    #[test]
    fn foreign_evidence_neither_poisons_nor_discloses_the_latch() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding { tenant_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                LitigationHoldQuotaGuard::new(invalid, 120),
                Err(Forbidden)
            ));
        }
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding {
                mailbox_id: MailboxId::new(12).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(18),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            let mut g = guard();
            let bad = Live {
                binding: foreign,
                legal_hold: Some(true),
                ..live()
            };
            assert_eq!(g.observe(&bad), Err(Forbidden));
            assert_eq!(g.observe(&live()), Ok(()));
            assert_eq!(
                g.observe(&Live {
                    locked: Some(true),
                    ..live()
                }),
                Err(Locked)
            );
            assert_eq!(g.check(&bad, COPY, -1, unexpected), Err(Forbidden));
            assert_eq!(g.observe(&live()), Err(Locked));
        }
    }

    #[test]
    fn terminal_priority_is_sticky_before_clock_policy_session_and_quarantine() {
        let mut g = guard();
        let mut l = Live {
            state: State::Revoked,
            policy: None,
            usage: None,
            ..live()
        };
        let retry = Live {
            state: State::Quarantined,
            ..live()
        };
        for (legal_hold, immutable, locked, denial) in [
            (None, None, None, Revoked),
            (None, None, Some(true), Locked),
            (None, Some(true), Some(true), Immutable),
            (Some(true), Some(true), Some(true), LegalHold),
        ] {
            l.legal_hold = legal_hold;
            l.immutable = immutable;
            l.locked = locked;
            let mut fresh = guard();
            assert_eq!(fresh.observe(&l), Err(denial));
            assert_eq!(g.check(&l, COPY, i64::MAX, unexpected), Err(denial));
            assert_eq!(g.check(&retry, COPY, -1, unexpected), Err(denial));
            assert_eq!(g.observe(&live()), Err(denial));
        }
        assert_eq!(
            g.observe(&Live {
                state: State::Revoked,
                ..live()
            }),
            Err(LegalHold)
        );
        assert_eq!((g.held_floor, g.last_now), (0, 0));
    }

    #[test]
    fn transient_and_unknown_facts_fail_closed_without_latching() {
        let mut g = guard();
        for l in [
            Live {
                state: State::Quarantined,
                ..live()
            },
            Live {
                state: State::Unavailable,
                ..live()
            },
            Live {
                legal_hold: None,
                ..live()
            },
            Live {
                immutable: None,
                ..live()
            },
            Live {
                locked: None,
                ..live()
            },
            Live {
                usage: None,
                ..live()
            },
        ] {
            assert_eq!(g.check(&l, COPY, 99, |_| Err(Forbidden)), Err(Forbidden));
            assert_eq!(g.check(&l, COPY, 99, allow), Err(Unavailable));
        }
        assert_eq!(
            g.check(&live(), COPY, 99, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!((g.held_floor, g.last_now), (0, 0));
        assert_eq!(g.check(&live(), COPY, 0, allow), Ok(AdmitReservation));
    }

    #[test]
    fn invalid_policy_and_clock_cannot_poison_an_existing_floor() {
        for ceiling in [0, 1, MAX_QUOTA_BYTES + 1, u64::MAX] {
            assert!(matches!(
                LitigationHoldQuotaGuard::new(binding(), ceiling),
                Err(InvalidPolicy)
            ));
        }
        let mut g = guard();
        assert_eq!(g.check(&live(), COPY, 4, allow), Ok(AdmitReservation));
        let mut l = Live {
            usage: Some(Usage {
                held_bytes: 80,
                ..USAGE
            }),
            ..live()
        };
        for now in [-1, 3, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(g.check(&l, COPY, now, |_| Err(Forbidden)), Err(Forbidden));
            assert_eq!(g.check(&l, COPY, now, allow), Err(InvalidTime));
        }
        for invalid in [
            None,
            Some(Policy {
                quota_bytes: 0,
                ..policy()
            }),
            Some(Policy {
                reserve_bytes: 0,
                ..policy()
            }),
            Some(Policy {
                reserve_bytes: 21,
                ..policy()
            }),
            Some(Policy {
                quota_bytes: u64::MAX,
                ..policy()
            }),
            Some(Policy {
                binding: Binding {
                    tenant_id: 8,
                    ..binding()
                },
                ..policy()
            }),
        ] {
            l.policy = invalid;
            assert_eq!(g.check(&l, COPY, 99, |_| Err(Forbidden)), Err(Forbidden));
            assert_eq!(g.check(&l, COPY, 99, allow), Err(InvalidPolicy));
        }
        assert_eq!((g.held_floor, g.last_now), (30, 4));
        assert_eq!(g.check(&live(), COPY, 5, allow), Ok(AdmitReservation));
    }

    #[test]
    fn invalid_inventory_and_growth_fail_before_authorization_or_accounting() {
        let mut g = guard();
        for usage in [
            Usage {
                held_bytes: u64::MAX,
                ..USAGE
            },
            Usage {
                other_bytes: MAX_QUOTA_BYTES,
                ..USAGE
            },
            Usage {
                held_versions: 0,
                ..USAGE
            },
            Usage {
                held_versions: 31,
                ..USAGE
            },
        ] {
            let l = Live {
                usage: Some(usage),
                ..live()
            };
            assert_eq!(g.check(&l, COPY, 12, |_| Err(Forbidden)), Err(Forbidden));
            assert_eq!(g.check(&l, COPY, 12, allow), Err(InvalidUsage));
        }
        for bytes in [0, MAX_QUOTA_BYTES + 1, u64::MAX] {
            for op in [ReserveHeld { bytes }, ReserveOther { bytes }] {
                assert_eq!(g.check(&live(), op, 12, |_| Err(Forbidden)), Err(Forbidden));
                assert_eq!(g.check(&live(), op, 12, allow), Err(InvalidSize));
            }
        }
        assert_eq!((g.held_floor, g.version_floor, g.last_now), (0, 0, 0));
    }

    #[test]
    fn security_permissions_match_the_canonical_catalog() {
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
        assert_eq!(expected, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn direct_security_writer_requires_exact_permissions_and_matching_scope() {
        let session = (ActorId::new(3).unwrap(), Generation(5));
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from([WRITE.to_owned(), "users.read".to_owned()]);
        let mut access = Access {
            user: session,
            admin: session,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
        };
        let verify = |a: &Access<'_>| a.require_direct_user(7, |_| false);
        assert_eq!(verify(&access), Ok(()));
        let zero = (session.0, Generation(0));
        for invalid in [
            Access {
                direct: false,
                ..access
            },
            Access {
                admin: (ActorId::new(4).unwrap(), session.1),
                ..access
            },
            Access {
                admin: (session.0, Generation(6)),
                ..access
            },
            Access {
                user: zero,
                admin: zero,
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
                unconfined: false,
                ..access
            },
            Access { roles: 0, ..access },
            Access {
                classes: None,
                ..access
            },
        ] {
            assert_eq!(invalid.require_direct_user(7, |_| true), Err(Forbidden));
        }
        for bad in [vec![], vec!["audit"], vec!["security", "system"]] {
            let set = bad.into_iter().map(str::to_owned).collect();
            assert_eq!(
                verify(&Access {
                    classes: Some(&set),
                    ..access
                }),
                Err(Forbidden)
            );
        }
        for bad in [
            "users.impersonate",
            "compliance.write.more",
            "audit.export",
            "users.create",
        ] {
            let set = BTreeSet::from([WRITE.to_owned(), bad.to_owned()]);
            assert_eq!(
                verify(&Access {
                    permissions: &set,
                    ..access
                }),
                Err(Forbidden)
            );
        }
        let read = BTreeSet::from(["compliance.read".to_owned()]);
        assert_eq!(
            verify(&Access {
                permissions: &read,
                ..access
            }),
            Err(Forbidden)
        );
        for (roles, scope) in [(2, Some(7)), (1, None)] {
            access.roles = roles;
            access.admin_scope = scope;
            assert_eq!(verify(&access), Err(Forbidden));
            assert_eq!(
                access.require_direct_user(7, |keys| keys == [WRITE]),
                Ok(())
            );
        }
    }
}
