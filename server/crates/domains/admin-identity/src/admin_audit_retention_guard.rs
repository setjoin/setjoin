//! In-memory preflight for admin log retention. Serialize one tenant floor
//! across all streams and actors, and keep one guard per server-issued binding.
//! Replay durable stream protections on every new binding. Persist stronger
//! evidence even on refusal. Recheck under lock and audit changes atomically.
//! A purge check never overrides append-only storage or authorizes direct SQL.
//! Times are trusted UTC Unix seconds. Map internal denials to a uniform refusal.
#![forbid(unsafe_code)]

use crate::{just_in_time_approval_guard::Role, roles};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const WRITE: &str = "compliance.write";
const DAY: i64 = 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_DAYS: i64 = MAX_UNIX_SECONDS / DAY;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub log_stream_id: i64,
    pub actor_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub min_retention_days: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    Quarantined,
    /// Includes confirmed wipe, clone or replay revocations.
    Revoked,
}

/// Complete server evidence. Report protections even if policy is unavailable.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub state: State,
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub enum Action {
    SetMinimum {
        min_retention_days: i64,
    },
    MakeImmutable,
    /// Only events strictly older than this exclusive cutoff.
    ManualPurge {
        before: i64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Quarantined,
    InvalidTime,
    InvalidPolicy,
    Downgrade,
    RetentionActive,
}

/// Trusted tenant checkpoint, independent of any actor's lifetime.
pub struct TenantRetention {
    tenant_id: i64,
    ceiling_days: i64,
    held_floor: i64,
    last_now: i64,
}

impl TenantRetention {
    /// Restore from durable state. Use the tenant minimum and time zero at creation.
    pub fn new(
        tenant_id: i64,
        ceiling_days: i64,
        held_floor: i64,
        last_now: i64,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_DAYS).contains(&ceiling_days) || !(1..=ceiling_days).contains(&held_floor) {
            return Err(Denial::InvalidPolicy);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&last_now) {
            return Err(Denial::InvalidTime);
        }
        Ok(Self {
            tenant_id,
            ceiling_days,
            held_floor,
            last_now,
        })
    }

    pub fn held_floor(&self) -> i64 {
        self.held_floor
    }

    pub fn last_now(&self) -> i64 {
        self.last_now
    }
}

// Only the sealed principals supply these facts at the public boundary.
struct Session<'a> {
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

impl Session<'_> {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        if !self.direct
            || self.domain != Some(tenant)
            || self.user != (binding.actor_id, binding.generation)
            || self.admin != self.user
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        &self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        let expected = "security";
        // Role::new checks the exact, parity-tested mirror of roles::PERM_CLASSES.
        // Every grant must be compatible, including shared reads.
        if self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > roles::ALL_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.iter().any(|p| Role::new(expected, &[p.as_str()]).is_err())
            // Log retention and prune require global compliance.write. An
            // unrelated unrestricted role cannot lift an OU-only writer.
            || self.admin_scope.is_some()
            || !global_any(&[WRITE])
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct AdminAuditRetentionGuard {
    binding: Binding,
    terminal: Option<Denial>,
}

impl AdminAuditRetentionGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.log_stream_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            terminal: None,
        })
    }

    /// Record matching terminal evidence without a clock or session. A clear
    /// snapshot cannot release a fence. Success alone grants no authority.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.state == State::Revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        Ok(())
    }

    /// Check exactly this action against fresh evidence and same-session principals.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        tenant: &mut TenantRetention,
        live: Live,
        action: Action,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(tenant, live, action, now, |binding| {
            Session {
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
            .authorize(binding, |keys| admin.global_any(keys))
        })
    }

    fn check(
        &mut self,
        tenant: &mut TenantRetention,
        live: Live,
        action: Action,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        let observation = self.observe(live);
        // Keep matching evidence even if the wrong tenant checkpoint was supplied.
        if tenant.tenant_id != self.binding.tenant_id {
            return Err(Denial::Forbidden);
        }
        observation?;
        if !(tenant.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let days = policy.min_retention_days;
        let allowed = 1..=tenant.ceiling_days;
        if policy.tenant_id != tenant.tenant_id || !allowed.contains(&days) {
            return Err(Denial::InvalidPolicy);
        }
        if days < tenant.held_floor {
            return Err(Denial::Downgrade);
        }
        let next = match action {
            Action::SetMinimum { min_retention_days } => {
                if !allowed.contains(&min_retention_days) {
                    return Err(Denial::InvalidPolicy);
                }
                if min_retention_days < days {
                    Err(Denial::Downgrade)
                } else {
                    Ok(min_retention_days)
                }
            }
            Action::MakeImmutable => Ok(days),
            Action::ManualPurge { before } => {
                if !(0..=now).contains(&before) {
                    return Err(Denial::InvalidTime);
                }
                let age = days.checked_mul(DAY).ok_or(Denial::InvalidPolicy)?;
                let cutoff = now.checked_sub(age).ok_or(Denial::InvalidTime)?;
                if before > cutoff {
                    Err(Denial::RetentionActive)
                } else {
                    Ok(days)
                }
            }
        };
        authorize(self.binding)?;
        // Preserve a verified stronger live minimum even when the requested
        // downgrade or premature purge is denied. Never store a rejected proposal.
        match next {
            Ok(floor) => tenant.held_floor = floor,
            Err(reason) => {
                tenant.held_floor = days;
                return Err(reason);
            }
        }
        tenant.last_now = now;
        if matches!(action, Action::MakeImmutable) {
            self.terminal = Some(Denial::Immutable);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PURGE: Action = Action::ManualPurge { before: DAY };

    fn tenant() -> TenantRetention {
        TenantRetention::new(7, 30, 2, 0).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            log_stream_id: 9,
            actor_id: ActorId::new(3).unwrap(),
            generation: Generation(2),
        }
    }

    fn live(days: i64) -> Live {
        Live {
            binding: binding(),
            legal_hold: false,
            immutable: false,
            locked: false,
            state: State::Active,
            policy: Some(Policy {
                tenant_id: 7,
                min_retention_days: days,
            }),
        }
    }

    fn set(min_retention_days: i64) -> Action {
        Action::SetMinimum { min_retention_days }
    }

    fn guard() -> AdminAuditRetentionGuard {
        AdminAuditRetentionGuard::new(binding()).unwrap()
    }

    fn allow(b: Binding) -> Result<(), Denial> {
        assert!(b == binding());
        Ok(())
    }

    fn no_lookup(_: Binding) -> Result<(), Denial> {
        panic!("unexpected authorization lookup")
    }

    fn keys(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|s| (*s).to_owned()).collect()
    }

    fn session<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Session<'a> {
        let b = binding();
        let principal = (b.actor_id, b.generation);
        Session {
            user: principal,
            admin: principal,
            domain: Some(b.tenant_id),
            direct: true,
            admin_scope: None,
            unconfined: true,
            roles: 1,
            classes: Some(classes),
            permissions,
        }
    }

    #[test]
    fn direct_matching_principals_and_enforced_security_class_are_required() {
        let classes = keys(&["security"]);
        let grants = keys(&[WRITE]);
        let s = session(&classes, &grants);
        let other = (ActorId::new(4).unwrap(), s.user.1);
        let stale = (s.user.0, Generation(1));
        for invalid in [
            Session {
                user: other,
                admin: other,
                ..s
            },
            Session { admin: other, ..s },
            Session {
                user: stale,
                admin: stale,
                ..s
            },
            Session { admin: stale, ..s },
            Session { domain: None, ..s },
            Session {
                domain: Some(8),
                ..s
            },
            Session { direct: false, ..s },
            Session {
                admin_scope: Some(8),
                ..s
            },
            Session {
                admin_scope: Some(7),
                ..s
            },
            Session {
                unconfined: false,
                ..s
            },
            Session { roles: 0, ..s },
            Session { classes: None, ..s },
        ] {
            assert_eq!(
                invalid.authorize(binding(), |_| panic!()),
                Err(Denial::Forbidden)
            );
        }
        for invalid in [
            keys(&[]),
            keys(&["Security"]),
            keys(&["audit"]),
            keys(&["system"]),
            keys(&["security", "audit"]),
        ] {
            assert_eq!(
                session(&invalid, &grants).authorize(binding(), |_| panic!()),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn an_unrelated_global_role_cannot_lift_an_ou_only_writer() {
        let classes = keys(&["security"]);
        let grants = keys(&[
            WRITE,
            "users.read",
            "compliance.read",
            "exchange.assessment.decide",
        ]);
        let mut s = session(&classes, &grants);
        for roles in [1, 2] {
            s.roles = roles;
            assert_eq!(
                s.authorize(binding(), |wanted| wanted == ["compliance.write"]),
                Ok(())
            );
            assert_eq!(
                s.authorize(binding(), |wanted| wanted == ["users.read"]),
                Err(Denial::Forbidden)
            );
        }
        for invalid in [
            keys(&["security.write"]),
            keys(&["compliance.write.extra"]),
            keys(&[WRITE, "users.impersonate"]),
            keys(&[WRITE, "audit.export"]),
            keys(&[WRITE, "users.create"]),
            keys(&[WRITE, "compliance.*"]),
            keys(&[WRITE, "compliance.write\u{fe0f}"]),
        ] {
            assert_eq!(
                session(&classes, &invalid).authorize(binding(), |_| panic!()),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn reject_invalid_bindings_and_never_disclose_or_import_foreign_fences() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                log_stream_id: -1,
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                AdminAuditRetentionGuard::new(invalid),
                Err(Denial::Forbidden)
            ));
        }
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding {
                log_stream_id: 10,
                ..b
            },
            Binding {
                actor_id: ActorId::new(4).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(1),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            let mut g = guard();
            let wrong = Live {
                binding: foreign,
                legal_hold: true,
                ..live(2)
            };
            assert_eq!(g.observe(wrong), Err(Denial::Forbidden));
            assert_eq!(g.observe(live(2)), Ok(()));
            assert_eq!(
                g.observe(Live {
                    locked: true,
                    ..live(2)
                }),
                Err(Denial::Locked)
            );
            assert_eq!(
                g.check(&mut tenant(), wrong, PURGE, -1, no_lookup),
                Err(Denial::Forbidden)
            );
            assert_eq!(g.observe(live(2)), Err(Denial::Locked));
        }
    }

    #[test]
    fn terminal_priority_survives_clear_snapshots_quarantine_and_bad_inputs() {
        let revoked = Live {
            state: State::Revoked,
            policy: None,
            ..live(2)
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
        let quarantined = Live {
            state: State::Quarantined,
            ..live(2)
        };
        let mut t = tenant();
        let mut g = guard();
        assert_eq!(g.observe(quarantined), Err(Denial::Quarantined));
        assert_eq!(g.check(&mut t, live(2), PURGE, 3 * DAY, allow), Ok(()));
        for (snapshot, reason) in [
            (revoked, Denial::Revoked),
            (locked, Denial::Locked),
            (immutable, Denial::Immutable),
            (held, Denial::LegalHold),
        ] {
            assert_eq!(guard().observe(snapshot), Err(reason));
            assert_eq!(g.check(&mut t, snapshot, PURGE, -1, no_lookup), Err(reason));
            assert_eq!(
                g.check(&mut t, quarantined, set(0), i64::MAX, no_lookup),
                Err(reason)
            );
            assert_eq!(
                g.check(&mut t, live(2), PURGE, 4 * DAY, no_lookup),
                Err(reason)
            );
            assert_eq!(g.observe(revoked), Err(reason));
        }
        assert_eq!((t.held_floor(), t.last_now()), (2, 3 * DAY));
    }

    #[test]
    fn wrong_checkpoint_hides_but_still_records_a_matching_hold() {
        let mut g = guard();
        let mut other = TenantRetention::new(8, 30, 2, 0).unwrap();
        let held = Live {
            legal_hold: true,
            ..live(3)
        };
        assert_eq!(
            g.check(&mut other, held, PURGE, 4 * DAY, no_lookup),
            Err(Denial::Forbidden)
        );
        assert_eq!((other.held_floor(), other.last_now()), (2, 0));
        assert_eq!(g.observe(live(2)), Err(Denial::LegalHold));
    }

    #[test]
    fn each_preservation_flag_alone_blocks_an_otherwise_due_purge() {
        for (snapshot, reason) in [
            (
                Live {
                    legal_hold: true,
                    ..live(2)
                },
                Denial::LegalHold,
            ),
            (
                Live {
                    immutable: true,
                    ..live(2)
                },
                Denial::Immutable,
            ),
            (
                Live {
                    locked: true,
                    ..live(2)
                },
                Denial::Locked,
            ),
        ] {
            let mut t = tenant();
            let mut g = guard();
            assert_eq!(
                g.check(&mut t, snapshot, PURGE, 3 * DAY, no_lookup),
                Err(reason)
            );
            assert_eq!(
                g.check(&mut t, live(2), PURGE, 3 * DAY, no_lookup),
                Err(reason)
            );
            assert_eq!((t.held_floor(), t.last_now()), (2, 0));
        }
    }

    #[test]
    fn invalid_checkpoints_are_never_clamped() {
        for (ceiling, floor) in [(0, 1), (MAX_DAYS + 1, 1), (30, 0), (30, 31), (30, i64::MAX)] {
            assert!(matches!(
                TenantRetention::new(7, ceiling, floor, 0),
                Err(Denial::InvalidPolicy)
            ));
        }
        for clock in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert!(matches!(
                TenantRetention::new(7, 30, 1, clock),
                Err(Denial::InvalidTime)
            ));
        }
        assert!(matches!(
            TenantRetention::new(-1, 30, 1, 0),
            Err(Denial::Forbidden)
        ));
    }

    #[test]
    fn invalid_policy_time_or_auth_never_poisons_floor_clock_or_lock() {
        let mut g = guard();
        let mut t = tenant();
        assert_eq!(g.check(&mut t, live(2), set(3), 1, allow), Ok(()));
        for bad in [i64::MIN, -1, 0, 31, i64::MAX] {
            assert_eq!(
                g.check(&mut t, live(bad), set(30), 2, no_lookup),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(
                g.check(&mut t, live(29), set(bad), 2, no_lookup),
                Err(Denial::InvalidPolicy)
            );
        }
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                min_retention_days: 29,
            }),
        ] {
            assert_eq!(
                g.check(&mut t, Live { policy, ..live(3) }, PURGE, 2, no_lookup),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check(&mut t, live(29), Action::MakeImmutable, now, no_lookup),
                Err(Denial::InvalidTime)
            );
        }
        for before in [-1, 3, i64::MAX] {
            assert_eq!(
                g.check(
                    &mut t,
                    live(29),
                    Action::ManualPurge { before },
                    2,
                    no_lookup
                ),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            g.check(&mut t, live(29), Action::MakeImmutable, 2, |_| Err(
                Denial::Forbidden
            )),
            Err(Denial::Forbidden)
        );
        assert_eq!((t.held_floor(), t.last_now()), (3, 1));
        assert_eq!(g.check(&mut t, live(3), set(3), 1, allow), Ok(()));
    }

    #[test]
    fn verified_minimum_survives_downgrades_and_changes_of_stream_or_actor() {
        let mut t = tenant();
        let mut g = guard();
        assert_eq!(
            g.check(&mut t, live(5), set(4), 0, allow),
            Err(Denial::Downgrade)
        );
        assert_eq!(t.held_floor(), 5);
        assert_eq!(g.check(&mut t, live(5), set(30), 1, allow), Ok(()));
        let other = Binding {
            log_stream_id: 10,
            actor_id: ActorId::new(4).unwrap(),
            generation: Generation(3),
            ..binding()
        };
        let mut second = AdminAuditRetentionGuard::new(other).unwrap();
        let stale = Live {
            binding: other,
            ..live(29)
        };
        for action in [set(29), PURGE] {
            assert_eq!(
                second.check(&mut t, stale, action, 31 * DAY, no_lookup),
                Err(Denial::Downgrade)
            );
        }
        assert_eq!((t.held_floor(), t.last_now()), (30, 1));
        assert_eq!(g.check(&mut t, live(30), set(30), 1, allow), Ok(()));
    }

    #[test]
    fn purge_requires_the_full_period_and_immutable_lock_cannot_be_cleared() {
        let mut t = tenant();
        let mut g = guard();
        let due = 4 * DAY;
        assert_eq!(
            g.check(&mut t, live(3), PURGE, due - 1, allow),
            Err(Denial::RetentionActive)
        );
        assert_eq!((t.held_floor(), t.last_now()), (3, 0));
        assert_eq!(g.check(&mut t, live(3), PURGE, due, allow), Ok(()));
        assert_eq!(
            g.check(&mut t, live(3), Action::MakeImmutable, due, allow),
            Ok(())
        );
        for action in [PURGE, set(30), Action::MakeImmutable] {
            assert_eq!(
                g.check(&mut t, live(3), action, due, no_lookup),
                Err(Denial::Immutable)
            );
        }
        assert_eq!(
            g.observe(Live {
                legal_hold: true,
                ..live(3)
            }),
            Err(Denial::LegalHold)
        );
    }
}
