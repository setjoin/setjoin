//! Administrative preflight for a shared mailbox's Online Archive. Keep one
//! guard per server-issued binding. Rotate the generation on guard loss or
//! release of protection. Recheck the complete snapshot under the reducer's
//! write lock. This check neither reserves space nor grants mailbox access.
#![forbid(unsafe_code)]

pub use crate::mailbox_quota_warn_guard::{Binding, State, MAX_QUOTA_BYTES};
pub use crate::recoverable_items::Hold;
use crate::shared_mailbox_automap::MAX_DISCOVERY_ROWS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub archive_quota_bytes: u64,
    /// Inclusive limit on additional mounts per actor. Zero disables automap.
    pub automap_cap: usize,
}

/// Complete, disjoint byte counters. Held copies can outlive the mailbox hold.
#[derive(Clone, Copy)]
pub struct Usage {
    pub active_bytes: u64,
    pub held_bytes: u64,
    /// Distinct additional mounts for this tenant and actor, including this
    /// mailbox if it is already mapped.
    pub automapped: usize,
}

/// Trusted directory and storage evidence. Forward known fences even on
/// partial reads. Only a complete read can attest clearance and active reach.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub state: State,
    pub shared_tag: bool,
    pub archive_enabled: bool,
    pub hold: Option<Hold>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub policy: Option<Policy>,
    pub usage: Option<Usage>,
}

#[derive(Clone, Copy)]
pub enum Operation {
    Archive {
        bytes: u64,
    },
    SetQuota {
        bytes: u64,
    },
    /// One new mount already eligible under shared_automap_guard.
    Automap,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Decision {
    pub projected_archive_bytes: u64,
    pub archive_quota_bytes: u64,
    pub projected_automapped: usize,
}

/// Internal reasons. Return a uniform refusal to untrusted clients.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    InvalidUsage,
    Overflow,
    HeldUsage,
    ArchiveQuota,
    AutomapCap,
}

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    sod: Option<&'a BTreeSet<String>>,
}

impl Access<'_> {
    fn require_direct_user(
        &self,
        binding: Binding,
        permitted: impl Fn(&str) -> bool,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        // The exact mailbox-write row of admin-identity's private PERM_CLASSES.
        let [permission] = crate::USERS_CREATE;
        let expected = "system";
        if self.user != (binding.actor_id, binding.generation)
            || self.admin != self.user
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.sod.is_none()
            || self.sod.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || permitted("users.impersonate")
            || !permitted(permission)
            // A second role can supply unconfined reach for an unrelated grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[permission]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct SharedArchiveQuotaGuard {
    binding: Binding,
    ceiling_bytes: u64,
    held_floor: u64,
    last_now: i64,
    terminal: Option<Denial>,
}

impl SharedArchiveQuotaGuard {
    /// Pin the tenant's archive ceiling independently of mutable mailbox policy.
    pub fn new(binding: Binding, ceiling_bytes: u64) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_QUOTA_BYTES).contains(&ceiling_bytes) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            ceiling_bytes,
            held_floor: 0,
            last_now: 0,
            terminal: None,
        })
    }

    /// Record protection even if no session or clock is available. A stronger
    /// fence supersedes an earlier one. Only a fresh binding can reopen writes.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        let held = matches!(live.hold, Some(Hold::Litigation | Hold::Discovery));
        for (present, reason) in [
            (held, Denial::LegalHold),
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

    /// Use fresh principals from the same session. All three operations are
    /// fenced for the lifetime of a protected or revoked binding.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        operation: Operation,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.check(live, operation, now, |binding| {
            Access {
                user: (user.user(), user.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
            }
            .require_direct_user(
                binding,
                |permission| admin.has_permission(permission),
                |wanted| admin.global_any(wanted),
            )
        })
    }

    fn check(
        &mut self,
        live: &Snapshot,
        operation: Operation,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<Decision, Denial> {
        self.observe(live)?;
        authorize(self.binding)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if live.state != State::Active
            || !live.shared_tag
            || !live.archive_enabled
            || live.hold != Some(Hold::None)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.tenant_id != self.binding.tenant_id {
            return Err(Denial::Forbidden);
        }
        let valid_quota = |bytes| (1..=self.ceiling_bytes).contains(&bytes);
        if !valid_quota(policy.archive_quota_bytes) || policy.automap_cap > MAX_DISCOVERY_ROWS {
            return Err(Denial::InvalidPolicy);
        }
        let usage = live.usage.ok_or(Denial::Unavailable)?;
        let mut archive_quota_bytes = policy.archive_quota_bytes;
        let mut added = 0;
        let mut projected_automapped = usage.automapped;
        match operation {
            Operation::Archive { bytes: 0 } => return Err(Denial::InvalidUsage),
            Operation::Archive { bytes } => added = bytes,
            Operation::SetQuota { bytes } => {
                if !valid_quota(bytes) {
                    return Err(Denial::InvalidPolicy);
                }
                archive_quota_bytes = bytes;
            }
            Operation::Automap => {
                projected_automapped = usage.automapped.checked_add(1).ok_or(Denial::Overflow)?;
            }
        }
        // Never credit apparent reclamation of held copies in this generation.
        let held_floor = self.held_floor.max(usage.held_bytes);
        let used = usage
            .active_bytes
            .checked_add(held_floor)
            .ok_or(Denial::Overflow)?;
        let projected_archive_bytes = used.checked_add(added).ok_or(Denial::Overflow)?;
        if used > MAX_QUOTA_BYTES {
            return Err(Denial::InvalidUsage);
        }
        self.held_floor = held_floor;
        self.last_now = now;
        if archive_quota_bytes < held_floor {
            return Err(Denial::HeldUsage);
        }
        if projected_archive_bytes > archive_quota_bytes {
            return Err(Denial::ArchiveQuota);
        }
        if projected_automapped > policy.automap_cap {
            return Err(Denial::AutomapCap);
        }
        Ok(Decision {
            projected_archive_bytes,
            archive_quota_bytes,
            projected_automapped,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::MailboxId;

    const POLICY: Policy = Policy {
        tenant_id: 7,
        archive_quota_bytes: 100,
        automap_cap: 2,
    };
    const USAGE: Usage = Usage {
        active_bytes: 60,
        held_bytes: 20,
        automapped: 1,
    };
    const SHRINK: Operation = Operation::SetQuota { bytes: 19 };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(11).unwrap(),
            actor_id: ActorId::new(13).unwrap(),
            generation: Generation(17),
        }
    }

    fn live() -> Snapshot {
        Snapshot {
            binding: binding(),
            state: State::Active,
            shared_tag: true,
            archive_enabled: true,
            hold: Some(Hold::None),
            immutable: Some(false),
            locked: Some(false),
            policy: Some(POLICY),
            usage: Some(USAGE),
        }
    }

    fn guard() -> SharedArchiveQuotaGuard {
        SharedArchiveQuotaGuard::new(binding(), 120).unwrap()
    }

    fn allow(_: Binding) -> Result<(), Denial> {
        Ok(())
    }

    fn no_lookup(_: Binding) -> Result<(), Denial> {
        unreachable!("unexpected authorization lookup")
    }

    #[test]
    fn binding_precedes_existing_and_incoming_fences() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                SharedArchiveQuotaGuard::new(bad, 100).err(),
                Some(Denial::Forbidden)
            );
        }
        for ceiling in [0, MAX_QUOTA_BYTES + 1] {
            assert_eq!(
                SharedArchiveQuotaGuard::new(b, ceiling).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding {
                mailbox_id: MailboxId::new(12).unwrap(),
                ..b
            },
            Binding {
                actor_id: ActorId::new(14).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(18),
                ..b
            },
        ] {
            let mut g = guard();
            let other = Snapshot {
                binding: foreign,
                hold: Some(Hold::Discovery),
                ..live()
            };
            assert_eq!(g.observe(&other), Err(Denial::Forbidden));
            assert_eq!(g.observe(&live()), Ok(()));
            assert_eq!(
                g.observe(&Snapshot {
                    state: State::Revoked,
                    ..live()
                }),
                Err(Denial::Revoked)
            );
            assert_eq!(
                g.check(&other, SHRINK, -1, no_lookup),
                Err(Denial::Forbidden)
            );
            assert_eq!(g.observe(&live()), Err(Denial::Revoked));
        }
    }

    #[test]
    fn strongest_matching_fence_survives_partial_reads_and_stale_clearance() {
        let revoked = Snapshot {
            state: State::Revoked,
            policy: None,
            usage: None,
            ..live()
        };
        let locked = Snapshot {
            locked: Some(true),
            ..revoked
        };
        let immutable = Snapshot {
            immutable: Some(true),
            ..locked
        };
        let mut g = guard();
        for (snapshot, expected) in [
            (revoked, Denial::Revoked),
            (locked, Denial::Locked),
            (immutable, Denial::Immutable),
            (
                Snapshot {
                    hold: Some(Hold::Litigation),
                    ..immutable
                },
                Denial::LegalHold,
            ),
            (
                Snapshot {
                    hold: Some(Hold::Discovery),
                    ..immutable
                },
                Denial::LegalHold,
            ),
        ] {
            let mut fresh = guard();
            assert_eq!(
                fresh.check(&snapshot, SHRINK, i64::MAX, no_lookup),
                Err(expected)
            );
            assert_eq!(fresh.check(&live(), SHRINK, 0, no_lookup), Err(expected));
            assert_eq!(g.observe(&snapshot), Err(expected));
            assert_eq!(g.check(&revoked, SHRINK, -1, no_lookup), Err(expected));
            assert_eq!(
                g.check(
                    &Snapshot {
                        state: State::Quarantined,
                        ..live()
                    },
                    SHRINK,
                    1,
                    no_lookup
                ),
                Err(expected)
            );
            assert_eq!((g.held_floor, g.last_now), (0, 0));
        }
    }

    #[test]
    fn individual_protections_block_shrinking_below_held_usage_and_cannot_be_cleared() {
        for (snapshot, reason) in [
            (
                Snapshot {
                    hold: Some(Hold::Litigation),
                    ..live()
                },
                Denial::LegalHold,
            ),
            (
                Snapshot {
                    hold: Some(Hold::Discovery),
                    ..live()
                },
                Denial::LegalHold,
            ),
            (
                Snapshot {
                    immutable: Some(true),
                    ..live()
                },
                Denial::Immutable,
            ),
            (
                Snapshot {
                    locked: Some(true),
                    ..live()
                },
                Denial::Locked,
            ),
        ] {
            let mut g = guard();
            assert!(g.check(&live(), Operation::Automap, 3, allow).is_ok());
            assert_eq!(g.check(&snapshot, SHRINK, 4, no_lookup), Err(reason));
            assert_eq!(
                g.check(&live(), Operation::SetQuota { bytes: 120 }, 5, no_lookup),
                Err(reason)
            );
            assert_eq!((g.held_floor, g.last_now), (20, 3));
        }
    }

    #[test]
    fn transient_or_incomplete_evidence_never_opens_or_permanently_closes_access() {
        let mut g = guard();
        for bad in [
            Snapshot {
                state: State::Quarantined,
                ..live()
            },
            Snapshot {
                state: State::Unavailable,
                ..live()
            },
            Snapshot {
                shared_tag: false,
                ..live()
            },
            Snapshot {
                archive_enabled: false,
                ..live()
            },
            Snapshot {
                hold: None,
                ..live()
            },
            Snapshot {
                immutable: None,
                ..live()
            },
            Snapshot {
                locked: None,
                ..live()
            },
            Snapshot {
                usage: None,
                ..live()
            },
        ] {
            assert_eq!(
                g.check(&bad, Operation::Automap, 9, allow),
                Err(Denial::Unavailable)
            );
        }
        assert!(g.check(&live(), Operation::Automap, 0, allow).is_ok());
    }

    #[test]
    fn checked_projections_charge_each_copy_once_and_enforce_both_caps() {
        let mut g = guard();
        let archive = |bytes| Operation::Archive { bytes };
        assert_eq!(
            g.check(&live(), archive(20), 1, allow),
            Ok(Decision {
                projected_archive_bytes: 100,
                archive_quota_bytes: 100,
                projected_automapped: 1,
            })
        );
        for (op, reason) in [
            (archive(0), Denial::InvalidUsage),
            (archive(21), Denial::ArchiveQuota),
            (archive(u64::MAX), Denial::Overflow),
            (Operation::SetQuota { bytes: 79 }, Denial::ArchiveQuota),
            (SHRINK, Denial::HeldUsage),
        ] {
            assert_eq!(g.check(&live(), op, 2, allow), Err(reason));
        }
        for bytes in [80, 120] {
            assert_eq!(
                g.check(&live(), Operation::SetQuota { bytes }, 2, allow)
                    .unwrap()
                    .archive_quota_bytes,
                bytes
            );
        }
        let mut s = live();
        assert_eq!(
            g.check(&s, Operation::Automap, 2, allow)
                .unwrap()
                .projected_automapped,
            2
        );
        for (cap, count, reason) in [
            (0, 0, Denial::AutomapCap),
            (2, 2, Denial::AutomapCap),
            (2, usize::MAX, Denial::Overflow),
        ] {
            s.policy = Some(Policy {
                automap_cap: cap,
                ..POLICY
            });
            s.usage = Some(Usage {
                automapped: count,
                ..USAGE
            });
            assert_eq!(g.check(&s, Operation::Automap, 2, allow), Err(reason));
        }
        s = live();
        s.usage = Some(Usage {
            active_bytes: u64::MAX,
            ..USAGE
        });
        assert_eq!(
            g.check(&s, Operation::Automap, 2, allow),
            Err(Denial::Overflow)
        );
        assert_eq!((g.held_floor, g.last_now), (20, 2));
    }

    #[test]
    fn unrepresentable_usage_cannot_raise_the_held_floor_or_clock() {
        let mut g = SharedArchiveQuotaGuard::new(binding(), MAX_QUOTA_BYTES).unwrap();
        let op = Operation::SetQuota {
            bytes: MAX_QUOTA_BYTES,
        };
        for (active_bytes, held_bytes) in [(0, MAX_QUOTA_BYTES + 1), (1, MAX_QUOTA_BYTES)] {
            let invalid = Snapshot {
                usage: Some(Usage {
                    active_bytes,
                    held_bytes,
                    ..USAGE
                }),
                ..live()
            };
            assert_eq!(
                g.check(&invalid, op, MAX_TIME, allow),
                Err(Denial::InvalidUsage)
            );
            assert_eq!((g.held_floor, g.last_now), (0, 0));
        }
        let exact = Snapshot {
            usage: Some(Usage {
                active_bytes: 1,
                held_bytes: MAX_QUOTA_BYTES - 1,
                ..USAGE
            }),
            ..live()
        };
        let decision = g.check(&exact, op, 1, allow).unwrap();
        assert_eq!(decision.projected_archive_bytes, MAX_QUOTA_BYTES);
    }

    #[test]
    fn retained_bytes_survive_stale_usage_but_denials_cannot_raise_the_floor_or_clock() {
        let mut g = guard();
        let op = Operation::SetQuota { bytes: 100 };
        assert!(g.check(&live(), op, 4, allow).is_ok());
        let larger = Snapshot {
            usage: Some(Usage {
                held_bytes: 30,
                ..USAGE
            }),
            ..live()
        };
        for now in [-1, 3, i64::MAX] {
            assert_eq!(g.check(&larger, op, now, allow), Err(Denial::InvalidTime));
        }
        for policy in [
            None,
            Some(Policy {
                archive_quota_bytes: 0,
                ..POLICY
            }),
            Some(Policy {
                archive_quota_bytes: 121,
                ..POLICY
            }),
            Some(Policy {
                automap_cap: MAX_DISCOVERY_ROWS + 1,
                ..POLICY
            }),
        ] {
            assert_eq!(
                g.check(&Snapshot { policy, ..larger }, op, MAX_TIME, allow),
                Err(Denial::InvalidPolicy)
            );
        }
        for bytes in [0, 121, u64::MAX] {
            assert_eq!(
                g.check(&larger, Operation::SetQuota { bytes }, MAX_TIME, allow),
                Err(Denial::InvalidPolicy)
            );
        }
        let foreign = Snapshot {
            policy: Some(Policy {
                tenant_id: 8,
                ..POLICY
            }),
            ..larger
        };
        assert_eq!(
            g.check(&foreign, op, MAX_TIME, allow),
            Err(Denial::Forbidden)
        );
        // Unauthorized caller fails closed before inspecting state, clock, or quotas.
        assert_eq!(
            g.check(&larger, SHRINK, -1, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            g.check(
                &Snapshot {
                    state: State::Unavailable,
                    ..larger
                },
                SHRINK,
                MAX_TIME,
                |_| Err(Denial::Forbidden)
            ),
            Err(Denial::Forbidden)
        );
        assert_eq!((g.held_floor, g.last_now), (20, 4));
        // Authorized quota/held-usage denial still ratchets held_floor and last_now
        // so a later stale snapshot cannot shrink below the observed held bytes.
        assert_eq!(
            g.check(&larger, Operation::SetQuota { bytes: 25 }, 5, allow),
            Err(Denial::HeldUsage)
        );
        assert_eq!((g.held_floor, g.last_now), (30, 5));
        let stale = Snapshot {
            usage: Some(Usage {
                active_bytes: 0,
                held_bytes: 0,
                automapped: 0,
            }),
            ..live()
        };
        assert_eq!(g.check(&stale, SHRINK, 5, allow), Err(Denial::HeldUsage));
        assert_eq!(
            g.check(&stale, Operation::SetQuota { bytes: 25 }, 5, allow),
            Err(Denial::HeldUsage)
        );
        assert_eq!(
            g.check(&stale, Operation::SetQuota { bytes: 30 }, 5, allow)
                .unwrap()
                .projected_archive_bytes,
            30
        );
    }

    #[test]
    fn direct_session_and_exact_enforced_system_class_precede_grant_lookups() {
        let b = binding();
        let system = BTreeSet::from(["system".to_owned()]);
        let valid = Access {
            user: (b.actor_id, b.generation),
            domain: Some(b.tenant_id),
            guest: false,
            impersonated: false,
            agent: false,
            admin: (b.actor_id, b.generation),
            admin_scope: Some(b.tenant_id),
            roles: 1,
            unconfined: true,
            sod: Some(&system),
        };
        let other = ActorId::new(14).unwrap();
        let empty = BTreeSet::new();
        let wrong = BTreeSet::from(["system.extra".to_owned()]);
        let mixed = BTreeSet::from(["system".to_owned(), "security".to_owned()]);
        for bad in [
            Access {
                user: (other, b.generation),
                admin: (other, b.generation),
                ..valid
            },
            Access {
                admin: (other, b.generation),
                ..valid
            },
            Access {
                user: (b.actor_id, Generation(0)),
                ..valid
            },
            Access {
                admin: (b.actor_id, Generation(18)),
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
                guest: true,
                ..valid
            },
            Access {
                impersonated: true,
                ..valid
            },
            Access {
                agent: true,
                ..valid
            },
            Access {
                admin_scope: Some(8),
                ..valid
            },
            Access { roles: 0, ..valid },
            Access {
                unconfined: false,
                ..valid
            },
            Access { sod: None, ..valid },
            Access {
                sod: Some(&empty),
                ..valid
            },
            Access {
                sod: Some(&wrong),
                ..valid
            },
            Access {
                sod: Some(&mixed),
                ..valid
            },
        ] {
            assert_eq!(
                bad.require_direct_user(b, |_| unreachable!(), |_| unreachable!()),
                Err(Denial::Forbidden)
            );
        }
        for grants in [
            &["users.create.extra"][..],
            &["users.impersonate"],
            &["users.create", "users.impersonate"],
            &["users.read"],
        ] {
            assert_eq!(
                valid.require_direct_user(b, |p| grants.contains(&p), |_| unreachable!()),
                Err(Denial::Forbidden)
            );
        }
        let permitted = |p: &str| p == "users.create";
        assert_eq!(
            valid.require_direct_user(b, permitted, |_| unreachable!()),
            Ok(())
        );
        for restricted in [
            Access { roles: 2, ..valid },
            Access {
                admin_scope: None,
                ..valid
            },
        ] {
            assert_eq!(
                restricted
                    .require_direct_user(b, permitted, |wanted| wanted.contains(&"users.read")),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                restricted.require_direct_user(b, permitted, |wanted| wanted == ["users.create"]),
                Ok(())
            );
        }
    }
}
