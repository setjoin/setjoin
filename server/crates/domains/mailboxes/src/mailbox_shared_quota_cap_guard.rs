//! Administrative quota preflight for a shared primary mailbox. Keep one guard
//! per server-issued binding across attempts. Rotate generation on release of
//! protection or loss of state. Recheck reach, usage and policy under the
//! reducer's write lock. A decision grants no delivery rights or reservation.
#![forbid(unsafe_code)]

pub use crate::mailbox_quota::Disposition;
pub use crate::mailbox_quota_warn_guard::{Binding, State, MAX_QUOTA_BYTES};
pub use crate::recoverable_items::Hold;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.
const MAX_ROLES: usize = 256;

// System column of admin-identity's private PERM_CLASSES, including shared
// reads. The parity test below checks the complete column.
const SYSTEM_PERMISSIONS: &[&str] = &[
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

/// Inclusive byte thresholds. The most restrictive tier wins ties.
#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    pub issue_warning: u64,
    pub prohibit_send: u64,
    pub prohibit_send_receive: u64,
}

impl Policy {
    fn validate(self, binding: Binding, ceiling: u64) -> Result<(), Denial> {
        if self.binding != binding {
            return Err(Denial::Forbidden);
        }
        if self.issue_warning == 0
            || self.issue_warning > self.prohibit_send
            || self.prohibit_send > self.prohibit_send_receive
            || self.prohibit_send_receive > ceiling
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn disposition(self, projected: u64) -> Disposition {
        if projected >= self.prohibit_send_receive {
            Disposition::DenyAll
        } else if projected >= self.prohibit_send {
            Disposition::DenySend
        } else if projected >= self.issue_warning {
            Disposition::Warn
        } else {
            Disposition::Allow
        }
    }
}

/// Disjoint counters. Retained copies may outlive a hold.
#[derive(Clone, Copy)]
pub struct Usage {
    pub active_bytes: u64,
    pub held_bytes: u64,
}

/// Trusted live evidence. Forward known protections even on partial reads.
/// Only explicit clearance and confirmed shared mailbox reach allow writes.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub state: State,
    pub shared_tag: bool,
    pub hold: Option<Hold>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub policy: Option<Policy>,
    pub usage: Option<Usage>,
}

#[derive(Clone, Copy)]
pub enum Operation {
    /// A send without a stored copy still checks current usage.
    Send {
        sent_copy_bytes: u64,
    },
    Receive {
        bytes: u64,
    },
    /// The replacement may cap usage exactly at the retained or occupied
    /// byte count. At that limit both sending and receiving are prohibited.
    ChangePolicy(Policy),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Decision {
    pub projected_bytes: u64,
    pub disposition: Disposition,
}

/// Internal reasons only. Return a uniform refusal to untrusted callers.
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
    Overflow,
    HeldUsage,
    SendProhibited,
    SendReceiveProhibited,
}

#[derive(Clone, Copy)]
struct Access<'a> {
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

impl Access<'_> {
    fn require_direct_user(
        self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        let [permission] = crate::USERS_CREATE;
        let expected = "system";
        if self.user != (binding.actor_id, binding.generation)
            || self.admin != self.user
            || self.domain != Some(tenant)
            || !self.direct
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || !(1..=MAX_ROLES).contains(&self.roles)
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            || !self.permissions.contains(permission)
            // An unrelated role must never lift the writer's OU confinement.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[permission]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct MailboxSharedQuotaCapGuard {
    binding: Binding,
    ceiling_bytes: u64,
    held_floor: u64,
    last_now: i64,
    terminal: Option<Denial>,
}

impl MailboxSharedQuotaCapGuard {
    /// Pin the tenant ceiling independently of the mutable quota policy.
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

    /// Record matching evidence without a clock or session. Stronger fences
    /// supersede weaker ones. A clear snapshot cannot reopen this generation.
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

    /// Use fresh sealed principals from the same direct session.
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
            || live.hold != Some(Hold::None)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let mut policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.binding, self.ceiling_bytes)?;
        let added = match operation {
            Operation::Send { sent_copy_bytes } => sent_copy_bytes,
            Operation::Receive { bytes: 0 } => return Err(Denial::InvalidUsage),
            Operation::Receive { bytes } => bytes,
            Operation::ChangePolicy(next) => {
                next.validate(self.binding, self.ceiling_bytes)?;
                policy = next;
                0
            }
        };
        let usage = live.usage.ok_or(Denial::Unavailable)?;
        let held_floor = self.held_floor.max(usage.held_bytes);
        let used = usage
            .active_bytes
            .checked_add(held_floor)
            .ok_or(Denial::Overflow)?;
        let projected_bytes = used.checked_add(added).ok_or(Denial::Overflow)?;
        if used > MAX_QUOTA_BYTES {
            return Err(Denial::InvalidUsage);
        }

        // A valid observation counts even on a quota refusal. A later stale
        // counter cannot reclaim retained bytes within this generation.
        self.held_floor = held_floor;
        self.last_now = now;
        if policy.prohibit_send_receive < held_floor {
            return Err(Denial::HeldUsage);
        }
        let disposition = policy.disposition(projected_bytes);
        match (operation, disposition) {
            (Operation::ChangePolicy(_), _) if projected_bytes == policy.prohibit_send_receive => {}
            (_, Disposition::DenyAll) => return Err(Denial::SendReceiveProhibited),
            (Operation::Send { .. }, Disposition::DenySend) => {
                return Err(Denial::SendProhibited);
            }
            _ => {}
        }
        Ok(Decision {
            projected_bytes,
            disposition,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::MailboxId;

    const SEND: Operation = Operation::Send { sent_copy_bytes: 0 };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(11).unwrap(),
            actor_id: ActorId::new(13).unwrap(),
            generation: Generation(17),
        }
    }

    fn policy(issue_warning: u64, prohibit_send: u64, prohibit_send_receive: u64) -> Policy {
        Policy {
            binding: binding(),
            issue_warning,
            prohibit_send,
            prohibit_send_receive,
        }
    }

    fn live() -> Snapshot {
        Snapshot {
            binding: binding(),
            state: State::Active,
            shared_tag: true,
            hold: Some(Hold::None),
            immutable: Some(false),
            locked: Some(false),
            policy: Some(policy(60, 80, 100)),
            usage: Some(Usage {
                active_bytes: 30,
                held_bytes: 20,
            }),
        }
    }

    fn guard() -> MailboxSharedQuotaCapGuard {
        MailboxSharedQuotaCapGuard::new(binding(), 100).unwrap()
    }

    fn allow(_: Binding) -> Result<(), Denial> {
        Ok(())
    }

    fn no_lookup(_: Binding) -> Result<(), Denial> {
        unreachable!("unexpected grant lookup")
    }

    #[test]
    fn system_grants_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let canonical: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(canonical, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    fn set(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn only_direct_same_tenant_system_writers_can_pass() {
        let b = binding();
        let valid = Access {
            user: (b.actor_id, b.generation),
            admin: (b.actor_id, b.generation),
            domain: Some(b.tenant_id),
            direct: true,
            admin_scope: Some(b.tenant_id),
            unconfined: true,
            roles: 1,
            classes: Some(&set(&["system"])),
            permissions: &set(&["users.read", "users.create"]),
        };
        let check = |a: Access<'_>| a.require_direct_user(b, |_| unreachable!());
        assert_eq!(check(valid), Ok(()));
        let other = (ActorId::new(14).unwrap(), b.generation);
        let stale = (b.actor_id, Generation(0));
        for invalid in [
            Access {
                user: other,
                admin: other,
                ..valid
            },
            Access {
                admin: other,
                ..valid
            },
            Access {
                user: stale,
                admin: stale,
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
                direct: false,
                ..valid
            },
            Access {
                admin_scope: Some(8),
                ..valid
            },
            Access {
                unconfined: false,
                ..valid
            },
            Access { roles: 0, ..valid },
            Access {
                roles: MAX_ROLES + 1,
                ..valid
            },
            Access {
                classes: None,
                ..valid
            },
            Access {
                classes: Some(&set(&[])),
                ..valid
            },
            Access {
                classes: Some(&set(&["system.extra"])),
                ..valid
            },
            Access {
                classes: Some(&set(&["system", "audit"])),
                ..valid
            },
        ] {
            assert_eq!(check(invalid), Err(Denial::Forbidden));
        }
        for permissions in [
            set(&["users.read"]),
            set(&["users.create.extra"]),
            set(&["users.create", "users.impersonate"]),
            set(&["users.create", "users.suspend"]),
            set(&["users.create", "audit.read"]),
            set(&["users.create", "users.unknown"]),
        ] {
            assert_eq!(
                check(Access {
                    permissions: &permissions,
                    ..valid
                }),
                Err(Denial::Forbidden)
            );
        }
        for restricted in [
            Access { roles: 2, ..valid },
            Access {
                admin_scope: None,
                ..valid
            },
        ] {
            assert_eq!(
                restricted.require_direct_user(b, |wanted| wanted.contains(&"users.read")),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                restricted.require_direct_user(b, |wanted| wanted == ["users.create"]),
                Ok(())
            );
        }
    }

    #[test]
    fn only_matching_evidence_can_read_or_change_a_fence() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                MailboxSharedQuotaCapGuard::new(invalid, 100).err(),
                Some(Denial::Forbidden)
            );
        }
        for ceiling in [0, MAX_QUOTA_BYTES + 1, u64::MAX] {
            assert_eq!(
                MailboxSharedQuotaCapGuard::new(b, ceiling).err(),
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
                generation: Generation(18),
                ..b
            },
            Binding {
                generation: Generation(0),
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
            let wrong = Policy {
                binding: foreign,
                ..policy(60, 80, 100)
            };
            assert_eq!(
                g.check(
                    &Snapshot {
                        policy: Some(wrong),
                        ..live()
                    },
                    SEND,
                    0,
                    no_lookup
                ),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                g.check(&live(), Operation::ChangePolicy(wrong), 0, allow),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                g.observe(&Snapshot {
                    state: State::Revoked,
                    ..live()
                }),
                Err(Denial::Revoked)
            );
            assert_eq!(g.check(&other, SEND, -1, no_lookup), Err(Denial::Forbidden));
            assert_eq!(g.observe(&live()), Err(Denial::Revoked));
        }
    }

    #[test]
    fn stronger_fences_win_even_with_partial_evidence_and_no_clock_or_grant() {
        let mut g = guard();
        let revoked = Snapshot {
            state: State::Revoked,
            shared_tag: false,
            policy: None,
            usage: None,
            hold: None,
            immutable: None,
            locked: None,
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
        for (evidence, reason) in [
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
                fresh.check(&evidence, SEND, i64::MAX, no_lookup),
                Err(reason)
            );
            assert_eq!(fresh.check(&live(), SEND, 0, no_lookup), Err(reason));
            assert_eq!(g.observe(&evidence), Err(reason));
            assert_eq!(g.observe(&revoked), Err(reason));
            let transient = Snapshot {
                state: State::Quarantined,
                ..live()
            };
            assert_eq!(g.check(&transient, SEND, -1, no_lookup), Err(reason));
            assert_eq!((g.held_floor, g.last_now), (0, 0));
        }
    }

    #[test]
    fn protection_blocks_shrink_and_cannot_be_cleared_by_stale_policy() {
        let shrink = Operation::ChangePolicy(policy(10, 15, 19));
        for (protected, reason) in [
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
            assert!(g.check(&live(), SEND, 1, allow).is_ok());
            assert_eq!(g.check(&protected, shrink, 2, no_lookup), Err(reason));
            assert_eq!(g.check(&live(), shrink, 3, no_lookup), Err(reason));
            assert_eq!((g.held_floor, g.last_now), (20, 1));
        }
    }

    #[test]
    fn transient_or_missing_evidence_denies_only_the_current_attempt() {
        let mut g = guard();
        for incomplete in [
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
                g.check(&incomplete, SEND, MAX_TIME, allow),
                Err(Denial::Unavailable)
            );
        }
        assert!(g.check(&live(), SEND, 0, allow).is_ok());
    }

    #[test]
    fn projected_usage_distinguishes_warning_send_only_and_full_prohibition() {
        let mut g = guard();
        let receive = |bytes| Operation::Receive { bytes };
        let send = |sent_copy_bytes| Operation::Send { sent_copy_bytes };
        for (operation, projected_bytes, disposition) in [
            (SEND, 50, Disposition::Allow),
            (receive(9), 59, Disposition::Allow),
            (send(10), 60, Disposition::Warn),
            (receive(29), 79, Disposition::Warn),
            (receive(30), 80, Disposition::DenySend),
            (receive(49), 99, Disposition::DenySend),
        ] {
            assert_eq!(
                g.check(&live(), operation, 0, allow),
                Ok(Decision {
                    projected_bytes,
                    disposition
                })
            );
        }
        assert_eq!(
            g.check(&live(), send(30), 0, allow),
            Err(Denial::SendProhibited)
        );
        for operation in [send(50), receive(50), receive(51)] {
            assert_eq!(
                g.check(&live(), operation, 0, allow),
                Err(Denial::SendReceiveProhibited)
            );
        }
        for (tiers, expected) in [
            (policy(50, 50, 100), Denial::SendProhibited),
            (policy(50, 50, 50), Denial::SendReceiveProhibited),
        ] {
            let s = Snapshot {
                policy: Some(tiers),
                ..live()
            };
            assert_eq!(g.check(&s, SEND, 0, allow), Err(expected));
        }
    }

    #[test]
    fn invalid_inputs_and_refused_authority_never_poison_usage_or_clock() {
        let mut g = guard();
        assert!(g.check(&live(), SEND, 4, allow).is_ok());
        let larger = Snapshot {
            usage: Some(Usage {
                active_bytes: 0,
                held_bytes: 40,
            }),
            ..live()
        };
        for now in [-1, 3, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                g.check(&larger, SEND, now, allow),
                Err(Denial::InvalidTime)
            );
        }
        for invalid in [
            policy(0, 80, 100),
            policy(81, 80, 100),
            policy(60, 90, 89),
            policy(60, 80, 101),
            policy(60, 80, u64::MAX),
        ] {
            let s = Snapshot {
                policy: Some(invalid),
                ..larger
            };
            assert_eq!(
                g.check(
                    &s,
                    Operation::ChangePolicy(policy(60, 80, 100)),
                    MAX_TIME,
                    allow
                ),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(
                g.check(
                    &larger,
                    Operation::ChangePolicy(invalid),
                    MAX_TIME,
                    allow
                ),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(
            g.check(
                &Snapshot {
                    policy: None,
                    ..larger
                },
                SEND,
                MAX_TIME,
                allow
            ),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(
            g.check(
                &larger,
                Operation::Receive { bytes: 0 },
                MAX_TIME,
                allow
            ),
            Err(Denial::InvalidUsage)
        );
        let overflow = Snapshot {
            usage: Some(Usage {
                active_bytes: u64::MAX,
                held_bytes: 40,
            }),
            ..larger
        };
        assert_eq!(
            g.check(&overflow, SEND, MAX_TIME, allow),
            Err(Denial::Overflow)
        );
        let deny = |_: Binding| Err(Denial::Forbidden);
        for (snap, op, ts) in [
            (overflow, SEND, MAX_TIME),
            (
                live(),
                Operation::ChangePolicy(policy(60, 80, u64::MAX)),
                MAX_TIME,
            ),
            (live(), SEND, -1),
            (
                Snapshot {
                    usage: None,
                    ..live()
                },
                SEND,
                MAX_TIME,
            ),
        ] {
            assert_eq!(g.check(&snap, op, ts, deny), Err(Denial::Forbidden));
        }
        let unrepresentable = Snapshot {
            usage: Some(Usage {
                active_bytes: 0,
                held_bytes: MAX_QUOTA_BYTES + 1,
            }),
            ..larger
        };
        assert_eq!(
            g.check(&unrepresentable, SEND, MAX_TIME, no_lookup),
            Err(Denial::InvalidUsage)
        );
        for op in [
            Operation::Receive { bytes: u64::MAX },
            Operation::Send {
                sent_copy_bytes: u64::MAX,
            },
        ] {
            assert_eq!(
                g.check(&larger, op, MAX_TIME, no_lookup),
                Err(Denial::Overflow)
            );
        }
        assert_eq!(
            g.check(&larger, SEND, MAX_TIME, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!((g.held_floor, g.last_now), (20, 4));
        assert!(g.check(&live(), SEND, 4, allow).is_ok());
    }

    #[test]
    fn quota_refusal_preserves_retained_copies_even_after_usage_drops() {
        let mut g = guard();
        let change = |cap| Operation::ChangePolicy(policy(10, 15, cap));
        assert_eq!(
            g.check(&live(), change(19), 1, allow),
            Err(Denial::HeldUsage)
        );
        assert_eq!(
            g.check(&live(), change(49), 2, allow),
            Err(Denial::SendReceiveProhibited)
        );
        let stale = Snapshot {
            usage: Some(Usage {
                active_bytes: 0,
                held_bytes: 0,
            }),
            ..live()
        };
        assert_eq!(
            g.check(&stale, change(19), 3, allow),
            Err(Denial::HeldUsage)
        );
        assert_eq!(
            g.check(&stale, change(20), 3, allow),
            Ok(Decision {
                projected_bytes: 20,
                disposition: Disposition::DenyAll,
            })
        );
    }
}
