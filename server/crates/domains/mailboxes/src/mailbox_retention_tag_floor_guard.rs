//! Preflight a complete MRM catalog under the mailbox write lock. Supply the
//! committed inventory independently of the proposal, including disabled slots
//! with their effective inherited days. Retirements require separate review.
//! Keep one guard per trusted binding across retries. Restore durable fences
//! and minima on restart and rotate generation to release protection. The
//! reducer must recheck reach, actions and retention across writers. Admission
//! here never authorizes disposal or a change to the retention start.
#![forbid(unsafe_code)]

pub use crate::mailbox_retention_tag_cap_guard::{
    Binding, Denial, Policy, Snapshot, State, Tag as CurrentTag,
};
use crate::retention_tag_assign::{MAX_POLICY_TAGS, MAX_RETENTION_DAYS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_mime::header_folding_abuse_guard::validate_unfolded_value;
use std::collections::{BTreeSet, HashMap, HashSet};

const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.
const MAX_NAME_BYTES: usize = 200;
const MAX_ROLES: usize = 256;

// System column of admin-identity's private roles::PERM_CLASSES. Keep shared
// grants, and verify the projection against the source in the parity test.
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

/// A resolved post-change slot. Stable IDs identify tags across renames.
/// Names are borrowed for validation only and never enter guard state.
#[derive(Clone, Copy)]
pub struct Tag<'a> {
    pub binding: Binding,
    pub tag_id: i64,
    pub name: &'a str,
    pub effective_days: i64,
}

fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME_BYTES).contains(&name.len())
        && name.trim() == name
        && !name.chars().any(|c| c != ' ' && c.is_whitespace())
        && validate_unfolded_value(name).is_ok()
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
        let expected = "system";
        let [permission] = crate::USERS_CREATE;
        if !self.direct
            || self.user != (binding.actor_id, binding.generation)
            || self.admin != self.user
            || self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || !(1..=MAX_ROLES).contains(&self.roles)
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            || !self.permissions.contains(permission)
            // An unrelated role's reach cannot lift the writer's OU restriction.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[permission]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct MailboxRetentionTagFloorGuard {
    binding: Binding,
    ceiling_tags: usize,
    ceiling_days: i64,
    held_floor: i64,
    last_now: i64,
    terminal: Option<Denial>,
    admitted_days: HashMap<i64, i64>,
}

impl MailboxRetentionTagFloorGuard {
    /// Pin independently provisioned tenant limits for this generation.
    pub fn new(binding: Binding, ceiling_tags: usize, ceiling_days: i64) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_POLICY_TAGS).contains(&ceiling_tags)
            || !(1..=MAX_RETENTION_DAYS).contains(&ceiling_days)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            ceiling_tags,
            ceiling_days,
            held_floor: 0,
            last_now: 0,
            terminal: None,
            admitted_days: HashMap::new(),
        })
    }

    /// Forward matching evidence even on partial reads or failed logins.
    /// Report a terminal wipe, clone or replay for this binding as Revoked.
    /// A stronger reason supersedes an earlier fence. Success grants no access.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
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

    /// Require fresh principals from the same direct session. Only a confirmed
    /// empty catalog may supply an empty current inventory. Return a uniform
    /// refusal to untrusted callers regardless of the internal denial code.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        current: Option<&[CurrentTag]>,
        proposed: &[Tag<'_>],
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, current, proposed, now, |binding| {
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
        current: Option<&[CurrentTag]>,
        proposed: &[Tag<'_>],
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        authorize(self.binding)?;
        if live.state != State::Active
            || live.legal_hold != Some(false)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.binding
            || !(1..=self.ceiling_tags).contains(&policy.max_tags)
            || !(1..=self.ceiling_days).contains(&policy.min_retention_days)
            || policy.min_retention_days < self.held_floor
        {
            return Err(Denial::InvalidPolicy);
        }

        let current = current.ok_or(Denial::Unavailable)?;
        if current.len() > policy.max_tags || proposed.len() > policy.max_tags {
            return Err(Denial::TagLimit);
        }
        if proposed.is_empty() {
            return Err(Denial::InvalidTag);
        }
        let mut next = HashMap::new();
        next.try_reserve(proposed.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for tag in proposed {
            if tag.binding != self.binding
                || tag.tag_id <= 0
                || !(policy.min_retention_days..=self.ceiling_days).contains(&tag.effective_days)
                || !valid_name(tag.name)
                || next.insert(tag.tag_id, tag.effective_days).is_some()
            {
                return Err(Denial::InvalidTag);
            }
        }

        // Omitting or renaming a slot must not bypass a longer period, even
        // on the first check or a retry against an older storage snapshot.
        let preserves = |id: &i64, days: i64| next.get(id).is_some_and(|&new| new >= days);
        let mut seen = HashSet::new();
        seen.try_reserve(current.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for tag in current {
            if tag.binding != self.binding
                || tag.tag_id <= 0
                || !(1..=self.ceiling_days).contains(&tag.effective_days)
                || !seen.insert(tag.tag_id)
                || !preserves(&tag.tag_id, tag.effective_days)
            {
                return Err(Denial::InvalidTag);
            }
        }
        if self
            .admitted_days
            .iter()
            .any(|(id, &days)| !preserves(id, days))
        {
            return Err(Denial::InvalidTag);
        }

        self.admitted_days = next;
        self.held_floor = policy.min_retention_days;
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::MailboxId;
    use Denial::*;

    fn binding() -> Binding {
        Binding {
            tenant_id: 101,
            mailbox_id: MailboxId::new(202).unwrap(),
            actor_id: ActorId::new(303).unwrap(),
            generation: Generation(4),
        }
    }

    fn guard() -> MailboxRetentionTagFloorGuard {
        MailboxRetentionTagFloorGuard::new(binding(), 3, 90).unwrap()
    }

    fn live(days: i64) -> Snapshot {
        Snapshot {
            binding: binding(),
            state: State::Active,
            legal_hold: Some(false),
            immutable: Some(false),
            locked: Some(false),
            policy: Some(Policy {
                binding: binding(),
                max_tags: 2,
                min_retention_days: days,
            }),
        }
    }

    fn tag(tag_id: i64, effective_days: i64) -> Tag<'static> {
        Tag {
            binding: binding(),
            tag_id,
            name: "Project records",
            effective_days,
        }
    }

    fn current(tag_id: i64, effective_days: i64) -> CurrentTag {
        CurrentTag {
            binding: binding(),
            tag_id,
            effective_days,
        }
    }

    #[test]
    fn binding_and_tenant_limits_fail_closed() {
        let b = binding();
        for bad in [
            Binding { tenant_id: -1, ..b },
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                MailboxRetentionTagFloorGuard::new(bad, 1, 1).err(),
                Some(Forbidden)
            );
        }
        for (tags, days) in [
            (0, 1),
            (MAX_POLICY_TAGS + 1, 1),
            (1, 0),
            (1, MAX_RETENTION_DAYS + 1),
        ] {
            assert_eq!(
                MailboxRetentionTagFloorGuard::new(b, tags, days).err(),
                Some(InvalidPolicy)
            );
        }
        assert!(MailboxRetentionTagFloorGuard::new(b, MAX_POLICY_TAGS, MAX_RETENTION_DAYS).is_ok());
    }

    #[test]
    fn cannot_shorten_or_drop_a_tag_even_above_the_minimum_or_after_a_rename() {
        let mut g = guard();
        let committed = [current(1, 60)];
        let check = |g: &mut MailboxRetentionTagFloorGuard, tags: &[Tag<'_>]| {
            g.check(&live(30), Some(&committed), tags, 10, |_| Ok(()))
        };
        assert_eq!(check(&mut g, &[tag(1, 59)]), Err(InvalidTag));
        assert_eq!(check(&mut g, &[tag(2, 90)]), Err(InvalidTag));
        assert_eq!(check(&mut g, &[tag(1, 60), tag(2, 30)]), Ok(()));
        let renamed = Tag {
            name: "Renamed",
            ..tag(1, 90)
        };
        assert_eq!(check(&mut g, &[tag(2, 30), renamed]), Ok(()));
        assert_eq!(check(&mut g, &[renamed, tag(2, 30)]), Ok(()));
        // The same older committed snapshot cannot erase either admission.
        assert_eq!(check(&mut g, &[tag(1, 60), tag(2, 90)]), Err(InvalidTag));
        assert_eq!(check(&mut g, &[renamed]), Err(InvalidTag));
        assert_eq!(check(&mut g, &[renamed, tag(2, 30)]), Ok(()));
    }

    #[test]
    fn complete_catalog_is_bounded_and_validated_atomically() {
        let mut g = guard();
        let check =
            |g: &mut MailboxRetentionTagFloorGuard, old: &[CurrentTag], tags: &[Tag<'_>]| {
                g.check(&live(30), Some(old), tags, 20, |_| Ok(()))
            };
        let foreign = Binding {
            tenant_id: 102,
            ..binding()
        };
        let good = tag(1, 90);
        assert_eq!(check(&mut g, &[], &[]), Err(InvalidTag));
        assert_eq!(check(&mut g, &[], &[good; 3]), Err(TagLimit));
        assert_eq!(check(&mut g, &[current(1, 1); 3], &[good]), Err(TagLimit));
        for bad in [
            good,
            tag(0, 60),
            tag(2, 29),
            tag(2, 91),
            Tag {
                binding: foreign,
                ..tag(2, 60)
            },
            Tag {
                name: "a\u{c}b",
                ..tag(2, 60)
            },
        ] {
            assert_eq!(check(&mut g, &[], &[good, bad]), Err(InvalidTag));
        }
        for bad in [
            current(0, 1),
            current(1, 0),
            current(1, 91),
            CurrentTag {
                binding: foreign,
                ..current(1, 1)
            },
        ] {
            assert_eq!(check(&mut g, &[bad], &[good]), Err(InvalidTag));
        }
        assert_eq!(check(&mut g, &[current(1, 1); 2], &[good]), Err(InvalidTag));
        assert!(g.admitted_days.is_empty());
        assert_eq!((g.held_floor, g.last_now), (0, 0));
        assert_eq!(
            g.check(&live(1), Some(&[]), &[tag(1, 1)], 0, |_| Ok(())),
            Ok(())
        );
    }

    #[test]
    fn names_reject_controls_whitespace_and_invisible_formatting() {
        assert!(valid_name("记录 2026"));
        assert!(valid_name(&"x".repeat(MAX_NAME_BYTES)));
        assert!(!valid_name(&"é".repeat(MAX_NAME_BYTES / 2 + 1)));
        for bad in ["", " ", " x", "x "] {
            assert!(!valid_name(bad));
        }
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}',
                '\u{ad}',
                '\u{34f}',
                '\u{61c}',
                '\u{115f}',
                '\u{1160}',
                '\u{180e}',
                '\u{200b}',
                '\u{200d}',
                '\u{200f}',
                '\u{2028}',
                '\u{202e}',
                '\u{2066}',
                '\u{2800}',
                '\u{3000}',
                '\u{3164}',
                '\u{feff}',
                '\u{ffa0}',
                '\u{e0001}',
            ])
        {
            assert!(!valid_name(&format!("x{c}y")));
        }
    }

    #[test]
    fn policy_floor_and_clock_advance_only_on_complete_admission() {
        let mut g = guard();
        let tags = [tag(1, 90)];
        let check = |g: &mut MailboxRetentionTagFloorGuard, snapshot: Snapshot, now| {
            g.check(&snapshot, Some(&[]), &tags, now, |_| Ok(()))
        };
        assert_eq!(check(&mut g, live(30), 10), Ok(()));
        let p = live(80).policy.unwrap();
        for policy in [
            None,
            live(0).policy,
            live(29).policy,
            live(91).policy,
            live(i64::MAX).policy,
            Some(Policy { max_tags: 0, ..p }),
            Some(Policy { max_tags: 4, ..p }),
            Some(Policy {
                max_tags: usize::MAX,
                ..p
            }),
            Some(Policy {
                binding: Binding {
                    generation: Generation(5),
                    ..binding()
                },
                ..p
            }),
        ] {
            assert_eq!(
                check(&mut g, Snapshot { policy, ..live(80) }, 50),
                Err(InvalidPolicy)
            );
            assert_eq!((g.held_floor, g.last_now), (30, 10));
        }
        for now in [i64::MIN, -1, 9, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                g.check(&live(80), None, &[], now, |_| unreachable!()),
                Err(InvalidTime)
            );
        }
        assert_eq!(
            g.check(&live(80), Some(&[]), &tags, 50, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!((g.held_floor, g.last_now), (30, 10));
        assert_eq!(check(&mut g, live(60), 11), Ok(()));
        assert_eq!(check(&mut g, live(59), 12), Err(InvalidPolicy));
        assert_eq!((g.held_floor, g.last_now), (60, 11));
        assert_eq!(check(&mut g, live(90), MAX_TIME), Ok(()));
    }

    #[test]
    fn terminal_evidence_precedes_clock_authority_policy_and_transient_state() {
        let mut g = guard();
        let mut evidence = Snapshot {
            state: State::Revoked,
            policy: None,
            ..live(30)
        };
        for reason in [Revoked, Locked, Immutable, LegalHold] {
            evidence.locked = Some(reason != Revoked);
            evidence.immutable = Some(matches!(reason, Immutable | LegalHold));
            evidence.legal_hold = Some(reason == LegalHold);
            assert_eq!(
                g.check(&evidence, None, &[], i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            let transient = Snapshot {
                state: State::Quarantined,
                ..live(1)
            };
            assert_eq!(
                g.check(&transient, None, &[], -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(&live(1)), Err(reason));
            assert_eq!((g.held_floor, g.last_now), (0, 0));
            assert_eq!(guard().observe(&evidence), Err(reason));
        }
    }

    #[test]
    fn clockless_holds_block_shortening_after_apparent_clearance() {
        for (evidence, reason) in [
            (
                Snapshot {
                    legal_hold: Some(true),
                    ..live(60)
                },
                LegalHold,
            ),
            (
                Snapshot {
                    immutable: Some(true),
                    ..live(60)
                },
                Immutable,
            ),
            (
                Snapshot {
                    locked: Some(true),
                    ..live(60)
                },
                Locked,
            ),
        ] {
            let mut g = guard();
            assert_eq!(
                g.check(&live(60), Some(&[]), &[tag(1, 60)], 10, |_| Ok(())),
                Ok(())
            );
            assert_eq!(g.observe(&evidence), Err(reason));
            assert_eq!(
                g.check(&live(1), Some(&[]), &[tag(1, 1)], 11, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!((g.held_floor, g.last_now), (60, 10));
        }
    }

    #[test]
    fn foreign_bindings_neither_set_nor_reveal_latches() {
        let b = binding();
        for other in [
            Binding {
                tenant_id: 102,
                ..b
            },
            Binding {
                mailbox_id: MailboxId::new(203).unwrap(),
                ..b
            },
            Binding {
                actor_id: ActorId::new(304).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(5),
                ..b
            },
        ] {
            let mut g = guard();
            let foreign = Snapshot {
                binding: other,
                legal_hold: Some(true),
                ..live(30)
            };
            assert_eq!(g.observe(&foreign), Err(Forbidden));
            assert_eq!(g.observe(&live(30)), Ok(()));
            assert_eq!(
                g.observe(&Snapshot {
                    locked: Some(true),
                    ..live(30)
                }),
                Err(Locked)
            );
            assert_eq!(
                g.check(&foreign, None, &[], -1, |_| unreachable!()),
                Err(Forbidden)
            );
            assert_eq!(g.observe(&live(30)), Err(Locked));
        }
    }

    #[test]
    fn quarantine_and_incomplete_reads_do_not_latch() {
        let mut g = guard();
        let tags = [tag(1, 30)];
        for transient in [
            Snapshot {
                state: State::Quarantined,
                ..live(30)
            },
            Snapshot {
                state: State::Unavailable,
                ..live(30)
            },
            Snapshot {
                locked: None,
                ..live(30)
            },
            Snapshot {
                immutable: None,
                ..live(30)
            },
            Snapshot {
                legal_hold: None,
                ..live(30)
            },
        ] {
            assert_eq!(
                g.check(&transient, Some(&[]), &tags, 5, |_| Ok(())),
                Err(Unavailable)
            );
        }
        assert_eq!(
            g.check(&live(30), None, &tags, 5, |_| Ok(())),
            Err(Unavailable)
        );
        assert_eq!(g.check(&live(1), Some(&[]), &tags, 0, |_| Ok(())), Ok(()));
    }

    #[test]
    fn system_permissions_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let canonical: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "system"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(canonical, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn only_direct_same_tenant_system_writers_with_exact_reach_are_admitted() {
        fn set(keys: &[&str]) -> BTreeSet<String> {
            keys.iter().map(|key| key.to_string()).collect()
        }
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
            permissions: &set(&["users.create", "users.read"]),
        };
        let check = |access: Access<'_>| access.require_direct_user(b, |_| unreachable!());
        assert_eq!(check(valid), Ok(()));
        let other = (ActorId::new(304).unwrap(), b.generation);
        for denied in [
            Access {
                direct: false,
                ..valid
            },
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
                admin: (b.actor_id, Generation(0)),
                ..valid
            },
            Access {
                domain: None,
                ..valid
            },
            Access {
                domain: Some(102),
                ..valid
            },
            Access {
                admin_scope: Some(102),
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
                classes: Some(&set(&["security"])),
                ..valid
            },
            Access {
                classes: Some(&set(&["system", "audit"])),
                ..valid
            },
            Access {
                permissions: &set(&["users.delete"]),
                ..valid
            },
            Access {
                permissions: &set(&["users.create.extra"]),
                ..valid
            },
            Access {
                permissions: &set(&["users.create", "users.impersonate"]),
                ..valid
            },
            Access {
                permissions: &set(&["users.create", "mail.security"]),
                ..valid
            },
        ] {
            assert_eq!(check(denied), Err(Forbidden));
        }
        for multi in [
            Access { roles: 2, ..valid },
            Access {
                admin_scope: None,
                ..valid
            },
        ] {
            assert_eq!(multi.require_direct_user(b, |_| false), Err(Forbidden));
            assert_eq!(
                multi.require_direct_user(b, |wanted| wanted == ["users.create"]),
                Ok(())
            );
        }
    }
}
