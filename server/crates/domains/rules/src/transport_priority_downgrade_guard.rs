//! Offline preflight for changing one transport priority under the inventory lock.
//! Use one guard per binding across attempts. Load the complete tenant inventory,
//! independent count, classifications, policy and fences from trusted storage.
//! Every inventory change requires a new generation. The writer must recheck
//! that generation and commit exactly the checked change with its durable audit.
//! Never combine moves checked against the same old order.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
pub use crate::transport_priority_order_guard::{Action, MAX_RULES};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashSet};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_REPLAYS: usize = 256;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub rule_id: i64,
    /// Revision of the complete inventory, independent of session generations.
    pub generation: Generation,
}

/// Inclusive allowed slots for enabled mandatory rules. Rank is the stored
/// priority (lower runs first), so gaps never conceal a demotion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub min_rank: i32,
    pub max_rank: i32,
}

impl Policy {
    pub const MAX: Self = Self {
        min_rank: 0,
        max_rank: 100,
    };

    fn validate(self, ceiling: Self) -> Result<Self, Denial> {
        if self.min_rank < ceiling.min_rank
            || self.max_rank > ceiling.max_rank
            || self.min_rank > self.max_rank
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        Self {
            min_rank: self.min_rank.max(live.min_rank),
            max_rank: self.max_rank.min(live.max_rank),
        }
        .validate(self)
    }
}

#[derive(Clone, Copy)]
pub struct Rule {
    pub binding: Binding,
    pub priority: i32,
    pub enabled: bool,
    /// Project any mandatory security or DLP block as such, even in mixed rules.
    pub action: Action,
    pub stop_processing: bool,
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub policy: Option<Policy>,
    pub rule_count: usize,
    pub rules: &'a [Rule],
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub priority: i32,
    /// Server-issued operation digest and its immutable exclusive expiry.
    /// Bind both to the exact proposal and session outside the request body.
    pub operation_sha256: [u8; 32],
    pub expires_at: i64,
}

/// Content-free admission audit. Supply actor and target context separately
/// from the sealed session and the locked inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Audit {
    pub from_priority: i32,
    pub to_priority: i32,
    pub at: i64,
}

pub enum AuditOutcome {
    Confirmed,
    /// Includes timeouts and unknown outcomes.
    Unconfirmed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Disabled,
    Revoked,
    Forbidden,
    Quarantined,
    InvalidClock,
    InvalidPolicy,
    InvalidRequest,
    RuleLimit,
    InvalidInventory,
    DuplicatePriority,
    RankLimit,
    UnsafeStop,
    Replay,
    Capacity,
    AuditRequired,
}

// System column of admin-identity's private PERM_CLASSES, including shared reads.
// A parity test checks both additions and removals.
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

#[derive(Clone, Copy)]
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
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        let [permission] = PIPELINE;
        if !self.direct
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            // An unrelated unrestricted role must never widen an OU-only grant.
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || !self.classes.is_some_and(|c| c.len() == 1 && c.contains("system"))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self.permissions.contains("users.impersonate")
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn authorize(user: &UserPrincipal, admin: &AdminPrincipal, tenant: i64) -> Result<(), Denial> {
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
    .require_direct_user(tenant)
}

struct Replay {
    key: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct Guard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    replays: Vec<Replay>,
}

impl Guard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            terminal: None,
            last_now: 0,
            replays: Vec::new(),
        })
    }

    /// Clockless lifecycle feed. Report matching evidence even if policy,
    /// inventory or grants are unavailable. Quarantine is transient.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
            (live.disabled, Denial::Disabled),
            (live.revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh principals from the same admission and trusted Unix seconds.
    /// Only a confirmed audit permits the proposed move.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        request: Request,
        now: i64,
        audit: impl FnOnce(Audit) -> AuditOutcome,
    ) -> Result<(), Denial> {
        self.evaluate_with(
            live,
            request,
            now,
            |tenant| authorize(user, admin, tenant),
            audit,
        )
    }

    fn evaluate_with(
        &mut self,
        live: &Snapshot<'_>,
        request: Request,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
        audit: impl FnOnce(Audit) -> AuditOutcome,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let policy = live
            .policy
            .ok_or(Denial::InvalidPolicy)?
            .validate(self.ceiling)?;
        // A valid policy can still be disjoint from a previous tightening.
        // Validate the complete intersection before changing any state.
        self.held_floor = self.held_floor.intersect(policy)?;

        let key = CtOutput::<Sha256>::new(request.operation_sha256.into());
        if key == CtOutput::new([0; 32].into())
            || request.expires_at <= now
            || request.expires_at > MAX_UNIX_SECONDS
            || !(0..=100).contains(&request.priority)
        {
            return Err(Denial::InvalidRequest);
        }
        let from_priority = check_order(live, request.priority, self.held_floor)?;

        // Eviction and the clock advance must agree, even on audit failure.
        self.last_now = now;
        self.replays.retain(|entry| entry.expires_at > now);
        if self.replays.iter().any(|entry| entry.key == key) {
            return Err(Denial::Replay);
        }
        if self.replays.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        let event = Audit {
            from_priority,
            to_priority: request.priority,
            at: now,
        };
        if let AuditOutcome::Unconfirmed = audit(event) {
            return Err(Denial::AuditRequired);
        }
        self.replays.push(Replay {
            key,
            expires_at: request.expires_at,
        });
        Ok(())
    }
}

/// Check both the stored slots and the proposed order. Disabled rows still
/// reserve slots. A promoted stop can bypass an unmoved mandatory rule.
fn check_order(live: &Snapshot<'_>, proposed: i32, floor: Policy) -> Result<i32, Denial> {
    if live.rules.len() > MAX_RULES || live.rule_count > MAX_RULES {
        return Err(Denial::RuleLimit);
    }
    if live.rules.is_empty() || live.rules.len() != live.rule_count {
        return Err(Denial::InvalidInventory);
    }
    let mut ids = HashSet::new();
    let mut slots = HashSet::new();
    ids.try_reserve(live.rule_count)
        .map_err(|_| Denial::Capacity)?;
    slots
        .try_reserve(live.rule_count)
        .map_err(|_| Denial::Capacity)?;
    let mut original = None;
    for rule in live.rules {
        if rule.binding.tenant_id != live.binding.tenant_id
            || rule.binding.generation != live.binding.generation
        {
            return Err(Denial::InvalidBinding);
        }
        if rule.binding.rule_id <= 0
            || !ids.insert(rule.binding.rule_id)
            || !(0..=100).contains(&rule.priority)
        {
            return Err(Denial::InvalidInventory);
        }
        if !slots.insert(rule.priority)
            || (rule.binding != live.binding && rule.priority == proposed)
        {
            return Err(Denial::DuplicatePriority);
        }
        if rule.binding == live.binding && rule.enabled {
            original = Some(rule.priority);
        }
    }
    let original = original.ok_or(Denial::InvalidInventory)?;
    let mut first_stop = None;
    let mut last_mandatory = None;
    for rule in live.rules.iter().filter(|r| r.enabled) {
        let rank = if rule.binding == live.binding {
            proposed
        } else {
            rule.priority
        };
        if rule.stop_processing {
            first_stop = Some(first_stop.map_or(rank, |s: i32| s.min(rank)));
        }
        if matches!(rule.action, Action::SecurityBlock | Action::DlpBlock) {
            if !(floor.min_rank..=floor.max_rank).contains(&rank) {
                return Err(Denial::RankLimit);
            }
            last_mandatory = Some(last_mandatory.map_or(rank, |m: i32| m.max(rank)));
        }
    }
    if matches!((first_stop, last_mandatory), (Some(stop), Some(last)) if stop < last) {
        return Err(Denial::UnsafeStop);
    }
    Ok(original)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::*;
    use Denial::*;

    const TARGET: Binding = Binding {
        tenant_id: 7,
        rule_id: 42,
        generation: Generation(9),
    };
    const FOREIGN: [Binding; 3] = [
        Binding {
            tenant_id: 8,
            ..TARGET
        },
        Binding {
            rule_id: 43,
            ..TARGET
        },
        Binding {
            generation: Generation(10),
            ..TARGET
        },
    ];

    fn rule(id: i64, priority: i32, action: Action) -> Rule {
        Rule {
            binding: Binding {
                rule_id: id,
                ..TARGET
            },
            priority,
            action,
            enabled: true,
            stop_processing: false,
        }
    }

    fn snapshot(rules: &[Rule]) -> Snapshot<'_> {
        Snapshot {
            binding: TARGET,
            legal_hold: false,
            immutable: false,
            locked: false,
            compromised: false,
            disabled: false,
            revoked: false,
            quarantined: false,
            policy: Some(Policy::MAX),
            rule_count: rules.len(),
            rules,
        }
    }

    fn request(priority: i32) -> Request {
        Request {
            binding: TARGET,
            priority,
            operation_sha256: [77; 32],
            expires_at: 100,
        }
    }

    fn check(g: &mut Guard, live: &Snapshot<'_>, req: Request, now: i64) -> Result<(), Denial> {
        g.evaluate_with(
            live,
            req,
            now,
            |tenant| {
                assert_eq!(tenant, TARGET.tenant_id);
                Ok(())
            },
            |_| AuditOutcome::Confirmed,
        )
    }

    #[test]
    fn invalid_bindings_and_initial_ranges_are_refused() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..TARGET
            },
            Binding {
                rule_id: -1,
                ..TARGET
            },
            Binding {
                generation: Generation(0),
                ..TARGET
            },
        ] {
            assert!(matches!(
                Guard::new(binding, Policy::MAX),
                Err(InvalidBinding)
            ));
        }
        for (min_rank, max_rank) in [(-1, 10), (11, 10), (0, 101)] {
            assert!(matches!(
                Guard::new(TARGET, Policy { min_rank, max_rank }),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn foreign_requests_neither_observe_nor_disclose_latches() -> Result<(), Denial> {
        let mut g = Guard::new(TARGET, Policy::MAX)?;
        let live = snapshot(&[]);
        let terminal = Snapshot {
            revoked: true,
            quarantined: true,
            ..live
        };
        for expected in [Ok(()), Err(Revoked)] {
            for binding in FOREIGN {
                let foreign = Snapshot {
                    binding,
                    legal_hold: true,
                    ..terminal
                };
                assert_eq!(g.observe(&foreign), Err(InvalidBinding));
                assert_eq!(check(&mut g, &foreign, request(1), -1), Err(InvalidBinding));
                for state in [
                    terminal,
                    Snapshot {
                        quarantined: true,
                        ..live
                    },
                ] {
                    let req = Request {
                        binding,
                        ..request(1)
                    };
                    assert_eq!(
                        g.evaluate_with(&state, req, -1, |_| unreachable!(), |_| unreachable!()),
                        Err(InvalidBinding)
                    );
                }
                assert_eq!(g.observe(&live), expected);
            }
            assert_eq!(g.observe(&terminal), Err(Revoked));
        }
        Ok(())
    }

    #[test]
    fn clockless_terminal_precedence_survives_retries() -> Result<(), Denial> {
        let mut g = Guard::new(TARGET, Policy::MAX)?;
        let live = Snapshot {
            quarantined: true,
            policy: None,
            ..snapshot(&[])
        };
        for (state, expected) in [
            (
                Snapshot {
                    revoked: true,
                    ..live
                },
                Revoked,
            ),
            (
                Snapshot {
                    disabled: true,
                    revoked: true,
                    ..live
                },
                Disabled,
            ),
            (
                Snapshot {
                    compromised: true,
                    ..live
                },
                Compromised,
            ),
            (
                Snapshot {
                    locked: true,
                    ..live
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: true,
                    ..live
                },
                Immutable,
            ),
            (
                Snapshot {
                    legal_hold: true,
                    ..live
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.evaluate_with(
                    &state,
                    request(0),
                    i64::MAX,
                    |_| unreachable!(),
                    |_| unreachable!()
                ),
                Err(expected)
            );
            assert_eq!(g.observe(&live), Err(expected));
            assert_eq!(
                g.observe(&Snapshot {
                    revoked: true,
                    ..live
                }),
                Err(expected)
            );
        }
        Ok(())
    }

    #[test]
    fn authorization_precedes_transient_state_and_all_validation() -> Result<(), Denial> {
        let mut g = Guard::new(TARGET, Policy::MAX)?;
        let rows = [rule(42, 0, SecurityBlock)];
        let live = snapshot(&rows);
        for bad in [
            Snapshot {
                quarantined: true,
                ..live
            },
            Snapshot {
                policy: None,
                ..live
            },
            Snapshot {
                rule_count: usize::MAX,
                ..live
            },
            live,
        ] {
            for now in [-1, 0, i64::MAX] {
                assert_eq!(
                    g.evaluate_with(
                        &bad,
                        request(-1),
                        now,
                        |_| Err(Forbidden),
                        |_| unreachable!()
                    ),
                    Err(Forbidden)
                );
            }
        }
        let quarantine = Snapshot {
            quarantined: true,
            ..live
        };
        assert_eq!(check(&mut g, &quarantine, request(1), 3), Err(Quarantined));
        check(&mut g, &live, request(1), 0)
    }

    #[test]
    fn neither_demoting_a_block_nor_promoting_a_stop_can_bypass_protection() -> Result<(), Denial> {
        for action in [SecurityBlock, DlpBlock] {
            let block = rule(42, 1, action);
            let stop = Rule {
                stop_processing: true,
                ..rule(2, 50, Allow)
            };
            for rows in [[block, stop], [stop, block]] {
                let mut g = Guard::new(TARGET, Policy::MAX)?;
                assert_eq!(
                    check(&mut g, &snapshot(&rows), request(51), 0),
                    Err(UnsafeStop)
                );
                check(&mut g, &snapshot(&rows), request(49), 0)?;
            }
            let rows = [
                Rule {
                    stop_processing: true,
                    ..rule(42, 90, Allow)
                },
                rule(2, 30, action),
            ];
            let mut g = Guard::new(TARGET, Policy::MAX)?;
            assert_eq!(
                check(&mut g, &snapshot(&rows), request(0), 0),
                Err(UnsafeStop)
            );
            check(&mut g, &snapshot(&rows), request(31), 0)?;

            let safe = [
                Rule {
                    enabled: false,
                    ..stop
                },
                rule(3, 20, Allow),
                Rule {
                    stop_processing: true,
                    ..block
                },
            ];
            check(
                &mut Guard::new(TARGET, Policy::MAX)?,
                &snapshot(&safe),
                request(100),
                0,
            )?;
        }
        Ok(())
    }

    #[test]
    fn inventory_must_be_complete_unique_and_bound_including_disabled_rows() -> Result<(), Denial> {
        let mut g = Guard::new(TARGET, Policy::MAX)?;
        let target = rule(42, 2, DlpBlock);
        let other = Rule {
            enabled: false,
            ..rule(3, 99, Allow)
        };
        let mut reject = |rows: &[Rule], count, err| {
            let live = Snapshot {
                rule_count: count,
                ..snapshot(rows)
            };
            assert_eq!(check(&mut g, &live, request(5), 5), Err(err));
        };
        reject(&[], 0, InvalidInventory);
        reject(&[target], 2, InvalidInventory);
        reject(&[other], 1, InvalidInventory);
        reject(
            &[Rule {
                enabled: false,
                ..target
            }],
            1,
            InvalidInventory,
        );
        reject(&[target], usize::MAX, RuleLimit);
        reject(&[target; MAX_RULES + 1], 1, RuleLimit);
        for priority in [5, 2] {
            reject(&[target, Rule { priority, ..other }], 2, DuplicatePriority);
        }
        for priority in [-1, 101] {
            reject(&[target, Rule { priority, ..other }], 2, InvalidInventory);
        }
        for id in [0, 42] {
            reject(&[target, rule(id, 99, Allow)], 2, InvalidInventory);
        }
        for binding in [
            Binding {
                tenant_id: 6,
                ..other.binding
            },
            Binding {
                generation: Generation(0),
                ..other.binding
            },
        ] {
            reject(&[target, Rule { binding, ..other }], 2, InvalidBinding);
        }
        let rows: Vec<_> = (0..100)
            .map(|slot| rule(i64::from(slot) + 1, slot, Allow))
            .collect();
        check(&mut g, &snapshot(&rows), request(100), 0)
    }

    #[test]
    fn valid_tightening_survives_denial_and_later_relaxation() -> Result<(), Denial> {
        let rows = [rule(42, 0, SecurityBlock)];
        let live = snapshot(&rows);
        let tight = Snapshot {
            policy: Some(Policy {
                min_rank: 0,
                max_rank: 5,
            }),
            ..live
        };
        let mut g = Guard::new(TARGET, Policy::MAX)?;
        for state in [tight, live] {
            assert_eq!(check(&mut g, &state, request(6), 0), Err(RankLimit));
        }
        check(&mut g, &live, request(5), 0)
    }

    #[test]
    fn disjoint_and_invalid_policies_never_poison_floor_clock_or_replay_cache() -> Result<(), Denial>
    {
        let rows = [rule(42, 30, DlpBlock)];
        let ceiling = Policy {
            min_rank: 0,
            max_rank: 80,
        };
        let mut g = Guard::new(TARGET, ceiling)?;
        let held = Policy {
            min_rank: 10,
            max_rank: 20,
        };
        let live = Snapshot {
            policy: Some(held),
            ..snapshot(&rows)
        };
        check(&mut g, &live, request(12), 2)?;
        for policy in [
            None,
            Some(Policy {
                min_rank: 21,
                max_rank: 22,
            }),
            Some(Policy {
                min_rank: 0,
                max_rank: 9,
            }),
            Some(Policy {
                min_rank: 11,
                max_rank: 10,
            }),
            Some(Policy {
                min_rank: 15,
                max_rank: 81,
            }),
        ] {
            let bad = Snapshot { policy, ..live };
            assert_eq!(check(&mut g, &bad, request(15), 101), Err(InvalidPolicy));
            assert_eq!((g.held_floor, g.last_now, g.replays.len()), (held, 2, 1));
        }
        let overlap = Snapshot {
            policy: Some(Policy {
                min_rank: 20,
                max_rank: 30,
            }),
            ..live
        };
        for now in [i64::MIN, -1, 1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(check(&mut g, &overlap, request(20), now), Err(InvalidClock));
            assert_eq!((g.held_floor, g.last_now, g.replays.len()), (held, 2, 1));
        }
        assert_eq!(check(&mut g, &live, request(12), 2), Err(Replay));
        let fresh = Request {
            operation_sha256: [2; 32],
            ..request(20)
        };
        check(&mut g, &overlap, fresh, 3)?;
        assert_eq!(
            g.held_floor,
            Policy {
                min_rank: 20,
                max_rank: 20
            }
        );
        Ok(())
    }

    #[test]
    fn only_confirmed_content_free_audits_consume_keys() -> Result<(), Denial> {
        let mut g = Guard::new(TARGET, Policy::MAX)?;
        let rows = [rule(42, 30, SecurityBlock)];
        let live = snapshot(&rows);
        let req = request(2);
        for invalid in [
            request(-1),
            request(101),
            Request {
                operation_sha256: [0; 32],
                ..req
            },
            Request {
                expires_at: 1,
                ..req
            },
            Request {
                expires_at: i64::MAX,
                ..req
            },
        ] {
            assert_eq!(
                g.evaluate_with(&live, invalid, 1, |_| Ok(()), |_| unreachable!()),
                Err(InvalidRequest)
            );
        }
        let result = g.evaluate_with(
            &live,
            req,
            1,
            |_| Ok(()),
            |event| {
                assert_eq!(
                    format!("{event:?}"),
                    "Audit { from_priority: 30, to_priority: 2, at: 1 }"
                );
                AuditOutcome::Unconfirmed
            },
        );
        assert_eq!(format!("{result:?}"), "Err(AuditRequired)");
        check(&mut g, &live, req, 1)?;
        assert_eq!(
            g.evaluate_with(&live, req, 1, |_| Ok(()), |_| unreachable!()),
            Err(Replay)
        );
        check(
            &mut g,
            &live,
            Request {
                operation_sha256: [1; 32],
                ..req
            },
            1,
        )
    }

    #[test]
    fn replay_capacity_reclaims_only_expired_keys_at_the_boundary() -> Result<(), Denial> {
        let mut g = Guard::new(TARGET, Policy::MAX)?;
        let rows = [rule(42, 30, Allow)];
        let live = snapshot(&rows);
        let keyed = |n: usize| {
            let mut key = [1; 32];
            for (byte, value) in key.iter_mut().zip(n.to_le_bytes()) {
                *byte = value;
            }
            Request {
                operation_sha256: key,
                expires_at: if n == 0 { 3 } else { 9 },
                ..request(1)
            }
        };
        for n in 0..MAX_REPLAYS {
            check(&mut g, &live, keyed(n), 1)?;
        }
        assert_eq!(check(&mut g, &live, keyed(MAX_REPLAYS), 2), Err(Capacity));
        check(&mut g, &live, keyed(MAX_REPLAYS), 3)?;
        assert_eq!(g.replays.len(), MAX_REPLAYS);
        assert_eq!(check(&mut g, &live, keyed(1), 3), Err(Replay));
        assert_eq!(check(&mut g, &live, keyed(0), 3), Err(InvalidRequest));
        assert_eq!(check(&mut g, &live, keyed(0), 2), Err(InvalidClock));
        Ok(())
    }

    #[test]
    fn only_a_direct_single_tenant_system_pipeline_role_passes() {
        let actor = ActorId::new(1).unwrap();
        let session = (actor, Generation(2));
        let classes = BTreeSet::from(["system".to_owned()]);
        let grants = BTreeSet::from(["mail.pipeline".to_owned()]);
        let valid = Access {
            user: session,
            admin: session,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&classes),
            permissions: &grants,
        };
        assert_eq!(valid.require_direct_user(7), Ok(()));
        let zero = (actor, Generation(0));
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..valid
            },
            Access {
                admin: (actor, Generation(3)),
                ..valid
            },
            Access {
                admin: (ActorId::new(2).unwrap(), session.1),
                ..valid
            },
            Access {
                direct: false,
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
                admin_scope: None,
                ..valid
            },
            Access {
                admin_scope: Some(8),
                ..valid
            },
            Access { roles: 0, ..valid },
            Access { roles: 2, ..valid },
            Access {
                unconfined: false,
                ..valid
            },
            Access {
                classes: None,
                ..valid
            },
        ] {
            assert_eq!(bad.require_direct_user(7), Err(Forbidden));
        }
        for classes in [vec![], vec!["security"], vec!["system", "audit"]] {
            let classes = classes.into_iter().map(str::to_owned).collect();
            let bad = Access {
                classes: Some(&classes),
                ..valid
            };
            assert_eq!(bad.require_direct_user(7), Err(Forbidden));
        }
        for grants in [
            vec!["users.read"],
            vec!["mail.pipeline", "users.impersonate"],
            vec!["mail.pipeline", "mail.security"],
            vec!["mail.pipeline", "users.read.extra"],
            vec!["mail.pipeline", "*"],
        ] {
            let permissions = grants.into_iter().map(str::to_owned).collect();
            let bad = Access {
                permissions: &permissions,
                ..valid
            };
            assert_eq!(bad.require_direct_user(7), Err(Forbidden));
        }
        let full = SYSTEM_PERMISSIONS
            .iter()
            .copied()
            .map(str::to_owned)
            .collect();
        let allowed = Access {
            permissions: &full,
            ..valid
        };
        assert_eq!(allowed.require_direct_user(7), Ok(()));
    }

    #[test]
    fn permission_subset_matches_the_canonical_system_column() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let system: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(system, SYSTEM_PERMISSIONS.iter().copied().collect());
    }
}
