//! Administrative preflight for an Exchange inbox rule's external forwards.
//! Keep one guard per trusted rule generation across attempts. Restore durable
//! fences before use and rotate the generation on release. The caller owns
//! rule and mailbox authorization, alias expansion and atomic enqueue.
//! Supply current server evidence and resolved primary envelope addresses.
//! Neither message headers nor inbox rules can grant exceptions.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
pub use crate::rule_action_throttle::{MAX_DELIVERIES_PER_TRIGGER as MAX_TARGETS, MAX_HOPS};
pub use crate::sender_domain_guard::MAX_DOMAINS;
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

// System column of admin-identity's private PERM_CLASSES, including shared
// reads. The parity test below checks this list against the canonical table.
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub generation: Generation,
}

/// Inclusive limits on the complete expansion and the resulting branch.
/// A valid tightening lasts for the generation, even if the batch fails.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_targets: usize,
    pub max_hops: usize,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub limits: Limits,
    /// Complete verified tenant inventory. The source must be internal.
    pub internal_domains: &'a [&'a str],
    /// Exact DNS names. An empty list admits no destination.
    pub allowed_external_domains: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    /// Tenant switch, independent of rule state and policy availability.
    pub external_forwarding_enabled: bool,
    pub disabled: bool,
    pub revoked: bool,
    /// None for missing, incomplete or stale evidence.
    pub policy: Option<Policy<'a>>,
}

#[derive(Clone, Copy)]
pub struct Protection {
    pub dlp_restricted: bool,
    pub irm_restricted: bool,
}

#[derive(Clone, Copy)]
pub struct Forward<'a> {
    pub binding: Binding,
    pub source: &'a str,
    pub targets: &'a [&'a str],
    /// None unless both DLP and IRM classifications are current.
    pub protection: Option<Protection>,
    pub hop_count: usize,
    /// One primary address per completed hop. Only an original has Some(&[]).
    pub prior_forwarders: Option<&'a [&'a str]>,
}

/// Applies only to the exact batch checked. Append the source to each
/// outgoing branch's trusted history and propagate this count.
#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Plan {
    pub target_count: usize,
    pub next_hop_count: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Revoked,
    Disabled,
    InvalidClock,
    Forbidden,
    InvalidPolicy,
    Protected,
    InvalidSource,
    InvalidTarget,
    DomainDenied,
    InvalidTrace,
    ForwardLoop,
    DuplicateTarget,
    HopLimit,
    TargetLimit,
    Capacity,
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
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let expected = "system";
        let [permission] = PIPELINE;
        if tenant <= 0
            || self.domain != Some(tenant)
            || !self.direct
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self
                .permissions
                .iter()
                .any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        // A second unrestricted role cannot widen an OU-only grant.
        if (self.roles > 1 || self.admin_scope.is_none()) && !global_any(&PIPELINE) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct Guard {
    binding: Binding,
    disabled: bool,
    revoked: bool,
    held_floor: Limits,
    last_now: Option<i64>,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            disabled: false,
            revoked: false,
            held_floor: Limits {
                max_targets: MAX_TARGETS,
                max_hops: MAX_HOPS,
            },
            last_now: None,
        })
    }

    /// Record terminal evidence even when the clock, grants or policy are unavailable.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.disabled |= !live.external_forwarding_enabled || live.disabled;
        self.revoked |= live.revoked;
        if self.revoked {
            Err(Denial::Revoked)
        } else if self.disabled {
            Err(Denial::Disabled)
        } else {
            Ok(())
        }
    }

    /// Use sealed principals from one live admission and trusted Unix seconds.
    /// Any denial rejects the entire batch.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        forward: Forward<'_>,
        now: i64,
    ) -> Result<Plan, Denial> {
        self.preflight(live, forward, now, |tenant| {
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
            .require_direct_user(tenant, |wanted| admin.global_any(wanted))
        })
    }

    fn preflight(
        &mut self,
        live: &Snapshot<'_>,
        forward: Forward<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Plan, Denial> {
        // A misrouted request cannot suppress live evidence or learn the latch.
        let observation = self.observe(live);
        if forward.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        observation?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }
        let tenant = self.binding.tenant_id;
        let policy = live
            .policy
            .filter(|p| p.tenant_id == tenant)
            .ok_or(Denial::InvalidPolicy)?;
        let next = forward.hop_count.checked_add(1).ok_or(Denial::HopLimit)?;
        authorize(tenant)?;
        // Only fully validated restrictions can tighten this generation.
        self.held_floor = policy.tighten(self.held_floor)?;
        self.last_now = Some(now);
        forward.plan(policy, self.held_floor, next)
    }
}

fn listed(domain: &str, domains: &[&str]) -> bool {
    domains.iter().any(|name| domain.eq_ignore_ascii_case(name))
}

fn valid_domain(tenant: i64, domain: &str) -> bool {
    if domain.len() > 253
        || domain.split('.').any(|label| {
            label
                .get(..4)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("xn--"))
        })
    {
        return false;
    }
    // The shared ASCII DNS validator excludes numeric hosts before using
    // authz's special-host parser (the same parser as url::Host::parse).
    DomainPolicy::new(tenant, &[DomainRule::Exact(domain)], &[], &[]).is_ok()
}

impl Policy<'_> {
    fn tighten(self, held: Limits) -> Result<Limits, Denial> {
        if !(1..=MAX_TARGETS).contains(&self.limits.max_targets)
            || !(1..=MAX_HOPS).contains(&self.limits.max_hops)
            || !(1..=MAX_DOMAINS).contains(&self.internal_domains.len())
            || self.allowed_external_domains.len() > MAX_DOMAINS
        {
            return Err(Denial::InvalidPolicy);
        }
        for list in [self.internal_domains, self.allowed_external_domains] {
            for (i, &name) in list.iter().enumerate() {
                if !valid_domain(self.tenant_id, name)
                    || list
                        .iter()
                        .take(i)
                        .any(|other| name.eq_ignore_ascii_case(other))
                {
                    return Err(Denial::InvalidPolicy);
                }
            }
        }
        if self
            .allowed_external_domains
            .iter()
            .any(|name| listed(name, self.internal_domains))
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Limits {
            max_targets: held.max_targets.min(self.limits.max_targets),
            max_hops: held.max_hops.min(self.limits.max_hops),
        })
    }
}

// Bare ASCII dot-atoms as in forward_target_guard. No display names,
// trimming, decoding or recipient lists. Fold the local part as well.
fn mailbox(tenant: i64, address: &str, invalid: Denial) -> Result<(String, &str), Denial> {
    if address.len() > 254 {
        return Err(invalid);
    }
    let (local, domain) = address.split_once('@').ok_or(invalid)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b))
        })
        || !valid_domain(tenant, domain)
    {
        return Err(invalid);
    }
    let mut key = String::new();
    key.try_reserve_exact(address.len())
        .map_err(|_| Denial::Capacity)?;
    key.push_str(address);
    key.make_ascii_lowercase();
    Ok((key, domain))
}

impl Forward<'_> {
    fn plan(self, policy: Policy<'_>, limits: Limits, next: usize) -> Result<Plan, Denial> {
        use Denial::*;
        if !matches!(
            self.protection,
            Some(Protection {
                dlp_restricted: false,
                irm_restricted: false
            })
        ) {
            return Err(Protected);
        }
        if next > limits.max_hops {
            return Err(HopLimit);
        }
        if !(1..=limits.max_targets).contains(&self.targets.len()) {
            return Err(TargetLimit);
        }
        let prior = self
            .prior_forwarders
            .filter(|p| p.len() == self.hop_count)
            .ok_or(InvalidTrace)?;
        let tenant = self.binding.tenant_id;
        let (source, domain) = mailbox(tenant, self.source, InvalidSource)?;
        if !listed(domain, policy.internal_domains) {
            return Err(InvalidSource);
        }
        let mut path = HashSet::new();
        path.try_reserve(next).map_err(|_| Capacity)?;
        path.insert(source);
        for address in prior {
            if !path.insert(mailbox(tenant, address, InvalidTrace)?.0) {
                return Err(ForwardLoop);
            }
        }
        let mut targets = HashSet::new();
        targets
            .try_reserve(self.targets.len())
            .map_err(|_| Capacity)?;
        for address in self.targets {
            let (key, domain) = mailbox(tenant, address, InvalidTarget)?;
            if path.contains(&key) {
                return Err(ForwardLoop);
            }
            if !listed(domain, policy.allowed_external_domains) {
                return Err(DomainDenied);
            }
            if !targets.insert(key) {
                return Err(DuplicateTarget);
            }
        }
        Ok(Plan {
            target_count: targets.len(),
            next_hop_count: next,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        rule_id: 11,
        generation: Generation(3),
    };
    const LIMITS: Limits = Limits {
        max_targets: 2,
        max_hops: 2,
    };
    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        limits: LIMITS,
        internal_domains: &["home.test"],
        allowed_external_domains: &["PARTNER.test", "archive.test"],
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        external_forwarding_enabled: true,
        disabled: false,
        revoked: false,
        policy: Some(POLICY),
    };
    const FIRST: &str = "Mail.Box+tag@Partner.TEST";
    const FORWARD: Forward<'static> = Forward {
        binding: BINDING,
        source: "Owner@Home.test",
        targets: &[FIRST, "other@archive.test"],
        protection: Some(Protection {
            dlp_restricted: false,
            irm_restricted: false,
        }),
        hop_count: 1,
        prior_forwarders: Some(&["previous@partner.test"]),
    };

    fn check(forward: Forward<'_>) -> Result<Plan, Denial> {
        Guard::new(BINDING)?.preflight(&LIVE, forward, 0, |_| Ok(()))
    }

    #[test]
    fn system_permissions_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let system: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(system, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn require_direct_same_tenant_pipeline_authority_and_enforced_sod() -> Result<(), Denial> {
        let actor = ActorId::new(1).map_err(|_| Forbidden)?;
        let identity = (actor, Generation(2));
        let set = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        let classes = set(&["system"]);
        let permissions = set(&["mail.pipeline", "users.read"]);
        let access = Access {
            user: identity,
            admin: identity,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            classes: Some(&classes),
            permissions: &permissions,
        };
        access.require_direct_user(7, |_| unreachable!())?;
        let reject = |a: Access<'_>| {
            assert_eq!(a.require_direct_user(7, |_| unreachable!()), Err(Forbidden));
        };
        let zero = (actor, Generation(0));
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..access
            },
            Access {
                admin: (actor, Generation(1)),
                ..access
            },
            Access {
                admin: (ActorId::new(2).map_err(|_| Forbidden)?, identity.1),
                ..access
            },
            Access {
                direct: false,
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
            reject(bad);
        }
        for classes in [set(&[]), set(&["security"]), set(&["system", "audit"])] {
            reject(Access {
                classes: Some(&classes),
                ..access
            });
        }
        for permissions in [
            set(&["users.read"]),
            set(&["mail.pipeline.extra"]),
            set(&["mail.pipeline", "users.impersonate"]),
            set(&["mail.pipeline", "mail.security"]),
            set(&["mail.pipeline", "*"]),
            set(&["mail.pipeline", "users.read.extra"]),
        ] {
            reject(Access {
                permissions: &permissions,
                ..access
            });
        }
        for restricted in [
            Access { roles: 2, ..access },
            Access {
                admin_scope: None,
                ..access
            },
        ] {
            assert_eq!(restricted.require_direct_user(7, |_| false), Err(Forbidden));
            restricted.require_direct_user(7, |wanted| wanted == ["mail.pipeline"])?;
        }
        Ok(())
    }

    #[test]
    fn only_matching_live_evidence_can_latch_or_disclose_a_fence() -> Result<(), Denial> {
        for bad in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                rule_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(Guard::new(bad).err(), Some(InvalidBinding));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                rule_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut guard = Guard::new(BINDING)?;
            let foreign = Snapshot {
                binding,
                revoked: true,
                ..LIVE
            };
            assert_eq!(guard.observe(&foreign), Err(InvalidBinding));
            guard.observe(&LIVE)?;
            let blocked = Snapshot {
                external_forwarding_enabled: false,
                ..LIVE
            };
            let wrong = Forward { binding, ..FORWARD };
            assert_eq!(
                guard.preflight(&blocked, wrong, -1, |_| unreachable!()),
                Err(InvalidBinding)
            );
            assert_eq!(guard.observe(&foreign), Err(InvalidBinding));
            assert_eq!(guard.observe(&LIVE), Err(Disabled));
            assert_eq!(
                guard.observe(&Snapshot {
                    revoked: true,
                    ..LIVE
                }),
                Err(Revoked)
            );
            assert_eq!(guard.observe(&blocked), Err(Revoked));
            assert_eq!(
                guard.preflight(&LIVE, wrong, 0, |_| unreachable!()),
                Err(InvalidBinding)
            );
        }
        Ok(())
    }

    #[test]
    fn tenant_veto_and_rule_fences_precede_clock_policy_grants_and_actions() -> Result<(), Denial> {
        for (enabled, disabled, revoked, reason) in [
            (false, false, false, Disabled),
            (true, true, false, Disabled),
            (true, false, true, Revoked),
            (false, true, true, Revoked),
        ] {
            for now in [-1, 1, i64::MAX] {
                let mut guard = Guard::new(BINDING)?;
                let live = Snapshot {
                    external_forwarding_enabled: enabled,
                    disabled,
                    revoked,
                    policy: None,
                    ..LIVE
                };
                let bad = Forward {
                    hop_count: usize::MAX,
                    ..FORWARD
                };
                assert_eq!(
                    guard.preflight(&live, bad, now, |_| unreachable!()),
                    Err(reason)
                );
                assert_eq!(
                    guard.preflight(&LIVE, FORWARD, -1, |_| unreachable!()),
                    Err(reason)
                );
                assert_eq!(guard.preflight(&LIVE, FORWARD, 1, |_| Ok(())), Err(reason));
                assert_eq!(guard.last_now, None);
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_time_policy_grants_and_overflow_cannot_poison_state() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING)?;
        assert!(guard.preflight(&LIVE, FORWARD, 5, |_| Ok(())).is_ok());
        let strict = Limits {
            max_targets: 1,
            max_hops: 1,
        };
        let policy = Policy {
            limits: strict,
            ..POLICY
        };
        let live = Snapshot {
            policy: Some(policy),
            ..LIVE
        };
        for now in [-1, 4, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.preflight(&live, FORWARD, now, |_| unreachable!()),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            guard.preflight(&live, FORWARD, 9, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        let overflow = Forward {
            hop_count: usize::MAX,
            ..FORWARD
        };
        assert_eq!(
            guard.preflight(&live, overflow, 9, |_| unreachable!()),
            Err(HopLimit)
        );
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..policy
            }),
            Some(Policy {
                internal_domains: &[],
                ..policy
            }),
            Some(Policy {
                internal_domains: &["partner.test"],
                ..policy
            }),
            Some(Policy {
                internal_domains: &["home.test", "HOME.test"],
                ..policy
            }),
            Some(Policy {
                allowed_external_domains: &["partner.test", "PARTNER.test"],
                ..policy
            }),
            Some(Policy {
                allowed_external_domains: &["a.test"; MAX_DOMAINS + 1],
                ..policy
            }),
            Some(Policy {
                allowed_external_domains: &["archive.test", "*.test"],
                ..policy
            }),
            Some(Policy {
                allowed_external_domains: &["a.Xn--bcher-kva.test"],
                ..policy
            }),
        ] {
            let bad = Snapshot { policy, ..LIVE };
            assert_eq!(
                guard.preflight(&bad, FORWARD, 9, |_| Ok(())),
                Err(InvalidPolicy)
            );
        }
        for limits in [
            Limits {
                max_targets: 0,
                ..strict
            },
            Limits {
                max_targets: MAX_TARGETS + 1,
                ..strict
            },
            Limits {
                max_targets: usize::MAX,
                ..strict
            },
            Limits {
                max_hops: 0,
                ..strict
            },
            Limits {
                max_hops: MAX_HOPS + 1,
                ..strict
            },
            Limits {
                max_hops: usize::MAX,
                ..strict
            },
        ] {
            let bad = Snapshot {
                policy: Some(Policy { limits, ..POLICY }),
                ..LIVE
            };
            assert_eq!(
                guard.preflight(&bad, FORWARD, 9, |_| Ok(())),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(guard.last_now, Some(5));
        assert_eq!(guard.held_floor, LIMITS);
        assert!(guard.preflight(&LIVE, FORWARD, 5, |_| Ok(())).is_ok());
        Ok(())
    }

    #[test]
    fn inclusive_caps_charge_the_whole_batch_and_next_hop() -> Result<(), Denial> {
        assert_eq!(
            check(FORWARD),
            Ok(Plan {
                target_count: 2,
                next_hop_count: 2
            })
        );
        for targets in [&[][..], &[FIRST; 3]] {
            assert_eq!(check(Forward { targets, ..FORWARD }), Err(TargetLimit));
        }
        let mut guard = Guard::new(BINDING)?;
        let limits = Limits {
            max_targets: 1,
            max_hops: 1,
        };
        let strict = Snapshot {
            policy: Some(Policy { limits, ..POLICY }),
            ..LIVE
        };
        assert_eq!(
            guard.preflight(&strict, FORWARD, 0, |_| Ok(())),
            Err(HopLimit)
        );
        assert_eq!(
            guard.preflight(&LIVE, FORWARD, 1, |_| Ok(())),
            Err(HopLimit)
        );
        let first = Forward {
            hop_count: 0,
            prior_forwarders: Some(&[]),
            ..FORWARD
        };
        assert_eq!(
            guard.preflight(&LIVE, first, 1, |_| Ok(())),
            Err(TargetLimit)
        );
        let single = Forward {
            targets: &[FIRST],
            ..first
        };
        assert_eq!(
            guard.preflight(&LIVE, single, 1, |_| Ok(())),
            Ok(Plan {
                target_count: 1,
                next_hop_count: 1,
            })
        );
        Ok(())
    }

    #[test]
    fn hard_ceilings_admit_the_last_target_and_hop() -> Result<(), Denial> {
        let limits = Limits {
            max_targets: MAX_TARGETS,
            max_hops: MAX_HOPS,
        };
        let live = Snapshot {
            policy: Some(Policy { limits, ..POLICY }),
            ..LIVE
        };
        let addresses: Vec<_> = (0..MAX_TARGETS)
            .map(|n| format!("target{n}@partner.test"))
            .collect();
        let history: Vec<_> = (1..MAX_HOPS)
            .map(|n| format!("prior{n}@home.test"))
            .collect();
        let targets: Vec<_> = addresses.iter().map(String::as_str).collect();
        let prior: Vec<_> = history.iter().map(String::as_str).collect();
        let batch = Forward {
            targets: &targets,
            prior_forwarders: Some(&prior),
            hop_count: prior.len(),
            ..FORWARD
        };
        let mut guard = Guard::new(BINDING)?;
        assert_eq!(
            guard.preflight(&live, batch, MAX_UNIX_SECONDS, |_| Ok(())),
            Ok(Plan {
                target_count: MAX_TARGETS,
                next_hop_count: MAX_HOPS,
            })
        );
        Ok(())
    }

    #[test]
    fn reject_unknown_or_restricted_mail_without_disabling_other_messages() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING)?;
        for protection in [
            None,
            Some(Protection {
                dlp_restricted: true,
                irm_restricted: false,
            }),
            Some(Protection {
                dlp_restricted: false,
                irm_restricted: true,
            }),
            Some(Protection {
                dlp_restricted: true,
                irm_restricted: true,
            }),
        ] {
            let mail = Forward {
                protection,
                ..FORWARD
            };
            assert_eq!(guard.preflight(&LIVE, mail, 0, |_| Ok(())), Err(Protected));
        }
        assert!(guard.preflight(&LIVE, FORWARD, 1, |_| Ok(())).is_ok());
        Ok(())
    }

    #[test]
    fn exact_external_domains_and_complete_acyclic_path_required() -> Result<(), Denial> {
        for (target, reason) in [
            ("owner@HOME.TEST", ForwardLoop),
            ("PREVIOUS@partner.test", ForwardLoop),
            ("mail.box+TAG@partner.test", DuplicateTarget),
            ("other@home.test", DomainDenied),
            ("other@sub.partner.test", DomainDenied),
            ("other@notpartner.test", DomainDenied),
            ("other@partner.test.evil", DomainDenied),
        ] {
            assert_eq!(
                check(Forward {
                    targets: &[FIRST, target],
                    ..FORWARD
                }),
                Err(reason)
            );
        }
        let empty = Snapshot {
            policy: Some(Policy {
                allowed_external_domains: &[],
                ..POLICY
            }),
            ..LIVE
        };
        assert_eq!(
            Guard::new(BINDING)?.preflight(&empty, FORWARD, 0, |_| Ok(())),
            Err(DomainDenied)
        );
        for source in ["a@outside.test", "a..b@home.test", "owner@home.test "] {
            assert_eq!(check(Forward { source, ..FORWARD }), Err(InvalidSource));
        }
        for prior_forwarders in [
            None,
            Some(&[][..]),
            Some(&["missing-domain"]),
            Some(&[FIRST; 2]),
        ] {
            assert_eq!(
                check(Forward {
                    prior_forwarders,
                    ..FORWARD
                }),
                Err(InvalidTrace)
            );
        }
        assert_eq!(
            check(Forward {
                prior_forwarders: Some(&["owner@HOME.test"]),
                ..FORWARD
            }),
            Err(ForwardLoop)
        );
        Ok(())
    }

    #[test]
    fn reject_ambiguous_addresses_and_disguised_domains() {
        let reject = |target: &str| {
            assert_eq!(
                check(Forward {
                    targets: &[FIRST, target],
                    ..FORWARD
                }),
                Err(InvalidTarget)
            );
        };
        for target in [
            "",
            "@partner.test",
            "a..b@partner.test",
            "a@partner.test@home.test",
            "A <a@partner.test>",
            "a@partner.test,b@archive.test",
            "a@*.test",
            "a@xn--bcher-kva.test",
            "a@x.XN--BCHER-KVA.test",
            "a@bücher.test",
            "a@partner.test.",
            "a@partner..test",
            "a@partner%2etest",
            "a@-partner.test",
            "a@192.0.2.1",
            "a@0177.0.0.1",
            "a@127.1",
            "a@0X7f.1",
            "a@[::1]",
        ] {
            reject(target);
        }
        reject(&format!("{}@partner.test", "x".repeat(65)));
        reject(&format!("a@{}.test", "x".repeat(64)));
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2067}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            reject(&format!("a@part{c}ner.test"));
            reject(&format!("a{c}b@partner.test"));
        }
    }

    #[test]
    fn diagnostics_expose_only_counts_and_fixed_reasons() {
        let result = check(FORWARD);
        let denied = check(Forward {
            targets: &["private@unlisted.test"],
            ..FORWARD
        });
        assert_eq!(
            format!("{result:?}"),
            "Ok(Plan { target_count: 2, next_hop_count: 2 })"
        );
        assert_eq!(format!("{denied:?}"), "Err(DomainDenied)");
    }
}
