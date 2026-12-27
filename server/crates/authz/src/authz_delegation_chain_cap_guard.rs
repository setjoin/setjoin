//! OAuth on-behalf-of admission for a single issuer-verified chain of actors.
//! Load the ordered grants and ceiling from trusted issuance records. Rotate
//! the generation on replacement. The issuer verifies token validity and
//! every link, including current tenant membership and grant expiry.
//!
//! Serialize checks and events per binding. Preserve retirement and clock
//! continuity across restarts. Never reconstruct authority from a request.
//! Success covers only this request and leaves target checks to the route.
#![forbid(unsafe_code)]

use crate::principals::{perm_sod_classes, AdminPrincipal, UserPrincipal};
pub use crate::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::Generation;
use std::collections::{BTreeSet, HashSet};

/// Count delegation edges, excluding the direct root user.
pub const MAX_DEPTH: usize = crate::delegation_chain_cap_guard::MAX_DEPTH;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Internal classifications only. Return a uniform refusal on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    InvalidPolicy,
    InvalidTime,
    InvalidChain,
    DepthLimit,
    Cycle,
    InvalidScope,
    ScopeEscalation,
    Ineligible,
    Capacity,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub root_user_id: i64,
    pub leaf_actor_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Hop<'a> {
    pub tenant_id: i64,
    pub from_actor_id: i64,
    pub to_actor_id: i64,
    pub granted_scopes: &'a [&'a str],
}

/// Intersection of tenant policy and the root user's delegable authority.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub max_depth: usize,
    pub allowed_scopes: &'a [&'a str],
}

/// Aggregate over the entire chain. Set active only for complete, current
/// evidence. Quarantine and lookup failures clear active. Report terminal
/// flags independently even if the rest of the evidence is unavailable.
#[derive(Clone, Copy, Default)]
pub struct Evidence {
    pub active: bool,
    pub revoked: bool,
    pub compromised: bool,
}

#[derive(Clone, Copy)]
pub struct Actor<'a> {
    pub user: &'a UserPrincipal,
    pub admin: Option<&'a AdminPrincipal>,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub evidence: Evidence,
    pub policy: Policy<'a>,
    /// Fresh sealed principals in grant order, root through authenticated leaf.
    pub actors: &'a [Actor<'a>],
}

const UNCLASSIFIABLE_ADMIN_SCOPES: &[&str] = &[
    "users.impersonate",
    "mail.export",
    "chat.ediscovery",
    "chat.compliance_view",
    "chat.compliance_manage",
    "federation.manage",
    "guests.view",
    "guests.manage",
    "directory.groups.read",
    "directory.groups.manage",
    "drive.view",
    "drive.manage",
    "office.view",
    "office.manage",
    "apps.view",
    "apps.manage",
];

// Same case-sensitive ASCII vocabulary as oauth_scope_narrow_guard. Validate
// before membership checks, preserving empty entries and duplicates.
fn valid_scopes(mut scopes: &[&str]) -> bool {
    if !(1..=MAX_SCOPES).contains(&scopes.len()) {
        return false;
    }
    while let Some((&scope, rest)) = scopes.split_first() {
        if !(1..=MAX_SCOPE_BYTES).contains(&scope.len())
            || !scope
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'_' | b'-' | b'/'))
            || UNCLASSIFIABLE_ADMIN_SCOPES.contains(&scope)
            || rest.contains(&scope)
        {
            return false;
        }
        scopes = rest;
    }
    true
}

fn require_subset(requested: &[&str], granted: &[&str]) -> Result<(), Denial> {
    if requested.len() > granted.len() || requested.iter().any(|s| !granted.contains(s)) {
        return Err(Denial::ScopeEscalation);
    }
    Ok(())
}

impl Policy<'_> {
    fn validate(self, max_depth: usize) -> Result<(), Denial> {
        if !(1..=max_depth).contains(&self.max_depth) || !valid_scopes(self.allowed_scopes) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

impl Actor<'_> {
    fn require_direct_user(self, binding: Binding, actor_id: i64) -> Result<(), Denial> {
        let user = self.user;
        if user.domain_id() != Some(binding.tenant_id)
            || user.user().get() != actor_id
            || user.generation() == Generation(0)
            || user.generation() != binding.generation
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
        {
            return Err(Denial::Ineligible);
        }
        Ok(())
    }

    fn require_permissions(self, tenant: i64, scopes: &[&str]) -> Result<(), Denial> {
        for &scope in scopes {
            // Exact PERM_CLASSES mapping shared with the principal issuer.
            // Other OAuth scopes require explicit inclusion in the root grant.
            let allowed = perm_sod_classes(scope);
            if allowed.is_empty() {
                continue;
            }
            let admin = self.admin.ok_or(Denial::Ineligible)?;
            let admin_scope = admin.enforced_domain_scope();
            if admin.actor() != self.user.user()
                || admin.generation() != self.user.generation()
                || admin_scope.is_some_and(|id| id != tenant)
                || !admin.is_unconfined()
                || admin.role_group_ids().is_empty()
                || admin.refused_for_scope(&[scope])
                || !admin.has_permission(scope)
            {
                return Err(Denial::Ineligible);
            }
            require_privilege(
                allowed,
                admin.sod_enforced().then(|| admin.active_sod_classes()),
                admin_scope.is_some() && admin.role_group_ids().len() == 1,
                || admin.global_any(&[scope]),
            )?;
        }
        Ok(())
    }
}

// In a union of roles, another assignment can mask an OU-only permission.
fn require_privilege(
    allowed: &[&str],
    enforced: Option<&BTreeSet<String>>,
    single_domain: bool,
    global: impl FnOnce() -> bool,
) -> Result<(), Denial> {
    // A shared read may belong to several classes, but the principal must
    // have exactly one of them active under enforced separation of duties.
    let mismatch = |expected: &str| enforced.is_some_and(|c| c.len() != 1 || !c.contains(expected));
    if enforced.is_none() || allowed.iter().copied().all(mismatch) || (!single_domain && !global())
    {
        return Err(Denial::Ineligible);
    }
    Ok(())
}

pub struct AuthzDelegationChainCapGuard<'a> {
    binding: Binding,
    ceiling: Policy<'a>,
    hops: &'a [Hop<'a>],
    terminal: Option<Denial>,
    last_now: i64,
}

impl<'a> AuthzDelegationChainCapGuard<'a> {
    pub fn new(binding: Binding, ceiling: Policy<'a>, hops: &'a [Hop<'a>]) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.root_user_id <= 0
            || binding.leaf_actor_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(MAX_DEPTH)?;
        if !(1..=ceiling.max_depth).contains(&hops.len()) {
            return Err(Denial::DepthLimit);
        }
        let mut parent = binding.root_user_id;
        let mut scopes = ceiling.allowed_scopes;
        let mut seen = HashSet::new();
        seen.try_reserve(hops.len().checked_add(1).ok_or(Denial::Capacity)?)
            .map_err(|_| Denial::Capacity)?;
        seen.insert(parent);
        for hop in hops {
            if hop.tenant_id != binding.tenant_id
                || hop.from_actor_id != parent
                || hop.to_actor_id <= 0
            {
                return Err(Denial::InvalidChain);
            }
            if !valid_scopes(hop.granted_scopes) {
                return Err(Denial::InvalidScope);
            }
            require_subset(hop.granted_scopes, scopes)?;
            if !seen.insert(hop.to_actor_id) {
                return Err(Denial::Cycle);
            }
            parent = hop.to_actor_id;
            scopes = hop.granted_scopes;
        }
        if parent != binding.leaf_actor_id {
            return Err(Denial::WrongBinding);
        }
        Ok(Self {
            binding,
            ceiling,
            hops,
            terminal: None,
            last_now: 0,
        })
    }

    /// Accept matching retirement even without a request, policy or clock.
    /// Compromise takes precedence and can upgrade an earlier revocation.
    pub fn observe(&mut self, binding: Binding, evidence: Evidence) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        if evidence.compromised {
            self.terminal = Some(Denial::Compromised);
        } else if evidence.revoked && self.terminal.is_none() {
            self.terminal = Some(Denial::Revoked);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if !evidence.active {
            return Err(Denial::Ineligible);
        }
        Ok(())
    }

    /// Supply the binding from the verified credential and the complete
    /// route-required scope set. Only success advances the Unix-second clock.
    pub fn authorize(
        &mut self,
        live: Live<'_>,
        presented: Binding,
        requested_scopes: &[&str],
        now: i64,
    ) -> Result<(), Denial> {
        let observed = self.observe(live.binding, live.evidence);
        if presented != self.binding {
            return Err(Denial::WrongBinding);
        }
        observed?;
        let first = self.hops.first().ok_or(Denial::InvalidChain)?;
        let leaf = self.hops.last().ok_or(Denial::InvalidChain)?;
        let (root, actors) = live.actors.split_first().ok_or(Denial::Ineligible)?;
        if actors.len() != self.hops.len() {
            return Err(Denial::Ineligible);
        }
        root.require_direct_user(self.binding, self.binding.root_user_id)?;
        for (actor, hop) in actors.iter().zip(self.hops) {
            actor.require_direct_user(self.binding, hop.to_actor_id)?;
        }
        root.require_permissions(self.binding.tenant_id, first.granted_scopes)?;
        for (actor, hop) in actors.iter().zip(self.hops) {
            actor.require_permissions(self.binding.tenant_id, hop.granted_scopes)?;
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        live.policy.validate(self.ceiling.max_depth)?;
        require_subset(live.policy.allowed_scopes, self.ceiling.allowed_scopes)
            .map_err(|_| Denial::InvalidPolicy)?;
        if self.hops.len() > live.policy.max_depth {
            return Err(Denial::DepthLimit);
        }
        // The pinned chain is transitive. Recheck the widest delegated set
        // against live policy even when the request needs only one scope.
        require_subset(first.granted_scopes, live.policy.allowed_scopes)?;
        if !valid_scopes(requested_scopes) {
            return Err(Denial::InvalidScope);
        }
        require_subset(requested_scopes, leaf.granted_scopes)?;
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use setjoin_contracts::ids::ActorId;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        root_user_id: 11,
        leaf_actor_id: 33,
        generation: Generation(4),
    };
    const READ: &[&str] = &["mail.read"];
    const BOTH: &[&str] = &["mail.read", "drive:read"];
    const POLICY: Policy<'static> = Policy {
        max_depth: 3,
        allowed_scopes: BOTH,
    };
    const ACTIVE: Evidence = Evidence {
        active: true,
        revoked: false,
        compromised: false,
    };
    const REVOKED: Evidence = Evidence {
        revoked: true,
        ..ACTIVE
    };
    const BOTH_FLAGS: Evidence = Evidence {
        compromised: true,
        ..REVOKED
    };

    const fn hop<'a>(from: i64, to: i64, scopes: &'a [&'a str]) -> Hop<'a> {
        Hop {
            tenant_id: 7,
            from_actor_id: from,
            to_actor_id: to,
            granted_scopes: scopes,
        }
    }

    const HOPS: &[Hop<'static>] = &[hop(11, 22, BOTH), hop(22, 33, READ)];

    fn guard() -> AuthzDelegationChainCapGuard<'static> {
        AuthzDelegationChainCapGuard::new(BINDING, POLICY, HOPS).unwrap()
    }

    fn principal(
        id: i64,
        domain: Option<i64>,
        generation: u64,
        guest: bool,
        acting: bool,
    ) -> UserPrincipal {
        UserPrincipal::new(
            ActorId::new(id).unwrap(),
            guest,
            domain,
            Default::default(),
            Default::default(),
            Generation(generation),
            acting.then(|| ActorId::new(99).unwrap()),
            AuditMeta::new("", ""),
        )
    }

    fn users() -> [UserPrincipal; 3] {
        [11, 22, 33].map(|id| principal(id, Some(7), 4, false, false))
    }

    fn live<'a>(actors: &'a [Actor<'a>]) -> Live<'a> {
        Live {
            binding: BINDING,
            evidence: ACTIVE,
            policy: POLICY,
            actors,
        }
    }

    fn actor(user: &UserPrincipal) -> Actor<'_> {
        Actor { user, admin: None }
    }

    #[test]
    fn equal_reordered_scopes_and_attenuation_work_but_dropped_scopes_stay_dropped() {
        let users = users();
        let actors = users.each_ref().map(actor);
        let live = live(&actors);
        let reordered = &["drive:read", "mail.read"];
        let hops = [hop(11, 22, reordered), hop(22, 33, BOTH)];
        let mut equal = AuthzDelegationChainCapGuard::new(BINDING, POLICY, &hops).unwrap();
        assert_eq!(equal.authorize(live, BINDING, reordered, 0), Ok(()));
        assert_eq!(equal.authorize(live, BINDING, READ, 0), Ok(()));
        let mut g = guard();
        for scopes in [
            BOTH,
            &["drive:read"],
            &["Mail.read"],
            &["mail"],
            &["mail.read.extra"],
        ] {
            assert_eq!(g.authorize(live, BINDING, scopes, 50), Err(ScopeEscalation));
        }
        assert_eq!(g.authorize(live, BINDING, READ, 1), Ok(()));
        let drive: &[&str] = &["drive:read"];
        for (middle, leaf) in [(BOTH, READ), (drive, drive)] {
            let chain = [hop(11, 22, READ), hop(22, 44, middle), hop(44, 33, leaf)];
            assert!(matches!(
                AuthzDelegationChainCapGuard::new(BINDING, POLICY, &chain),
                Err(ScopeEscalation)
            ));
        }
        let narrow = Policy {
            allowed_scopes: READ,
            ..POLICY
        };
        assert!(matches!(
            AuthzDelegationChainCapGuard::new(BINDING, narrow, HOPS),
            Err(ScopeEscalation)
        ));
        let restricted = Live {
            policy: narrow,
            ..live
        };
        assert_eq!(
            g.authorize(restricted, BINDING, READ, 50),
            Err(ScopeEscalation)
        );
        assert_eq!(g.authorize(live, BINDING, READ, 2), Ok(()));
    }

    #[test]
    fn live_policy_can_narrow_to_the_exact_issued_depth_and_grants() {
        let users = users();
        let actors = users.each_ref().map(actor);
        let hops = [hop(11, 22, READ), hop(22, 33, READ)];
        let mut g = AuthzDelegationChainCapGuard::new(BINDING, POLICY, &hops).unwrap();
        let policy = Policy {
            max_depth: 2,
            allowed_scopes: READ,
        };
        assert_eq!(
            g.authorize(
                Live {
                    policy,
                    ..live(&actors)
                },
                BINDING,
                READ,
                0
            ),
            Ok(())
        );
    }

    #[test]
    fn repeated_actors_broken_links_and_cross_tenant_substitution_are_denied() {
        for hops in [
            [hop(11, 22, READ), hop(22, 11, READ), hop(11, 33, READ)],
            [hop(11, 22, READ), hop(22, 22, READ), hop(22, 33, READ)],
            [hop(11, 33, READ), hop(33, 22, READ), hop(22, 33, READ)],
        ] {
            assert!(matches!(
                AuthzDelegationChainCapGuard::new(BINDING, POLICY, &hops),
                Err(Cycle)
            ));
        }
        for bad in [
            hop(44, 33, READ),
            hop(22, 0, READ),
            Hop {
                tenant_id: 8,
                ..hop(22, 33, READ)
            },
        ] {
            let hops = [hop(11, 22, READ), bad];
            assert!(matches!(
                AuthzDelegationChainCapGuard::new(BINDING, POLICY, &hops),
                Err(InvalidChain)
            ));
        }
        assert!(matches!(
            AuthzDelegationChainCapGuard::new(BINDING, POLICY, &[hop(11, 22, READ)]),
            Err(WrongBinding)
        ));
    }

    #[test]
    fn every_actor_must_be_a_current_sealed_direct_user_in_order() {
        let users = users();
        let actors = users.each_ref().map(actor);
        let mut g = guard();
        for incomplete in [&[][..], &actors[..2], &[actor(&users[0]); 4]] {
            assert_eq!(
                g.authorize(live(incomplete), BINDING, READ, 10),
                Err(Ineligible)
            );
        }
        for (index, id) in [11, 22, 33].into_iter().enumerate() {
            for other in [
                principal(55, Some(7), 4, false, false),
                principal(id, None, 4, false, false),
                principal(id, Some(8), 4, false, false),
                principal(id, Some(7), 0, false, false),
                principal(id, Some(7), 3, false, false),
                principal(id, Some(7), 4, true, false),
                principal(id, Some(7), 4, false, true),
                principal(id, Some(7), 4, false, false).with_agent_grant_id(Some("agent".into())),
            ] {
                let mut invalid = actors;
                invalid[index] = actor(&other);
                assert_eq!(
                    g.authorize(live(&invalid), BINDING, READ, 10),
                    Err(Ineligible)
                );
            }
        }
        assert_eq!(g.authorize(live(&actors), BINDING, READ, 0), Ok(()));
    }

    #[test]
    fn depth_counts_edges_and_neither_policy_can_be_clamped() {
        let max = Policy {
            max_depth: MAX_DEPTH,
            ..POLICY
        };
        let hops: Vec<_> = (11..=19).map(|i| hop(i, i + 1, READ)).collect();
        let binding = Binding {
            leaf_actor_id: 19,
            ..BINDING
        };
        assert!(AuthzDelegationChainCapGuard::new(binding, max, &hops[..MAX_DEPTH]).is_ok());
        for invalid in [&[][..], &hops] {
            assert!(matches!(
                AuthzDelegationChainCapGuard::new(binding, max, invalid),
                Err(DepthLimit)
            ));
        }
        for max_depth in [0, MAX_DEPTH + 1, usize::MAX] {
            let policy = Policy {
                max_depth,
                ..POLICY
            };
            assert!(matches!(
                AuthzDelegationChainCapGuard::new(BINDING, policy, HOPS),
                Err(InvalidPolicy)
            ));
        }
        let users = users();
        let actors = users.each_ref().map(actor);
        let live = live(&actors);
        let mut g = guard();
        for policy in [
            max,
            Policy {
                max_depth: 0,
                ..POLICY
            },
            Policy {
                allowed_scopes: &["mail.read", "mail.send"],
                ..POLICY
            },
        ] {
            assert_eq!(
                g.authorize(Live { policy, ..live }, BINDING, READ, 200),
                Err(InvalidPolicy)
            );
        }
        let policy = Policy {
            max_depth: 1,
            ..POLICY
        };
        assert_eq!(
            g.authorize(Live { policy, ..live }, BINDING, READ, 200),
            Err(DepthLimit)
        );
        assert_eq!(g.authorize(live, BINDING, READ, 0), Ok(()));
    }

    #[test]
    fn reject_invalid_bindings_and_isolate_terminal_evidence_on_all_four_dimensions() {
        for bad in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                root_user_id: -1,
                ..BINDING
            },
            Binding {
                leaf_actor_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                AuthzDelegationChainCapGuard::new(bad, POLICY, HOPS),
                Err(InvalidBinding)
            ));
        }
        let users = users();
        let actors = users.each_ref().map(actor);
        let live = live(&actors);
        for other in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                root_user_id: 12,
                ..BINDING
            },
            Binding {
                leaf_actor_id: 34,
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ] {
            let mut g = guard();
            assert_eq!(g.observe(other, BOTH_FLAGS), Err(WrongBinding));
            assert_eq!(g.authorize(live, other, READ, 10), Err(WrongBinding));
            assert_eq!(g.authorize(live, BINDING, READ, 0), Ok(()));
            assert_eq!(g.observe(BINDING, REVOKED), Err(Revoked));
            assert_eq!(g.observe(other, BOTH_FLAGS), Err(WrongBinding));
            assert_eq!(g.observe(BINDING, ACTIVE), Err(Revoked));
        }
    }

    #[test]
    fn matching_retirement_precedes_request_policy_principals_and_time() {
        let users = users();
        let actors = users.each_ref().map(actor);
        let compromised = Evidence {
            compromised: true,
            ..Evidence::default()
        };
        for (evidence, reason) in [
            (REVOKED, Revoked),
            (compromised, Compromised),
            (BOTH_FLAGS, Compromised),
        ] {
            let mut g = guard();
            let invalid = Live {
                evidence,
                policy: Policy {
                    max_depth: 0,
                    ..POLICY
                },
                ..live(&[])
            };
            let other = Binding {
                tenant_id: 8,
                ..BINDING
            };
            assert_eq!(g.authorize(invalid, other, &[], -1), Err(WrongBinding));
            assert_eq!(g.observe(BINDING, Evidence::default()), Err(reason));
            assert_eq!(
                g.authorize(live(&actors), BINDING, READ, i64::MAX),
                Err(reason)
            );
            assert_eq!(g.authorize(live(&actors), BINDING, READ, 1), Err(reason));
            assert_eq!(g.observe(BINDING, compromised), Err(Compromised));
            assert_eq!(g.observe(BINDING, REVOKED), Err(Compromised));
            assert_eq!(g.observe(BINDING, ACTIVE), Err(Compromised));
        }
    }

    #[test]
    fn quarantine_clears_and_bad_clocks_cannot_advance_or_rewind_time() {
        let users = users();
        let actors = users.each_ref().map(actor);
        let live = live(&actors);
        let mut g = guard();
        assert_eq!(g.authorize(live, BINDING, READ, 9), Ok(()));
        let inactive = Live {
            evidence: Evidence::default(),
            ..live
        };
        assert_eq!(g.authorize(inactive, BINDING, READ, 100), Err(Ineligible));
        for bad in [i64::MIN, -1, 8, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(g.authorize(live, BINDING, READ, bad), Err(InvalidTime));
            assert_eq!(g.authorize(live, BINDING, READ, 9), Ok(()));
        }
        assert_eq!(g.authorize(live, BINDING, READ, MAX_UNIX_SECONDS), Ok(()));
        assert_eq!(g.authorize(live, BINDING, READ, 9), Err(InvalidTime));
    }

    #[test]
    fn reject_malformed_scopes_at_issuance_each_hop_and_use() {
        let users = users();
        let actors = users.each_ref().map(actor);
        let mut g = guard();
        let long = "x".repeat(MAX_SCOPE_BYTES + 1);
        let mut reject = |scopes: &[&str]| {
            let policy = Policy {
                allowed_scopes: scopes,
                ..POLICY
            };
            assert!(matches!(
                AuthzDelegationChainCapGuard::new(BINDING, policy, HOPS),
                Err(InvalidPolicy)
            ));
            for hops in [
                [hop(11, 22, scopes), hop(22, 33, READ)],
                [hop(11, 22, BOTH), hop(22, 33, scopes)],
            ] {
                assert!(matches!(
                    AuthzDelegationChainCapGuard::new(BINDING, POLICY, &hops),
                    Err(InvalidScope)
                ));
            }
            assert_eq!(
                g.authorize(live(&actors), BINDING, scopes, 99),
                Err(InvalidScope)
            );
        };
        reject(&[]);
        reject(&["mail.read", "mail.read"]);
        for invalid in [
            "",
            "*",
            "mail.*",
            "m*il",
            "users.impersonate",
            "a b",
            "a\t",
            "a\u{c}",
            "a\u{85}",
            "a\u{a0}",
            "a\u{034f}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{200b}",
            "a\u{202e}",
            "a\u{fe00}",
            "a\u{e0100}",
            &long,
        ] {
            reject(&[invalid]);
        }
        let tokens: Vec<_> = (0..=MAX_SCOPES)
            .map(|i| format!("{i:0width$}", width = MAX_SCOPE_BYTES))
            .collect();
        let scopes: Vec<_> = tokens.iter().map(String::as_str).collect();
        reject(&scopes);
        assert_eq!(g.authorize(live(&actors), BINDING, READ, 0), Ok(()));
        let max = &scopes[..MAX_SCOPES];
        let policy = Policy {
            allowed_scopes: max,
            ..POLICY
        };
        let hops = [hop(11, 22, max), hop(22, 33, max)];
        let mut g = AuthzDelegationChainCapGuard::new(BINDING, policy, &hops).unwrap();
        assert_eq!(
            g.authorize(
                Live {
                    policy,
                    ..live(&actors)
                },
                BINDING,
                max,
                0
            ),
            Ok(())
        );
    }

    #[test]
    fn narrower_request_cannot_hide_missing_privilege_at_an_earlier_hop() {
        let users = users();
        let actors = users.each_ref().map(actor);
        let grant = &["mail.read", "users.read"];
        let policy = Policy {
            allowed_scopes: grant,
            ..POLICY
        };
        let hops = [hop(11, 22, grant), hop(22, 33, READ)];
        let mut g = AuthzDelegationChainCapGuard::new(BINDING, policy, &hops).unwrap();
        assert_eq!(
            g.authorize(
                Live {
                    policy,
                    ..live(&actors)
                },
                BINDING,
                READ,
                0
            ),
            Err(Ineligible)
        );

        let audit = BTreeSet::from(["audit".to_owned()]);
        let mixed = BTreeSet::from(["audit".to_owned(), "system".to_owned()]);
        let allowed = perm_sod_classes("users.read");
        for classes in [None, Some(&BTreeSet::new()), Some(&mixed)] {
            assert_eq!(
                require_privilege(allowed, classes, true, || true),
                Err(Ineligible)
            );
        }
        for name in ["users.create", "users.read.extra", "users.impersonate"] {
            assert_eq!(
                require_privilege(perm_sod_classes(name), Some(&audit), true, || true),
                Err(Ineligible)
            );
        }
        assert_eq!(
            require_privilege(allowed, Some(&audit), false, || false),
            Err(Ineligible)
        );
        assert_eq!(
            require_privilege(allowed, Some(&audit), false, || true),
            Ok(())
        );
        assert_eq!(
            require_privilege(allowed, Some(&audit), true, || false),
            Ok(())
        );
    }

    #[test]
    fn error_debug_is_a_fixed_classification() {
        let users = users();
        let actors = users.each_ref().map(actor);
        let result = guard().authorize(live(&actors), BINDING, &["private.scope"], 0);
        assert_eq!(format!("{result:?}"), "Err(ScopeEscalation)");
    }

    #[test]
    fn unclassifiable_admin_scopes_are_rejected_and_authz_precedes_scope_oracles() {
        for scope in UNCLASSIFIABLE_ADMIN_SCOPES {
            assert!(!valid_scopes(&[scope]), "must reject {scope}");
        }
        assert_eq!(
            guard().authorize(live(&[]), BINDING, &["private.scope"], -1),
            Err(Ineligible)
        );
    }
}
