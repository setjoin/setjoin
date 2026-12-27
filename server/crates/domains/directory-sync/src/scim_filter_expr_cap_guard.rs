//! Administrative preflight for a connector's SCIM User filter (RFC 7644 §3.4.2.2).
//! Use one guard per source generation under the connector lease. Restore terminal
//! observations before use and persist them even when the request is refused.
//! Pass the complete, once URL-decoded filter. Admission returns counts only and
//! does not authorize a directory read or translation by the single-node SQL codec.
//!
//! The shared User grammar owns full-path and operator allowlists, literal types,
//! Unicode checks after JSON unescaping, value paths and expression tree limits.
#![forbid(unsafe_code)]

use crate::scim_filter_depth_guard::{self as grammar, FilterError, Scope};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

pub use grammar::{MAX_DEPTH, MAX_FILTER_BYTES, MAX_PREDICATES as MAX_TERMS};
/// A predicate itself occupies one level of the expression tree.
pub const MAX_PAREN_DEPTH: usize = MAX_DEPTH - 1;
pub const MAX_WILDCARD_COST: usize = 8;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub connector_id: i64,
    /// Connector generation, independent of the direct session generation.
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Suspended,
    Revoked,
}

/// Inclusive limits. Each co or ew predicate costs one leading wildcard,
/// including inside negation and value paths. Zero disables both operators.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_filter_bytes: usize,
    pub max_depth: usize,
    pub max_paren_depth: usize,
    pub max_terms: usize,
    pub max_wildcard_cost: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_filter_bytes: MAX_FILTER_BYTES,
            max_depth: MAX_DEPTH,
            max_paren_depth: MAX_PAREN_DEPTH,
            max_terms: MAX_TERMS,
            max_wildcard_cost: MAX_WILDCARD_COST,
        }
    }
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_filter_bytes).contains(&self.max_filter_bytes)
            || !(1..=ceiling.max_depth).contains(&self.max_depth)
            || !(1..=ceiling.max_paren_depth).contains(&self.max_paren_depth)
            || !(1..=ceiling.max_terms).contains(&self.max_terms)
            || self.max_wildcard_cost > ceiling.max_wildcard_cost
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Independently resolved connector evidence. Never derive it from the filter.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilterStats {
    pub depth: usize,
    pub paren_depth: usize,
    pub terms: usize,
    pub wildcard_cost: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    InvalidBinding,
    Revoked,
    Suspended,
    InvalidClock,
    Forbidden,
    InvalidPolicy,
    Filter(FilterError),
    ParenDepth,
    WildcardCost,
    Capacity,
}

// Private projection of the two fresh, sealed principals.
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain_id: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    enforced_classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        &self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<Scope<'static>, Denial> {
        // Exact identity.write row of admin-identity's private PERM_CLASSES.
        let [permission] = crate::IDENTITY_WRITE;
        let expected = "security";
        if self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain_id != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.enforced_classes.is_none()
            || self
                .enforced_classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || !self.permissions.contains(permission)
            || self.permissions.contains("users.impersonate")
        {
            return Err(Denial::Forbidden);
        }
        // Another role's unrestricted permission cannot lift an OU restriction.
        if (self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::IDENTITY_WRITE) {
            return Err(Denial::Forbidden);
        }
        Ok(Scope {
            tenant_id: tenant,
            bearer_scope: permission,
        })
    }
}

pub struct ScimFilterExprCapGuard {
    binding: Binding,
    ceiling: Policy,
    terminal: Option<Denial>,
    last_now: i64,
}

impl ScimFilterExprCapGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy::default())?;
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Record the first matching terminal state independently of any request.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Revoked => Denial::Revoked,
            State::Suspended => Denial::Suspended,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use fresh principals from one direct session and trusted Unix seconds.
    /// Only successful admission advances the clock.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        filter: &str,
        now: i64,
    ) -> Result<FilterStats, Denial> {
        self.check_with(live, filter, now, |tenant| {
            Access {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain_id: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant, |keys| admin.global_any(keys))
        })
    }

    fn check_with(
        &mut self,
        live: Live,
        filter: &str,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<Scope<'static>, Denial>,
    ) -> Result<FilterStats, Denial> {
        self.observe(live.binding, live.state)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let authorized = authorize(self.binding.tenant_id)?;
        live.policy.validate(self.ceiling)?;
        let [permission] = crate::IDENTITY_WRITE;
        let target = Scope {
            tenant_id: self.binding.tenant_id,
            bearer_scope: permission,
        };
        let tree = grammar::validate_filter(
            authorized,
            target,
            grammar::Policy {
                max_filter_bytes: live.policy.max_filter_bytes,
                max_depth: live.policy.max_depth,
                max_predicates: live.policy.max_terms,
                ..grammar::Policy::default()
            },
            filter,
        )
        .map_err(Denial::Filter)?;
        let stats = measure(filter, tree, live.policy)?;
        self.last_now = now;
        Ok(stats)
    }
}

// The grammar has consumed the entire bounded input. Track parenthesis depth
// across value paths without counting brackets or syntax inside JSON strings.
fn measure(
    filter: &str,
    tree: grammar::FilterStats,
    policy: Policy,
) -> Result<FilterStats, Denial> {
    let syntax = Denial::Filter(FilterError::InvalidSyntax);
    let mut stats = FilterStats {
        depth: tree.depth,
        paren_depth: 0,
        terms: tree.predicates,
        wildcard_cost: 0,
    };
    let mut groups = Vec::new();
    groups
        .try_reserve(tree.depth)
        .map_err(|_| Denial::Capacity)?;
    let mut depth = 0usize;
    let mut chars = filter.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => loop {
                match chars.next().ok_or(syntax)? {
                    '"' => break,
                    '\\' => {
                        chars.next().ok_or(syntax)?;
                    }
                    _ => {}
                }
            },
            '(' | '[' => {
                if groups.len() >= tree.depth {
                    return Err(syntax);
                }
                groups.push((if c == '(' { ')' } else { ']' }, depth));
                if c == '(' {
                    depth = depth
                        .checked_add(1)
                        .filter(|d| *d <= policy.max_paren_depth)
                        .ok_or(Denial::ParenDepth)?;
                    stats.paren_depth = stats.paren_depth.max(depth);
                }
            }
            ')' | ']' => {
                let (expected, outer) = groups.pop().ok_or(syntax)?;
                if c != expected {
                    return Err(syntax);
                }
                depth = outer;
            }
            // Both substring operators require spaces on either side.
            ' ' if chars.as_str().get(..3).is_some_and(|op| {
                op.eq_ignore_ascii_case("co ") || op.eq_ignore_ascii_case("ew ")
            }) =>
            {
                stats.wildcard_cost = stats
                    .wildcard_cost
                    .checked_add(1)
                    .filter(|cost| *cost <= policy.max_wildcard_cost)
                    .ok_or(Denial::WildcardCost)?;
            }
            _ => {}
        }
    }
    if !groups.is_empty() {
        return Err(syntax);
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        connector_id: 3,
        generation: Generation(4),
    };

    fn live(policy: Policy) -> Live {
        Live {
            binding: BINDING,
            state: State::Active,
            policy,
        }
    }

    fn guard() -> ScimFilterExprCapGuard {
        ScimFilterExprCapGuard::new(BINDING, Policy::default()).unwrap()
    }

    fn authorized(tenant_id: i64) -> Result<Scope<'static>, Denial> {
        assert_eq!(tenant_id, BINDING.tenant_id);
        Ok(Scope {
            tenant_id,
            bearer_scope: "identity.write",
        })
    }

    fn check(filter: &str, policy: Policy) -> Result<FilterStats, Denial> {
        guard().check_with(live(policy), filter, 0, authorized)
    }

    #[test]
    fn binding_is_checked_before_latch_and_clock() {
        let defaults = Policy::default();
        for bad in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                connector_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                ScimFilterExprCapGuard::new(bad, defaults),
                Err(InvalidBinding)
            ));
        }
        for foreign in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                connector_id: 4,
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ] {
            let mut g = guard();
            assert_eq!(g.observe(foreign, State::Revoked), Err(InvalidBinding));
            assert!(g.check_with(live(defaults), "id pr", 0, authorized).is_ok());
            assert_eq!(g.observe(BINDING, State::Suspended), Err(Suspended));
            let other = Live {
                binding: foreign,
                ..live(defaults)
            };
            assert_eq!(
                g.check_with(other, "", -1, |_| unreachable!()),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(BINDING, State::Active), Err(Suspended));
        }
    }

    #[test]
    fn terminal_evidence_survives_bad_clocks_policy_and_session() {
        for (state, reason) in [(State::Suspended, Suspended), (State::Revoked, Revoked)] {
            for now in [-1, 0, i64::MAX] {
                let mut g = guard();
                let mut evidence = live(Policy::default());
                evidence.state = state;
                evidence.policy.max_terms = 0;
                assert_eq!(
                    g.check_with(evidence, "", now, |_| unreachable!()),
                    Err(reason)
                );
                assert_eq!(g.observe(BINDING, State::Revoked), Err(reason));
                assert_eq!(
                    g.check_with(live(Policy::default()), "id pr", 1, authorized),
                    Err(reason)
                );
                assert_eq!(g.last_now, 0);
            }
        }
    }

    #[test]
    fn only_success_advances_a_monotone_clock() {
        let mut g = guard();
        let active = live(Policy::default());
        for now in [i64::MIN, -1, i64::MAX, MAX_UNIX_SECONDS + 1] {
            assert_eq!(
                g.check_with(active, "", now, |_| unreachable!()),
                Err(InvalidClock)
            );
        }
        assert!(g.check_with(active, "id pr", 5, authorized).is_ok());
        assert_eq!(
            g.check_with(active, "id pr", 4, authorized),
            Err(InvalidClock)
        );
        assert_eq!(
            g.check_with(active, "", 10, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(
            g.check_with(active, "hash pr", 10, authorized),
            Err(Filter(FilterError::UnknownAttribute))
        );
        assert_eq!(g.last_now, 5);
        assert!(g.check_with(active, "id pr", 5, authorized).is_ok());
    }

    #[test]
    fn policies_are_never_clamped_or_committed_on_denial() {
        let hard = Policy::default();
        let ceiling = Policy {
            max_filter_bytes: 50,
            max_depth: 4,
            max_paren_depth: 2,
            max_terms: 3,
            max_wildcard_cost: 1,
        };
        for limit in [hard, ceiling] {
            let mut g = ScimFilterExprCapGuard::new(BINDING, limit).unwrap();
            for policy in [
                Policy {
                    max_filter_bytes: 0,
                    ..limit
                },
                Policy {
                    max_depth: 0,
                    ..limit
                },
                Policy {
                    max_paren_depth: 0,
                    ..limit
                },
                Policy {
                    max_terms: 0,
                    ..limit
                },
                Policy {
                    max_filter_bytes: limit.max_filter_bytes + 1,
                    ..limit
                },
                Policy {
                    max_depth: limit.max_depth + 1,
                    ..limit
                },
                Policy {
                    max_paren_depth: limit.max_paren_depth + 1,
                    ..limit
                },
                Policy {
                    max_terms: limit.max_terms + 1,
                    ..limit
                },
                Policy {
                    max_wildcard_cost: limit.max_wildcard_cost + 1,
                    ..limit
                },
                Policy {
                    max_wildcard_cost: usize::MAX,
                    ..limit
                },
            ] {
                assert_eq!(
                    g.check_with(live(policy), "id pr", MAX_UNIX_SECONDS, authorized),
                    Err(InvalidPolicy)
                );
                assert_eq!(g.last_now, 0);
            }
            assert!(g.check_with(live(limit), "id pr", 0, authorized).is_ok());
        }
        let invalid = Policy {
            max_filter_bytes: usize::MAX,
            ..hard
        };
        assert!(matches!(
            ScimFilterExprCapGuard::new(BINDING, invalid),
            Err(InvalidPolicy)
        ));
    }

    #[test]
    fn exact_direct_session_scope_permission_and_sod() {
        let actor = ActorId::new(1).unwrap();
        let session = (actor, Generation(9));
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from(["identity.write".to_owned()]);
        let access = Access {
            user: session,
            admin: session,
            domain_id: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            enforced_classes: Some(&classes),
            permissions: &permissions,
        };
        assert!(access.require_direct_user(7, |_| false).is_ok());
        let zero = (actor, Generation(0));
        for bad in [
            Access {
                domain_id: None,
                ..access
            },
            Access {
                domain_id: Some(8),
                ..access
            },
            Access {
                guest: true,
                ..access
            },
            Access {
                impersonated: true,
                ..access
            },
            Access {
                agent: true,
                ..access
            },
            Access {
                admin: (ActorId::new(2).unwrap(), session.1),
                ..access
            },
            Access {
                admin: (actor, Generation(10)),
                ..access
            },
            Access {
                admin: zero,
                user: zero,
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
                enforced_classes: None,
                ..access
            },
            Access {
                enforced_classes: Some(&BTreeSet::new()),
                ..access
            },
            Access {
                enforced_classes: Some(&BTreeSet::from(["system".into()])),
                ..access
            },
            Access {
                enforced_classes: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..access
            },
            Access {
                permissions: &BTreeSet::from(["identity.write.extra".into()]),
                ..access
            },
            Access {
                permissions: &BTreeSet::from(["identity.write".into(), "users.impersonate".into()]),
                ..access
            },
        ] {
            assert_eq!(
                bad.require_direct_user(7, |_| unreachable!()).err(),
                Some(Forbidden)
            );
        }
        for mixed in [
            Access { roles: 2, ..access },
            Access {
                admin_scope: None,
                ..access
            },
        ] {
            assert_eq!(
                mixed.require_direct_user(7, |_| false).err(),
                Some(Forbidden)
            );
            assert!(mixed
                .require_direct_user(7, |keys| keys == ["identity.write"])
                .is_ok());
        }
    }

    #[test]
    fn all_operators_and_only_searchable_paths() {
        let p = Policy::default();
        for op in ["eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le"] {
            assert!(check(&format!(r#"userName {op} "a""#), p).is_ok());
        }
        for attr in [
            "userName",
            "displayName",
            "externalId",
            "name.givenName",
            "name.familyName",
            "emails",
            "emails.value",
            "phoneNumbers.value",
            "title",
            "id",
            "active",
        ] {
            assert!(check(&format!("{attr} pr"), p).is_ok());
        }
        assert!(check(
            r#"not (active eq false OR id GE 2) and name.givenName SW "雪""#,
            p
        )
        .is_ok());
        for attr in [
            "paSSword",
            "password_hash",
            "hash",
            "SECRET",
            "accessToken",
            "token",
            "userName.hash",
            "name.token",
            "emails.password",
            "urn:other:userName",
            "dn",
            "other",
        ] {
            for input in [
                format!("id pr or not ({attr} pr)"),
                format!("emails[{attr} pr]"),
            ] {
                assert_eq!(check(&input, p), Err(Filter(FilterError::UnknownAttribute)));
            }
        }
        for input in [
            "",
            "  ",
            "id pr or",
            "not id pr",
            "id pr xor id pr",
            "id pr garbage",
            "id pr)",
            "(id pr",
            "active gt true",
            "id co 1",
            "id eq -0.0",
            "emails[userName pr]",
            r#"title regex "x""#,
            r#"title like "x""#,
            r#"title eq "unfinished"#,
            r#"title co "\u002a""#,
            r#"title ew "a_b""#,
            r#"title eq "x"or id pr"#,
        ] {
            assert!(check(input, p).is_err());
        }
    }

    #[test]
    fn separate_inclusive_byte_tree_parenthesis_and_term_limits() {
        let p = Policy::default();
        let text = r#"title eq "雪""#;
        let bytes = Policy {
            max_filter_bytes: text.len(),
            ..p
        };
        assert!(check(text, bytes).is_ok());
        assert_eq!(
            check(&format!(" {text}"), bytes),
            Err(Filter(FilterError::TooLong))
        );
        assert_eq!(
            check(&"(".repeat(MAX_FILTER_BYTES + 1), p),
            Err(Filter(FilterError::TooLong))
        );

        let tight = Policy {
            max_paren_depth: 1,
            max_terms: 2,
            ..p
        };
        assert_eq!(
            check("not (id pr) or (active pr)", tight),
            Ok(FilterStats {
                depth: 3,
                paren_depth: 1,
                terms: 2,
                wildcard_cost: 0,
            })
        );
        assert_eq!(check("(emails[not(value pr)])", tight), Err(ParenDepth));
        assert_eq!(
            check("emails[value pr or type pr] and id pr", tight),
            Err(Filter(FilterError::TooManyPredicates))
        );
        let shallow = Policy { max_depth: 2, ..p };
        assert!(check("id pr and id pr", shallow).is_ok());
        assert_eq!(
            check("id pr and id pr and id pr", shallow),
            Err(Filter(FilterError::TooDeep))
        );
        let deep = format!(
            "{}id pr{}",
            "(".repeat(MAX_PAREN_DEPTH),
            ")".repeat(MAX_PAREN_DEPTH)
        );
        assert_eq!(check(&deep, p).unwrap().paren_depth, MAX_PAREN_DEPTH);
        assert_eq!(
            check(&format!("({deep})"), p),
            Err(Filter(FilterError::TooDeep))
        );
    }

    #[test]
    fn leading_wildcards_span_all_branches_and_ignore_quoted_syntax() {
        let p = Policy {
            max_wildcard_cost: 2,
            ..Policy::default()
        };
        let input = r#"not (emails[type eq "work" and value   cO  "a"]) OR (userName Ew "z" and title sw "x")"#;
        let stats = check(input, p).unwrap();
        assert_eq!(
            (stats.terms, stats.paren_depth, stats.wildcard_cost),
            (4, 1, 2)
        );
        for op in ["co", "EW"] {
            let over = format!(r#"{input} or title {op} "a""#);
            assert_eq!(check(&over, p), Err(WildcardCost));
        }
        let none = Policy {
            max_wildcard_cost: 0,
            ..p
        };
        let literal = r#"displayName eq " co ( \" Ew ) \u0022 co " and title sw "雪""#;
        assert_eq!(check(literal, none).unwrap().wildcard_cost, 0);
        assert_eq!(
            check(&format!(r#"{literal} or title ew "a""#), none),
            Err(WildcardCost)
        );
    }

    #[test]
    fn raw_and_json_escaped_invisibles_are_refused() {
        for c in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2067}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let mut escaped = String::new();
            for unit in c.encode_utf16(&mut [0; 2]) {
                escaped.push_str(&format!(r"\u{unit:04x}"));
            }
            for bad in [c.to_string(), escaped] {
                let filter = format!(r#"title eq "a{bad}b""#);
                assert_eq!(
                    check(&filter, Policy::default()),
                    Err(Filter(FilterError::InvalidLiteral))
                );
            }
            assert!(check(&format!("id{c}pr"), Policy::default()).is_err());
        }
    }

    #[test]
    fn diagnostics_carry_only_categories_and_counts() {
        let p = Policy::default();
        let ok = check(r#"userName eq "CN=private-marker,OU=synthetic""#, p);
        assert!(ok.is_ok());
        assert_eq!(ok, check(r#"userName eq "other""#, p));
        let bad = check(r#"private-marker eq "CN=private-marker""#, p);
        assert_eq!(bad, Err(Filter(FilterError::UnknownAttribute)));
        assert!(!format!("{ok:?} {bad:?}").contains("private-marker"));
    }
}
