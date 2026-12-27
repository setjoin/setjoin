//! Screen the original RFC 4515 text before constructing a search tree.
//! Serialize admissions and observations per authenticated bind and discard
//! the guard on rebind. Scope, visibility, attribute grants and BER admission
//! remain separate. Never log filter text, names or hashes.
#![forbid(unsafe_code)]

use crate::attr_filter_depth_guard as text;
pub use crate::attr_filter_depth_guard::FilterError;
use crate::filter_ast_depth_guard::MAX_SUBSTRING_WILDCARDS;
pub use crate::ldap_deref_alias_cap_guard::DnDigest;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use std::collections::BTreeSet;
use Denial::*;

/// Use the host's ldap_dn_digest! adapter (SHA-256 CtOutput equality).
/// Hash the server's validated canonical bind DN, never a client claim.
#[derive(PartialEq, Eq)]
pub struct Binding<D: DnDigest> {
    pub tenant_id: i64,
    pub bind_dn_hash: D,
    pub generation: u64,
}

#[derive(Clone, Copy, Default)]
pub struct Evidence {
    pub aborted: bool,
    pub revoked: bool,
}

/// Inclusive limits. The root has depth one. Presence costs one global
/// wildcard but no substring wildcard. Zero disables the corresponding
/// wildcard class. Escaped LDAP stars are literal.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_filter_bytes: usize,
    pub max_depth: usize,
    pub max_nodes: usize,
    pub max_and_fanout: usize,
    pub max_or_fanout: usize,
    pub max_wildcards: usize,
    /// Per substring assertion, in addition to the whole-filter limit.
    pub max_substring_wildcards: usize,
}

impl Policy {
    pub const CEILING: Self = Self {
        max_filter_bytes: text::MAX_FILTER_BYTES,
        max_depth: text::MAX_DEPTH,
        max_nodes: text::MAX_NODES,
        max_and_fanout: text::MAX_BRANCHES,
        max_or_fanout: text::MAX_BRANCHES,
        max_wildcards: text::MAX_WILDCARDS,
        max_substring_wildcards: MAX_SUBSTRING_WILDCARDS,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_filter_bytes).contains(&self.max_filter_bytes)
            || !(1..=ceiling.max_depth).contains(&self.max_depth)
            || !(1..=ceiling.max_nodes).contains(&self.max_nodes)
            || !(1..=ceiling.max_and_fanout).contains(&self.max_and_fanout)
            || !(1..=ceiling.max_or_fanout).contains(&self.max_or_fanout)
            || self.max_wildcards > ceiling.max_wildcards
            || self.max_substring_wildcards > ceiling.max_substring_wildcards
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::CEILING
    }
}

/// Independently resolved server evidence, including a fresh policy.
pub struct Live<'a, D: DnDigest> {
    pub binding: &'a Binding<D>,
    pub evidence: Evidence,
    pub quarantined: bool,
    pub policy: Policy,
}

pub struct Request<'a, D: DnDigest> {
    pub binding: &'a Binding<D>,
    pub filter: &'a str,
}

/// Supply both sealed principals for administrative searches. The mode
/// chosen at bind cannot change and never expands the search profile.
pub struct Authority<'a> {
    pub user: &'a UserPrincipal,
    pub admin: Option<&'a AdminPrincipal>,
}

/// Internal categories only. Send a uniform refusal with no matched DN.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Aborted,
    Revoked,
    AccessDenied,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    Filter(FilterError),
}

// Private in admin-identity. A parity test checks the full catalog.
const PERM_CLASSES: &[(&str, &[&str])] = &[
    ("users.read", &["system", "security", "audit"]),
    ("users.create", &["system"]),
    ("users.delete", &["system"]),
    ("domains.read", &["system"]),
    ("domains.write", &["system"]),
    ("queue.read", &["system"]),
    ("queue.write", &["system"]),
    ("backup.read", &["system"]),
    ("backup.write", &["system"]),
    ("system.config", &["system"]),
    ("system.upgrade", &["system"]),
    ("mail.pipeline", &["system"]),
    ("mail.offline_policy", &["system"]),
    ("reports.read", &["system"]),
    ("users.suspend", &["security"]),
    ("users.password_reset", &["security"]),
    ("roles.manage", &["security"]),
    ("security.write", &["security"]),
    ("mail.security", &["security"]),
    ("identity.write", &["security"]),
    ("mam.write", &["security"]),
    ("compliance.write", &["security"]),
    ("compliance.read", &["security", "audit"]),
    ("scope_sets.manage", &["security"]),
    ("approvals.view", &["security"]),
    ("approvals.manage", &["security"]),
    ("sharing.read", &["security"]),
    ("sharing.manage", &["security"]),
    ("audit.read", &["audit"]),
    ("audit.export", &["audit"]),
    ("mam.read", &["audit"]),
    ("access.policy_read", &["security"]),
    ("access.policy_write", &["security"]),
    ("exchange.assessment.read", &["system", "security", "audit"]),
    ("exchange.assessment.run", &["system"]),
    ("exchange.assessment.decide", &["security"]),
    ("exchange.assessment.attest", &["audit"]),
    ("exchange.assessment.audit", &["audit"]),
    ("exchange.assessment.publish", &["security"]),
    ("exchange.assessment.delete", &["system"]),
];

#[derive(Clone, Copy)]
struct Admin<'a> {
    id: i64,
    generation: u64,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
    global_read: bool,
}

#[derive(Clone, Copy)]
struct Actor<'a> {
    id: i64,
    generation: u64,
    domain: Option<i64>,
    direct: bool,
    admin: Option<Admin<'a>>,
}

impl<'a> From<Authority<'a>> for Actor<'a> {
    fn from(authority: Authority<'a>) -> Self {
        let user = authority.user;
        Self {
            id: user.user().get(),
            generation: user.generation().0,
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin: authority.admin.map(|admin| Admin {
                id: admin.actor().get(),
                generation: admin.generation().0,
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
                global_read: admin.global_any(&["users.read"]),
            }),
        }
    }
}

impl Actor<'_> {
    fn require_direct_user(self, tenant: i64, generation: u64) -> Result<(), Denial> {
        if self.id <= 0
            || !self.direct
            || self.domain != Some(tenant)
            || self.generation == 0
            || self.generation != generation
        {
            return Err(AccessDenied);
        }
        Ok(())
    }

    fn authorize(self, tenant: i64, generation: u64) -> Result<(), Denial> {
        self.require_direct_user(tenant, generation)?;
        let Some(admin) = self.admin else {
            return Ok(());
        };
        let classes = admin.classes.ok_or(AccessDenied)?;
        let class = classes.first().ok_or(AccessDenied)?;
        if admin.id != self.id
            || admin.generation != generation
            || admin.admin_scope.is_some_and(|id| id != tenant)
            || !admin.unconfined
            || !(1..=256).contains(&admin.roles)
            // An unrelated unrestricted role cannot lift an OU-only read.
            || ((admin.roles > 1 || admin.admin_scope.is_none()) && !admin.global_read)
            || classes.len() != 1
            || admin.permissions.len() > PERM_CLASSES.len()
            || !admin.permissions.contains("users.read")
            || admin.permissions.contains("users.impersonate")
            || !admin.permissions.iter().all(|key| {
                PERM_CLASSES.iter().any(|&(name, allowed)| {
                    name == key && allowed.contains(&class.as_str())
                })
            })
        {
            return Err(AccessDenied);
        }
        Ok(())
    }
}

pub struct LdapFilterAstDepthGuard<D: DnDigest> {
    binding: Binding<D>,
    user_id: i64,
    administrative: bool,
    ceiling: Policy,
    terminal: Option<Denial>,
    last_now: i64,
}

impl<D: DnDigest> LdapFilterAstDepthGuard<D> {
    pub fn new(
        binding: Binding<D>,
        authority: Authority<'_>,
        ceiling: Policy,
    ) -> Result<Self, Denial> {
        Self::bind(binding, authority.into(), ceiling)
    }

    fn bind(binding: Binding<D>, actor: Actor<'_>, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == 0 || binding.bind_dn_hash == D::zero() {
            return Err(InvalidBinding);
        }
        actor.authorize(binding.tenant_id, binding.generation)?;
        ceiling.validate(Policy::CEILING)?;
        Ok(Self {
            binding,
            user_id: actor.id,
            administrative: actor.admin.is_some(),
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Record trusted evidence even without policy, principal or clock.
    /// Abort takes precedence over simultaneous and earlier revocation.
    pub fn observe(&mut self, binding: &Binding<D>, evidence: Evidence) -> Result<(), Denial> {
        if binding != &self.binding {
            return Err(BindingMismatch);
        }
        if evidence.aborted {
            self.terminal = Some(Aborted);
        } else if evidence.revoked && self.terminal.is_none() {
            self.terminal = Some(Revoked);
        }
        self.terminal.map_or(Ok(()), Err)
    }

    /// Supply monotonic seconds. Only a successful screen advances time.
    pub fn admit(
        &mut self,
        request: Request<'_, D>,
        live: Live<'_, D>,
        authority: Option<Authority<'_>>,
        now: i64,
    ) -> Result<(), Denial> {
        self.admit_as(request, live, || authority.map(Actor::from), now)
    }

    fn admit_as<'a>(
        &mut self,
        request: Request<'_, D>,
        live: Live<'_, D>,
        actor: impl FnOnce() -> Option<Actor<'a>>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != &self.binding {
            return Err(BindingMismatch);
        }
        self.observe(live.binding, live.evidence)?;
        let actor = actor().ok_or(AccessDenied)?;
        actor.authorize(self.binding.tenant_id, self.binding.generation)?;
        if actor.id != self.user_id || actor.admin.is_some() != self.administrative {
            return Err(AccessDenied);
        }
        if live.quarantined {
            return Err(Quarantined);
        }
        live.policy.validate(self.ceiling)?;
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(InvalidClock);
        }
        screen(request.filter, live.policy).map_err(Filter)?;
        self.last_now = now;
        Ok(())
    }
}

// Each open operator stores its remaining immediate child slots. Pushing
// always requires a next node, so empty groups cannot pass. A completed
// group has already spent exactly one slot in its parent.
fn screen(mut input: &str, mut budget: Policy) -> Result<(), FilterError> {
    use FilterError::*;
    if input.len() > budget.max_filter_bytes {
        return Err(TooLong);
    }
    let mut groups: Vec<(usize, FilterError)> = Vec::new();
    groups
        .try_reserve_exact(budget.max_depth)
        .map_err(|_| AllocationFailed)?;
    let mut leading = text::MAX_LEADING_WILDCARDS;
    let mut scratch = Vec::new();
    loop {
        let body = input.strip_prefix('(').ok_or(InvalidSyntax)?;
        if groups.len() >= budget.max_depth {
            return Err(TooDeep);
        }
        if let Some((slots, reason)) = groups.last_mut() {
            *slots = slots.checked_sub(1).ok_or(*reason)?;
        }
        budget.max_nodes = budget.max_nodes.checked_sub(1).ok_or(TooManyNodes)?;
        let group = match body.as_bytes().first() {
            Some(b'&') => Some((budget.max_and_fanout, TooManyBranches)),
            Some(b'|') => Some((budget.max_or_fanout, TooManyBranches)),
            Some(b'!') => Some((1, InvalidSyntax)),
            _ => None,
        };
        if let Some(group) = group {
            groups.push(group);
            input = body.get(1..).ok_or(InvalidSyntax)?;
            continue;
        }

        let end = input
            .find(')')
            .and_then(|i| i.checked_add(1))
            .ok_or(InvalidSyntax)?;
        let (leaf, tail) = input.split_at_checked(end).ok_or(InvalidSyntax)?;
        // Only a single non-operator leaf can reach the shared GAL grammar.
        // It cannot descend. This keeps the exact public attribute allowlist,
        // comparison syntax, hex pairs and per-fragment UTF-8 checks in one place.
        let item = leaf
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .ok_or(InvalidSyntax)?;
        if item.contains('(') {
            return Err(InvalidSyntax);
        }
        text::validate_filter(leaf)?;
        let (_, value) = item.split_once('=').ok_or(InvalidSyntax)?;
        charge(value, &mut budget, &mut leading, &mut scratch)?;

        input = tail;
        while let Some(rest) = input.strip_prefix(')') {
            groups.pop().ok_or(InvalidSyntax)?;
            input = rest;
        }
        if groups.is_empty() {
            return if input.is_empty() {
                Ok(())
            } else {
                Err(InvalidSyntax)
            };
        }
    }
}

fn charge(
    value: &str,
    budget: &mut Policy,
    leading: &mut usize,
    scratch: &mut Vec<u8>,
) -> Result<(), FilterError> {
    use FilterError::*;
    let decoded = decode(value, scratch)?;
    if decoded.chars().any(forbidden) {
        return Err(InvalidText);
    }
    // Count raw LDAP gaps before decoding, plus ILIKE metacharacters
    // exposed by the GAL after decoding and removing literal stars.
    let cost = value
        .matches('*')
        .count()
        .checked_add(decoded.matches(['%', '_']).count())
        .ok_or(TooManyWildcards)?;
    budget.max_wildcards = budget
        .max_wildcards
        .checked_sub(cost)
        .ok_or(TooManyWildcards)?;
    if value != "*" {
        if cost > budget.max_substring_wildcards {
            return Err(TooManyWildcards);
        }
        if value.starts_with('*')
            || decoded
                .trim_start()
                .trim_start_matches('*')
                .starts_with(['%', '_'])
        {
            *leading = leading.checked_sub(1).ok_or(TooManyLeadingWildcards)?;
        }
    }
    Ok(())
}

fn decode<'a>(value: &'a str, scratch: &'a mut Vec<u8>) -> Result<&'a str, FilterError> {
    use FilterError::*;
    if !value.contains('\\') {
        return Ok(value);
    }
    scratch.clear();
    scratch
        .try_reserve(value.len())
        .map_err(|_| AllocationFailed)?;
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        let byte = if byte == b'\\' {
            let mut hex = || char::from(bytes.next()?).to_digit(16);
            let high = hex().ok_or(InvalidEscape)?;
            let low = hex().ok_or(InvalidEscape)?;
            u8::try_from((high << 4) | low).map_err(|_| InvalidEscape)?
        } else {
            byte
        };
        scratch.push(byte);
    }
    std::str::from_utf8(scratch).map_err(|_| InvalidText)
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
            | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}'
            | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::{FilterError::*, *};

    // Opaque test pins only. Production uses the host's CtOutput adapter.
    #[derive(PartialEq, Eq)]
    struct Pin([u8; 32]);

    impl DnDigest for Pin {
        fn digest(bytes: &[u8]) -> Self {
            Self(bytes.try_into().unwrap())
        }

        fn zero() -> Self {
            Self([0; 32])
        }
    }

    type Guard = LdapFilterAstDepthGuard<Pin>;
    const BINDING: Binding<Pin> = Binding {
        tenant_id: 7,
        generation: 3,
        bind_dn_hash: Pin([11; 32]),
    };
    const USER: Actor<'static> = Actor {
        id: 12,
        generation: 3,
        domain: Some(7),
        direct: true,
        admin: None,
    };
    const LIMITS: Policy = Policy::CEILING;

    fn guard() -> Guard {
        Guard::bind(BINDING, USER, LIMITS).unwrap()
    }

    fn live() -> Live<'static, Pin> {
        Live {
            binding: &BINDING,
            evidence: Evidence::default(),
            quarantined: false,
            policy: LIMITS,
        }
    }

    fn request(filter: &str) -> Request<'_, Pin> {
        Request {
            binding: &BINDING,
            filter,
        }
    }

    #[test]
    fn invalid_pins_and_indirect_or_stale_authority_fail_before_policy() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
            Binding {
                bind_dn_hash: Pin::zero(),
                ..BINDING
            },
        ] {
            assert_eq!(
                Guard::bind(binding, USER, LIMITS).err(),
                Some(InvalidBinding)
            );
        }
        let mut g = guard();
        let bad = Policy {
            max_nodes: 0,
            ..LIMITS
        };
        for actor in [
            Actor {
                domain: None,
                ..USER
            },
            Actor {
                domain: Some(8),
                ..USER
            },
            Actor {
                generation: 0,
                ..USER
            },
            Actor {
                generation: 4,
                ..USER
            },
            Actor { id: 0, ..USER },
            Actor {
                direct: false,
                ..USER
            },
        ] {
            assert_eq!(Guard::bind(BINDING, actor, bad).err(), Some(AccessDenied));
            let snapshot = Live {
                quarantined: true,
                policy: bad,
                ..live()
            };
            assert_eq!(
                g.admit_as(request(""), snapshot, || Some(actor), -1),
                Err(AccessDenied)
            );
        }
        let other = Actor { id: 13, ..USER };
        let quarantine = || Live {
            quarantined: true,
            ..live()
        };
        assert_eq!(
            g.admit(request(""), quarantine(), None, -1),
            Err(AccessDenied)
        );
        assert_eq!(
            g.admit_as(request(""), quarantine(), || Some(other), -1),
            Err(AccessDenied)
        );
        assert_eq!(
            g.admit_as(request(""), quarantine(), || Some(USER), -1),
            Err(Quarantined)
        );
        assert_eq!(
            g.admit_as(request("(cn=x)"), live(), || Some(USER), 0),
            Ok(())
        );
    }

    #[test]
    fn both_bindings_precede_terminal_state_and_abort_dominates() {
        let revoked = Evidence {
            revoked: true,
            aborted: false,
        };
        let both = Evidence {
            aborted: true,
            ..revoked
        };
        for foreign in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
            Binding {
                generation: 4,
                ..BINDING
            },
            Binding {
                bind_dn_hash: Pin::zero(),
                ..BINDING
            },
            Binding {
                bind_dn_hash: Pin([12; 32]),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let stale = || Request {
                binding: &foreign,
                filter: "",
            };
            let terminal = || Live {
                evidence: both,
                quarantined: true,
                policy: Policy {
                    max_depth: 0,
                    ..LIMITS
                },
                ..live()
            };
            for expected in [Ok(()), Err(Revoked), Err(Aborted)] {
                assert_eq!(g.admit(stale(), terminal(), None, -1), Err(BindingMismatch));
                let wrong = Live {
                    binding: &foreign,
                    ..terminal()
                };
                assert_eq!(g.admit(request(""), wrong, None, -1), Err(BindingMismatch));
                assert_eq!(g.observe(&foreign, both), Err(BindingMismatch));
                assert_eq!(g.observe(&BINDING, Evidence::default()), expected);
                if expected.is_ok() {
                    assert_eq!(g.observe(&BINDING, revoked), Err(Revoked));
                } else {
                    assert_eq!(
                        g.admit_as(request(""), terminal(), || unreachable!(), -1),
                        Err(Aborted)
                    );
                    assert_eq!(g.observe(&BINDING, revoked), Err(Aborted));
                }
            }
            assert_eq!(g.last_now, 0);
            assert_eq!(guard().observe(&BINDING, both), Err(Aborted));
            assert_eq!(
                guard().admit(
                    request(""),
                    Live {
                        evidence: revoked,
                        ..live()
                    },
                    None,
                    i64::MAX
                ),
                Err(Revoked)
            );
        }
    }

    #[test]
    fn permission_classes_match_the_canonical_catalog() {
        let source = include_str!("../../../domains/admin-identity/src/roles.rs");
        let (_, table) = source.split_once("const PERM_CLASSES:").unwrap();
        let (_, entries) = table.split_once("= &[").unwrap();
        let (entries, _) = entries.split_once("];").unwrap();
        let expected: Vec<_> = PERM_CLASSES
            .iter()
            .map(|(name, classes)| format!("({name:?}, &{classes:?}),"))
            .collect();
        assert_eq!(
            entries.trim().lines().map(str::trim).collect::<Vec<_>>(),
            expected
        );
    }

    #[test]
    fn admin_grants_are_exact_and_cannot_be_downgraded_or_spliced() {
        let security = BTreeSet::from(["security".into()]);
        let mixed = BTreeSet::from(["system".into(), "security".into()]);
        let permissions = BTreeSet::from(["users.read".into(), "compliance.read".into()]);
        let grant = Admin {
            id: USER.id,
            generation: USER.generation,
            admin_scope: USER.domain,
            unconfined: true,
            roles: 1,
            classes: Some(&security),
            permissions: &permissions,
            global_read: false,
        };
        let actor = |admin| Actor {
            admin: Some(admin),
            ..USER
        };
        let mut g = Guard::bind(BINDING, actor(grant), LIMITS).unwrap();
        let mut run = |a| g.admit_as(request("(mail=*)"), live(), || Some(a), 1);
        assert_eq!(run(actor(grant)), Ok(()));
        assert_eq!(run(USER), Err(AccessDenied));
        assert_eq!(
            guard().admit_as(request(""), live(), || Some(actor(grant)), -1),
            Err(AccessDenied)
        );
        for bad in [
            Admin { id: 23, ..grant },
            Admin {
                generation: 0,
                ..grant
            },
            Admin {
                admin_scope: Some(8),
                global_read: true,
                ..grant
            },
            Admin {
                admin_scope: None,
                ..grant
            },
            Admin { roles: 0, ..grant },
            Admin { roles: 2, ..grant },
            Admin {
                unconfined: false,
                ..grant
            },
            Admin {
                classes: None,
                ..grant
            },
            Admin {
                classes: Some(&mixed),
                ..grant
            },
        ] {
            assert_eq!(run(actor(bad)), Err(AccessDenied));
        }
        assert_eq!(
            run(actor(Admin {
                roles: 2,
                global_read: true,
                ..grant
            })),
            Ok(())
        );
        for extra in [
            "users.impersonate",
            "users.read.more",
            "users.*",
            "system.config",
            "audit.read",
        ] {
            let keys = BTreeSet::from(["users.read".into(), extra.into()]);
            let bad = Actor {
                admin: Some(Admin {
                    permissions: &keys,
                    ..grant
                }),
                ..USER
            };
            assert_eq!(bad.authorize(7, 3), Err(AccessDenied));
        }
    }

    #[test]
    fn failed_checks_never_advance_the_clock_or_relax_the_ceiling() {
        let ceiling = Policy {
            max_depth: 4,
            ..LIMITS
        };
        let mut g = Guard::bind(BINDING, USER, ceiling).unwrap();
        let mut run = |policy, filter, now| {
            g.admit_as(
                request(filter),
                Live { policy, ..live() },
                || Some(USER),
                now,
            )
        };
        let ok = "(cn=x)";
        assert_eq!(run(ceiling, ok, 0), Ok(()));
        assert_eq!(run(ceiling, ok, 3), Ok(()));
        for invalid in [
            Policy {
                max_depth: 0,
                ..ceiling
            },
            Policy {
                max_filter_bytes: 0,
                ..ceiling
            },
            Policy {
                max_nodes: usize::MAX,
                ..ceiling
            },
            Policy {
                max_and_fanout: 0,
                ..ceiling
            },
            Policy {
                max_or_fanout: usize::MAX,
                ..ceiling
            },
            Policy {
                max_wildcards: usize::MAX,
                ..ceiling
            },
            Policy {
                max_substring_wildcards: usize::MAX,
                ..ceiling
            },
        ] {
            assert_eq!(
                Guard::bind(BINDING, USER, invalid).err(),
                Some(InvalidPolicy)
            );
            assert_eq!(run(invalid, "", 999), Err(InvalidPolicy));
        }
        assert_eq!(run(LIMITS, ok, i64::MAX), Err(InvalidPolicy));
        for now in [-1, 2, i64::MAX] {
            assert_eq!(run(ceiling, "", now), Err(InvalidClock));
        }
        assert_eq!(run(ceiling, "", 999), Err(Filter(InvalidSyntax)));
        assert_eq!(run(ceiling, ok, 3), Ok(()));
    }

    #[test]
    fn depth_bytes_nodes_and_both_fanouts_are_inclusive() {
        let input = r"(&(|(cn=中)(sn=\28x\29))(!(mail=y)))";
        let exact = Policy {
            max_filter_bytes: input.len(),
            max_depth: 3,
            max_nodes: 6,
            max_and_fanout: 2,
            max_or_fanout: 2,
            ..LIMITS
        };
        assert_eq!(screen(input, exact), Ok(()));
        for (less, error) in [
            (
                Policy {
                    max_filter_bytes: input.len() - 1,
                    ..exact
                },
                TooLong,
            ),
            (
                Policy {
                    max_depth: 2,
                    ..exact
                },
                TooDeep,
            ),
            (
                Policy {
                    max_nodes: 5,
                    ..exact
                },
                TooManyNodes,
            ),
            (
                Policy {
                    max_and_fanout: 1,
                    ..exact
                },
                TooManyBranches,
            ),
            (
                Policy {
                    max_or_fanout: 1,
                    ..exact
                },
                TooManyBranches,
            ),
        ] {
            assert_eq!(screen(input, less), Err(error));
        }
        let n = text::MAX_DEPTH - 1;
        let deep = format!("{}(cn=x){}", "(!".repeat(n), ")".repeat(n));
        assert_eq!(screen(&deep, LIMITS), Ok(()));
        assert_eq!(screen(&format!("(!{deep})"), LIMITS), Err(TooDeep));
        assert_eq!(
            screen(&"(!".repeat(text::MAX_FILTER_BYTES / 2), LIMITS),
            Err(TooDeep)
        );
        assert_eq!(
            screen(&"(".repeat(text::MAX_FILTER_BYTES + 1), LIMITS),
            Err(TooLong)
        );
        let group = format!("(|{})", "(cn=x)".repeat(15));
        let full = format!("(&{}(&{}))", group.repeat(3), "(sn=y)".repeat(14));
        assert_eq!(screen(&full, LIMITS), Ok(()));
        assert_eq!(screen(&format!("(!{full})"), LIMITS), Err(TooManyNodes));
    }

    #[test]
    fn wildcard_costs_distinguish_literals_presence_patterns_and_late_branches() {
        let tight = Policy {
            max_substring_wildcards: 2,
            max_wildcards: 4,
            ..LIMITS
        };
        assert_eq!(screen(r"(&(cn=*\2a*)(mail=*)(!(sn=x*)))", tight), Ok(()));
        for filter in [
            r"(cn=*a*b*)",
            r"(cn=\25x\5fy*)",
            "(&(cn=*a*)(sn=x*y*)(!(mail=*)))",
        ] {
            assert_eq!(screen(filter, tight), Err(TooManyWildcards));
        }
        let none = Policy {
            max_substring_wildcards: 0,
            ..tight
        };
        assert_eq!(screen(r"(&(cn=\2a\2A)(objectClass=*))", none), Ok(()));
        assert_eq!(screen("(cn=x*)", none), Err(TooManyWildcards));
        assert_eq!(
            screen(
                "(cn=*)",
                Policy {
                    max_wildcards: 0,
                    ..none
                }
            ),
            Err(TooManyWildcards)
        );
        let leading = "(cn=*x)".repeat(text::MAX_LEADING_WILDCARDS);
        assert_eq!(screen(&format!("(|{leading}(sn=*))"), LIMITS), Ok(()));
        assert_eq!(
            screen(&format!("(|{leading}(!(sn=*y)))"), LIMITS),
            Err(TooManyLeadingWildcards)
        );
    }

    #[test]
    fn accepts_only_one_complete_tree_with_strict_text_escapes() {
        for filter in [
            r"(cn=J\C3\b6rg \28x\29\2a\5C)",
            r"(cn=\28userPassword=literal\29)",
            r"(cn=\5c00)",
            "(&(cn~=A B)(sn<=Z)(uid>=a))",
            "(memberOf=cn=Group,ou=People)",
        ] {
            assert_eq!(screen(filter, LIMITS), Ok(()));
        }
        for filter in [
            "",
            "()",
            "(&)",
            "(|)",
            "(!)",
            "(!(&(cn=x))(mail=y))",
            "(&(cn=a)(!))",
            "(|(cn=x) (sn=y))",
            "((cn=a))",
            "(&cn=x)",
            "(cn=)",
            "(cn=  )",
            "(cn=x))",
            "(cn=a)(sn=b)",
            "(&(cn=a)",
            "(&(cn=x))tail",
            "(cn=a(b)",
            "(cn=a**b)",
            "(sn>=*)",
            "(sn~=a*)",
            "(cn:dn:=x)",
            "(cn;binary=x)",
            r"(cn=\)",
            r"(cn=\a)",
            r"(cn=\+1)",
            r"(cn=\*a)",
            r"(cn=\2z)",
            r"(cn=\ff)",
            r"(cn=\c3*\a9)",
            r"(cn=\c0\80)",
            r"(cn=\ed\a0\80)",
        ] {
            assert!(screen(filter, LIMITS).is_err());
        }
        let full = r"\61".repeat(text::MAX_ASSERTION_BYTES);
        assert_eq!(screen(&format!("(cn={full})"), LIMITS), Ok(()));
        assert_eq!(
            screen(&format!("(cn={full}*a)"), LIMITS),
            Err(AssertionTooLong)
        );
    }

    #[test]
    fn credentials_and_aliases_are_refused_even_under_negation_without_echoes() {
        for name in [
            "userPassword",
            "unicodePwd",
            "mfaSecret",
            "recoveryCodes",
            "apiKeyHash",
            "userPassword;binary",
            "2.5.4.35",
            "1.2.840.113556.1.4.90",
            r"user\50assword",
            "unknown",
            " cn",
        ] {
            for op in ["=", "~=", ">=", "<=", ":dn:="] {
                let filter = format!(
                    "(|(cn=x)(!({}{op}privateValue)))",
                    name.to_ascii_uppercase()
                );
                let result = guard().admit_as(request(&filter), live(), || Some(USER), 0);
                assert_eq!(format!("{result:?}"), "Err(Filter(ForbiddenAttribute))");
            }
        }
        let result = guard().admit_as(request(r"(member=cn=private\zx)"), live(), || Some(USER), 0);
        assert_eq!(format!("{result:?}"), "Err(Filter(InvalidEscape))");
    }

    #[test]
    fn raw_and_escaped_invisible_text_fails_in_late_fragments() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                '\u{a0}', '\u{ad}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{180e}',
                '\u{2003}', '\u{202f}', '\u{3000}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
            .chain('\u{200b}'..='\u{200f}')
            .chain('\u{2028}'..='\u{202e}')
            .chain('\u{2060}'..='\u{206f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            let escaped: String = c
                .encode_utf8(&mut [0; 4])
                .bytes()
                .map(|b| format!(r"\{b:02x}"))
                .collect();
            for value in [c.to_string(), escaped] {
                let filter = format!("(|(cn=a)(!(sn=x*y{value}z)))");
                assert_eq!(screen(&filter, LIMITS), Err(InvalidText));
            }
        }
    }
}
