//! RFC 4515 text admission for one authenticated GAL bind. Serialize searches
//! and terminal observations on this guard. Discard it on rebind. The host
//! still owns base and attribute authorization, visibility and BER admission.
//! Pass the original filter unchanged. Never interpolate assertion values.
#![forbid(unsafe_code)]

use crate::attr_filter_depth_guard::{self as text, FilterError};
use setjoin_authz::principals::UserPrincipal;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    /// Nonzero server connection identifier, independent of the message ID.
    pub conn_id: u64,
    pub generation: u64,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Revoked,
    Aborted,
}

/// Inclusive limits across the whole tree. The root costs one level and
/// every operator and assertion costs one term. Zero disables a wildcard
/// class. Presence and trailing stars still spend the total budget. The
/// shared GAL parser's attribute, branch and assertion limits always apply.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_filter_bytes: usize,
    pub max_depth: usize,
    pub max_terms: usize,
    pub max_wildcards: usize,
    pub max_leading_wildcards: usize,
    pub max_interior_wildcards: usize,
    /// By default a root search needs an indexed plan and a positive
    /// restriction in every alternative. Both policies must permit a scan.
    pub allow_unrestricted_root: bool,
}

const DEFAULT_POLICY: Policy = Policy {
    max_filter_bytes: text::MAX_FILTER_BYTES,
    max_depth: text::MAX_DEPTH,
    max_terms: text::MAX_NODES,
    max_wildcards: text::MAX_WILDCARDS,
    max_leading_wildcards: text::MAX_LEADING_WILDCARDS,
    max_interior_wildcards: text::MAX_WILDCARDS,
    allow_unrestricted_root: false,
};

const LIMITS: Policy = Policy {
    allow_unrestricted_root: true,
    ..DEFAULT_POLICY
};

impl Default for Policy {
    fn default() -> Self {
        DEFAULT_POLICY
    }
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_filter_bytes).contains(&self.max_filter_bytes)
            || !(1..=ceiling.max_depth).contains(&self.max_depth)
            || !(1..=ceiling.max_terms).contains(&self.max_terms)
            || self.max_wildcards > ceiling.max_wildcards
            || self.max_leading_wildcards > ceiling.max_leading_wildcards
            || self.max_interior_wildcards > ceiling.max_interior_wildcards
            || (self.allow_unrestricted_root && !ceiling.allow_unrestricted_root)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Server evidence for this exact search. Set indexed only for a verified
/// plan covering the entire root query. Missing index evidence means false.
#[derive(Clone, Copy)]
pub enum Scope {
    Scoped,
    UnscopedRoot { indexed: bool },
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
    pub scope: Scope,
}

/// Internal categories only. Return a generic refusal on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    AccessDenied,
    Revoked,
    Aborted,
    InvalidPolicy,
    InvalidClock,
    Filter(FilterError),
    TooManyInteriorWildcards,
    UnrestrictedRoot,
}

impl From<FilterError> for Denial {
    fn from(error: FilterError) -> Self {
        Self::Filter(error)
    }
}

#[derive(Clone, Copy)]
struct Actor {
    domain_id: Option<i64>,
    user_id: i64,
    generation: u64,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain_id: user.domain_id(),
            user_id: user.user().get(),
            generation: user.generation().0,
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Binding {
    fn require_direct_user(self, actor: Actor) -> Result<i64, Denial> {
        if actor.domain_id != Some(self.tenant_id)
            || actor.user_id <= 0
            || actor.generation != self.generation
            || !actor.direct
        {
            return Err(Denial::AccessDenied);
        }
        Ok(actor.user_id)
    }
}

pub struct LdapFilterDepthCapGuard {
    binding: Binding,
    user_id: i64,
    ceiling: Policy,
    terminal: Option<Denial>,
    last_now: i64,
}

impl LdapFilterDepthCapGuard {
    pub fn new(binding: Binding, user: &UserPrincipal, ceiling: Policy) -> Result<Self, Denial> {
        Self::bind(binding, user.into(), ceiling)
    }

    fn bind(binding: Binding, actor: Actor, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.conn_id == 0 || binding.generation == 0 {
            return Err(Denial::InvalidBinding);
        }
        let user_id = binding.require_direct_user(actor)?;
        ceiling.validate(LIMITS)?;
        Ok(Self {
            binding,
            user_id,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Call even when the clock, principal or policy is unavailable.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Revoked => Denial::Revoked,
            State::Aborted => Denial::Aborted,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use trusted monotonic seconds. Only an admitted search advances time.
    pub fn admit(
        &mut self,
        live: Live,
        user: Option<&UserPrincipal>,
        filter: &str,
        now: i64,
    ) -> Result<(), Denial> {
        self.admit_as(live, || user.map(Actor::from), filter, now)
    }

    fn admit_as(
        &mut self,
        live: Live,
        actor: impl FnOnce() -> Option<Actor>,
        filter: &str,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.state)?;
        let user_id = self
            .binding
            .require_direct_user(actor().ok_or(Denial::AccessDenied)?)?;
        if user_id != self.user_id {
            return Err(Denial::AccessDenied);
        }
        live.policy.validate(self.ceiling)?;
        if now < 0 || now < self.last_now || now == i64::MAX {
            return Err(Denial::InvalidClock);
        }
        check_filter(filter, live.policy, live.scope)?;
        self.last_now = now;
        Ok(())
    }
}

// A restrictive root plan needs a positive literal on every possible path.
// AND needs one such child, OR needs all of them. Neither presence (including
// objectClass=*) nor negation can establish that bound.
enum Group {
    And(bool),
    Or(bool),
    Not,
}

impl Group {
    fn include(&mut self, restrictive: bool) {
        match self {
            Self::And(any) => *any |= restrictive,
            Self::Or(all) => *all &= restrictive,
            Self::Not => {}
        }
    }

    fn restrictive(self) -> bool {
        matches!(self, Self::And(true) | Self::Or(true))
    }
}

fn check_filter(filter: &str, mut budget: Policy, scope: Scope) -> Result<(), Denial> {
    use FilterError::*;
    if filter.len() > budget.max_filter_bytes {
        return Err(TooLong.into());
    }
    // The shared GAL grammar checks one complete root, arity, the attribute
    // allowlist, strict hex pairs and UTF-8 separately for each literal.
    text::validate_filter(filter)?;

    // After validation each '(' starts one node. A leaf is followed only by
    // its own ')' and zero or more group closes before the next node.
    let mut groups = Vec::new();
    groups
        .try_reserve(budget.max_depth)
        .map_err(|_| AllocationFailed)?;
    let mut scratch = Vec::new();
    let mut restrictive = false;
    for node in filter.split('(').skip(1) {
        if groups.len() >= budget.max_depth {
            return Err(TooDeep.into());
        }
        budget.max_terms = budget.max_terms.checked_sub(1).ok_or(TooManyNodes)?;
        match node {
            "&" => groups.push(Group::And(false)),
            "|" => groups.push(Group::Or(true)),
            "!" => groups.push(Group::Not),
            _ => {
                let (item, closes) = node.split_once(')').ok_or(InvalidSyntax)?;
                let (_, value) = item.split_once('=').ok_or(InvalidSyntax)?;
                restrictive = assertion(value, &mut budget, &mut scratch)?;
                for _ in closes.bytes() {
                    let mut group = groups.pop().ok_or(InvalidSyntax)?;
                    group.include(restrictive);
                    restrictive = group.restrictive();
                }
                if let Some(group) = groups.last_mut() {
                    group.include(restrictive);
                }
            }
        }
    }
    if !groups.is_empty() {
        return Err(InvalidSyntax.into());
    }
    if let Scope::UnscopedRoot { indexed } = scope {
        if !budget.allow_unrestricted_root && (!indexed || !restrictive) {
            return Err(Denial::UnrestrictedRoot);
        }
    }
    Ok(())
}

fn assertion(value: &str, budget: &mut Policy, scratch: &mut Vec<u8>) -> Result<bool, Denial> {
    use FilterError::*;
    let decoded = decode(value, scratch)?;
    if decoded.chars().any(forbidden) {
        return Err(InvalidText.into());
    }
    // Count LDAP metacharacters before decoding so \2a is always literal.
    // Also charge ILIKE metacharacters after decoding, including ones
    // exposed when the GAL trims whitespace and removes stars.
    let pattern = decoded.trim().trim_matches('*');
    let total = value
        .matches('*')
        .count()
        .checked_add(pattern.matches(['%', '_']).count())
        .ok_or(TooManyWildcards)?;
    let leading = (value != "*" && value.starts_with('*')) || pattern.starts_with(['%', '_']);
    // Exclude at most one SQL wildcard at either end. Repeated SQL
    // metacharacters must not escape the interior budget.
    let body = pattern.strip_prefix(['%', '_']).unwrap_or(pattern);
    let body = body.strip_suffix(['%', '_']).unwrap_or(body);
    let interior = value
        .trim_matches('*')
        .matches('*')
        .count()
        .checked_add(body.matches(['%', '_']).count())
        .ok_or(TooManyWildcards)?;
    budget.max_wildcards = budget
        .max_wildcards
        .checked_sub(total)
        .ok_or(TooManyWildcards)?;
    if leading {
        budget.max_leading_wildcards = budget
            .max_leading_wildcards
            .checked_sub(1)
            .ok_or(TooManyLeadingWildcards)?;
    }
    budget.max_interior_wildcards = budget
        .max_interior_wildcards
        .checked_sub(interior)
        .ok_or(Denial::TooManyInteriorWildcards)?;
    Ok(pattern.chars().any(|c| !matches!(c, ' ' | '*' | '%' | '_')))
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
    use super::{Denial::*, FilterError::*, *};

    const BINDING: Binding = Binding {
        tenant_id: 7,
        conn_id: 13,
        generation: 3,
    };
    const ACTOR: Actor = Actor {
        domain_id: Some(7),
        user_id: 23,
        generation: 3,
        direct: true,
    };

    fn live() -> Live {
        Live {
            binding: BINDING,
            state: State::Active,
            policy: Policy::default(),
            scope: Scope::Scoped,
        }
    }

    fn guard() -> LdapFilterDepthCapGuard {
        LdapFilterDepthCapGuard::bind(BINDING, ACTOR, Policy::default()).unwrap()
    }

    #[test]
    fn requires_a_valid_bind_and_the_same_direct_user() {
        for binding in [
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                conn_id: 0,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
        ] {
            assert_eq!(
                LdapFilterDepthCapGuard::bind(binding, ACTOR, LIMITS).err(),
                Some(InvalidBinding)
            );
        }
        let mut guard = guard();
        for actor in [
            Actor {
                domain_id: None,
                ..ACTOR
            },
            Actor {
                domain_id: Some(8),
                ..ACTOR
            },
            Actor {
                user_id: 0,
                ..ACTOR
            },
            Actor {
                generation: 0,
                ..ACTOR
            },
            Actor {
                generation: 4,
                ..ACTOR
            },
            Actor {
                direct: false,
                ..ACTOR
            },
        ] {
            assert_eq!(
                LdapFilterDepthCapGuard::bind(BINDING, actor, LIMITS).err(),
                Some(AccessDenied)
            );
            assert_eq!(
                guard.admit_as(live(), || Some(actor), "", 100),
                Err(AccessDenied)
            );
        }
        let other = Actor {
            user_id: 24,
            ..ACTOR
        };
        assert_eq!(
            guard.admit_as(live(), || Some(other), "(cn=x)", 100),
            Err(AccessDenied)
        );
        assert_eq!(guard.admit(live(), None, "", 100), Err(AccessDenied));
        assert_eq!(guard.last_now, 0);
    }

    #[test]
    fn only_matching_terminal_evidence_latches_before_all_other_checks() {
        for (state, reason) in [(State::Revoked, Revoked), (State::Aborted, Aborted)] {
            let mut bad = live();
            bad.policy.max_depth = 0;
            bad.state = state;
            for binding in [
                Binding {
                    tenant_id: 8,
                    ..BINDING
                },
                Binding {
                    conn_id: 14,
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
            ] {
                let mut guard = guard();
                let foreign = Live { binding, ..bad };
                assert_eq!(guard.admit(foreign, None, "", -1), Err(BindingMismatch));
                assert_eq!(guard.observe(BINDING, State::Active), Ok(()));
                assert_eq!(guard.admit_as(bad, || unreachable!(), "", -1), Err(reason));
                assert_eq!(guard.observe(binding, state), Err(BindingMismatch));
                for later in [State::Active, State::Revoked, State::Aborted] {
                    assert_eq!(guard.observe(BINDING, later), Err(reason));
                }
                assert_eq!(guard.admit(live(), None, "", i64::MAX), Err(reason));
                assert_eq!(guard.last_now, 0);
            }
            let mut idle = guard();
            assert_eq!(idle.observe(BINDING, state), Err(reason));
            assert_eq!(
                idle.admit_as(live(), || Some(ACTOR), "(cn=x)", 0),
                Err(reason)
            );
        }
    }

    #[test]
    fn never_clamps_or_advances_time_on_invalid_policy() {
        let mut guard = guard();
        let admit = |g: &mut LdapFilterDepthCapGuard, policy, now| {
            g.admit_as(Live { policy, ..live() }, || Some(ACTOR), "(cn=x)", now)
        };
        assert_eq!(admit(&mut guard, Policy::default(), 0), Ok(()));
        assert_eq!(admit(&mut guard, Policy::default(), 10), Ok(()));
        for policy in [
            Policy {
                max_filter_bytes: 0,
                ..LIMITS
            },
            Policy {
                max_depth: 0,
                ..LIMITS
            },
            Policy {
                max_terms: 0,
                ..LIMITS
            },
            Policy {
                max_filter_bytes: usize::MAX,
                ..LIMITS
            },
            Policy {
                max_depth: text::MAX_DEPTH + 1,
                ..LIMITS
            },
            Policy {
                max_terms: text::MAX_NODES + 1,
                ..LIMITS
            },
            Policy {
                max_wildcards: text::MAX_WILDCARDS + 1,
                ..LIMITS
            },
            Policy {
                max_leading_wildcards: text::MAX_LEADING_WILDCARDS + 1,
                ..LIMITS
            },
            Policy {
                max_interior_wildcards: usize::MAX,
                ..LIMITS
            },
        ] {
            assert_eq!(
                LdapFilterDepthCapGuard::bind(BINDING, ACTOR, policy).err(),
                Some(InvalidPolicy)
            );
            assert_eq!(
                admit(
                    &mut guard,
                    Policy {
                        allow_unrestricted_root: false,
                        ..policy
                    },
                    500
                ),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(admit(&mut guard, LIMITS, 500), Err(InvalidPolicy));
        for now in [-1, 9, i64::MAX] {
            assert_eq!(admit(&mut guard, Policy::default(), now), Err(InvalidClock));
        }
        assert_eq!(guard.last_now, 10);
        assert_eq!(admit(&mut guard, Policy::default(), 10), Ok(()));

        let ceiling = Policy {
            max_terms: 2,
            ..Policy::default()
        };
        let mut tight = LdapFilterDepthCapGuard::bind(BINDING, ACTOR, ceiling).unwrap();
        assert_eq!(
            admit(&mut tight, Policy::default(), 500),
            Err(InvalidPolicy)
        );
        assert_eq!(admit(&mut tight, ceiling, 1), Ok(()));
    }

    #[test]
    fn exact_wire_bytes_depth_and_terms_include_operators_and_late_siblings() {
        let filter = r"(&(|(cn=中)(sn=\28x\29))(!(mail=y)))";
        let mut live = live();
        live.policy.max_filter_bytes = filter.len();
        live.policy.max_depth = 3;
        live.policy.max_terms = 6;
        let mut guard = guard();
        let mut run = |live| guard.admit_as(live, || Some(ACTOR), filter, 1);
        assert_eq!(run(live), Ok(()));
        let mut less = live;
        less.policy.max_filter_bytes -= 1;
        assert_eq!(run(less), Err(Filter(TooLong)));
        less = live;
        less.policy.max_depth -= 1;
        assert_eq!(run(less), Err(Filter(TooDeep)));
        less = live;
        less.policy.max_terms -= 1;
        assert_eq!(run(less), Err(Filter(TooManyNodes)));
        let depth = text::MAX_DEPTH - 1;
        let full = format!("{}(cn=x){}", "(!".repeat(depth), ")".repeat(depth));
        assert_eq!(check_filter(&full, LIMITS, Scope::Scoped), Ok(()));
        assert_eq!(
            check_filter(&format!("(!{full})"), LIMITS, Scope::Scoped),
            Err(Filter(TooDeep))
        );
        assert_eq!(
            check_filter(
                &"(".repeat(text::MAX_FILTER_BYTES + 1),
                LIMITS,
                Scope::Scoped
            ),
            Err(Filter(TooLong))
        );
    }

    #[test]
    fn wildcard_classes_share_limits_across_the_whole_tree() {
        let policy = Policy {
            max_wildcards: 5,
            max_leading_wildcards: 1,
            max_interior_wildcards: 1,
            ..LIMITS
        };
        let run = |s| check_filter(s, policy, Scope::Scoped);
        assert_eq!(run(r"(&(cn=*a*b*)(sn=*)(!(mail=\2a*)))"), Ok(()));
        assert_eq!(
            run("(|(cn=*a)(!(sn=*b)))"),
            Err(Filter(TooManyLeadingWildcards))
        );
        assert_eq!(
            run(r"(|(cn=*a)(sn=\2a\25b))"),
            Err(Filter(TooManyLeadingWildcards))
        );
        assert_eq!(
            run("(&(cn=a*b)(|(mail=c)(sn=d*e)))"),
            Err(TooManyInteriorWildcards)
        );
        assert_eq!(run(r"(cn=a\25b\5fc)"), Err(TooManyInteriorWildcards));
        assert_eq!(run("(cn=a___)"), Err(TooManyInteriorWildcards));
        assert_eq!(
            run("(&(cn=*a*b*)(sn=*)(mail=x*)(uid=*))"),
            Err(Filter(TooManyWildcards))
        );
        let none = Policy {
            max_wildcards: 0,
            ..policy
        };
        assert_eq!(check_filter(r"(cn=\2a\2A)", none, Scope::Scoped), Ok(()));
        for filter in ["(cn=*)", "(cn=*a)", "(sn=x*)", "(sn=a*b)", r"(mail=\25)"] {
            assert_eq!(
                check_filter(filter, none, Scope::Scoped),
                Err(Filter(TooManyWildcards))
            );
        }
    }

    #[test]
    fn live_policy_can_disable_substring_classes_without_disabling_presence() {
        let mut guard = guard();
        let mut live = live();
        live.policy.max_leading_wildcards = 0;
        live.policy.max_interior_wildcards = 0;
        let mut run = |filter| guard.admit_as(live, || Some(ACTOR), filter, 10);
        assert_eq!(run(r"(&(mail=*)(sn=a*)(cn=\2ax\2a))"), Ok(()));
        assert_eq!(run("(cn=*x)"), Err(Filter(TooManyLeadingWildcards)));
        assert_eq!(run("(cn=a*b)"), Err(TooManyInteriorWildcards));
        assert_eq!(run(r"(cn=\25x)"), Err(Filter(TooManyLeadingWildcards)));
        assert_eq!(run(r"(cn=a\5fb)"), Err(TooManyInteriorWildcards));
    }

    #[test]
    fn root_requires_index_evidence_and_a_restriction_on_every_path() {
        let indexed = Scope::UnscopedRoot { indexed: true };
        let scan = Scope::UnscopedRoot { indexed: false };
        let policy = Policy::default();
        let mut guard = LdapFilterDepthCapGuard::bind(BINDING, ACTOR, LIMITS).unwrap();
        let mut root = Live {
            scope: scan,
            ..live()
        };
        assert_eq!(
            guard.admit_as(root, || Some(ACTOR), "(objectClass=*)", 80),
            Err(UnrestrictedRoot)
        );
        root.policy.allow_unrestricted_root = true;
        assert_eq!(
            guard.admit_as(root, || Some(ACTOR), "(objectClass=*)", 1),
            Ok(())
        );
        for filter in [
            "(objectClass=*)",
            "(ObJeCtClAsS=*)",
            "(&(|(objectClass=*)(cn=x))(sn=*))",
            "(|(&(mail=a)(cn=b))(&(cn=*)(objectClass=*)))",
            "(!(!(objectClass=*)))",
            r"(cn=\25*)",
        ] {
            assert_eq!(check_filter(filter, policy, indexed), Err(UnrestrictedRoot));
            assert_eq!(check_filter(filter, policy, scan), Err(UnrestrictedRoot));
            assert_eq!(check_filter(filter, policy, Scope::Scoped), Ok(()));
            assert_eq!(check_filter(filter, LIMITS, scan), Ok(()));
        }
        for filter in [
            "(mail=a)",
            "(&(objectClass=*)(|(cn=a)(sn=b)))",
            "(|(&(objectClass=*)(cn=x))(&(sn=y)(!(cn=z))))",
        ] {
            assert_eq!(check_filter(filter, policy, scan), Err(UnrestrictedRoot));
            assert_eq!(check_filter(filter, policy, indexed), Ok(()));
        }
    }

    #[test]
    fn structural_delimiters_and_strict_escapes_are_checked_before_decoding() {
        for filter in [
            r"(cn=J\c3\B6rg \28x\29\2a\5C)",
            r"(cn=\29\28uid=\2A\29)",
            r"(cn=\5c00)",
            "(&(cn~=A B)(sn<=Z)(uid>=a))",
        ] {
            assert_eq!(check_filter(filter, LIMITS, Scope::Scoped), Ok(()));
        }
        for filter in [
            "",
            "()",
            "(&)",
            "(|)",
            "(!)",
            "(!(cn=a)(cn=b))",
            "(&(cn=x)",
            "(cn=x))",
            "(cn=x)(uid=*)",
            "(cn=a(b)",
            "(cn=*)tail",
            "(cn=a**b)",
            "(cn~=a*)",
            "(cn>=*)",
            "(cn;binary=a)",
            "(cn:dn:=a)",
            r"(cn=\)",
            r"(cn=\a)",
            r"(cn=\+1)",
            r"(cn=\g0)",
            r"(cn=\*)",
            r"(cn=\00)",
            r"(cn=\ff)",
            r"(cn=\c3*\a9)",
            r"(cn=\c0\80)",
        ] {
            assert!(check_filter(filter, LIMITS, Scope::Scoped).is_err());
        }
    }

    #[test]
    fn forbidden_text_is_rejected_raw_and_octet_escaped_in_late_branches() {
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
                assert_eq!(
                    check_filter(&filter, LIMITS, Scope::Scoped),
                    Err(Filter(InvalidText))
                );
            }
        }
    }

    #[test]
    fn refusals_disclose_no_request_data_and_leave_the_clock_usable() {
        let mut guard = guard();
        for (filter, expected) in [
            (
                "(privateAttribute=privateValue)",
                "Err(Filter(ForbiddenAttribute))",
            ),
            (r"(cn=privateValue\zz)", "Err(Filter(InvalidEscape))"),
        ] {
            let result = guard.admit_as(live(), || Some(ACTOR), filter, 80);
            assert_eq!(format!("{result:?}"), expected);
        }
        assert_eq!(guard.admit_as(live(), || Some(ACTOR), "(cn=x)", 1), Ok(()));
    }
}
