//! Administrative admission for a directory connector's RFC 7644 User query.
//! Keep one guard under the source lease per generation. Restore terminal
//! evidence before use and persist observations even when a query is denied.
//! Pass the entire filter after one URL decode and the original page values.
//! Admission returns counts only. It neither authorizes a read nor translates
//! the expression to the single-predicate SQL codec.
//!
//! This subset uses unqualified User paths and one level of relative filters
//! under emails or phoneNumbers. Names and operators ignore ASCII case. Text
//! comparisons require JSON strings, booleans use true/false and id accepts
//! positive decimal i64 values. Treat decoded strings only as literal data.
#![forbid(unsafe_code)]

pub use crate::dirsync_delta_cursor_guard::{Binding, Protection, State};
pub use crate::scim_filter_depth_guard::{
    MAX_DEPTH, MAX_FILTER_BYTES, MAX_LITERAL_BYTES, MAX_PREDICATES,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;
use std::str::Chars;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_START_INDEX: i64 = 100_000;
pub const MAX_COUNT: i64 = 1_000;

/// Positive inclusive bounds. Live limits may only narrow the owner's ceiling.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_filter_bytes: usize,
    pub max_depth: usize,
    pub max_predicates: usize,
    pub max_start_index: i64,
    pub max_count: i64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_filter_bytes: MAX_FILTER_BYTES,
            max_depth: MAX_DEPTH,
            max_predicates: MAX_PREDICATES,
            max_start_index: MAX_START_INDEX,
            max_count: MAX_COUNT,
        }
    }
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_filter_bytes).contains(&self.max_filter_bytes)
            || !(1..=ceiling.max_depth).contains(&self.max_depth)
            || !(1..=ceiling.max_predicates).contains(&self.max_predicates)
            || !(1..=ceiling.max_start_index).contains(&self.max_start_index)
            || !(1..=ceiling.max_count).contains(&self.max_count)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }
}

/// Fresh owner evidence, independent of request parameters.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub protection: Option<Protection>,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct Query<'a> {
    pub binding: Binding,
    pub filter: &'a str,
    /// One-based. Both paging parameters follow the directory's positive range.
    pub start_index: i64,
    pub count: i64,
}

/// A predicate has depth one. Each group, negation, value path or binary
/// connective adds one level above the taller child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilterStats {
    pub depth: usize,
    pub predicates: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    InvalidBinding,
    InvalidClock,
    InvalidPolicy,
    Forbidden,
    InvalidPage,
    TooLong,
    TooDeep,
    TooManyPredicates,
    InvalidSyntax,
    UnknownAttribute,
    UnsupportedOperator,
    InvalidLiteral,
    AllocationFailed,
    Quarantined,
    Suspended,
    Revoked,
    Wiped,
    Cloned,
    Replay,
    LegalHold,
    Immutable,
    Locked,
}

use Denial::*;

// Security column (including shared reads) of admin-identity's private
// roles::PERM_CLASSES. The catalog parity test guards this exact projection.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

// Private so that only sealed principals can supply authority.
struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn require_direct_user(
        &self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let expected = "security";
        let [permission] = crate::IDENTITY_WRITE;
        if self.domain != Some(tenant)
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        // An unconfined read role cannot lift an OU-only write.
        if (self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::IDENTITY_WRITE) {
            return Err(Forbidden);
        }
        Ok(())
    }
}

pub struct Guard {
    binding: Binding,
    ceiling: Policy,
    terminal: Option<Denial>,
    last_now: i64,
}

impl Guard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(InvalidBinding);
        }
        ceiling.validate(Policy::default())?;
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Clockless observation of owner evidence. Success grants no access.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match (live.protection, live.state) {
            (Some(Protection::LegalHold), _) => LegalHold,
            (Some(Protection::Immutable), _) => Immutable,
            (Some(Protection::Locked), _) => Locked,
            (None, State::Suspended) => Suspended,
            (None, State::Revoked) => Revoked,
            (None, State::Wiped) => Wiped,
            (None, State::Cloned) => Cloned,
            (None, State::Replay) => Replay,
            (None, State::Active | State::Quarantined) => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use current direct-session principals and trusted Unix seconds.
    /// Only successful admission advances the clock.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        query: Query<'_>,
        now: i64,
    ) -> Result<FilterStats, Denial> {
        self.check_with(live, query, now, |tenant| {
            Writer {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant, |keys| admin.global_any(keys))
        })
    }

    fn check_with(
        &mut self,
        live: Live,
        query: Query<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<FilterStats, Denial> {
        // A foreign query neither suppresses nor learns a matching fence.
        let bound = query.binding == self.binding;
        let observation = self.observe(live);
        if !bound {
            return Err(InvalidBinding);
        }
        observation?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(InvalidClock);
        }
        authorize(self.binding.tenant_id)?;
        if matches!(live.state, State::Quarantined) {
            return Err(Quarantined);
        }
        live.policy.validate(self.ceiling)?;
        if !(1..=live.policy.max_start_index).contains(&query.start_index)
            || !(1..=live.policy.max_count).contains(&query.count)
        {
            return Err(InvalidPage);
        }
        let stats = parse(query.filter, live.policy)?;
        self.last_now = now;
        Ok(stats)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Context {
    User,
    Emails,
    Phones,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Text,
    Boolean,
    Id,
}

fn one_of(word: &str, choices: &[&str]) -> bool {
    choices.iter().any(|s| word.eq_ignore_ascii_case(s))
}

// Match complete paths. A relative name never falls back to the User schema.
fn attribute(context: Context, name: &str) -> Result<Kind, Denial> {
    if context != Context::User {
        return if one_of(name, &["value", "type"]) {
            Ok(Kind::Text)
        } else if context == Context::Emails && name.eq_ignore_ascii_case("primary") {
            Ok(Kind::Boolean)
        } else {
            Err(UnknownAttribute)
        };
    }
    if name.eq_ignore_ascii_case("active") {
        Ok(Kind::Boolean)
    } else if name.eq_ignore_ascii_case("id") {
        Ok(Kind::Id)
    } else if one_of(
        name,
        &[
            "userName",
            "externalId",
            "displayName",
            "name.givenName",
            "name.familyName",
            "emails",
            "emails.value",
            "title",
            "phoneNumbers.value",
        ],
    ) {
        Ok(Kind::Text)
    } else {
        Err(UnknownAttribute)
    }
}

// Each open delimiter saves one frame. Within a frame AND binds more
// tightly than OR, so two left-folded subtree heights suffice. Neither the
// number of terms nor the nesting depth consumes the thread's call stack.
struct Frame {
    context: Context,
    close: Option<char>,
    conjunction: Option<usize>,
    disjunction: Option<usize>,
}

impl Frame {
    fn new(context: Context, close: Option<char>) -> Self {
        Self {
            context,
            close,
            conjunction: None,
            disjunction: None,
        }
    }
}

fn parent(height: usize, limit: usize) -> Result<usize, Denial> {
    height.checked_add(1).filter(|n| *n <= limit).ok_or(TooDeep)
}

fn combine(left: Option<usize>, right: usize, limit: usize) -> Result<usize, Denial> {
    match left {
        Some(height) => parent(height.max(right), limit),
        None => Ok(right),
    }
}

fn parse(filter: &str, policy: Policy) -> Result<FilterStats, Denial> {
    if filter.len() > policy.max_filter_bytes {
        return Err(TooLong);
    }
    let mut input = Input {
        rest: filter.trim_matches(' '),
    };
    let mut stack = Vec::new();
    let max_frames = policy.max_depth.checked_sub(1).ok_or(InvalidPolicy)?;
    stack
        .try_reserve(max_frames)
        .map_err(|_| AllocationFailed)?;
    let mut frame = Frame::new(Context::User, None);
    let mut predicates = 0usize;
    loop {
        let kind = match input.atom(frame.context)? {
            Atom::Open(child) => {
                if stack.len() >= max_frames {
                    return Err(TooDeep);
                }
                stack.push(frame);
                frame = child;
                continue;
            }
            Atom::Predicate(kind) => kind,
        };
        predicates = predicates
            .checked_add(1)
            .filter(|n| *n <= policy.max_predicates)
            .ok_or(TooManyPredicates)?;
        input.predicate(kind)?;
        let mut height = 1;
        loop {
            height = combine(frame.conjunction.take(), height, policy.max_depth)?;
            if input.connective("and") {
                frame.conjunction = Some(height);
                break;
            }
            height = combine(frame.disjunction.take(), height, policy.max_depth)?;
            if input.connective("or") {
                frame.disjunction = Some(height);
                break;
            }
            let Some(close) = frame.close else {
                if !input.rest.is_empty() {
                    return Err(InvalidSyntax);
                }
                return Ok(FilterStats {
                    depth: height,
                    predicates,
                });
            };
            input.rest = input
                .rest
                .trim_start_matches(' ')
                .strip_prefix(close)
                .ok_or(InvalidSyntax)?;
            height = parent(height, policy.max_depth)?;
            frame = stack.pop().ok_or(InvalidSyntax)?;
        }
    }
}

enum Atom {
    Open(Frame),
    Predicate(Kind),
}

struct Input<'a> {
    rest: &'a str,
}

impl<'a> Input<'a> {
    fn word(&mut self) -> Result<&'a str, Denial> {
        let end = self
            .rest
            .find([' ', '(', ')', '[', ']'])
            .unwrap_or(self.rest.len());
        let (word, rest) = self.rest.split_at_checked(end).ok_or(InvalidSyntax)?;
        if word.is_empty() {
            return Err(InvalidSyntax);
        }
        self.rest = rest;
        Ok(word)
    }

    fn space(&mut self) -> Result<(), Denial> {
        self.rest = self
            .rest
            .strip_prefix(' ')
            .ok_or(InvalidSyntax)?
            .trim_start_matches(' ');
        Ok(())
    }

    fn connective(&mut self, op: &str) -> bool {
        let Some(rest) = self.rest.strip_prefix(' ') else {
            return false;
        };
        let Some((word, tail)) = rest.trim_start_matches(' ').split_once(' ') else {
            return false;
        };
        if !word.eq_ignore_ascii_case(op) {
            return false;
        }
        self.rest = tail.trim_start_matches(' ');
        true
    }

    fn atom(&mut self, context: Context) -> Result<Atom, Denial> {
        if let Some(rest) = self.rest.strip_prefix('(') {
            self.rest = rest.trim_start_matches(' ');
            return Ok(Atom::Open(Frame::new(context, Some(')'))));
        }
        let name = self.word()?;
        if name.eq_ignore_ascii_case("not") {
            self.rest = self
                .rest
                .trim_start_matches(' ')
                .strip_prefix('(')
                .ok_or(InvalidSyntax)?
                .trim_start_matches(' ');
            return Ok(Atom::Open(Frame::new(context, Some(')'))));
        }
        let Some(rest) = self.rest.strip_prefix('[') else {
            return attribute(context, name).map(Atom::Predicate);
        };
        if context != Context::User {
            return Err(InvalidSyntax);
        }
        let child = if name.eq_ignore_ascii_case("emails") {
            Context::Emails
        } else if name.eq_ignore_ascii_case("phoneNumbers") {
            Context::Phones
        } else {
            return Err(UnknownAttribute);
        };
        self.rest = rest.trim_start_matches(' ');
        Ok(Atom::Open(Frame::new(child, Some(']'))))
    }

    fn predicate(&mut self, kind: Kind) -> Result<(), Denial> {
        self.space()?;
        let op = self.word()?;
        if op.eq_ignore_ascii_case("pr") {
            return Ok(());
        }
        let substring = one_of(op, &["co", "sw", "ew"]);
        if !(one_of(op, &["eq", "ne"])
            || (kind == Kind::Text && substring)
            || (kind != Kind::Boolean && one_of(op, &["gt", "ge", "lt", "le"])))
        {
            return Err(UnsupportedOperator);
        }
        self.space()?;
        match kind {
            Kind::Text => {
                self.rest = literal(self.rest, substring)?;
                Ok(())
            }
            Kind::Boolean => one_of(self.word()?, &["true", "false"])
                .then_some(())
                .ok_or(InvalidLiteral),
            Kind::Id => {
                let word = self.word()?;
                let id = word
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(word);
                if id.starts_with('0')
                    || !id.bytes().all(|b| b.is_ascii_digit())
                    || id.parse::<i64>().is_err()
                {
                    return Err(InvalidLiteral);
                }
                Ok(())
            }
        }
    }
}

// Only ASCII spaces delimit tokens. Outside literals every other character
// must match a closed keyword, attribute or scalar. Inside, check decoded
// Unicode scalars too, including supplementary JSON surrogate pairs.
fn forbidden(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

fn hex_unit(chars: &mut Chars<'_>) -> Result<u16, Denial> {
    let (digits, rest) = chars.as_str().split_at_checked(4).ok_or(InvalidLiteral)?;
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(InvalidLiteral);
    }
    *chars = rest.chars();
    u16::from_str_radix(digits, 16).map_err(|_| InvalidLiteral)
}

fn escape(chars: &mut Chars<'_>) -> Result<char, Denial> {
    match chars.next() {
        Some(c @ ('"' | '/')) => Ok(c),
        Some('u') => {
            let first = hex_unit(chars)?;
            if !(0xd800..=0xdbff).contains(&first) {
                return char::from_u32(u32::from(first)).ok_or(InvalidLiteral);
            }
            if chars.next() != Some('\\') || chars.next() != Some('u') {
                return Err(InvalidLiteral);
            }
            let second = hex_unit(chars)?;
            char::decode_utf16([first, second])
                .next()
                .and_then(Result::ok)
                .ok_or(InvalidLiteral)
        }
        // Remaining JSON escapes represent controls or a pattern escape.
        _ => Err(InvalidLiteral),
    }
}

fn literal(input: &str, substring: bool) -> Result<&str, Denial> {
    let mut chars = input.strip_prefix('"').ok_or(InvalidLiteral)?.chars();
    let mut bytes = 0usize;
    let mut nonblank = false;
    let mut previous = None;
    let mut plus = false;
    while let Some(raw) = chars.next() {
        if raw == '"' {
            return (nonblank && previous != Some('+'))
                .then_some(chars.as_str())
                .ok_or(InvalidLiteral);
        }
        let c = if raw == '\\' {
            escape(&mut chars)?
        } else {
            raw
        };
        // No regex or glob language. Also exclude SQL pattern metacharacters
        // in substring operations. Keep literal plus addressing and phone prefixes.
        if forbidden(c)
            || matches!(
                c,
                '*' | '?' | '%' | '\\' | '[' | ']' | '{' | '}' | '^' | '$' | '|'
            )
            || (c == '_' && (substring || !nonblank))
            || (c == '+' && (plus || matches!(previous, Some('.' | ')'))))
        {
            return Err(InvalidLiteral);
        }
        bytes = bytes
            .checked_add(c.len_utf8())
            .filter(|n| *n <= MAX_LITERAL_BYTES)
            .ok_or(TooLong)?;
        nonblank |= c != ' ';
        plus |= c == '+';
        previous = Some(c);
    }
    Err(InvalidLiteral)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        connector_id: 3,
        generation: Generation(4),
    };

    fn live() -> Live {
        Live {
            binding: BINDING,
            policy: Policy::default(),
            state: State::Active,
            protection: None,
        }
    }

    fn query(filter: &str) -> Query<'_> {
        Query {
            binding: BINDING,
            filter,
            start_index: 1,
            count: 1,
        }
    }

    fn guard() -> Guard {
        Guard::new(BINDING, Policy::default()).unwrap()
    }

    fn authorized(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    fn check(filter: &str) -> Result<FilterStats, Denial> {
        guard().check_with(live(), query(filter), 0, authorized)
    }

    #[test]
    fn binding_precedes_observation_and_disclosure() {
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
                Guard::new(bad, Policy::default()),
                Err(InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                connector_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let revoked = Live {
                state: State::Revoked,
                ..live()
            };
            let other = Live { binding, ..revoked };
            assert_eq!(g.observe(other), Err(InvalidBinding));
            assert!(g.check_with(live(), query("id pr"), 5, authorized).is_ok());
            let foreign = Query {
                binding,
                ..query("")
            };
            assert_eq!(
                g.check_with(revoked, foreign, -1, |_| unreachable!()),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(other), Err(InvalidBinding));
            assert_eq!(g.observe(live()), Err(Revoked));
            assert_eq!(g.last_now, 5);
        }
    }

    #[test]
    fn terminal_evidence_survives_denied_requests_and_stale_active_state() {
        for (state, protection, reason) in [
            (State::Suspended, None, Suspended),
            (State::Revoked, None, Revoked),
            (State::Cloned, None, Cloned),
            (State::Wiped, None, Wiped),
            (State::Replay, None, Replay),
            (State::Revoked, Some(Protection::LegalHold), LegalHold),
            (State::Revoked, Some(Protection::Immutable), Immutable),
            (State::Revoked, Some(Protection::Locked), Locked),
        ] {
            let mut evidence = Live {
                state,
                protection,
                ..live()
            };
            evidence.policy.max_depth = 0;
            for now in [-1, 0, i64::MAX] {
                let mut g = guard();
                assert_eq!(
                    g.check_with(evidence, query(""), now, |_| unreachable!()),
                    Err(reason)
                );
                assert_eq!(g.observe(live()), Err(reason));
                assert_eq!(
                    g.check_with(live(), query("id pr"), -1, |_| unreachable!()),
                    Err(reason)
                );
                assert_eq!(g.last_now, 0);
            }
        }
    }

    #[test]
    fn clock_advances_only_on_success_and_quarantine_is_transient() {
        let mut g = guard();
        let q = query("id pr");
        assert!(g.check_with(live(), q, 5, authorized).is_ok());
        for now in [i64::MIN, -1, 4, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check_with(live(), q, now, |_| unreachable!()),
                Err(InvalidClock)
            );
        }
        let paused = Live {
            state: State::Quarantined,
            ..live()
        };
        assert_eq!(g.check_with(paused, q, 10, authorized), Err(Quarantined));
        assert_eq!(
            g.check_with(live(), q, 10, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(
            g.check_with(live(), query("token pr"), 10, authorized),
            Err(UnknownAttribute)
        );
        assert_eq!(g.last_now, 5);
        assert!(g.check_with(live(), q, 5, authorized).is_ok());
    }

    #[test]
    fn all_limits_are_positive_and_neither_ceiling_nor_live_policy_is_clamped() {
        let hard = Policy::default();
        let narrow = Policy {
            max_filter_bytes: 20,
            max_predicates: 2,
            max_depth: 3,
            max_start_index: 8,
            max_count: 4,
        };
        for (limit, hard_ceiling) in [(hard, true), (narrow, false)] {
            let mut g = Guard::new(BINDING, limit).unwrap();
            for policy in [
                Policy {
                    max_filter_bytes: 0,
                    ..limit
                },
                Policy {
                    max_predicates: 0,
                    ..limit
                },
                Policy {
                    max_depth: 0,
                    ..limit
                },
                Policy {
                    max_start_index: 0,
                    ..limit
                },
                Policy {
                    max_count: -1,
                    ..limit
                },
                Policy {
                    max_filter_bytes: limit.max_filter_bytes + 1,
                    ..limit
                },
                Policy {
                    max_predicates: limit.max_predicates + 1,
                    ..limit
                },
                Policy {
                    max_depth: limit.max_depth + 1,
                    ..limit
                },
                Policy {
                    max_start_index: limit.max_start_index + 1,
                    ..limit
                },
                Policy {
                    max_count: limit.max_count + 1,
                    ..limit
                },
            ] {
                if hard_ceiling {
                    assert!(matches!(Guard::new(BINDING, policy), Err(InvalidPolicy)));
                }
                let bad = Live { policy, ..live() };
                assert_eq!(
                    g.check_with(bad, query("id pr"), MAX_UNIX_SECONDS, authorized),
                    Err(InvalidPolicy)
                );
                assert_eq!(g.last_now, 0);
            }
            let active = Live {
                policy: limit,
                ..live()
            };
            let page = Query {
                start_index: limit.max_start_index,
                count: limit.max_count,
                ..query("id pr")
            };
            assert!(g.check_with(active, page, 1, authorized).is_ok());
            for bad in [-1, 0, i64::MAX] {
                for q in [
                    Query {
                        start_index: bad,
                        ..page
                    },
                    Query { count: bad, ..page },
                ] {
                    assert_eq!(g.check_with(active, q, 2, authorized), Err(InvalidPage));
                }
            }
            assert_eq!(g.last_now, 1);
        }
    }

    #[test]
    fn exact_security_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn direct_session_scope_and_exact_enforced_security_class() {
        let tenant = BINDING.tenant_id;
        let session = (ActorId::new(4).unwrap(), Generation(2));
        let set = |keys: &[&str]| keys.iter().map(|k| k.to_string()).collect::<BTreeSet<_>>();
        let permissions = set(SECURITY_PERMISSIONS);
        let security = set(&["security"]);
        let writer = || Writer {
            user: session,
            admin: session,
            domain: Some(tenant),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(tenant),
            roles: 1,
            unconfined: true,
            classes: Some(&security),
            permissions: &permissions,
        };
        assert_eq!(writer().require_direct_user(tenant, |_| false), Ok(()));
        let zero = (session.0, Generation(0));
        for wrong in [
            Writer {
                user: zero,
                admin: zero,
                ..writer()
            },
            Writer {
                admin: (session.0, Generation(1)),
                ..writer()
            },
            Writer {
                user: (ActorId::new(5).unwrap(), session.1),
                ..writer()
            },
            Writer {
                domain: None,
                ..writer()
            },
            Writer {
                domain: Some(8),
                ..writer()
            },
            Writer {
                admin_scope: Some(8),
                ..writer()
            },
            Writer {
                guest: true,
                ..writer()
            },
            Writer {
                impersonated: true,
                ..writer()
            },
            Writer {
                agent: true,
                ..writer()
            },
            Writer {
                roles: 0,
                ..writer()
            },
            Writer {
                unconfined: false,
                ..writer()
            },
            Writer {
                classes: None,
                ..writer()
            },
            Writer {
                classes: Some(&set(&["system"])),
                ..writer()
            },
            Writer {
                classes: Some(&set(&["security", "audit"])),
                ..writer()
            },
            Writer {
                permissions: &set(&["users.read"]),
                ..writer()
            },
        ] {
            assert_eq!(wrong.require_direct_user(tenant, |_| true), Err(Forbidden));
        }
        for key in [
            "users.impersonate",
            "users.create",
            "identity.write.extra",
            "audit.read",
        ] {
            let grants = set(&["identity.write", key]);
            let wrong = Writer {
                permissions: &grants,
                ..writer()
            };
            assert_eq!(wrong.require_direct_user(tenant, |_| true), Err(Forbidden));
        }
        for restricted in [
            Writer {
                roles: 2,
                ..writer()
            },
            Writer {
                admin_scope: None,
                ..writer()
            },
        ] {
            assert_eq!(
                restricted.require_direct_user(tenant, |_| false),
                Err(Forbidden)
            );
            assert_eq!(
                restricted.require_direct_user(tenant, |keys| keys == crate::IDENTITY_WRITE),
                Ok(())
            );
        }
    }

    #[test]
    fn precedence_grouping_and_relative_paths() {
        for (input, depth, predicates) in [
            ("id pr or id pr or id pr and id pr", 3, 4),
            // Two OR nodes, an explicit group and AND above the first leaf.
            ("(id pr or id pr or id pr) and id pr", 5, 4),
            (
                r#" Active eq true OR emails[type eq "work" and value ew "@example.org"] and not (ID eq "1") "#,
                5,
                4,
            ),
            (
                r#"emails[not (primary eq false)] or phoneNumbers[TYPE ne "home" and value sw "+1"]"#,
                4,
                3,
            ),
            (
                r#"displayName co "a and (\"or\") \/ \uD83D\uDE03" and not(active eq FALSE)"#,
                3,
                2,
            ),
            (
                r#"userName EQ "first_last+tag@example.org" and id ge 12"#,
                2,
                2,
            ),
            (
                r#"name.familyName eq "O'Malley" AND name.givenName pr"#,
                2,
                2,
            ),
        ] {
            assert_eq!(check(input), Ok(FilterStats { depth, predicates }));
        }
    }

    #[test]
    fn inclusive_budgets_for_flat_deep_and_balanced_trees() {
        let grouped = format!(
            "{}id pr{}",
            "not(".repeat(MAX_DEPTH - 1),
            ")".repeat(MAX_DEPTH - 1)
        );
        assert_eq!(check(&grouped).map(|s| s.depth), Ok(MAX_DEPTH));
        assert_eq!(check(&format!("({grouped})")), Err(TooDeep));
        assert_eq!(check(&"(".repeat(MAX_FILTER_BYTES)), Err(TooDeep));
        let flat = ["id pr"; MAX_DEPTH].join(" and ");
        assert_eq!(check(&flat).map(|s| s.depth), Ok(MAX_DEPTH));
        assert_eq!(check(&format!("{flat} and id pr")), Err(TooDeep));
        let block = ["id pr"; 8].join(" and ");
        let tree = [block.as_str(); 8].join(" or ");
        assert_eq!(check(&tree).map(|s| s.predicates), Ok(MAX_PREDICATES));
        assert_eq!(check(&format!("{tree} or id pr")), Err(TooManyPredicates));
        let exact = format!("{:width$}", "id pr", width = MAX_FILTER_BYTES);
        assert!(check(&exact).is_ok());
        assert_eq!(check(&format!("{exact} ")), Err(TooLong));
        let text = "é".repeat(MAX_LITERAL_BYTES / 2);
        assert!(check(&format!(r#"title eq "{text}""#)).is_ok());
        assert_eq!(check(&format!(r#"title eq "{text}\u0041""#)), Err(TooLong));
    }

    #[test]
    fn narrower_live_limits_apply_to_the_complete_query() {
        let mut active = live();
        let q = Query {
            start_index: 3,
            count: 4,
            ..query("emails[value pr or type pr] and active pr")
        };
        active.policy = Policy {
            max_depth: 4,
            max_filter_bytes: q.filter.len(),
            max_predicates: 3,
            max_start_index: 3,
            max_count: 4,
        };
        let mut g = guard();
        assert!(g.check_with(active, q, 1, authorized).is_ok());
        let limit = active.policy;
        for (policy, reason) in [
            (
                Policy {
                    max_depth: 3,
                    ..limit
                },
                TooDeep,
            ),
            (
                Policy {
                    max_predicates: 2,
                    ..limit
                },
                TooManyPredicates,
            ),
            (
                Policy {
                    max_filter_bytes: q.filter.len() - 1,
                    ..limit
                },
                TooLong,
            ),
            (
                Policy {
                    max_start_index: 2,
                    ..limit
                },
                InvalidPage,
            ),
            (
                Policy {
                    max_count: 3,
                    ..limit
                },
                InvalidPage,
            ),
        ] {
            assert_eq!(
                g.check_with(Live { policy, ..active }, q, 2, authorized),
                Err(reason)
            );
            assert_eq!(g.last_now, 1);
        }
    }

    #[test]
    fn allowlist_cannot_be_escaped_by_path_or_branch() {
        for name in [
            "password",
            "passwordHash",
            "HaSh",
            "SaLt",
            "accessToken",
            "emails.secret",
            "SECRET",
            "token",
            "name.token",
            "userName.extra",
            "other",
            "urn:x:userName",
        ] {
            assert_eq!(
                check(&format!("active pr or {name} pr")),
                Err(UnknownAttribute)
            );
            assert_eq!(check(&format!("emails[{name} pr]")), Err(UnknownAttribute));
        }
        for input in [
            "emails[userName pr]",
            "value pr",
            "phoneNumbers[primary pr]",
            "name[value pr]",
        ] {
            assert_eq!(check(input), Err(UnknownAttribute));
        }
    }

    #[test]
    fn rejects_pattern_operations_and_decoded_wildcards() {
        for op in ["regex", "matches", "re", "like", "=~", "glob"] {
            assert_eq!(
                check(&format!(r#"title {op} "x""#)),
                Err(UnsupportedOperator)
            );
        }
        for pattern in [
            ".*",
            "*",
            "^a",
            "abc?",
            "(a+)+",
            "[ab]",
            "a{1,}",
            ".+",
            "%",
            "a_b",
            "_prefix",
            "(a|aa)+",
            "a+a+a+",
            r"(a\u002b)\u002b",
            r"\u002a",
            r"\u0025",
            r"\u005f",
            r"\\d",
        ] {
            assert_eq!(
                check(&format!(r#"userName co "{pattern}""#)),
                Err(InvalidLiteral)
            );
        }
        assert_eq!(check(r#"userName eq "\u002a""#), Err(InvalidLiteral));
    }

    #[test]
    fn rejects_invisible_raw_and_json_escaped_scalars() {
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            '\u{a0}',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{e0fff}',
        ] {
            assert_eq!(check(&format!(r#"title eq "a{c}b""#)), Err(InvalidLiteral));
            assert!(check(&format!("{c}id pr")).is_err());
            let mut escaped = String::new();
            for unit in c.encode_utf16(&mut [0; 2]) {
                escaped.push_str(&format!(r"\u{unit:04x}"));
            }
            assert_eq!(
                check(&format!(r#"title eq "a{escaped}b""#)),
                Err(InvalidLiteral)
            );
        }
    }

    #[test]
    fn consumes_complete_expressions_and_checks_types() {
        for input in [
            "",
            " ",
            "()",
            "not active pr",
            "id pr or",
            "id pr extra",
            "id pr and ()",
            "(id pr",
            "id pr)",
            "id prand id pr",
            "(id pr)or id pr",
            "emails[]",
            "emails[not (phoneNumbers[value pr])]",
            "emails[value pr] or value pr",
            "emails[value pr)",
            "emails[value pr].value pr",
            "emails[value pr] pr",
            "active co true",
            "active gt false",
            "active eq 1",
            "id eq -1",
            "id eq 01",
            "id eq 9223372036854775808",
            "id sw 1",
            "title eq null",
            "title eq unquoted",
            r#"title eq """#,
            r#"title eq "  ""#,
            r#"title eq "x"or id pr"#,
            r#"title eq "x"#,
            r#"title eq "\n""#,
            r#"title eq "\f""#,
            r#"title eq "\u+123""#,
            r#"title eq "\uDC00""#,
            r#"title eq "\uD800\u0041""#,
            r#"title eq "\u123""#,
            r#"title eq "\u12界""#,
        ] {
            assert!(check(input).is_err());
        }
    }

    #[test]
    fn diagnostics_only_contain_categories_and_counts() {
        let ok = check(r#"userName eq "CN=private-marker,DC=example""#);
        assert_eq!(ok, check(r#"userName eq "other""#));
        let bad = check(r#"private-marker eq "private-marker""#);
        assert_eq!(bad, Err(UnknownAttribute));
        assert!(!format!("{ok:?} {bad:?}").contains("private-marker"));
    }
}
