//! Cost preflight for starting a case-bound KQL search. Keep one guard per
//! server binding under the case lock, including across denials. Restore
//! durable fences with observe. Commit the audit with the exact admitted
//! query and targets, and repeat admission at execution against fresh facts.
//! Always enforce tenant and mailbox predicates outside the Boolean tree.
//! This module grants no access to results and stores no query or directory.
//!
//! Use explicit or implicit AND, OR and unary NOT, grouping mixed operators.
//! Quote literal operators and ambiguous word endings. Escapes and LIKE
//! metacharacters are excluded. Only bare words of at least three
//! alphanumeric characters support a trailing prefix wildcard.
#![forbid(unsafe_code)]

pub use crate::discovery_scope_cap::Location;
use crate::discovery_scope_cap::{
    MAX_DEPTH, MAX_MAILBOXES, MAX_PREFIXES, MAX_QUERY_BYTES, MAX_TERMS, MIN_PREFIX_CHARS,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WRITE: &str = "compliance.write";

// Security column of admin-identity's private roles::PERM_CLASSES, including
// shared reads. The catalog parity test checks additions and removals.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    WRITE,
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub case_id: i64,
    pub actor_id: ActorId,
    pub generation: Generation,
}

/// Inclusive positive limits. Live limits may only narrow the pinned ceiling.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_query_bytes: usize,
    pub max_depth: usize,
    pub max_clauses: usize,
    pub max_prefixes: usize,
    pub max_expansions: usize,
    pub max_mailboxes: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_query_bytes: MAX_QUERY_BYTES,
        max_depth: MAX_DEPTH,
        max_clauses: MAX_TERMS,
        max_prefixes: MAX_PREFIXES,
        max_expansions: MAX_TERMS,
        max_mailboxes: MAX_MAILBOXES,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_query_bytes).contains(&self.max_query_bytes)
            || !(1..=ceiling.max_depth).contains(&self.max_depth)
            || !(1..=ceiling.max_clauses).contains(&self.max_clauses)
            || !(1..=ceiling.max_prefixes).contains(&self.max_prefixes)
            || !(1..=ceiling.max_expansions).contains(&self.max_expansions)
            || !(1..=ceiling.max_mailboxes).contains(&self.max_mailboxes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
}

/// Independently resolved case evidence. Supply terminal flags even on
/// policy or directory failure. None denotes missing or partial evidence.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub locked: bool,
    pub state: State,
    pub policy: Option<Policy>,
    pub granted_mailboxes: Option<&'a [Location]>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub query: &'a str,
    pub mailbox_ids: &'a [i64],
}

#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct Admission {
    pub query_bytes: usize,
    pub depth: usize,
    pub clauses: usize,
    pub prefixes: usize,
    pub expansions: usize,
    pub mailboxes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Locked,
    Revoked,
    Quarantined,
    InvalidTime,
    Forbidden,
    InvalidPolicy,
    InvalidQuery,
    ByteLimit,
    DepthLimit,
    ClauseLimit,
    WildcardLimit,
    ExpansionLimit,
    MailboxLimit,
    AllocationFailed,
}

fn require_direct_user(
    binding: Binding,
    domain: Option<i64>,
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent: Option<&str>,
) -> Result<(), Denial> {
    if domain != Some(binding.tenant_id)
        || user != (binding.actor_id, binding.generation)
        || user != admin
        || guest
        || impersonator.is_some()
        || agent.is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn require_writer(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: impl FnOnce(&[&str]) -> bool,
) -> Result<(), Denial> {
    let expected = "security";
    if admin_scope.is_some_and(|id| id != tenant)
        || roles == 0
        || !unconfined
        || classes.is_none()
        || classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || !permissions.contains(WRITE)
        || permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    // Search start is global-only even for a matching domain. Check the
    // write grant itself so an unrelated role cannot broaden an OU grant.
    if admin_scope.is_some() || !global_any(&[WRITE]) {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

pub struct QueryCostGuard {
    binding: Binding,
    ceiling: Policy,
    legal_hold: bool,
    locked: bool,
    revoked: bool,
    last_now: i64,
}

impl QueryCostGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.case_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            legal_hold: false,
            locked: false,
            revoked: false,
            last_now: 0,
        })
    }

    /// Record every matching fence without a clock or principal. A later
    /// observation may strengthen the reason but can never clear protection.
    /// A terminal error reports the fence just recorded or already in force.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.legal_hold |= live.legal_hold;
        self.locked |= live.locked;
        self.revoked |= live.state == State::Revoked;
        if self.legal_hold {
            return Err(Denial::LegalHold);
        }
        if self.locked {
            return Err(Denial::Locked);
        }
        if self.revoked {
            return Err(Denial::Revoked);
        }
        Ok(())
    }

    /// Supply sealed principals and UTC Unix seconds. For each literal prefix
    /// count all expansions across these targets in the same index snapshot.
    /// Stop at the supplied lookahead limit. Return None on incomplete evidence.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        count_expansions: impl FnMut(&str, usize) -> Option<usize>,
    ) -> Result<Admission, Denial> {
        self.check_with(live, request, now, count_expansions, |binding| {
            require_direct_user(
                binding,
                user.domain_id(),
                (user.user(), user.generation()),
                (admin.actor(), admin.generation()),
                user.is_guest(),
                user.impersonator(),
                user.agent_grant_id(),
            )?;
            require_writer(
                binding.tenant_id,
                admin.enforced_domain_scope(),
                admin.role_group_ids().len(),
                admin.is_unconfined(),
                admin.sod_enforced().then(|| admin.active_sod_classes()),
                admin.permissions(),
                |wanted| admin.global_any(wanted),
            )
        })
    }

    fn check_with(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        mut count_expansions: impl FnMut(&str, usize) -> Option<usize>,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<Admission, Denial> {
        // Even a stale request must not discard matching server evidence.
        let matches = request.binding == self.binding;
        let observed = self.observe(live);
        if !matches {
            return Err(Denial::BindingMismatch);
        }
        observed?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        authorize(self.binding)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        check_targets(request, live.granted_mailboxes, policy)?;
        let (cost, depth) = Query::measure(request.query, policy)?;
        let mut expansions = 0usize;
        for prefix in &cost.prefixes {
            let lookahead = policy
                .max_expansions
                .checked_sub(expansions)
                .and_then(|n| n.checked_add(1))
                .ok_or(Denial::ExpansionLimit)?;
            let count = count_expansions(prefix, lookahead).ok_or(Denial::ExpansionLimit)?;
            expansions = expansions
                .checked_add(count)
                .filter(|&n| n <= policy.max_expansions)
                .ok_or(Denial::ExpansionLimit)?;
        }
        self.last_now = now;
        Ok(Admission {
            query_bytes: request.query.len(),
            depth,
            clauses: cost.clauses,
            prefixes: cost.prefixes.len(),
            expansions,
            mailboxes: request.mailbox_ids.len(),
        })
    }
}

fn check_targets(
    request: Request<'_>,
    granted: Option<&[Location]>,
    policy: Policy,
) -> Result<(), Denial> {
    let ids = request.mailbox_ids;
    if ids.is_empty() || ids.len() > policy.max_mailboxes {
        return Err(Denial::MailboxLimit);
    }
    let rows = granted.ok_or(Denial::Forbidden)?;
    if rows.len() > MAX_MAILBOXES || ids.len() > rows.len() {
        return Err(Denial::Forbidden);
    }
    let mut allowed = HashSet::new();
    allowed
        .try_reserve(rows.len())
        .map_err(|_| Denial::AllocationFailed)?;
    for row in rows {
        if row.tenant_id != request.binding.tenant_id
            || row.mailbox_id <= 0
            || !allowed.insert(row.mailbox_id)
        {
            return Err(Denial::Forbidden);
        }
    }
    // Consuming each grant once rejects duplicate targets as well as misses.
    if ids.iter().any(|id| !allowed.remove(id)) {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

// Measure the supported KQL subset without allocating an AST or compiling
// SQL. Bound syntactic recursion before descent and compute operator depth
// bottom-up. A flat AND/OR list adds one level. Each leaf (including an
// implicit conjunction or a negated term) spends one shared clause slot.
struct Query<'a> {
    rest: &'a str,
    policy: Policy,
    clauses: usize,
    prefixes: Vec<&'a str>,
}

impl<'a> Query<'a> {
    fn measure(input: &'a str, policy: Policy) -> Result<(Self, usize), Denial> {
        if input.len() > policy.max_query_bytes {
            return Err(Denial::ByteLimit);
        }
        if input.chars().any(forbidden_char) {
            return Err(Denial::InvalidQuery);
        }
        let mut query = Self {
            rest: input.trim_matches(' '),
            policy,
            clauses: 0,
            prefixes: Vec::new(),
        };
        let depth = query.expression(0)?;
        if !query.rest.is_empty() {
            return Err(Denial::InvalidQuery);
        }
        Ok((query, depth))
    }

    fn deeper(&self, depth: usize) -> Result<usize, Denial> {
        depth
            .checked_add(1)
            .filter(|&n| n <= self.policy.max_depth)
            .ok_or(Denial::DepthLimit)
    }

    fn word(&self) -> &'a str {
        self.rest
            .split([' ', '(', ')', '"', ':'])
            .next()
            .unwrap_or_default()
    }

    fn consume(&mut self, text: &str) -> bool {
        if let Some(rest) = self.rest.strip_prefix(text) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn keyword(&mut self, keyword: &str) -> bool {
        let word = self.word();
        word.eq_ignore_ascii_case(keyword) && self.consume(word)
    }

    fn expression(&mut self, nesting: usize) -> Result<usize, Denial> {
        let mut depth = self.term(nesting)?;
        let mut disjunction = None;
        loop {
            let rest = self.rest.trim_start_matches(' ');
            if rest.is_empty() || rest.starts_with(')') {
                self.rest = rest;
                return if disjunction.is_some() {
                    self.deeper(depth)
                } else {
                    Ok(depth)
                };
            }
            if rest.len() == self.rest.len() {
                return Err(Denial::InvalidQuery);
            }
            self.rest = rest;
            let or = self.keyword("OR");
            if !or {
                self.keyword("AND");
            }
            // As in compliance::kql, require parentheses for mixed operators.
            if disjunction.replace(or).is_some_and(|prior| prior != or) {
                return Err(Denial::InvalidQuery);
            }
            depth = depth.max(self.term(nesting)?);
        }
    }

    fn term(&mut self, nesting: usize) -> Result<usize, Denial> {
        self.rest = self.rest.trim_start_matches(' ');
        let negated = self.keyword("NOT");
        let nesting = if negated {
            self.deeper(nesting)?
        } else {
            nesting
        };
        self.rest = self.rest.trim_start_matches(' ');
        let depth = if self.consume("(") {
            let inner = self.expression(self.deeper(nesting)?)?;
            if !self.consume(")") {
                return Err(Denial::InvalidQuery);
            }
            inner
        } else {
            self.clauses = self
                .clauses
                .checked_add(1)
                .filter(|&n| n <= self.policy.max_clauses)
                .ok_or(Denial::ClauseLimit)?;
            self.literal()?;
            0
        };
        if negated {
            self.deeper(depth)
        } else {
            Ok(depth)
        }
    }

    fn literal(&mut self) -> Result<(), Denial> {
        let first = self.word();
        let field = if let Some(rest) = self
            .rest
            .strip_prefix(first)
            .and_then(|s| s.strip_prefix(':'))
        {
            if !["subject", "body", "from", "mailbox", "date"]
                .iter()
                .any(|f| first.eq_ignore_ascii_case(f))
            {
                return Err(Denial::InvalidQuery);
            }
            self.rest = rest.trim_start_matches(' ');
            first
        } else {
            ""
        };
        let quoted = self.consume("\"");
        let value = if quoted {
            let (value, rest) = self.rest.split_once('"').ok_or(Denial::InvalidQuery)?;
            self.rest = rest;
            value
        } else {
            self.bare()?
        };
        // No escapes, hidden LIKE wildcards or empty phrases. Only a bare
        // alphanumeric prefix may have a single terminal star.
        if value.contains(['\\', '?', '%', '_']) {
            return Err(Denial::WildcardLimit);
        }
        if value.contains('*') {
            let prefix = value.strip_suffix('*').ok_or(Denial::WildcardLimit)?;
            if quoted
                || field.eq_ignore_ascii_case("date")
                || !prefix.chars().all(char::is_alphanumeric)
                || prefix.chars().count() < MIN_PREFIX_CHARS
                || self.prefixes.len() >= self.policy.max_prefixes
            {
                return Err(Denial::WildcardLimit);
            }
            self.prefixes
                .try_reserve(1)
                .map_err(|_| Denial::AllocationFailed)?;
            self.prefixes.push(prefix);
        } else if !value.chars().any(char::is_alphanumeric) {
            return Err(Denial::InvalidQuery);
        }
        Ok(())
    }

    fn bare(&mut self) -> Result<&'a str, Denial> {
        let value = self.word();
        self.consume(value);
        // kql::Parser reads the leading ASCII letters as a possible operator.
        // Its bare lexer also splits an OR suffix before a space and exact
        // uppercase operators at EOF. Require quotes in those ambiguous cases.
        let head = value
            .split(|c: char| !c.is_ascii_alphabetic())
            .next()
            .unwrap_or_default();
        let operators = ["AND", "OR", "NOT"];
        if operators.iter().any(|op| head.eq_ignore_ascii_case(op))
            || (self.rest.is_empty() && operators.iter().any(|op| value.ends_with(op)))
            || (self.rest.starts_with(' ')
                && value
                    .strip_suffix(['r', 'R'])
                    .is_some_and(|stem| stem.ends_with(['o', 'O'])))
        {
            return Err(Denial::InvalidQuery);
        }
        Ok(value)
    }
}

// Validate the original single line, including quoted text and both edges.
fn forbidden_char(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061c}'
                | '\u{06dd}'
                | '\u{070f}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08e2}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}'
                | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: Location = Location {
        tenant_id: 7,
        mailbox_id: 9_007_199_254_740_993,
    };
    const SECOND: Location = Location {
        tenant_id: 7,
        mailbox_id: i64::MAX,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            case_id: 987654,
            actor_id: ActorId::new(3).unwrap(),
            generation: Generation(1),
        }
    }

    fn guard() -> QueryCostGuard {
        QueryCostGuard::new(binding(), Policy::MAX).unwrap()
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            legal_hold: false,
            locked: false,
            state: State::Active,
            policy: Some(Policy::MAX),
            granted_mailboxes: Some(&[FIRST, SECOND]),
        }
    }

    fn request(query: &str) -> Request<'_> {
        Request {
            binding: binding(),
            query,
            mailbox_ids: &[FIRST.mailbox_id],
        }
    }

    fn no_lookup(_: &str, _: usize) -> Option<usize> {
        panic!("unexpected expansion lookup")
    }

    fn check(
        guard: &mut QueryCostGuard,
        live: Live<'_>,
        req: Request<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        guard.check_with(live, req, now, no_lookup, |_| Ok(()))
    }

    #[test]
    fn security_grants_match_the_canonical_catalog() {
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
    fn enforces_one_security_class_and_exact_global_grants() {
        let security = BTreeSet::from(["security".to_owned()]);
        let grants = BTreeSet::from([WRITE.to_owned(), "users.read".to_owned()]);
        let denied = Err(Denial::Forbidden);
        for classes in [
            None,
            Some(&BTreeSet::new()),
            Some(&BTreeSet::from(["security.extra".into()])),
            Some(&BTreeSet::from(["security".into(), "audit".into()])),
        ] {
            assert_eq!(
                require_writer(7, None, 1, true, classes, &grants, |_| true),
                denied
            );
        }
        for extra in [
            "users.impersonate",
            "audit.export",
            "compliance.write.more",
            "users.create",
            "*",
        ] {
            let invalid = BTreeSet::from([WRITE.to_owned(), extra.to_owned()]);
            assert_eq!(
                require_writer(7, None, 1, true, Some(&security), &invalid, |_| true),
                denied
            );
        }
        assert_eq!(
            require_writer(
                7,
                None,
                1,
                true,
                Some(&security),
                &BTreeSet::from(["compliance.read".into()]),
                |_| true
            ),
            denied
        );
        for (scope, roles, unconfined, global) in [
            (Some(8), 1, true, true),
            (Some(7), 1, true, true),
            (None, 0, true, true),
            (None, 1, false, true),
            (None, 2, true, false),
        ] {
            assert_eq!(
                require_writer(
                    7,
                    scope,
                    roles,
                    unconfined,
                    Some(&security),
                    &grants,
                    |_| global
                ),
                denied
            );
        }
        assert_eq!(
            require_writer(7, None, 2, true, Some(&security), &grants, |wanted| wanted
                == ["compliance.write"]),
            Ok(())
        );
    }

    #[test]
    fn binds_direct_actor_generation_and_sealed_domain() {
        let b = binding();
        let user = (b.actor_id, b.generation);
        let other = (ActorId::new(4).unwrap(), b.generation);
        let stale = (user.0, Generation(2));
        assert_eq!(
            require_direct_user(b, Some(7), user, user, false, None, None),
            Ok(())
        );
        for (domain, actor, admin, guest, impersonator, agent) in [
            (None, user, user, false, None, None),
            (Some(8), user, user, false, None, None),
            (Some(7), other, other, false, None, None),
            (Some(7), stale, stale, false, None, None),
            (Some(7), user, other, false, None, None),
            (Some(7), user, stale, false, None, None),
            (Some(7), user, user, true, None, None),
            (Some(7), user, user, false, Some(other.0), None),
            (Some(7), user, user, false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(b, domain, actor, admin, guest, impersonator, agent),
                Err(Denial::Forbidden)
            );
        }
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding { case_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                QueryCostGuard::new(invalid, Policy::MAX).err(),
                Some(Denial::BindingMismatch)
            );
        }
    }

    #[test]
    fn binding_precedes_existing_fences_and_foreign_evidence_is_ignored() {
        let b = binding();
        for other in [
            Binding { tenant_id: 8, ..b },
            Binding { case_id: 42, ..b },
            Binding {
                actor_id: ActorId::new(4).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(2),
                ..b
            },
        ] {
            let mut g = guard();
            let foreign = Live {
                binding: other,
                legal_hold: true,
                ..live()
            };
            assert_eq!(g.observe(foreign), Err(Denial::BindingMismatch));
            assert!(check(&mut g, live(), request("ok"), 0).is_ok());
            let locked = Live {
                locked: true,
                ..live()
            };
            let wrong = Request {
                binding: other,
                ..request("ok")
            };
            assert_eq!(
                check(&mut g, locked, wrong, -1),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(
                check(&mut g, foreign, request("ok"), -1),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(
                check(&mut g, live(), wrong, -1),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(
                check(&mut g, live(), request("ok"), -1),
                Err(Denial::Locked)
            );
        }
    }

    #[test]
    fn terminal_evidence_is_clockless_sticky_and_can_strengthen() {
        let mut g = guard();
        let revoked = Live {
            state: State::Revoked,
            policy: None,
            granted_mailboxes: None,
            ..live()
        };
        let locked = Live {
            locked: true,
            ..revoked
        };
        let held = Live {
            legal_hold: true,
            ..locked
        };
        for (evidence, reason) in [
            (revoked, Denial::Revoked),
            (locked, Denial::Locked),
            (held, Denial::LegalHold),
        ] {
            for snapshot in [
                evidence,
                Live {
                    state: State::Quarantined,
                    ..live()
                },
            ] {
                assert_eq!(
                    g.check_with(snapshot, request("abc*"), i64::MAX, no_lookup, |_| panic!(
                        "unexpected authorization"
                    )),
                    Err(reason)
                );
            }
            let mut fresh = guard();
            assert_eq!(fresh.observe(evidence), Err(reason));
            assert_eq!(check(&mut fresh, live(), request("ok"), 0), Err(reason));
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn invalid_clocks_denials_and_quarantine_do_not_advance_time() {
        let mut g = guard();
        assert!(check(&mut g, live(), request("ok"), 10).is_ok());
        for now in [-1, 9, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check_with(live(), request("abc*"), now, no_lookup, |_| panic!(
                    "unexpected authorization"
                )),
                Err(Denial::InvalidTime)
            );
        }
        let quarantine = Live {
            state: State::Quarantined,
            ..live()
        };
        assert_eq!(
            check(&mut g, quarantine, request("abc*"), 20),
            Err(Denial::Quarantined)
        );
        assert_eq!(
            g.check_with(live(), request("abc*"), 20, no_lookup, |_| Err(
                Denial::Forbidden
            )),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            check(
                &mut g,
                Live {
                    policy: None,
                    ..live()
                },
                request("abc*"),
                20
            ),
            Err(Denial::InvalidPolicy)
        );
        assert!(check(&mut g, live(), request("ok"), 10).is_ok());
    }

    #[test]
    fn no_zero_clamping_or_live_policy_widening() {
        let max = Policy::MAX;
        let fields: [fn(&mut Policy, usize); 6] = [
            |p, n| p.max_query_bytes = n,
            |p, n| p.max_depth = n,
            |p, n| p.max_clauses = n,
            |p, n| p.max_prefixes = n,
            |p, n| p.max_expansions = n,
            |p, n| p.max_mailboxes = n,
        ];
        for set in fields {
            for invalid in [0, usize::MAX] {
                let mut policy = max;
                set(&mut policy, invalid);
                assert_eq!(
                    QueryCostGuard::new(binding(), policy).err(),
                    Some(Denial::InvalidPolicy)
                );
            }
            let mut ceiling = max;
            set(&mut ceiling, 1);
            let mut g = QueryCostGuard::new(binding(), ceiling).unwrap();
            assert_eq!(
                check(&mut g, live(), request("x"), MAX_UNIX_SECONDS),
                Err(Denial::InvalidPolicy)
            );
            let valid = Live {
                policy: Some(ceiling),
                ..live()
            };
            assert!(check(&mut g, valid, request("x"), 0).is_ok());
        }
    }

    #[test]
    fn fanout_requires_a_distinct_positive_tenant_subset() {
        let mut g = guard();
        let req = request("abc*");
        for rows in [
            None,
            Some(&[][..]),
            Some(&[SECOND]),
            Some(&[FIRST, FIRST]),
            Some(&[
                FIRST,
                Location {
                    tenant_id: 8,
                    ..SECOND
                },
            ]),
            Some(&[
                FIRST,
                Location {
                    mailbox_id: 0,
                    ..SECOND
                },
            ]),
        ] {
            let snapshot = Live {
                granted_mailboxes: rows,
                ..live()
            };
            assert_eq!(check(&mut g, snapshot, req, 1), Err(Denial::Forbidden));
        }
        for ids in [
            &[0][..],
            &[-1],
            &[42],
            &[FIRST.mailbox_id, FIRST.mailbox_id],
        ] {
            assert_eq!(
                check(
                    &mut g,
                    live(),
                    Request {
                        mailbox_ids: ids,
                        ..req
                    },
                    1
                ),
                Err(Denial::Forbidden)
            );
        }
        let ids = [SECOND.mailbox_id, FIRST.mailbox_id];
        let one = Live {
            policy: Some(Policy {
                max_mailboxes: 1,
                ..Policy::MAX
            }),
            ..live()
        };
        for mailbox_ids in [&[][..], &ids, &[1; MAX_MAILBOXES + 1]] {
            assert_eq!(
                check(&mut g, one, Request { mailbox_ids, ..req }, 1),
                Err(Denial::MailboxLimit)
            );
        }
        assert!(check(&mut g, one, request("x"), 0).is_ok());
        let exact = Request {
            mailbox_ids: &ids,
            ..request("x")
        };
        assert_eq!(check(&mut g, live(), exact, 0).unwrap().mailboxes, 2);
    }

    #[test]
    fn accepts_full_distinct_fanout_and_rejects_one_more_without_truncating() {
        let ids: Vec<_> = (1_i64..).take(MAX_MAILBOXES + 1).collect();
        let rows: Vec<_> = ids
            .iter()
            .map(|&mailbox_id| Location {
                tenant_id: 7,
                mailbox_id,
            })
            .collect();
        let full = Request {
            mailbox_ids: &ids[..MAX_MAILBOXES],
            ..request("x")
        };
        let snapshot = Live {
            granted_mailboxes: Some(&rows[..MAX_MAILBOXES]),
            ..live()
        };
        assert_eq!(
            check(&mut guard(), snapshot, full, 0).unwrap().mailboxes,
            MAX_MAILBOXES
        );
        let excess = Live {
            granted_mailboxes: Some(&rows),
            ..live()
        };
        assert_eq!(check(&mut guard(), excess, full, 0), Err(Denial::Forbidden));
        let overflow = Request {
            mailbox_ids: &ids,
            ..full
        };
        assert_eq!(
            check(&mut guard(), excess, overflow, 0),
            Err(Denial::MailboxLimit)
        );
    }

    #[test]
    fn charges_raw_bytes_implicit_clauses_and_deepest_operator_path() {
        let query = r#"subject:"(alpha OR beta)" AND (gamma NOT delta)"#;
        let policy = Policy {
            max_depth: 3,
            max_clauses: 3,
            ..Policy::MAX
        };
        let run = |q: &str, policy| {
            check(
                &mut guard(),
                Live {
                    policy: Some(policy),
                    ..live()
                },
                request(q),
                0,
            )
        };
        assert!(crate::kql::parse(query).is_ok());
        let cost = run(query, policy).unwrap();
        assert_eq!((cost.depth, cost.clauses), (3, 3));
        assert_eq!(
            run(
                query,
                Policy {
                    max_depth: 2,
                    ..policy
                }
            ),
            Err(Denial::DepthLimit)
        );
        assert_eq!(
            run(
                query,
                Policy {
                    max_clauses: 2,
                    ..policy
                }
            ),
            Err(Denial::ClauseLimit)
        );
        let flat = ["x"; MAX_TERMS].join(" or ");
        assert_eq!(run(&flat, Policy::MAX).unwrap().depth, 1);
        assert_eq!(
            run(&format!("{flat} OR x"), Policy::MAX),
            Err(Denial::ClauseLimit)
        );
        let bytes = Policy {
            max_query_bytes: 4,
            ..policy
        };
        assert_eq!(run("猫 ", bytes).unwrap().query_bytes, 4);
        assert_eq!(run(" 猫 ", bytes), Err(Denial::ByteLimit));
        let group = format!("{}x{}", "(".repeat(MAX_DEPTH), ")".repeat(MAX_DEPTH));
        assert!(run(&group, Policy::MAX).is_ok());
        assert_eq!(
            run(&format!("({group})"), Policy::MAX),
            Err(Denial::DepthLimit)
        );
        assert_eq!(
            run(&"(".repeat(MAX_QUERY_BYTES), Policy::MAX),
            Err(Denial::DepthLimit)
        );
    }

    #[test]
    fn ambiguous_operator_boundaries_require_quotes() {
        for input in [
            "color AND blue",
            "subject:color blue",
            "BRAND",
            "abcNOT",
            "x OR2",
        ] {
            assert_eq!(
                check(&mut guard(), live(), request(input), 0),
                Err(Denial::InvalidQuery)
            );
        }
        for input in [
            r#""color" AND blue"#,
            r#"subject:"color" blue"#,
            r#""BRAND""#,
            r#"x "OR2""#,
        ] {
            let admitted = check(&mut guard(), live(), request(input), 0).unwrap();
            assert_eq!(
                admitted.clauses,
                crate::kql::parse(input).unwrap().values.len()
            );
        }
    }

    #[test]
    fn malformed_kql_and_broad_wildcards_fail_before_expansion() {
        for query in [
            "",
            " ",
            "()",
            "x)",
            "(x",
            "AND x",
            "x AND",
            "x OR OR y",
            "x NOT",
            "x AND y OR z",
            "unknown:value",
            "subject:",
            "body:\"\"",
            "\"unfinished",
            "*",
            "?value",
            "ab*",
            "猫猫*",
            "a*b",
            "abc**",
            "abc?",
            "a-b*",
            "mailbox:%",
            "from:_",
            "subject: *abc",
            "body:\"abc*\"",
            "abc\\*",
            "abc* NOT (abc* OR abc* OR abc* OR abc*)",
            "abc* OR",
        ] {
            assert!(check(&mut guard(), live(), request(query), 0).is_err());
        }
    }

    #[test]
    fn rejects_controls_fillers_and_invisibles_even_inside_phrases() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{ad}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{180e}',
                '\u{200b}', '\u{202e}', '\u{2067}', '\u{2800}', '\u{3000}', '\u{3164}', '\u{ffa0}',
                '\u{feff}',
            ])
        {
            for query in [format!("{c}abc"), format!("\"a{c}b\""), format!("abc{c}")] {
                assert_eq!(
                    check(&mut guard(), live(), request(&query), 0),
                    Err(Denial::InvalidQuery)
                );
            }
        }
    }

    #[test]
    fn prefix_minimum_is_in_characters_and_live_count_is_inclusive() {
        let snapshot = Live {
            policy: Some(Policy {
                max_prefixes: 1,
                ..Policy::MAX
            }),
            ..live()
        };
        let mut g = guard();
        assert_eq!(
            check(&mut g, snapshot, request("abc* AND NOT xyz*"), 0),
            Err(Denial::WildcardLimit)
        );
        let cost = g
            .check_with(
                snapshot,
                request("猫猫猫*"),
                0,
                |prefix, limit| {
                    assert_eq!(prefix, "猫猫猫");
                    assert_eq!(limit, Policy::MAX.max_expansions + 1);
                    Some(Policy::MAX.max_expansions)
                },
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(cost.expansions, Policy::MAX.max_expansions);
    }

    #[test]
    fn expansion_is_complete_cumulative_checked_and_redacted() {
        let mut g = guard();
        let snapshot = Live {
            policy: Some(Policy {
                max_expansions: 3,
                max_prefixes: 2,
                ..Policy::MAX
            }),
            ..live()
        };
        let req = request("subject:private* OR NOT private*");
        for count in [None, Some(2), Some(usize::MAX)] {
            let mut first = true;
            let result = g.check_with(
                snapshot,
                req,
                5,
                |_, _| {
                    if std::mem::take(&mut first) {
                        Some(2)
                    } else {
                        count
                    }
                },
                |_| Ok(()),
            );
            assert_eq!(result, Err(Denial::ExpansionLimit));
            assert_eq!(format!("{result:?}"), "Err(ExpansionLimit)");
        }
        let mut limits = Vec::new();
        let cost = g
            .check_with(
                snapshot,
                req,
                0,
                |prefix, limit| {
                    assert_eq!(prefix, "private");
                    limits.push(limit);
                    Some(if limit == 4 { 2 } else { 1 })
                },
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(limits, [4, 2]);
        assert_eq!((cost.prefixes, cost.expansions), (2, 3));
        let debug = format!("{cost:?}");
        for secret in [
            "private",
            &binding().case_id.to_string(),
            &FIRST.mailbox_id.to_string(),
        ] {
            assert!(!debug.contains(secret));
        }
    }
}
