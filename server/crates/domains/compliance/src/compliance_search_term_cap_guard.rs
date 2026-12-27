//! Tenant-scoped admission for a case search. Serialize one guard per binding,
//! retain it across denials and restore durable fences before serving requests.
//! The caller verifies case membership and scope, enforces tenant predicates
//! outside the tree and commits the audit and operation uniqueness with the job.
//! This in-memory preflight grants no result access. It remembers up to 1,024
//! accepted operation digests per binding for five minutes.
//!
//! Execute the same borrowed AST against the same index snapshot. Bind single
//! words as data. Never reparse them as KQL, regex or proximity expressions.
#![forbid(unsafe_code)]

pub use crate::discovery_scope_cap::Expr;
use crate::discovery_scope_cap::{
    MAX_DEPTH, MAX_PREFIXES, MAX_QUERY_BYTES, MAX_TERMS, MIN_PREFIX_CHARS,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const REPLAY_SECONDS: i64 = 300;
const MAX_REPLAYS: usize = 1024;
const EXPANSION_COST: usize = 64;
const WRITE: &str = "compliance.write";

// Exact security column of admin-identity's private roles::PERM_CLASSES.
// The parity test covers shared permissions and catalog changes.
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub case_id: i64,
    /// Must match both sealed principals and the live binding.
    pub generation: Generation,
}

pub const EXACT: u8 = 1;
pub const PREFIX: u8 = 2;

/// Inclusive limits. Depth counts edges from the root. Each node and each
/// UTF-8 byte (including '*') costs one unit, each index expansion costs 64.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    /// Nonempty subset of EXACT | PREFIX.
    pub allowed_terms: u8,
    pub max_depth: usize,
    pub max_terms: usize,
    pub max_query_bytes: usize,
    pub max_prefixes: usize,
    pub max_expansions: usize,
    pub max_cost: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        allowed_terms: EXACT | PREFIX,
        max_depth: MAX_DEPTH,
        max_terms: MAX_TERMS,
        max_query_bytes: MAX_QUERY_BYTES,
        max_prefixes: MAX_PREFIXES,
        max_expansions: MAX_TERMS,
        max_cost: 8192,
    };

    fn validate(self) -> Result<Self, Denial> {
        // Prefix-only policies must leave room for a word, '*' and its node.
        let min_bytes = if self.allowed_terms & EXACT == 0 {
            MIN_PREFIX_CHARS + 1
        } else {
            1
        };
        if self.allowed_terms == 0
            || self.allowed_terms & !Self::MAX.allowed_terms != 0
            || !(1..=MAX_DEPTH).contains(&self.max_depth)
            || !(1..=MAX_TERMS).contains(&self.max_terms)
            || !(min_bytes..=MAX_QUERY_BYTES).contains(&self.max_query_bytes)
            || !(1..=MAX_PREFIXES).contains(&self.max_prefixes)
            || !(1..=MAX_TERMS).contains(&self.max_expansions)
            || !(min_bytes + 1..=Self::MAX.max_cost).contains(&self.max_cost)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            allowed_terms: self.allowed_terms & live.allowed_terms,
            max_depth: self.max_depth.min(live.max_depth),
            max_terms: self.max_terms.min(live.max_terms),
            max_query_bytes: self.max_query_bytes.min(live.max_query_bytes),
            max_prefixes: self.max_prefixes.min(live.max_prefixes),
            max_expansions: self.max_expansions.min(live.max_expansions),
            max_cost: self.max_cost.min(live.max_cost),
        }
        .validate()
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Compromised,
    Revoked,
    Disabled,
}

/// Server evidence under the case lock. Forward positive fences even if
/// other facts are unavailable. Missing protection evidence fails closed.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: State,
    pub policy: Option<Policy>,
    /// Trusted digest of a unique server-issued operation, stable on retry.
    pub operation_digest: Digest,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub query: Expr<'a>,
}

#[must_use]
#[derive(Debug, Default, Eq, PartialEq)]
pub struct Admission {
    pub depth: usize,
    pub terms: usize,
    pub query_bytes: usize,
    pub prefixes: usize,
    pub expansions: usize,
    pub cost: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    InvalidOperation,
    Replay,
    ReplayCapacity,
    InvalidQuery,
    DepthLimit,
    TermLimit,
    ByteLimit,
    WildcardLimit,
    ExpansionLimit,
    CostLimit,
    AllocationFailed,
}

struct Authority<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
    global_any: bool,
}

impl Authority<'_> {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        // A separate unrestricted role could otherwise widen an OU grant.
        if !self.direct
            || self.user != self.admin
            || self.user.1 != binding.generation
            || self.domain != Some(tenant)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global_any
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct ReplayEntry {
    key: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct ComplianceSearchTermCapGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    replays: Vec<ReplayEntry>,
}

impl ComplianceSearchTermCapGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.case_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: ceiling.validate()?,
            last_now: 0,
            replays: Vec::new(),
        })
    }

    /// Observe terminal evidence independently of clock, policy and session.
    /// Only a stronger matching fence can supersede an existing one.
    pub fn observe(&mut self, live: &Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold == Some(true), Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == State::Compromised, Denial::Compromised),
            (live.state == State::Revoked, Denial::Revoked),
            (live.state == State::Disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Supply fresh sealed principals and UTC Unix seconds. Count expansions
    /// over all authorized targets, stopping at the supplied lookahead limit.
    /// Return None on incomplete evidence. Never log the borrowed prefix.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live,
        request: Request<'_>,
        now: i64,
        count_expansions: impl FnMut(&str, usize) -> Option<usize>,
    ) -> Result<Admission, Denial> {
        self.check_with(live, request, now, count_expansions, |binding| {
            Authority {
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
                global_any: admin.global_any(SECURITY_PERMISSIONS),
            }
            .require_direct_user(binding)
        })
    }

    fn check_with(
        &mut self,
        live: &Live,
        request: Request<'_>,
        now: i64,
        count_expansions: impl FnMut(&str, usize) -> Option<usize>,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<Admission, Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        authorize(self.binding)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        if live.state != State::Active
            || live.legal_hold != Some(false)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }

        let policy = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        let expires_at = now
            .checked_add(REPLAY_SECONDS)
            .filter(|&end| end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        let key = CtOutput::<Sha256>::new(live.operation_digest.0.into());
        if key == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidOperation);
        }

        // Keep a verified tightening even if this query exceeds the new caps.
        self.held_floor = policy;
        self.last_now = now;
        self.replays.retain(|entry| entry.expires_at > now);
        if self.replays.iter().any(|entry| entry.key == key) {
            return Err(Denial::Replay);
        }
        if self.replays.len() >= MAX_REPLAYS {
            return Err(Denial::ReplayCapacity);
        }
        self.replays
            .try_reserve(1)
            .map_err(|_| Denial::AllocationFailed)?;
        let admission = Budget::measure(request.query, policy, count_expansions)?;
        self.replays.push(ReplayEntry { key, expires_at });
        Ok(admission)
    }
}

// Validate the complete tree before consulting the index. Only borrowed
// prefixes survive the walk, bounded by MAX_PREFIXES even for shared trees.
struct Budget<'a> {
    policy: Policy,
    totals: Admission,
    prefixes: Vec<&'a str>,
}

impl<'a> Budget<'a> {
    fn measure(
        query: Expr<'a>,
        policy: Policy,
        mut count_expansions: impl FnMut(&str, usize) -> Option<usize>,
    ) -> Result<Admission, Denial> {
        let mut budget = Self {
            policy,
            totals: Admission::default(),
            prefixes: Vec::new(),
        };
        budget.visit(query, 0)?;
        let mut totals = budget.totals;
        totals.prefixes = budget.prefixes.len();
        for prefix in budget.prefixes {
            let remaining = policy
                .max_expansions
                .checked_sub(totals.expansions)
                .ok_or(Denial::ExpansionLimit)?;
            let affordable = policy
                .max_cost
                .checked_sub(totals.cost)
                .ok_or(Denial::CostLimit)?
                / EXPANSION_COST;
            let limit = remaining
                .min(affordable)
                .checked_add(1)
                .ok_or(Denial::ExpansionLimit)?;
            let count = count_expansions(prefix, limit).ok_or(Denial::ExpansionLimit)?;
            totals.expansions = charge(
                totals.expansions,
                count,
                policy.max_expansions,
                Denial::ExpansionLimit,
            )?;
            let cost = count.checked_mul(EXPANSION_COST).ok_or(Denial::CostLimit)?;
            totals.cost = charge(totals.cost, cost, policy.max_cost, Denial::CostLimit)?;
        }
        Ok(totals)
    }

    // Depth is per path. Count every occurrence, including under NOT and
    // in repeated subtrees. Check depth before recursing (hard limit eight).
    fn visit(&mut self, node: Expr<'a>, depth: usize) -> Result<(), Denial> {
        self.totals.depth = self.totals.depth.max(depth);
        self.totals.cost = charge(self.totals.cost, 1, self.policy.max_cost, Denial::CostLimit)?;
        let next = charge(depth, 1, self.policy.max_depth, Denial::DepthLimit);
        match node {
            Expr::Term(text) => self.term(text),
            Expr::Not(child) => self.visit(*child, next?),
            Expr::And(children) | Expr::Or(children) => {
                let next = next?;
                if children.len() < 2 {
                    return Err(Denial::InvalidQuery);
                }
                // Every well-formed child consumes at least one term.
                charge(
                    self.totals.terms,
                    children.len(),
                    self.policy.max_terms,
                    Denial::TermLimit,
                )?;
                for child in children {
                    self.visit(*child, next)?;
                }
                Ok(())
            }
        }
    }

    fn term(&mut self, text: &'a str) -> Result<(), Denial> {
        self.totals.terms = charge(
            self.totals.terms,
            1,
            self.policy.max_terms,
            Denial::TermLimit,
        )?;
        self.totals.query_bytes = charge(
            self.totals.query_bytes,
            text.len(),
            self.policy.max_query_bytes,
            Denial::ByteLimit,
        )?;
        self.totals.cost = charge(
            self.totals.cost,
            text.len(),
            self.policy.max_cost,
            Denial::CostLimit,
        )?;

        let prefix = text.strip_suffix('*');
        let word = prefix.unwrap_or(text);
        if word.contains(['*', '?', '%', '_']) || word.is_empty() && prefix.is_some() {
            return Err(Denial::WildcardLimit);
        }
        // Alphanumeric excludes whitespace, controls, bidi formatting and
        // operator punctuation. Some invisible scalars are themselves letters.
        if word.is_empty() || !word.chars().all(visible_alphanumeric) {
            return Err(Denial::InvalidQuery);
        }
        if let Some(prefix) = prefix {
            if self.policy.allowed_terms & PREFIX == 0
                || prefix.chars().count() < MIN_PREFIX_CHARS
                || self.prefixes.len() >= self.policy.max_prefixes
            {
                return Err(Denial::WildcardLimit);
            }
            self.prefixes
                .try_reserve(1)
                .map_err(|_| Denial::AllocationFailed)?;
            self.prefixes.push(prefix);
        } else if self.policy.allowed_terms & EXACT == 0 {
            return Err(Denial::InvalidQuery);
        }
        Ok(())
    }
}

fn visible_alphanumeric(c: char) -> bool {
    c.is_alphanumeric()
        && !matches!(c,
            '\u{034f}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{ffa0}' | '\u{e0100}'..='\u{e01ef}')
}

fn charge(current: usize, amount: usize, cap: usize, denial: Denial) -> Result<usize, Denial> {
    current
        .checked_add(amount)
        .filter(|&n| n <= cap)
        .ok_or(denial)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Expr::*;

    const KEY: Binding = Binding {
        tenant_id: 7,
        case_id: 987654,
        generation: Generation(17),
    };
    const LIVE: Live = Live {
        binding: KEY,
        legal_hold: Some(false),
        immutable: Some(false),
        locked: Some(false),
        state: State::Active,
        policy: Some(Policy::MAX),
        operation_digest: Digest([1; 32]),
    };
    const REQUEST: Request<'static> = Request {
        binding: KEY,
        query: Term("privateword"),
    };

    fn guard() -> ComplianceSearchTermCapGuard {
        ComplianceSearchTermCapGuard::new(KEY, Policy::MAX).unwrap()
    }

    fn allow(binding: Binding) -> Result<(), Denial> {
        assert!(binding == KEY);
        Ok(())
    }

    fn no_lookup(_: &str, _: usize) -> Option<usize> {
        panic!("unexpected index access")
    }

    fn check(
        guard: &mut ComplianceSearchTermCapGuard,
        live: &Live,
        query: Expr<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        guard.check_with(
            live,
            Request {
                binding: KEY,
                query,
            },
            now,
            no_lookup,
            allow,
        )
    }

    #[test]
    fn catalog_matches_every_security_permission() {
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
        assert_eq!(security.len(), SECURITY_PERMISSIONS.len());
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn requires_one_direct_tenant_writer_and_exact_security_class() {
        let actor = ActorId::new(456789).unwrap();
        let session = (actor, KEY.generation);
        let grants = SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        let security = BTreeSet::from(["security".to_owned()]);
        let writer = Authority {
            user: session,
            admin: session,
            domain: Some(KEY.tenant_id),
            direct: true,
            admin_scope: Some(KEY.tenant_id),
            roles: 1,
            unconfined: true,
            classes: Some(&security),
            permissions: &grants,
            global_any: false,
        };
        assert_eq!(writer.require_direct_user(KEY), Ok(()));
        let minimal = BTreeSet::from([WRITE.to_owned()]);
        assert_eq!(
            Authority {
                permissions: &minimal,
                ..writer
            }
            .require_direct_user(KEY),
            Ok(())
        );
        for bad in [
            Authority {
                direct: false,
                ..writer
            },
            Authority {
                user: (ActorId::new(8).unwrap(), KEY.generation),
                ..writer
            },
            Authority {
                admin: (actor, Generation(18)),
                ..writer
            },
            Authority {
                user: (actor, Generation(0)),
                admin: (actor, Generation(0)),
                ..writer
            },
            Authority {
                domain: None,
                ..writer
            },
            Authority {
                domain: Some(8),
                ..writer
            },
            Authority {
                admin_scope: None,
                ..writer
            },
            Authority {
                admin_scope: Some(8),
                ..writer
            },
            Authority { roles: 0, ..writer },
            Authority { roles: 2, ..writer },
            Authority {
                global_any: true,
                ..writer
            },
            Authority {
                unconfined: false,
                ..writer
            },
            Authority {
                classes: None,
                ..writer
            },
            Authority {
                classes: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..writer
            },
            Authority {
                classes: Some(&BTreeSet::from(["security.extra".into()])),
                ..writer
            },
            Authority {
                permissions: &BTreeSet::from(["compliance.read".into()]),
                ..writer
            },
        ] {
            assert_eq!(bad.require_direct_user(KEY), Err(Forbidden));
        }
        for other in [
            "users.impersonate",
            "audit.export",
            "compliance.write.extra",
            "",
        ] {
            let bad = BTreeSet::from([WRITE.to_owned(), other.to_owned()]);
            assert_eq!(
                Authority {
                    permissions: &bad,
                    ..writer
                }
                .require_direct_user(KEY),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn foreign_request_or_evidence_neither_reads_nor_sets_a_latch() {
        for bad in [
            Binding {
                tenant_id: 0,
                ..KEY
            },
            Binding { case_id: -1, ..KEY },
            Binding {
                generation: Generation(0),
                ..KEY
            },
        ] {
            assert!(matches!(
                ComplianceSearchTermCapGuard::new(bad, Policy::MAX),
                Err(BindingMismatch)
            ));
        }
        for foreign in [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding { case_id: 9, ..KEY },
            Binding {
                generation: Generation(18),
                ..KEY
            },
        ] {
            let mut g = guard();
            let hold = Live {
                legal_hold: Some(true),
                ..LIVE
            };
            let request = Request {
                binding: foreign,
                ..REQUEST
            };
            let wrong = Live {
                binding: foreign,
                ..hold
            };
            let quarantine = Live {
                state: State::Quarantined,
                ..LIVE
            };
            for live in [hold, quarantine] {
                assert_eq!(
                    g.check_with(&live, request, -1, no_lookup, allow),
                    Err(BindingMismatch)
                );
            }
            assert_eq!(g.observe(&wrong), Err(BindingMismatch));
            assert_eq!(g.observe(&LIVE), Ok(()));
            assert_eq!(
                g.observe(&Live {
                    state: State::Revoked,
                    ..LIVE
                }),
                Err(Revoked)
            );
            assert_eq!(
                g.check_with(&hold, request, 0, no_lookup, allow),
                Err(BindingMismatch)
            );
            assert_eq!(
                g.check_with(&wrong, REQUEST, 0, no_lookup, allow),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(&LIVE), Err(Revoked));
        }
    }

    #[test]
    fn clockless_observation_only_strengthens_and_precedes_authorization() {
        let mut g = guard();
        let mut live = Live {
            legal_hold: None,
            policy: None,
            ..LIVE
        };
        for (state, reason) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Compromised, Compromised),
            (State::Compromised, Locked),
            (State::Compromised, Immutable),
            (State::Compromised, LegalHold),
        ] {
            live.state = state;
            live.locked = Some(matches!(reason, Locked | Immutable | LegalHold));
            live.immutable = Some(matches!(reason, Immutable | LegalHold));
            live.legal_hold = (reason == LegalHold).then_some(true);
            assert_eq!(guard().observe(&live), Err(reason));
            assert_eq!(
                g.check_with(&live, REQUEST, i64::MAX, no_lookup, |_| Err(Forbidden)),
                Err(reason)
            );
            assert_eq!(g.observe(&LIVE), Err(reason));
        }
        assert_eq!(
            g.observe(&Live {
                state: State::Revoked,
                ..LIVE
            }),
            Err(LegalHold)
        );
    }

    #[test]
    fn authority_precedes_transient_state_clock_policy_and_query() {
        let mut g = guard();
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        let invalid = Request {
            query: Term("*"),
            ..REQUEST
        };
        for live in [
            quarantine,
            Live {
                policy: None,
                ..LIVE
            },
            Live {
                locked: None,
                ..LIVE
            },
            LIVE,
        ] {
            for now in [0, -1, i64::MAX] {
                assert_eq!(
                    g.check_with(&live, invalid, now, no_lookup, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(check(&mut g, &quarantine, Term("a"), 0), Err(Quarantined));
        assert_eq!(
            check(
                &mut g,
                &Live {
                    immutable: None,
                    ..LIVE
                },
                Term("a"),
                0
            ),
            Err(Unavailable)
        );
        assert!(check(&mut g, &LIVE, Term("a"), 0).is_ok());
    }

    #[test]
    fn disjoint_intersection_does_not_advance_any_state() {
        let mut g = guard();
        let exact = Policy {
            allowed_terms: EXACT,
            ..Policy::MAX
        };
        let prefix = Policy {
            allowed_terms: PREFIX,
            max_terms: 1,
            ..Policy::MAX
        };
        assert!(prefix.validate().is_ok());
        let first = Live {
            policy: Some(exact),
            ..LIVE
        };
        assert!(check(&mut g, &first, Term("one"), 1).is_ok());
        let second = Live {
            operation_digest: Digest([2; 32]),
            policy: Some(prefix),
            ..LIVE
        };
        assert_eq!(
            check(&mut g, &second, Term("two*"), REPLAY_SECONDS + 1),
            Err(InvalidPolicy)
        );
        assert!(g.held_floor == exact);
        assert_eq!((g.last_now, g.replays.len()), (1, 1));
        assert_eq!(check(&mut g, &LIVE, Term("one"), 1), Err(Replay));
        let valid = Live {
            policy: Some(Policy::MAX),
            ..second
        };
        assert_eq!(check(&mut g, &valid, Term("two*"), 2), Err(WildcardLimit));
        assert!(check(&mut g, &valid, And(&[Term("a"), Term("b")]), 2).is_ok());
    }

    #[test]
    fn invalid_time_policy_and_digest_cannot_tighten_or_age_the_guard() {
        let mut g = guard();
        let tight = Policy {
            max_terms: 1,
            ..Policy::MAX
        };
        let live = Live {
            policy: Some(tight),
            ..LIVE
        };
        for now in [i64::MIN, -1, MAX_UNIX_SECONDS, i64::MAX] {
            assert_eq!(check(&mut g, &live, Term("a"), now), Err(InvalidTime));
        }
        for policy in [
            None,
            Some(Policy {
                max_depth: 0,
                ..tight
            }),
            Some(Policy {
                max_terms: usize::MAX,
                ..tight
            }),
            Some(Policy {
                max_query_bytes: MAX_QUERY_BYTES + 1,
                ..tight
            }),
            Some(Policy {
                max_cost: 0,
                ..tight
            }),
            Some(Policy {
                allowed_terms: 0,
                ..tight
            }),
            Some(Policy {
                allowed_terms: 4,
                ..tight
            }),
            Some(Policy {
                max_prefixes: MAX_PREFIXES + 1,
                ..tight
            }),
            Some(Policy {
                max_expansions: 0,
                ..tight
            }),
        ] {
            assert_eq!(
                check(&mut g, &Live { policy, ..LIVE }, Term("a"), 99),
                Err(InvalidPolicy)
            );
        }
        let bad = Live {
            operation_digest: Digest([0; 32]),
            ..live
        };
        assert_eq!(check(&mut g, &bad, Term("a"), 99), Err(InvalidOperation));
        assert!(g.held_floor == Policy::MAX);
        assert_eq!((g.last_now, g.replays.len()), (0, 0));
        assert!(check(&mut g, &LIVE, Or(&[Term("a"), Term("b")]), 0).is_ok());
    }

    #[test]
    fn tightening_survives_query_denial_and_cannot_be_relaxed() {
        let mut g = guard();
        let tight = Policy {
            max_terms: 1,
            max_depth: 1,
            max_query_bytes: 3,
            ..Policy::MAX
        };
        let live = Live {
            policy: Some(tight),
            ..LIVE
        };
        let pair = And(&[Term("a"), Term("b")]);
        assert_eq!(check(&mut g, &live, pair, 9), Err(TermLimit));
        assert_eq!(check(&mut g, &LIVE, Term("a"), 8), Err(InvalidTime));
        assert_eq!(check(&mut g, &LIVE, pair, 9), Err(TermLimit));
        assert_eq!(
            check(&mut g, &LIVE, Not(&Not(&Term("a"))), 9),
            Err(DepthLimit)
        );
        assert_eq!(check(&mut g, &LIVE, Term("four"), 9), Err(ByteLimit));
        assert!(check(&mut g, &LIVE, Not(&Term("abc")), 9).is_ok());
    }

    #[test]
    fn replay_is_per_operation_and_expired_slots_are_reclaimed_at_capacity() {
        let mut g = guard();
        let second = Live {
            operation_digest: Digest([2; 32]),
            ..LIVE
        };
        assert!(check(&mut g, &LIVE, Term("a"), 0).is_ok());
        assert_eq!(check(&mut g, &LIVE, Term("b"), 1), Err(Replay));
        assert!(check(&mut g, &second, Term("b"), 1).is_ok());
        for i in 2..MAX_REPLAYS {
            use sha2::Digest as _;
            let operation_digest = Digest(Sha256::digest(i.to_be_bytes()).into());
            assert!(check(
                &mut g,
                &Live {
                    operation_digest,
                    ..LIVE
                },
                Term("b"),
                1
            )
            .is_ok());
        }
        let fresh = Live {
            operation_digest: Digest([4; 32]),
            ..LIVE
        };
        assert_eq!(
            check(&mut g, &fresh, Term("c"), REPLAY_SECONDS - 1),
            Err(ReplayCapacity)
        );
        assert!(check(&mut g, &fresh, Term("c"), REPLAY_SECONDS).is_ok());
        assert_eq!(
            check(&mut g, &second, Term("b"), REPLAY_SECONDS),
            Err(Replay)
        );
        assert!(check(&mut g, &LIVE, Term("a"), REPLAY_SECONDS + 1).is_ok());
        assert_eq!(g.replays.len(), 2);
    }

    #[test]
    fn budgets_cover_negation_repeated_subtrees_and_utf8_bytes() {
        let child = Or(&[Term("abc"), Term("猫")]);
        let query = And(&[child, Not(&child)]);
        let policy = Policy {
            max_depth: 3,
            max_terms: 4,
            max_query_bytes: 12,
            max_cost: 20,
            ..Policy::MAX
        };
        assert_eq!(
            Budget::measure(query, policy, no_lookup),
            Ok(Admission {
                depth: 3,
                terms: 4,
                query_bytes: 12,
                cost: 20,
                prefixes: 0,
                expansions: 0,
            })
        );
        for (smaller, reason) in [
            (
                Policy {
                    max_depth: 2,
                    ..policy
                },
                DepthLimit,
            ),
            (
                Policy {
                    max_terms: 3,
                    ..policy
                },
                TermLimit,
            ),
            (
                Policy {
                    max_query_bytes: 11,
                    ..policy
                },
                ByteLimit,
            ),
            (
                Policy {
                    max_cost: 19,
                    ..policy
                },
                CostLimit,
            ),
        ] {
            assert_eq!(Budget::measure(query, smaller, no_lookup), Err(reason));
        }
        let full = [Term("a"); MAX_TERMS];
        assert!(Budget::measure(Or(&full), Policy::MAX, no_lookup).is_ok());
        let wide = [Term("a"); MAX_TERMS + 1];
        assert_eq!(
            Budget::measure(And(&wide), Policy::MAX, no_lookup),
            Err(TermLimit)
        );
        let deep = Not(&Not(&Not(&Not(&Not(&Not(&Not(&Not(&Term("x")))))))));
        assert_eq!(
            Budget::measure(deep, Policy::MAX, no_lookup).unwrap().depth,
            MAX_DEPTH
        );
        assert_eq!(
            Budget::measure(Not(&deep), Policy::MAX, no_lookup),
            Err(DepthLimit)
        );
        for malformed in [Or(&[]), And(&[Term("x")]), Term("")] {
            assert_eq!(
                Budget::measure(malformed, Policy::MAX, no_lookup),
                Err(InvalidQuery)
            );
        }
    }

    #[test]
    fn only_single_terminal_wildcards_on_long_enough_words() {
        for invalid in [
            "*",
            "*word",
            "?word",
            "a*b",
            "abc**",
            "abc?",
            "a%",
            "_word",
            "ab*",
            "猫猫*",
            "/.*/",
            "(a+)+",
            "regex:abc",
            "a NEAR b",
            "NEAR/0",
            "ONEAR/999",
            "abc~",
            "a b",
            "abc\\*",
            "-0.0",
        ] {
            let query = Or(&[Term("one*"), Term(invalid)]);
            assert!(Budget::measure(query, Policy::MAX, no_lookup).is_err());
        }
        let many = [Term("abc*"); MAX_PREFIXES + 1];
        assert_eq!(
            Budget::measure(And(&many), Policy::MAX, no_lookup),
            Err(WildcardLimit)
        );
        let policy = Policy {
            allowed_terms: PREFIX,
            ..Policy::MAX
        };
        assert_eq!(
            Budget::measure(Term("word"), policy, no_lookup),
            Err(InvalidQuery)
        );
        assert!(Budget::measure(Term("猫猫猫*"), policy, |_, _| Some(1)).is_ok());
    }

    #[test]
    fn reject_invisible_characters_everywhere_including_prefixes() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{034f}', '\u{061c}', '\u{115f}', '\u{1160}', '\u{200b}', '\u{2028}',
                '\u{202e}', '\u{2066}', '\u{2069}', '\u{3000}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
        {
            for word in [format!("{c}word"), format!("wo{c}rd*"), format!("word{c}")] {
                assert_eq!(
                    Budget::measure(Term(&word), Policy::MAX, no_lookup),
                    Err(InvalidQuery)
                );
            }
        }
    }

    #[test]
    fn expansion_inventory_is_bounded_and_shared_across_occurrences() {
        let query = Or(&[Term("abc*"), Term("abc*")]);
        let policy = Policy {
            max_expansions: 4,
            max_cost: 11 + 4 * EXPANSION_COST,
            ..Policy::MAX
        };
        let mut limits = Vec::new();
        assert_eq!(
            Budget::measure(query, policy, |prefix, limit| {
                assert_eq!(prefix, "abc");
                limits.push(limit);
                Some(2)
            }),
            Ok(Admission {
                depth: 1,
                terms: 2,
                prefixes: 2,
                expansions: 4,
                query_bytes: 8,
                cost: policy.max_cost
            })
        );
        assert_eq!(limits, [5, 3]);
        for count in [None, Some(3), Some(usize::MAX)] {
            assert_eq!(
                Budget::measure(query, policy, |_, _| count),
                Err(ExpansionLimit)
            );
        }
        let cheap = Policy {
            max_cost: policy.max_cost - 1,
            ..policy
        };
        assert_eq!(
            Budget::measure(query, cheap, |_, _| Some(2)),
            Err(CostLimit)
        );
    }

    #[test]
    fn output_contains_only_aggregate_counts_and_fieldless_denials() {
        let mut g = guard();
        let result = g.check_with(&LIVE, REQUEST, 0, no_lookup, allow).unwrap();
        assert_eq!(format!("{result:?}"), "Admission { depth: 0, terms: 1, query_bytes: 11, prefixes: 0, expansions: 0, cost: 12 }");
        assert_eq!(
            format!("{:?}", check(&mut g, &LIVE, REQUEST.query, 0)),
            "Err(Replay)"
        );
    }
}
