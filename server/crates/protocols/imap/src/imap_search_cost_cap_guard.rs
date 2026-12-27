//! Preflight the decoded search expression of one SEARCH, ESEARCH or SORT
//! (including UID forms). Keep the guard for the command's entire lifetime.
//! Supply trusted selection evidence, effective rights and monotonic milliseconds.
//! Arm cancellation at the returned exclusive deadline, checkpoint between
//! batches and before delivery, and discard results on any error. Execute only
//! the checked tree against that same selection and generation. This module
//! does not execute queries or advertise extensions. Framing, charset negotiation,
//! sort keys, RETURN options and snapshot-specific planning remain separate.
#![forbid(unsafe_code)]

pub use crate::esearch_return_cap_guard::Binding;
use crate::search_ast_planner::{SearchKey, Stats, TextField};
pub use crate::search_ast_planner::{
    MAX_COST, MAX_LITERAL_BYTES, MAX_RANGES, MAX_SET_BYTES, MAX_TERMS, MAX_TOTAL_BYTES,
};
use crate::shared_namespace::{Grant, Permission};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;

pub const MAX_DEPTH: usize = 12;
pub const MAX_FUZZY_BYTES: usize = 256;
pub const MAX_TIMEOUT_MS: i64 = 30_000;

#[derive(Clone, Copy)]
pub struct Policy {
    /// Count the root, explicit groups, boolean operators and FUZZY.
    pub max_depth: usize,
    pub max_terms: usize,
    /// Per decoded literal or keyword, including those under FUZZY.
    pub max_pattern_bytes: usize,
    /// Sum of decoded pattern bytes under FUZZY across the entire command.
    pub max_fuzzy_bytes: usize,
    pub max_ranges: usize,
    pub max_total_bytes: usize,
    pub max_cost: usize,
    pub timeout_ms: i64,
}

impl Policy {
    pub const MAX: Self = Self {
        max_depth: MAX_DEPTH,
        max_terms: MAX_TERMS,
        max_pattern_bytes: MAX_LITERAL_BYTES,
        max_fuzzy_bytes: MAX_FUZZY_BYTES,
        max_ranges: MAX_RANGES,
        max_total_bytes: MAX_TOTAL_BYTES,
        max_cost: MAX_COST,
        timeout_ms: MAX_TIMEOUT_MS,
    };

    fn validate(self, ceiling: Self) -> Result<(), Error> {
        if !(1..=ceiling.max_depth).contains(&self.max_depth)
            || !(1..=ceiling.max_terms).contains(&self.max_terms)
            || !(1..=ceiling.max_pattern_bytes).contains(&self.max_pattern_bytes)
            || !(1..=ceiling.max_fuzzy_bytes).contains(&self.max_fuzzy_bytes)
            || !(1..=ceiling.max_ranges).contains(&self.max_ranges)
            || !(1..=ceiling.max_total_bytes).contains(&self.max_total_bytes)
            || !(1..=ceiling.max_cost).contains(&self.max_cost)
            || !(1..=ceiling.timeout_ms).contains(&self.timeout_ms)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub eligible: bool,
    pub grant: Grant<'a>,
    pub revoked: bool,
    pub aborted: bool,
    pub policy: Policy,
}

/// Use the planner's tree unchanged for ordinary criteria. The extra operators
/// allow extensions at any position without flattening groups or losing depth.
/// Represent a regex extension by the marker alone, before compiling anything.
#[derive(Clone, Copy)]
pub enum Key<'a> {
    Standard(SearchKey<'a>),
    And(&'a [Self]),
    Or(&'a Self, &'a Self),
    Not(&'a Self),
    Fuzzy(&'a Self),
    /// RFC 7162 mod-sequence-valzer, including zero.
    ModSeq(i64),
    Regex,
}

pub enum Query<'a> {
    Search(Key<'a>),
    Esearch(Key<'a>),
    Sort(Key<'a>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    Revoked,
    Aborted,
    InvalidPolicy,
    InvalidTime,
    TimedOut,
    AlreadyStarted,
    NotStarted,
    InvalidKey,
    InvalidPattern,
    InvalidSet,
    UnsupportedRegex,
    DepthLimit,
    TermLimit,
    PatternLimit,
    FuzzyLimit,
    RangeLimit,
    ByteLimit,
    CostLimit,
    AllocationFailed,
}

/// Only numeric costs survive admission. No identifiers or search data.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Cost {
    pub stats: Stats,
    pub longest_pattern: usize,
    pub fuzzy_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    pub cost: Cost,
    pub deadline_ms: i64,
}

pub struct Guard {
    binding: Binding,
    ceiling: Policy,
    terminal: Option<Error>,
    last_now: i64,
    running: Option<(i64, Admission)>,
}

fn require_direct_user(
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
    binding: Binding,
) -> Result<(), Error> {
    if user.domain_id() != Some(binding.tenant_id)
        || user.user().get() != binding.user_id
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.actor() != user.user()
        || mailbox.mailbox().get() != binding.mailbox_id
        || mailbox.generation() != binding.generation
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
        || !mailbox.authority().can_read()
    {
        return Err(Error::AccessDenied);
    }
    Ok(())
}

impl Guard {
    pub fn bind(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        binding: Binding,
        ceiling: Policy,
    ) -> Result<Self, Error> {
        let guard = Self::new(binding, ceiling)?;
        require_direct_user(user, mailbox, binding)?;
        Ok(guard)
    }

    fn new(binding: Binding, ceiling: Policy) -> Result<Self, Error> {
        if binding.tenant_id <= 0
            || binding.user_id <= 0
            || binding.mailbox_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Error::AccessDenied);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
            running: None,
        })
    }

    /// Report terminal evidence even without a clock or a usable principal.
    /// A foreign event can neither inspect nor install the first denial.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::AccessDenied);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.revoked || matches!(live.grant, Grant::Revoked) {
            Error::Revoked
        } else if live.aborted {
            Error::Aborted
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Snapshot<'_>,
        query: Query<'_>,
        now: i64,
    ) -> Result<Admission, Error> {
        self.check(live, Some(query), now, || {
            require_direct_user(user, mailbox, live.binding)
        })
    }

    /// Revalidate the admitted work. A tighter timeout applies from the
    /// original start and no later relaxation can extend the deadline.
    pub fn checkpoint(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Snapshot<'_>,
        now: i64,
    ) -> Result<Admission, Error> {
        self.check(live, None, now, || {
            require_direct_user(user, mailbox, live.binding)
        })
    }

    fn check(
        &mut self,
        live: Snapshot<'_>,
        query: Option<Query<'_>>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Error>,
    ) -> Result<Admission, Error> {
        self.observe(live)?;
        authorize()?;
        let Grant::Active(rights) = live.grant else {
            return Err(Error::Revoked);
        };
        if !live.eligible
            || rights.len() > 11
            || !rights.contains(&Permission::Lookup)
            || !rights.contains(&Permission::Read)
        {
            return Err(Error::AccessDenied);
        }
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Error::InvalidTime);
        }
        let policy = live.policy;
        policy.validate(self.ceiling)?;
        let (start, admission) = match (self.running, query) {
            (None, None) => return Err(Error::NotStarted),
            (Some(_), Some(_)) => return Err(Error::AlreadyStarted),
            (None, Some(query)) => {
                let deadline_ms = now
                    .checked_add(policy.timeout_ms)
                    .filter(|&end| end < i64::MAX)
                    .ok_or(Error::InvalidTime)?;
                let cost = policy.measure(query)?;
                (now, Admission { cost, deadline_ms })
            }
            (Some((start, mut admission)), None) => {
                let previous = admission
                    .deadline_ms
                    .checked_sub(start)
                    .ok_or(Error::InvalidTime)?;
                admission.deadline_ms = start
                    .checked_add(previous.min(policy.timeout_ms))
                    .ok_or(Error::InvalidTime)?;
                if now >= admission.deadline_ms {
                    self.terminal = Some(Error::Aborted);
                    return Err(Error::TimedOut);
                }
                admission.cost.validate(policy)?;
                (start, admission)
            }
        };
        self.running = Some((start, admission));
        self.last_now = now;
        Ok(admission)
    }
}

fn add(value: usize, amount: usize, limit: usize, error: Error) -> Result<usize, Error> {
    value
        .checked_add(amount)
        .filter(|&n| n <= limit)
        .ok_or(error)
}

impl Cost {
    fn validate(self, policy: Policy) -> Result<(), Error> {
        let stats = self.stats;
        for (used, limit, error) in [
            (stats.depth, policy.max_depth, Error::DepthLimit),
            (stats.terms, policy.max_terms, Error::TermLimit),
            (
                self.longest_pattern,
                policy.max_pattern_bytes,
                Error::PatternLimit,
            ),
            (self.fuzzy_bytes, policy.max_fuzzy_bytes, Error::FuzzyLimit),
            (stats.ranges, policy.max_ranges, Error::RangeLimit),
            (stats.bytes, policy.max_total_bytes, Error::ByteLimit),
            (stats.cost, policy.max_cost, Error::CostLimit),
        ] {
            if used > limit {
                return Err(error);
            }
        }
        Ok(())
    }
}

struct Budget<'a> {
    policy: Policy,
    cost: Cost,
    pending: Vec<(Key<'a>, usize, bool)>,
}

impl Policy {
    fn measure(self, query: Query<'_>) -> Result<Cost, Error> {
        let (Query::Search(root) | Query::Esearch(root) | Query::Sort(root)) = query;
        let mut budget = Budget {
            policy: self,
            cost: Cost::default(),
            pending: Vec::new(),
        };
        budget.enqueue(0, false, std::iter::once(root))?;
        while let Some((key, depth, fuzzy)) = budget.pending.pop() {
            budget.visit(key, depth, fuzzy)?;
        }
        Ok(budget.cost)
    }
}

impl<'a> Budget<'a> {
    // Charge siblings before iterating or reserving. Shared subtrees are
    // charged per occurrence, including both branches of a short-circuit OR.
    fn enqueue(
        &mut self,
        parent: usize,
        fuzzy: bool,
        children: impl ExactSizeIterator<Item = Key<'a>>,
    ) -> Result<(), Error> {
        let count = children.len();
        if count == 0 {
            return Err(Error::InvalidKey);
        }
        let depth = add(parent, 1, self.policy.max_depth, Error::DepthLimit)?;
        let stats = &mut self.cost.stats;
        stats.terms = add(stats.terms, count, self.policy.max_terms, Error::TermLimit)?;
        stats.depth = stats.depth.max(depth);
        self.charge(count)?;
        self.pending
            .try_reserve(count)
            .map_err(|_| Error::AllocationFailed)?;
        self.pending.extend(children.map(|key| (key, depth, fuzzy)));
        Ok(())
    }

    // Use the depth guard's pre-fold weights. Each FUZZY operator adds
    // the cost of a full TEXT scan on top of its operand.
    fn visit(&mut self, key: Key<'a>, depth: usize, fuzzy: bool) -> Result<(), Error> {
        use Key::Standard;
        match key {
            Key::And(keys) => self.enqueue(depth, fuzzy, keys.iter().copied()),
            Standard(SearchKey::And(keys)) => {
                self.enqueue(depth, fuzzy, keys.iter().copied().map(Standard))
            }
            Key::Or(a, b) => self.branch(depth, fuzzy, [*a, *b]),
            Standard(SearchKey::Or(a, b)) => {
                self.branch(depth, fuzzy, [Standard(*a), Standard(*b)])
            }
            Key::Not(child) => self.negate(depth, fuzzy, *child),
            Standard(SearchKey::Not(child)) => self.negate(depth, fuzzy, Standard(*child)),
            Key::Fuzzy(child) => {
                self.charge(256)?;
                self.enqueue(depth, true, std::iter::once(*child))
            }
            Key::Regex => Err(Error::UnsupportedRegex),
            Key::ModSeq(value) if value < 0 => Err(Error::InvalidKey),
            Standard(SearchKey::Set(_, raw)) => self.set(raw),
            Standard(SearchKey::Keyword(name)) => {
                self.charge(8)?;
                Self::name(name, b"(){%*\"\\]")?;
                self.pattern(name.as_bytes(), fuzzy)
            }
            Standard(SearchKey::Text(field, bytes)) => {
                if let TextField::Header(name) = field {
                    Self::name(name, b":")?;
                    self.bytes(name.len())?;
                }
                self.charge(match field {
                    TextField::Text => 256,
                    TextField::Body => 128,
                    _ => 16,
                })?;
                self.pattern(bytes, fuzzy)
            }
            Key::ModSeq(_)
            | Standard(
                SearchKey::All
                | SearchKey::Date(..)
                | SearchKey::Flag(_)
                | SearchKey::Larger(_)
                | SearchKey::Smaller(_),
            ) => Ok(()),
        }
    }

    fn branch(&mut self, depth: usize, fuzzy: bool, pair: [Key<'a>; 2]) -> Result<(), Error> {
        self.charge(4)?;
        self.enqueue(depth, fuzzy, pair.into_iter())
    }

    fn negate(&mut self, depth: usize, fuzzy: bool, child: Key<'a>) -> Result<(), Error> {
        self.charge(2)?;
        self.enqueue(depth, fuzzy, std::iter::once(child))
    }

    fn charge(&mut self, amount: usize) -> Result<(), Error> {
        let stats = &mut self.cost.stats;
        stats.cost = add(stats.cost, amount, self.policy.max_cost, Error::CostLimit)?;
        Ok(())
    }

    fn bytes(&mut self, len: usize) -> Result<(), Error> {
        let stats = &mut self.cost.stats;
        stats.bytes = add(
            stats.bytes,
            len,
            self.policy.max_total_bytes,
            Error::ByteLimit,
        )?;
        self.charge(len.div_ceil(64))
    }

    fn name(name: &str, excluded: &[u8]) -> Result<(), Error> {
        if name.is_empty()
            || name.len() > 255
            || !name
                .bytes()
                .all(|b| b.is_ascii_graphic() && !excluded.contains(&b))
        {
            return Err(Error::InvalidKey);
        }
        Ok(())
    }

    fn pattern(&mut self, bytes: &[u8], fuzzy: bool) -> Result<(), Error> {
        if bytes.len() > self.policy.max_pattern_bytes {
            return Err(Error::PatternLimit);
        }
        self.cost.longest_pattern = self.cost.longest_pattern.max(bytes.len());
        if fuzzy {
            self.cost.fuzzy_bytes = add(
                self.cost.fuzzy_bytes,
                bytes.len(),
                self.policy.max_fuzzy_bytes,
                Error::FuzzyLimit,
            )?;
        }
        self.bytes(bytes.len())?;
        let text = std::str::from_utf8(bytes).map_err(|_| Error::InvalidPattern)?;
        if text.chars().any(forbidden) {
            return Err(Error::InvalidPattern);
        }
        Ok(())
    }

    // Count original members across both sequence and UID sets. Never
    // enumerate, merge or deduplicate a span before accounting for it.
    fn set(&mut self, raw: &str) -> Result<(), Error> {
        fn endpoint(value: &str) -> bool {
            value == "*"
                || (!value.starts_with('0')
                    && value.bytes().all(|b| b.is_ascii_digit())
                    && value.parse::<u32>().is_ok())
        }

        if raw.len() > MAX_SET_BYTES {
            return Err(Error::ByteLimit);
        }
        self.bytes(raw.len())?;
        for item in raw.split(',') {
            self.cost.stats.ranges = add(
                self.cost.stats.ranges,
                1,
                self.policy.max_ranges,
                Error::RangeLimit,
            )?;
            self.charge(2)?;
            let valid = match item.split_once(':') {
                Some((a, b)) => endpoint(a) && endpoint(b),
                None => endpoint(item),
            };
            if !valid {
                return Err(Error::InvalidSet);
            }
        }
        Ok(())
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(
            c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
                | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}' | '\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search_ast_planner::NumberSpace::{Sequence, Uid};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const TARGET: Binding = Binding {
        tenant_id: 71231,
        mailbox_id: 82342,
        user_id: 93453,
        generation: Generation(4),
    };
    const ALL: Key<'static> = Key::Standard(SearchKey::All);

    fn live() -> Snapshot<'static> {
        Snapshot {
            binding: TARGET,
            eligible: true,
            grant: Grant::Active(&[Permission::Lookup, Permission::Read]),
            revoked: false,
            aborted: false,
            policy: Policy::MAX,
        }
    }

    fn guard() -> Result<Guard, Error> {
        Guard::new(TARGET, Policy::MAX)
    }

    fn start(guard: &mut Guard, live: Snapshot<'_>, now: i64) -> Result<Admission, Error> {
        guard.check(live, Some(Query::Search(ALL)), now, || Ok(()))
    }

    fn text(bytes: &[u8]) -> Key<'_> {
        Key::Standard(SearchKey::Text(TextField::Subject, bytes))
    }

    #[test]
    fn positive_identity_and_generation_required() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..TARGET
            },
            Binding {
                user_id: -1,
                ..TARGET
            },
            Binding {
                mailbox_id: 0,
                ..TARGET
            },
            Binding {
                generation: Generation(0),
                ..TARGET
            },
        ] {
            assert_eq!(
                Guard::new(binding, Policy::MAX).err(),
                Some(Error::AccessDenied)
            );
        }
    }

    #[test]
    fn foreign_evidence_cannot_read_or_write_latches() -> Result<(), Error> {
        for binding in [
            Binding {
                tenant_id: 1,
                ..TARGET
            },
            Binding {
                user_id: 2,
                ..TARGET
            },
            Binding {
                mailbox_id: 3,
                ..TARGET
            },
            Binding {
                generation: Generation(5),
                ..TARGET
            },
        ] {
            let mut g = guard()?;
            let foreign = Snapshot {
                binding,
                revoked: true,
                ..live()
            };
            assert_eq!(g.observe(foreign), Err(Error::AccessDenied));
            start(&mut g, live(), 0)?;
            assert_eq!(
                g.observe(Snapshot {
                    aborted: true,
                    ..live()
                }),
                Err(Error::Aborted)
            );
            assert_eq!(g.observe(foreign), Err(Error::AccessDenied));
            assert_eq!(g.observe(live()), Err(Error::Aborted));
        }
        Ok(())
    }

    #[test]
    fn terminal_evidence_precedes_authorization_time_policy_and_state() -> Result<(), Error> {
        for (revoked, aborted, grant, expected) in [
            (true, true, live().grant, Error::Revoked),
            (false, false, Grant::Revoked, Error::Revoked),
            (false, true, live().grant, Error::Aborted),
        ] {
            let terminal = Snapshot {
                revoked,
                aborted,
                grant,
                eligible: false,
                policy: Policy {
                    max_depth: 13,
                    ..Policy::MAX
                },
                ..live()
            };
            for running in [false, true] {
                let mut g = guard()?;
                if running {
                    start(&mut g, live(), 0)?;
                }
                let query = (!running).then_some(Query::Sort(ALL));
                assert_eq!(
                    g.check(terminal, query, -1, || Err(Error::AccessDenied)),
                    Err(expected)
                );
                assert_eq!(
                    g.check(live(), None, i64::MAX, || Err(Error::AccessDenied)),
                    Err(expected)
                );
                assert_eq!(g.observe(live()), Err(expected));
            }
        }
        Ok(())
    }

    #[test]
    fn effective_lookup_read_and_eligibility_are_rechecked() -> Result<(), Error> {
        let mut g = guard()?;
        for denied in [
            Snapshot {
                eligible: false,
                ..live()
            },
            Snapshot {
                grant: Grant::Active(&[Permission::Read]),
                ..live()
            },
            Snapshot {
                grant: Grant::Active(&[Permission::Lookup]),
                ..live()
            },
            Snapshot {
                grant: Grant::Active(&[Permission::Administer]),
                ..live()
            },
            Snapshot {
                grant: Grant::Active(&[Permission::Read, Permission::Lookup].repeat(6)),
                ..live()
            },
        ] {
            assert_eq!(start(&mut g, denied, 100), Err(Error::AccessDenied));
        }
        start(&mut g, live(), 1)?;
        assert_eq!(
            g.check(live(), None, 100, || Err(Error::AccessDenied)),
            Err(Error::AccessDenied)
        );
        g.check(live(), None, 2, || Ok(()))?;
        Ok(())
    }

    #[test]
    fn invalid_limits_are_never_clamped_or_committed() -> Result<(), Error> {
        let p = Policy::MAX;
        for bad in [0, usize::MAX] {
            for policy in [
                Policy {
                    max_depth: bad,
                    ..p
                },
                Policy {
                    max_terms: bad,
                    ..p
                },
                Policy {
                    max_pattern_bytes: bad,
                    ..p
                },
                Policy {
                    max_fuzzy_bytes: bad,
                    ..p
                },
                Policy {
                    max_ranges: bad,
                    ..p
                },
                Policy {
                    max_total_bytes: bad,
                    ..p
                },
                Policy { max_cost: bad, ..p },
                Policy {
                    timeout_ms: if bad == 0 { 0 } else { MAX_TIMEOUT_MS + 1 },
                    ..p
                },
            ] {
                assert_eq!(Guard::new(TARGET, policy).err(), Some(Error::InvalidPolicy));
                let mut g = guard()?;
                assert_eq!(
                    start(&mut g, Snapshot { policy, ..live() }, 99),
                    Err(Error::InvalidPolicy)
                );
                start(&mut g, live(), 0)?;
            }
        }
        let ceiling = Policy { max_depth: 11, ..p };
        let mut g = Guard::new(TARGET, ceiling)?;
        let valid = Snapshot {
            policy: ceiling,
            ..live()
        };
        assert_eq!(start(&mut g, live(), 99), Err(Error::InvalidPolicy));
        start(&mut g, valid, 1)?;
        assert_eq!(
            g.check(live(), None, 99, || Ok(())),
            Err(Error::InvalidPolicy)
        );
        g.check(valid, None, 2, || Ok(()))?;
        Ok(())
    }

    #[test]
    fn clock_and_deadline_failures_cannot_restart_or_extend_work() -> Result<(), Error> {
        let mut g = guard()?;
        let short = Snapshot {
            policy: Policy {
                timeout_ms: 10,
                ..Policy::MAX
            },
            ..live()
        };
        assert_eq!(g.check(live(), None, 2, || Ok(())), Err(Error::NotStarted));
        for now in [-1, i64::MAX, i64::MAX - 1, i64::MAX - 10] {
            assert_eq!(start(&mut g, short, now), Err(Error::InvalidTime));
        }
        assert_eq!(start(&mut g, live(), 5)?.deadline_ms, 5 + MAX_TIMEOUT_MS);
        assert_eq!(start(&mut g, live(), 9), Err(Error::AlreadyStarted));
        assert_eq!(g.check(short, None, 7, || Ok(()))?.deadline_ms, 15);
        for now in [6, i64::MAX] {
            assert_eq!(
                g.check(live(), None, now, || Ok(())),
                Err(Error::InvalidTime)
            );
        }
        assert_eq!(g.check(live(), None, 14, || Ok(()))?.deadline_ms, 15);
        assert_eq!(g.check(live(), None, 15, || Ok(())), Err(Error::TimedOut));
        assert_eq!(g.observe(live()), Err(Error::Aborted));
        Ok(())
    }

    #[test]
    fn exact_depth_includes_both_kinds_of_operator_and_root() -> Result<(), Error> {
        let p = Policy::MAX;
        use SearchKey::Not;
        let standard = Not(&Not(&Not(&Not(&Not(&SearchKey::All)))));
        let inner = Key::Not(&Key::Not(&Key::Not(&Key::Standard(standard))));
        let root = Key::Not(&Key::Not(&Key::Not(&inner)));
        for query in [Query::Search(root), Query::Esearch(root), Query::Sort(root)] {
            let cost = p.measure(query)?;
            assert_eq!((cost.stats.depth, cost.stats.terms), (12, 12));
        }
        assert_eq!(
            p.measure(Query::Sort(Key::Fuzzy(&root))),
            Err(Error::DepthLimit)
        );
        assert_eq!(
            p.measure(Query::Search(Key::And(&[]))),
            Err(Error::InvalidKey)
        );
        Ok(())
    }

    #[test]
    fn count_shared_nodes_and_all_siblings_before_traversal() -> Result<(), Error> {
        let p = Policy::MAX;
        let repeated = Key::Standard(SearchKey::Or(&SearchKey::All, &SearchKey::All));
        let pair = Key::Or(&repeated, &repeated);
        assert_eq!(p.measure(Query::Esearch(pair))?.stats.terms, 7);
        let wide = [ALL; MAX_TERMS - 1];
        assert_eq!(
            p.measure(Query::Sort(Key::And(&wide)))?.stats.terms,
            MAX_TERMS
        );
        assert_eq!(
            p.measure(Query::Search(Key::And(&[Key::Regex; MAX_TERMS]))),
            Err(Error::TermLimit)
        );
        assert_eq!(
            p.measure(Query::Search(Key::ModSeq(-1))),
            Err(Error::InvalidKey)
        );
        p.measure(Query::Search(Key::ModSeq(0)))?;
        assert_eq!(
            add(usize::MAX, 1, usize::MAX, Error::TermLimit),
            Err(Error::TermLimit)
        );
        Ok(())
    }

    #[test]
    fn sequence_and_uid_sets_share_one_raw_range_budget() -> Result<(), Error> {
        let p = Policy {
            max_ranges: 4,
            ..Policy::MAX
        };
        let set = SearchKey::Set(Sequence, "4294967295:1,*");
        let uid = SearchKey::Set(Uid, "1:*,1:*");
        let key = Key::Standard(SearchKey::And(&[set, uid]));
        assert_eq!(p.measure(Query::Sort(key))?.stats.ranges, 4);
        assert_eq!(
            p.measure(Query::Search(Key::Or(&key, &key))),
            Err(Error::RangeLimit)
        );
        for bad in [
            "",
            "0",
            "01",
            "+1",
            "-1",
            "1:",
            ":*",
            "2,,3",
            "1:2:3",
            "4294967296",
            "1,\u{c}",
        ] {
            assert_eq!(
                p.measure(Query::Search(Key::Standard(SearchKey::Set(Uid, bad)))),
                Err(Error::InvalidSet)
            );
        }
        Ok(())
    }

    #[test]
    fn utf8_pattern_and_fuzzy_bytes_are_charged_across_branches() -> Result<(), Error> {
        let p = Policy {
            max_pattern_bytes: 2,
            max_fuzzy_bytes: 4,
            ..Policy::MAX
        };
        let small = text("é".as_bytes());
        let pair = Key::Or(&small, &small);
        let fuzzy = Key::Fuzzy(&pair);
        let cost = p.measure(Query::Esearch(Key::And(&[fuzzy, small])))?;
        assert_eq!(
            (cost.longest_pattern, cost.fuzzy_bytes, cost.stats.bytes),
            (2, 4, 6)
        );
        assert_eq!(
            p.measure(Query::Search(text("界".as_bytes()))),
            Err(Error::PatternLimit)
        );
        assert_eq!(
            p.measure(Query::Sort(Key::And(&[fuzzy, Key::Fuzzy(&small)]))),
            Err(Error::FuzzyLimit)
        );
        assert_eq!(
            p.measure(Query::Search(text(&[0xff]))),
            Err(Error::InvalidPattern)
        );
        assert_eq!(
            p.measure(Query::Search(Key::Not(&Key::Regex))),
            Err(Error::UnsupportedRegex)
        );
        Ok(())
    }

    #[test]
    fn hard_caps_accept_the_boundary_and_reject_one_more() -> Result<(), Error> {
        let p = Policy::MAX;
        assert_eq!(
            Guard::new(TARGET, Policy { max_depth: 13, ..p }).err(),
            Some(Error::InvalidPolicy)
        );
        p.measure(Query::Search(text(&[b'a'; MAX_LITERAL_BYTES])))?;
        assert_eq!(
            p.measure(Query::Search(text(&[b'a'; MAX_LITERAL_BYTES + 1]))),
            Err(Error::PatternLimit)
        );
        p.measure(Query::Sort(Key::Fuzzy(&text(&[b'a'; MAX_FUZZY_BYTES]))))?;
        assert_eq!(
            p.measure(Query::Sort(Key::Fuzzy(&text(&[b'a'; MAX_FUZZY_BYTES + 1])))),
            Err(Error::FuzzyLimit)
        );
        let mut raw = vec!["*"; MAX_RANGES].join(",");
        let ranges = |s: &str| p.measure(Query::Esearch(Key::Standard(SearchKey::Set(Uid, s))));
        assert_eq!(ranges(&raw)?.stats.ranges, MAX_RANGES);
        raw.push_str(",1");
        assert_eq!(ranges(&raw), Err(Error::RangeLimit));
        Ok(())
    }

    #[test]
    fn deny_controls_whitespace_fillers_and_invisible_selectors() {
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
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{200b}',
            '\u{202e}',
            '\u{2067}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let value = format!("a{c}b");
            let pattern = text(value.as_bytes());
            for key in [
                SearchKey::Keyword(&value),
                SearchKey::Text(TextField::Header(&value), b""),
            ] {
                assert_eq!(
                    Policy::MAX.measure(Query::Search(Key::Standard(key))),
                    Err(Error::InvalidKey)
                );
            }
            for key in [pattern, Key::Fuzzy(&pattern)] {
                assert_eq!(
                    Policy::MAX.measure(Query::Search(key)),
                    Err(Error::InvalidPattern)
                );
            }
        }
    }

    #[test]
    fn enforce_total_bytes_cost_and_tighter_live_limits() -> Result<(), Error> {
        let key = Key::Standard(SearchKey::Text(TextField::Header("X"), b"ab"));
        let mut g = guard()?;
        let admitted = g.check(live(), Some(Query::Search(key)), 0, || Ok(()))?;
        assert_eq!(admitted.cost.stats.bytes, 3);
        for (policy, error) in [
            (
                Policy {
                    max_total_bytes: 2,
                    ..Policy::MAX
                },
                Error::ByteLimit,
            ),
            (
                Policy {
                    max_pattern_bytes: 1,
                    ..Policy::MAX
                },
                Error::PatternLimit,
            ),
            (
                Policy {
                    max_cost: 1,
                    ..Policy::MAX
                },
                Error::CostLimit,
            ),
        ] {
            assert_eq!(policy.measure(Query::Search(key)), Err(error));
            assert_eq!(
                g.check(Snapshot { policy, ..live() }, None, 50, || Ok(())),
                Err(error)
            );
        }
        assert_eq!(g.last_now, 0);
        Ok(())
    }

    #[test]
    fn diagnostics_only_report_categories_and_numbers() -> Result<(), Error> {
        let mut g = guard()?;
        let literal = text(b"private.*needle");
        let query = Query::Sort(Key::Fuzzy(&literal));
        let result = g.check(live(), Some(query), 1, || Ok(()))?;
        let debug = format!("{result:?}");
        for private in ["private", "needle", "71231", "82342", "93453"] {
            assert!(!debug.contains(private));
        }
        let error = Policy::MAX.measure(Query::Search(text(b"private\0needle")));
        assert_eq!(format!("{error:?}"), "Err(InvalidPattern)");
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x7162_3501),
            ..ProptestConfig::default()
        })]

        #[test]
        fn raw_members_are_never_deduplicated(
            members in proptest::collection::vec(1u32..=u32::MAX, 1..64),
            limit in 1usize..64,
        ) {
            let raw = members.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
            let key = Key::Standard(SearchKey::Set(Sequence, &raw));
            let p = Policy { max_ranges: limit, ..Policy::MAX };
            let result = p.measure(Query::Search(Key::Or(&key, &key)));
            let count = members.len() * 2;
            if count > limit {
                prop_assert_eq!(result, Err(Error::RangeLimit));
            } else {
                prop_assert_eq!(result.map(|c| c.stats.ranges), Ok(count));
            }
        }
    }
}
