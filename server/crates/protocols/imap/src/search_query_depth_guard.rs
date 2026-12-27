//! RFC 3501/9051 preflight for decoded SEARCH and UID SEARCH on one selection.
//! Retain the guard across commands. Close the session on any query error or
//! abort and report framing abuse even when no AST could be built. Bound wire
//! input separately. Only plan the exact checked tree on the same snapshot.
//! The planner still validates calendar dates, sequence bounds and folded data.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
use crate::notify_event_guard::Folder;
use crate::search_ast_planner::{SearchKey, Stats, TextField};
pub use crate::search_ast_planner::{
    MAX_COST, MAX_DEPTH, MAX_LITERAL_BYTES, MAX_RANGES, MAX_SET_BYTES, MAX_TERMS, MAX_TOTAL_BYTES,
};
use crate::shared_namespace::Permission;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Includes the root, all operators and explicit groups.
    pub max_depth: usize,
    pub max_terms: usize,
    pub max_literal_bytes: usize,
    pub max_total_bytes: usize,
    pub max_cost: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_depth: MAX_DEPTH,
            max_terms: MAX_TERMS,
            max_literal_bytes: MAX_LITERAL_BYTES,
            max_total_bytes: MAX_TOTAL_BYTES,
            max_cost: MAX_COST,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub folder: Folder,
    pub generation: Generation,
}

/// Independent session evidence. Report terminal observations even if the
/// clock or ACL read failed. Absence of an ACL never authorizes a search.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub revoked: bool,
    pub abuse: bool,
    pub eligible: bool,
    pub rights: Option<&'a EffectiveRights>,
}

pub enum Query<'a> {
    Search(&'a SearchKey<'a>),
    UidSearch(&'a SearchKey<'a>),
    /// Reject a regex extension anywhere in the tree, before compilation.
    /// The RFC keys only support literal matching, including metacharacters.
    UnsupportedRegex,
}

/// Fixed reasons only. Neither the session nor its diagnostics retain input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    Aborted,
    InvalidTime,
    InvalidPolicy,
    UnsupportedCharset,
    UnsupportedRegex,
    InvalidKey,
    InvalidLiteral,
    DepthLimit,
    TermLimit,
    LiteralLimit,
    TotalByteLimit,
    SetLimit,
    CostLimit,
    AllocationFailed,
}

pub struct Guard {
    binding: Binding,
    policy: Policy,
    aborted: bool,
}

fn require_direct_user(
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
    binding: Binding,
) -> Result<(), Error> {
    let folder = binding.folder;
    if user.domain_id() != Some(folder.tenant_id)
        || user.user().get() != folder.key.user_id
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.actor() != user.user()
        || mailbox.mailbox().get() != folder.key.mailbox_id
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
        policy: Policy,
    ) -> Result<Self, Error> {
        require_direct_user(user, mailbox, binding)?;
        Self::bind_verified(binding, policy)
    }

    fn bind_verified(binding: Binding, policy: Policy) -> Result<Self, Error> {
        let folder = binding.folder;
        if binding.generation == Generation(0)
            || folder.tenant_id <= 0
            || folder.key.user_id <= 0
            || folder.key.mailbox_id <= 0
            || folder.key.tag_id <= 0
        {
            return Err(Error::AccessDenied);
        }
        if !(1..=MAX_DEPTH).contains(&policy.max_depth)
            || !(1..=MAX_TERMS).contains(&policy.max_terms)
            || !(1..=MAX_LITERAL_BYTES).contains(&policy.max_literal_bytes)
            || !(1..=MAX_TOTAL_BYTES).contains(&policy.max_total_bytes)
            || !(1..=MAX_COST).contains(&policy.max_cost)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            binding,
            policy,
            aborted: false,
        })
    }

    /// Record terminal evidence between commands. Success grants no access.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::AccessDenied);
        }
        if self.aborted || live.revoked || live.abuse {
            self.aborted = true;
            return Err(Error::Aborted);
        }
        Ok(())
    }

    /// Pass the effective charset (US-ASCII by default in rev1, UTF-8 in
    /// rev2). Stats measure decoded input before collation or set merging.
    pub fn admit(
        &mut self,
        live: Snapshot<'_>,
        now: i64,
        charset: &str,
        query: Query<'_>,
    ) -> Result<Stats, Error> {
        self.observe(live)?;
        if now < 0 {
            return Err(Error::InvalidTime);
        }
        if !live.eligible
            || !live
                .rights
                .is_some_and(|r| r.allows(Permission::Lookup) && r.allows(Permission::Read))
        {
            return Err(Error::AccessDenied);
        }
        let result = self.policy.check(charset, query);
        if result.is_err() {
            self.aborted = true;
        }
        result
    }
}

fn add(current: usize, amount: usize, limit: usize, error: Error) -> Result<usize, Error> {
    current
        .checked_add(amount)
        .filter(|&v| v <= limit)
        .ok_or(error)
}

impl Policy {
    fn check(self, charset: &str, query: Query<'_>) -> Result<Stats, Error> {
        let root = match query {
            Query::Search(key) | Query::UidSearch(key) => key,
            Query::UnsupportedRegex => return Err(Error::UnsupportedRegex),
        };
        let ascii = charset.eq_ignore_ascii_case("US-ASCII");
        if !ascii && !charset.eq_ignore_ascii_case("UTF-8") {
            return Err(Error::UnsupportedCharset);
        }
        // Count nodes on enqueue, including all pending siblings. Even a
        // shared subtree is charged once per occurrence. Never expand sets.
        let mut pending = Vec::new();
        pending
            .try_reserve_exact(self.max_terms)
            .map_err(|_| Error::AllocationFailed)?;
        pending.push((root, 1usize));
        let mut budget = Budget {
            policy: self,
            stats: Stats {
                terms: 1,
                ..Stats::default()
            },
        };
        while let Some((key, depth)) = pending.pop() {
            budget.stats.depth = budget.stats.depth.max(depth);
            budget.charge(1)?;
            match *key {
                SearchKey::And(keys) => {
                    if keys.is_empty() {
                        return Err(Error::InvalidKey);
                    }
                    let next = budget.children(depth, keys.len())?;
                    pending.extend(keys.iter().rev().map(|k| (k, next)));
                }
                SearchKey::Or(left, right) => {
                    let next = budget.children(depth, 2)?;
                    budget.charge(4)?;
                    pending.push((right, next));
                    pending.push((left, next));
                }
                SearchKey::Not(inner) => {
                    let next = budget.children(depth, 1)?;
                    budget.charge(2)?;
                    pending.push((inner, next));
                }
                SearchKey::Set(_, raw) => budget.set(raw)?,
                SearchKey::Keyword(name) => {
                    budget.name(name, b"(){%*\"\\]")?;
                    budget.charge(8)?;
                }
                SearchKey::Text(field, bytes) => {
                    if let TextField::Header(name) = field {
                        budget.name(name, b":")?;
                    }
                    budget.charge(match field {
                        TextField::Text => 256,
                        TextField::Body => 128,
                        _ => 16,
                    })?;
                    budget.literal(bytes, ascii)?;
                }
                SearchKey::All
                | SearchKey::Flag(_)
                | SearchKey::Larger(_)
                | SearchKey::Smaller(_)
                | SearchKey::Date(..) => {}
            }
        }
        Ok(budget.stats)
    }
}

// Match the planner's per-node, branch, scan and range weights, with
// two additional units per NOT. Charge both sides before any execution.
struct Budget {
    policy: Policy,
    stats: Stats,
}

impl Budget {
    fn children(&mut self, depth: usize, count: usize) -> Result<usize, Error> {
        let next = add(depth, 1, self.policy.max_depth, Error::DepthLimit)?;
        self.stats.terms = add(
            self.stats.terms,
            count,
            self.policy.max_terms,
            Error::TermLimit,
        )?;
        Ok(next)
    }

    fn charge(&mut self, units: usize) -> Result<(), Error> {
        self.stats.cost = add(
            self.stats.cost,
            units,
            self.policy.max_cost,
            Error::CostLimit,
        )?;
        Ok(())
    }

    fn bytes(&mut self, len: usize) -> Result<(), Error> {
        self.stats.bytes = add(
            self.stats.bytes,
            len,
            self.policy.max_total_bytes,
            Error::TotalByteLimit,
        )?;
        self.charge(len.div_ceil(64))
    }

    fn literal(&mut self, bytes: &[u8], ascii: bool) -> Result<(), Error> {
        if bytes.len() > self.policy.max_literal_bytes {
            return Err(Error::LiteralLimit);
        }
        self.bytes(bytes.len())?;
        let text = std::str::from_utf8(bytes).map_err(|_| Error::InvalidLiteral)?;
        if (ascii && !text.is_ascii()) || text.chars().any(forbidden) {
            return Err(Error::InvalidLiteral);
        }
        Ok(())
    }

    fn name(&mut self, name: &str, excluded: &[u8]) -> Result<(), Error> {
        if name.len() > self.policy.max_literal_bytes {
            return Err(Error::LiteralLimit);
        }
        if name.is_empty()
            || name.len() > 255
            || !name
                .bytes()
                .all(|b| b.is_ascii_graphic() && !excluded.contains(&b))
        {
            return Err(Error::InvalidKey);
        }
        self.bytes(name.len())
    }

    fn set(&mut self, raw: &str) -> Result<(), Error> {
        fn endpoint(s: &str) -> bool {
            s == "*"
                || (!s.starts_with('0')
                    && s.bytes().all(|b| b.is_ascii_digit())
                    && s.parse::<u32>().is_ok())
        }

        if raw.len() > MAX_SET_BYTES {
            return Err(Error::SetLimit);
        }
        self.bytes(raw.len())?;
        for item in raw.split(',') {
            self.stats.ranges = add(self.stats.ranges, 1, MAX_RANGES, Error::SetLimit)?;
            self.charge(2)?;
            let valid = match item.split_once(':') {
                Some((start, end)) => endpoint(start) && endpoint(end),
                None => endpoint(item),
            };
            if !valid {
                return Err(Error::InvalidKey);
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
    use crate::acl_rights_matrix::{evaluate, DelegateRole};
    use crate::idle_notify::FolderKey;
    use crate::search_ast_planner::{NumberSpace, SearchKey::*};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const TARGET: Binding = Binding {
        folder: Folder {
            tenant_id: 1,
            key: FolderKey {
                user_id: 2,
                mailbox_id: 3,
                tag_id: 4,
            },
        },
        generation: Generation(5),
    };

    fn live(rights: &EffectiveRights) -> Snapshot<'_> {
        Snapshot {
            binding: TARGET,
            revoked: false,
            abuse: false,
            eligible: true,
            rights: Some(rights),
        }
    }

    fn check(policy: Policy, charset: &str, query: Query<'_>) -> Result<Stats, Error> {
        let rights = evaluate(DelegateRole::Reviewer.grant(), "");
        let mut guard = Guard::bind_verified(TARGET, policy)?;
        let result = guard.admit(live(&rights), 0, charset, query);
        if result.is_err() {
            assert_eq!(
                guard.admit(live(&rights), 1, "UTF-8", Query::Search(&All)),
                Err(Error::Aborted)
            );
        }
        result
    }

    #[test]
    fn invalid_policy_is_never_clamped() {
        let p = Policy::default();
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
                    max_literal_bytes: bad,
                    ..p
                },
                Policy {
                    max_total_bytes: bad,
                    ..p
                },
                Policy { max_cost: bad, ..p },
            ] {
                assert_eq!(
                    Guard::bind_verified(TARGET, policy).err(),
                    Some(Error::InvalidPolicy)
                );
            }
        }
        assert_eq!(
            add(usize::MAX, 1, usize::MAX, Error::CostLimit),
            Err(Error::CostLimit)
        );
    }

    #[test]
    fn binding_precedes_terminal_evidence_and_existing_abort() -> Result<(), Error> {
        let rights = evaluate(DelegateRole::Reviewer.grant(), "");
        let valid = live(&rights);
        for i in 0..5 {
            let mut foreign = valid;
            match i {
                0 => foreign.binding.generation = Generation(0),
                1 => foreign.binding.folder.tenant_id = 0,
                2 => foreign.binding.folder.key.user_id = 0,
                3 => foreign.binding.folder.key.mailbox_id = 0,
                _ => foreign.binding.folder.key.tag_id = 0,
            }
            assert_eq!(
                Guard::bind_verified(foreign.binding, Policy::default()).err(),
                Some(Error::AccessDenied)
            );
        }
        for revoked in [true, false] {
            let mut guard = Guard::bind_verified(TARGET, Policy::default())?;
            let terminal = Snapshot {
                revoked,
                abuse: !revoked,
                rights: None,
                eligible: false,
                ..valid
            };
            let mut foreign = [terminal; 5];
            foreign[0].binding.generation = Generation(6);
            foreign[1].binding.folder.tenant_id = 7;
            foreign[2].binding.folder.key.user_id = 8;
            foreign[3].binding.folder.key.mailbox_id = 9;
            foreign[4].binding.folder.key.tag_id = 10;
            for wrong in foreign {
                assert_eq!(guard.observe(wrong), Err(Error::AccessDenied));
            }
            guard.admit(valid, 0, "UTF-8", Query::Search(&All))?;
            assert_eq!(
                guard.admit(terminal, -1, "", Query::Search(&All)),
                Err(Error::Aborted)
            );
            for wrong in foreign {
                assert_eq!(guard.observe(wrong), Err(Error::AccessDenied));
            }
            for now in [-1, 0, i64::MAX] {
                assert_eq!(
                    guard.admit(valid, now, "UTF-8", Query::UidSearch(&All)),
                    Err(Error::Aborted)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn clock_eligibility_and_read_access_precede_query_work() -> Result<(), Error> {
        let mut guard = Guard::bind_verified(TARGET, Policy::default())?;
        let rights = evaluate(DelegateRole::Reviewer.grant(), "");
        let valid = live(&rights);
        assert_eq!(
            guard.admit(valid, -1, "", Query::Search(&All)),
            Err(Error::InvalidTime)
        );
        let no_read = evaluate(DelegateRole::Owner.grant(), "-r");
        let no_lookup = evaluate(DelegateRole::Owner.grant(), "-l");
        for denied in [
            Snapshot {
                eligible: false,
                ..valid
            },
            Snapshot {
                rights: None,
                ..valid
            },
            live(&no_read),
            live(&no_lookup),
        ] {
            assert_eq!(
                guard.admit(denied, 0, "", Query::Search(&All)),
                Err(Error::AccessDenied)
            );
        }
        for q in [Query::Search(&All), Query::UidSearch(&All)] {
            assert_eq!(guard.admit(valid, 0, "us-ascii", q)?.terms, 1);
        }
        Ok(())
    }

    #[test]
    fn depth_counts_root_and_all_group_kinds() -> Result<(), Error> {
        let tree = Not(&Or(&All, &And(&[All])));
        let p = Policy {
            max_depth: 4,
            ..Policy::default()
        };
        assert_eq!(check(p, "UTF-8", Query::Search(&tree))?.depth, 4);
        assert_eq!(
            check(p, "UTF-8", Query::UidSearch(&Not(&tree))),
            Err(Error::DepthLimit)
        );
        fn chain(n: usize, key: &SearchKey<'_>) -> Result<Stats, Error> {
            if n == 1 {
                check(Policy::default(), "UTF-8", Query::Search(key))
            } else {
                chain(n - 1, &Not(key))
            }
        }
        assert_eq!(chain(MAX_DEPTH, &All)?.depth, MAX_DEPTH);
        assert_eq!(chain(MAX_DEPTH + 1, &All), Err(Error::DepthLimit));
        Ok(())
    }

    #[test]
    fn total_terms_include_pending_siblings_and_repeated_subtrees() -> Result<(), Error> {
        let p = Policy::default();
        let flat = And(&[All; MAX_TERMS - 1]);
        assert_eq!(check(p, "UTF-8", Query::UidSearch(&flat))?.terms, MAX_TERMS);
        for bad in [And(&[All; MAX_TERMS]), Or(&flat, &flat)] {
            assert_eq!(
                check(p, "UTF-8", Query::Search(&bad)),
                Err(Error::TermLimit)
            );
        }
        assert_eq!(
            check(p, "UTF-8", Query::Search(&And(&[]))),
            Err(Error::InvalidKey)
        );
        Ok(())
    }

    #[test]
    fn fanout_charges_both_branches_and_each_negation() -> Result<(), Error> {
        let branch = Not(&All);
        let key = Or(&branch, &branch);
        let p = Policy {
            max_cost: 13,
            ..Policy::default()
        };
        let stats = check(p, "UTF-8", Query::Search(&key))?;
        assert_eq!((stats.terms, stats.depth, stats.cost), (5, 3, 13));
        assert_eq!(
            check(
                Policy { max_cost: 12, ..p },
                "UTF-8",
                Query::UidSearch(&key)
            ),
            Err(Error::CostLimit)
        );
        let scans = And(&[Text(TextField::Text, b"x"); 16]);
        assert_eq!(
            check(Policy::default(), "US-ASCII", Query::Search(&scans)),
            Err(Error::CostLimit)
        );
        Ok(())
    }

    #[test]
    fn charset_is_exact_and_literals_are_octets() -> Result<(), Error> {
        let p = Policy {
            max_literal_bytes: 3,
            ..Policy::default()
        };
        let utf = Text(TextField::Subject, "\u{732b}".as_bytes());
        assert_eq!(check(p, "uTf-8", Query::Search(&utf))?.bytes, 3);
        assert_eq!(
            check(p, "US-ASCII", Query::Search(&utf)),
            Err(Error::InvalidLiteral)
        );
        for charset in [
            "",
            "UTF8",
            " UTF-8",
            "US-ASCII ",
            "UTF-8\0",
            "ISO-8859-1",
            "UTF-8\u{115f}",
        ] {
            assert_eq!(
                check(p, charset, Query::Search(&All)),
                Err(Error::UnsupportedCharset)
            );
        }
        for bytes in [b"\xff".as_slice(), b"\xc3", b"\xc0\x80"] {
            assert_eq!(
                check(p, "UTF-8", Query::UidSearch(&Text(TextField::Body, bytes))),
                Err(Error::InvalidLiteral)
            );
        }
        let long = Text(TextField::From, "\u{732b}x".as_bytes());
        assert_eq!(
            check(p, "UTF-8", Query::Search(&long)),
            Err(Error::LiteralLimit)
        );
        assert_eq!(
            check(p, "UTF-8", Query::Search(&Keyword("long"))),
            Err(Error::LiteralLimit)
        );
        Ok(())
    }

    #[test]
    fn names_sets_and_repeated_literals_share_one_byte_budget() -> Result<(), Error> {
        let p = Policy {
            max_total_bytes: 9,
            ..Policy::default()
        };
        let key = And(&[
            Keyword("a"),
            Set(NumberSpace::Uid, "1:*"),
            Text(TextField::Header("X"), b"data"),
        ]);
        assert_eq!(check(p, "US-ASCII", Query::UidSearch(&key))?.bytes, 9);
        assert_eq!(
            check(
                Policy {
                    max_total_bytes: 8,
                    ..p
                },
                "US-ASCII",
                Query::Search(&key)
            ),
            Err(Error::TotalByteLimit)
        );
        let literal = Text(TextField::Subject, &[b'x'; MAX_LITERAL_BYTES]);
        let repeated = And(&[literal; MAX_TOTAL_BYTES / MAX_LITERAL_BYTES]);
        assert_eq!(
            check(Policy::default(), "UTF-8", Query::Search(&repeated))?.bytes,
            MAX_TOTAL_BYTES
        );
        assert_eq!(
            check(
                Policy::default(),
                "UTF-8",
                Query::Search(&Or(&repeated, &literal))
            ),
            Err(Error::TotalByteLimit)
        );
        Ok(())
    }

    #[test]
    fn ranges_are_bounded_before_deduplication() -> Result<(), Error> {
        let p = Policy::default();
        let set = |raw: &str| check(p, "UTF-8", Query::UidSearch(&Set(NumberSpace::Uid, raw)));
        for invalid in [
            "",
            "0",
            "01",
            "1:2:3",
            "1,",
            "+1",
            "1:",
            "4294967296",
            "1\u{3164}",
        ] {
            assert_eq!(set(invalid), Err(Error::InvalidKey));
        }
        assert_eq!(set("*:1,4294967295")?.ranges, 2);
        assert_eq!(set(&"1".repeat(MAX_SET_BYTES + 1)), Err(Error::SetLimit));
        let many = format!("{}*", "1,".repeat(MAX_RANGES - 1));
        assert_eq!(set(&many)?.ranges, MAX_RANGES);
        let one_more = And(&[
            Set(NumberSpace::Uid, &many),
            Set(NumberSpace::Sequence, "1"),
        ]);
        assert_eq!(
            check(p, "UTF-8", Query::Search(&one_more)),
            Err(Error::SetLimit)
        );
        Ok(())
    }

    #[test]
    fn reject_controls_and_invisibles_even_in_unused_branches() {
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200d}',
            '\u{2028}',
            '\u{202e}',
            '\u{2069}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{e0fff}',
        ] {
            let value = format!("a{c}b");
            for (key, error) in [
                (Keyword(&value), Error::InvalidKey),
                (Text(TextField::Header(&value), b""), Error::InvalidKey),
                (
                    Text(TextField::Body, value.as_bytes()),
                    Error::InvalidLiteral,
                ),
            ] {
                assert_eq!(
                    check(Policy::default(), "UTF-8", Query::Search(&Or(&All, &key))),
                    Err(error)
                );
            }
        }
    }

    #[test]
    fn no_regex_execution_or_sensitive_diagnostics() -> Result<(), Error> {
        let p = Policy::default();
        assert_eq!(
            check(p, "UTF-8", Query::UnsupportedRegex),
            Err(Error::UnsupportedRegex)
        );
        for field in [
            TextField::From,
            TextField::Subject,
            TextField::Body,
            TextField::Header("X-Private"),
        ] {
            let key = Text(field, b"private-.*(x+)+$");
            let stats = check(p, "UTF-8", Query::Search(&key))?;
            assert!(!format!("{stats:?}").contains("private"));
            let invalid = Text(field, b"private-\0");
            let error = check(p, "UTF-8", Query::Search(&invalid)).unwrap_err();
            assert_eq!(format!("{error:?}"), "InvalidLiteral");
        }
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 128,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x3501_9051),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_octets_have_identical_limits_in_both_commands(
            bytes in proptest::collection::vec(any::<u8>(), 0..128),
            limit in 1usize..=128,
        ) {
            let policy = Policy { max_literal_bytes: limit, ..Policy::default() };
            let key = Text(TextField::Subject, &bytes);
            let result = check(policy, "UTF-8", Query::Search(&key));
            prop_assert_eq!(result, check(policy, "UTF-8", Query::UidSearch(&key)));
            if bytes.len() > limit {
                prop_assert_eq!(result, Err(Error::LiteralLimit));
            } else if let Ok(stats) = result {
                prop_assert!(std::str::from_utf8(&bytes).is_ok());
                prop_assert_eq!(stats.bytes, bytes.len());
            } else {
                prop_assert_eq!(result, Err(Error::InvalidLiteral));
            }
        }
    }
}
