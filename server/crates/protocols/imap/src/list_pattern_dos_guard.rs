//! LIST and LSUB for one authenticated user, including secondary mailboxes.
//! Keep one guard per session generation. Serialize revocation, planning and
//! dispatch. Supply a decoded, reference-resolved pattern and a complete,
//! committed inventory with current visibility and ACLs. The host handles
//! empty-name delimiter discovery separately and renders only successful plans.
//! Reject adjacent wildcards, more than two wildcards in one component
//! or more than two hierarchy-spanning stars in the entire pattern.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
pub use crate::list_status_guard::{
    MAX_DEPTH, MAX_PATTERN_BYTES, MAX_RETURNED_FOLDERS as MAX_RESULTS,
    MAX_VISIBLE_FOLDERS as MAX_CANDIDATES, MAX_WILDCARDS,
};
pub use crate::notify_event_guard::Folder;
use crate::shared_namespace::Permission;
use crate::special_use_mapper::MAX_NAME_BYTES;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::Generation;

const MAX_MATCH_STEPS: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub user_id: i64,
    /// Server-assigned. Concurrent connections can share a generation.
    pub session_id: u64,
    pub generation: Generation,
}

/// Host evidence for the bound session. Expiration is exclusive.
#[derive(Clone, Copy)]
pub struct Live {
    pub scope: Scope,
    pub active: bool,
    pub revoked: bool,
    pub expires_at: i64,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub delimiter: char,
    pub max_pattern_bytes: usize,
    pub max_wildcards: usize,
    pub max_depth: usize,
    pub max_results: usize,
}

impl Policy {
    fn validate(self, tenant_id: i64) -> Result<(), Error> {
        if self.tenant_id != tenant_id {
            return Err(Error::AccessDenied);
        }
        if !matches!(self.delimiter, '/' | '.')
            || !(1..=MAX_PATTERN_BYTES).contains(&self.max_pattern_bytes)
            || !(1..=MAX_WILDCARDS).contains(&self.max_wildcards)
            || !(1..=MAX_DEPTH).contains(&self.max_depth)
            || !(1..=MAX_RESULTS).contains(&self.max_results)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Command {
    List,
    Lsub,
}

/// The folder key identifies the recipient, mailbox and tag. Supply the
/// effective rights for exactly that key in this generation.
pub struct Candidate<'a> {
    pub folder: Folder,
    pub generation: Generation,
    pub rights: &'a EffectiveRights,
    pub subscribed: bool,
    pub name: &'a str,
}

/// Fixed diagnostics only. Never echo patterns, principal data or names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    Revoked,
    InvalidPolicy,
    InvalidPattern,
    ByteLimit,
    WildcardLimit,
    DepthLimit,
    CandidateLimit,
    WorkLimit,
    ResultLimit,
    InvalidSnapshot,
    Unavailable,
}

pub struct Guard {
    scope: Scope,
    last_now: i64,
    closed: Option<Error>,
}

fn require_direct_user(user: &UserPrincipal, scope: Scope) -> Result<(), Error> {
    if scope.tenant_id <= 0
        || scope.user_id <= 0
        || scope.session_id == 0
        || scope.generation == Generation(0)
        || user.domain_id() != Some(scope.tenant_id)
        || user.user().get() != scope.user_id
        || user.generation() != scope.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Error::AccessDenied);
    }
    Ok(())
}

impl Guard {
    pub fn new(user: &UserPrincipal, scope: Scope) -> Result<Self, Error> {
        require_direct_user(user, scope)?;
        Ok(Self {
            scope,
            last_now: 0,
            closed: None,
        })
    }

    /// Also call on session notifications without a command or valid clock.
    pub fn observe(&mut self, live: Live) -> Result<(), Error> {
        if live.scope != self.scope {
            return Err(Error::AccessDenied);
        }
        if let Some(error) = self.closed {
            return Err(error);
        }
        if live.revoked {
            self.closed = Some(Error::Revoked);
            return Err(Error::Revoked);
        }
        Ok(())
    }

    /// Load at most MAX_CANDIDATES + 1 rows, including nonmatches. Return
    /// None on an incomplete read. Only return keys after the entire scan.
    pub fn plan<'a>(
        &mut self,
        live: Live,
        now: i64,
        policy: Policy,
        command: Command,
        pattern: &str,
        lookup: impl FnOnce(Scope) -> Option<&'a [Candidate<'a>]>,
    ) -> Result<Vec<Folder>, Error> {
        self.observe(live)?;
        if now < 0 || now < self.last_now || now == i64::MAX {
            return Err(Error::AccessDenied);
        }
        self.last_now = now;
        if !live.active || now >= live.expires_at {
            return Err(Error::AccessDenied);
        }
        policy.validate(self.scope.tenant_id)?;
        let mut matcher = Matcher::compile(pattern, policy)?;
        let rows = lookup(self.scope).ok_or(Error::Unavailable)?;
        if rows.len() > MAX_CANDIDATES {
            return Err(Error::CandidateLimit);
        }
        for row in rows {
            let key = row.folder.key;
            if row.folder.tenant_id != self.scope.tenant_id
                || key.user_id != self.scope.user_id
                || row.generation != self.scope.generation
                || key.mailbox_id <= 0
                || key.tag_id <= 0
            {
                return Err(Error::AccessDenied);
            }
        }

        let mut results = Vec::new();
        results
            .try_reserve_exact(policy.max_results)
            .map_err(|_| Error::Unavailable)?;
        for row in rows {
            if !row.rights.allows(Permission::Lookup)
                || (command == Command::Lsub && !row.subscribed)
            {
                continue;
            }
            if row.name.len() > MAX_NAME_BYTES || row.name.contains(['*', '%']) {
                return Err(Error::InvalidSnapshot);
            }
            validate_path(row.name, policy, Error::InvalidSnapshot)?;
            if matcher.matches(row.name)? {
                if results.len() >= policy.max_results {
                    return Err(Error::ResultLimit);
                }
                results.push(row.folder);
            }
        }
        Ok(results)
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(
            c,
            '\\' | '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
                | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}'
                | '\u{115f}' | '\u{1160}' | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

fn validate_path(path: &str, policy: Policy, invalid: Error) -> Result<(), Error> {
    if path.contains("..")
        || (policy.delimiter == '.' && path.contains('/'))
        || path.chars().any(forbidden)
    {
        return Err(invalid);
    }
    for (level, part) in path.split(policy.delimiter).enumerate() {
        if level >= policy.max_depth {
            return Err(Error::DepthLimit);
        }
        if part.is_empty() || part == "." || part.trim() != part {
            return Err(invalid);
        }
    }
    Ok(())
}

// One bit per pattern byte. Bit i means the prefix ending at token i
// matches the input consumed so far. A wildcard can stay active or be
// skipped. Adjacent wildcards are forbidden, so one skip step suffices.
struct Block {
    literal: [u64; 256],
    star: u64,
    percent: u64,
    active: u64,
}

struct Matcher {
    blocks: Vec<Block>,
    delimiter: char,
    accept: u64,
    work: usize,
}

const WIDTH: usize = u64::BITS as usize;

impl Matcher {
    fn compile(pattern: &str, policy: Policy) -> Result<Self, Error> {
        if pattern.len() > policy.max_pattern_bytes {
            return Err(Error::ByteLimit);
        }
        validate_path(pattern, policy, Error::InvalidPattern)?;
        let mut remaining = policy.max_wildcards;
        let mut stars = 2usize;
        for part in pattern.split(policy.delimiter) {
            // Permit contains searches but reject chains such as *a*b*c*.
            let mut component = 2usize;
            let mut previous_wildcard = false;
            for token in part.bytes() {
                let wildcard = matches!(token, b'*' | b'%');
                if wildcard {
                    if previous_wildcard {
                        return Err(Error::InvalidPattern);
                    }
                    if token == b'*' {
                        stars = stars.checked_sub(1).ok_or(Error::WildcardLimit)?;
                    }
                    component = component.checked_sub(1).ok_or(Error::WildcardLimit)?;
                    remaining = remaining.checked_sub(1).ok_or(Error::WildcardLimit)?;
                }
                previous_wildcard = wildcard;
            }
        }

        let mut blocks = Vec::new();
        blocks
            .try_reserve_exact(pattern.len().div_ceil(WIDTH))
            .map_err(|_| Error::Unavailable)?;
        let mut accept = 0;
        for chunk in pattern.as_bytes().chunks(WIDTH) {
            let mut block = Block {
                literal: [0; 256],
                star: 0,
                percent: 0,
                active: 0,
            };
            for (index, &token) in chunk.iter().enumerate() {
                // Each chunk has at most WIDTH bytes.
                accept = 1u64 << index;
                match token {
                    b'*' => block.star |= accept,
                    b'%' => block.percent |= accept,
                    _ => {
                        *block
                            .literal
                            .get_mut(usize::from(token))
                            .ok_or(Error::InvalidPattern)? |= accept
                    }
                }
            }
            blocks.push(block);
        }
        Ok(Self {
            blocks,
            delimiter: policy.delimiter,
            accept,
            work: MAX_MATCH_STEPS,
        })
    }

    /// One forward scan over the name, at most 16 blocks per byte.
    /// A UTF-8 literal cannot start at a continuation byte. Both hierarchy
    /// delimiters are ASCII. Only the complete reserved INBOX folds case.
    fn matches(&mut self, name: &str) -> Result<bool, Error> {
        let steps = name
            .len()
            .checked_mul(self.blocks.len())
            .ok_or(Error::WorkLimit)?;
        self.work = self.work.checked_sub(steps).ok_or(Error::WorkLimit)?;
        let inbox = name.eq_ignore_ascii_case("INBOX");
        for (index, block) in self.blocks.iter_mut().enumerate() {
            block.active = u64::from(index == 0) & (block.star | block.percent);
        }
        for (index, byte) in name.bytes().enumerate() {
            let mut advance = u64::from(index == 0);
            let mut skip = 0;
            for block in &mut self.blocks {
                let literal = |b: u8| {
                    block
                        .literal
                        .get(usize::from(b))
                        .copied()
                        .ok_or(Error::InvalidSnapshot)
                };
                let matching = if inbox {
                    literal(byte.to_ascii_lowercase())? | literal(byte.to_ascii_uppercase())?
                } else {
                    literal(byte)?
                };
                let wild = block.star | block.percent;
                let repeat = if char::from(byte) == self.delimiter {
                    block.star
                } else {
                    wild
                };
                // Carry the literal transition and the zero-width wildcard
                // transition separately across each 64-token boundary.
                let next = (((block.active << 1) | advance) & matching) | (block.active & repeat);
                advance = block.active >> 63;
                block.active = next | (((next << 1) | skip) & wild);
                skip = next >> 63;
            }
        }
        Ok(self
            .blocks
            .last()
            .is_some_and(|b| b.active & self.accept != 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole};
    use crate::idle_notify::FolderKey;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        user_id: 2,
        session_id: 6,
        generation: Generation(3),
    };
    const LIVE: Live = Live {
        scope: SCOPE,
        active: true,
        revoked: false,
        expires_at: 10,
    };
    const POLICY: Policy = Policy {
        tenant_id: 1,
        delimiter: '/',
        max_pattern_bytes: MAX_PATTERN_BYTES,
        max_wildcards: MAX_WILDCARDS,
        max_depth: MAX_DEPTH,
        max_results: MAX_RESULTS,
    };

    fn guard() -> Guard {
        Guard {
            scope: SCOPE,
            last_now: 0,
            closed: None,
        }
    }

    fn candidate<'a>(name: &'a str, rights: &'a EffectiveRights) -> Candidate<'a> {
        Candidate {
            folder: Folder {
                tenant_id: 1,
                key: FolderKey {
                    user_id: 2,
                    mailbox_id: 4,
                    tag_id: 5,
                },
            },
            generation: SCOPE.generation,
            rights,
            subscribed: true,
            name,
        }
    }

    fn no_lookup(_: Scope) -> Option<&'static [Candidate<'static>]> {
        panic!("unexpected inventory lookup")
    }

    #[test]
    fn binding_precedes_latch_and_revocation_precedes_clock_and_policy() {
        let mut guard = guard();
        let revoked = Live {
            revoked: true,
            active: false,
            ..LIVE
        };
        let foreign = Live {
            scope: Scope {
                tenant_id: 9,
                ..SCOPE
            },
            ..revoked
        };
        assert_eq!(guard.observe(foreign), Err(Error::AccessDenied));
        let other = Live {
            scope: Scope {
                session_id: 7,
                ..SCOPE
            },
            ..revoked
        };
        assert_eq!(guard.observe(other), Err(Error::AccessDenied));
        assert_eq!(guard.observe(LIVE), Ok(()));
        let invalid = Policy {
            max_depth: 0,
            ..POLICY
        };
        assert_eq!(
            guard.plan(revoked, -1, invalid, Command::List, "", no_lookup),
            Err(Error::Revoked)
        );
        assert_eq!(guard.observe(foreign), Err(Error::AccessDenied));
        for now in [-1, 0, 10] {
            assert_eq!(
                guard.plan(LIVE, now, POLICY, Command::Lsub, "*", no_lookup),
                Err(Error::Revoked)
            );
        }
    }

    #[test]
    fn refuse_stale_or_foreign_evidence_before_lookup() {
        for (scope, active, now) in [
            (
                Scope {
                    tenant_id: 7,
                    ..SCOPE
                },
                true,
                0,
            ),
            (
                Scope {
                    user_id: 7,
                    ..SCOPE
                },
                true,
                0,
            ),
            (
                Scope {
                    generation: Generation(0),
                    ..SCOPE
                },
                true,
                0,
            ),
            (
                Scope {
                    generation: Generation(4),
                    ..SCOPE
                },
                true,
                0,
            ),
            (SCOPE, false, 0),
            (SCOPE, true, -1),
            (SCOPE, true, 10),
        ] {
            let live = Live {
                scope,
                active,
                ..LIVE
            };
            assert_eq!(
                guard().plan(live, now, POLICY, Command::List, "*", no_lookup),
                Err(Error::AccessDenied)
            );
        }
        let foreign = Policy {
            tenant_id: 9,
            ..POLICY
        };
        assert_eq!(
            guard().plan(LIVE, 0, foreign, Command::List, "*", no_lookup),
            Err(Error::AccessDenied)
        );
    }

    #[test]
    fn invalid_caps_are_never_clamped() {
        for limit in [0, usize::MAX] {
            for policy in [
                Policy {
                    max_pattern_bytes: limit,
                    ..POLICY
                },
                Policy {
                    max_wildcards: limit,
                    ..POLICY
                },
                Policy {
                    max_depth: limit,
                    ..POLICY
                },
                Policy {
                    max_results: limit,
                    ..POLICY
                },
                Policy {
                    delimiter: '*',
                    ..POLICY
                },
            ] {
                assert_eq!(
                    guard().plan(LIVE, 0, policy, Command::List, "*", no_lookup),
                    Err(Error::InvalidPolicy)
                );
            }
        }
    }

    #[test]
    fn reject_unsafe_paths_and_wildcard_chains_before_lookup() {
        for pattern in [
            "", "/", "/a", "a/", "a//b", ".", "../a", "a/./b", "a/../b", "a\\b", " a", "a/ b",
            "**", "%%", "*%", "%*", "a*%b", "*a*b*c", "%a%b%c", "*%*%*%", "*/*/*",
        ] {
            assert!(guard()
                .plan(LIVE, 0, POLICY, Command::Lsub, pattern, no_lookup)
                .is_err());
        }
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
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
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let pattern = format!("private@example.invalid/{c}*");
            let error = guard()
                .plan(LIVE, 0, POLICY, Command::List, &pattern, no_lookup)
                .unwrap_err();
            assert_eq!(format!("{error:?}"), "InvalidPattern");
        }
    }

    #[test]
    fn caps_count_bytes_wildcards_and_components_inclusively() {
        let pattern = "é".repeat(MAX_PATTERN_BYTES / 2);
        let depth = vec!["a"; MAX_DEPTH].join("/");
        let wild = vec!["%"; MAX_WILDCARDS].join("/");
        for (valid, extra, error) in [
            (&pattern, "x", Error::ByteLimit),
            (&depth, "/b", Error::DepthLimit),
            (&wild, "/%", Error::WildcardLimit),
        ] {
            assert_eq!(
                Matcher::compile(valid, POLICY).unwrap().matches(valid),
                Ok(true)
            );
            assert_eq!(
                guard().plan(
                    LIVE,
                    0,
                    POLICY,
                    Command::List,
                    &format!("{valid}{extra}"),
                    no_lookup
                ),
                Err(error)
            );
        }
        let small = Policy {
            max_pattern_bytes: 3,
            max_depth: 1,
            max_wildcards: 1,
            ..POLICY
        };
        for (pattern, error) in [
            ("éé", Error::ByteLimit),
            ("a/b", Error::DepthLimit),
            ("*x*", Error::WildcardLimit),
        ] {
            assert_eq!(
                guard().plan(LIVE, 0, small, Command::List, pattern, no_lookup),
                Err(error)
            );
        }
    }

    #[test]
    fn anchored_matches_and_hierarchy() {
        for (pattern, name, expected) in [
            ("inBoX", "Inbox", true),
            ("i%x", "INBOX", true),
            ("team", "Team", false),
            ("ab", "abc", false),
            ("ab", "cab", false),
            ("a%b", "ab", true),
            ("a%b", "a/b", false),
            ("a*b", "a/中/b", true),
            ("A/%", "A/支付 Team", true),
            ("A/%", "A/B/C", false),
            ("*a%b", "a/a中b", true),
            ("a*ab", "aabab", true),
            ("*a*b", "aab", true),
            ("*a*b", "aac", false),
            ("%", "αβ", true),
        ] {
            assert_eq!(
                Matcher::compile(pattern, POLICY).unwrap().matches(name),
                Ok(expected)
            );
        }
        let dot = Policy {
            delimiter: '.',
            ..POLICY
        };
        let mut matcher = Matcher::compile("a.%", dot).unwrap();
        assert_eq!(matcher.matches("a.b.c"), Ok(false));
        assert_eq!(matcher.matches("a.b"), Ok(true));
        assert!(Matcher::compile("a/../b", dot).is_err());
    }

    #[test]
    fn nonmatches_charge_the_full_scan_across_blocks() -> Result<(), Error> {
        let mut matcher = Matcher::compile(&"a".repeat(WIDTH + 1), POLICY)?;
        matcher.work = 4;
        assert!(!matcher.matches("zz")?);
        assert_eq!(matcher.matches("z"), Err(Error::WorkLimit));
        Ok(())
    }

    #[test]
    fn carry_literal_and_zero_width_wildcards_across_blocks() {
        for n in [62, 63, 64, 65, 127, 128, MAX_PATTERN_BYTES - 2] {
            let prefix = "a".repeat(n);
            for suffix in ["*b", "%b"] {
                let mut matcher = Matcher::compile(&format!("{prefix}{suffix}"), POLICY).unwrap();
                assert_eq!(matcher.matches(&format!("{prefix}b")), Ok(true));
                assert_eq!(matcher.matches(&format!("{prefix}中b")), Ok(true));
                assert_eq!(matcher.matches(&format!("{prefix}中c")), Ok(false));
            }
        }
    }

    #[test]
    fn only_lookup_visible_matches_consume_result_slots() {
        let visible = evaluate(DelegateRole::Reviewer.grant(), "");
        let hidden = evaluate(DelegateRole::Reviewer.grant(), "-l");
        let mut second = candidate("B", &visible);
        second.folder.key.mailbox_id = 9;
        second.subscribed = false;
        let rows = [candidate("A", &visible), candidate("\n", &hidden), second];
        let small = Policy {
            max_results: 1,
            ..POLICY
        };
        let run = |command, pattern: &str| {
            guard().plan(LIVE, 9, small, command, pattern, |scope| {
                assert!(scope == SCOPE);
                Some(&rows)
            })
        };
        assert_eq!(run(Command::Lsub, "*"), Ok(vec![rows[0].folder]));
        assert_eq!(run(Command::List, "B"), Ok(vec![rows[2].folder]));
        assert_eq!(run(Command::List, "*"), Err(Error::ResultLimit));
        assert_eq!(run(Command::Lsub, "B"), Ok(vec![]));
        assert_eq!(
            guard().plan(LIVE, 0, POLICY, Command::List, "*", |_| None),
            Err(Error::Unavailable)
        );
    }

    #[test]
    fn reject_entire_mixed_snapshot_before_reading_names() {
        let rights = evaluate(DelegateRole::Reviewer.grant(), "");
        for i in 0..5 {
            let mut row = candidate("hidden", &rights);
            match i {
                0 => row.folder.tenant_id = 7,
                1 => row.folder.key.user_id = 7,
                2 => row.folder.key.mailbox_id = 0,
                3 => row.folder.key.tag_id = 0,
                _ => row.generation = Generation(0),
            }
            let rows = [candidate("\r", &rights), row];
            assert_eq!(
                guard().plan(LIVE, 0, POLICY, Command::List, "*", |_| Some(&rows)),
                Err(Error::AccessDenied)
            );
        }
    }

    #[test]
    fn star_cannot_bypass_name_depth_or_inventory_limits() {
        let rights = evaluate(DelegateRole::Reviewer.grant(), "");
        let deep = vec!["x"; MAX_DEPTH + 1].join("/");
        let long = "x".repeat(MAX_NAME_BYTES + 1);
        for (name, error) in [
            (deep.as_str(), Error::DepthLimit),
            (&long, Error::InvalidSnapshot),
            ("a/..", Error::InvalidSnapshot),
            ("a\u{3164}", Error::InvalidSnapshot),
        ] {
            let rows = [candidate("A", &rights), candidate(name, &rights)];
            assert_eq!(
                guard().plan(LIVE, 0, POLICY, Command::List, "*", |_| Some(&rows)),
                Err(error)
            );
        }
        let rows: Vec<_> = (0..=MAX_CANDIDATES)
            .map(|_| candidate("A", &rights))
            .collect();
        assert_eq!(
            guard().plan(LIVE, 0, POLICY, Command::List, "Z", |_| Some(&rows)),
            Err(Error::CandidateLimit)
        );
    }

    // Independent scalar dynamic program for short patterns only.
    fn reference(pattern: &str, name: &str) -> bool {
        let mut reachable = vec![false; name.len() + 1];
        reachable[0] = true;
        for token in pattern.bytes() {
            let old = reachable.clone();
            let wildcard = matches!(token, b'*' | b'%');
            reachable[0] = old[0] && wildcard;
            for (i, byte) in name.bytes().enumerate() {
                reachable[i + 1] = if wildcard {
                    old[i + 1] || (reachable[i] && (token == b'*' || byte != b'/'))
                } else {
                    old[i] && token == byte
                };
            }
        }
        reachable[name.len()]
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x3501_9051),
            ..ProptestConfig::default()
        })]
        #[test]
        fn matches_reference(pattern in "[ab]{0,3}[*%]?[ab]{1,3}[*%]?[ab]{0,3}", name in "[ab/]{1,10}") {
            let mut matcher = Matcher::compile(&pattern, POLICY).unwrap();
            prop_assert_eq!(matcher.matches(&name), Ok(reference(&pattern, &name)));
        }
    }
}
