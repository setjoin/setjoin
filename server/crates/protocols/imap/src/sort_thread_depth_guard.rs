//! Admission for RFC 5256 commands on a selected folder. Share one guard per
//! tenant across listeners. Serialize admission using one monotonic ms clock.
//! Supply current principals and a complete, committed SEARCH snapshot.
//! Discard admission on reselection or authority/snapshot change. The host owns
//! revocation and must also check final depth after subject merges.
//!
//! Resolve IDs once as in `thread_references_plan`. Only indexes cross this
//! boundary. Never log the command, selection or principal on denial.
#![forbid(unsafe_code)]

use crate::notify_event_guard::Folder;
use crate::shared_namespace::Permission;
use crate::sort_thread::{SortCriterion, SortKey};
use crate::sort_thread_depth_cap as cap;
use crate::thread_references_plan::MAX_TOTAL_REFERENCES;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use std::{collections::HashMap, mem::size_of};

pub const MAX_BUCKETS_PER_TENANT: usize = 4096;
pub const MAX_COMMANDS_PER_WINDOW: usize = 256;
pub const DAY_MS: i64 = 86_400_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub limits: cap::Policy,
    pub window_ms: i64,
    pub max_commands: usize,
    pub max_buckets_per_tenant: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            limits: cap::Policy::default(),
            window_ms: 60_000,
            max_commands: 60,
            max_buckets_per_tenant: MAX_BUCKETS_PER_TENANT,
        }
    }
}

/// Current protocol eligibility and generation, independent of the selection.
/// Include variable header, collation and projection storage in
/// `data.extra_scratch_bytes` as specified by the depth preflight.
pub struct Snapshot<'a> {
    pub eligible: bool,
    pub generation: Generation,
    pub data: cap::Snapshot<'a>,
}

/// One entry per match. Number matches first, then missing containers, from
/// zero. Keep all References in oldest-first order, including duplicates.
/// Only the first valid In-Reply-To ID is eligible, and only when References
/// is empty. Any supplied index must still name a container in this graph.
#[derive(Clone, Copy, Default)]
pub struct Links<'a> {
    pub references: &'a [usize],
    pub in_reply_to: Option<usize>,
}

#[derive(Clone, Copy)]
pub enum Command<'a> {
    /// Tokenized sort list, including each optional REVERSE atom.
    Sort(&'a [&'a str]),
    References {
        links: &'a [Links<'a>],
        placeholders: usize,
    },
    OrderedSubject(&'a [Option<usize>]),
}

#[derive(Debug, Eq, PartialEq)]
pub struct Admission {
    /// Use directly for SORT. Empty for THREAD.
    pub criteria: Vec<SortCriterion>,
    pub depth: usize,
    pub scratch_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    InvalidPolicy,
    InvalidTime,
    ClockRegressed,
    RateLimit,
    BucketLimit,
    InvalidSortKey,
    DuplicateSortKey,
    Preflight(cap::Error),
}

impl From<cap::Error> for Error {
    fn from(error: cap::Error) -> Self {
        Self::Preflight(error)
    }
}

// Private projection of the two sealed principals. No caller-supplied actor
// or tenant can authorize a selection.
struct Authority {
    domain: Option<i64>,
    user: i64,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
    mailbox_actor: i64,
    mailbox_id: i64,
    mailbox_generation: Generation,
    can_read: bool,
}

impl Authority {
    fn require_direct_user(
        &self,
        tenant_id: i64,
        selected: Folder,
        snapshot: &Snapshot<'_>,
    ) -> Result<(), Error> {
        if self.domain != Some(tenant_id)
            || self.guest
            || self.impersonated
            || self.agent
            || !self.can_read
            || !snapshot.eligible
            || self.generation == Generation(0)
            || self.generation != self.mailbox_generation
            || self.generation != snapshot.generation
            || self.user != self.mailbox_actor
            || selected.tenant_id != tenant_id
            || selected.key.user_id != self.user
            || selected.key.mailbox_id != self.mailbox_id
            || selected.key.tag_id <= 0
            || selected != snapshot.data.folder
            || !snapshot.data.rights.allows(Permission::Lookup)
            || !snapshot.data.rights.allows(Permission::Read)
        {
            return Err(Error::AccessDenied);
        }
        Ok(())
    }
}

pub struct Guard {
    tenant_id: i64,
    policy: Policy,
    last_now_ms: i64,
    // Per-user exclusive expiration times in admission order. A reselect,
    // reconnect or change of generation cannot reset the rolling window.
    buckets: HashMap<i64, Vec<i64>>,
}

impl Guard {
    pub fn new(tenant_id: i64, policy: Policy) -> Result<Self, Error> {
        if tenant_id <= 0 {
            return Err(Error::AccessDenied);
        }
        let limits = policy.limits;
        if !(1..=cap::MAX_MESSAGES).contains(&limits.max_messages)
            || !(1..=cap::MAX_THREAD_DEPTH).contains(&limits.max_depth)
            || !(1..=cap::MAX_SORT_KEYS).contains(&limits.max_sort_keys)
            || !(1..=cap::MAX_SCRATCH_BYTES).contains(&limits.max_scratch_bytes)
            || !(1..=DAY_MS).contains(&policy.window_ms)
            || !(1..=MAX_COMMANDS_PER_WINDOW).contains(&policy.max_commands)
            || !(1..=MAX_BUCKETS_PER_TENANT).contains(&policy.max_buckets_per_tenant)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            policy,
            last_now_ms: 0,
            buckets: HashMap::new(),
        })
    }

    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        selected: Folder,
        snapshot: Snapshot<'_>,
        command: Command<'_>,
        now_ms: i64,
    ) -> Result<Admission, Error> {
        let authority = Authority {
            domain: user.domain_id(),
            user: user.user().get(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some() || mailbox.impersonator().is_some(),
            agent: user.agent_grant_id().is_some() || mailbox.agent_grant_id().is_some(),
            mailbox_actor: mailbox.actor().get(),
            mailbox_id: mailbox.mailbox().get(),
            mailbox_generation: mailbox.generation(),
            can_read: mailbox.authority().can_read(),
        };
        self.check(authority, selected, snapshot, command, now_ms)
    }

    fn check(
        &mut self,
        authority: Authority,
        selected: Folder,
        snapshot: Snapshot<'_>,
        command: Command<'_>,
        now_ms: i64,
    ) -> Result<Admission, Error> {
        authority.require_direct_user(self.tenant_id, selected, &snapshot)?;
        if now_ms < 0 || now_ms.checked_add(DAY_MS).is_none() {
            return Err(Error::InvalidTime);
        }
        if now_ms < self.last_now_ms {
            return Err(Error::ClockRegressed);
        }
        let expires = now_ms
            .checked_add(self.policy.window_ms)
            .ok_or(Error::InvalidTime)?;
        let user = authority.user;
        let limits = self.policy.limits;
        let data = snapshot.data;
        check_sizes(&data, limits, command)?;

        // Check rate before graph work. Commit only after the entire command
        // passes, so bad data cannot advance the shared time watermark.
        if let Some(bucket) = self.buckets.get(&user) {
            if bucket.len() >= self.policy.max_commands
                && bucket.first().is_some_and(|end| *end > now_ms)
            {
                return Err(Error::RateLimit);
            }
        } else if self.buckets.len() >= self.policy.max_buckets_per_tenant
            && self
                .buckets
                .values()
                .all(|b| b.last().is_some_and(|end| *end > now_ms))
        {
            return Err(Error::BucketLimit);
        }
        let admission = preflight(selected, data, limits, command)?;
        if let Some(bucket) = self.buckets.get_mut(&user) {
            bucket.retain(|end| *end > now_ms);
            // Each bucket reserves the entire policy capacity at creation.
            bucket.push(expires);
        } else {
            let mut bucket = Vec::new();
            bucket
                .try_reserve_exact(self.policy.max_commands)
                .map_err(|_| cap::Error::AllocationFailed)?;
            bucket.push(expires);
            self.buckets
                .try_reserve(1)
                .map_err(|_| cap::Error::AllocationFailed)?;
            if self.buckets.len() >= self.policy.max_buckets_per_tenant {
                self.buckets
                    .retain(|_, b| b.last().is_some_and(|end| *end > now_ms));
            }
            self.buckets.insert(user, bucket);
        }
        self.last_now_ms = now_ms;
        Ok(admission)
    }
}

// Reject unbounded counts and arithmetic inputs before reading a rate bucket.
fn check_sizes(
    data: &cap::Snapshot<'_>,
    limits: cap::Policy,
    command: Command<'_>,
) -> Result<(), cap::Error> {
    if data.mailbox_messages > limits.max_messages {
        return Err(cap::Error::MessageLimit);
    }
    if data.matched_messages > data.mailbox_messages {
        return Err(cap::Error::InvalidSnapshot);
    }
    if data.extra_scratch_bytes > limits.max_scratch_bytes {
        return Err(cap::Error::ScratchLimit);
    }
    match command {
        Command::Sort(tokens) => {
            let max_atoms = limits
                .max_sort_keys
                .checked_mul(2)
                .ok_or(cap::Error::Overflow)?;
            if tokens.is_empty() || tokens.len() > max_atoms {
                return Err(cap::Error::KeyLimit);
            }
        }
        Command::OrderedSubject(parents) => {
            if parents.len() != data.matched_messages {
                return Err(cap::Error::InvalidSnapshot);
            }
        }
        Command::References {
            links,
            placeholders,
        } => {
            if links.len() != data.matched_messages {
                return Err(cap::Error::InvalidSnapshot);
            }
            let nodes = links
                .len()
                .checked_add(placeholders)
                .ok_or(cap::Error::Overflow)?;
            if nodes > cap::MAX_THREAD_NODES {
                return Err(cap::Error::ReferenceLimit);
            }
            let mut total = 0usize;
            for row in links {
                if row.references.len() >= limits.max_depth {
                    return Err(cap::Error::DepthLimit);
                }
                if row.in_reply_to.is_some_and(|index| index >= nodes) {
                    return Err(cap::Error::InvalidSnapshot);
                }
                total = total
                    .checked_add(row.references.len())
                    .and_then(|n| n.checked_add(usize::from(row.in_reply_to.is_some())))
                    .ok_or(cap::Error::Overflow)?;
                if total > MAX_TOTAL_REFERENCES {
                    return Err(cap::Error::ReferenceLimit);
                }
            }
        }
    }
    Ok(())
}

fn preflight(
    selected: Folder,
    mut data: cap::Snapshot<'_>,
    limits: cap::Policy,
    command: Command<'_>,
) -> Result<Admission, Error> {
    let mut criteria = Vec::new();
    let mut chains = Vec::new();
    let request = match command {
        Command::Sort(tokens) => {
            criteria = parse_sort(tokens, limits, data.extra_scratch_bytes)?;
            cap::Command::Sort(&criteria)
        }
        Command::OrderedSubject(parents) => cap::Command::OrderedSubject(parents),
        Command::References {
            links,
            placeholders,
        } => {
            // The borrowed chain table lives alongside the graph. The cap
            // charges nodes, edges, traversal stack and output separately.
            data.extra_scratch_bytes =
                reserve(&mut chains, links.len(), data.extra_scratch_bytes, limits)?;
            for row in links {
                chains.push(if row.references.is_empty() {
                    row.in_reply_to.as_slice()
                } else {
                    row.references
                });
            }
            cap::Command::References {
                chains: &chains,
                placeholders,
            }
        }
    };
    let result = data.admit(selected, limits, request)?;
    Ok(Admission {
        criteria,
        depth: result.depth,
        scratch_bytes: result.scratch_bytes,
    })
}

fn reserve<T>(
    items: &mut Vec<T>,
    count: usize,
    extra: usize,
    limits: cap::Policy,
) -> Result<usize, Error> {
    let bytes = count
        .checked_mul(size_of::<T>())
        .and_then(|n| extra.checked_add(n))
        .ok_or(cap::Error::Overflow)?;
    if bytes > limits.max_scratch_bytes {
        return Err(cap::Error::ScratchLimit.into());
    }
    items
        .try_reserve_exact(count)
        .map_err(|_| cap::Error::AllocationFailed)?;
    Ok(bytes)
}

fn parse_sort(
    tokens: &[&str],
    limits: cap::Policy,
    extra: usize,
) -> Result<Vec<SortCriterion>, Error> {
    const KEYS: [(&str, SortKey); cap::MAX_SORT_KEYS] = [
        ("ARRIVAL", SortKey::Arrival),
        ("CC", SortKey::Cc),
        ("DATE", SortKey::Date),
        ("FROM", SortKey::From),
        ("SIZE", SortKey::Size),
        ("SUBJECT", SortKey::Subject),
        ("TO", SortKey::To),
    ];
    let count = tokens
        .iter()
        .filter(|token| !token.eq_ignore_ascii_case("REVERSE"))
        .count();
    if count > limits.max_sort_keys {
        return Err(cap::Error::KeyLimit.into());
    }
    let mut keys: Vec<SortCriterion> = Vec::new();
    // The cap already includes these criteria in its final charge.
    reserve(&mut keys, count, extra, limits)?;
    let mut tokens = tokens.iter();
    while let Some(mut atom) = tokens.next() {
        let reverse = atom.eq_ignore_ascii_case("REVERSE");
        if reverse {
            atom = tokens.next().ok_or(Error::InvalidSortKey)?;
        }
        let (_, key) = KEYS
            .into_iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(atom))
            .ok_or(Error::InvalidSortKey)?;
        if keys.iter().any(|prior| prior.key == key) {
            return Err(Error::DuplicateSortKey);
        }
        keys.push(SortCriterion { key, reverse });
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, EffectiveRights};
    use crate::idle_notify::FolderKey;
    use crate::shared_namespace::Grant;

    const FOLDER: Folder = Folder {
        tenant_id: 11,
        key: FolderKey {
            user_id: 22,
            mailbox_id: 33,
            tag_id: 44,
        },
    };
    const SORT: Command<'_> = Command::Sort(&["date"]);
    const GENERATION: Generation = Generation(7);

    fn actor() -> Authority {
        Authority {
            domain: Some(FOLDER.tenant_id),
            user: FOLDER.key.user_id,
            generation: GENERATION,
            guest: false,
            impersonated: false,
            agent: false,
            mailbox_actor: FOLDER.key.user_id,
            mailbox_id: FOLDER.key.mailbox_id,
            mailbox_generation: GENERATION,
            can_read: true,
        }
    }

    fn reader() -> EffectiveRights {
        evaluate(Grant::Active(&[Permission::Lookup, Permission::Read]), "")
    }

    fn snapshot(rights: &EffectiveRights, count: usize) -> Snapshot<'_> {
        Snapshot {
            eligible: true,
            generation: GENERATION,
            data: cap::Snapshot {
                folder: FOLDER,
                rights,
                mailbox_messages: count,
                matched_messages: count,
                extra_scratch_bytes: 0,
            },
        }
    }

    fn guard(policy: Policy) -> Guard {
        Guard::new(FOLDER.tenant_id, policy).unwrap()
    }

    fn check(policy: Policy, count: usize, command: Command<'_>) -> Result<Admission, Error> {
        guard(policy).check(actor(), FOLDER, snapshot(&reader(), count), command, 0)
    }

    #[test]
    fn authority_and_current_grant_precede_time_and_accounting() {
        let mut g = guard(Policy::default());
        let rights = reader();
        for a in [
            Authority {
                domain: None,
                ..actor()
            },
            Authority {
                domain: Some(12),
                ..actor()
            },
            Authority {
                guest: true,
                ..actor()
            },
            Authority {
                impersonated: true,
                ..actor()
            },
            Authority {
                agent: true,
                ..actor()
            },
            Authority {
                can_read: false,
                ..actor()
            },
            Authority {
                mailbox_actor: 23,
                ..actor()
            },
            Authority {
                mailbox_id: 34,
                ..actor()
            },
            Authority {
                mailbox_generation: Generation(8),
                ..actor()
            },
        ] {
            assert_eq!(
                g.check(a, FOLDER, snapshot(&rights, 0), SORT, -1),
                Err(Error::AccessDenied)
            );
        }
        let mut zero = snapshot(&rights, 0);
        zero.generation = Generation(0);
        let a = Authority {
            generation: Generation(0),
            mailbox_generation: Generation(0),
            ..actor()
        };
        assert_eq!(g.check(a, FOLDER, zero, SORT, 0), Err(Error::AccessDenied));
        let mut stale = snapshot(&rights, 0);
        stale.generation = Generation(6);
        let mut foreign = snapshot(&rights, 0);
        foreign.data.folder.key.tag_id = 45;
        let lookup = evaluate(Grant::Active(&[Permission::Lookup]), "");
        let read = evaluate(Grant::Active(&[Permission::Read]), "");
        for denied in [
            stale,
            foreign,
            Snapshot {
                eligible: false,
                ..snapshot(&rights, 0)
            },
            snapshot(&lookup, 0),
            snapshot(&read, 0),
        ] {
            assert_eq!(
                g.check(actor(), FOLDER, denied, SORT, 123),
                Err(Error::AccessDenied)
            );
        }
        assert!(g.buckets.is_empty());
        assert_eq!(g.last_now_ms, 0);
    }

    #[test]
    fn policy_rejects_zero_and_above_ceiling() {
        let p = Policy::default();
        assert!(matches!(Guard::new(0, p), Err(Error::AccessDenied)));
        for bad in [
            Policy { window_ms: 0, ..p },
            Policy {
                window_ms: DAY_MS + 1,
                ..p
            },
            Policy {
                max_commands: 0,
                ..p
            },
            Policy {
                max_commands: MAX_COMMANDS_PER_WINDOW + 1,
                ..p
            },
            Policy {
                max_buckets_per_tenant: 0,
                ..p
            },
            Policy {
                max_buckets_per_tenant: MAX_BUCKETS_PER_TENANT + 1,
                ..p
            },
        ] {
            assert!(matches!(Guard::new(1, bad), Err(Error::InvalidPolicy)));
        }
        for value in [0, usize::MAX] {
            for limits in [
                cap::Policy {
                    max_depth: value,
                    ..p.limits
                },
                cap::Policy {
                    max_messages: value,
                    ..p.limits
                },
                cap::Policy {
                    max_sort_keys: value,
                    ..p.limits
                },
                cap::Policy {
                    max_scratch_bytes: value,
                    ..p.limits
                },
            ] {
                assert!(matches!(
                    Guard::new(1, Policy { limits, ..p }),
                    Err(Error::InvalidPolicy)
                ));
            }
        }
    }

    #[test]
    fn sort_validates_every_atom_even_without_matches() {
        let sort = |tokens: &[&str]| check(Policy::default(), 0, Command::Sort(tokens));
        let result = sort(&[
            "reverse", "sUbJeCt", "ARRIVAL", "cc", "date", "from", "SIZE", "to",
        ])
        .unwrap();
        assert_eq!(result.criteria.len(), cap::MAX_SORT_KEYS);
        assert_eq!(
            result.criteria.first(),
            Some(&SortCriterion {
                key: SortKey::Subject,
                reverse: true
            })
        );
        assert!(result.criteria.iter().skip(1).all(|key| !key.reverse));
        assert_eq!(sort(&[]), Err(cap::Error::KeyLimit.into()));
        assert_eq!(
            sort(&["date", "REVERSE", "DaTe"]),
            Err(Error::DuplicateSortKey)
        );
        assert_eq!(
            sort(&["REVERSE", "reverse", "CC"]),
            Err(Error::InvalidSortKey)
        );
        assert_eq!(sort(&["size", "REVERSE"]), Err(Error::InvalidSortKey));
        for atom in [
            "",
            "UID",
            "TO ",
            "to\r\n",
            "cc\u{fe00}",
            "<private@example.invalid>",
        ] {
            let err = sort(&["DATE", atom]).unwrap_err();
            assert_eq!(format!("{err:?}"), "InvalidSortKey");
        }
    }

    #[test]
    fn full_message_set_and_snapshot_consistency_are_checked_before_work() {
        let mut policy = Policy::default();
        policy.limits.max_messages = 2;
        let mut g = guard(policy);
        let rights = reader();
        let mut data = snapshot(&rights, 0);
        data.data.mailbox_messages = 3;
        assert_eq!(
            g.check(actor(), FOLDER, data, SORT, 1),
            Err(cap::Error::MessageLimit.into())
        );
        let mut data = snapshot(&rights, 2);
        data.data.mailbox_messages = 1;
        assert_eq!(
            g.check(actor(), FOLDER, data, SORT, 1),
            Err(cap::Error::InvalidSnapshot.into())
        );
        assert!(g
            .check(actor(), FOLDER, snapshot(&rights, 2), SORT, 0)
            .is_ok());
        assert_eq!(
            check(policy, 2, Command::OrderedSubject(&[None])),
            Err(cap::Error::InvalidSnapshot.into())
        );
    }

    fn refs<'a>(links: &'a [Links<'a>], placeholders: usize) -> Command<'a> {
        Command::References {
            links,
            placeholders,
        }
    }

    fn ancestors(references: &[usize]) -> Links<'_> {
        Links {
            references,
            in_reply_to: None,
        }
    }

    fn reply(parent: usize) -> Links<'static> {
        Links {
            references: &[],
            in_reply_to: Some(parent),
        }
    }

    #[test]
    fn references_take_precedence_and_depth_spans_the_whole_graph() {
        let links = [
            Links {
                references: &[1],
                in_reply_to: Some(0),
            },
            reply(2),
            ancestors(&[3]),
        ];
        let mut p = Policy::default();
        p.limits.max_depth = 4;
        assert_eq!(check(p, 3, refs(&links, 1)).unwrap().depth, 4);
        p.limits.max_depth = 3;
        assert_eq!(
            check(p, 3, refs(&links, 1)),
            Err(cap::Error::DepthLimit.into())
        );
        assert_eq!(
            check(p, 3, Command::OrderedSubject(&[None, Some(0), Some(1)])),
            Err(cap::Error::DepthLimit.into())
        );
        let mut line = vec![Links::default()];
        line.extend((0..cap::MAX_THREAD_DEPTH).map(reply));
        let depth = |rows: &[Links<'_>]| {
            check(Policy::default(), rows.len(), refs(rows, 0)).map(|a| a.depth)
        };
        assert_eq!(depth(&line), Err(cap::Error::DepthLimit.into()));
        line.pop();
        assert_eq!(depth(&line), Ok(cap::MAX_THREAD_DEPTH));
    }

    #[test]
    fn cycles_include_disconnected_fallback_and_inferred_placeholder_edges() {
        let p = Policy::default();
        for (count, command) in [
            (1, refs(&[reply(0)], 0)),
            (3, refs(&[Links::default(), reply(2), ancestors(&[1])], 0)),
            (2, refs(&[ancestors(&[2, 3]), ancestors(&[3, 2])], 2)),
            (1, refs(&[ancestors(&[1, 1])], 1)),
        ] {
            assert_eq!(check(p, count, command), Err(cap::Error::Cycle.into()));
        }
        assert_eq!(
            check(p, 1, refs(&[reply(1)], 0)),
            Err(cap::Error::InvalidSnapshot.into())
        );
        assert_eq!(
            check(p, 1, refs(&[reply(1)], usize::MAX)),
            Err(cap::Error::Overflow.into())
        );
        assert_eq!(
            check(p, 1, refs(&[], 0)),
            Err(cap::Error::InvalidSnapshot.into())
        );
    }

    #[test]
    fn size_errors_precede_rate_denial_and_include_unused_fallback_indexes() {
        let mut g = guard(Policy {
            max_commands: 1,
            ..Policy::default()
        });
        let rights = reader();
        let mut run = |cmd, extra| {
            let mut s = snapshot(&rights, 1);
            s.data.extra_scratch_bytes = extra;
            g.check(actor(), FOLDER, s, cmd, 0).map(|_| ())
        };
        assert_eq!(run(SORT, 0), Ok(()));
        assert_eq!(run(SORT, usize::MAX), Err(cap::Error::ScratchLimit.into()));
        let links = [Links {
            references: &[1],
            in_reply_to: Some(2),
        }];
        assert_eq!(
            run(refs(&links, usize::MAX), 0),
            Err(cap::Error::Overflow.into())
        );
        assert_eq!(
            run(refs(&links, 1), 0),
            Err(cap::Error::InvalidSnapshot.into())
        );
        assert_eq!(run(SORT, 0), Err(Error::RateLimit));
    }

    #[test]
    fn scratch_includes_chain_table_and_variable_storage_without_double_charging_keys() {
        let rights = reader();
        let keys = [SortCriterion {
            key: SortKey::Date,
            reverse: false,
        }];
        let parents = [Some(1), None];
        let chains: [&[usize]; 2] = [&[1], &[]];
        for (cmd, baseline, table) in [
            (SORT, cap::Command::Sort(&keys), 0),
            (
                refs(&[reply(1), Links::default()], 0),
                cap::Command::References {
                    chains: &chains,
                    placeholders: 0,
                },
                std::mem::size_of_val(&chains),
            ),
            (
                Command::OrderedSubject(&parents),
                cap::Command::OrderedSubject(&parents),
                0,
            ),
        ] {
            let mut p = Policy::default();
            let fixed = snapshot(&rights, 2)
                .data
                .admit(FOLDER, p.limits, baseline)
                .unwrap()
                .scratch_bytes
                + table;
            p.limits.max_scratch_bytes = fixed + 37;
            let run = |extra| {
                let mut s = snapshot(&rights, 2);
                s.data.extra_scratch_bytes = extra;
                guard(p)
                    .check(actor(), FOLDER, s, cmd, 0)
                    .map(|a| a.scratch_bytes)
            };
            assert_eq!(run(37), Ok(fixed + 37));
            assert_eq!(run(38), Err(cap::Error::ScratchLimit.into()));
            assert_eq!(run(usize::MAX), Err(cap::Error::ScratchLimit.into()));
        }
    }

    #[test]
    fn rolling_expiry_and_bucket_reuse_are_atomic_across_users_and_commands() {
        let mut g = guard(Policy {
            max_commands: 2,
            max_buckets_per_tenant: 1,
            window_ms: 10,
            ..Policy::default()
        });
        let rights = reader();
        let mut run = |user, tag, cmd, now| {
            let mut s = snapshot(&rights, 0);
            s.data.folder.key.user_id = user;
            s.data.folder.key.tag_id = tag;
            let a = Authority {
                user,
                mailbox_actor: user,
                ..actor()
            };
            g.check(a, s.data.folder, s, cmd, now).map(|_| ())
        };
        let thread = refs(&[], 0);
        assert_eq!(run(1, 1, SORT, 0), Ok(()));
        assert_eq!(run(1, 2, thread, 6), Ok(()));
        assert_eq!(run(1, 3, SORT, 9), Err(Error::RateLimit));
        assert_eq!(run(2, 1, SORT, 9), Err(Error::BucketLimit));
        assert_eq!(run(1, 1, SORT, 10), Ok(()));
        assert_eq!(run(1, 2, thread, 15), Err(Error::RateLimit));
        assert_eq!(run(1, 1, SORT, 16), Ok(()));
        assert_eq!(run(2, 1, SORT, 25), Err(Error::BucketLimit));
        assert_eq!(run(2, 1, SORT, 26), Ok(()));
        assert_eq!(g.buckets.len(), 1);
        assert!(!g.buckets.contains_key(&1));
    }

    #[test]
    fn rejected_commands_never_advance_time_or_spend_slots() {
        let mut g = guard(Policy {
            max_commands: 1,
            ..Policy::default()
        });
        let rights = reader();
        let mut run = |cmd, now| {
            g.check(actor(), FOLDER, snapshot(&rights, 1), cmd, now)
                .map(|_| ())
        };
        for now in [-1, i64::MAX - DAY_MS + 1, i64::MAX] {
            assert_eq!(run(SORT, now), Err(Error::InvalidTime));
        }
        let cyclic = [reply(0)];
        assert_eq!(run(refs(&cyclic, 0), 500), Err(cap::Error::Cycle.into()));
        assert_eq!(run(SORT, 10), Ok(()));
        assert_eq!(run(SORT, 9), Err(Error::ClockRegressed));
        assert_eq!(run(SORT, 10), Err(Error::RateLimit));
        assert_eq!(run(SORT, i64::MAX - DAY_MS), Ok(()));
    }
}
