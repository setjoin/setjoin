//! Per-command RFC 5256 preflight for a selected folder. Supply fresh ACLs,
//! counts and resolved links from the same snapshot. No mailbox lookups,
//! shared counters, header parsing or changes to the selection.
//!
//! Check the complete REFERENCES graph before dropping links or pruning
//! placeholders. The projection must still enforce its final depth after
//! subject merging. Discard admission if the selection or snapshot changes.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
use crate::notify_event_guard::Folder;
use crate::shared_namespace::Permission;
use crate::sort_collation_plan::SortRow;
pub use crate::sort_collation_plan::{MAX_ROWS as MAX_MESSAGES, MAX_SORT_KEYS};
use crate::sort_thread::{SortCriterion, ThreadNode};
pub use crate::sort_thread::{MAX_THREAD_DEPTH, MAX_THREAD_NODES};
use crate::thread_references_plan::MAX_TOTAL_REFERENCES;
use std::mem::size_of;

pub const MAX_SCRATCH_BYTES: usize = 16 * 1024 * 1024;
/// In ORDEREDSUBJECT the first message is the parent of all later ones.
pub const MAX_ORDERED_SUBJECT_DEPTH: usize = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_messages: usize,
    pub max_sort_keys: usize,
    /// Levels including the root. An empty forest has depth zero.
    pub max_depth: usize,
    pub max_scratch_bytes: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_messages: MAX_MESSAGES,
            max_sort_keys: MAX_SORT_KEYS,
            max_depth: MAX_THREAD_DEPTH,
            max_scratch_bytes: MAX_SCRATCH_BYTES,
        }
    }
}

pub struct Snapshot<'a> {
    pub folder: Folder,
    pub rights: &'a EffectiveRights,
    /// All unexpunged messages before SEARCH, even for an empty result.
    pub mailbox_messages: usize,
    pub matched_messages: usize,
    /// Trusted upper bound for additional work buffers, including variable
    /// header and collation data. Include any projection storage beyond the
    /// fixed charges in this guard. Never take a client estimate.
    pub extra_scratch_bytes: usize,
}

#[derive(Clone, Copy)]
pub enum Command<'a> {
    /// Count repeated criteria separately. REVERSE belongs to its criterion.
    Sort(&'a [SortCriterion]),
    /// One complete oldest-to-newest ancestor chain per match, using the
    /// first In-Reply-To ID only when References has no IDs. Resolve IDs once,
    /// with matches numbered from zero and missing containers numbered
    /// consecutively after them. Retain competing inferences and duplicates.
    References {
        chains: &'a [&'a [usize]],
        placeholders: usize,
    },
    /// One zero-based parent index per match, or None for a group root.
    OrderedSubject(&'a [Option<usize>]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    pub scratch_bytes: usize,
    /// Zero for SORT or an empty forest.
    pub depth: usize,
}

/// No names, identifiers, counts or header values in denials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    InvalidPolicy,
    InvalidSnapshot,
    MessageLimit,
    KeyLimit,
    ReferenceLimit,
    DepthLimit,
    Cycle,
    ScratchLimit,
    Overflow,
    AllocationFailed,
}

impl Snapshot<'_> {
    /// Supply the authenticated selection independently of the snapshot.
    pub fn admit(
        &self,
        selected: Folder,
        policy: Policy,
        command: Command<'_>,
    ) -> Result<Admission, Error> {
        if selected.tenant_id <= 0
            || selected.key.user_id <= 0
            || selected.key.mailbox_id <= 0
            || selected.key.tag_id <= 0
            || self.folder != selected
            || !self.rights.allows(Permission::Read)
        {
            return Err(Error::AccessDenied);
        }
        if !(1..=MAX_MESSAGES).contains(&policy.max_messages)
            || !(1..=MAX_SORT_KEYS).contains(&policy.max_sort_keys)
            || !(1..=MAX_THREAD_DEPTH).contains(&policy.max_depth)
            || !(1..=MAX_SCRATCH_BYTES).contains(&policy.max_scratch_bytes)
        {
            return Err(Error::InvalidPolicy);
        }
        if self.mailbox_messages > policy.max_messages {
            return Err(Error::MessageLimit);
        }
        if self.matched_messages > self.mailbox_messages {
            return Err(Error::InvalidSnapshot);
        }

        let mut scratch = Scratch {
            bytes: self.extra_scratch_bytes,
            limit: policy.max_scratch_bytes,
        };
        let depth = match command {
            Command::Sort(keys) => {
                if keys.is_empty() || keys.len() > policy.max_sort_keys {
                    return Err(Error::KeyLimit);
                }
                // Criteria, sequence ordering, prepared row (four text key
                // buffers and result number), and the output number vector.
                scratch.charge::<SortCriterion>(keys.len())?;
                scratch.charge::<&SortRow<'_>>(self.matched_messages)?;
                scratch.charge::<(&SortRow<'_>, [Vec<u8>; 4], u32)>(self.matched_messages)?;
                scratch.charge::<u32>(self.matched_messages)?;
                0
            }
            Command::References {
                chains,
                placeholders,
            } => self.thread(
                chains.iter().copied(),
                placeholders,
                policy.max_depth,
                &mut scratch,
            )?,
            Command::OrderedSubject(parents) => self.thread(
                parents.iter().map(Option::as_slice),
                0,
                policy.max_depth.min(MAX_ORDERED_SUBJECT_DEPTH),
                &mut scratch,
            )?,
        };
        Ok(Admission {
            scratch_bytes: scratch.bytes,
            depth,
        })
    }

    fn thread<'a>(
        &self,
        chains: impl ExactSizeIterator<Item = &'a [usize]> + Clone,
        placeholders: usize,
        limit: usize,
        scratch: &mut Scratch,
    ) -> Result<usize, Error> {
        if chains.len() != self.matched_messages {
            return Err(Error::InvalidSnapshot);
        }
        let count = chains
            .len()
            .checked_add(placeholders)
            .ok_or(Error::Overflow)?;
        if count > MAX_THREAD_NODES {
            return Err(Error::ReferenceLimit);
        }
        // Bound all work and storage before following any supplied index.
        let mut links = 0usize;
        for chain in chains.clone() {
            if chain.len() >= limit {
                return Err(Error::DepthLimit);
            }
            links = links.checked_add(chain.len()).ok_or(Error::Overflow)?;
            if links > MAX_TOTAL_REFERENCES {
                return Err(Error::ReferenceLimit);
            }
        }
        if placeholders > links {
            return Err(Error::InvalidSnapshot);
        }
        scratch.charge::<Node>(count)?;
        scratch.charge::<Edge>(links)?;
        scratch.charge::<usize>(count)?;
        scratch.charge::<ThreadNode>(count)?;

        let mut nodes = reserved(count)?;
        nodes.resize(count, Node::default());
        let mut edges = reserved(links)?;
        for (mut child, chain) in chains.enumerate() {
            // Each adjacent pair is an edge, even if another message
            // suggests a different parent for the same container.
            for &parent in chain.iter().rev() {
                let target = nodes.get_mut(child).ok_or(Error::InvalidSnapshot)?;
                target.incoming = target.incoming.checked_add(1).ok_or(Error::Overflow)?;
                let source = nodes.get_mut(parent).ok_or(Error::InvalidSnapshot)?;
                edges.push(Edge {
                    child,
                    next: source.first.replace(edges.len()),
                });
                child = parent;
            }
        }
        if nodes
            .iter()
            .skip(self.matched_messages)
            .any(|node| node.first.is_none())
        {
            return Err(Error::InvalidSnapshot);
        }
        longest_path(&mut nodes, &edges, limit)
    }
}

struct Scratch {
    bytes: usize,
    limit: usize,
}

impl Scratch {
    fn charge<T>(&mut self, count: usize) -> Result<(), Error> {
        let bytes = count.checked_mul(size_of::<T>()).ok_or(Error::Overflow)?;
        self.bytes = self.bytes.checked_add(bytes).ok_or(Error::Overflow)?;
        if self.bytes > self.limit {
            return Err(Error::ScratchLimit);
        }
        Ok(())
    }
}

fn reserved<T>(count: usize) -> Result<Vec<T>, Error> {
    let mut items = Vec::new();
    items
        .try_reserve_exact(count)
        .map_err(|_| Error::AllocationFailed)?;
    Ok(items)
}

#[derive(Clone, Default)]
struct Node {
    first: Option<usize>,
    incoming: usize,
    depth: usize,
}

struct Edge {
    child: usize,
    next: Option<usize>,
}

// Kahn's algorithm visits each edge once. A node becomes ready only after
// its deepest parent has contributed. Any remainder contains a cycle.
fn longest_path(nodes: &mut [Node], edges: &[Edge], limit: usize) -> Result<usize, Error> {
    let mut ready = reserved(nodes.len())?;
    for (index, node) in nodes.iter_mut().enumerate() {
        if node.incoming == 0 {
            node.depth = 1;
            ready.push(index);
        }
    }
    let mut remaining = nodes.len();
    let mut depth = 0;
    while let Some(index) = ready.pop() {
        remaining = remaining.checked_sub(1).ok_or(Error::InvalidSnapshot)?;
        let parent = nodes.get(index).ok_or(Error::InvalidSnapshot)?;
        depth = depth.max(parent.depth);
        if depth > limit {
            return Err(Error::DepthLimit);
        }
        let next_depth = parent.depth.checked_add(1).ok_or(Error::Overflow)?;
        let mut link = parent.first;
        while let Some(offset) = link {
            let edge = edges.get(offset).ok_or(Error::InvalidSnapshot)?;
            let child = nodes.get_mut(edge.child).ok_or(Error::InvalidSnapshot)?;
            child.depth = child.depth.max(next_depth);
            child.incoming = child
                .incoming
                .checked_sub(1)
                .ok_or(Error::InvalidSnapshot)?;
            if child.incoming == 0 {
                ready.push(edge.child);
            }
            link = edge.next;
        }
    }
    if remaining != 0 {
        return Err(Error::Cycle);
    }
    Ok(depth)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::evaluate;
    use crate::idle_notify::FolderKey;
    use crate::shared_namespace::Grant;
    use crate::sort_thread::SortKey;

    const FOLDER: Folder = Folder {
        tenant_id: 1,
        key: FolderKey {
            user_id: 2,
            mailbox_id: 3,
            tag_id: 4,
        },
    };
    const KEY: SortCriterion = SortCriterion {
        key: SortKey::Subject,
        reverse: true,
    };

    fn reader() -> EffectiveRights {
        evaluate(Grant::Active(&[Permission::Read]), "")
    }

    fn snapshot(rights: &EffectiveRights, count: usize) -> Snapshot<'_> {
        Snapshot {
            folder: FOLDER,
            rights,
            mailbox_messages: count,
            matched_messages: count,
            extra_scratch_bytes: 0,
        }
    }

    fn references<'a>(chains: &'a [&'a [usize]], placeholders: usize) -> Command<'a> {
        Command::References {
            chains,
            placeholders,
        }
    }

    #[test]
    fn scope_and_read_precede_policy_counts_and_links() {
        let rights = reader();
        let mut snap = snapshot(&rights, usize::MAX);
        let bad_policy = Policy {
            max_depth: 0,
            ..Policy::default()
        };
        let invalid = references(&[&[usize::MAX]], usize::MAX);
        let key = FOLDER.key;
        for foreign in [
            Folder {
                tenant_id: 5,
                ..FOLDER
            },
            Folder {
                key: FolderKey { user_id: 5, ..key },
                ..FOLDER
            },
            Folder {
                key: FolderKey {
                    mailbox_id: 5,
                    ..key
                },
                ..FOLDER
            },
            Folder {
                key: FolderKey { tag_id: 5, ..key },
                ..FOLDER
            },
        ] {
            assert_eq!(
                snap.admit(foreign, bad_policy, invalid),
                Err(Error::AccessDenied)
            );
        }
        snap.folder.tenant_id = 0;
        assert_eq!(
            snap.admit(snap.folder, bad_policy, invalid),
            Err(Error::AccessDenied)
        );
        for denied in [
            evaluate(Grant::Revoked, ""),
            evaluate(
                Grant::Active(&[Permission::Administer, Permission::Lookup]),
                "",
            ),
            evaluate(Grant::Active(&[Permission::Read]), "-r"),
        ] {
            let snap = snapshot(&denied, usize::MAX);
            for command in [Command::Sort(&[]), invalid, Command::OrderedSubject(&[])] {
                assert_eq!(
                    snap.admit(FOLDER, bad_policy, command),
                    Err(Error::AccessDenied)
                );
            }
        }
    }

    #[test]
    fn rejects_invalid_limits_even_on_empty_results() {
        let rights = reader();
        let snap = snapshot(&rights, 0);
        let defaults = Policy::default();
        for value in [0, usize::MAX] {
            for policy in [
                Policy {
                    max_messages: value,
                    ..defaults
                },
                Policy {
                    max_sort_keys: value,
                    ..defaults
                },
                Policy {
                    max_depth: value,
                    ..defaults
                },
                Policy {
                    max_scratch_bytes: value,
                    ..defaults
                },
            ] {
                assert_eq!(
                    snap.admit(FOLDER, policy, references(&[], 0)),
                    Err(Error::InvalidPolicy)
                );
            }
        }
    }

    #[test]
    fn full_mailbox_is_charged_even_when_search_matches_nothing() {
        let rights = reader();
        let mut snap = snapshot(&rights, 0);
        let policy = Policy {
            max_messages: 8,
            ..Policy::default()
        };
        for command in [
            Command::Sort(&[KEY]),
            references(&[], 0),
            Command::OrderedSubject(&[]),
        ] {
            snap.mailbox_messages = 8;
            assert_eq!(snap.admit(FOLDER, policy, command).map(|a| a.depth), Ok(0));
            snap.mailbox_messages = 9;
            assert_eq!(
                snap.admit(FOLDER, policy, command),
                Err(Error::MessageLimit)
            );
        }
        snap.mailbox_messages = 0;
        snap.matched_messages = 1;
        assert_eq!(
            snap.admit(FOLDER, policy, Command::Sort(&[KEY])),
            Err(Error::InvalidSnapshot)
        );
    }

    #[test]
    fn repeated_and_reversed_keys_consume_slots() {
        let rights = reader();
        let snap = snapshot(&rights, MAX_MESSAGES);
        let policy = Policy::default();
        let sort = |keys: &[SortCriterion]| snap.admit(FOLDER, policy, Command::Sort(keys));
        assert_eq!(sort(&[]), Err(Error::KeyLimit));
        assert_eq!(sort(&[KEY; MAX_SORT_KEYS]).map(|a| a.depth), Ok(0));
        assert_eq!(sort(&[KEY; MAX_SORT_KEYS + 1]), Err(Error::KeyLimit));
        let one = Policy {
            max_sort_keys: 1,
            ..policy
        };
        assert_eq!(
            snap.admit(FOLDER, one, Command::Sort(&[KEY; 2])),
            Err(Error::KeyLimit)
        );
    }

    #[test]
    fn reference_depth_includes_missing_ancestors_and_competing_paths() {
        let rights = reader();
        // Both messages infer a parent for 1. The longer route is
        // placeholder 4 -> 3 -> 1 -> 0 (or 2). No single list is that long.
        let snap = snapshot(&rights, 4);
        let command = references(&[&[3, 1], &[], &[4, 1], &[4]], 1);
        let mut policy = Policy {
            max_depth: 4,
            ..Policy::default()
        };
        assert_eq!(snap.admit(FOLDER, policy, command).map(|a| a.depth), Ok(4));
        policy.max_depth = 3;
        assert_eq!(snap.admit(FOLDER, policy, command), Err(Error::DepthLimit));
        assert_eq!(
            snapshot(&rights, 1).admit(FOLDER, policy, references(&[&[1, 2, 3]], 3)),
            Err(Error::DepthLimit)
        );
    }

    #[test]
    fn reference_limit_applies_to_the_entire_path_across_messages() {
        let rights = reader();
        let parents: Vec<_> = (0..MAX_THREAD_DEPTH).collect();
        let mut chains: Vec<&[usize]> = vec![&[]];
        chains.extend(parents.iter().map(std::slice::from_ref));
        let check = |chains: &[&[usize]]| {
            snapshot(&rights, chains.len())
                .admit(FOLDER, Policy::default(), references(chains, 0))
                .map(|a| a.depth)
        };
        assert_eq!(check(&chains), Err(Error::DepthLimit));
        chains.pop();
        assert_eq!(check(&chains), Ok(MAX_THREAD_DEPTH));
    }

    #[test]
    fn refuses_self_disconnected_and_inferred_cycles() {
        let rights = reader();
        let check =
            |count, command| snapshot(&rights, count).admit(FOLDER, Policy::default(), command);
        assert_eq!(check(1, references(&[&[0]], 0)), Err(Error::Cycle));
        assert_eq!(
            check(3, references(&[&[], &[2], &[1]], 0)),
            Err(Error::Cycle)
        );
        assert_eq!(
            check(2, references(&[&[2, 3], &[3, 2]], 2)),
            Err(Error::Cycle)
        );
        assert_eq!(
            check(2, Command::OrderedSubject(&[Some(1), Some(0)])),
            Err(Error::Cycle)
        );
    }

    #[test]
    fn ordered_subject_allows_siblings_but_no_grandchildren() {
        let rights = reader();
        let snap = snapshot(&rights, 3);
        let siblings = Command::OrderedSubject(&[Some(1), None, Some(1)]);
        let policy = Policy::default();
        assert_eq!(snap.admit(FOLDER, policy, siblings).map(|a| a.depth), Ok(2));
        let nested = Command::OrderedSubject(&[None, Some(0), Some(1)]);
        assert_eq!(snap.admit(FOLDER, policy, nested), Err(Error::DepthLimit));
        let roots_only = Policy {
            max_depth: 1,
            ..policy
        };
        assert_eq!(
            snap.admit(FOLDER, roots_only, siblings),
            Err(Error::DepthLimit)
        );
    }

    #[test]
    fn rejects_incomplete_graphs_invalid_indices_and_excess_work() {
        let rights = reader();
        let check = |command| snapshot(&rights, 1).admit(FOLDER, Policy::default(), command);
        for invalid in [
            references(&[], 0),
            references(&[&[usize::MAX]], 0),
            references(&[&[]], 1),
            Command::OrderedSubject(&[Some(1)]),
        ] {
            assert_eq!(check(invalid), Err(Error::InvalidSnapshot));
        }
        assert_eq!(check(references(&[&[]], usize::MAX)), Err(Error::Overflow));
        assert_eq!(
            check(references(&[&[]], MAX_THREAD_NODES)),
            Err(Error::ReferenceLimit)
        );
        let chains = vec![&[0, 1, 2][..]; MAX_MESSAGES];
        assert_eq!(
            snapshot(&rights, MAX_MESSAGES).admit(
                FOLDER,
                Policy::default(),
                references(&chains, 0)
            ),
            Err(Error::ReferenceLimit)
        );
    }

    #[test]
    fn scratch_charges_fixed_and_variable_bytes_before_traversal() {
        let rights = reader();
        for command in [
            Command::Sort(&[KEY]),
            references(&[&[1], &[]], 0),
            Command::OrderedSubject(&[Some(1), None]),
        ] {
            let mut snap = snapshot(&rights, 2);
            let mut policy = Policy::default();
            let fixed = snap.admit(FOLDER, policy, command).unwrap().scratch_bytes;
            assert!(fixed > 0);
            snap.extra_scratch_bytes = 50;
            policy.max_scratch_bytes = fixed + 50;
            assert_eq!(
                snap.admit(FOLDER, policy, command).map(|a| a.scratch_bytes),
                Ok(fixed + 50)
            );
            snap.extra_scratch_bytes = 51;
            assert_eq!(
                snap.admit(FOLDER, policy, command),
                Err(Error::ScratchLimit)
            );
            snap.extra_scratch_bytes = usize::MAX;
            assert_eq!(snap.admit(FOLDER, policy, command), Err(Error::Overflow));
        }
        let snap = snapshot(&rights, 1);
        let policy = Policy {
            max_scratch_bytes: 1,
            ..Policy::default()
        };
        assert_eq!(
            snap.admit(FOLDER, policy, references(&[&[usize::MAX]], 0)),
            Err(Error::ScratchLimit)
        );
    }
}
