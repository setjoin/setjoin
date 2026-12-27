//! Plan pruning from a consistent snapshot of resolved Git objects and Drive
//! storage. The caller supplies all roots and aggregates holds by digest.
//! Candidates still need the global blob GC's live reference and hold checks
//! under lock before deletion. This module performs no I/O.
#![forbid(unsafe_code)]

use crate::git_pack_index::ObjectId;
use std::collections::{BTreeMap, BTreeSet};

/// Bare SHA-256 of stored bytes, independent of Git's typed object header.
pub type BlobDigest = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitObject {
    pub digest: BlobDigest,
    pub links: GitLinks,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitLinks {
    Commit {
        tree: ObjectId,
        parents: Vec<ObjectId>,
    },
    /// Local subtrees and file blobs.
    Tree(Vec<ObjectId>),
    /// A pointer file has its own stored digest as well as the LFS payload.
    Blob { lfs: Option<BlobDigest> },
    /// Annotated tags can point to other tags.
    Tag(ObjectId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredBlob {
    pub size_bytes: u64,
    /// Storage creation time in Unix seconds, independent of commit dates.
    pub created_at_secs: u64,
    pub legal_hold: bool,
}

#[derive(Debug, Default)]
pub struct GcRoots {
    pub refs: Vec<ObjectId>,
    pub branches: Vec<ObjectId>,
    pub tags: Vec<ObjectId>,
    /// Direct storage roots, including LFS uploads without a pointer yet.
    pub in_flight_uploads: BTreeSet<BlobDigest>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GcError {
    MissingObject(ObjectId),
    MissingBlob(BlobDigest),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct GcPlan {
    /// Includes temporary roots and their dependencies. Held blobs are
    /// independently protected and never appear in either output collection.
    pub marked: BTreeSet<BlobDigest>,
    /// Unique physical blobs in ascending digest order.
    pub sweep_candidates: Vec<BlobDigest>,
    pub reclaimed_bytes: u128,
}

#[derive(Default)]
struct Worklist {
    pending: Vec<ObjectId>,
    seen: BTreeSet<ObjectId>,
}

impl Worklist {
    // Different Git objects can store identical bytes but have different
    // outgoing edges. Deduplicate traversal by Git ID, accounting by digest.
    fn enqueue(&mut self, id: ObjectId) {
        if self.seen.insert(id) {
            self.pending.push(id);
        }
    }
}

/// A blob becomes eligible at age `grace_window_secs`. A future timestamp
/// always defers collection, even with zero grace. Retain older dependencies
/// of recent, uploading and held objects so their histories remain usable.
/// Missing mappings on a live path abort the plan instead of pruning blindly.
pub fn plan_gc(
    objects: &BTreeMap<ObjectId, GitObject>,
    blobs: &BTreeMap<BlobDigest, StoredBlob>,
    roots: &GcRoots,
    now_secs: u64,
    grace_window_secs: u64,
) -> Result<GcPlan, GcError> {
    let mut plan = GcPlan::default();
    let mut work = Worklist::default();
    for &id in roots.refs.iter().chain(&roots.branches).chain(&roots.tags) {
        work.enqueue(id);
    }

    for (&digest, blob) in blobs {
        let recent = now_secs
            .checked_sub(blob.created_at_secs)
            .is_none_or(|age| age < grace_window_secs);
        if !blob.legal_hold && (recent || roots.in_flight_uploads.contains(&digest)) {
            plan.marked.insert(digest);
        }
    }
    // Seed every Git alias of a protected digest before following any edges.
    for (&id, object) in objects {
        let blob = blobs
            .get(&object.digest)
            .ok_or(GcError::MissingBlob(object.digest))?;
        if blob.legal_hold || plan.marked.contains(&object.digest) {
            work.enqueue(id);
        }
    }

    let mut mark = |digest| -> Result<(), GcError> {
        let blob = blobs.get(&digest).ok_or(GcError::MissingBlob(digest))?;
        if !blob.legal_hold {
            plan.marked.insert(digest);
        }
        Ok(())
    };
    while let Some(id) = work.pending.pop() {
        let object = objects.get(&id).ok_or(GcError::MissingObject(id))?;
        mark(object.digest)?;
        match &object.links {
            GitLinks::Commit { tree, parents } => {
                work.enqueue(*tree);
                for &parent in parents {
                    work.enqueue(parent);
                }
            }
            GitLinks::Tree(entries) => {
                for &entry in entries {
                    work.enqueue(entry);
                }
            }
            GitLinks::Blob { lfs: Some(digest) } => mark(*digest)?,
            GitLinks::Blob { lfs: None } => {}
            GitLinks::Tag(target) => work.enqueue(*target),
        }
    }

    for (&digest, blob) in blobs {
        if !blob.legal_hold && !plan.marked.contains(&digest) {
            plan.sweep_candidates.push(digest);
            // Even a usize-sized inventory of u64 lengths fits in u128.
            plan.reclaimed_bytes = plan
                .reclaimed_bytes
                .saturating_add(u128::from(blob.size_bytes));
        }
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_version_graph::Oid;

    fn id(n: u8) -> ObjectId {
        ObjectId::Sha1([n; 20])
    }

    fn object(n: u8, links: GitLinks) -> GitObject {
        GitObject {
            digest: [n; 32],
            links,
        }
    }

    fn stored(created_at_secs: u64) -> StoredBlob {
        StoredBlob {
            size_bytes: 10,
            created_at_secs,
            legal_hold: false,
        }
    }

    #[test]
    fn all_roots_cover_merge_parents_nested_trees_pointers_and_payloads() {
        let commit = |n, tree, parents| object(n, GitLinks::Commit { tree, parents });
        let objects = BTreeMap::from([
            (id(1), commit(1, id(4), vec![id(2), id(3)])),
            (id(2), commit(2, id(4), vec![])),
            (id(3), commit(3, id(4), vec![])),
            (id(4), object(4, GitLinks::Tree(vec![id(5)]))),
            (id(5), object(5, GitLinks::Tree(vec![id(6)]))),
            (id(6), object(6, GitLinks::Blob { lfs: Some([7; 32]) })),
            (id(8), object(8, GitLinks::Tag(id(9)))),
            (id(9), object(9, GitLinks::Blob { lfs: None })),
            (id(10), object(10, GitLinks::Blob { lfs: None })),
            (
                id(12),
                object(
                    12,
                    GitLinks::Blob {
                        lfs: Some([13; 32]),
                    },
                ),
            ),
        ]);
        let blobs = (1..=13).map(|n| ([n; 32], stored(0))).collect();
        let roots = GcRoots {
            refs: vec![id(10)],
            branches: vec![id(1)],
            tags: vec![id(8)],
            in_flight_uploads: BTreeSet::from([[11; 32]]),
        };
        let plan = plan_gc(&objects, &blobs, &roots, 100, 10).unwrap();
        assert_eq!(plan.marked, (1..=11).map(|n| [n; 32]).collect());
        assert_eq!(plan.sweep_candidates, [[12; 32], [13; 32]]);
        assert_eq!(plan.reclaimed_bytes, 20);
    }

    #[test]
    fn held_objects_are_never_marked_or_swept_and_preserve_dependencies() {
        let held = StoredBlob {
            legal_hold: true,
            ..stored(0)
        };
        let objects = BTreeMap::from([
            (id(1), object(1, GitLinks::Tree(vec![id(2)]))),
            (id(2), object(2, GitLinks::Blob { lfs: Some([3; 32]) })),
            (id(4), object(4, GitLinks::Blob { lfs: None })),
        ]);
        let blobs = BTreeMap::from([
            ([1; 32], held),
            ([2; 32], stored(0)),
            ([3; 32], held),
            ([4; 32], held),
        ]);
        let roots = GcRoots {
            refs: vec![id(4)],
            in_flight_uploads: BTreeSet::from([[3; 32]]),
            ..GcRoots::default()
        };
        let plan = plan_gc(&objects, &blobs, &roots, 100, 10).unwrap();
        assert_eq!(plan.marked, BTreeSet::from([[2; 32]]));
        assert!(plan.sweep_candidates.is_empty());
        assert_eq!(plan.reclaimed_bytes, 0);
    }

    #[test]
    fn recent_and_uploading_pointers_keep_old_payloads_alive() {
        let objects = BTreeMap::from([
            (id(1), object(1, GitLinks::Blob { lfs: Some([2; 32]) })),
            (id(3), object(3, GitLinks::Blob { lfs: Some([4; 32]) })),
        ]);
        let blobs = BTreeMap::from([
            ([1; 32], stored(91)),
            ([2; 32], stored(0)),
            ([3; 32], stored(0)),
            ([4; 32], stored(0)),
            ([5; 32], stored(90)),
        ]);
        let roots = GcRoots {
            in_flight_uploads: BTreeSet::from([[3; 32]]),
            ..GcRoots::default()
        };
        let plan = plan_gc(&objects, &blobs, &roots, 100, 10).unwrap();
        assert_eq!(plan.sweep_candidates, [[5; 32]]);
        let expired = plan_gc(&objects, &blobs, &roots, 101, 10).unwrap();
        assert_eq!(expired.sweep_candidates, [[1; 32], [2; 32], [5; 32]]);
    }

    #[test]
    fn rollback_defers_future_blobs_even_with_zero_grace() {
        let blobs = BTreeMap::from([([1; 32], stored(u64::MAX)), ([2; 32], stored(0))]);
        let plan = plan_gc(&BTreeMap::new(), &blobs, &GcRoots::default(), 0, 0).unwrap();
        assert_eq!(plan.sweep_candidates, [[2; 32]]);
        assert_eq!(plan.marked, BTreeSet::from([[1; 32]]));
    }

    #[test]
    fn shared_bytes_do_not_hide_edges_or_inflate_large_totals() {
        let objects = BTreeMap::from([
            (id(1), object(1, GitLinks::Blob { lfs: None })),
            (id(2), object(1, GitLinks::Tree(vec![id(3)]))),
            (id(3), object(3, GitLinks::Blob { lfs: None })),
            (id(4), object(4, GitLinks::Blob { lfs: None })),
            (id(5), object(4, GitLinks::Blob { lfs: None })),
        ]);
        let large = StoredBlob {
            size_bytes: u64::MAX,
            ..stored(0)
        };
        let blobs = BTreeMap::from([
            ([6; 32], large),
            ([4; 32], large),
            ([3; 32], stored(0)),
            ([1; 32], stored(0)),
        ]);
        let mut roots = GcRoots {
            refs: vec![id(2), id(1), id(1)],
            ..GcRoots::default()
        };
        let plan = plan_gc(&objects, &blobs, &roots, 1, 0).unwrap();
        assert_eq!(plan.marked, BTreeSet::from([[1; 32], [3; 32]]));
        assert_eq!(plan.sweep_candidates, [[4; 32], [6; 32]]);
        assert_eq!(plan.reclaimed_bytes, u128::from(u64::MAX) * 2);
        roots.refs.reverse();
        assert_eq!(plan_gc(&objects, &blobs, &roots, 1, 0), Ok(plan));
    }

    #[test]
    fn missing_live_edges_and_storage_fail_closed() {
        let mut objects = BTreeMap::from([(id(1), object(1, GitLinks::Tree(vec![id(2)])))]);
        let mut blobs = BTreeMap::from([([1; 32], stored(0)), ([9; 32], stored(0))]);
        let roots = GcRoots {
            refs: vec![id(1)],
            ..GcRoots::default()
        };
        assert_eq!(
            plan_gc(&objects, &blobs, &roots, 1, 0),
            Err(GcError::MissingObject(id(2)))
        );
        objects.insert(id(2), object(2, GitLinks::Blob { lfs: Some([3; 32]) }));
        assert_eq!(
            plan_gc(&objects, &blobs, &roots, 1, 0),
            Err(GcError::MissingBlob([2; 32]))
        );
        blobs.insert([2; 32], stored(0));
        assert_eq!(
            plan_gc(&objects, &blobs, &roots, 1, 0),
            Err(GcError::MissingBlob([3; 32]))
        );
    }

    #[test]
    fn deep_cyclic_graph_uses_a_bounded_worklist() {
        let mut objects = BTreeMap::new();
        let mut blobs = BTreeMap::new();
        let mut child = ObjectId::Sha256(Oid([0; 32]));
        for n in 1..=50_000_u32 {
            let mut digest = [0; 32];
            digest
                .get_mut(..4)
                .unwrap()
                .copy_from_slice(&n.to_be_bytes());
            let parent = ObjectId::Sha256(Oid(digest));
            objects.insert(
                parent,
                GitObject {
                    digest,
                    links: GitLinks::Tree(vec![child, child]),
                },
            );
            blobs.insert(digest, stored(0));
            child = parent;
        }
        objects.insert(
            ObjectId::Sha256(Oid([0; 32])),
            object(0, GitLinks::Tree(vec![child])),
        );
        blobs.insert([0; 32], stored(0));
        let roots = GcRoots {
            refs: vec![child],
            ..GcRoots::default()
        };
        let plan = plan_gc(&objects, &blobs, &roots, 1, 0).unwrap();
        assert_eq!(plan.marked.len(), blobs.len());
        assert!(plan.sweep_candidates.is_empty());
    }
}
