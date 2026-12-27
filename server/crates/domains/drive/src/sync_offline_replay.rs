//! F02 Stage A. Reconcile complete observations of one authorized file mirror.
//! The host verifies the root marker, identity, grants and file mappings. This
//! planner never opens paths, advances a cursor, grants access or applies a plan.
#![forbid(unsafe_code)]

use crate::sync_fault_diagnosis::{RootBinding, SyncAccess};
use crate::sync_root_relocation::Content;
use setjoin_contracts::ids::NodeId;
use std::collections::BTreeMap;
use std::num::{NonZeroU128, NonZeroU64};

/// Per inventory and for the union of tracked and new files. Never truncate.
pub const MAX_FILES: usize = 4096;

/// A host-interned, root-relative destination after path and alias checks.
/// Use the same slot for equivalent names across all three inventories.
/// Only regular files in the mirror belong here, never markers or placeholders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct File {
    pub slot: NonZeroU128,
    pub content: Content,
}

/// Revision advances on moves and content or lifecycle changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub node: NodeId,
    pub revision: NonZeroU64,
    pub file: File,
}

/// Only a previously committed, fully materialized index qualifies. Supply
/// None on first inventory. An unreadable index must stop the pass.
#[derive(Clone, Copy)]
pub struct Checkpoint<'a> {
    pub root: RootBinding,
    pub heads: &'a [Head],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Local {
    Untracked(File),
    /// Preserve node identity across verified moves, even if bytes changed.
    Tracked {
        node: NodeId,
        file: File,
    },
    /// Positive absence check after a complete walk, including move recovery.
    ConfirmedMissing(NodeId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Remote {
    /// Only explicitly downloadable heads from the current visibility snapshot.
    Live(Head),
    Tombstone {
        node: NodeId,
        revision: NonZeroU64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    Restart,
    WatchInterrupted,
    EventsDropped,
    SafetyPoll,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ScanRequest {
    pub root: RootBinding,
    pub pass: NonZeroU64,
    pub trigger: Trigger,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanFailure {
    ReadError,
    Busy,
    PermissionDenied,
    Incomplete,
}

/// Tag each observation at acquisition. Report any traversal, read, grant or
/// pagination failure as Err for the entire inventory, including subtree errors.
#[derive(Clone, Copy)]
pub struct Inventory<'a, T> {
    pub request: ScanRequest,
    pub complete: Result<&'a [T], ScanFailure>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayError {
    OutOfScope,
    StaleScan,
    PassExhausted,
    LocalScan(ScanFailure),
    RemoteScan(ScanFailure),
    TooManyFiles,
    DuplicateNode,
    SlotCollision,
    MissingEvidence,
    StaleHead,
    EmptyRoot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    UploadNew(File),
    DownloadNew(Head),
    /// Includes a move when the slots differ.
    Push {
        expected: Head,
        local: File,
    },
    Pull {
        expected: File,
        remote: Head,
    },
    TrashRemote(Head),
    RemoveLocal {
        expected: Head,
        deleted_at: NonZeroU64,
    },
    ForgetMapping(NodeId),
    Bind(Head),
    /// Keep both observations pending for explicit resolution.
    Conflict(NodeId),
}

#[must_use]
pub struct Plan {
    pub request: ScanRequest,
    pub actions: Vec<Action>,
}

/// One guard per enrolled root. A pending request requires both full scans
/// immediately, regardless of the watch queue or change cursor.
pub struct ReplayGuard {
    root: RootBinding,
    pass: NonZeroU64,
    pending: Option<Trigger>,
}

impl ReplayGuard {
    /// Start with a fresh pass ID, never reused across host restarts.
    pub fn start(root: RootBinding, pass: NonZeroU64) -> Result<Self, ReplayError> {
        if root.tenant_id <= 0 || root.domain_id <= 0 || root.device_id == 0 || root.root_id == 0 {
            return Err(ReplayError::OutOfScope);
        }
        Ok(Self {
            root,
            pass,
            pending: Some(Trigger::Restart),
        })
    }

    pub fn pending(&self) -> Option<ScanRequest> {
        self.pending.map(|trigger| ScanRequest {
            root: self.root,
            pass: self.pass,
            trigger,
        })
    }

    /// Invalidate any in-flight pair before scheduling its replacement.
    pub fn request(&mut self, trigger: Trigger) -> Result<(), ReplayError> {
        self.pending = None;
        self.pass = self.pass.checked_add(1).ok_or(ReplayError::PassExhausted)?;
        self.pending = Some(trigger);
        Ok(())
    }

    /// A failed inventory requires a fresh pair. Success consumes it once.
    /// Recheck scope, grants, observations and destinations before acting.
    pub fn plan(
        &mut self,
        access: SyncAccess,
        checkpoint: Option<Checkpoint<'_>>,
        local: Inventory<'_, Local>,
        remote: Inventory<'_, Remote>,
    ) -> Result<Plan, ReplayError> {
        if access != SyncAccess::Granted
            || checkpoint.is_some_and(|index| index.root != self.root)
            || local.request.root != self.root
            || remote.request.root != self.root
        {
            return Err(ReplayError::OutOfScope);
        }
        let request = self.pending().ok_or(ReplayError::StaleScan)?;
        if local.request != request || remote.request != request {
            return Err(ReplayError::StaleScan);
        }
        let base: &[Head] = match checkpoint {
            Some(index) => index.heads,
            None => &[],
        };
        let result = match (local.complete, remote.complete) {
            (Err(error), _) => Err(ReplayError::LocalScan(error)),
            (_, Err(error)) => Err(ReplayError::RemoteScan(error)),
            (Ok(disk), Ok(server)) => reconcile(base, disk, server),
        };
        let actions = match result {
            Ok(actions) => actions,
            Err(error) => {
                self.request(request.trigger)?;
                return Err(error);
            }
        };
        self.pending = None;
        Ok(Plan { request, actions })
    }
}

struct Observations {
    base: Option<Head>,
    local: Option<Local>,
    remote: Remote,
}

fn reconcile(
    base: &[Head],
    local: &[Local],
    remote: &[Remote],
) -> Result<Vec<Action>, ReplayError> {
    if base.len() > MAX_FILES || local.len() > MAX_FILES || remote.len() > MAX_FILES {
        return Err(ReplayError::TooManyFiles);
    }
    let mut nodes = BTreeMap::new();
    let mut additions = BTreeMap::new();
    // At most three slots per node. Reserve old names too, so swaps and
    // replacements cannot turn into an overwrite or a delete of another file.
    let mut slots = BTreeMap::new();
    let mut reserve = |node, file: File| {
        if slots
            .insert(file.slot, node)
            .is_some_and(|prior| prior != node)
        {
            return Err(ReplayError::SlotCollision);
        }
        Ok(())
    };
    // Each tracked node must have an explicit live head or tombstone.
    // Joining onto this bounded set makes a listing omission fail closed.
    for &entry in remote {
        let node = match entry {
            Remote::Live(head) => {
                reserve(head.node, head.file)?;
                head.node
            }
            Remote::Tombstone { node, .. } => node,
        };
        let row = Observations {
            base: None,
            local: None,
            remote: entry,
        };
        if nodes.insert(node, row).is_some() {
            return Err(ReplayError::DuplicateNode);
        }
    }
    for &head in base {
        let row = nodes
            .get_mut(&head.node)
            .ok_or(ReplayError::MissingEvidence)?;
        if row.base.replace(head).is_some() {
            return Err(ReplayError::DuplicateNode);
        }
        reserve(head.node, head.file)?;
    }
    for &entry in local {
        let node = match entry {
            Local::Untracked(file) => {
                if additions.insert(file.slot, file).is_some() {
                    return Err(ReplayError::SlotCollision);
                }
                continue;
            }
            Local::Tracked { node, file } => {
                reserve(node, file)?;
                node
            }
            Local::ConfirmedMissing(node) => node,
        };
        let row = nodes.get_mut(&node).ok_or(ReplayError::MissingEvidence)?;
        if row.local.replace(entry).is_some() {
            return Err(ReplayError::DuplicateNode);
        }
    }
    if !nodes.is_empty()
        && local
            .iter()
            .all(|item| matches!(item, Local::ConfirmedMissing(_)))
    {
        return Err(ReplayError::EmptyRoot);
    }

    let mut actions = Vec::new();
    for (node, row) in nodes {
        let action = match (row.base, row.local, row.remote) {
            (None, None, Remote::Live(head)) => Some(match additions.remove(&head.file.slot) {
                None => Action::DownloadNew(head),
                Some(file) if file == head.file => Action::Bind(head),
                Some(_) => Action::Conflict(node),
            }),
            (Some(base), Some(observed), remote) => decide(base, observed, remote)?,
            _ => return Err(ReplayError::MissingEvidence),
        };
        if let Some(action) = action {
            actions.push(action);
        }
    }
    if remote
        .len()
        .checked_add(additions.len())
        .is_none_or(|count| count > MAX_FILES)
    {
        return Err(ReplayError::TooManyFiles);
    }
    for (slot, file) in additions {
        if slots.contains_key(&slot) {
            return Err(ReplayError::SlotCollision);
        }
        actions.push(Action::UploadNew(file));
    }
    Ok(actions)
}

fn decide(base: Head, local: Local, remote: Remote) -> Result<Option<Action>, ReplayError> {
    let node = base.node;
    let file = match local {
        Local::Tracked { file, .. } => Some(file),
        Local::ConfirmedMissing(_) => None,
        Local::Untracked(_) => return Err(ReplayError::MissingEvidence),
    };
    Ok(match remote {
        Remote::Tombstone { revision, .. } => {
            if revision <= base.revision {
                return Err(ReplayError::StaleHead);
            }
            Some(match file {
                None => Action::ForgetMapping(node),
                Some(f) if f == base.file => Action::RemoveLocal {
                    expected: base,
                    deleted_at: revision,
                },
                Some(_) => Action::Conflict(node),
            })
        }
        Remote::Live(head) if head == base => match file {
            None => Some(Action::TrashRemote(base)),
            Some(f) if f == base.file => None,
            Some(local) => Some(Action::Push {
                expected: base,
                local,
            }),
        },
        Remote::Live(head) if head.revision <= base.revision => return Err(ReplayError::StaleHead),
        Remote::Live(head) => Some(match file {
            Some(f) if f == head.file => Action::Bind(head),
            Some(f) if f == base.file => Action::Pull {
                expected: f,
                remote: head,
            },
            _ => Action::Conflict(node),
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{ActorId, SpaceId};

    fn root() -> RootBinding {
        RootBinding {
            tenant_id: 1,
            domain_id: 2,
            owner: ActorId::new(3).unwrap(),
            space: SpaceId::new(4).unwrap(),
            device_id: 5,
            root_id: 6,
        }
    }

    fn file(slot: u128, digest: u8) -> File {
        File {
            slot: NonZeroU128::new(slot).unwrap(),
            content: Content {
                sha256: [digest; 32],
                size: 64,
            },
        }
    }

    fn head(id: u8) -> Head {
        Head {
            node: NodeId::new(i64::from(id)).unwrap(),
            revision: NonZeroU64::MIN,
            file: file(u128::from(id), id),
        }
    }

    fn changed(base: Head, file: File) -> Head {
        Head {
            revision: NonZeroU64::new(2).unwrap(),
            file,
            ..base
        }
    }

    fn deleted(base: Head) -> Remote {
        Remote::Tombstone {
            node: base.node,
            revision: NonZeroU64::new(2).unwrap(),
        }
    }

    fn tracked(base: Head, file: File) -> Local {
        Local::Tracked {
            node: base.node,
            file,
        }
    }

    fn scan<T>(request: ScanRequest, rows: &[T]) -> Inventory<'_, T> {
        Inventory {
            request,
            complete: Ok(rows),
        }
    }

    #[test]
    fn restart_and_watcher_gaps_request_both_sides_without_an_edit() -> Result<(), ReplayError> {
        let mut guard = ReplayGuard::start(root(), NonZeroU64::MIN)?;
        let remote = head(2);
        let local = file(1, 9);
        for trigger in [
            Trigger::Restart,
            Trigger::WatchInterrupted,
            Trigger::EventsDropped,
            Trigger::SafetyPoll,
        ] {
            if trigger != Trigger::Restart {
                guard.request(trigger)?;
            }
            let request = guard.pending().unwrap();
            assert_eq!(request.trigger, trigger);
            let files = [Local::Untracked(local)];
            let heads = [Remote::Live(remote)];
            let plan = guard.plan(
                SyncAccess::Granted,
                None,
                scan(request, &files),
                scan(request, &heads),
            )?;
            assert_eq!(
                plan.actions,
                [Action::DownloadNew(remote), Action::UploadNew(local)]
            );
            assert!(guard.pending().is_none());
            assert_eq!(
                guard
                    .plan(
                        SyncAccess::Granted,
                        None,
                        scan(request, &files),
                        scan(request, &heads)
                    )
                    .err(),
                Some(ReplayError::StaleScan)
            );
        }
        Ok(())
    }

    #[test]
    fn gaps_invalidate_in_flight_scans_and_ids_never_wrap() -> Result<(), ReplayError> {
        let mut guard = ReplayGuard::start(root(), NonZeroU64::MIN)?;
        let old = guard.pending().unwrap();
        guard.request(Trigger::EventsDropped)?;
        let fresh = guard.pending().unwrap();
        for (disk, server) in [(old, fresh), (fresh, old)] {
            assert_eq!(
                guard
                    .plan(
                        SyncAccess::Granted,
                        None,
                        scan(disk, &[]),
                        scan(server, &[])
                    )
                    .err(),
                Some(ReplayError::StaleScan)
            );
            assert!(guard.pending() == Some(fresh));
        }
        let mut exhausted = ReplayGuard::start(root(), NonZeroU64::MAX)?;
        assert_eq!(
            exhausted.request(Trigger::WatchInterrupted),
            Err(ReplayError::PassExhausted)
        );
        assert!(exhausted.pending().is_none());
        Ok(())
    }

    #[test]
    fn restart_with_a_checkpoint_discovers_both_additions_and_a_missing_file(
    ) -> Result<(), ReplayError> {
        let mut guard = ReplayGuard::start(root(), NonZeroU64::MIN)?;
        let request = guard.pending().unwrap();
        let (kept, missing, added) = (head(1), head(2), head(3));
        let new_file = file(4, 4);
        let base = [kept, missing];
        let index = Checkpoint {
            root: root(),
            heads: &base,
        };
        let local = [
            Local::Untracked(new_file),
            Local::ConfirmedMissing(missing.node),
            tracked(kept, kept.file),
        ];
        let remote = [
            Remote::Live(added),
            Remote::Live(missing),
            Remote::Live(kept),
        ];
        let plan = guard.plan(
            SyncAccess::Granted,
            Some(index),
            scan(request, &local),
            scan(request, &remote),
        )?;
        assert_eq!(
            plan.actions,
            [
                Action::TrashRemote(missing),
                Action::DownloadNew(added),
                Action::UploadNew(new_file),
            ]
        );
        Ok(())
    }

    #[test]
    fn same_size_edits_moves_and_confirmed_deletes_in_both_directions() {
        let (a, b, c, d, e, f) = (head(1), head(2), head(3), head(4), head(5), head(6));
        let edit = file(1, 9);
        let update = changed(b, file(2, 8));
        let moved = file(7, 3);
        let renamed = changed(d, file(8, 4));
        let local = [
            Local::ConfirmedMissing(e.node),
            tracked(b, b.file),
            tracked(f, f.file),
            tracked(c, moved),
            tracked(a, edit),
            tracked(d, d.file),
        ];
        let remote = [
            deleted(f),
            Remote::Live(renamed),
            Remote::Live(e),
            Remote::Live(c),
            Remote::Live(update),
            Remote::Live(a),
        ];
        let expected = vec![
            Action::Push {
                expected: a,
                local: edit,
            },
            Action::Pull {
                expected: b.file,
                remote: update,
            },
            Action::Push {
                expected: c,
                local: moved,
            },
            Action::Pull {
                expected: d.file,
                remote: renamed,
            },
            Action::TrashRemote(e),
            Action::RemoveLocal {
                expected: f,
                deleted_at: NonZeroU64::new(2).unwrap(),
            },
        ];
        assert_eq!(
            reconcile(&[f, a, d, b, c, e], &local, &remote),
            Ok(expected)
        );
    }

    #[test]
    fn failed_walk_or_partial_listing_requires_two_fresh_scans() -> Result<(), ReplayError> {
        let mut guard = ReplayGuard::start(root(), NonZeroU64::MIN)?;
        let a = head(1);
        let base = [a];
        let checkpoint = Some(Checkpoint {
            root: root(),
            heads: &base,
        });
        let heads = [Remote::Live(a)];
        for error in [
            ScanFailure::ReadError,
            ScanFailure::Busy,
            ScanFailure::PermissionDenied,
            ScanFailure::Incomplete,
        ] {
            let request = guard.pending().unwrap();
            let failed = Inventory {
                request,
                complete: Err(error),
            };
            assert_eq!(
                guard
                    .plan(
                        SyncAccess::Granted,
                        checkpoint,
                        failed,
                        scan(request, &heads)
                    )
                    .err(),
                Some(ReplayError::LocalScan(error))
            );
            assert!(guard.pending() != Some(request));
        }
        let request = guard.pending().unwrap();
        let files = [tracked(a, a.file)];
        let partial = Inventory {
            request,
            complete: Err(ScanFailure::Incomplete),
        };
        assert_eq!(
            guard
                .plan(
                    SyncAccess::Granted,
                    checkpoint,
                    scan(request, &files),
                    partial
                )
                .err(),
            Some(ReplayError::RemoteScan(ScanFailure::Incomplete))
        );
        let next = guard.pending().unwrap();
        let stale = guard.plan(
            SyncAccess::Granted,
            checkpoint,
            scan(request, &files),
            scan(next, &heads),
        );
        assert_eq!(stale.err(), Some(ReplayError::StaleScan));
        let retry = guard.plan(
            SyncAccess::Granted,
            checkpoint,
            scan(next, &files),
            scan(next, &heads),
        )?;
        assert!(retry.actions.is_empty());
        Ok(())
    }

    #[test]
    fn first_inventory_and_empty_or_omitted_observations_never_infer_deletion() {
        let a = head(1);
        let new = Local::Untracked(file(2, 2));
        let live = [Remote::Live(a)];
        let missing = Local::ConfirmedMissing(a.node);
        assert_eq!(reconcile(&[], &[], &[]), Ok(vec![]));
        assert_eq!(reconcile(&[], &[], &live), Err(ReplayError::EmptyRoot));
        assert_eq!(
            reconcile(&[a], &[missing], &live),
            Err(ReplayError::EmptyRoot)
        );
        assert_eq!(
            reconcile(&[], &[new, missing], &live),
            Err(ReplayError::MissingEvidence)
        );
        assert_eq!(
            reconcile(&[a], &[new], &live),
            Err(ReplayError::MissingEvidence)
        );
        assert_eq!(
            reconcile(&[a], &[tracked(a, a.file)], &[]),
            Err(ReplayError::MissingEvidence)
        );
    }

    #[test]
    fn concurrent_edit_and_delete_conflicts_never_overwrite_the_survivor() {
        let (a, b, c, d) = (head(1), head(2), head(3), head(4));
        let local = [
            Local::ConfirmedMissing(a.node),
            tracked(b, file(2, 8)),
            tracked(c, file(3, 8)),
            Local::ConfirmedMissing(d.node),
        ];
        let remote = [
            Remote::Live(changed(a, file(1, 7))),
            deleted(b),
            Remote::Live(changed(c, file(3, 7))),
            deleted(d),
        ];
        assert_eq!(
            reconcile(&[a, b, c, d], &local, &remote),
            Ok(vec![
                Action::Conflict(a.node),
                Action::Conflict(b.node),
                Action::Conflict(c.node),
                Action::ForgetMapping(d.node),
            ])
        );
    }

    #[test]
    fn same_destination_rebinds_only_matching_content_and_never_replaces_a_tracked_node() {
        let a = head(1);
        let live = [Remote::Live(a)];
        let same = Local::Untracked(a.file);
        let other = Local::Untracked(file(1, 8));
        assert_eq!(reconcile(&[], &[same], &live), Ok(vec![Action::Bind(a)]));
        assert_eq!(
            reconcile(&[], &[other], &live),
            Ok(vec![Action::Conflict(a.node)])
        );
        assert_eq!(
            reconcile(&[a], &[Local::ConfirmedMissing(a.node), other], &live),
            Err(ReplayError::SlotCollision)
        );
        let b = head(2);
        assert_eq!(
            reconcile(
                &[a, b],
                &[tracked(a, b.file), tracked(b, a.file)],
                &[Remote::Live(a), Remote::Live(b)]
            ),
            Err(ReplayError::SlotCollision)
        );
    }

    #[test]
    fn stale_revisions_or_duplicate_observations_discard_the_entire_plan() {
        let a = head(1);
        let local = tracked(a, a.file);
        let live = Remote::Live(a);
        let stale = Remote::Tombstone {
            node: a.node,
            revision: a.revision,
        };
        let inconsistent = Remote::Live(Head {
            file: file(1, 9),
            ..a
        });
        for invalid in [stale, inconsistent] {
            assert_eq!(
                reconcile(&[a], &[local], &[invalid]),
                Err(ReplayError::StaleHead)
            );
        }
        assert_eq!(
            reconcile(&[a, a], &[local], &[live]),
            Err(ReplayError::DuplicateNode)
        );
        assert_eq!(
            reconcile(&[a], &[local, Local::ConfirmedMissing(a.node)], &[live]),
            Err(ReplayError::DuplicateNode)
        );
        assert_eq!(
            reconcile(&[a], &[local], &[live, deleted(a)]),
            Err(ReplayError::DuplicateNode)
        );
    }

    #[test]
    fn all_inputs_must_match_the_authorized_root() -> Result<(), ReplayError> {
        let mut guard = ReplayGuard::start(root(), NonZeroU64::MIN)?;
        let request = guard.pending().unwrap();
        for foreign in [
            RootBinding {
                tenant_id: 9,
                ..root()
            },
            RootBinding {
                domain_id: 9,
                ..root()
            },
            RootBinding {
                owner: ActorId::new(9).unwrap(),
                ..root()
            },
            RootBinding {
                space: SpaceId::new(9).unwrap(),
                ..root()
            },
            RootBinding {
                device_id: 9,
                ..root()
            },
            RootBinding {
                root_id: 9,
                ..root()
            },
        ] {
            let other = ScanRequest {
                root: foreign,
                ..request
            };
            for (binding, disk, server) in [
                (foreign, request, request),
                (root(), other, request),
                (root(), request, other),
            ] {
                let index = Some(Checkpoint {
                    root: binding,
                    heads: &[],
                });
                assert_eq!(
                    guard
                        .plan(
                            SyncAccess::Granted,
                            index,
                            scan(disk, &[]),
                            scan(server, &[])
                        )
                        .err(),
                    Some(ReplayError::OutOfScope)
                );
            }
        }
        for access in [
            SyncAccess::AuthExpired,
            SyncAccess::PolicyDenied,
            SyncAccess::Revoked,
        ] {
            assert_eq!(
                guard
                    .plan(access, None, scan(request, &[]), scan(request, &[]))
                    .err(),
                Some(ReplayError::OutOfScope)
            );
        }
        assert_eq!(
            ReplayGuard::start(
                RootBinding {
                    tenant_id: 0,
                    ..root()
                },
                NonZeroU64::MIN
            )
            .err(),
            Some(ReplayError::OutOfScope)
        );
        Ok(())
    }

    #[test]
    fn bounds_each_inventory_and_the_combined_plan_without_truncating() {
        let a = head(1);
        let over = MAX_FILES + 1;
        assert_eq!(
            reconcile(&vec![a; over], &[], &[]),
            Err(ReplayError::TooManyFiles)
        );
        assert_eq!(
            reconcile(&[], &vec![Local::Untracked(a.file); over], &[]),
            Err(ReplayError::TooManyFiles)
        );
        assert_eq!(
            reconcile(&[], &[], &vec![Remote::Live(a); over]),
            Err(ReplayError::TooManyFiles)
        );
        let full: Vec<_> = (2..=over)
            .map(|id| Local::Untracked(file(id as u128, 1)))
            .collect();
        assert_eq!(reconcile(&[], &full, &[]).unwrap().len(), MAX_FILES);
        assert_eq!(
            reconcile(&[], &full, &[Remote::Live(a)]),
            Err(ReplayError::TooManyFiles)
        );
    }
}
