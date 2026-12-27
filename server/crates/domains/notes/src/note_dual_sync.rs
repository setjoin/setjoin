//! E14 Stage A. In-memory delivery verifier for two writers of one private
//! Quick Note. Supply the verified tenant, user and resolved note on every
//! call. Only this pair can issue deliveries. No persistence or restore.
//!
//! Each writer sends a complete replacement and the last peer revision it
//! observed. Revision numbers order writes by the same author. Across
//! writers, only an observed edit can be superseded without a conflict.
#![forbid(unsafe_code)]

use crate::canonical::{SEARCH_TEXT_BYTES_MAX, TEXT_NODE_MAX};
use std::sync::Arc;

/// Positive revisions must round-trip exactly through JSON number clients.
pub const MAX_REVISION: i64 = 9_007_199_254_740_991;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub user_id: i64,
    pub note_id: [u8; 16],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Device {
    A,
    B,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Content<'a> {
    Text(&'a str),
    Tombstone,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot<'a> {
    pub scope: Scope,
    pub revision: i64,
    pub content: Content<'a>,
}

#[must_use = "check for unresolved edits even when both devices have converged"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum View<'a> {
    Current(Snapshot<'a>),
    /// The note stays deleted. Expose the edit only for explicit recovery.
    DeleteVsUpdate {
        deleted_by: Device,
        tombstone: Snapshot<'a>,
        pending: Snapshot<'a>,
    },
    ConcurrentUpdates {
        a: Snapshot<'a>,
        b: Snapshot<'a>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncError {
    Denied,
    InvalidRevision,
    InvalidText,
    StaleRevision,
    Deleted,
    Conflict,
    PendingDelivery,
}

impl Snapshot<'_> {
    fn validate(&self) -> Result<(), SyncError> {
        if !(1..=MAX_REVISION).contains(&self.revision) {
            return Err(SyncError::InvalidRevision);
        }
        if let Content::Text(text) = self.content {
            if text.len() > SEARCH_TEXT_BYTES_MAX
                || text.chars().count() > TEXT_NODE_MAX
                || text.trim().is_empty()
                || text.contains('\0')
            {
                return Err(SyncError::InvalidText);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Head<'a> {
    snapshot: Snapshot<'a>,
    seen_peer: i64,
}

/// Opaque, replayable evidence of a single local write. Pair identity also
/// prevents mixing two independent simulations seeded at the same revision.
#[must_use]
pub struct Delivery<'a> {
    pair: Arc<Scope>,
    author: Device,
    head: Head<'a>,
}

#[derive(Clone, Copy)]
struct Replica<'a> {
    own: Head<'a>,
    peer: Head<'a>,
}

impl<'a> Replica<'a> {
    fn view(&self, device: Device) -> View<'a> {
        let (a, b) = match device {
            Device::A => (self.own, self.peer),
            Device::B => (self.peer, self.own),
        };
        if a.seen_peer >= b.snapshot.revision {
            return View::Current(a.snapshot);
        }
        if b.seen_peer >= a.snapshot.revision {
            return View::Current(b.snapshot);
        }

        let (a, b) = (a.snapshot, b.snapshot);
        match (a.content, b.content) {
            (Content::Tombstone, Content::Text(_)) => View::DeleteVsUpdate {
                deleted_by: Device::A,
                tombstone: a,
                pending: b,
            },
            (Content::Text(_), Content::Tombstone) => View::DeleteVsUpdate {
                deleted_by: Device::B,
                tombstone: b,
                pending: a,
            },
            (Content::Tombstone, Content::Tombstone) => {
                View::Current(if a.revision >= b.revision { a } else { b })
            }
            (Content::Text(_), Content::Text(_)) => View::ConcurrentUpdates { a, b },
        }
    }
}

/// Constant space. Each device retains its own latest write and its latest
/// delivery from the other device. Delayed packets are held by the caller.
pub struct DualSync<'a> {
    pair: Arc<Scope>,
    a: Replica<'a>,
    b: Replica<'a>,
}

impl<'a> DualSync<'a> {
    /// Both devices start at the same trusted live or soft-deleted revision.
    pub fn new(access: Scope, initial: Snapshot<'a>) -> Result<Self, SyncError> {
        if access != initial.scope
            || access.tenant_id <= 0
            || access.user_id <= 0
            || access.note_id == [0; 16]
        {
            return Err(SyncError::Denied);
        }
        initial.validate()?;
        let head = Head {
            snapshot: initial,
            seen_peer: initial.revision,
        };
        let replica = Replica {
            own: head,
            peer: head,
        };
        Ok(Self {
            pair: Arc::new(access),
            a: replica,
            b: replica,
        })
    }

    fn authorize(&self, access: Scope) -> Result<(), SyncError> {
        if access != *self.pair {
            return Err(SyncError::Denied);
        }
        Ok(())
    }

    pub fn view(&self, access: Scope, device: Device) -> Result<View<'a>, SyncError> {
        self.authorize(access)?;
        Ok(match device {
            Device::A => self.a.view(device),
            Device::B => self.b.view(device),
        })
    }

    /// Update or soft-delete the visible version. A conflict freezes local
    /// writes. The caller keeps any rejected draft for explicit resolution.
    pub fn write(
        &mut self,
        access: Scope,
        author: Device,
        expected_revision: i64,
        content: Content<'a>,
    ) -> Result<Delivery<'a>, SyncError> {
        let View::Current(current) = self.view(access, author)? else {
            return Err(SyncError::Conflict);
        };
        if current.content == Content::Tombstone {
            return Err(SyncError::Deleted);
        }
        if expected_revision != current.revision {
            return Err(SyncError::StaleRevision);
        }
        let snapshot = Snapshot {
            scope: access,
            revision: current
                .revision
                .checked_add(1)
                .ok_or(SyncError::InvalidRevision)?,
            content,
        };
        snapshot.validate()?;
        let local = match author {
            Device::A => &mut self.a,
            Device::B => &mut self.b,
        };
        local.own = Head {
            snapshot,
            seen_peer: local.peer.snapshot.revision,
        };
        Ok(Delivery {
            pair: Arc::clone(&self.pair),
            author,
            head: local.own,
        })
    }

    /// Deliver to the opposite device. Compare only within the author's
    /// stream so a late concurrent delete cannot be masked by a newer edit.
    pub fn deliver(
        &mut self,
        access: Scope,
        delivery: &Delivery<'a>,
    ) -> Result<View<'a>, SyncError> {
        self.authorize(access)?;
        if !Arc::ptr_eq(&self.pair, &delivery.pair) {
            return Err(SyncError::Denied);
        }
        let (target, device) = match delivery.author {
            Device::A => (&mut self.b, Device::B),
            Device::B => (&mut self.a, Device::A),
        };
        if delivery.head.snapshot.revision > target.peer.snapshot.revision {
            target.peer = delivery.head;
        }
        Ok(target.view(device))
    }

    /// Equal visible text or tombstones alone cannot prove delivery. Both
    /// peers must have received the latest write, including any conflict.
    pub fn verify_convergence(&self, access: Scope) -> Result<View<'a>, SyncError> {
        self.authorize(access)?;
        if self.a.own != self.b.peer || self.b.own != self.a.peer {
            return Err(SyncError::PendingDelivery);
        }
        Ok(self.a.view(Device::A))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Content::{Text, Tombstone};
    use Device::{A, B};

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        user_id: 8,
        note_id: [9; 16],
    };

    fn snapshot(revision: i64, content: Content<'_>) -> Snapshot<'_> {
        Snapshot {
            scope: SCOPE,
            revision,
            content,
        }
    }

    fn pair<'a>() -> Result<DualSync<'a>, SyncError> {
        DualSync::new(SCOPE, snapshot(1, Text("original")))
    }

    #[test]
    fn delete_after_observing_peer_edit_is_not_a_conflict() -> Result<(), SyncError> {
        let mut sync = pair()?;
        let update = sync.write(SCOPE, A, 1, Text("edited"))?;
        assert_eq!(
            sync.view(SCOPE, B)?,
            View::Current(snapshot(1, Text("original")))
        );
        assert_eq!(
            sync.verify_convergence(SCOPE),
            Err(SyncError::PendingDelivery)
        );
        let edited = View::Current(snapshot(2, Text("edited")));
        assert_eq!(sync.deliver(SCOPE, &update)?, edited);
        assert_eq!(sync.verify_convergence(SCOPE)?, edited);
        assert!(matches!(
            sync.write(SCOPE, B, 1, Tombstone),
            Err(SyncError::StaleRevision)
        ));

        let delete = sync.write(SCOPE, B, 2, Tombstone)?;
        let deleted = View::Current(snapshot(3, Tombstone));
        assert_eq!(sync.deliver(SCOPE, &update)?, deleted);
        assert_eq!(sync.deliver(SCOPE, &delete)?, deleted);
        assert_eq!(sync.verify_convergence(SCOPE)?, deleted);
        for device in [A, B] {
            assert!(matches!(
                sync.write(SCOPE, device, 3, Text("revive")),
                Err(SyncError::Deleted)
            ));
        }
        Ok(())
    }

    #[test]
    fn full_replacements_can_skip_intermediate_deliveries() -> Result<(), SyncError> {
        let mut sync = pair()?;
        let first = sync.write(SCOPE, A, 1, Text("one"))?;
        let second = sync.write(SCOPE, A, 2, Text("two"))?;
        let latest = View::Current(snapshot(3, Text("two")));
        for packet in [&second, &first, &second] {
            assert_eq!(sync.deliver(SCOPE, packet)?, latest);
        }
        let reply = sync.write(SCOPE, B, 3, Text("three"))?;
        assert_eq!(
            sync.deliver(SCOPE, &reply)?,
            View::Current(snapshot(4, Text("three")))
        );
        let delete = sync.write(SCOPE, A, 4, Tombstone)?;
        for packet in [&delete, &first, &reply, &second, &delete] {
            assert_eq!(
                sync.deliver(SCOPE, packet)?,
                View::Current(snapshot(5, Tombstone))
            );
        }
        assert_eq!(
            sync.verify_convergence(SCOPE)?,
            View::Current(snapshot(5, Tombstone))
        );
        Ok(())
    }

    #[test]
    fn every_delivery_order_keeps_the_unseen_edit_beside_the_delete() -> Result<(), SyncError> {
        for (editor, deleter) in [(A, B), (B, A)] {
            for order in [
                [0, 1, 2],
                [0, 2, 1],
                [1, 0, 2],
                [1, 2, 0],
                [2, 0, 1],
                [2, 1, 0],
            ] {
                let mut sync = pair()?;
                let packets = [
                    sync.write(SCOPE, editor, 1, Text("draft"))?,
                    sync.write(SCOPE, editor, 2, Text("final draft"))?,
                    sync.write(SCOPE, deleter, 1, Tombstone)?,
                ];
                let conflict = View::DeleteVsUpdate {
                    deleted_by: deleter,
                    tombstone: snapshot(2, Tombstone),
                    pending: snapshot(3, Text("final draft")),
                };
                for index in order {
                    let view = sync.deliver(SCOPE, &packets[index])?;
                    assert_eq!(sync.deliver(SCOPE, &packets[index])?, view);
                    assert!(matches!(view, View::DeleteVsUpdate { .. }));
                }
                for device in [A, B] {
                    assert_eq!(sync.view(SCOPE, device)?, conflict);
                    assert!(matches!(
                        sync.write(SCOPE, device, 3, Text("lost")),
                        Err(SyncError::Conflict)
                    ));
                }
                assert_eq!(sync.verify_convergence(SCOPE)?, conflict);
            }
        }
        Ok(())
    }

    #[test]
    fn higher_delete_revision_cannot_cover_an_unseen_lower_edit() -> Result<(), SyncError> {
        let mut sync = pair()?;
        let earlier = sync.write(SCOPE, B, 1, Text("local"))?;
        let delete = sync.write(SCOPE, B, 2, Tombstone)?;
        let edit = sync.write(SCOPE, A, 1, Text("offline"))?;
        let conflict = View::DeleteVsUpdate {
            deleted_by: B,
            tombstone: snapshot(3, Tombstone),
            pending: snapshot(2, Text("offline")),
        };
        for packet in [&delete, &earlier, &edit] {
            assert_eq!(sync.deliver(SCOPE, packet)?, conflict);
        }
        assert_eq!(sync.verify_convergence(SCOPE)?, conflict);
        Ok(())
    }

    #[test]
    fn equal_revisions_still_require_both_deliveries() -> Result<(), SyncError> {
        for (first, second, expected) in [
            (Tombstone, Tombstone, View::Current(snapshot(2, Tombstone))),
            (
                Text("first"),
                Text("second"),
                View::ConcurrentUpdates {
                    a: snapshot(2, Text("first")),
                    b: snapshot(2, Text("second")),
                },
            ),
            (
                Text("pending"),
                Tombstone,
                View::DeleteVsUpdate {
                    deleted_by: B,
                    tombstone: snapshot(2, Tombstone),
                    pending: snapshot(2, Text("pending")),
                },
            ),
        ] {
            let mut sync = pair()?;
            let a = sync.write(SCOPE, A, 1, first)?;
            let b = sync.write(SCOPE, B, 1, second)?;
            assert_eq!(sync.deliver(SCOPE, &b)?, expected);
            assert_eq!(
                sync.verify_convergence(SCOPE),
                Err(SyncError::PendingDelivery)
            );
            assert_eq!(sync.deliver(SCOPE, &a)?, expected);
            assert_eq!(sync.verify_convergence(SCOPE)?, expected);
        }
        Ok(())
    }

    #[test]
    fn scope_is_checked_before_read_write_delivery_and_verification() -> Result<(), SyncError> {
        let mut sync = pair()?;
        let update = sync.write(SCOPE, A, 1, Text("private"))?;
        for other in [
            Scope {
                tenant_id: 10,
                ..SCOPE
            },
            Scope {
                user_id: 10,
                ..SCOPE
            },
            Scope {
                note_id: [10; 16],
                ..SCOPE
            },
        ] {
            let seed = Snapshot {
                scope: other,
                ..snapshot(1, Text("other"))
            };
            assert!(matches!(DualSync::new(SCOPE, seed), Err(SyncError::Denied)));
            assert_eq!(sync.view(other, A), Err(SyncError::Denied));
            assert!(matches!(
                sync.write(other, B, 1, Tombstone),
                Err(SyncError::Denied)
            ));
            assert_eq!(sync.deliver(other, &update), Err(SyncError::Denied));
            assert_eq!(sync.verify_convergence(other), Err(SyncError::Denied));
            let mut foreign = DualSync::new(other, seed)?;
            assert_eq!(foreign.deliver(other, &update), Err(SyncError::Denied));
            assert_eq!(foreign.verify_convergence(other)?, View::Current(seed));
        }
        let mut independent = pair()?;
        assert_eq!(independent.deliver(SCOPE, &update), Err(SyncError::Denied));
        assert_eq!(
            sync.verify_convergence(SCOPE),
            Err(SyncError::PendingDelivery)
        );
        assert_eq!(
            sync.deliver(SCOPE, &update)?,
            View::Current(snapshot(2, Text("private")))
        );
        Ok(())
    }

    #[test]
    fn invalid_scope_or_revision_cannot_seed_a_pair() {
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                user_id: -1,
                ..SCOPE
            },
            Scope {
                note_id: [0; 16],
                ..SCOPE
            },
        ] {
            let initial = Snapshot {
                scope,
                ..snapshot(1, Tombstone)
            };
            assert!(matches!(
                DualSync::new(scope, initial),
                Err(SyncError::Denied)
            ));
        }
        for revision in [i64::MIN, 0, MAX_REVISION + 1, i64::MAX] {
            assert!(matches!(
                DualSync::new(SCOPE, snapshot(revision, Tombstone)),
                Err(SyncError::InvalidRevision)
            ));
        }
    }

    #[test]
    fn revision_ceiling_and_reopened_tombstone_are_terminal() -> Result<(), SyncError> {
        let mut sync = DualSync::new(SCOPE, snapshot(MAX_REVISION - 1, Text("old")))?;
        let last = sync.write(SCOPE, A, MAX_REVISION - 1, Text("last"))?;
        assert_eq!(
            sync.deliver(SCOPE, &last)?,
            View::Current(snapshot(MAX_REVISION, Text("last")))
        );
        assert!(matches!(
            sync.write(SCOPE, B, MAX_REVISION, Tombstone),
            Err(SyncError::InvalidRevision)
        ));
        assert_eq!(
            sync.verify_convergence(SCOPE)?,
            View::Current(snapshot(MAX_REVISION, Text("last")))
        );

        let mut reopened = DualSync::new(SCOPE, snapshot(7, Tombstone))?;
        assert!(matches!(
            reopened.write(SCOPE, A, 7, Text("new")),
            Err(SyncError::Deleted)
        ));
        assert_eq!(
            reopened.verify_convergence(SCOPE)?,
            View::Current(snapshot(7, Tombstone))
        );
        Ok(())
    }

    #[test]
    fn text_is_bounded_without_truncation_or_partial_mutation() -> Result<(), SyncError> {
        let chars = "a".repeat(TEXT_NODE_MAX);
        let bytes = "📝".repeat(SEARCH_TEXT_BYTES_MAX / 4);
        for invalid in [
            "",
            "  \n",
            "x\0y",
            &format!("{chars}a"),
            &format!("{bytes}a"),
        ] {
            assert!(matches!(
                DualSync::new(SCOPE, snapshot(1, Text(invalid))),
                Err(SyncError::InvalidText)
            ));
            let mut sync = pair()?;
            assert!(matches!(
                sync.write(SCOPE, B, 1, Text(invalid)),
                Err(SyncError::InvalidText)
            ));
            assert_eq!(
                sync.verify_convergence(SCOPE)?,
                View::Current(snapshot(1, Text("original")))
            );
        }
        let mut sync = DualSync::new(SCOPE, snapshot(1, Text(&chars)))?;
        let packet = sync.write(SCOPE, B, 1, Text(&bytes))?;
        assert_eq!(
            sync.deliver(SCOPE, &packet)?,
            View::Current(snapshot(2, Text(&bytes)))
        );
        Ok(())
    }
}
