//! In-memory read receipts for one viewer and one channel or thread. Supply
//! fresh server authority on every call, serialized with membership changes.
//! Feed only rows visible to this viewer (including guest join-time checks)
//! and their projected mentions. Counts cover the reconciled rows. Discard
//! the projection on resync. Durable channel reads still use `chat_mark_read`.
#![forbid(unsafe_code)]

use crate::thread_summary::Parent;
use std::collections::BTreeMap;

/// Includes unread tombstones that still guard against late delivery.
pub const MAX_PENDING_ROWS: usize = 4_096;
/// The channel list renders 100 as "99+".
pub const BADGE_CAP: usize = 100;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub user_id: i64,
    pub channel_id: i64,
    /// None selects the channel. A thread includes its root and direct replies.
    pub thread_root: Option<i64>,
    /// Never reuse a membership generation after departure or revocation.
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Membership {
    Active,
    Departed,
    Revoked,
    Unavailable,
}

/// Bind to the verified principal and the currently authorized target.
/// Neither the receipt nor the message supplies this authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Access {
    pub scope: Scope,
    pub membership: Membership,
    pub chat_entitled: bool,
    pub history_floor_seq: i64,
    /// Current server high-water mark, independent of client acknowledgements.
    pub change_seq: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Message {
    pub scope: Scope,
    pub message_id: i64,
    pub parent: Parent,
    pub seq: i64,
    pub deleted: bool,
    pub mentions_me: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub scope: Scope,
    pub read_through: i64,
    /// Channel unread counts only roots and caps at 100. Thread counts are exact.
    pub unread_count: usize,
    /// Includes reply mentions even on the channel badge. Capped at 100.
    pub mention_count: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CursorError {
    Denied,
    InvalidSequence,
    InvalidMessage,
    ResyncRequired,
}

pub struct UnreadCursor {
    scope: Scope,
    read_through: i64,
    change_seq: i64,
    pending: BTreeMap<i64, Message>,
    retired: bool,
}

impl UnreadCursor {
    /// Seed from this viewer's committed read position, or zero on first use.
    pub fn new(scope: Scope, access: Access, read_through: i64) -> Result<Self, CursorError> {
        if scope.tenant_id <= 0
            || scope.user_id <= 0
            || scope.channel_id <= 0
            || scope.thread_root.is_some_and(|id| id <= 0)
            || scope.generation == 0
        {
            return Err(CursorError::Denied);
        }
        let mut cursor = Self {
            scope,
            read_through: 0,
            change_seq: 0,
            pending: BTreeMap::new(),
            retired: false,
        };
        cursor.acknowledge(access, read_through)?;
        Ok(cursor)
    }

    fn retire(&mut self) {
        self.pending.clear();
        self.retired = true;
    }

    fn authorize(&mut self, access: Access) -> Result<(), CursorError> {
        let current = access.scope;
        if self.retired
            || current.tenant_id != self.scope.tenant_id
            || current.user_id != self.scope.user_id
            || current.channel_id != self.scope.channel_id
        {
            return Err(CursorError::Denied);
        }
        // Loss of channel access invalidates every thread under that grant.
        if access.membership != Membership::Active
            || !access.chat_entitled
            || current.generation != self.scope.generation
        {
            self.retire();
            return Err(CursorError::Denied);
        }
        if current.thread_root != self.scope.thread_root {
            return Err(CursorError::Denied);
        }
        if access.change_seq < self.change_seq
            || !(0..=access.change_seq).contains(&access.history_floor_seq)
        {
            return Err(CursorError::InvalidSequence);
        }
        self.change_seq = access.change_seq;
        self.advance(access.history_floor_seq);
        Ok(())
    }

    fn advance(&mut self, seq: i64) {
        if seq > self.read_through {
            self.read_through = seq;
            // The read position now rejects every replay of these versions.
            self.pending.retain(|_, row| row.seq > seq);
        }
    }

    /// Return the effective read position even for duplicate or stale acks.
    pub fn acknowledge(&mut self, access: Access, seq: i64) -> Result<i64, CursorError> {
        self.authorize(access)?;
        if seq < 0 {
            return Err(CursorError::InvalidSequence);
        }
        self.advance(seq.min(self.change_seq));
        Ok(self.read_through)
    }

    /// Keep only the newest version per ID. Deletion wins equal sequences.
    /// Never evict a pending tombstone to make room for another message.
    pub fn reconcile(&mut self, access: Access, mut row: Message) -> Result<bool, CursorError> {
        self.authorize(access)?;
        if row.scope != self.scope {
            return Err(CursorError::Denied);
        }
        let in_scope = match row.parent {
            Parent::Root => self.scope.thread_root.is_none_or(|id| id == row.message_id),
            Parent::ReplyTo(id) => {
                id > 0
                    && id != row.message_id
                    && self.scope.thread_root.is_none_or(|root| root == id)
            }
            Parent::Unavailable => self.scope.thread_root.is_none(),
        };
        if !in_scope || row.message_id <= 0 || !(1..=self.change_seq).contains(&row.seq) {
            return Err(CursorError::InvalidMessage);
        }
        if row.seq <= access.history_floor_seq {
            return Ok(false);
        }
        if let Some(old) = self.pending.get_mut(&row.message_id) {
            // Even an already-read version can identify the parent of a newer
            // pending reply. Keep that ID so a refresh cannot change threads.
            if row.parent != old.parent {
                match (old.parent, row.parent) {
                    (Parent::ReplyTo(_), Parent::Unavailable) => row.parent = old.parent,
                    (Parent::Unavailable, Parent::ReplyTo(_)) => old.parent = row.parent,
                    _ if row.seq <= self.read_through => return Ok(false),
                    _ => return Err(CursorError::InvalidMessage),
                }
            }
            if row.seq < old.seq || (row.seq == old.seq && (old.deleted || !row.deleted)) {
                return Ok(false);
            }
        } else if row.seq <= self.read_through {
            return Ok(false);
        } else if self.pending.len() >= MAX_PENDING_ROWS {
            self.retire();
            return Err(CursorError::ResyncRequired);
        }
        self.pending.insert(row.message_id, row);
        Ok(true)
    }

    /// Recount live versions so an edit or delete can expose a capped badge.
    pub fn receipt(&mut self, access: Access) -> Result<Receipt, CursorError> {
        self.authorize(access)?;
        let mut unread_count = 0usize;
        let mut mention_count = 0usize;
        for row in self.pending.values().filter(|row| !row.deleted) {
            if self.scope.thread_root.is_some() || row.parent == Parent::Root {
                unread_count = unread_count.saturating_add(1);
            }
            if row.mentions_me {
                mention_count = mention_count.saturating_add(1);
            }
        }
        if self.scope.thread_root.is_none() {
            unread_count = unread_count.min(BADGE_CAP);
        }
        Ok(Receipt {
            scope: self.scope,
            read_through: self.read_through,
            unread_count,
            mention_count: mention_count.min(BADGE_CAP),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANNEL: Scope = Scope {
        tenant_id: 1,
        user_id: 2,
        channel_id: 3,
        thread_root: None,
        generation: 4,
    };
    const THREAD: Scope = Scope {
        thread_root: Some(10),
        ..CHANNEL
    };

    fn access(scope: Scope) -> Access {
        Access {
            scope,
            membership: Membership::Active,
            chat_entitled: true,
            history_floor_seq: 0,
            change_seq: 50,
        }
    }

    fn message(scope: Scope, id: i64, seq: i64) -> Message {
        Message {
            scope,
            message_id: id,
            seq,
            parent: match scope.thread_root {
                Some(root) if id != root => Parent::ReplyTo(root),
                _ => Parent::Root,
            },
            deleted: false,
            mentions_me: true,
        }
    }

    fn counts(cursor: &mut UnreadCursor, auth: Access) -> Result<(usize, usize), CursorError> {
        let receipt = cursor.receipt(auth)?;
        Ok((receipt.unread_count, receipt.mention_count))
    }

    #[test]
    fn stale_and_future_acks_preserve_the_read_boundary() -> Result<(), CursorError> {
        let mut auth = access(THREAD);
        auth.history_floor_seq = 5;
        let mut cursor = UnreadCursor::new(THREAD, auth, 2)?;
        assert_eq!(cursor.receipt(auth)?.read_through, 5);
        assert!(!cursor.reconcile(auth, message(THREAD, 10, 5))?);
        cursor.reconcile(auth, message(THREAD, 11, 35))?;
        cursor.reconcile(auth, message(THREAD, 12, 8))?;
        assert_eq!(counts(&mut cursor, auth)?, (2, 2));
        for seq in [8, 0, 8, 6] {
            assert_eq!(cursor.acknowledge(auth, seq)?, 8);
            assert_eq!(counts(&mut cursor, auth)?, (1, 1));
        }
        assert_eq!(cursor.acknowledge(auth, i64::MAX)?, 50);
        auth.change_seq = i64::MAX;
        cursor.reconcile(auth, message(THREAD, 13, i64::MAX))?;
        assert_eq!(counts(&mut cursor, auth)?, (1, 1));
        auth.history_floor_seq = i64::MAX;
        assert_eq!(counts(&mut cursor, auth)?, (0, 0));
        assert_eq!(cursor.acknowledge(auth, 0)?, i64::MAX);
        Ok(())
    }

    #[test]
    fn channel_and_thread_count_replies_differently() -> Result<(), CursorError> {
        for (scope, expected) in [(CHANNEL, (1, 1)), (THREAD, (2, 1))] {
            let auth = access(scope);
            let mut cursor = UnreadCursor::new(scope, auth, 0)?;
            let root = Message {
                mentions_me: false,
                ..message(scope, 10, 2)
            };
            let reply = Message {
                parent: Parent::ReplyTo(10),
                ..message(scope, 11, 20)
            };
            cursor.reconcile(auth, reply)?;
            cursor.reconcile(auth, root)?;
            assert_eq!(counts(&mut cursor, auth)?, expected);
            cursor.reconcile(
                auth,
                Message {
                    deleted: true,
                    seq: 21,
                    ..root
                },
            )?;
            assert_eq!(counts(&mut cursor, auth)?, (expected.0 - 1, 1));
            assert_eq!(cursor.receipt(auth)?.read_through, 0);
        }
        Ok(())
    }

    #[test]
    fn detached_replies_count_channel_mentions_and_keep_delete_order() -> Result<(), CursorError> {
        let auth = access(CHANNEL);
        let mut cursor = UnreadCursor::new(CHANNEL, auth, 0)?;
        let detached = Message {
            parent: Parent::Unavailable,
            ..message(CHANNEL, 11, 8)
        };
        assert!(cursor.reconcile(auth, detached)?);
        assert_eq!(counts(&mut cursor, auth)?, (0, 1));
        let reply = Message {
            parent: Parent::ReplyTo(10),
            seq: 9,
            ..detached
        };
        assert!(cursor.reconcile(auth, reply)?);
        let deleted = Message {
            deleted: true,
            seq: 9,
            ..detached
        };
        assert!(cursor.reconcile(auth, deleted)?);
        assert!(!cursor.reconcile(auth, reply)?);
        assert!(!cursor.reconcile(auth, detached)?);
        for parent in [Parent::Root, Parent::ReplyTo(12)] {
            let moved = Message {
                parent,
                seq: 10,
                ..reply
            };
            assert_eq!(
                cursor.reconcile(auth, moved),
                Err(CursorError::InvalidMessage)
            );
        }
        assert_eq!(counts(&mut cursor, auth)?, (0, 0));
        Ok(())
    }

    #[test]
    fn late_parent_ids_prevent_reparenting_in_both_orders() -> Result<(), CursorError> {
        let auth = access(CHANNEL);
        let reply = Message {
            parent: Parent::ReplyTo(10),
            ..message(CHANNEL, 11, 8)
        };
        for (seq, deleted) in [(8, false), (8, true), (9, true)] {
            let detached = Message {
                parent: Parent::Unavailable,
                seq,
                deleted,
                ..reply
            };
            for pair in [[reply, detached], [detached, reply]] {
                let mut cursor = UnreadCursor::new(CHANNEL, auth, 0)?;
                for row in pair {
                    cursor.reconcile(auth, row)?;
                }
                let expected = (0, usize::from(!deleted));
                assert_eq!(counts(&mut cursor, auth)?, expected);
                let moved = Message {
                    parent: Parent::ReplyTo(12),
                    seq: 10,
                    ..reply
                };
                assert_eq!(
                    cursor.reconcile(auth, moved),
                    Err(CursorError::InvalidMessage)
                );
                assert_eq!(counts(&mut cursor, auth)?, expected);
                assert!(cursor.reconcile(auth, Message { seq: 10, ..reply })?);
                assert_eq!(counts(&mut cursor, auth)?, (0, 1));
            }
        }
        Ok(())
    }

    #[test]
    fn late_parent_survives_ack_order_while_tombstone_is_pending() -> Result<(), CursorError> {
        let auth = Access {
            history_floor_seq: 7,
            ..access(CHANNEL)
        };
        let reply = Message {
            parent: Parent::ReplyTo(10),
            ..message(CHANNEL, 11, 8)
        };
        let tombstone = Message {
            parent: Parent::Unavailable,
            deleted: true,
            seq: 9,
            ..reply
        };
        for ack_first in [false, true] {
            let mut cursor = UnreadCursor::new(CHANNEL, auth, 0)?;
            assert!(cursor.reconcile(auth, tombstone)?);
            let other = Message {
                parent: Parent::ReplyTo(12),
                seq: 7,
                ..reply
            };
            assert!(!cursor.reconcile(auth, other)?);
            if ack_first {
                cursor.acknowledge(auth, 8)?;
            }
            assert!(!cursor.reconcile(auth, reply)?);
            if !ack_first {
                cursor.acknowledge(auth, 8)?;
            }
            assert!(!cursor.reconcile(auth, Message { seq: 8, ..other })?);
            assert_eq!(
                cursor.reconcile(auth, Message { seq: 10, ..other }),
                Err(CursorError::InvalidMessage)
            );
            assert_eq!(counts(&mut cursor, auth)?, (0, 0));
            assert!(cursor.reconcile(auth, Message { seq: 10, ..reply })?);
            assert_eq!(counts(&mut cursor, auth)?, (0, 1));
        }
        Ok(())
    }

    #[test]
    fn deletes_win_ties_and_edits_replace_mentions() -> Result<(), CursorError> {
        let auth = access(THREAD);
        let live = message(THREAD, 11, 9);
        for seq in [9, 12] {
            let tombstone = Message {
                deleted: true,
                seq,
                ..live
            };
            for pair in [[live, tombstone], [tombstone, live]] {
                let mut cursor = UnreadCursor::new(THREAD, auth, 0)?;
                for row in pair {
                    cursor.reconcile(auth, row)?;
                }
                assert!(!cursor.reconcile(auth, live)?);
                assert!(!cursor.reconcile(auth, tombstone)?);
                assert_eq!(counts(&mut cursor, auth)?, (0, 0));
                let edited = Message {
                    seq: 15,
                    mentions_me: false,
                    ..live
                };
                assert!(cursor.reconcile(auth, edited)?);
                assert!(!cursor.reconcile(auth, edited)?);
                assert!(!cursor.reconcile(auth, tombstone)?);
                assert_eq!(counts(&mut cursor, auth)?, (1, 0));
                cursor.acknowledge(auth, 15)?;
                assert!(!cursor.reconcile(auth, live)?);
                assert_eq!(counts(&mut cursor, auth)?, (0, 0));
            }
        }
        Ok(())
    }

    #[test]
    fn mismatched_authority_and_foreign_rows_cannot_change_or_read_state() -> Result<(), CursorError>
    {
        let auth = access(THREAD);
        let mut cursor = UnreadCursor::new(THREAD, auth, 1)?;
        for foreign in [
            Scope {
                tenant_id: 9,
                ..THREAD
            },
            Scope {
                user_id: 9,
                ..THREAD
            },
            Scope {
                channel_id: 9,
                ..THREAD
            },
            Scope {
                thread_root: Some(9),
                ..THREAD
            },
            CHANNEL,
        ] {
            let other = access(foreign);
            assert!(matches!(
                UnreadCursor::new(THREAD, other, 0),
                Err(CursorError::Denied)
            ));
            assert_eq!(cursor.receipt(other), Err(CursorError::Denied));
            assert_eq!(cursor.acknowledge(other, 50), Err(CursorError::Denied));
            assert_eq!(
                cursor.reconcile(auth, message(foreign, 11, 8)),
                Err(CursorError::Denied)
            );
        }
        assert_eq!(cursor.receipt(auth)?.read_through, 1);
        assert_eq!(counts(&mut cursor, auth)?, (0, 0));
        Ok(())
    }

    #[test]
    fn lost_authority_retires_the_cursor_even_for_delayed_calls() -> Result<(), CursorError> {
        let auth = access(THREAD);
        for denied in [
            Access {
                membership: Membership::Departed,
                ..auth
            },
            Access {
                membership: Membership::Revoked,
                ..access(CHANNEL)
            },
            Access {
                membership: Membership::Unavailable,
                ..auth
            },
            Access {
                chat_entitled: false,
                ..auth
            },
            access(Scope {
                generation: 5,
                ..THREAD
            }),
        ] {
            let mut cursor = UnreadCursor::new(THREAD, auth, 0)?;
            let row = message(THREAD, 10, 3);
            cursor.reconcile(auth, row)?;
            assert_eq!(cursor.receipt(denied), Err(CursorError::Denied));
            assert_eq!(cursor.receipt(auth), Err(CursorError::Denied));
            assert_eq!(cursor.acknowledge(auth, 50), Err(CursorError::Denied));
            assert_eq!(cursor.reconcile(auth, row), Err(CursorError::Denied));
        }
        Ok(())
    }

    #[test]
    fn invalid_scopes_sequences_and_parents_fail_closed() -> Result<(), CursorError> {
        for scope in [
            Scope {
                tenant_id: 0,
                ..THREAD
            },
            Scope {
                user_id: -1,
                ..THREAD
            },
            Scope {
                channel_id: 0,
                ..THREAD
            },
            Scope {
                thread_root: Some(0),
                ..THREAD
            },
            Scope {
                generation: 0,
                ..THREAD
            },
        ] {
            assert!(UnreadCursor::new(scope, access(scope), 0).is_err());
        }
        let auth = access(THREAD);
        let mut cursor = UnreadCursor::new(THREAD, auth, 2)?;
        assert_eq!(
            cursor.acknowledge(auth, -1),
            Err(CursorError::InvalidSequence)
        );
        for invalid in [
            Access {
                change_seq: 49,
                ..auth
            },
            Access {
                history_floor_seq: 51,
                ..auth
            },
            Access {
                history_floor_seq: -1,
                ..auth
            },
        ] {
            assert_eq!(cursor.receipt(invalid), Err(CursorError::InvalidSequence));
        }
        let row = message(THREAD, 11, 8);
        for invalid in [
            Message {
                message_id: 0,
                ..row
            },
            Message { seq: 0, ..row },
            Message { seq: 51, ..row },
            Message {
                parent: Parent::Root,
                ..row
            },
            Message {
                parent: Parent::Unavailable,
                ..row
            },
            Message {
                parent: Parent::ReplyTo(9),
                ..row
            },
            Message {
                parent: Parent::ReplyTo(11),
                ..row
            },
        ] {
            assert_eq!(
                cursor.reconcile(auth, invalid),
                Err(CursorError::InvalidMessage)
            );
        }
        assert_eq!(cursor.receipt(auth)?.read_through, 2);
        assert_eq!(counts(&mut cursor, auth)?, (0, 0));
        Ok(())
    }

    #[test]
    fn badge_caps_recover_after_reads() -> Result<(), CursorError> {
        for (scope, unread) in [(CHANNEL, 100), (THREAD, 101)] {
            let auth = Access {
                change_seq: 101,
                ..access(scope)
            };
            let mut cursor = UnreadCursor::new(scope, auth, 0)?;
            for id in 1..=101 {
                cursor.reconcile(auth, message(scope, id, id))?;
            }
            assert_eq!(counts(&mut cursor, auth)?, (unread, 100));
            cursor.acknowledge(auth, 2)?;
            assert_eq!(counts(&mut cursor, auth)?, (99, 99));
        }
        Ok(())
    }

    #[test]
    fn capacity_counts_tombstones_and_never_silently_evicts() -> Result<(), CursorError> {
        let auth = Access {
            change_seq: i64::MAX,
            ..access(CHANNEL)
        };
        let mut cursor = UnreadCursor::new(CHANNEL, auth, 0)?;
        for id in (1..).take(MAX_PENDING_ROWS) {
            cursor.reconcile(
                auth,
                Message {
                    deleted: true,
                    ..message(CHANNEL, id, id)
                },
            )?;
        }
        assert!(!cursor.reconcile(auth, message(CHANNEL, 1, 1))?);
        assert_eq!(counts(&mut cursor, auth)?, (0, 0));
        cursor.acknowledge(auth, 1)?;
        assert!(cursor.reconcile(auth, message(CHANNEL, i64::MAX, i64::MAX))?);
        let overflow = message(CHANNEL, 5_000, 5_000);
        assert_eq!(
            cursor.reconcile(auth, overflow),
            Err(CursorError::ResyncRequired)
        );
        assert_eq!(cursor.receipt(auth), Err(CursorError::Denied));
        Ok(())
    }
}
