//! In-memory projection of one viewer's visible thread rows. Supply complete
//! message snapshots, including the viewer's server-projected mentions flag.
//! The observed sequences are local high-water marks, not replay cursors.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

pub const MAX_PARTICIPANTS: usize = 64;
pub const MAX_REACTION_KINDS: usize = 32;

/// A missing parent ID alone does not prove that a row is a root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parent {
    Root,
    ReplyTo(i64),
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message<'a> {
    pub message_id: i64,
    pub channel_id: i64,
    pub parent: Parent,
    pub seq: i64,
    /// Federated senders have no local user ID.
    pub author_id: Option<i64>,
    pub deleted: bool,
    pub mentions_me: bool,
    /// Current (emoji, count) pairs, borrowed from the caller's snapshot.
    pub reactions: &'a [(&'a str, u64)],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadError {
    InvalidMessage,
    InvalidRoot,
    WrongThread,
}

impl Message<'_> {
    fn validate(&self) -> Result<(), ThreadError> {
        if self.channel_id <= 0
            || self.message_id <= 0
            || self.seq <= 0
            || self.author_id.is_some_and(|id| id <= 0)
        {
            return Err(ThreadError::InvalidMessage);
        }
        Ok(())
    }
}

/// Counts saturate at u64::MAX. The bounded collections retain the smallest
/// local author IDs and lexicographically first emoji, independent of arrival
/// order. The reaction total includes kinds omitted from the breakdown.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ThreadDigest<'a> {
    pub reply_count: u64,
    /// As in My Threads, unread includes the live root and live replies.
    pub unread_count: u64,
    /// Unread messages mentioning this viewer, at most once per message.
    pub mention_count: u64,
    pub participants: BTreeSet<i64>,
    pub participants_truncated: bool,
    pub reaction_count: u64,
    pub reactions: BTreeMap<&'a str, u64>,
    pub reactions_truncated: bool,
}

/// Retain one version per message ID, including tombstones. Rebuilding the
/// digest lets deletes expose previously capped entries and avoids trying
/// to subtract an edit's old contribution from a saturated counter.
pub struct ThreadSummary<'a> {
    channel_id: i64,
    root_id: i64,
    messages: BTreeMap<i64, Message<'a>>,
    watermark: i64,
    reply_watermark: i64,
    read_through: i64,
}

impl<'a> ThreadSummary<'a> {
    /// A deleted top-level row still identifies the thread of its live replies.
    pub fn new(root: Message<'a>) -> Result<Self, ThreadError> {
        root.validate()?;
        if root.parent != Parent::Root {
            return Err(ThreadError::InvalidRoot);
        }
        Ok(Self {
            channel_id: root.channel_id,
            root_id: root.message_id,
            messages: BTreeMap::from([(root.message_id, root)]),
            watermark: root.seq,
            reply_watermark: 0,
            read_through: 0,
        })
    }

    /// Highest observed sequence including root edits and deletions.
    pub fn watermark(&self) -> i64 {
        self.watermark
    }

    /// Highest reply sequence including tombstones, or zero before any reply.
    pub fn reply_watermark(&self) -> i64 {
        self.reply_watermark
    }

    pub fn read_through(&self) -> i64 {
        self.read_through
    }

    /// Apply the channel read position after loading the visible rows.
    pub fn mark_read(&mut self, seq: i64) {
        self.read_through = self.read_through.max(seq.min(self.watermark));
    }

    /// Accept root updates and direct replies only. Compare versions per ID
    /// so late rows can fill gaps. A deletion wins a tie. Reaction toggles
    /// do not bump seq, so supply equal-seq live snapshots in refresh order.
    /// Returns false for stale versions and exact replays.
    pub fn reconcile(&mut self, message: Message<'a>) -> Result<bool, ThreadError> {
        message.validate()?;
        let is_root = message.message_id == self.root_id;
        let expected_parent = if is_root {
            Parent::Root
        } else {
            Parent::ReplyTo(self.root_id)
        };
        if message.channel_id != self.channel_id || message.parent != expected_parent {
            return Err(ThreadError::WrongThread);
        }
        if let Some(old) = self.messages.get(&message.message_id) {
            if message.seq < old.seq || (message.seq == old.seq && (old.deleted || old == &message))
            {
                return Ok(false);
            }
        }
        self.watermark = self.watermark.max(message.seq);
        if !is_root {
            self.reply_watermark = self.reply_watermark.max(message.seq);
        }
        self.messages.insert(message.message_id, message);
        Ok(true)
    }

    pub fn digest(&self) -> ThreadDigest<'a> {
        let mut digest = ThreadDigest::default();
        for message in self.messages.values().filter(|m| !m.deleted) {
            if message.message_id != self.root_id {
                digest.reply_count = digest.reply_count.saturating_add(1);
            }
            if message.seq > self.read_through {
                digest.unread_count = digest.unread_count.saturating_add(1);
                if message.mentions_me {
                    digest.mention_count = digest.mention_count.saturating_add(1);
                }
            }
            if let Some(id) = message.author_id {
                digest.participants.insert(id);
                if digest.participants.len() > MAX_PARTICIPANTS {
                    digest.participants.pop_last();
                    digest.participants_truncated = true;
                }
            }
            for &(emoji, count) in message.reactions {
                if count == 0 || emoji.trim().is_empty() {
                    continue;
                }
                digest.reaction_count = digest.reaction_count.saturating_add(count);
                let total = digest.reactions.entry(emoji).or_default();
                *total = total.saturating_add(count);
                if digest.reactions.len() > MAX_REACTION_KINDS {
                    digest.reactions.pop_last();
                    digest.reactions_truncated = true;
                }
            }
        }
        digest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> Message<'static> {
        Message {
            message_id: 1,
            channel_id: 10,
            parent: Parent::Root,
            seq: 3,
            author_id: Some(1),
            deleted: false,
            mentions_me: false,
            reactions: &[],
        }
    }

    fn reply(id: i64, seq: i64) -> Message<'static> {
        Message {
            message_id: id,
            parent: Parent::ReplyTo(1),
            seq,
            author_id: Some(id),
            mentions_me: true,
            reactions: &[("👍", 2)],
            ..root()
        }
    }

    #[test]
    fn requires_a_valid_top_level_message() {
        for parent in [Parent::ReplyTo(1), Parent::ReplyTo(9), Parent::Unavailable] {
            assert!(matches!(
                ThreadSummary::new(Message { parent, ..root() }),
                Err(ThreadError::InvalidRoot)
            ));
        }
        for row in [
            Message {
                message_id: 0,
                ..root()
            },
            Message {
                channel_id: -1,
                ..root()
            },
            Message { seq: 0, ..root() },
            Message {
                author_id: Some(-1),
                ..root()
            },
        ] {
            assert!(matches!(
                ThreadSummary::new(row),
                Err(ThreadError::InvalidMessage)
            ));
        }
    }

    #[test]
    fn rejects_foreign_nested_and_self_replies_without_advancing() -> Result<(), ThreadError> {
        let mut thread = ThreadSummary::new(root())?;
        let before = thread.digest();
        let row = reply(2, 50);
        for invalid in [
            Message {
                channel_id: 11,
                ..row
            },
            Message {
                parent: Parent::ReplyTo(4),
                ..row
            },
            Message {
                parent: Parent::Root,
                ..row
            },
            Message {
                parent: Parent::Unavailable,
                ..row
            },
            reply(1, 51),
        ] {
            assert_eq!(thread.reconcile(invalid), Err(ThreadError::WrongThread));
        }
        assert_eq!(
            thread.reconcile(reply(2, -1)),
            Err(ThreadError::InvalidMessage)
        );
        assert_eq!(thread.watermark(), 3);
        assert_eq!(thread.reply_watermark(), 0);
        assert_eq!(thread.digest(), before);
        Ok(())
    }

    #[test]
    fn read_position_clamps_and_counts_rows_across_gaps() -> Result<(), ThreadError> {
        let mut thread = ThreadSummary::new(Message {
            mentions_me: true,
            ..root()
        })?;
        assert_eq!(thread.digest().mention_count, 1);
        thread.mark_read(i64::MAX);
        assert_eq!(thread.read_through(), 3);
        assert!(thread.reconcile(reply(3, 30))?);
        assert!(thread.reconcile(Message {
            mentions_me: false,
            ..reply(2, 7)
        })?);
        assert!(!thread.reconcile(reply(3, 30))?);
        assert!(!thread.reconcile(reply(3, 29))?);
        assert_eq!(thread.reply_watermark(), 30);
        let digest = thread.digest();
        assert_eq!(
            (
                digest.reply_count,
                digest.unread_count,
                digest.mention_count
            ),
            (2, 2, 1)
        );
        thread.mark_read(7);
        thread.mark_read(-1);
        assert_eq!(thread.read_through(), 7);
        assert_eq!(thread.digest().unread_count, 1);
        thread.mark_read(i64::MAX);
        assert_eq!(thread.read_through(), 30);
        let read = thread.digest();
        assert_eq!((read.unread_count, read.mention_count), (0, 0));
        assert_eq!(read.reaction_count, 4);
        assert!(thread.reconcile(reply(4, i64::MAX))?);
        assert_eq!(thread.digest().mention_count, 1);
        Ok(())
    }

    #[test]
    fn deletion_wins_ties_and_replays_in_either_order() -> Result<(), ThreadError> {
        let live = reply(2, 8);
        for seq in [8, 15] {
            let deleted = Message {
                deleted: true,
                seq,
                ..live
            };
            for rows in [[live, deleted], [deleted, live]] {
                let mut thread = ThreadSummary::new(root())?;
                let before = thread.digest();
                for row in rows {
                    thread.reconcile(row)?;
                }
                assert!(!thread.reconcile(live)?);
                assert!(!thread.reconcile(deleted)?);
                assert_eq!(thread.digest(), before);
                assert_eq!(thread.reply_watermark(), seq);
                assert_eq!(thread.watermark(), seq);
            }
        }
        Ok(())
    }

    #[test]
    fn deleted_root_leaves_live_replies_and_their_watermark_intact() -> Result<(), ThreadError> {
        let mut thread = ThreadSummary::new(root())?;
        thread.reconcile(Message {
            author_id: None,
            ..reply(2, 6)
        })?;
        thread.reconcile(Message {
            seq: 20,
            deleted: true,
            ..root()
        })?;
        assert_eq!(thread.watermark(), 20);
        assert_eq!(thread.reply_watermark(), 6);
        let digest = thread.digest();
        assert_eq!((digest.reply_count, digest.unread_count), (1, 1));
        assert!(digest.participants.is_empty());
        assert_eq!(digest.reaction_count, 2);
        Ok(())
    }

    #[test]
    fn reaction_refreshes_respect_read_edit_and_delete_order() -> Result<(), ThreadError> {
        let mut thread = ThreadSummary::new(root())?;
        let added = reply(2, 8);
        let removed = Message {
            reactions: &[],
            ..added
        };
        thread.reconcile(removed)?;
        thread.mark_read(8);
        // Reaction notifications carry the current message sequence.
        for (refresh, count) in [(added, 2), (removed, 0)] {
            assert!(thread.reconcile(refresh)?);
            assert!(!thread.reconcile(refresh)?);
            let digest = thread.digest();
            assert_eq!(digest.reaction_count, count);
            assert_eq!((digest.unread_count, digest.mention_count), (0, 0));
            assert_eq!((thread.watermark(), thread.reply_watermark()), (8, 8));
        }

        let edited = Message {
            seq: 9,
            mentions_me: false,
            ..removed
        };
        assert!(thread.reconcile(edited)?);
        assert!(!thread.reconcile(added)?);
        let digest = thread.digest();
        assert_eq!((digest.unread_count, digest.mention_count), (1, 0));
        assert_eq!(digest.reaction_count, 0);

        assert!(thread.reconcile(Message {
            deleted: true,
            ..edited
        })?);
        assert!(!thread.reconcile(Message { seq: 9, ..added })?);
        let digest = thread.digest();
        assert_eq!((digest.reply_count, digest.unread_count), (0, 0));
        assert_eq!(digest.reaction_count, 0);
        Ok(())
    }

    #[test]
    fn reaction_refresh_and_edit_replace_saturated_counts() -> Result<(), ThreadError> {
        let mut thread = ThreadSummary::new(root())?;
        let row = Message {
            author_id: Some(1),
            ..reply(2, 8)
        };
        thread.reconcile(row)?;
        thread.reconcile(Message {
            reactions: &[("👍", u64::MAX), (" ", 5), ("x", 0)],
            ..reply(3, 9)
        })?;
        let full = thread.digest();
        assert_eq!(full.reaction_count, u64::MAX);
        assert_eq!(full.reactions, BTreeMap::from([("👍", u64::MAX)]));
        assert_eq!(full.participants, BTreeSet::from([1, 3]));
        assert!(thread.reconcile(Message {
            reactions: &[],
            ..reply(3, 9)
        })?);
        assert_eq!(thread.digest().reaction_count, 2);
        assert!(thread.reconcile(Message {
            seq: 10,
            mentions_me: false,
            reactions: &[],
            ..row
        })?);
        assert!(!thread.reconcile(Message {
            deleted: true,
            ..row
        })?);
        let edited = thread.digest();
        assert_eq!(edited.reaction_count, 0);
        assert_eq!((edited.reply_count, edited.mention_count), (2, 1));
        Ok(())
    }

    #[test]
    fn caps_are_deterministic_and_deletion_promotes_hidden_entries() -> Result<(), ThreadError> {
        let keys: Vec<_> = (0..MAX_REACTION_KINDS).map(|n| format!("z{n}")).collect();
        let reactions: Vec<_> = keys.iter().map(|s| (s.as_str(), 1)).collect();
        let first = Message {
            reactions: &[("a", 1)],
            ..root()
        };
        let rows: Vec<_> = (2..)
            .take(MAX_PARTICIPANTS)
            .map(|id| Message {
                reactions: &reactions,
                ..reply(id, id)
            })
            .collect();
        let mut forward = ThreadSummary::new(first)?;
        let mut reverse = ThreadSummary::new(first)?;
        for &row in &rows {
            forward.reconcile(row)?;
        }
        for &row in rows.iter().rev() {
            reverse.reconcile(row)?;
        }
        let capped = forward.digest();
        assert_eq!(capped, reverse.digest());
        assert!(capped.participants_truncated && capped.reactions_truncated);
        assert_eq!(capped.participants.len(), MAX_PARTICIPANTS);
        assert_eq!(capped.reactions.len(), MAX_REACTION_KINDS);
        assert!(capped.participants.contains(&1));
        assert_eq!(capped.reactions.get("a"), Some(&1));
        assert_eq!(capped.reactions.get("z0"), Some(&capped.reply_count));
        forward.reconcile(Message {
            deleted: true,
            seq: i64::MAX,
            ..first
        })?;
        let restored = forward.digest();
        assert!(!restored.participants_truncated && !restored.reactions_truncated);
        assert_eq!(restored.participants.len(), MAX_PARTICIPANTS);
        assert_eq!(restored.reactions.len(), MAX_REACTION_KINDS);
        assert!(!restored.participants.contains(&1));
        assert!(!restored.reactions.contains_key("a"));
        assert_eq!(
            capped.reaction_count,
            restored.reaction_count.saturating_add(1)
        );
        Ok(())
    }
}
