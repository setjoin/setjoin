//! In-memory state for one user's view of one channel. Feed only visible rows.
//! The highest observed sequence can include gaps. Keep the server's replay
//! cursor separately. No transition performs I/O or infers a successful send.
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet, VecDeque};

/// The original client UUID in binary form, reused across send attempts.
pub type ClientId = [u8; 16];

#[derive(Debug, PartialEq, Eq)]
pub enum Content {
    Root(String),
    Reply(String),
    Tombstone,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Message {
    pub seq: i64,
    pub content: Content,
}

struct CachedMessage {
    message: Message,
    // A bare tombstone may arrive before we know whether this ID is a root.
    is_root: Option<bool>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum EnqueueResult {
    Enqueued,
    AlreadyPending,
    AlreadyAcknowledged,
    Full,
    NoDraft,
}

pub struct PendingSend {
    pub client_id: ClientId,
    pub body: String,
    pub attempt: u64,
    pub in_flight: bool,
}

pub struct OfflineSync {
    watermark: i64,
    read_through: i64,
    messages: HashMap<i64, CachedMessage>,
    draft: Option<String>,
    pending_limit: usize,
    pending: VecDeque<PendingSend>,
    // Keep UUIDs in both lookup and acknowledgement order until pruned.
    acknowledged: HashSet<ClientId>,
    ack_order: VecDeque<ClientId>,
}

impl OfflineSync {
    /// The bound includes in-flight sends. Zero disables enqueueing.
    pub fn new(pending_limit: usize) -> Self {
        Self {
            watermark: 0,
            read_through: 0,
            messages: HashMap::new(),
            draft: None,
            pending_limit,
            pending: VecDeque::new(),
            acknowledged: HashSet::new(),
            ack_order: VecDeque::new(),
        }
    }

    pub fn watermark(&self) -> i64 {
        self.watermark
    }

    /// A server snapshot can advance past the last visible message.
    pub fn observe_seq(&mut self, seq: i64) {
        self.watermark = self.watermark.max(seq);
    }

    pub fn read_through(&self) -> i64 {
        self.read_through
    }

    pub fn mark_read(&mut self, seq: i64) {
        self.read_through = self.read_through.max(seq.min(self.watermark));
    }

    /// Match the channel badge for cached messages. Count rows, since gaps,
    /// edits and deletes make sequence differences unreliable.
    pub fn unread_count(&self) -> usize {
        self.messages
            .values()
            .map(|cached| &cached.message)
            .filter(|m| m.seq > self.read_through && matches!(m.content, Content::Root(_)))
            .take(100)
            .count()
    }

    pub fn message(&self, id: i64) -> Option<&Message> {
        self.messages.get(&id).map(|cached| &cached.message)
    }

    /// Retain at most `max_messages` cached rows (including tombstones) by
    /// highest sequence, breaking ties by highest message ID, and the last
    /// `max_acknowledged` confirmed UUIDs. Pending sends, drafts and cursors
    /// are untouched. Call periodically to bound retention.
    ///
    /// Prune only beyond the replay horizon. A forgotten row loses its
    /// version check and a forgotten UUID can be enqueued again.
    pub fn prune(&mut self, max_messages: usize, max_acknowledged: usize) {
        if max_messages == 0 {
            self.messages.clear();
        } else if self.messages.len() > max_messages {
            let mut versions: Vec<_> = self
                .messages
                .iter()
                .map(|(&id, cached)| (cached.message.seq, id))
                .collect();
            // One key per row, so the first eviction index is in bounds.
            // Partition in linear time without sorting the retained history.
            versions.select_nth_unstable_by(max_messages, |a, b| b.cmp(a));
            for (_, id) in versions.into_iter().skip(max_messages) {
                self.messages.remove(&id);
            }
        }
        let expired = self.ack_order.len().saturating_sub(max_acknowledged);
        for id in self.ack_order.drain(..expired) {
            self.acknowledged.remove(&id);
        }
    }

    /// Apply a creation, edit or deletion. A cached tombstone is sticky
    /// against older and equal sequences in either arrival order. A strictly
    /// newer live version can restore the message.
    pub fn reconcile(&mut self, id: i64, seq: i64, content: Content) -> bool {
        let is_root = match content {
            Content::Root(_) => Some(true),
            Content::Reply(_) => Some(false),
            Content::Tombstone => None,
        };
        self.apply(id, seq, content, is_root)
    }

    pub(crate) fn reconcile_deleted(&mut self, id: i64, seq: i64, is_root: bool) -> bool {
        self.apply(id, seq, Content::Tombstone, Some(is_root))
    }

    fn apply(&mut self, id: i64, seq: i64, content: Content, mut is_root: Option<bool>) -> bool {
        if id <= 0 || seq <= 0 {
            return false;
        }
        if let Some(cached) = self.messages.get_mut(&id) {
            if cached.is_root.zip(is_root).is_some_and(|(a, b)| a != b) {
                return false;
            }
            // A late live row can identify a tombstone without reviving it.
            is_root = cached.is_root.or(is_root);
            cached.is_root = is_root;
            let old = &cached.message;
            let delete_wins_tie = seq == old.seq
                && content == Content::Tombstone
                && old.content != Content::Tombstone;
            if seq <= old.seq && !delete_wins_tie {
                return false;
            }
        }
        self.observe_seq(seq);
        self.messages.insert(
            id,
            CachedMessage {
                message: Message { seq, content },
                is_root,
            },
        );
        true
    }

    pub fn draft(&self) -> Option<&str> {
        self.draft.as_deref()
    }

    pub fn set_draft(&mut self, body: Option<String>) {
        self.draft = body;
    }

    pub fn pending(&self) -> impl ExactSizeIterator<Item = &PendingSend> {
        self.pending.iter()
    }

    /// Only a fresh enqueue consumes the draft. A replay may arrive after
    /// the user has already started composing the next message.
    #[must_use]
    pub fn enqueue(&mut self, client_id: ClientId) -> EnqueueResult {
        if self.acknowledged.contains(&client_id) {
            return EnqueueResult::AlreadyAcknowledged;
        }
        if self.pending.iter().any(|item| item.client_id == client_id) {
            return EnqueueResult::AlreadyPending;
        }
        if self.pending.len() >= self.pending_limit {
            return EnqueueResult::Full;
        }
        let Some(body) = self.draft.take() else {
            return EnqueueResult::NoDraft;
        };
        self.pending.push_back(PendingSend {
            client_id,
            body,
            attempt: 0,
            in_flight: false,
        });
        EnqueueResult::Enqueued
    }

    /// Claim the oldest ready message once, retaining its slot until ack.
    pub fn begin_send(&mut self) -> Option<&PendingSend> {
        let item = self.pending.iter_mut().find(|item| !item.in_flight)?;
        item.attempt = item.attempt.saturating_add(1);
        item.in_flight = true;
        Some(item)
    }

    /// Requeue a confirmed retryable failure. A delayed duplicate failure
    /// must never release a later attempt for the same client UUID.
    pub fn retry(&mut self, client_id: ClientId, attempt: u64) -> bool {
        let Some(item) = self
            .pending
            .iter_mut()
            .find(|item| item.client_id == client_id)
        else {
            return false;
        };
        if !item.in_flight || item.attempt != attempt || attempt == u64::MAX {
            return false;
        }
        item.in_flight = false;
        true
    }

    /// A confirmed acknowledgement settles the UUID across all attempts.
    /// Unknown UUIDs and duplicate acknowledgements have no effect.
    pub fn ack(&mut self, client_id: ClientId) -> bool {
        let Some(index) = self
            .pending
            .iter()
            .position(|item| item.client_id == client_id)
        else {
            return false;
        };
        self.pending.remove(index);
        self.ack_order.push_back(client_id);
        self.acknowledged.insert(client_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: ClientId = [1; 16];
    const B: ClientId = [2; 16];

    fn root(body: &str) -> Content {
        Content::Root(body.into())
    }

    #[test]
    fn reads_never_rewind_or_mark_future_messages_read() {
        let mut sync = OfflineSync::new(0);
        sync.mark_read(i64::MAX);
        assert_eq!(sync.read_through(), 0);
        sync.observe_seq(20);
        sync.observe_seq(3);
        assert!(sync.reconcile(1, 12, root("late")));
        assert_eq!(sync.watermark(), 20);
        sync.mark_read(11);
        sync.mark_read(-1);
        assert_eq!(sync.read_through(), 11);
        assert_eq!(sync.unread_count(), 1);
        sync.mark_read(i64::MAX);
        assert_eq!(sync.read_through(), 20);
        assert_eq!(sync.unread_count(), 0);
        assert!(sync.reconcile(2, 21, root("new")));
        assert_eq!(sync.watermark(), 21);
        assert_eq!(sync.unread_count(), 1);
    }

    #[test]
    fn invalid_message_ids_cannot_advance_the_read_boundary() {
        let mut sync = OfflineSync::new(0);
        assert!(sync.reconcile(1, 7, root("first")));
        assert!(!sync.reconcile(0, i64::MAX, root("invalid")));
        assert!(!sync.reconcile(-1, i64::MAX, Content::Tombstone));
        assert_eq!(sync.watermark(), 7);
        sync.mark_read(i64::MAX);
        assert_eq!(sync.read_through(), 7);
        assert!(sync.reconcile(2, 8, root("next")));
        assert_eq!(sync.unread_count(), 1);
    }

    #[test]
    fn edits_cannot_move_messages_into_or_out_of_the_channel_badge() {
        let mut sync = OfflineSync::new(0);
        assert!(sync.reconcile(1, 7, Content::Reply("reply".into())));
        assert!(!sync.reconcile(1, 10, root("promoted")));
        assert_eq!(sync.unread_count(), 0);
        assert_eq!(sync.watermark(), 7);
        assert!(sync.reconcile(2, 8, root("root")));
        assert!(!sync.reconcile(2, 11, Content::Reply("demoted".into())));
        assert_eq!(sync.unread_count(), 1);
        assert_eq!(sync.watermark(), 8);
        assert!(sync.reconcile(1, 9, Content::Reply("edited".into())));
        assert!(sync.reconcile(2, 10, Content::Tombstone));
        assert_eq!(sync.unread_count(), 0);
    }

    #[test]
    fn tombstones_preserve_root_and_reply_identity_in_either_order() {
        for is_root in [false, true] {
            let live = |root| {
                if root {
                    Content::Root("root".into())
                } else {
                    Content::Reply("reply".into())
                }
            };
            for delete_first in [false, true] {
                let mut sync = OfflineSync::new(0);
                if delete_first {
                    assert!(sync.reconcile(1, 8, Content::Tombstone));
                    assert!(!sync.reconcile(1, 7, live(is_root)));
                } else {
                    assert!(sync.reconcile(1, 7, live(is_root)));
                    assert!(sync.reconcile(1, 8, Content::Tombstone));
                }
                assert!(sync.reconcile(1, 9, Content::Tombstone));
                assert!(!sync.reconcile(1, 11, live(!is_root)));
                assert_eq!(sync.watermark(), 9);
                assert_eq!(sync.unread_count(), 0);
                assert_eq!(
                    sync.message(1),
                    Some(&Message {
                        seq: 9,
                        content: Content::Tombstone,
                    })
                );
                assert!(sync.reconcile(1, 10, live(is_root)));
                assert_eq!(sync.unread_count(), usize::from(is_root));
            }
        }
    }

    #[test]
    fn delete_wins_equal_or_newer_in_both_orders() {
        for delete_seq in [7, 8] {
            for delete_first in [false, true] {
                let mut sync = OfflineSync::new(0);
                if delete_first {
                    assert!(sync.reconcile(1, delete_seq, Content::Tombstone));
                    assert!(!sync.reconcile(1, 7, root("edit")));
                } else {
                    assert!(sync.reconcile(1, 7, root("edit")));
                    assert!(sync.reconcile(1, delete_seq, Content::Tombstone));
                }
                assert!(!sync.reconcile(1, delete_seq, Content::Tombstone));
                assert_eq!(
                    sync.message(1),
                    Some(&Message {
                        seq: delete_seq,
                        content: Content::Tombstone,
                    })
                );
                assert_eq!(sync.unread_count(), 0);
                assert_eq!(sync.watermark(), delete_seq);
            }
        }
    }

    #[test]
    fn versions_are_compared_per_message() {
        let mut sync = OfflineSync::new(0);
        assert!(!sync.reconcile(1, 0, root("invalid")));
        assert!(sync.reconcile(2, 30, Content::Reply("thread".into())));
        assert!(sync.reconcile(1, 5, Content::Tombstone));
        assert!(sync.reconcile(1, 6, root("newer")));
        assert!(!sync.reconcile(1, 5, Content::Tombstone));
        assert!(!sync.reconcile(1, 6, root("duplicate")));
        assert_eq!(sync.message(1).map(|m| &m.content), Some(&root("newer")));
        assert_eq!(sync.watermark(), 30);
        assert_eq!(sync.unread_count(), 1);
    }

    #[test]
    fn pruning_keeps_newest_versions_including_tombstones_and_preserves_cursors() {
        let mut sync = OfflineSync::new(0);
        assert!(sync.reconcile(1, 2, root("old")));
        assert!(sync.reconcile(1, 8, Content::Tombstone));
        assert!(sync.reconcile(3, 7, root("keep")));
        assert!(sync.reconcile(2, 7, root("evict")));
        assert!(sync.reconcile(4, 5, root("older")));
        sync.observe_seq(10);
        sync.mark_read(6);

        sync.prune(2, 0);
        assert!(sync.message(2).is_none());
        assert!(sync.message(4).is_none());
        sync.prune(2, 0); // Already at the limit.
        assert!(sync.message(3).is_some());
        assert_eq!(sync.unread_count(), 1);
        assert!(!sync.reconcile(1, 8, root("stale")));
        assert!(sync.reconcile(1, 9, root("restored")));
        sync.prune(0, 0);
        assert!(sync.messages.is_empty());
        assert_eq!(sync.watermark(), 10);
        assert_eq!(sync.read_through(), 6);
    }

    #[test]
    fn pruning_expires_oldest_ack_first_and_never_drops_pending_sends() {
        let mut sync = OfflineSync::new(2);
        for id in [A, B] {
            sync.set_draft(Some("sent".into()));
            assert_eq!(sync.enqueue(id), EnqueueResult::Enqueued);
        }
        assert!(sync.ack(B));
        assert!(sync.ack(A));
        assert!(!sync.ack(B));
        sync.prune(0, 1);
        sync.set_draft(Some("retry".into()));
        assert_eq!(sync.enqueue(A), EnqueueResult::AlreadyAcknowledged);
        assert_eq!(sync.enqueue(B), EnqueueResult::Enqueued);
        assert_eq!(sync.begin_send().map(|s| s.client_id), Some(B));
        let queued = [3; 16];
        sync.set_draft(Some("queued".into()));
        assert_eq!(sync.enqueue(queued), EnqueueResult::Enqueued);
        sync.set_draft(Some("next".into()));

        sync.prune(0, 0);
        assert_eq!(sync.enqueue(B), EnqueueResult::AlreadyPending);
        assert_eq!(sync.enqueue(queued), EnqueueResult::AlreadyPending);
        assert_eq!(sync.draft(), Some("next"));
        assert!(sync.retry(B, 1));
        assert_eq!(sync.begin_send().map(|s| s.body.as_str()), Some("retry"));
        assert!(sync.ack(B));
        assert_eq!(sync.enqueue(A), EnqueueResult::Enqueued);
        assert_eq!(sync.begin_send().map(|s| s.body.as_str()), Some("queued"));
    }

    #[test]
    fn unread_cap_does_not_lose_hidden_overflow() {
        let mut sync = OfflineSync::new(0);
        for seq in 1..=102 {
            assert!(sync.reconcile(seq, seq, root("message")));
        }
        assert_eq!(sync.unread_count(), 100);
        assert!(sync.reconcile(1, 103, Content::Tombstone));
        assert_eq!(sync.unread_count(), 100);
        sync.mark_read(3);
        assert_eq!(sync.unread_count(), 99);
    }

    #[test]
    fn zero_capacity_and_missing_draft_do_not_enqueue() {
        let mut sync = OfflineSync::new(0);
        sync.set_draft(Some("keep".into()));
        assert_eq!(sync.enqueue(A), EnqueueResult::Full);
        assert_eq!(sync.draft(), Some("keep"));
        assert_eq!(sync.pending().len(), 0);
        sync.set_draft(None);
        assert_eq!(sync.draft(), None);
        assert_eq!(OfflineSync::new(1).enqueue(A), EnqueueResult::NoDraft);
    }

    #[test]
    fn duplicates_and_full_queue_preserve_the_next_draft() {
        let mut sync = OfflineSync::new(1);
        sync.set_draft(Some("first".into()));
        assert_eq!(sync.enqueue(A), EnqueueResult::Enqueued);
        assert_eq!(sync.draft(), None);
        sync.set_draft(Some("second".into()));
        assert_eq!(sync.enqueue(A), EnqueueResult::AlreadyPending);
        assert_eq!(sync.begin_send().map(|s| s.body.as_str()), Some("first"));
        assert_eq!(sync.enqueue(B), EnqueueResult::Full);
        assert_eq!(sync.pending().len(), 1);
        assert!(sync.ack(A));
        assert!(!sync.ack(A));
        assert_eq!(sync.enqueue(A), EnqueueResult::AlreadyAcknowledged);
        assert_eq!(sync.draft(), Some("second"));
        assert_eq!(sync.enqueue(B), EnqueueResult::Enqueued);
        assert_eq!(sync.begin_send().map(|s| s.body.as_str()), Some("second"));
    }

    #[test]
    fn retries_keep_identity_and_ignore_stale_failures() {
        let mut sync = OfflineSync::new(2);
        assert!(!sync.ack(A));
        assert!(!sync.retry(A, 1));
        for id in [A, B] {
            sync.set_draft(Some("same text".into()));
            assert_eq!(sync.enqueue(id), EnqueueResult::Enqueued);
        }
        assert!(!sync.retry(A, 0));
        assert_eq!(sync.begin_send().map(|s| s.client_id), Some(A));
        assert_eq!(sync.begin_send().map(|s| s.client_id), Some(B));
        assert!(sync.begin_send().is_none());
        assert!(sync.retry(A, 1));
        assert!(!sync.retry(A, 1));
        assert_eq!(
            sync.begin_send()
                .map(|s| (s.client_id, s.attempt, s.body.as_str())),
            Some((A, 2, "same text"))
        );
        assert!(!sync.retry(A, 1));
        assert!(sync.begin_send().is_none());
        assert!(sync.ack(B));
        assert!(sync.retry(A, 2));
        assert!(sync.ack(A));
        assert!(!sync.retry(A, 2));
        assert_eq!(sync.pending().len(), 0);
    }
}
