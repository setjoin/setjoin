//! One authorized replay page, optionally including a complete thread digest.
//! Each read uses the verified principal and a fresh membership-scoped snapshot.
//! The facade holds no rows or grants across calls. Discard previous projections
//! on revocation or resync. Purge previews never change the viewer's cache.
#![forbid(unsafe_code)]

use crate::{
    channels, members,
    offline_sync::{Content, OfflineSync},
    retention_purge_plan as retention,
    thread_summary::{self, Parent, ThreadSummary},
};
use serde_json::Value;
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_pg::StatementFailure;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

const PAGE_ROWS: i64 = 64;
const PAGE_BYTES: i64 = 2_097_152;
pub const MAX_PURGE_ROWS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleError {
    InvalidRequest,
    AccessDenied,
    Unavailable,
    InvalidSnapshot,
    IncompleteThread,
    LimitExceeded,
    Retention(retention::PlanError),
}

#[derive(Debug, Clone, Copy)]
pub struct ReadRequest {
    /// Exclusive replay cursor. Use zero to start at the first visible row.
    pub since_seq: i64,
    /// This viewer's channel read position, independent of replay and purge.
    pub read_through: i64,
    /// The page must contain this root and all of its live visible replies.
    pub thread_root: Option<i64>,
}

pub struct ChannelPage {
    /// IDs in replay order, including deletions. Look up each row in `sync`.
    pub ids: Vec<i64>,
    /// Page-local unread count and message versions. No pending sends.
    pub sync: OfflineSync,
    pub replay_cursor: i64,
    pub has_more: bool,
    pub thread: Option<ThreadDigest>,
}

/// Owned projection of the summary, so no reducer JSON needs to be retained.
#[derive(Debug, PartialEq, Eq)]
pub struct ThreadDigest {
    pub root_id: i64,
    pub reply_count: u64,
    pub unread_count: u64,
    pub mention_count: u64,
    pub participants: BTreeSet<i64>,
    pub participants_truncated: bool,
    pub reaction_count: u64,
    pub reactions: BTreeMap<String, u64>,
    pub reactions_truncated: bool,
}

/// A channel ID selects a target and grants no access.
pub struct ChatLifecycleFacade {
    channel_id: i64,
}

impl ChatLifecycleFacade {
    pub fn new(channel_id: i64) -> Result<Self, LifecycleError> {
        if channel_id <= 0 {
            return Err(LifecycleError::InvalidRequest);
        }
        Ok(Self { channel_id })
    }

    /// The bounded channel reducer checks current membership and applies guest
    /// history limits in the same snapshot as the rows and reply counts.
    pub async fn read(
        &self,
        factory: &TxFactory,
        user: &UserPrincipal,
        request: ReadRequest,
    ) -> Result<ChannelPage, LifecycleError> {
        self.read_from(
            request,
            channels::enabled(factory),
            members::app_entitled(factory, user),
            channels::message_page(
                factory,
                user,
                self.channel_id,
                Some(request.since_seq),
                PAGE_ROWS,
                PAGE_BYTES,
            ),
        )
        .await
    }

    // Keep the futures lazy. A failed gate must never poll a later read.
    async fn read_from(
        &self,
        request: ReadRequest,
        enabled: impl Future<Output = Result<bool, StatementFailure>>,
        entitled: impl Future<Output = Result<bool, StatementFailure>>,
        page: impl Future<Output = Result<(String, i64, bool), StatementFailure>>,
    ) -> Result<ChannelPage, LifecycleError> {
        if request.since_seq < 0
            || request.read_through < 0
            || request.thread_root.is_some_and(|id| id <= 0)
        {
            return Err(LifecycleError::InvalidRequest);
        }
        if !enabled.await.map_err(read_error)? || !entitled.await.map_err(read_error)? {
            return Err(LifecycleError::AccessDenied);
        }
        let (raw, cursor, more) = page.await.map_err(read_error)?;
        if i64::try_from(raw.len()).map_or(true, |len| len > PAGE_BYTES) {
            return Err(LifecycleError::LimitExceeded);
        }
        let rows: Vec<Value> =
            serde_json::from_str(&raw).map_err(|_| LifecycleError::InvalidSnapshot)?;
        if i64::try_from(rows.len()).map_or(true, |len| len > PAGE_ROWS) {
            return Err(LifecycleError::LimitExceeded);
        }
        let mut sync = OfflineSync::new(0);
        let mut ids = Vec::with_capacity(rows.len());
        let mut previous = request.since_seq;
        for row in &rows {
            let id = positive(row, "messageId")?;
            let seq = positive(row, "seq")?;
            if positive(row, "channelId")? != self.channel_id
                || seq <= previous
                || seq > cursor
                || sync.message(id).is_some()
            {
                return Err(LifecycleError::InvalidSnapshot);
            }
            let parent = parent(row, id)?;
            let body = row
                .get("body")
                .and_then(Value::as_str)
                .ok_or(LifecycleError::InvalidSnapshot)?;
            let applied = match row.get("deletedAt") {
                Some(Value::Null) if parent == Parent::Root => {
                    sync.reconcile(id, seq, Content::Root(body.to_owned()))
                }
                Some(Value::Null) => sync.reconcile(id, seq, Content::Reply(body.to_owned())),
                Some(Value::String(at)) if !at.is_empty() => {
                    sync.reconcile_deleted(id, seq, parent == Parent::Root)
                }
                _ => return Err(LifecycleError::InvalidSnapshot),
            };
            if !applied {
                return Err(LifecycleError::InvalidSnapshot);
            }
            ids.push(id);
            previous = seq;
        }
        if more && rows.is_empty() {
            // The next row exceeds the byte budget. Never spin on a stuck cursor.
            return Err(LifecycleError::LimitExceeded);
        }
        if cursor < previous || (more && cursor != previous) {
            return Err(LifecycleError::InvalidSnapshot);
        }
        sync.observe_seq(cursor);
        sync.mark_read(request.read_through);
        let thread = request
            .thread_root
            .map(|root| digest(root, &rows, &sync))
            .transpose()?;
        Ok(ChannelPage {
            ids,
            sync,
            replay_cursor: cursor,
            has_more: more,
            thread,
        })
    }

    /// Preview only, from a trusted compliance snapshot with explicit holds.
    /// An absent snapshot cannot establish that holds are clear. The writer
    /// must recheck versions and all holds in the purge transaction.
    pub fn plan_purge(
        &self,
        conversation: Option<retention::Conversation>,
        policy: retention::RetentionPolicy,
        now_secs: i64,
        rows: &[retention::Message],
    ) -> Result<retention::PurgePlan, LifecycleError> {
        let conversation = conversation.ok_or(LifecycleError::Unavailable)?;
        if conversation.id != self.channel_id {
            return Err(LifecycleError::InvalidSnapshot);
        }
        if rows.len() > MAX_PURGE_ROWS {
            return Err(LifecycleError::LimitExceeded);
        }
        retention::plan_purge(conversation, policy, now_secs, rows)
            .map_err(LifecycleError::Retention)
    }
}

fn read_error(error: StatementFailure) -> LifecycleError {
    match error.sqlstate.as_deref() {
        Some("BZ163" | "42501") => LifecycleError::AccessDenied,
        _ => LifecycleError::Unavailable,
    }
}

fn positive(row: &Value, key: &str) -> Result<i64, LifecycleError> {
    row.get(key)
        .and_then(Value::as_i64)
        .filter(|&id| id > 0)
        .ok_or(LifecycleError::InvalidSnapshot)
}

fn parent(row: &Value, id: i64) -> Result<Parent, LifecycleError> {
    match (row.get("parentMessageId"), row.get("parentUnavailable")) {
        (Some(Value::Null), Some(Value::Bool(true))) => Ok(Parent::Unavailable),
        (Some(Value::Null), None | Some(Value::Bool(false))) => Ok(Parent::Root),
        (Some(_), None | Some(Value::Bool(false))) => {
            let root = positive(row, "parentMessageId")?;
            if root != id {
                return Ok(Parent::ReplyTo(root));
            }
            Err(LifecycleError::InvalidSnapshot)
        }
        _ => Err(LifecycleError::InvalidSnapshot),
    }
}

fn reaction_counts(row: &Value) -> Result<Vec<(&str, u64)>, LifecycleError> {
    let reactions = row
        .get("reactions")
        .and_then(Value::as_array)
        .ok_or(LifecycleError::InvalidSnapshot)?;
    let mut counts = Vec::new();
    let mut seen = BTreeSet::new();
    for reaction in reactions {
        let emoji = reaction
            .get("emoji")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or(LifecycleError::InvalidSnapshot)?;
        // The reducer groups by emoji. A duplicate would inflate the digest.
        if !seen.insert(emoji) {
            return Err(LifecycleError::InvalidSnapshot);
        }
        let count = reaction
            .get("count")
            .and_then(Value::as_u64)
            .filter(|&n| n > 0)
            .ok_or(LifecycleError::InvalidSnapshot)?;
        counts.push((emoji, count));
    }
    Ok(counts)
}

fn thread_message<'a>(
    row: &Value,
    sync: &OfflineSync,
    reactions: &'a [(&'a str, u64)],
) -> Result<thread_summary::Message<'a>, LifecycleError> {
    let id = positive(row, "messageId")?;
    let cached = sync.message(id).ok_or(LifecycleError::InvalidSnapshot)?;
    Ok(thread_summary::Message {
        message_id: id,
        channel_id: positive(row, "channelId")?,
        parent: parent(row, id)?,
        seq: cached.seq,
        author_id: match row.get("authorId") {
            Some(Value::Null) => None,
            _ => Some(positive(row, "authorId")?),
        },
        deleted: cached.content == Content::Tombstone,
        mentions_me: row
            .get("mentionsMe")
            .and_then(Value::as_bool)
            .ok_or(LifecycleError::InvalidSnapshot)?,
        reactions,
    })
}

fn digest(
    root_id: i64,
    rows: &[Value],
    sync: &OfflineSync,
) -> Result<ThreadDigest, LifecycleError> {
    // An edit can place the root after its replies in the replay.
    let root = rows
        .iter()
        .find(|row| row.get("messageId").and_then(Value::as_i64) == Some(root_id))
        .ok_or(LifecycleError::IncompleteThread)?;
    let expected = root
        .get("replyCount")
        .and_then(Value::as_u64)
        .ok_or(LifecycleError::InvalidSnapshot)?;
    let root_counts = reaction_counts(root)?;
    let mut replies = Vec::new();
    for row in rows {
        if row.get("parentMessageId").and_then(Value::as_i64) == Some(root_id) {
            replies.push((row, reaction_counts(row)?));
        }
    }
    let mut summary = ThreadSummary::new(thread_message(root, sync, &root_counts)?)
        .map_err(|_| LifecycleError::InvalidSnapshot)?;
    for (row, counts) in &replies {
        summary
            .reconcile(thread_message(row, sync, counts)?)
            .map_err(|_| LifecycleError::InvalidSnapshot)?;
    }
    summary.mark_read(sync.read_through());
    let result = summary.digest();
    if result.reply_count != expected {
        return Err(LifecycleError::IncompleteThread);
    }
    Ok(ThreadDigest {
        root_id,
        reply_count: result.reply_count,
        unread_count: result.unread_count,
        mention_count: result.mention_count,
        participants: result.participants,
        participants_truncated: result.participants_truncated,
        reaction_count: result.reaction_count,
        reactions: result
            .reactions
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
        reactions_truncated: result.reactions_truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use retention::{Conversation, ConversationKind, Holds, Message, RetentionPolicy, Tombstone};
    use serde_json::json;
    use std::{
        future::ready,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    const REQUEST: ReadRequest = ReadRequest {
        since_seq: 2,
        read_through: 4,
        thread_root: Some(10),
    };

    fn row(id: i64, parent: Option<i64>, seq: i64) -> Value {
        json!({
            "channelId": 7, "messageId": id, "parentMessageId": parent, "seq": seq,
            "authorId": id, "body": "visible", "deletedAt": null, "mentionsMe": true,
            "reactions": [{"emoji": "👍", "count": 2}], "replyCount": 0
        })
    }

    fn snapshot() -> Vec<Value> {
        let mut root = row(10, None, 9);
        root["replyCount"] = json!(2);
        let mut deleted = row(13, Some(10), 5);
        deleted["deletedAt"] = json!("2026-12-01T00:00:00Z");
        let mut remote = row(12, Some(10), 6);
        remote["authorId"] = Value::Null;
        vec![
            row(11, Some(10), 3),
            deleted,
            remote,
            row(14, None, 7),
            root,
        ]
    }

    // All fake reducer futures are immediately ready. Exercise the real gate
    // ordering and projection without a runtime or a database.
    fn run<T>(future: impl Future<Output = T>) -> T {
        let Poll::Ready(value) = pin!(future).poll(&mut Context::from_waker(Waker::noop())) else {
            panic!("unexpected pending reducer");
        };
        value
    }

    fn read(
        request: ReadRequest,
        rows: Vec<Value>,
        cursor: i64,
        more: bool,
    ) -> Result<ChannelPage, LifecycleError> {
        let channel = ChatLifecycleFacade::new(7)?;
        run(channel.read_from(
            request,
            ready(Ok(true)),
            ready(Ok(true)),
            ready(Ok((Value::Array(rows).to_string(), cursor, more))),
        ))
    }

    fn failure(code: &str) -> StatementFailure {
        StatementFailure {
            sqlstate: Some(code.into()),
            message: String::new(),
            hint: None,
        }
    }

    #[test]
    fn replay_and_digest_share_visibility_and_reads() -> Result<(), LifecycleError> {
        let page = read(REQUEST, snapshot(), 15, false)?;
        assert_eq!(page.ids, [11, 13, 12, 14, 10]);
        assert_eq!(page.replay_cursor, 15);
        assert_eq!(page.sync.watermark(), 15);
        assert_eq!(page.sync.read_through(), 4);
        assert_eq!(page.sync.unread_count(), 2);
        assert_eq!(
            page.sync.message(13).map(|m| &m.content),
            Some(&Content::Tombstone)
        );
        assert_eq!(
            page.thread,
            Some(ThreadDigest {
                root_id: 10,
                reply_count: 2,
                unread_count: 2,
                mention_count: 2,
                participants: BTreeSet::from([10, 11]),
                participants_truncated: false,
                reaction_count: 6,
                reactions: BTreeMap::from([("👍".to_owned(), 6)]),
                reactions_truncated: false,
            })
        );
        assert_eq!(read(REQUEST, snapshot(), 9, true)?.thread, page.thread);
        Ok(())
    }

    #[test]
    fn replayed_tombstone_cannot_be_restored_as_a_root() -> Result<(), LifecycleError> {
        let mut page = read(REQUEST, snapshot(), 15, false)?;
        assert!(!page.sync.reconcile(13, 17, Content::Root("moved".into())));
        assert_eq!(page.sync.watermark(), 15);
        assert_eq!(page.sync.unread_count(), 2);
        assert!(page.sync.reconcile(13, 16, Content::Reply("back".into())));
        assert_eq!(page.sync.unread_count(), 2);
        Ok(())
    }

    #[test]
    fn deleted_root_keeps_a_deterministic_live_reply_digest() -> Result<(), LifecycleError> {
        let mut rows = snapshot();
        rows[4]["deletedAt"] = json!("2026-12-01T00:00:00Z");
        let mut reactions: Vec<_> = (0..40)
            .map(|i| json!({"emoji": format!("r{i:02}"), "count": 1}))
            .collect();
        rows[0]["reactions"] = json!(reactions);
        let page = read(REQUEST, rows.clone(), 9, false)?;
        let digest = page.thread.ok_or(LifecycleError::IncompleteThread)?;
        assert_eq!(digest.reply_count, 2);
        assert_eq!(digest.unread_count, 1);
        assert_eq!(digest.participants, BTreeSet::from([11]));
        assert_eq!(digest.reaction_count, 42);
        assert!(digest.reactions_truncated);
        assert_eq!(digest.reactions.len(), thread_summary::MAX_REACTION_KINDS);
        reactions.reverse();
        rows[0]["reactions"] = json!(reactions);
        assert_eq!(read(REQUEST, rows, 9, false)?.thread, Some(digest));
        Ok(())
    }

    #[test]
    fn revocation_and_lookup_failure_never_reuse_an_earlier_page() -> Result<(), LifecycleError> {
        let channel = ChatLifecycleFacade::new(7)?;
        let page = run(channel.read_from(
            REQUEST,
            ready(Ok(true)),
            ready(Ok(true)),
            ready(Ok((Value::Array(snapshot()).to_string(), 15, false))),
        ))?;
        assert!(page.thread.is_some());
        for thread_root in [Some(10), None] {
            let request = ReadRequest {
                thread_root,
                ..REQUEST
            };
            for (code, expected) in [
                ("BZ163", LifecycleError::AccessDenied),
                ("08006", LifecycleError::Unavailable),
            ] {
                let result = run(channel.read_from(
                    request,
                    ready(Ok(true)),
                    ready(Ok(true)),
                    ready(Err(failure(code))),
                ));
                assert_eq!(result.err(), Some(expected));
            }
            let disabled = run(channel.read_from(
                request,
                ready(Ok(false)),
                async { panic!("entitlement queried while disabled") },
                async { panic!("read while disabled") },
            ));
            assert_eq!(disabled.err(), Some(LifecycleError::AccessDenied));
            for entitled in [Ok(false), Err(failure("08006"))] {
                let denied = run(channel.read_from(
                    request,
                    ready(Ok(true)),
                    ready(entitled),
                    async { panic!("read without entitlement") },
                ));
                assert!(denied.is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn detached_and_incomplete_threads_fail_closed() -> Result<(), LifecycleError> {
        let mut detached = row(10, None, 3);
        detached["parentUnavailable"] = json!(true);
        let page = read(
            ReadRequest {
                thread_root: None,
                read_through: 0,
                ..REQUEST
            },
            vec![detached.clone()],
            3,
            false,
        )?;
        assert_eq!(page.sync.unread_count(), 0);
        assert_eq!(
            read(REQUEST, vec![detached], 3, false).err(),
            Some(LifecycleError::InvalidSnapshot)
        );
        let mut rows = snapshot();
        rows.remove(0);
        assert_eq!(
            read(REQUEST, rows, 9, true).err(),
            Some(LifecycleError::IncompleteThread)
        );
        assert_eq!(
            read(REQUEST, vec![], 15, false).err(),
            Some(LifecycleError::IncompleteThread)
        );
        Ok(())
    }

    #[test]
    fn foreign_ambiguous_or_unbounded_replay_returns_no_prefix() {
        for (field, value) in [
            ("channelId", json!(8)),
            ("messageId", json!(11)),
            ("parentMessageId", json!(10)),
            ("deletedAt", json!(false)),
            ("mentionsMe", Value::Null),
            (
                "reactions",
                json!([{"emoji":"x","count":1},{"emoji":"x","count":2}]),
            ),
            ("seq", json!(16)),
        ] {
            let mut rows = snapshot();
            rows[4][field] = value;
            assert_eq!(
                read(REQUEST, rows, 15, false).err(),
                Some(LifecycleError::InvalidSnapshot)
            );
        }
        assert_eq!(
            read(REQUEST, snapshot(), 15, true).err(),
            Some(LifecycleError::InvalidSnapshot)
        );
        assert_eq!(
            read(REQUEST, vec![], 2, true).err(),
            Some(LifecycleError::LimitExceeded)
        );
        assert_eq!(
            read(REQUEST, vec![Value::Null; 65], 2, false).err(),
            Some(LifecycleError::LimitExceeded)
        );
        let mut oversized = row(10, None, 3);
        oversized["body"] = Value::String("x".repeat(2_097_152));
        assert_eq!(
            read(REQUEST, vec![oversized], 3, false).err(),
            Some(LifecycleError::LimitExceeded)
        );
        assert!(ChatLifecycleFacade::new(0).is_err());
        assert_eq!(
            read(
                ReadRequest {
                    since_seq: -1,
                    ..REQUEST
                },
                vec![],
                0,
                false
            )
            .err(),
            Some(LifecycleError::InvalidRequest)
        );
    }

    #[test]
    fn holds_veto_expiry_and_a_preview_never_applies_tombstones() -> Result<(), LifecycleError> {
        let channel = ChatLifecycleFacade::new(7)?;
        let page = read(REQUEST, snapshot(), 15, false)?;
        let clear = Holds {
            legal: false,
            litigation: false,
        };
        let conversation = Conversation {
            id: 7,
            kind: ConversationKind::Channel,
            override_days: Some(1),
            holds: clear,
            is_gxp: false,
            change_seq: 15,
            last_purged_seq: 2,
        };
        let policy = RetentionPolicy {
            org_days: Some(30),
            ..RetentionPolicy::default()
        };
        let first = Message {
            conversation_id: 7,
            id: 11,
            seq: 3,
            created_at_secs: 0,
            pinned: false,
            tombstoned: false,
            holds: clear,
        };
        for holds in [
            Holds {
                legal: true,
                ..clear
            },
            Holds {
                litigation: true,
                ..clear
            },
        ] {
            let rows = [
                Message {
                    id: 10,
                    seq: 9,
                    holds,
                    ..first
                },
                first,
            ];
            let blocked = channel.plan_purge(
                Some(Conversation {
                    holds,
                    ..conversation
                }),
                policy,
                i64::MAX,
                &rows,
            )?;
            assert!(blocked.tombstones.is_empty());
            assert_eq!(blocked.last_purged_seq, 2);
            let plan = channel.plan_purge(Some(conversation), policy, 86_400, &rows)?;
            assert_eq!(plan.tombstones, [Tombstone { id: 11, seq: 3 }]);
            assert_eq!(plan.last_purged_seq, 3);
            let conflict = [first, Message { holds, ..first }];
            assert_eq!(
                channel.plan_purge(Some(conversation), policy, 86_400, &conflict),
                Err(LifecycleError::Retention(
                    retention::PlanError::DuplicateMessageId
                ))
            );
        }
        assert_eq!(
            channel.plan_purge(None, policy, 86_400, &[first]),
            Err(LifecycleError::Unavailable)
        );
        assert_eq!(
            channel.plan_purge(
                Some(Conversation {
                    id: 8,
                    ..conversation
                }),
                policy,
                86_400,
                &[first]
            ),
            Err(LifecycleError::InvalidSnapshot)
        );
        assert_eq!(
            channel.plan_purge(
                Some(conversation),
                policy,
                86_400,
                &vec![first; MAX_PURGE_ROWS + 1]
            ),
            Err(LifecycleError::LimitExceeded)
        );
        assert_eq!(page.sync.read_through(), 4);
        assert!(matches!(
            page.sync.message(11).map(|m| &m.content),
            Some(Content::Reply(_))
        ));
        Ok(())
    }
}
