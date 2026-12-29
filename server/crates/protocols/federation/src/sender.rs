//! One peer's stream driver: exactly one `Sender` per peer owns both
//! directions of the single stream. The drain loop writes `federation_outbox`
//! strictly in `peer_seq` order (a write failure halts the peer so the daemon
//! re-dials; a failed seq is never skipped); the read loop is the stream's
//! single reader and handles acks, replay requests, inbound messages and
//! ephemeral frames. Wakeups come from `wake()`; a 3 s ticker only covers a
//! lost wakeup. All authority (sequence assignment, apply, ack) is in the
//! reducers.

use crate::{
    db::{FedDb, JsonbText, RawJsonb},
    error::FedError,
    flags::Flags,
    log::Logger,
    receiver::Receiver,
    stream::PeerStream,
    wire::{
        self, Frame, MsgEnvelope, KIND_ACK, KIND_EPHEMERAL, KIND_HELLO, KIND_MSG, KIND_RECEIPT,
        KIND_REPLAY_REQ,
    },
};
use setjoin_pg::Type;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

/// How far the sender may run ahead of durable acks.
pub const DEFAULT_WINDOW: i64 = 256;
/// Honoured replay requests: a burst of 5, then 1/s.
const REPLAY_BUCKET: f64 = 5.0;
const REPLAY_REFILL: f64 = 1.0;
/// Typing tokens (both directions): ~5, refill 1/s.
pub const EPHEMERAL_BUCKET: f64 = 5.0;
pub const EPHEMERAL_REFILL: f64 = 1.0;
/// Bound on an ephemeral wire write.
const EPHEMERAL_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// A tiny in-memory token bucket for loss-tolerant traffic.
pub struct TokenBucket {
    inner: Mutex<(f64, Instant)>,
    max: f64,
    refill: f64,
}

impl TokenBucket {
    pub fn new(max: f64, refill_per_sec: f64) -> Self {
        TokenBucket {
            inner: Mutex::new((max, Instant::now())),
            max,
            refill: refill_per_sec,
        }
    }
    pub fn allow(&self) -> bool {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        g.0 += now.duration_since(g.1).as_secs_f64() * self.refill;
        if g.0 > self.max {
            g.0 = self.max;
        }
        g.1 = now;
        if g.0 < 1.0 {
            return false;
        }
        g.0 -= 1.0;
        true
    }
}

/// Hub-room relay hook: (origin peer, minimal payload).
pub type RelayEphemeral = Arc<dyn Fn(String, Vec<u8>) + Send + Sync>;

struct Cursors {
    /// Highest seq written to THIS stream.
    sent: i64,
    /// Highest seq the peer durably acked (mirror of federation_peers.last_acked_seq).
    acked: i64,
    /// Bind acknowledgements to the exact sent content. Keep the active
    /// window plus one prior window for late, out-of-order acknowledgements.
    pending: BTreeMap<i64, String>,
}

pub struct Sender {
    db: Arc<dyn FedDb>,
    flags: Arc<dyn Flags>,
    peer: String,
    stream: Arc<PeerStream>,
    receiver: Receiver,
    log: Logger,
    window: i64,
    cursors: Mutex<Cursors>,
    wake: Notify,
    ephemeral_in: TokenBucket,
    replay_in: TokenBucket,
    relay_ephemeral: Mutex<Option<RelayEphemeral>>,
}

fn pg<T>(r: Result<T, String>) -> Result<T, FedError> {
    r.map_err(FedError::Other)
}

impl Sender {
    pub fn new(
        db: Arc<dyn FedDb>,
        flags: Arc<dyn Flags>,
        peer: &str,
        stream: Arc<PeerStream>,
        receiver: Receiver,
        log: Logger,
    ) -> Arc<Self> {
        Arc::new(Sender {
            db,
            flags,
            peer: peer.to_string(),
            stream,
            receiver,
            log,
            window: DEFAULT_WINDOW,
            cursors: Mutex::new(Cursors {
                sent: 0,
                acked: 0,
                pending: BTreeMap::new(),
            }),
            wake: Notify::new(),
            ephemeral_in: TokenBucket::new(EPHEMERAL_BUCKET, EPHEMERAL_REFILL),
            replay_in: TokenBucket::new(REPLAY_BUCKET, REPLAY_REFILL),
            relay_ephemeral: Mutex::new(None),
        })
    }

    pub fn set_relay_ephemeral(&self, hook: RelayEphemeral) {
        *self
            .relay_ephemeral
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    /// Non-blocking, coalescing: "check the cursor".
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// Drive the peer until `ctx` ends or the stream breaks (the error makes
    /// the daemon re-dial). A no-op error while feature.federation is OFF.
    pub async fn run(self: Arc<Self>, ctx: CancellationToken) -> Result<(), FedError> {
        if !self.flags.federation_enabled() {
            return Err(FedError::Disabled);
        }
        tokio::select! {
            biased;
            _ = ctx.cancelled() => {
                self.stream.close();
                return Err(FedError::other("context canceled"));
            }
            _ = self.stream.closed() => {
                return Err(FedError::other("federation: stream closed during cursor initialization"));
            }
            result = self.init_cursors() => result.map_err(|e| {
                FedError::other(format!("federation: init cursors for {}: {e}", self.peer))
            })?,
        }

        let reader = {
            let s = self.clone();
            let ctx = ctx.clone();
            tokio::spawn(async move { s.read_loop(ctx).await })
        };
        let result = self.clone().drive(&ctx, reader).await;
        result
    }

    async fn drive(
        self: Arc<Self>,
        ctx: &CancellationToken,
        mut reader: tokio::task::JoinHandle<Result<(), FedError>>,
    ) -> Result<(), FedError> {
        let mut ticker = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(3),
            Duration::from_secs(3),
        );
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        self.wake();
        let mut writer = std::pin::pin!(async {
            loop {
                tokio::select! {
                    _ = ticker.tick() => {}
                    _ = self.wake.notified() => {}
                }
                if let Err(error) = self.drain().await {
                    break Err(error);
                }
            }
        });
        let out = tokio::select! {
            biased;
            _ = ctx.cancelled() => Err(FedError::other("context canceled")),
            r = &mut reader => match r {
                Ok(r) => r,
                Err(e) => Err(FedError::other(format!("federation: read loop: {e}"))),
            },
            _ = self.stream.closed() => Err(FedError::other("federation: stream closed")),
            result = &mut writer => result,
        };
        // An interrupted drain may already have written part of a frame.
        self.stream.close();
        reader.abort();
        out
    }

    /// Reset the cursors to the durable `last_acked_seq`: the reconnect-resume.
    async fn init_cursors(&self) -> Result<(), String> {
        let rows = self
            .db
            .query(
                "SELECT COALESCE((SELECT last_acked_seq FROM federation_peers WHERE peer_domain=$1),0)",
                &[(&self.peer, Type::TEXT)],
            )
            .await?;
        let acked: i64 = rows
            .first()
            .ok_or("no rows")?
            .try_get(0)
            .map_err(|e| e.to_string())?;
        let mut c = self
            .cursors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        c.sent = acked;
        c.acked = acked;
        c.pending.clear();
        Ok(())
    }

    async fn send(&self, f: &Frame) -> Result<(), FedError> {
        let writer = self.stream.reserve_writer().await;
        if !self.flags.federation_enabled() {
            return Err(FedError::Disabled);
        }
        writer
            .write(f)
            .await
            .map_err(|e| FedError::other(e.to_string()))
    }

    /// Write every outbox row past the send cursor, in seq order, up to the
    /// in-flight window, halting on the first write failure.
    async fn drain(&self) -> Result<(), FedError> {
        loop {
            if !self.flags.federation_enabled() {
                return Err(FedError::Disabled);
            }
            let (low, limit) = {
                let c = self
                    .cursors
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (c.sent, self.window - (c.sent - c.acked))
            };
            if limit <= 0 {
                return Ok(()); // window full: an ack wakes us
            }
            let rows = pg(self
                .db
                .query(
                    "WITH frames AS MATERIALIZED (
                        SELECT o.peer_domain, o.peer_seq, o.stanza_id, o.content_type, o.payload,
                               public.federation_outbox_operation(o) AS operation
                          FROM public.federation_outbox o
                         WHERE o.peer_domain=$1 AND o.peer_seq > $2
                         ORDER BY o.peer_seq LIMIT $3 FOR UPDATE
                     ), pinned AS (
                        UPDATE public.federation_outbox o SET sent_operation=f.operation
                          FROM frames f
                         WHERE o.peer_domain=$1 AND o.peer_seq=f.peer_seq
                           AND o.sent_operation IS DISTINCT FROM f.operation
                     )
                     SELECT peer_seq, stanza_id, content_type, payload, operation::text
                       FROM frames ORDER BY peer_seq",
                    &[
                        (&self.peer, Type::TEXT),
                        (&low, Type::INT8),
                        (&limit, Type::INT8),
                    ],
                )
                .await)?;
            if rows.is_empty() {
                return Ok(());
            }
            let mut expected_sent = low;
            for row in rows {
                let seq: i64 = row.try_get(0).map_err(|e| FedError::other(e.to_string()))?;
                let stanza: String = row.try_get(1).map_err(|e| FedError::other(e.to_string()))?;
                let ct: String = row.try_get(2).map_err(|e| FedError::other(e.to_string()))?;
                let payload: Option<JsonbText> =
                    row.try_get(3).map_err(|e| FedError::other(e.to_string()))?;
                let operation: String =
                    row.try_get(4).map_err(|e| FedError::other(e.to_string()))?;
                if !self
                    .send_outbox_row(
                        seq,
                        &stanza,
                        &ct,
                        payload.map(|p| p.0),
                        operation,
                        &mut expected_sent,
                    )
                    .await?
                {
                    break;
                }
            }
        }
    }

    /// Write one outbox row, advancing `sent` BEFORE writing to the wire (#257)
    /// so a prompt valid ack/receipt arriving immediately on `read_loop` is
    /// never rejected as a forged future ack. Returns `Ok(false)` when a
    /// concurrent `replay_req` rewound `sent` below `expected_sent`.
    async fn send_outbox_row(
        &self,
        seq: i64,
        stanza: &str,
        ct: &str,
        payload: Option<Vec<u8>>,
        operation: String,
        expected_sent: &mut i64,
    ) -> Result<bool, FedError> {
        let env = MsgEnvelope {
            peer_seq: seq,
            content_type: ct.to_string(),
            payload,
        };
        let f = Frame::new(KIND_MSG, stanza, Some(env.encode()));
        // A queued frame cannot be acknowledged while an earlier write owns the stream.
        let writer = self.stream.reserve_writer().await;
        if !self.flags.federation_enabled() {
            return Err(FedError::Disabled);
        }
        let prev_sent = {
            let mut c = self
                .cursors
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if c.sent < *expected_sent {
                return Ok(false);
            }
            if c.pending.get(&seq).is_some_and(|saved| *saved != operation) {
                return Err(FedError::other(
                    "federation: changed outbox frame on replay",
                ));
            }
            c.pending.insert(seq, operation);
            let prev = c.sent;
            if seq > c.sent {
                c.sent = seq;
            }
            prev
        };
        if let Err(e) = writer.write(&f).await {
            let mut c = self
                .cursors
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if c.sent == seq {
                c.sent = prev_sent.max(c.acked);
            }
            return Err(FedError::other(e.to_string()));
        }
        *expected_sent = seq;
        Ok(true)
    }

    /// The single reader of the stream.
    async fn read_loop(self: Arc<Self>, ctx: CancellationToken) -> Result<(), FedError> {
        loop {
            let f = self.stream.read_frame().await.map_err(|e| {
                FedError::other(format!("federation: read from {}: {e}", self.peer))
            })?;
            if !self.flags.federation_enabled() {
                return Err(FedError::Disabled);
            }
            match f.kind.as_str() {
                KIND_ACK | KIND_RECEIPT => {
                    let seq = wire::decode_seq(f.payload.as_deref()).map_err(|e| {
                        FedError::other(format!(
                            "federation: unmarshal ack from {}: {e}",
                            self.peer
                        ))
                    })?;
                    self.apply_ack(seq).await?;
                    self.wake();
                }
                KIND_REPLAY_REQ => {
                    let seq = wire::decode_seq(f.payload.as_deref()).map_err(|e| {
                        FedError::other(format!(
                            "federation: unmarshal replay_req from {}: {e}",
                            self.peer
                        ))
                    })?;
                    if self.apply_replay_req(seq)? {
                        self.wake();
                    }
                }
                KIND_MSG => {
                    let resp = self.receiver.handle(&f).await.map_err(|e| {
                        FedError::other(format!(
                            "federation: handle inbound from {}: {e}",
                            self.peer
                        ))
                    })?;
                    self.send(&resp).await?;
                }
                // A reconnect hello's ResumeFromSeq is honoured at dial time.
                KIND_HELLO => {}
                KIND_EPHEMERAL => self.handle_ephemeral(&ctx, &f).await,
                other => self.log.warn(format!(
                    "federation: unknown frame kind peer={} kind={other:?}",
                    self.peer
                )),
            }
        }
    }

    /// A forged future ack would mark unsent rows acked and lose them on the
    /// next reconnect, so it is a protocol violation that halts the peer; the
    /// guard runs before the database is touched.
    async fn apply_ack(&self, peer_seq: i64) -> Result<(), FedError> {
        let operation = {
            let c = self
                .cursors
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let sent = c.sent;
            if peer_seq < 0 || peer_seq > sent {
                return Err(FedError::other(format!(
                    "federation: forged ack {peer_seq} from {}: beyond highest sent seq {sent} — stream halted",
                    self.peer
                )));
            }
            match c.pending.get(&peer_seq) {
                Some(operation) => Some(operation.clone()),
                None if peer_seq <= c.acked => None,
                None => return Err(FedError::other("federation: ack for an unsent frame")),
            }
        };
        let operation = match operation {
            Some(operation) => operation,
            None => {
                let Some(operation) = pg(self.db.unsettled_operation(&self.peer, peer_seq).await)?
                else {
                    return Ok(()); // Already settled, possibly reaped.
                };
                operation
            }
        };
        self.db
            .acknowledge(&self.peer, peer_seq, &operation)
            .await
            .map_err(|e| {
                FedError::other(format!(
                    "federation: ack {peer_seq} for {} operation={operation}: {e}",
                    self.peer
                ))
            })?;
        let mut c = self
            .cursors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        c.pending.remove(&peer_seq);
        if peer_seq > c.acked {
            c.acked = peer_seq;
            c.pending.retain(|seq, _| *seq > peer_seq - self.window);
        }
        Ok(())
    }

    /// Validate one replay request; true when the send cursor actually moved.
    /// A resume point beyond the send cursor is a forge (halts the peer); a
    /// rewind behind the durable ack is clamped; honoured rewinds are
    /// rate-capped so replay cannot amplify the retained outbox.
    pub fn apply_replay_req(&self, peer_seq: i64) -> Result<bool, FedError> {
        let mut c = self
            .cursors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let sent = c.sent;
        if peer_seq <= 0 || peer_seq - 1 > sent {
            return Err(FedError::other(format!(
                "federation: forged replay_req {peer_seq} from {}: invalid resume point for sent seq {sent} — stream halted",
                self.peer
            )));
        }
        let resume = (peer_seq - 1).max(c.acked);
        if resume >= sent {
            return Ok(false);
        }
        if !self.replay_in.allow() {
            drop(c);
            self.log.debug(format!(
                "federation: inbound replay throttled peer={}",
                self.peer
            ));
            return Ok(false);
        }
        c.sent = resume;
        drop(c);
        self.log.warn(format!(
            "federation: peer requested replay peer={} resume_from={peer_seq}",
            self.peer
        ));
        Ok(true)
    }

    /// Write a typing frame: no seq, no outbox row, no ack. Dropped (Ok) when
    /// the stream is busy. A stalled write also closes the stream to preserve
    /// frame boundaries on reconnect.
    pub async fn send_ephemeral(&self, payload: Vec<u8>) -> Result<(), FedError> {
        if !self.flags.federation_enabled() {
            return Ok(());
        }
        let f = Frame::new(KIND_EPHEMERAL, "", Some(payload));
        self.stream
            .try_write_frame(&f, EPHEMERAL_WRITE_TIMEOUT)
            .await
            .map(|_| ())
            .map_err(|e| FedError::other(e.to_string()))
    }

    /// Apply one inbound ephemeral frame. Never logs payload or addresses.
    async fn handle_ephemeral(&self, _ctx: &CancellationToken, f: &Frame) {
        if !self.flags.federation_enabled() {
            return;
        }
        // Throttle before any database round trip.
        if !self.ephemeral_in.allow() {
            self.log.debug(format!(
                "federation: inbound ephemeral throttled peer={}",
                self.peer
            ));
            return;
        }
        let Some(payload) = f.payload.as_deref() else {
            self.log.debug(format!(
                "federation: inbound ephemeral unmarshal failed — dropped peer={}",
                self.peer
            ));
            return;
        };
        let (op, room_id) = match decode_ephemeral(payload) {
            Ok(v) => v,
            Err(_) => {
                self.log.debug(format!(
                    "federation: inbound ephemeral unmarshal failed — dropped peer={}",
                    self.peer
                ));
                return;
            }
        };
        if op != "typing" {
            self.log.debug(format!(
                "federation: inbound ephemeral non-typing op dropped peer={}",
                self.peer
            ));
            return;
        }
        let jp = Some(RawJsonb(payload));
        let rows = match self
            .db
            .query(
                "SELECT federation_typing_notify($1,$2)",
                &[(&self.peer, Type::TEXT), (&jp, Type::JSONB)],
            )
            .await
        {
            Ok(r) => r,
            Err(e) => {
                self.log.warn(format!(
                    "federation: federation_typing_notify failed peer={} error={e}",
                    self.peer
                ));
                return;
            }
        };
        let verdict = rows
            .first()
            .and_then(|r| r.try_get::<_, JsonbText>(0).ok())
            .and_then(|j| decode_verdict(&j.0));
        let Some((ok, relay)) = verdict else {
            self.log.warn(format!(
                "federation: federation_typing_notify returned unparseable verdict peer={}",
                self.peer
            ));
            return;
        };
        if !ok {
            return; // untrusted/unresolvable: silently dropped
        }
        let hook = self
            .relay_ephemeral
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if relay {
            if let Some(h) = hook {
                // Rebuilt from the validated roomId only, never forwarded verbatim.
                h(self.peer.clone(), encode_ephemeral("typing", &room_id));
            }
        }
    }
}

fn decode_ephemeral(payload: &[u8]) -> serde_json::Result<(String, String)> {
    use setjoin_contracts::json::{parse_json, Object};

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Ephemeral {
        op: String,
        #[serde(default)]
        room_id: String,
        #[serde(default, rename = "fromAddr")]
        _from: String,
        #[serde(default, rename = "toAddr")]
        _to: String,
    }
    let frame = parse_json::<Object<Ephemeral>>(payload)?.0;
    Ok((frame.op, frame.room_id))
}

pub fn encode_ephemeral(op: &str, room_id: &str) -> Vec<u8> {
    let mut o = b"{\"op\":".to_vec();
    wire::push_string(&mut o, op);
    if !room_id.is_empty() {
        o.extend_from_slice(b",\"roomId\":");
        wire::push_string(&mut o, room_id);
    }
    o.push(b'}');
    o
}

/// A DM typing payload (`fromAddr`, `toAddr`).
pub fn encode_ephemeral_dm(from_addr: &str, to_addr: &str) -> Vec<u8> {
    let mut o = b"{\"op\":\"typing\"".to_vec();
    if !from_addr.is_empty() {
        o.extend_from_slice(b",\"fromAddr\":");
        wire::push_string(&mut o, from_addr);
    }
    if !to_addr.is_empty() {
        o.extend_from_slice(b",\"toAddr\":");
        wire::push_string(&mut o, to_addr);
    }
    o.push(b'}');
    o
}

fn decode_verdict(raw: &[u8]) -> Option<(bool, bool)> {
    #[derive(serde::Deserialize)]
    struct Verdict {
        ok: bool,
        #[serde(default)]
        relay: bool,
    }

    let verdict: Verdict = serde_json::from_slice(raw).ok()?;
    Some((verdict.ok, verdict.relay))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::BoxFut;
    use std::pin::Pin;
    use std::sync::atomic::AtomicBool;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    struct NoopDb;
    impl FedDb for NoopDb {
        fn acknowledge<'a>(
            &'a self,
            _peer: &'a str,
            _seq: i64,
            _operation: &'a str,
        ) -> BoxFut<'a, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }

        fn query<'a>(
            &'a self,
            _sql: &'a str,
            _params: &'a [setjoin_pg::Param<'a>],
        ) -> BoxFut<'a, Result<Vec<setjoin_pg::Row>, String>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    /// Writer that signals a barrier mid-write (after the frame is in flight)
    /// and waits until a gate opens before completing `poll_flush`, deterministically
    /// reproducing the prompt-receipt race where the peer's receipt arrives before
    /// `Sender::send` returns (#257).
    struct GatedWriter {
        inner: Vec<u8>,
        entered: Arc<Notify>,
        release: Arc<Notify>,
        flushing: bool,
    }
    impl AsyncWrite for GatedWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.inner.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            if !self.flushing {
                self.flushing = true;
                self.entered.notify_one();
                let release = self.release.clone();
                let waker = cx.waker().clone();
                tokio::spawn(async move {
                    release.notified().await;
                    waker.wake();
                });
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct PendingReader;
    impl AsyncRead for PendingReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    #[test]
    fn only_cursor_rewinds_consume_replay_tokens() {
        let stream = Arc::new(PeerStream::new(
            "peer.test",
            wire::Hello::new("peer.test"),
            PendingReader,
            tokio::io::sink(),
        ));
        let db: Arc<dyn FedDb> = Arc::new(NoopDb);
        let flags: Arc<dyn Flags> = Arc::new(AtomicBool::new(true));
        let receiver = Receiver::new(db.clone(), flags.clone(), "peer.test", Logger::discard());
        let sender = Sender::new(db, flags, "peer.test", stream, receiver, Logger::discard());
        {
            let mut c = sender.cursors.lock().unwrap();
            c.acked = 2;
            c.sent = 3;
        }
        let tokens = || sender.replay_in.inner.lock().unwrap().0;
        assert!(sender.apply_replay_req(0).is_err());
        assert_eq!(sender.cursors.lock().unwrap().sent, 3);
        assert_eq!(tokens(), REPLAY_BUCKET);
        assert_eq!(sender.apply_replay_req(4), Ok(false));
        assert_eq!(tokens(), REPLAY_BUCKET);
        assert_eq!(sender.apply_replay_req(1), Ok(true));
        assert_eq!(sender.cursors.lock().unwrap().sent, 2);
        assert_eq!(tokens(), REPLAY_BUCKET - 1.0);
        assert_eq!(sender.apply_replay_req(1), Ok(false));
        assert_eq!(tokens(), REPLAY_BUCKET - 1.0);
        assert!(sender.apply_replay_req(4).is_err());
    }

    #[tokio::test]
    async fn blocked_drain_stops_on_cancellation_or_reader_failure() {
        struct BlockedDb(CancellationToken);
        impl FedDb for BlockedDb {
            fn query<'a>(
                &'a self,
                _sql: &'a str,
                _params: &'a [setjoin_pg::Param<'a>],
            ) -> BoxFut<'a, Result<Vec<setjoin_pg::Row>, String>> {
                Box::pin(async {
                    self.0.cancel();
                    std::future::pending().await
                })
            }
        }

        for (cancel, evict, reason) in [
            (true, false, "context canceled"),
            (false, false, "reader failed"),
            (false, true, "federation: stream closed"),
        ] {
            let stream = Arc::new(PeerStream::new(
                "peer.test",
                wire::Hello::new("peer.test"),
                PendingReader,
                tokio::io::sink(),
            ));
            let ctx = CancellationToken::new();
            let stop = CancellationToken::new();
            let interrupt = if cancel { ctx.clone() } else { stop.clone() };
            let db = Arc::new(BlockedDb(interrupt));
            let flags = Arc::new(AtomicBool::new(true));
            let receiver = Receiver::new(db.clone(), flags.clone(), "peer.test", Logger::discard());
            let sender = Sender::new(
                db,
                flags,
                "peer.test",
                stream.clone(),
                receiver,
                Logger::discard(),
            );
            let peer_stream = stream.clone();
            let reader = tokio::spawn(async move {
                stop.cancelled().await;
                if evict {
                    peer_stream.close();
                    std::future::pending::<()>().await;
                }
                Err(FedError::other("reader failed"))
            });
            let result = tokio::time::timeout(Duration::from_secs(2), sender.drive(&ctx, reader))
                .await
                .unwrap();
            assert_eq!(result, Err(FedError::other(reason)));
            assert!(stream.is_closed());
        }
    }

    #[tokio::test]
    async fn disabled_drain_closes_stream_with_idle_reader() {
        use futures_util::FutureExt;

        let stream = Arc::new(PeerStream::new(
            "peer.test",
            wire::Hello::new("peer.test"),
            PendingReader,
            tokio::io::sink(),
        ));
        let db = Arc::new(NoopDb);
        let flags = Arc::new(AtomicBool::new(true));
        let receiver = Receiver::new(db.clone(), flags.clone(), "peer.test", Logger::discard());
        let sender = Sender::new(
            db,
            flags.clone(),
            "peer.test",
            stream.clone(),
            receiver,
            Logger::discard(),
        );
        let ctx = CancellationToken::new();
        let reader = tokio::spawn(sender.clone().read_loop(ctx.clone()));
        let mut driver = std::pin::pin!(sender.clone().drive(&ctx, reader));
        assert!(driver.as_mut().now_or_never().is_none());
        flags.store(false, std::sync::atomic::Ordering::Relaxed);
        sender.wake();
        assert_eq!(driver.now_or_never(), Some(Err(FedError::Disabled)));
        assert!(stream.is_closed());
    }

    #[tokio::test]
    async fn disable_while_reading_receipt_preserves_pending_frame() {
        use futures_util::FutureExt;

        let (reader, mut peer) = tokio::io::duplex(1024);
        let stream = Arc::new(PeerStream::new(
            "peer.test",
            wire::Hello::new("peer.test"),
            reader,
            tokio::io::sink(),
        ));
        let db = Arc::new(NoopDb);
        let flags = Arc::new(AtomicBool::new(true));
        let receiver = Receiver::new(db.clone(), flags.clone(), "peer.test", Logger::discard());
        let sender = Sender::new(
            db,
            flags.clone(),
            "peer.test",
            stream,
            receiver,
            Logger::discard(),
        );
        let mut expected = 0;
        assert!(sender
            .send_outbox_row(1, "s1", "text/plain", None, "opaque".into(), &mut expected)
            .await
            .unwrap());
        let mut reading = std::pin::pin!(sender.clone().read_loop(CancellationToken::new()));
        assert!(reading.as_mut().now_or_never().is_none());
        flags.store(false, std::sync::atomic::Ordering::Relaxed);
        let receipt = Frame::new(KIND_RECEIPT, "s1", Some(wire::encode_seq(1)));
        wire::write_frame(&mut peer, &receipt).await.unwrap();
        assert_eq!(reading.now_or_never(), Some(Err(FedError::Disabled)));
        let cursors = sender.cursors.lock().unwrap();
        assert_eq!((cursors.sent, cursors.acked), (1, 0));
        assert_eq!(cursors.pending.get(&1).map(String::as_str), Some("opaque"));
    }

    #[tokio::test]
    async fn disable_while_waiting_for_writer_preserves_cursor_and_sends_nothing() {
        use futures_util::FutureExt;
        use tokio::io::AsyncReadExt;

        let (writer, mut peer) = tokio::io::duplex(1024);
        let stream = Arc::new(PeerStream::new(
            "peer.test",
            wire::Hello::new("peer.test"),
            PendingReader,
            writer,
        ));
        let db = Arc::new(NoopDb);
        let flags = Arc::new(AtomicBool::new(true));
        let receiver = Receiver::new(db.clone(), flags.clone(), "peer.test", Logger::discard());
        let sender = Sender::new(
            db,
            flags.clone(),
            "peer.test",
            stream.clone(),
            receiver,
            Logger::discard(),
        );
        let reserved = stream.reserve_writer().await;
        let mut expected = 0;
        let mut queued = std::pin::pin!(sender.send_outbox_row(
            1,
            "s1",
            "text/plain",
            None,
            "opaque".into(),
            &mut expected,
        ));
        assert!(queued.as_mut().now_or_never().is_none());
        let ack = Frame::new(KIND_ACK, "s1", Some(wire::encode_seq(1)));
        let mut reply = std::pin::pin!(sender.send(&ack));
        assert!(reply.as_mut().now_or_never().is_none());
        flags.store(false, std::sync::atomic::Ordering::Relaxed);
        drop(reserved);
        assert_eq!(queued.await, Err(FedError::Disabled));
        assert_eq!(reply.await, Err(FedError::Disabled));
        sender
            .send_ephemeral(encode_ephemeral("typing", "room"))
            .await
            .unwrap();
        assert!(peer.read_u8().now_or_never().is_none());
        let cursors = sender.cursors.lock().unwrap();
        assert_eq!((cursors.sent, cursors.acked), (0, 0));
        assert!(cursors.pending.is_empty());
    }

    #[tokio::test]
    async fn ack_fails_while_outbox_row_waits_for_writer() {
        use futures_util::FutureExt;

        let (writer, _peer) = tokio::io::duplex(4);
        let stream = Arc::new(PeerStream::new(
            "peer.test",
            wire::Hello::new("peer.test"),
            PendingReader,
            writer,
        ));
        let db = Arc::new(NoopDb);
        let flags = Arc::new(AtomicBool::new(true));
        let receiver = Receiver::new(db.clone(), flags.clone(), "peer.test", Logger::discard());
        let sender = Sender::new(db, flags, "peer.test", stream, receiver, Logger::discard());
        let mut typing = std::pin::pin!(sender.send_ephemeral(encode_ephemeral("typing", "room")));
        assert!(typing.as_mut().now_or_never().is_none());
        let mut expected = 0;
        let mut queued = std::pin::pin!(sender.send_outbox_row(
            1,
            "s1",
            "text/plain",
            None,
            "opaque".into(),
            &mut expected,
        ));
        assert!(queued.as_mut().now_or_never().is_none());
        assert!(sender.apply_ack(1).await.is_err());
        let cursors = sender.cursors.lock().unwrap();
        assert_eq!((cursors.sent, cursors.acked), (0, 0));
        assert!(cursors.pending.is_empty());
    }

    #[tokio::test]
    async fn prompt_receipt_arriving_before_write_completes_is_accepted() {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let writer = GatedWriter {
            inner: Vec::new(),
            entered: entered.clone(),
            release: release.clone(),
            flushing: false,
        };
        let stream = Arc::new(PeerStream::new(
            "peer.test",
            wire::Hello::new("peer.test"),
            PendingReader,
            writer,
        ));
        let db: Arc<dyn FedDb> = Arc::new(NoopDb);
        let flags: Arc<dyn Flags> = Arc::new(AtomicBool::new(true));
        let receiver = Receiver::new(db.clone(), flags.clone(), "peer.test", Logger::discard());
        let sender = Sender::new(db, flags, "peer.test", stream, receiver, Logger::discard());

        // Exercise the exact production send_outbox_row() path used by drain().
        let s2 = sender.clone();
        let write_task = tokio::spawn(async move {
            let mut expected_sent = 0;
            s2.send_outbox_row(
                1,
                "s1",
                "application/x-setjoin-chat",
                Some(b"{}".to_vec()),
                "opaque".into(),
                &mut expected_sent,
            )
            .await
        });

        // Wait until write_frame is mid-flush (not yet returned!).
        entered.notified().await;
        // Prompt receipt for seq 1 arrives right now -> MUST be accepted.
        sender
            .apply_ack(1)
            .await
            .expect("prompt valid receipt must not be rejected as forged");
        assert_eq!(
            sender
                .cursors
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .acked,
            1
        );
        // A forged future ack (seq 2 > sent 1) MUST still be rejected.
        let forged = sender.apply_ack(2).await.unwrap_err();
        assert!(forged.to_string().contains("forged ack 2"), "{forged}");

        release.notify_one();
        assert!(write_task.await.unwrap().unwrap());
    }
}
