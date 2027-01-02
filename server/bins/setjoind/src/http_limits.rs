//! Resource bounds for the public and loopback HTTP listeners.
use std::time::Duration;

#[derive(Clone, Copy, Debug)]
pub struct HttpLimits {
    /// Total header/body read budget, without extending it for trickled bytes.
    pub read: Duration,
    /// Handler and complete response-write budget.
    pub write: Duration,
    /// Keep-alive time between requests; h2 control frames do not refresh it.
    pub idle: Duration,
    /// Shared capacity across HTTP, HTTPS, handshakes and upgraded transports.
    pub max_connections: usize,
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            read: Duration::from_secs(30),
            write: Duration::from_secs(120),
            idle: Duration::from_secs(120),
            max_connections: 1024,
        }
    }
}

impl HttpLimits {
    pub(crate) fn validate(self) -> Result<(), String> {
        let now = Instant::now();
        if [self.read, self.write, self.idle]
            .into_iter()
            .any(|limit| limit.is_zero() || now.checked_add(limit).is_none())
            || self.max_connections == 0
            || self.max_connections > tokio::sync::Semaphore::MAX_PERMITS
        {
            return Err(
                "HTTP deadlines and connection capacity must be positive and supported".into(),
            );
        }
        Ok(())
    }
}

use crate::{Body, BoxError};
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::sync::watch;
use tokio::time::Instant;

// A budget that fit at startup may overflow when a later request starts.
fn deadline(start: Instant, budget: Duration) -> Instant {
    start.checked_add(budget).unwrap_or(start)
}

#[derive(Clone, Copy)]
struct Deadlines {
    read: Option<Instant>,
    write: Instant,
}

#[derive(Clone)]
struct State {
    next_id: u64,
    first_http1_bytes: bool,
    timed_out: bool,
    requests: std::collections::BTreeMap<u64, Deadlines>,
    idle_since: Instant,
    header: Option<Instant>,
    pending_write: Option<Instant>,
    unflushed_write: Option<Instant>,
}

impl State {
    fn header_or_idle_deadline(&self, idle: Duration) -> Option<Instant> {
        self.header.or_else(|| {
            (self.requests.is_empty() && self.unflushed_write.is_none())
                .then(|| deadline(self.idle_since, idle))
        })
    }

    fn latch_input_timeout(&mut self, now: Instant, idle: Duration) {
        let at = self.header_or_idle_deadline(idle);
        self.timed_out |= at.is_some_and(|at| at <= now);
    }
}

pub(crate) struct Activity {
    state: watch::Sender<State>,
    limits: HttpLimits,
}

impl Activity {
    pub(crate) fn new(limits: HttpLimits) -> Arc<Self> {
        Arc::new(Self {
            limits,
            state: watch::channel(State {
                next_id: 0,
                first_http1_bytes: false,
                timed_out: false,
                requests: Default::default(),
                idle_since: Instant::now(),
                header: Some(deadline(Instant::now(), limits.read)),
                pending_write: None,
                unflushed_write: None,
            })
            .0,
        })
    }

    pub(crate) fn start(self: &Arc<Self>, empty: bool) -> (ActiveRequest, Option<Reading>) {
        let mut id = 0;
        self.state.send_modify(|state| {
            id = state.next_id;
            state.next_id += 1;
            let now = Instant::now();
            state.latch_input_timeout(now, self.limits.idle);
            let write = deadline(now, self.limits.write);
            let read = state
                .header
                .take()
                .unwrap_or_else(|| deadline(now, self.limits.read));
            state.requests.insert(
                id,
                Deadlines {
                    read: (!empty).then_some(read),
                    write,
                },
            );
        });
        (
            ActiveRequest {
                activity: self.clone(),
                id,
            },
            (!empty).then(|| Reading {
                activity: self.clone(),
                id,
            }),
        )
    }

    /// Already-used connections need no grace, even after their last
    /// response finished. A partial HTTP/1 header keeps its read deadline.
    pub(crate) async fn ready_to_drain(&self, deadline: Instant) -> bool {
        let mut state = self.state.subscribe();
        let _ = tokio::time::timeout_at(deadline, state.wait_for(|s| s.next_id != 0)).await;
        let current = state.borrow();
        current.next_id != 0 || current.first_http1_bytes
    }

    fn input(&self, http2: bool) {
        self.state.send_if_modified(|state| {
            if http2 {
                if state.header.is_some() {
                    let now = Instant::now();
                    state.latch_input_timeout(now, self.limits.idle);
                    state.header = None;
                    state.idle_since = now;
                    true
                } else {
                    false
                }
            } else if state.next_id == 0 && !state.first_http1_bytes {
                // The first header's timer already runs from connection setup.
                state.first_http1_bytes = true;
                true
            } else if state.header.is_none()
                && state
                    .requests
                    .values()
                    .all(|request| request.read.is_none())
            {
                let now = Instant::now();
                state.latch_input_timeout(now, self.limits.idle);
                state.header = Some(deadline(now, self.limits.read));
                true
            } else {
                false
            }
        });
    }

    fn write_started(&self) {
        self.state.send_if_modified(|state| {
            if state.pending_write.is_some() {
                return false;
            }
            state.pending_write = Some(
                state
                    .requests
                    .values()
                    .map(|request| request.write)
                    .chain(state.unflushed_write)
                    .min()
                    .unwrap_or_else(|| deadline(Instant::now(), self.limits.write)),
            );
            true
        });
    }

    fn write_flushed(&self) {
        self.state.send_if_modified(|state| {
            let pending = state.pending_write.take();
            let unflushed = state.unflushed_write.take();
            let now = Instant::now();
            state.timed_out |=
                pending.is_some_and(|at| at <= now) || unflushed.is_some_and(|at| at <= now);
            // Control frames (including PING ACKs) must never refresh idle.
            if unflushed.is_some() && state.requests.is_empty() {
                state.idle_since = now;
            }
            pending.is_some() || unflushed.is_some()
        });
    }

    pub(crate) async fn expired(&self) {
        let mut receiver = self.state.subscribe();
        loop {
            let deadline =
                {
                    let state = receiver.borrow_and_update();
                    // An HTTP/2 stream can finish on another task before the timer is polled.
                    if state.timed_out {
                        return;
                    }
                    state
                        .header_or_idle_deadline(self.limits.idle)
                        .into_iter()
                        .chain(state.pending_write)
                        .chain(state.unflushed_write)
                        .chain(state.requests.values().flat_map(|request| {
                            request.read.into_iter().chain(Some(request.write))
                        }))
                        .min()
                };
            match deadline {
                Some(deadline) if deadline <= Instant::now() => return,
                Some(deadline) => tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => {},
                    _ = receiver.changed() => {},
                },
                None => {
                    let _ = receiver.changed().await;
                }
            }
        }
    }
}

pub(crate) struct ActiveRequest {
    activity: Arc<Activity>,
    id: u64,
}
impl ActiveRequest {
    pub(crate) fn is_first(&self) -> bool {
        self.id == 0
    }

    /// Extend this request's write deadline by `limits.write` from now.
    /// Used by long-lived `text/event-stream` responses whenever a frame
    /// (including `: keepalive\n\n`) is delivered so healthy idle SSE streams
    /// survive past the 120 s per-write budget while stalled writers still abort (#390).
    pub(crate) fn refresh_write(&self) {
        self.activity.state.send_modify(|state| {
            let now = Instant::now();
            if let Some(request) = state.requests.get_mut(&self.id) {
                if now < request.write {
                    request.write = deadline(now, self.activity.limits.write);
                }
            }
        });
    }
}
impl Drop for ActiveRequest {
    fn drop(&mut self) {
        self.activity.state.send_modify(|state| {
            // Multiple HTTP/2 responses can finish before a single socket flush.
            if let Some(request) = state.requests.remove(&self.id) {
                state.timed_out |= request.read.is_some_and(|at| at <= Instant::now());
                state.unflushed_write = Some(
                    state
                        .unflushed_write
                        .map_or(request.write, |at| at.min(request.write)),
                );
            }
            state.idle_since = Instant::now();
        });
    }
}

pub(crate) struct Reading {
    activity: Arc<Activity>,
    id: u64,
}
impl Drop for Reading {
    fn drop(&mut self) {
        self.activity.state.send_modify(|state| {
            if let Some(request) = state.requests.get_mut(&self.id) {
                state.timed_out |= request.read.take().is_some_and(|at| at <= Instant::now());
            }
        });
    }
}

pub(crate) struct RequestBody {
    inner: Body,
    reading: Option<Reading>,
}
impl RequestBody {
    pub(crate) fn new(inner: Body, reading: Option<Reading>) -> Self {
        Self { inner, reading }
    }
}
impl HttpBody for RequestBody {
    type Data = bytes::Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let result = Pin::new(&mut self.inner).poll_frame(cx);
        if matches!(result, Poll::Ready(None) | Poll::Ready(Some(Err(_))))
            || self.inner.is_end_stream()
        {
            self.reading.take();
        }
        result
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Observe the first HTTP/1 byte separately from keep-alive idle waiting.
/// Hyper's header timer includes that idle wait; Go starts ReadTimeout on input.
/// Detection also covers h2c before hyper's auto engine has selected HTTP/2.
pub(crate) struct HttpIo<S> {
    inner: S,
    activity: Arc<Activity>,
    http2: Option<bool>,
    prefix: Vec<u8>,
    // The upgraded transport retains capacity until its socket is dropped.
    _permit: tokio::sync::OwnedSemaphorePermit,
}
impl<S> HttpIo<S> {
    pub(crate) fn new(
        inner: S,
        activity: Arc<Activity>,
        http2: Option<bool>,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Self {
        Self {
            inner,
            activity,
            http2,
            prefix: Vec::new(),
            _permit: permit,
        }
    }
}
impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for HttpIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let input = &buf.filled()[before..];
            if !input.is_empty() {
                const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
                if self.http2 != Some(false) && self.prefix.len() < PREFACE.len() {
                    let remaining = PREFACE.len() - self.prefix.len();
                    self.prefix
                        .extend_from_slice(&input[..input.len().min(remaining)]);
                    if self.http2.is_none() {
                        if !PREFACE.starts_with(&self.prefix) {
                            self.http2 = Some(false);
                        } else if self.prefix.len() == PREFACE.len() {
                            self.http2 = Some(true);
                        }
                    }
                }
                // A partial H2 preface is still subject to the read timer.
                if let Some(h2) = self.http2 {
                    if !h2 || self.prefix.len() == PREFACE.len() {
                        self.activity.input(h2);
                    }
                }
            }
        }
        result
    }
}
impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for HttpIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.activity.write_started();
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_flush(cx);
        if result.is_ready() {
            self.activity.write_flushed();
        }
        result
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.activity.write_started();
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) struct ResponseBody {
    inner: Body,
    active: Option<Arc<ActiveRequest>>,
    refresh_on_frame: bool,
}

// Hyper may retain a final DATA frame in its HTTP/2 flow-control queue after
// dropping the Body. Keep the request alive until every queued byte is consumed.
// Bytes::from_owner preserves zero-copy payloads, including slices and clones.
struct OutputChunk {
    data: bytes::Bytes,
    _active: Arc<ActiveRequest>,
}
impl AsRef<[u8]> for OutputChunk {
    fn as_ref(&self) -> &[u8] {
        self.data.as_ref()
    }
}
impl ResponseBody {
    pub(crate) fn new(inner: Body, active: ActiveRequest) -> Self {
        Self::build(inner, active, false)
    }

    pub(crate) fn new_streaming(inner: Body, active: ActiveRequest) -> Self {
        Self::build(inner, active, true)
    }

    fn build(inner: Body, active: ActiveRequest, refresh_on_frame: bool) -> Self {
        let active = if inner.is_end_stream() {
            None
        } else {
            Some(Arc::new(active))
        };
        Self {
            inner,
            active,
            refresh_on_frame,
        }
    }
}
impl HttpBody for ResponseBody {
    type Data = bytes::Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let result = Pin::new(&mut self.inner).poll_frame(cx);
        let result = match result {
            Poll::Ready(Some(Ok(frame))) => {
                if self.refresh_on_frame {
                    if let Some(active) = &self.active {
                        active.refresh_write();
                    }
                }
                Poll::Ready(Some(Ok(frame.map_data(|data| match &self.active {
                    Some(active) => bytes::Bytes::from_owner(OutputChunk {
                        data,
                        _active: active.clone(),
                    }),
                    None => data,
                }))))
            }
            result => result,
        };
        if matches!(result, Poll::Ready(None) | Poll::Ready(Some(Err(_))))
            || self.inner.is_end_stream()
        {
            self.active.take();
        }
        result
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;

    #[test]
    fn rejects_unrepresentable_listener_deadlines() {
        let limits = HttpLimits::default();
        assert!(limits.validate().is_ok());
        for invalid in [
            HttpLimits {
                read: Duration::MAX,
                ..limits
            },
            HttpLimits {
                write: Duration::MAX,
                ..limits
            },
            HttpLimits {
                idle: Duration::MAX,
                ..limits
            },
        ] {
            assert!(invalid.validate().is_err());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn listener_deadlines_expire_if_the_clock_outgrows_a_validated_budget() {
        let start = Instant::now();
        // Find the last representable whole-second offset on this platform.
        let mut seconds = 0_u64;
        for bit in (0..64).rev() {
            let candidate = seconds | (1_u64 << bit);
            if start.checked_add(Duration::from_secs(candidate)).is_some() {
                seconds = candidate;
            }
        }
        let limits = HttpLimits {
            read: Duration::from_secs(seconds),
            ..HttpLimits::default()
        };
        assert!(limits.validate().is_ok());
        tokio::time::advance(Duration::from_secs(1)).await;
        let now = Instant::now();
        assert!(now.checked_add(limits.read).is_none());
        let activity = Activity::new(limits);
        activity.expired().await;
        assert_eq!(Instant::now(), now);
    }

    #[tokio::test(start_paused = true)]
    async fn empty_h1_request_cannot_clear_an_expired_header() {
        let limits = HttpLimits::default();
        let activity = Activity::new(limits);
        activity.input(false);
        tokio::time::advance(limits.read).await;
        let (_request, _) = activity.start(true);
        assert!(activity.expired().now_or_never().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn late_h2_preface_cannot_clear_an_expired_read() {
        let limits = HttpLimits::default();
        let activity = Activity::new(limits);
        tokio::time::advance(limits.read).await;
        activity.input(true);
        assert!(activity.expired().now_or_never().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_input_respects_the_idle_deadline_on_h1_and_h2() {
        let limits = HttpLimits::default();
        for http2 in [false, true] {
            for expired in [false, true] {
                let activity = Activity::new(limits);
                activity.input(http2);
                let (first, _) = activity.start(true);
                drop(first);
                activity.write_started();
                activity.write_flushed();

                let remaining = if expired { 0 } else { 1 };
                tokio::time::advance(limits.idle - Duration::from_millis(remaining)).await;
                activity.input(http2);
                let (_next, _) = activity.start(true);
                assert_eq!(activity.expired().now_or_never().is_some(), expired);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn late_h2_body_completion_cannot_clear_an_expired_read() {
        let limits = HttpLimits::default();
        for response_first in [false, true] {
            let activity = Activity::new(limits);
            activity.input(true);
            let (request, reading) = activity.start(false);
            tokio::time::advance(limits.read).await;
            let now = Instant::now();
            if response_first {
                drop(request);
            } else {
                drop(reading);
            }
            activity.expired().await;
            assert_eq!(Instant::now(), now);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn sse_refresh_and_flush_cannot_revive_an_expired_write() {
        let limits = HttpLimits::default();
        let activity = Activity::new(limits);
        activity.input(true);
        let (request, _) = activity.start(true);
        tokio::time::advance(limits.write / 2).await;
        request.refresh_write();
        let renewed = Instant::now() + limits.write;
        assert_eq!(activity.state.borrow().requests[&request.id].write, renewed);
        tokio::time::advance(limits.write).await;
        request.refresh_write();
        activity.expired().await;
        assert_eq!(Instant::now(), renewed);
        drop(request);
        activity.write_started();
        activity.write_flushed();
        activity.expired().await;
        assert_eq!(Instant::now(), renewed);
    }

    #[tokio::test(start_paused = true)]
    async fn queued_empty_response_keeps_original_deadline_before_first_socket_write() {
        for idle in [Duration::from_secs(2), Duration::from_secs(30)] {
            let limits = HttpLimits {
                write: Duration::from_secs(10),
                idle,
                ..HttpLimits::default()
            };
            let activity = Activity::new(limits);
            activity.input(true);
            let start = Instant::now();
            let (request, _) = activity.start(true);
            tokio::time::advance(Duration::from_secs(3)).await;
            let response = ResponseBody::new(Body::default(), request);
            assert!(response.is_end_stream());

            activity.expired().await;
            let budget = limits.write;
            assert!((budget..=budget + Duration::from_millis(1)).contains(&start.elapsed()));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn pending_control_write_cannot_suspend_idle_but_response_flush_keeps_write_budget() {
        let limits = HttpLimits {
            idle: Duration::from_secs(4),
            write: Duration::from_secs(10),
            ..HttpLimits::default()
        };
        for control in [true, false] {
            let activity = Activity::new(limits);
            activity.input(true);
            let start = Instant::now();
            let (request, _) = activity.start(true);
            drop(request);
            activity.write_started();
            if control {
                activity.write_flushed();
                tokio::time::advance(limits.idle / 2).await;
                activity.write_started();
            }
            activity.expired().await;
            let budget = if control { limits.idle } else { limits.write };
            assert!((budget..=budget + Duration::from_millis(1)).contains(&start.elapsed()));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn overlapping_h2_responses_keep_the_earliest_write_deadline_until_flush() {
        let limits = HttpLimits::default();
        let activity = Activity::new(limits);
        activity.input(true);
        let (first, _) = activity.start(true);
        let first_deadline = Instant::now() + limits.write;
        tokio::time::advance(Duration::from_secs(1)).await;
        let (batched, _) = activity.start(true);
        let (later, _) = activity.start(true);
        let later_deadline = Instant::now() + limits.write;

        drop(first);
        drop(batched);
        activity.write_started();
        assert_eq!(activity.state.borrow().pending_write, Some(first_deadline));
        activity.write_flushed();
        drop(later);
        activity.write_started();
        assert_eq!(activity.state.borrow().pending_write, Some(later_deadline));
    }

    #[tokio::test(start_paused = true)]
    async fn control_write_after_flush_has_its_own_budget_without_extending_idle() {
        let limits = HttpLimits {
            write: Duration::from_secs(5),
            ..HttpLimits::default()
        };
        let activity = Activity::new(limits);
        activity.input(true);
        let (request, _) = activity.start(true);
        let original = Instant::now() + limits.write;
        tokio::time::advance(Duration::from_secs(1)).await;
        drop(request);
        activity.write_started();
        assert_eq!(activity.state.borrow().pending_write, Some(original));
        activity.write_flushed();
        let idle_since = Instant::now();

        tokio::time::advance(limits.write).await;
        activity.write_started();
        assert_eq!(
            activity.state.borrow().pending_write,
            Some(Instant::now() + limits.write)
        );
        activity.write_flushed();
        assert_eq!(activity.state.borrow().idle_since, idle_since);
    }
}
