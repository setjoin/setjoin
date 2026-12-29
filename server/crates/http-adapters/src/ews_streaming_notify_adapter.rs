//! SOAP 1.1 GetStreamingEvents adapter. The host assigns unique
//! subscription IDs, filters changes by authorized folder and event type,
//! and revokes the handle on loss of access. No background sender or registry.
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream::{self, FuturesUnordered};
use http_body_util::{BodyExt, StreamBody};
use hyper::header::{self, HeaderValue};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::{ews_streaming_notify as wire, ews_subscription::Event, input, response};
use tokio::sync::{Mutex, Notify};
use tokio::time::{timeout_at, Instant};

use crate::{Body, BoxError, RequestContext};

#[derive(Default)]
pub struct EwsStreamingNotifyAdapter {
    pub enabled: bool,
}

pub enum LookupError {
    NotFound,
    Unavailable,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Owner {
    actor: ActorId,
    mailbox: MailboxId,
    generation: Generation,
}

impl Owner {
    fn checked(principal: &MailboxPrincipal) -> Result<Self, wire::Error> {
        if !principal.authority().is_owner()
            || principal.impersonator().is_some()
            || principal.agent_grant_id().is_some()
        {
            return Err(wire::Error::MailboxScope);
        }
        Ok(Self {
            actor: principal.actor(),
            mailbox: principal.mailbox(),
            generation: principal.generation(),
        })
    }
}

/// Host-held handle to one bounded subscription. Arc clones share the cursor,
/// revocation state and exclusive connection across HTTP requests.
pub struct Subscription {
    owner: Owner,
    created: Instant,
    state: Mutex<State>,
    changed: Notify,
}

struct State {
    subscription: wire::StreamingSubscription,
    // The wire cursor advances when poll drains a page. Retain that page
    // until the runtime requests another frame after its live access check.
    watermark: u64,
    pending: Option<Arc<Delivery>>,
    last_frame_secs: u64,
}

struct Delivery {
    kind: wire::FrameKind,
    xml: Bytes,
    // A successful reconnect takes over before its first body poll.
    retired: AtomicBool,
}

enum FrameOrigin {
    Open(Arc<Subscription>, wire::ConnectionId),
    Terminal,
}

/// Response extension for hosts that await live access after polling the
/// boxed body. Each frame carries its own origin, including on replay.
#[derive(Clone)]
pub struct DeliveryCheck(Arc<Mutex<Option<FrameOrigin>>>);

impl DeliveryCheck {
    /// Consume the check for the last frame before handing it to the client.
    /// On failure drop the body without polling it again (which would ACK).
    pub async fn can_deliver(&self) -> bool {
        let origin = self.0.lock().await.take();
        match origin {
            Some(FrameOrigin::Open(subscription, id)) => {
                let state = subscription.state.lock().await;
                state
                    .subscription
                    .can_deliver(&id, subscription.created.elapsed().as_secs())
            }
            // Closed and Missed detach during poll. The host still checks
            // the live account and all leases before returning either one.
            Some(FrameOrigin::Terminal) => true,
            None => false,
        }
    }
}

impl Subscription {
    pub fn new(
        principal: &MailboxPrincipal,
        id: &str,
        watermark: u64,
        lifetime_secs: u64,
        capacity: usize,
    ) -> Result<Self, wire::Error> {
        Self::from_owner(
            Owner::checked(principal)?,
            id,
            watermark,
            lifetime_secs,
            capacity,
        )
    }

    fn from_owner(
        owner: Owner,
        id: &str,
        watermark: u64,
        lifetime_secs: u64,
        capacity: usize,
    ) -> Result<Self, wire::Error> {
        let subscription = wire::StreamingSubscription::new(
            owner.mailbox.get(),
            id,
            watermark,
            0,
            lifetime_secs,
            capacity,
        )?;
        Ok(Self {
            owner,
            created: Instant::now(),
            state: Mutex::new(State {
                subscription,
                watermark,
                pending: None,
                last_frame_secs: 0,
            }),
            changed: Notify::new(),
        })
    }

    /// Only enqueue changes authorized for this subscription's filters.
    pub async fn enqueue(
        &self,
        principal: &MailboxPrincipal,
        event: Event<wire::Change<'_>>,
    ) -> Result<(), wire::Error> {
        self.enqueue_for(Owner::checked(principal)?, event).await
    }

    async fn enqueue_for(
        &self,
        owner: Owner,
        event: Event<wire::Change<'_>>,
    ) -> Result<(), wire::Error> {
        if self.owner != owner {
            return Err(wire::Error::MailboxScope);
        }
        self.state.lock().await.subscription.enqueue(
            owner.mailbox.get(),
            self.created.elapsed().as_secs(),
            event,
        )?;
        self.changed.notify_waiters();
        Ok(())
    }

    /// Publish a complete journal page while the host serializes its cursor.
    /// Contention returns Ok(false) without changing the queue. The caller
    /// must leave its cursor untouched and retry on the next refresh.
    pub fn try_enqueue_batch(
        &self,
        principal: &MailboxPrincipal,
        events: &[Event<wire::Change<'_>>],
    ) -> Result<bool, wire::Error> {
        if self.owner != Owner::checked(principal)? {
            return Err(wire::Error::MailboxScope);
        }
        let Ok(mut state) = self.state.try_lock() else {
            return Ok(false);
        };
        state.subscription.enqueue_batch(
            self.owner.mailbox.get(),
            self.created.elapsed().as_secs(),
            events,
        )?;
        drop(state);
        if !events.is_empty() {
            self.changed.notify_waiters();
        }
        Ok(true)
    }

    /// The host can terminate delivery even after the principal loses access.
    pub async fn revoke(&self) -> Result<(), wire::Error> {
        let mut state = self.state.lock().await;
        state.subscription.revoke(self.owner.mailbox.get())?;
        state.pending = None;
        drop(state);
        self.changed.notify_waiters();
        Ok(())
    }

    async fn open(
        &self,
        owner: Owner,
        request: wire::GetStreamingEvents<'_>,
    ) -> Result<(wire::Connection, Option<Weak<Delivery>>), StatusCode> {
        if self.owner != owner {
            return Err(StatusCode::NOT_FOUND);
        }
        let mut state = self.state.lock().await;
        let watermark = state.watermark;
        let now = self.created.elapsed().as_secs();
        let connection = state
            .subscription
            .open(owner.mailbox.get(), request, watermark, now)
            .map_err(|err| match err {
                wire::Error::AlreadyConnected => StatusCode::CONFLICT,
                wire::Error::UnknownSubscription
                | wire::Error::MailboxScope
                | wire::Error::Expired
                | wire::Error::Revoked => StatusCode::NOT_FOUND,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            })?;
        state.last_frame_secs = now;
        Ok((connection, state.pending.as_ref().map(Arc::downgrade)))
    }

    async fn acknowledge(&self, delivery: &Arc<Delivery>) {
        let mut state = self.state.lock().await;
        // A late poll of an old body cannot acknowledge a reconnect's replay.
        if state.pending.as_ref().is_some_and(|pending| {
            Arc::ptr_eq(pending, delivery) && !delivery.retired.load(Ordering::Acquire)
        }) {
            state.pending = None;
        }
    }

    async fn next_frame(&self, connection: &wire::Connection) -> Option<Arc<Delivery>> {
        loop {
            // Register before checking the queue so a concurrent enqueue or
            // revoke cannot be lost between the check and the wait.
            let changed = self.changed.notified();
            let wake = {
                let mut state = self.state.lock().await;
                let now = self.created.elapsed().as_secs();
                // Only a live, exclusively opened connection may replay.
                // Revocation clears pending under this same lock and the
                // connection deadline is capped by the subscription expiry.
                if state.subscription.can_deliver(&connection.id(), now) {
                    if let Some(pending) = state.pending.as_deref() {
                        let replay = Arc::new(Delivery {
                            kind: pending.kind,
                            xml: pending.xml.clone(),
                            retired: false.into(),
                        });
                        state.pending = Some(Arc::clone(&replay));
                        return Some(replay);
                    }
                }
                let watermark = state.watermark;
                // Headers have already been sent. End the stream without
                // exposing diagnostics on revocation, expiration or failure.
                if let Some(frame) = state
                    .subscription
                    .poll(self.owner.mailbox.get(), connection, watermark, now)
                    .ok()?
                {
                    state.watermark = frame.watermark;
                    state.last_frame_secs = now;
                    let delivery = Arc::new(Delivery {
                        kind: frame.kind,
                        xml: Bytes::from(frame.xml),
                        retired: false.into(),
                    });
                    if frame.watermark != frame.previous_watermark {
                        state.pending = Some(Arc::clone(&delivery));
                    }
                    return Some(delivery);
                }
                // Backpressure between body polls must not restart the timer.
                let due = state
                    .last_frame_secs
                    .checked_add(wire::HEARTBEAT_SECS)?
                    .min(connection.deadline_secs());
                self.created.checked_add(Duration::from_secs(due))?
            };
            let _ = timeout_at(wake, changed).await;
        }
    }
}

async fn wait_for_frame(
    subscription: Arc<Subscription>,
    connection: wire::Connection,
) -> Option<(Arc<Subscription>, wire::Connection, Arc<Delivery>)> {
    let frame = subscription.next_frame(&connection).await?;
    Some((subscription, connection, frame))
}

async fn stream_body(
    subscriptions: Vec<(Arc<Subscription>, wire::GetStreamingEvents<'_>)>,
    owner: Owner,
) -> Result<(Body, DeliveryCheck), StatusCode> {
    // No future is polled until every open succeeds. On failure or cancellation
    // dropping the set releases every exclusive connection already acquired.
    let waits = FuturesUnordered::new();
    let mut previous_deliveries = Vec::new();
    for (subscription, request) in subscriptions {
        let (connection, pending) = subscription.open(owner, request).await?;
        previous_deliveries.extend(pending);
        waits.push(wait_for_frame(subscription, connection));
    }
    // Commit only after every open succeeds. Weak references hold neither
    // queue locks nor revoked pages while a sibling open is pending.
    for previous in previous_deliveries {
        if let Some(delivery) = previous.upgrade() {
            delivery.retired.store(true, Ordering::Release);
        }
    }
    let previous: Option<(Arc<Subscription>, Arc<Delivery>)> = None;
    let check = DeliveryCheck(Arc::default());
    let frames = stream::unfold(
        (waits, previous, check.clone()),
        |(mut waits, previous, check)| async move {
            if let Some((subscription, delivery)) = previous {
                subscription.acknowledge(&delivery).await;
            }
            let (subscription, connection, delivery) =
                futures_util::StreamExt::next(&mut waits).await??;
            let origin = if matches!(
                delivery.kind,
                wire::FrameKind::Closed | wire::FrameKind::Status(wire::StatusEvent::Missed)
            ) {
                // ConnectionStatus Closed applies to the whole HTTP response.
                waits.clear();
                FrameOrigin::Terminal
            } else {
                let id = connection.id();
                waits.push(wait_for_frame(Arc::clone(&subscription), connection));
                FrameOrigin::Open(Arc::clone(&subscription), id)
            };
            *check.0.lock().await = Some(origin);
            let data = hyper::body::Frame::data(delivery.xml.clone());
            Some((
                Ok::<_, BoxError>(data),
                (waits, Some((subscription, delivery)), check),
            ))
        },
    );
    Ok((StreamBody::new(frames).boxed(), check))
}

impl EwsStreamingNotifyAdapter {
    /// Resolve all distinct IDs in one request, in document order. The host
    /// must track and recheck every lease before delivery. The adapter checks
    /// cardinality, ownership and each opaque ID before polling any handle.
    pub async fn handle(
        &self,
        request: Request<Body>,
        principal: Option<&MailboxPrincipal>,
        ctx: &RequestContext,
        request_id: &str,
        lookup: impl AsyncFnOnce(
            &MailboxPrincipal,
            &[&str],
        ) -> Result<Vec<Arc<Subscription>>, LookupError>,
    ) -> Response<Body> {
        let reject = |status| response::empty_response(status, ctx.identity.proto, request_id);
        if !self.enabled {
            return reject(StatusCode::NOT_FOUND);
        }
        let Some(principal) = principal else {
            let mut reply = reject(StatusCode::UNAUTHORIZED);
            reply.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
            );
            return reply;
        };
        let Ok(owner) = Owner::checked(principal) else {
            return reject(StatusCode::FORBIDDEN);
        };
        authenticated(request, owner, ctx, request_id, async move |ids| {
            lookup(principal, ids).await
        })
        .await
    }
}

fn soap_content_type(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(value) = values.next().and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let mut parts = value.split(';').map(str::trim_ascii);
    values.next().is_none()
        && parts
            .next()
            .is_some_and(|v| v.eq_ignore_ascii_case("text/xml"))
        && parts.next().is_none_or(|v| {
            v.eq_ignore_ascii_case("charset=utf-8") || v.eq_ignore_ascii_case("charset=\"utf-8\"")
        })
        && parts.next().is_none()
}

fn content_length(headers: &HeaderMap) -> Result<Option<usize>, StatusCode> {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let text = value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
    if values.next().is_some()
        || headers.contains_key(header::TRANSFER_ENCODING)
        || text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    text.parse::<usize>()
        .ok()
        .filter(|&n| n <= wire::MAX_REQUEST_BYTES)
        .map(Some)
        .ok_or(StatusCode::PAYLOAD_TOO_LARGE)
}

async fn authenticated(
    mut request: Request<Body>,
    owner: Owner,
    ctx: &RequestContext,
    request_id: &str,
    lookup: impl AsyncFnOnce(&[&str]) -> Result<Vec<Arc<Subscription>>, LookupError>,
) -> Response<Body> {
    let reject = |status| response::empty_response(status, ctx.identity.proto, request_id);
    if request.headers().contains_key(header::CONTENT_ENCODING) {
        return reject(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if !request
        .uri()
        .path()
        .eq_ignore_ascii_case("/EWS/Exchange.asmx")
    {
        return reject(StatusCode::NOT_FOUND);
    }
    if request.method() != Method::POST {
        let mut reply = reject(StatusCode::METHOD_NOT_ALLOWED);
        reply
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
        return reply;
    }
    if !soap_content_type(request.headers()) {
        return reject(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let length = match content_length(request.headers()) {
        Ok(length) => length,
        Err(status) => return reject(status),
    };
    let body = match input::read_body(&mut request, wire::MAX_REQUEST_BYTES).await {
        Ok(body) if length.is_none_or(|n| n == body.len()) => body,
        Err(413) => return reject(StatusCode::PAYLOAD_TOO_LARGE),
        _ => return reject(StatusCode::BAD_REQUEST),
    };
    let Ok(operations) = wire::decode_subscriptions(&body) else {
        return reject(StatusCode::BAD_REQUEST);
    };
    let ids: Vec<_> = operations.iter().map(|op| op.subscription_id).collect();
    let handles = match lookup(&ids).await {
        Ok(handles) if handles.len() == ids.len() && !handles.is_empty() => handles,
        Err(LookupError::NotFound) => return reject(StatusCode::NOT_FOUND),
        Ok(_) | Err(LookupError::Unavailable) => return reject(StatusCode::SERVICE_UNAVAILABLE),
    };
    let subscriptions = handles.into_iter().zip(operations).collect();
    let (stream, check) = match stream_body(subscriptions, owner).await {
        Ok(stream) => stream,
        Err(status) => return reject(status),
    };
    let mut reply = response::empty_response(StatusCode::OK, ctx.identity.proto, request_id);
    reply.extensions_mut().insert(check);
    reply.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/xml; charset=utf-8"),
    );
    *reply.body_mut() = stream;
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response_projection::{context, REQUEST_ID};
    use http_body_util::Full;
    use hyper::body::Frame;

    const PATH: &str = "/EWS/Exchange.asmx";
    const ID: &str = "opaque+/=";
    const SOAP: &str = "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
        xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
        xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
        <s:Body><m:GetStreamingEvents><m:SubscriptionIds>\
        <t:SubscriptionId>opaque+/=</t:SubscriptionId></m:SubscriptionIds>\
        <m:ConnectionTimeout>1</m:ConnectionTimeout></m:GetStreamingEvents></s:Body></s:Envelope>";

    fn owner() -> Owner {
        Owner {
            actor: ActorId::new(3).unwrap(),
            mailbox: MailboxId::new(7).unwrap(),
            generation: Generation(4),
        }
    }

    fn subscription() -> Arc<Subscription> {
        subscription_with_id(ID)
    }

    fn subscription_with_id(id: &str) -> Arc<Subscription> {
        Arc::new(Subscription::from_owner(owner(), id, 0, 120, 1).unwrap())
    }

    fn change(watermark: u64) -> Event<wire::Change<'static>> {
        Event {
            watermark,
            payload: wire::Change {
                kind: wire::ChangeKind::NewMail,
                item: wire::Item {
                    id: "private-item",
                    parent_folder_id: "inbox",
                },
                timestamp: "2026-01-02T03:04:05Z",
            },
        }
    }

    fn post(body: impl Into<Bytes>) -> Request<Body> {
        Request::post(PATH)
            .header(header::CONTENT_TYPE, "Text/XML; Charset=\"UTF-8\"")
            .body(
                Full::new(body.into())
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap()
    }

    fn unreadable() -> Request<Body> {
        let frames = stream::poll_fn::<Result<Frame<Bytes>, BoxError>, _>(|_| {
            panic!("refusal polled the body")
        });
        let mut request = post("");
        *request.body_mut() = StreamBody::new(frames).boxed();
        request
    }

    async fn assert_empty(reply: Response<Body>, status: StatusCode) {
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(reply.headers()["x-request-id"], REQUEST_ID);
        assert_eq!(
            reply.headers().contains_key(header::WWW_AUTHENTICATE),
            status == StatusCode::UNAUTHORIZED
        );
        let headers = format!("{:?}", reply.headers());
        for private in [ID, "private-item", "private-input", "transport-detail"] {
            assert!(!headers.contains(private));
        }
        assert!(reply
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }

    async fn refused(request: Request<Body>, status: StatusCode) {
        let reply = authenticated(request, owner(), &context(), REQUEST_ID, async |_| {
            panic!("invalid request reached lookup")
        })
        .await;
        if status == StatusCode::METHOD_NOT_ALLOWED {
            assert_eq!(reply.headers()[header::ALLOW], "POST");
        }
        assert_empty(reply, status).await;
    }

    #[tokio::test]
    async fn gates_precede_route_method_encoding_and_body() {
        for (adapter, status) in [
            (EwsStreamingNotifyAdapter::default(), StatusCode::NOT_FOUND),
            (
                EwsStreamingNotifyAdapter { enabled: true },
                StatusCode::UNAUTHORIZED,
            ),
        ] {
            for path in [PATH, "/unknown"] {
                let mut request = unreadable();
                *request.uri_mut() = path.parse().unwrap();
                *request.method_mut() = Method::GET;
                request
                    .headers_mut()
                    .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
                let reply = adapter
                    .handle(request, None, &context(), REQUEST_ID, async |_, _| {
                        panic!("missing principal reached lookup")
                    })
                    .await;
                assert_empty(reply, status).await;
            }
        }
    }

    #[tokio::test]
    async fn rejects_unsupported_headers_and_paths_before_reading() {
        let mut request = unreadable();
        *request.uri_mut() = "/ews/other".parse().unwrap();
        refused(request, StatusCode::NOT_FOUND).await;
        let mut get = unreadable();
        *get.method_mut() = Method::GET;
        refused(get, StatusCode::METHOD_NOT_ALLOWED).await;
        for encoding in ["", "identity", "gzip"] {
            let mut request = unreadable();
            request
                .headers_mut()
                .insert(header::CONTENT_ENCODING, HeaderValue::from_static(encoding));
            refused(request, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;
        }
        for media in [
            None,
            Some("application/soap+xml"),
            Some("text/xml;charset=utf-16"),
        ] {
            let mut request = unreadable();
            request.headers_mut().clear();
            if let Some(value) = media {
                request
                    .headers_mut()
                    .insert(header::CONTENT_TYPE, HeaderValue::from_static(value));
            }
            refused(request, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;
        }
        let mut duplicate = unreadable();
        duplicate
            .headers_mut()
            .append(header::CONTENT_TYPE, HeaderValue::from_static("text/xml"));
        refused(duplicate, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;
        let mut large = unreadable();
        large.headers_mut().insert(
            header::CONTENT_LENGTH,
            HeaderValue::from(wire::MAX_REQUEST_BYTES + 1),
        );
        refused(large, StatusCode::PAYLOAD_TOO_LARGE).await;
        let mut ambiguous = unreadable();
        for _ in 0..2 {
            ambiguous
                .headers_mut()
                .append(header::CONTENT_LENGTH, HeaderValue::from_static("1"));
        }
        refused(ambiguous, StatusCode::BAD_REQUEST).await;
    }

    #[tokio::test]
    async fn bounds_all_frames_and_rejects_incomplete_or_ambiguous_soap() {
        let mut request = post("");
        let chunks = [
            Ok::<_, BoxError>(Frame::data(Bytes::from(vec![
                b' ';
                wire::MAX_REQUEST_BYTES
            ]))),
            Ok(Frame::data(Bytes::from_static(b"x"))),
        ];
        *request.body_mut() = StreamBody::new(stream::iter(chunks)).boxed();
        refused(request, StatusCode::PAYLOAD_TOO_LARGE).await;
        let mut broken = post("");
        let chunks = [
            Ok(Frame::data(Bytes::from_static(SOAP.as_bytes()))),
            Err(BoxError::from("transport-detail")),
        ];
        *broken.body_mut() = StreamBody::new(stream::iter(chunks)).boxed();
        refused(broken, StatusCode::BAD_REQUEST).await;
        let mut short = post(SOAP);
        short
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("1"));
        refused(short, StatusCode::BAD_REQUEST).await;
        for invalid in [
            format!("{SOAP}trailing"),
            SOAP.replace(">1<", ">31<"),
            SOAP.replace(
                "<s:Body>",
                "<s:Header><t:ExchangeImpersonation/></s:Header><s:Body>",
            ),
            SOAP.replace(ID, "a</t:SubscriptionId><t:SubscriptionId>a"),
            SOAP.replace(ID, "&unknown;"),
        ] {
            refused(post(invalid), StatusCode::BAD_REQUEST).await;
        }
    }

    async fn connect(sub: &Arc<Subscription>, current: Owner) -> Response<Body> {
        authenticated(post(SOAP), current, &context(), REQUEST_ID, async |ids| {
            assert_eq!(ids, [ID]);
            Ok(vec![Arc::clone(sub)])
        })
        .await
    }

    fn pair_request() -> Request<Body> {
        post(SOAP.replace(
            "</m:SubscriptionIds>",
            "<t:SubscriptionId>other</t:SubscriptionId></m:SubscriptionIds>",
        ))
    }

    async fn connect_pair(first: &Arc<Subscription>, second: &Arc<Subscription>) -> Response<Body> {
        authenticated(
            pair_request(),
            owner(),
            &context(),
            REQUEST_ID,
            async |ids| {
                assert_eq!(ids, [ID, "other"]);
                Ok(vec![Arc::clone(first), Arc::clone(second)])
            },
        )
        .await
    }

    async fn read_xml(body: &mut Body) -> String {
        let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
        String::from_utf8(data.to_vec()).unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn delivery_check_is_per_frame_and_rechecks_time_after_queue_contention() {
        let sub = subscription();
        let mut reply = connect(&sub, owner()).await;
        let check = reply.extensions_mut().remove::<DeliveryCheck>().unwrap();
        let mut body = reply.into_body();
        assert!(!check.can_deliver().await);
        assert!(read_xml(&mut body).await.contains("<t:StatusEvent>"));
        assert!(check.can_deliver().await);
        assert!(!check.can_deliver().await);

        tokio::time::advance(Duration::from_secs(59 - wire::HEARTBEAT_SECS)).await;
        sub.enqueue_for(owner(), change(1)).await.unwrap();
        let page = read_xml(&mut body).await;
        assert!(page.contains("<t:Watermark>1</t:Watermark>"));
        let busy = sub.state.lock().await;
        let mut waiting = Box::pin(check.can_deliver());
        assert!(futures_util::poll!(&mut waiting).is_pending());
        drop(busy);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!waiting.await);
        drop(body);

        let mut retry = connect(&sub, owner()).await;
        let check = retry.extensions_mut().remove::<DeliveryCheck>().unwrap();
        assert_eq!(read_xml(retry.body_mut()).await, page);
        sub.revoke().await.unwrap();
        assert!(!check.can_deliver().await);
        assert_empty(connect(&sub, owner()).await, StatusCode::NOT_FOUND).await;
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_live_check_replays_before_new_events_until_next_demand() {
        let sub = subscription();
        sub.enqueue_for(owner(), change(1)).await.unwrap();
        let mut body = connect(&sub, owner()).await.into_body();
        let first = read_xml(&mut body).await;
        assert!(first.contains("<t:Watermark>1</t:Watermark>"));
        // The runtime has taken the frame but is still checking access.
        drop(body);
        sub.enqueue_for(owner(), change(2)).await.unwrap();
        let mut retry = connect(&sub, owner()).await.into_body();
        assert_eq!(read_xml(&mut retry).await, first);
        let second = read_xml(&mut retry).await;
        assert!(second.contains("<t:PreviousWatermark>1</t:PreviousWatermark>"));
        assert!(second.contains("<t:Watermark>2</t:Watermark>"));
        assert!(read_xml(&mut retry).await.contains("<t:StatusEvent>"));
        drop(retry);
        let mut resumed = connect(&sub, owner()).await.into_body();
        let heartbeat = read_xml(&mut resumed).await;
        assert!(heartbeat.contains("<t:StatusEvent>"));
        assert!(heartbeat.contains("<t:PreviousWatermark>2</t:PreviousWatermark>"));
    }

    #[tokio::test(start_paused = true)]
    async fn revoked_or_expired_subscription_cannot_replay_a_pending_frame() {
        for revoke in [true, false] {
            let sub = subscription();
            sub.enqueue_for(owner(), change(1)).await.unwrap();
            let mut body = connect(&sub, owner()).await.into_body();
            assert!(read_xml(&mut body).await.contains("private-item"));
            drop(body);
            let mut retry = connect(&sub, owner()).await.into_body();
            if revoke {
                sub.revoke().await.unwrap();
            } else {
                tokio::time::advance(Duration::from_secs(120)).await;
            }
            assert!(retry.frame().await.is_none());
            assert_empty(connect(&sub, owner()).await, StatusCode::NOT_FOUND).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn multiplexes_ready_subscriptions_and_releases_both_on_drop() {
        let first = subscription();
        let second = subscription_with_id("other");
        let reply = connect_pair(&first, &second).await;
        assert_eq!(reply.status(), StatusCode::OK);
        let mut body = reply.into_body();
        let (xml, result) =
            tokio::join!(biased; read_xml(&mut body), second.enqueue_for(owner(), change(7)));
        result.unwrap();
        assert!(xml.contains("<t:SubscriptionId>other</t:SubscriptionId>"));
        assert!(xml.contains("<t:Watermark>7</t:Watermark>"));
        first.enqueue_for(owner(), change(1)).await.unwrap();
        let xml = read_xml(&mut body).await;
        assert!(xml.contains(&format!("<t:SubscriptionId>{ID}</t:SubscriptionId>")));
        assert!(xml.contains("<t:Watermark>1</t:Watermark>"));
        assert_eq!(first.created.elapsed(), Duration::ZERO);
        drop(body);
        let mut retry = connect_pair(&first, &second).await.into_body();
        assert_eq!(read_xml(&mut retry).await, xml);
        assert!(read_xml(&mut retry).await.contains("<t:StatusEvent>"));
        assert!(read_xml(&mut retry).await.contains("<t:StatusEvent>"));
        assert!(read_xml(&mut retry)
            .await
            .contains("<m:ConnectionStatus>Closed</m:ConnectionStatus>"));
        assert!(retry.frame().await.is_none());
        assert_eq!(first.created.elapsed().as_secs(), 60);
    }

    #[tokio::test]
    async fn later_lookup_or_open_failure_leaves_first_subscription_untouched() {
        let first = subscription();
        first.enqueue_for(owner(), change(1)).await.unwrap();
        let reply = authenticated(
            pair_request(),
            owner(),
            &context(),
            REQUEST_ID,
            async |ids| {
                assert_eq!(ids, [ID, "other"]);
                Err(LookupError::Unavailable)
            },
        )
        .await;
        assert_empty(reply, StatusCode::SERVICE_UNAVAILABLE).await;
        assert_empty(connect_pair(&first, &first).await, StatusCode::NOT_FOUND).await;
        let second = subscription_with_id("other");
        let request = wire::GetStreamingEvents {
            subscription_id: "other",
            connection_timeout_minutes: 1,
        };
        let held = second.open(owner(), request).await.unwrap();
        assert_empty(connect_pair(&first, &second).await, StatusCode::CONFLICT).await;
        drop(held);
        let mut body = connect_pair(&first, &second).await.into_body();
        assert!(read_xml(&mut body)
            .await
            .contains("<t:Watermark>1</t:Watermark>"));
    }

    #[tokio::test(start_paused = true)]
    async fn bad_batch_receipts_and_invalid_siblings_never_consume_a_page() {
        let first = subscription();
        let second = subscription_with_id("other");
        first.enqueue_for(owner(), change(1)).await.unwrap();
        second.enqueue_for(owner(), change(2)).await.unwrap();
        for handles in [
            vec![],
            vec![first.clone()],
            vec![first.clone(), second.clone(), subscription_with_id("extra")],
        ] {
            let reply = authenticated(
                pair_request(),
                owner(),
                &context(),
                REQUEST_ID,
                async move |ids| {
                    assert_eq!(ids, [ID, "other"]);
                    Ok(handles)
                },
            )
            .await;
            assert_empty(reply, StatusCode::SERVICE_UNAVAILABLE).await;
        }
        assert_empty(connect_pair(&second, &first).await, StatusCode::NOT_FOUND).await;
        for foreign in [
            Owner {
                actor: ActorId::new(8).unwrap(),
                ..owner()
            },
            Owner {
                mailbox: MailboxId::new(9).unwrap(),
                ..owner()
            },
            Owner {
                generation: Generation(5),
                ..owner()
            },
        ] {
            let wrong = Arc::new(Subscription::from_owner(foreign, "other", 0, 120, 1).unwrap());
            assert_empty(connect_pair(&first, &wrong).await, StatusCode::NOT_FOUND).await;
        }
        let revoked = subscription_with_id("other");
        revoked.revoke().await.unwrap();
        assert_empty(connect_pair(&first, &revoked).await, StatusCode::NOT_FOUND).await;
        let mut body = connect_pair(&first, &second).await.into_body();
        let both = read_xml(&mut body).await + &read_xml(&mut body).await;
        for watermark in [1, 2] {
            assert!(both.contains(&format!("<t:Watermark>{watermark}</t:Watermark>")));
        }
        assert_eq!(first.created.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_while_opening_a_sibling_releases_the_first_connection() {
        fn assert_send<T: Send>(_: &T) {}
        let first = subscription();
        let second = subscription_with_id("other");
        first.enqueue_for(owner(), change(1)).await.unwrap();
        let blocked = second.state.lock().await;
        let mut opening = Box::pin(connect_pair(&first, &second));
        assert_send(&opening);
        assert!(futures_util::poll!(&mut opening).is_pending());
        assert_empty(connect(&first, owner()).await, StatusCode::CONFLICT).await;
        drop(opening);
        drop(blocked);
        let mut body = connect_pair(&first, &second).await.into_body();
        assert!(read_xml(&mut body)
            .await
            .contains("<t:Watermark>1</t:Watermark>"));
        assert_eq!(first.created.elapsed(), Duration::ZERO);
    }

    // DOX "EWS streaming delivery": only subscriptions in the same HTTP
    // response close together. A live retry replays Missed before new mail.
    #[tokio::test(start_paused = true)]
    async fn missed_replay_and_resync_leave_another_mailbox_stream_running() {
        let first = subscription();
        let peer = Owner {
            actor: ActorId::new(8).unwrap(),
            mailbox: MailboxId::new(9).unwrap(),
            ..owner()
        };
        let second = Arc::new(Subscription::from_owner(peer, "peer", 0, 120, 1).unwrap());
        let mut other = authenticated(
            post(SOAP.replace(ID, "peer")),
            peer,
            &context(),
            REQUEST_ID,
            async |ids| {
                assert_eq!(ids, ["peer"]);
                Ok(vec![Arc::clone(&second)])
            },
        )
        .await;
        assert_eq!(other.status(), StatusCode::OK);
        let check = other.extensions_mut().remove::<DeliveryCheck>().unwrap();
        let mut old = connect(&first, owner()).await;
        let original_check = old.extensions_mut().remove::<DeliveryCheck>().unwrap();
        for watermark in [1, 2] {
            first.enqueue_for(owner(), change(watermark)).await.unwrap();
        }
        let missed = read_xml(old.body_mut()).await;
        assert!(original_check.can_deliver().await);
        assert!(missed.contains("ErrorMissedNotificationEvents"));
        assert!(missed.contains("<t:Watermark>2</t:Watermark>"));
        assert!(missed.contains("<m:ConnectionStatus>Closed</m:ConnectionStatus>"));

        let mut item = change(2);
        item.payload.item.id = "peer-item";
        second.enqueue_for(peer, item).await.unwrap();
        let page = read_xml(other.body_mut()).await;
        assert!(check.can_deliver().await);
        assert!(page.contains("<t:SubscriptionId>peer</t:SubscriptionId>"));
        assert!(page.contains("<t:PreviousWatermark>0</t:PreviousWatermark>"));
        assert!(page.contains(r#"<t:ItemId Id="peer-item"/>"#));

        first.enqueue_for(owner(), change(3)).await.unwrap();
        let mut retry = connect(&first, owner()).await;
        assert_eq!(retry.status(), StatusCode::OK);
        let replay_check = retry.extensions_mut().remove::<DeliveryCheck>().unwrap();
        // The old EOF arrives after the new headers, before any replay demand.
        assert!(old.body_mut().frame().await.is_none());
        assert_eq!(read_xml(retry.body_mut()).await, missed);
        assert!(replay_check.can_deliver().await);
        assert!(retry.body_mut().frame().await.is_none());
        let mut resumed = connect(&first, owner()).await.into_body();
        let next = read_xml(&mut resumed).await;
        assert!(next.contains("<t:PreviousWatermark>2</t:PreviousWatermark>"));
        assert!(next.contains("<t:Watermark>3</t:Watermark>"));
        assert!(next.contains(r#"<t:ItemId Id="private-item"/>"#));

        let heartbeat = read_xml(other.body_mut()).await;
        assert!(check.can_deliver().await);
        assert!(heartbeat.contains("<t:SubscriptionId>peer</t:SubscriptionId>"));
        assert!(heartbeat.contains("<t:PreviousWatermark>2</t:PreviousWatermark>"));
        assert!(heartbeat.contains("<t:StatusEvent><t:Watermark>2</t:Watermark>"));
        assert_eq!(second.created.elapsed().as_secs(), wire::HEARTBEAT_SECS);
    }

    #[tokio::test(start_paused = true)]
    async fn timed_out_body_cannot_acknowledge_a_page_after_reconnect() {
        for old_poll_first in [true, false] {
            let sub = subscription();
            sub.enqueue_for(owner(), change(1)).await.unwrap();
            let mut old = connect(&sub, owner()).await.into_body();
            let page = read_xml(&mut old).await;
            assert!(page.contains("<t:Watermark>1</t:Watermark>"));
            // The one-minute connection ends halfway through the lease.
            tokio::time::advance(Duration::from_secs(60)).await;
            sub.enqueue_for(owner(), change(2)).await.unwrap();
            let mut retry = connect(&sub, owner()).await;
            assert_eq!(retry.status(), StatusCode::OK);
            let check = retry.extensions_mut().remove::<DeliveryCheck>().unwrap();
            if old_poll_first {
                assert!(old.frame().await.is_none());
            }
            assert_eq!(read_xml(retry.body_mut()).await, page);
            assert!(check.can_deliver().await);
            if !old_poll_first {
                assert!(old.frame().await.is_none());
            }
            // Drop before the replacement acknowledges the replay. Even a
            // later old poll must leave the replay available a second time.
            drop(retry);
            let mut resumed = connect(&sub, owner()).await.into_body();
            assert_eq!(read_xml(&mut resumed).await, page);
            let next = read_xml(&mut resumed).await;
            assert!(next.contains("<t:PreviousWatermark>1</t:PreviousWatermark>"));
            assert!(next.contains("<t:Watermark>2</t:Watermark>"));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn abandoned_pair_open_preserves_the_original_missed_acknowledgement() {
        for cancel in [false, true] {
            let first = subscription();
            first.enqueue_for(owner(), change(1)).await.unwrap();
            first.enqueue_for(owner(), change(2)).await.unwrap();
            let mut old = connect(&first, owner()).await.into_body();
            let missed = read_xml(&mut old).await;
            assert!(missed.contains("ErrorMissedNotificationEvents"));
            if cancel {
                let second = subscription_with_id("other");
                let blocked = second.state.lock().await;
                let mut opening = Box::pin(connect_pair(&first, &second));
                assert!(futures_util::poll!(&mut opening).is_pending());
                drop(opening);
                drop(blocked);
            } else {
                let rejected = connect_pair(&first, &first).await;
                assert_empty(rejected, StatusCode::NOT_FOUND).await;
            }
            assert!(old.frame().await.is_none());
            first.enqueue_for(owner(), change(3)).await.unwrap();
            let mut resumed = connect(&first, owner()).await.into_body();
            let page = read_xml(&mut resumed).await;
            assert!(page.contains("<t:PreviousWatermark>2</t:PreviousWatermark>"));
            assert!(page.contains("<t:Watermark>3</t:Watermark>"));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn missed_frame_closes_all_connections_and_survives_a_stale_acknowledgement() {
        let first = subscription();
        let second = subscription_with_id("other");
        second.enqueue_for(owner(), change(1)).await.unwrap();
        second.enqueue_for(owner(), change(2)).await.unwrap();
        let mut body = connect_pair(&first, &second).await.into_body();
        let missed = read_xml(&mut body).await;
        assert!(missed.contains("ErrorMissedNotificationEvents"));
        let mut retry = connect_pair(&first, &second).await.into_body();
        assert_eq!(read_xml(&mut retry).await, missed);
        assert!(body.frame().await.is_none());
        drop(retry);
        let mut resumed = connect_pair(&first, &second).await.into_body();
        assert_eq!(read_xml(&mut resumed).await, missed);
        assert!(resumed.frame().await.is_none());
        let mut next = connect_pair(&first, &second).await.into_body();
        for _ in 0..2 {
            let heartbeat = read_xml(&mut next).await;
            assert!(heartbeat.contains("<t:StatusEvent>"));
            assert!(heartbeat.contains("<m:ResponseCode>NoError</m:ResponseCode>"));
        }
    }

    #[tokio::test]
    async fn hides_foreign_stale_missing_and_revoked_subscriptions() {
        let sub = subscription();
        for foreign in [
            Owner {
                actor: ActorId::new(8).unwrap(),
                ..owner()
            },
            Owner {
                mailbox: MailboxId::new(9).unwrap(),
                ..owner()
            },
            Owner {
                generation: Generation(5),
                ..owner()
            },
        ] {
            assert_eq!(
                sub.enqueue_for(foreign, change(1)).await,
                Err(wire::Error::MailboxScope)
            );
            assert_empty(connect(&sub, foreign).await, StatusCode::NOT_FOUND).await;
        }
        for (result, status) in [
            (Ok(vec![Arc::clone(&sub)]), StatusCode::NOT_FOUND),
            (Err(LookupError::NotFound), StatusCode::NOT_FOUND),
            (
                Err(LookupError::Unavailable),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
        ] {
            let mut request = post(SOAP.replace(ID, "private-input"));
            request.headers_mut().insert(
                header::AUTHORIZATION,
                HeaderValue::from_static("private-input"),
            );
            let reply = authenticated(request, owner(), &context(), REQUEST_ID, async move |_| {
                result
            })
            .await;
            assert_empty(reply, status).await;
        }
        sub.enqueue_for(owner(), change(1)).await.unwrap();
        let mut body = connect(&sub, owner()).await.into_body();
        sub.revoke().await.unwrap();
        assert!(body.frame().await.is_none());
        assert_empty(connect(&sub, owner()).await, StatusCode::NOT_FOUND).await;
    }

    #[tokio::test(start_paused = true)]
    async fn streams_on_demand_reconnects_and_closes_at_the_requested_deadline() {
        let sub = subscription();
        let mut xml = SOAP.as_bytes().to_vec();
        xml.resize(wire::MAX_REQUEST_BYTES, b' ');
        let mut request = post(xml);
        request.headers_mut().insert(
            header::CONTENT_LENGTH,
            HeaderValue::from(wire::MAX_REQUEST_BYTES),
        );
        let reply = authenticated(request, owner(), &context(), REQUEST_ID, async |_| {
            Ok(vec![Arc::clone(&sub)])
        })
        .await;
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(
            reply.headers()[header::CONTENT_TYPE],
            "text/xml; charset=utf-8"
        );
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        assert!(!reply.headers().contains_key(header::CONTENT_LENGTH));
        assert_empty(connect(&sub, owner()).await, StatusCode::CONFLICT).await;
        sub.enqueue_for(owner(), change(1)).await.unwrap();
        drop(reply);
        let mut body = connect(&sub, owner()).await.into_body();
        let xml = read_xml(&mut body).await;
        assert!(xml.contains("<t:NewMailEvent>"));
        assert!(xml.contains("private-item"));
        assert!(xml.contains("<t:PreviousWatermark>0</t:PreviousWatermark>"));
        tokio::time::advance(Duration::from_secs(17)).await;
        let heartbeat = read_xml(&mut body).await;
        assert_eq!(sub.created.elapsed().as_secs(), wire::HEARTBEAT_SECS);
        assert!(heartbeat.contains("<t:StatusEvent>"));
        assert!(heartbeat.contains("<t:PreviousWatermark>1</t:PreviousWatermark>"));
        assert!(read_xml(&mut body)
            .await
            .contains("<m:ConnectionStatus>Closed</m:ConnectionStatus>"));
        assert!(body.frame().await.is_none());
        assert_eq!(sub.created.elapsed().as_secs(), 60);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_empty(connect(&sub, owner()).await, StatusCode::NOT_FOUND).await;
    }

    #[tokio::test(start_paused = true)]
    async fn wakeups_deliver_events_and_revocation_without_waiting_for_heartbeat() {
        let sub = subscription();
        let mut body = connect(&sub, owner()).await.into_body();
        let (xml, result) =
            tokio::join!(biased; read_xml(&mut body), sub.enqueue_for(owner(), change(2)));
        result.unwrap();
        assert!(xml.contains("<t:Watermark>2</t:Watermark>"));
        let (next, result) = tokio::join!(biased; body.frame(), sub.revoke());
        result.unwrap();
        assert!(next.is_none());
        assert_eq!(sub.created.elapsed(), Duration::ZERO);
    }

    #[tokio::test]
    async fn missed_event_is_terminal_and_does_not_expose_queued_items() {
        let sub = subscription();
        sub.enqueue_for(owner(), change(1)).await.unwrap();
        sub.enqueue_for(owner(), change(2)).await.unwrap();
        let mut body = connect(&sub, owner()).await.into_body();
        let xml = read_xml(&mut body).await;
        assert!(xml.contains("ErrorMissedNotificationEvents"));
        assert!(!xml.contains("private-item"));
        assert!(body.frame().await.is_none());
    }
}
