//! Unmounted SOAP 1.1 GetStreamingEvents adapter. The host assigns unique
//! subscription IDs, filters changes by authorized folder and event type,
//! and revokes the handle on loss of access. No background sender or registry.
#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream;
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
    watermark: u64,
    last_frame_secs: u64,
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

    /// The host can terminate delivery even after the principal loses access.
    pub async fn revoke(&self) -> Result<(), wire::Error> {
        self.state
            .lock()
            .await
            .subscription
            .revoke(self.owner.mailbox.get())?;
        self.changed.notify_waiters();
        Ok(())
    }

    async fn open(
        self: Arc<Self>,
        owner: Owner,
        request: wire::GetStreamingEvents<'_>,
    ) -> Result<Body, StatusCode> {
        if self.owner != owner {
            return Err(StatusCode::NOT_FOUND);
        }
        let connection = {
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
            connection
        };
        // Only poll on downstream demand. Dropping the body drops the wire
        // connection, including while it is waiting for a heartbeat.
        let frames = stream::unfold(Some((self, connection)), |live| async move {
            let (subscription, connection) = live?;
            let frame = subscription.next_frame(&connection).await?;
            let terminal = matches!(
                frame.kind,
                wire::FrameKind::Closed | wire::FrameKind::Status(wire::StatusEvent::Missed)
            );
            let data = hyper::body::Frame::data(Bytes::from(frame.xml));
            Some((
                Ok::<_, BoxError>(data),
                (!terminal).then_some((subscription, connection)),
            ))
        });
        Ok(StreamBody::new(frames).boxed())
    }

    async fn next_frame(&self, connection: &wire::Connection) -> Option<wire::Frame> {
        loop {
            // Register before checking the queue so a concurrent enqueue or
            // revoke cannot be lost between the check and the wait.
            let changed = self.changed.notified();
            let wake = {
                let mut state = self.state.lock().await;
                let now = self.created.elapsed().as_secs();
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
                    return Some(frame);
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

impl EwsStreamingNotifyAdapter {
    /// Resolve only within the verified principal's live subscriptions.
    /// The adapter independently checks the returned handle and opaque ID.
    pub async fn handle(
        &self,
        request: Request<Body>,
        principal: Option<&MailboxPrincipal>,
        ctx: &RequestContext,
        request_id: &str,
        lookup: impl AsyncFnOnce(&MailboxPrincipal, &str) -> Result<Arc<Subscription>, LookupError>,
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
        authenticated(request, owner, ctx, request_id, async move |id| {
            lookup(principal, id).await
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
    lookup: impl AsyncFnOnce(&str) -> Result<Arc<Subscription>, LookupError>,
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
    let Ok(operation) = wire::decode_request(&body) else {
        return reject(StatusCode::BAD_REQUEST);
    };
    let subscription = match lookup(operation.subscription_id).await {
        Ok(subscription) => subscription,
        Err(LookupError::NotFound) => return reject(StatusCode::NOT_FOUND),
        Err(LookupError::Unavailable) => return reject(StatusCode::SERVICE_UNAVAILABLE),
    };
    let stream = match subscription.open(owner, operation).await {
        Ok(stream) => stream,
        Err(status) => return reject(status),
    };
    let mut reply = response::empty_response(StatusCode::OK, ctx.identity.proto, request_id);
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
        Arc::new(Subscription::from_owner(owner(), ID, 0, 120, 1).unwrap())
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
            SOAP.replace(ID, "a</t:SubscriptionId><t:SubscriptionId>b"),
            SOAP.replace(ID, "&unknown;"),
        ] {
            refused(post(invalid), StatusCode::BAD_REQUEST).await;
        }
    }

    async fn connect(sub: &Arc<Subscription>, current: Owner) -> Response<Body> {
        authenticated(post(SOAP), current, &context(), REQUEST_ID, async |id| {
            assert_eq!(id, ID);
            Ok(Arc::clone(sub))
        })
        .await
    }

    async fn read_xml(body: &mut Body) -> String {
        let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
        String::from_utf8(data.to_vec()).unwrap()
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
            (Ok(Arc::clone(&sub)), StatusCode::NOT_FOUND),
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
            Ok(Arc::clone(&sub))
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
