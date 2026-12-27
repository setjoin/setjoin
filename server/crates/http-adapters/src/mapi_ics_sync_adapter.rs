//! Unmounted, server-local ICS checkpoint POST. The host serializes requests
//! for one authorized folder and sync configuration. Neither the checkpoint
//! nor its CRC establishes authority over a mailbox or change stream.
#![forbid(unsafe_code)]

use crate::Body;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{header, header::HeaderValue, HeaderMap, Method, Request, Response, StatusCode};
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_http_wire::{
    input::read_body,
    mapi_ics_sync_state::{Delta, Error, Restore, SyncState},
    mapi_rop::MAX_BUFFER_SIZE,
};

const MEDIA_TYPE: &str = "application/octet-stream";
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const LARGE: StatusCode = StatusCode::PAYLOAD_TOO_LARGE;

#[derive(Default)]
pub struct MapiIcsSyncAdapter {
    pub enabled: bool,
}

/// The host supplies the last delivered state and the complete authoritative
/// successor for the same scope. For initial sync use an empty mailbox state.
pub struct Admission<'a> {
    pub principal: &'a MailboxPrincipal,
    pub floor: &'a SyncState,
    pub next: SyncState,
}

/// Available only in the successful response's local extensions. Deliver the
/// delta before persisting the new state. On failure retain the original floor.
#[derive(Clone)]
pub struct PendingSync {
    pub state: SyncState,
    pub delta: Delta,
}

impl MapiIcsSyncAdapter {
    pub async fn handle(
        &self,
        request: Request<Body>,
        admission: Option<Admission<'_>>,
    ) -> Response<Body> {
        if !self.enabled {
            return response(Err(StatusCode::NOT_FOUND));
        }
        let Some(admission) = admission else {
            return response(Err(StatusCode::UNAUTHORIZED));
        };
        let Ok(grant) = admission.principal.require_read() else {
            return response(Err(StatusCode::FORBIDDEN));
        };
        response(
            authenticated(
                request,
                grant.mailbox().get(),
                admission.floor,
                admission.next,
            )
            .await,
        )
    }
}

fn validate_headers(headers: &HeaderMap) -> Result<Option<usize>, StatusCode> {
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    if !types
        .next()
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(MEDIA_TYPE.as_bytes()))
        || types.next().is_some()
        || headers.contains_key(header::CONTENT_ENCODING)
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if headers.contains_key(header::TRANSFER_ENCODING) || headers.contains_key(header::TRAILER) {
        return Err(BAD);
    }
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(raw) = lengths.next() else {
        return Ok(None);
    };
    if lengths.next().is_some()
        || raw.len() > 20
        || (raw.len() > 1 && raw.as_bytes().starts_with(b"0"))
        || !raw.as_bytes().iter().all(u8::is_ascii_digit)
    {
        return Err(BAD);
    }
    let len = raw
        .to_str()
        .map_err(|_| BAD)?
        .parse::<usize>()
        .map_err(|_| BAD)?;
    if len > MAX_BUFFER_SIZE {
        return Err(LARGE);
    }
    Ok(Some(len))
}

async fn authenticated(
    mut request: Request<Body>,
    mailbox_id: i64,
    floor: &SyncState,
    next: SyncState,
) -> Result<PendingSync, StatusCode> {
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let declared = validate_headers(request.headers())?;
    let bytes = read_body(&mut request, MAX_BUFFER_SIZE)
        .await
        .map_err(|code| if code == 413 { LARGE } else { BAD })?;
    if declared.is_some_and(|len| len != bytes.len()) {
        return Err(BAD);
    }
    advance(mailbox_id, &bytes, floor, next).map_err(|error| match error {
        Error::InvalidMailbox | Error::WrongMailbox => StatusCode::FORBIDDEN,
        Error::Rollback => StatusCode::CONFLICT,
        Error::TooManyRanges => LARGE,
        Error::InvalidCheckpoint | Error::InvalidRange | Error::UnsortedOrOverlapping => BAD,
    })
}

fn advance(
    mailbox_id: i64,
    checkpoint: &[u8],
    floor: &SyncState,
    next: SyncState,
) -> Result<PendingSync, Error> {
    let Restore::Resume(mut state) = SyncState::restore(mailbox_id, checkpoint, Some(floor))?
    else {
        // Full sync requires a separate host decision. Never reset on bad input.
        return Err(Error::InvalidCheckpoint);
    };
    // A valid but invented higher watermark could silently skip changes.
    if &state != floor {
        return Err(Error::InvalidCheckpoint);
    }
    let delta = state.advance(next)?;
    Ok(PendingSync { state, delta })
}

fn response(result: Result<PendingSync, StatusCode>) -> Response<Body> {
    let mut reply = Response::new(
        Empty::<Bytes>::new()
            .map_err(|never| match never {})
            .boxed(),
    );
    let status = match result {
        Ok(pending) => {
            reply.extensions_mut().insert(pending);
            StatusCode::NO_CONTENT
        }
        Err(status) => status,
    };
    *reply.status_mut() = status;
    let headers = reply.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    if status == StatusCode::UNAUTHORIZED {
        headers.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
        );
    } else if status == StatusCode::METHOD_NOT_ALLOWED {
        headers.insert(header::ALLOW, HeaderValue::from_static("POST"));
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::StreamBody;
    use hyper::body::Frame;
    use setjoin_http_wire::mapi_ics_sync_state::CounterRange;

    fn range(first: u64, last: u64) -> CounterRange {
        CounterRange {
            replica: [1; 16],
            first,
            last,
        }
    }

    #[test]
    fn advances_sparse_changes_and_removes_ids_without_committing() -> Result<(), Error> {
        let floor = SyncState::new(7, &[range(1, 2), range(5, 6)], &[range(1, 4)])?;
        let checkpoint = floor.checkpoint()?;
        let next = SyncState::new(7, &[range(1, 8)], &[range(2, 5)])?;
        let pending = advance(7, &checkpoint, &floor, next.clone())?;
        assert_eq!(pending.state, next);
        assert_eq!(pending.state.cnset_seen().watermark([1; 16]), Some(8));
        assert_eq!(
            pending.delta.unseen_changes.ranges(),
            &[range(3, 4), range(7, 8)]
        );
        assert_eq!(pending.delta.added_ids.ranges(), &[range(5, 5)]);
        assert_eq!(pending.delta.removed_ids.ranges(), &[range(1, 1)]);
        assert_eq!(floor.checkpoint()?, checkpoint);
        Ok(())
    }

    #[test]
    fn rejects_untrusted_progress_and_id_only_replay() -> Result<(), Error> {
        let floor = SyncState::new(7, &[range(1, 4)], &[range(1, 2)])?;
        let next = SyncState::new(7, &[range(1, 8)], &[])?;
        let stale_ids = SyncState::new(7, &[range(1, 4)], &[range(1, 3)])?;
        for bytes in [next.checkpoint()?, stale_ids.checkpoint()?, Vec::new()] {
            assert!(matches!(
                advance(7, &bytes, &floor, next.clone()),
                Err(Error::InvalidCheckpoint)
            ));
        }
        Ok(())
    }

    fn post(bytes: Vec<u8>) -> Request<Body> {
        Request::post("/?MailboxId=8")
            .header(header::CONTENT_TYPE, MEDIA_TYPE)
            .body(
                http_body_util::Full::new(Bytes::from(bytes))
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap()
    }

    async fn refused(reply: Response<Body>, status: u16) {
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "private, no-store");
        assert_eq!(
            reply.headers().contains_key(header::WWW_AUTHENTICATE),
            status == 401
        );
        assert!(reply.extensions().get::<PendingSync>().is_none());
        assert!(reply
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }

    #[tokio::test]
    async fn disabled_and_missing_auth_take_precedence() {
        for (adapter, status) in [
            (MapiIcsSyncAdapter::default(), 404),
            (MapiIcsSyncAdapter { enabled: true }, 401),
        ] {
            let mut req = post(Vec::new());
            req.headers_mut().remove(header::CONTENT_TYPE);
            req.headers_mut()
                .insert("x-mailbox-id", HeaderValue::from_static("7"));
            refused(adapter.handle(req, None).await, status).await;
        }
    }

    #[tokio::test]
    async fn validates_post_and_singleton_media_before_reading() -> Result<(), Error> {
        let floor = SyncState::new(7, &[], &[])?;
        let check = async |req| response(authenticated(req, 7, &floor, floor.clone()).await);
        let mut get = post(Vec::new());
        *get.method_mut() = Method::GET;
        let reply = check(get).await;
        assert_eq!(reply.headers()[header::ALLOW], "POST");
        refused(reply, 405).await;
        for value in [
            None,
            Some("text/plain"),
            Some("application/octet-stream; extra"),
        ] {
            let mut req = post(vec![0; MAX_BUFFER_SIZE + 1]);
            req.headers_mut().remove(header::CONTENT_TYPE);
            if let Some(value) = value {
                req.headers_mut()
                    .insert(header::CONTENT_TYPE, HeaderValue::from_static(value));
            }
            refused(check(req).await, 415).await;
        }
        for (name, value) in [
            (header::CONTENT_TYPE, MEDIA_TYPE),
            (header::CONTENT_ENCODING, "gzip"),
        ] {
            let mut req = post(floor.checkpoint()?);
            req.headers_mut()
                .append(name, HeaderValue::from_static(value));
            refused(check(req).await, 415).await;
        }
        Ok(())
    }

    #[test]
    fn rejects_ambiguous_framing_before_reading() {
        for (name, value) in [
            (header::CONTENT_LENGTH, "00"),
            (header::CONTENT_LENGTH, "020"),
            (header::TRANSFER_ENCODING, "chunked"),
            (header::TRAILER, "Digest"),
        ] {
            let mut req = post(Vec::new());
            req.headers_mut()
                .insert(name, HeaderValue::from_static(value));
            assert_eq!(validate_headers(req.headers()), Err(BAD));
        }
        let mut req = post(Vec::new());
        req.headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        assert_eq!(validate_headers(req.headers()), Ok(Some(0)));
    }

    #[tokio::test]
    async fn bounds_declared_and_streamed_bytes_and_refuses_damage() -> Result<(), Error> {
        let floor = SyncState::new(7, &[], &[])?;
        let check = async |req| response(authenticated(req, 7, &floor, floor.clone()).await);
        for (length, status) in [("32769", 413), ("+20", 400), ("19", 400)] {
            let mut req = post(floor.checkpoint()?);
            req.headers_mut()
                .insert(header::CONTENT_LENGTH, HeaderValue::from_static(length));
            refused(check(req).await, status).await;
        }
        let mut duplicate = post(floor.checkpoint()?);
        for _ in 0..2 {
            duplicate
                .headers_mut()
                .append(header::CONTENT_LENGTH, HeaderValue::from_static("20"));
        }
        refused(check(duplicate).await, 400).await;
        refused(check(post(vec![0; MAX_BUFFER_SIZE])).await, 400).await;
        let mut damaged = floor.checkpoint()?;
        damaged.pop();
        refused(check(post(damaged)).await, 400).await;
        Ok(())
    }

    #[tokio::test]
    async fn requires_a_complete_stream_even_after_a_valid_checkpoint() -> Result<(), Error> {
        let floor = SyncState::new(7, &[], &[])?;
        for (tail, status) in [
            (Err("broken stream".into()), 400),
            (Ok(Frame::data(Bytes::from(vec![0; MAX_BUFFER_SIZE]))), 413),
        ] {
            let frames = [Ok(Frame::data(Bytes::from(floor.checkpoint()?))), tail];
            let mut req = post(Vec::new());
            *req.body_mut() = StreamBody::new(futures_util::stream::iter(frames)).boxed();
            let result = authenticated(req, 7, &floor, floor.clone()).await;
            refused(response(result), status).await;
        }
        Ok(())
    }

    #[tokio::test]
    async fn binds_checkpoint_floor_and_successor_to_verified_mailbox() -> Result<(), Error> {
        let floor = SyncState::new(7, &[range(1, 6)], &[])?;
        let foreign = SyncState::new(8, &[range(1, 6)], &[])?;
        let stale = SyncState::new(7, &[range(1, 2), range(4, 6)], &[])?;
        for (body, saved, next, status) in [
            (&foreign, &floor, &floor, 403),
            (&floor, &foreign, &floor, 403),
            (&floor, &floor, &foreign, 403),
            (&stale, &floor, &floor, 409),
            (&floor, &floor, &stale, 409),
        ] {
            let result = authenticated(post(body.checkpoint()?), 7, saved, next.clone()).await;
            refused(response(result), status).await;
        }
        let next = SyncState::new(7, &[range(1, 7)], &[])?;
        let reply =
            response(authenticated(post(floor.checkpoint()?), 7, &floor, next.clone()).await);
        assert_eq!(reply.status(), 204);
        let pending = reply.extensions().get::<PendingSync>().unwrap();
        assert_eq!(pending.state, next);
        assert_eq!(pending.delta.unseen_changes.ranges(), &[range(7, 7)]);
        assert!(reply
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
        Ok(())
    }
}
