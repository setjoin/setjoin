//! Unmounted, server-local ICS checkpoint POST. The host serializes requests
//! for one authorized folder and sync configuration. Neither the checkpoint
//! nor its CRC establishes authority over a mailbox or change stream.
#![forbid(unsafe_code)]

use crate::Body;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{header, header::HeaderValue, HeaderMap, Method, Request, Response, StatusCode};
use setjoin_authz::principals::{MailboxPrincipal, MutateCapability};
use setjoin_contracts::{
    authority::AuthorityKey,
    ids::{ActorId, Generation},
};
use setjoin_http_wire::{
    input::read_body,
    mapi_ics_sync_state::{
        CounterRange, Delta, Error, OstChange, OstOperation, SyncScope, SyncState, WatermarkError,
    },
    mapi_notification::{Event, Properties},
    mapi_rop::{MAX_BUFFER_SIZE, MAX_ROPS},
};
use std::future::Future;

const MEDIA_TYPE: &str = "application/octet-stream";
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const LARGE: StatusCode = StatusCode::PAYLOAD_TOO_LARGE;

#[derive(Default)]
pub struct MapiIcsSyncAdapter {
    pub enabled: bool,
}

/// The host supplies the last delivered state and the complete authoritative
/// successor for the same scope. Tenant and folder come from the authorized
/// host context, never from a header or checkpoint. Retain all OST payloads
/// until successful resolution. For initial sync use an empty scoped state.
pub struct Admission<'a> {
    pub principal: &'a MailboxPrincipal,
    pub tenant_id: i64,
    pub folder_id: u64,
    pub changes: &'a [OstChange<'a>],
    pub floor: &'a SyncState,
    pub next: SyncState,
}

/// The complete delta from the saved floor. The standalone adapter returns
/// this in local extensions. Dispatch delivers it through the host instead.
#[derive(Clone)]
#[non_exhaustive]
pub struct PendingSync {
    pub state: SyncState,
    pub delta: Delta,
}

/// Selected by the host for this transport. A configuration identifies one
/// replica and synchronization filter across reconnects.
pub struct SyncBatch<'a> {
    pub folder_id: u64,
    pub configuration_id: u64,
    pub limit: usize,
    pub changes: &'a [OstChange<'a>],
}

/// Authenticated binding. Key durable progress by tenant, mailbox, folder,
/// actor and configuration. Check the live grant on each use.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct SyncStream<'a> {
    pub scope: SyncScope,
    pub configuration_id: u64,
    pub authority: AuthorityKey,
    pub impersonator: Option<ActorId>,
    pub grant: Option<&'a str>,
}

/// The write transaction receives the sealed capability with the checked
/// batch. A download can only commit its checkpoint.
pub struct OstUpload<'a> {
    pub capability: MutateCapability,
    pub changes: &'a [OstChange<'a>],
}

impl OstUpload<'_> {
    fn has_mutations(&self) -> bool {
        // A matching offline delete of an already removed target is a no-op.
        self.changes.iter().any(|change| change.current_key.is_some())
    }
}

/// Durable checkpoint and independently refreshed authority for this read.
pub struct Watermark {
    pub floor: SyncState,
    pub current: AuthorityKey,
}

/// Complete snapshot at a page boundary. Never truncate a delta while
/// retaining the checkpoint for the entire backlog.
pub struct Page {
    pub next: SyncState,
    pub more: bool,
}

/// Local continuation only. A successful replay has no delivery or push.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncReceipt {
    pub checkpoint: Vec<u8>,
    pub more: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HostError {
    Revoked,
    Unavailable,
    Sync(Error),
}

/// Transaction inputs. The snapshot precedes any writes in this batch.
pub struct SyncCommit<'a> {
    pub floor: &'a SyncState,
    pub snapshot: &'a SyncState,
    pub upload: Option<OstUpload<'a>>,
    limit: usize,
}

impl SyncCommit<'_> {
    /// Validate the proposed transaction result before saving it. A real
    /// mutation must extend the remote page, including any sparse CN holes.
    pub fn prepare(&self, successor: SyncState) -> Result<PendingSync, HostError> {
        if self.upload.as_ref().is_some_and(OstUpload::has_mutations) {
            self.snapshot.delta_to(&successor).map_err(HostError::Sync)?;
        } else if &successor != self.snapshot {
            return Err(HostError::Sync(Error::InvalidWatermark(
                WatermarkError::FloorMismatch,
            )));
        }
        if let Some(upload) = &self.upload {
            for change in upload.changes {
                let item = change.item;
                let expected = match change.operation {
                    OstOperation::Edit => successor.idset_given(),
                    OstOperation::Delete => successor.retired_ids(),
                };
                if !expected.contains(item.replica, item.counter) {
                    return Err(HostError::Sync(Error::InvalidWatermark(
                        WatermarkError::IdRegression,
                    )));
                }
            }
        }
        // The keys describe the pre-write snapshot, never the new versions.
        let delta = self.floor.delta_to(&successor).map_err(HostError::Sync)?;
        check_limit(&delta, self.limit).map_err(HostError::Sync)?;
        Ok(PendingSync {
            state: successor,
            delta,
        })
    }
}

/// Serialize one stream through delivery, including across transports. Check
/// the live grant and folder at load and delivery. Load the durable ranges
/// independently of the request, using empty sets only for a new stream.
pub trait IcsHost: Send {
    fn load(
        &mut self,
        stream: SyncStream<'_>,
    ) -> impl Future<Output = Result<Watermark, HostError>> + Send;

    /// Reserve room in the page limit for the upload. Include the latest
    /// pre-write versions of all OST targets, even on a partial page.
    fn next_page(
        &mut self,
        stream: SyncStream<'_>,
        floor: &SyncState,
        limit: usize,
        changes: &[OstChange<'_>],
    ) -> impl Future<Output = Result<Page, HostError>> + Send;

    fn deliver(
        &mut self,
        stream: SyncStream<'_>,
        pending: &PendingSync,
    ) -> impl Future<Output = Result<(), HostError>> + Send;

    /// In one transaction recheck live authority, the complete saved floor
    /// and every current item key, apply retained OST payloads, then call
    /// SyncCommit::prepare on the resulting state before saving it. Roll back
    /// on any error. Return the prepared result only after commit, Sync on a
    /// race and Unavailable on unknown commit. Retain undelivered uploads.
    fn compare_and_swap(
        &mut self,
        stream: SyncStream<'_>,
        commit: SyncCommit<'_>,
    ) -> impl Future<Output = Result<PendingSync, HostError>> + Send;

    /// Wake only live registrations for the committed mailbox and folder.
    fn push(&mut self, stream: SyncStream<'_>, event: Event);
}

impl MapiIcsSyncAdapter {
    pub async fn handle(
        &self,
        request: Request<Body>,
        admission: Option<Admission<'_>>,
    ) -> Response<Body> {
        if !self.enabled {
            return response(Err(Refusal::Http(StatusCode::NOT_FOUND)));
        }
        let Some(admission) = admission else {
            return response(Err(Refusal::Http(StatusCode::UNAUTHORIZED)));
        };
        handle_scoped(
            request,
            SyncScope {
                tenant_id: admission.tenant_id,
                mailbox_id: admission.principal.mailbox().get(),
                folder_id: admission.folder_id,
            },
            admission.floor,
            admission.next,
            admission.changes,
            || admission.principal.require_read().is_ok(),
            || admission.principal.require_mutate().is_ok(),
        )
        .await
    }
}

async fn handle_scoped(
    request: Request<Body>,
    scope: SyncScope,
    floor: &SyncState,
    next: SyncState,
    changes: &[OstChange<'_>],
    require_read: impl FnOnce() -> bool,
    require_mutate: impl FnOnce() -> bool,
) -> Response<Body> {
    let allowed = if changes.is_empty() {
        require_read()
    } else {
        require_mutate()
    };
    if !allowed {
        return response(Err(Refusal::Http(StatusCode::FORBIDDEN)));
    }
    response(authenticated(request, scope, floor, next, changes).await)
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

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    Http(StatusCode),
    Sync(Error),
    Revoked,
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        Self::Sync(error)
    }
}

impl From<HostError> for Refusal {
    fn from(error: HostError) -> Self {
        match error {
            HostError::Revoked => Self::Revoked,
            HostError::Unavailable => Self::Http(StatusCode::SERVICE_UNAVAILABLE),
            HostError::Sync(error) => Self::Sync(error),
        }
    }
}

async fn authenticated(
    request: Request<Body>,
    scope: SyncScope,
    floor: &SyncState,
    next: SyncState,
    changes: &[OstChange<'_>],
) -> Result<PendingSync, Refusal> {
    let bytes = read_checkpoint(request).await?;
    advance(scope, &bytes, floor, next, changes).map_err(Refusal::Sync)
}

async fn read_checkpoint(mut request: Request<Body>) -> Result<Vec<u8>, Refusal> {
    if request.method() != Method::POST {
        return Err(Refusal::Http(StatusCode::METHOD_NOT_ALLOWED));
    }
    let declared = validate_headers(request.headers()).map_err(Refusal::Http)?;
    let bytes = read_body(&mut request, MAX_BUFFER_SIZE)
        .await
        .map_err(|code| {
            if code == 413 {
                Refusal::Http(LARGE)
            } else {
                Refusal::Sync(Error::ResetRequired)
            }
        })?;
    if declared.is_some_and(|len| len != bytes.len()) {
        return Err(Refusal::Sync(Error::ResetRequired));
    }
    Ok(bytes)
}

fn advance(
    scope: SyncScope,
    checkpoint: &[u8],
    floor: &SyncState,
    next: SyncState,
    changes: &[OstChange<'_>],
) -> Result<PendingSync, Error> {
    let state = SyncState::restore(scope, checkpoint, floor)?;
    prepare(state, next, changes, MAX_ROPS)
}

fn prepare(
    mut state: SyncState,
    next: SyncState,
    changes: &[OstChange<'_>],
    limit: usize,
) -> Result<PendingSync, Error> {
    if changes.len() > limit {
        return Err(Error::TooManyIds);
    }
    let delta = state.advance(next, changes)?;
    check_limit(&delta, limit)?;
    Ok(PendingSync { state, delta })
}

fn check_limit(delta: &Delta, limit: usize) -> Result<(), Error> {
    // A single compressed CN interval can cover almost 2^48 changes.
    // Count counters, never expand them. One CN can also add or remove an ID.
    let debit = |remaining: usize, range: &CounterRange| {
        let count = range
            .last
            .checked_sub(range.first)
            .and_then(|n| n.checked_add(1))
            .ok_or(Error::InvalidRange)?;
        let count = usize::try_from(count).map_err(|_| Error::TooManyIds)?;
        remaining.checked_sub(count).ok_or(Error::TooManyIds)
    };
    delta
        .unseen_changes
        .ranges()
        .iter()
        .try_fold(limit, debit)?;
    delta
        .added_ids
        .ranges()
        .iter()
        .chain(delta.removed_ids.ranges())
        .try_fold(limit, debit)?;
    Ok(())
}

pub(crate) async fn synchronize(
    request: Request<Body>,
    stream: SyncStream<'_>,
    limit: usize,
    upload: Option<OstUpload<'_>>,
    host: &mut impl IcsHost,
) -> Result<SyncReceipt, Refusal> {
    if stream.authority.generation == Generation(0) {
        return Err(Refusal::Revoked);
    }
    let changes = upload.as_ref().map_or(&[][..], |batch| batch.changes);
    if stream.configuration_id == 0 || stream.scope.folder_id == 0 || limit == 0 {
        return Err(Refusal::Http(BAD));
    }
    if limit > MAX_ROPS || changes.len() > limit {
        return Err(Refusal::Http(LARGE));
    }
    let checkpoint = read_checkpoint(request).await?;
    let Watermark { floor, current } = host.load(stream).await?;
    if current.generation == Generation(0) {
        return Err(Refusal::Revoked);
    }
    stream
        .authority
        .check_current(current)
        .map_err(|_| Refusal::Revoked)?;
    let state = SyncState::restore(stream.scope, &checkpoint, &floor)?;
    let Page { next, more } = host.next_page(stream, &floor, limit, changes).await?;
    let commit = SyncCommit {
        floor: &floor,
        snapshot: &next,
        upload,
        limit,
    };
    if let Some(upload) = &commit.upload {
        if state != next {
            check_limit(&state.delta_to(&next)?, limit)?;
        }
        state.validate_ost(&next, upload.changes)?;
        let mutated = upload.has_mutations();
        let pending = host.compare_and_swap(stream, commit).await?;
        if mutated {
            host.push(
                stream,
                Event::ObjectModified {
                    folder_id: stream.scope.folder_id,
                    message_id: None,
                    properties: Properties::TooMany,
                },
            );
        }
        let checkpoint = pending.state.checkpoint()?;
        host.deliver(stream, &pending).await?;
        return Ok(SyncReceipt { checkpoint, more });
    }
    // Equality of high counters alone misses sparse holes and retired IDs.
    if state == next && !more {
        return Ok(SyncReceipt { checkpoint, more });
    }
    let pending = commit.prepare(next.clone())?;
    let checkpoint = pending.state.checkpoint()?;
    host.deliver(stream, &pending).await?;
    host.compare_and_swap(stream, commit).await?;
    Ok(SyncReceipt { checkpoint, more })
}

// Retain typed failures locally. Never expose item identities or keys over HTTP.
fn response(result: Result<PendingSync, Refusal>) -> Response<Body> {
    local_response(result)
}

pub(crate) fn local_response<T: Clone + Send + Sync + 'static>(
    result: Result<T, Refusal>,
) -> Response<Body> {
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
        Err(Refusal::Http(status)) => status,
        Err(Refusal::Revoked) => StatusCode::FORBIDDEN,
        Err(Refusal::Sync(error)) => {
            reply.extensions_mut().insert(error);
            match error {
                Error::InvalidWatermark(WatermarkError::WrongScope) => StatusCode::FORBIDDEN,
                Error::InvalidWatermark(_) | Error::ConflictDetected { .. } => StatusCode::CONFLICT,
                Error::TooManyRanges | Error::TooManyIds => LARGE,
                Error::ResetRequired | Error::InvalidRange | Error::UnsortedOrOverlapping => BAD,
            }
        }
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
    use setjoin_authz::principals::{DelegatePermission, MailboxAuthority};
    use setjoin_contracts::{authority::ResourceScope, ids::MailboxId};
    use setjoin_http_wire::mapi_ics_sync_state::{ConflictKind, MessageId, MAX_GLOBCNT};

    const SCOPE: SyncScope = SyncScope {
        tenant_id: 1,
        mailbox_id: 7,
        folder_id: 42,
    };

    fn range(first: u64, last: u64) -> CounterRange {
        CounterRange {
            replica: [1; 16],
            first,
            last,
        }
    }

    fn stream() -> Result<SyncStream<'static>, Refusal> {
        Ok(SyncStream {
            scope: SCOPE,
            configuration_id: 17,
            authority: AuthorityKey {
                actor: ActorId::new(9).map_err(|_| Refusal::Revoked)?,
                scope: ResourceScope::Mailbox(
                    MailboxId::new(SCOPE.mailbox_id).map_err(|_| Refusal::Revoked)?,
                ),
                generation: Generation(3),
            },
            impersonator: None,
            grant: None,
        })
    }

    struct Store {
        saved: Watermark,
        page: Page,
        delivery_error: Option<HostError>,
        commit_error: Option<HostError>,
        calls: Vec<&'static str>,
    }

    impl Store {
        fn new(floor: SyncState, next: SyncState) -> Result<Self, Refusal> {
            Ok(Self {
                saved: Watermark {
                    floor,
                    current: stream()?.authority,
                },
                page: Page { next, more: false },
                delivery_error: None,
                commit_error: None,
                calls: Vec::new(),
            })
        }
    }

    impl IcsHost for Store {
        async fn load(&mut self, binding: SyncStream<'_>) -> Result<Watermark, HostError> {
            assert_eq!(binding.scope, SCOPE);
            assert_eq!(binding.configuration_id, 17);
            self.calls.push("load");
            Ok(Watermark {
                floor: self.saved.floor.clone(),
                current: self.saved.current,
            })
        }

        async fn next_page(
            &mut self,
            _: SyncStream<'_>,
            floor: &SyncState,
            limit: usize,
            changes: &[OstChange<'_>],
        ) -> Result<Page, HostError> {
            assert_eq!(floor, &self.saved.floor);
            assert!((1..=MAX_ROPS).contains(&limit));
            assert!(changes.len() <= limit);
            self.calls.push("page");
            Ok(Page {
                next: self.page.next.clone(),
                more: self.page.more,
            })
        }

        async fn deliver(
            &mut self,
            _: SyncStream<'_>,
            pending: &PendingSync,
        ) -> Result<(), HostError> {
            assert_eq!(pending.state, self.page.next);
            self.calls.push("deliver");
            self.delivery_error.take().map_or(Ok(()), Err)
        }

        async fn compare_and_swap(
            &mut self,
            _: SyncStream<'_>,
            commit: SyncCommit<'_>,
        ) -> Result<PendingSync, HostError> {
            assert!(commit.upload.is_none());
            self.calls.push("commit");
            assert_eq!(commit.floor, &self.saved.floor);
            if let Some(error) = self.commit_error.take() {
                return Err(error);
            }
            let pending = commit.prepare(self.page.next.clone())?;
            self.saved.floor = pending.state.clone();
            Ok(pending)
        }

        fn push(&mut self, binding: SyncStream<'_>, event: Event) {
            assert_eq!(binding.scope, SCOPE);
            assert_eq!(self.saved.floor, self.page.next);
            assert_eq!(
                event,
                Event::ObjectModified {
                    folder_id: SCOPE.folder_id,
                    message_id: None,
                    properties: Properties::TooMany,
                }
            );
            self.calls.push("push");
        }
    }

    #[tokio::test]
    async fn dispatch_requires_opt_in_and_one_credential_before_lookup() -> Result<(), Refusal> {
        let floor = SyncState::new(SCOPE, &[], &[], &[])?;
        let mut store = Store::new(floor.clone(), floor)?;
        for (enabled, count, status) in [(false, 1, 404), (true, 0, 401), (true, 2, 401)] {
            let mut request = post(Vec::new());
            for _ in 0..count {
                request.headers_mut().append(
                    header::AUTHORIZATION,
                    HeaderValue::from_static("NTLM opaque"),
                );
            }
            let mut looked_up = false;
            let reply = crate::mapi_dispatch::MapiDispatchService { enabled }
                .dispatch_ics(
                    request,
                    async |_| {
                        looked_up = true;
                        None
                    },
                    &mut store,
                )
                .await;
            refused(reply, status).await;
            assert!(!looked_up && store.calls.is_empty());
        }
        Ok(())
    }

    #[tokio::test]
    async fn pages_advance_once_and_current_cursor_replay_is_idle() -> Result<(), Refusal> {
        let start = SyncState::new(SCOPE, &[], &[], &[])?;
        let first = SyncState::new(SCOPE, &[range(1, 1), range(3, 3)], &[], &[])?;
        let last = SyncState::new(SCOPE, &[range(1, 3)], &[], &[])?;
        let mut store = Store::new(start.clone(), first.clone())?;
        store.page.more = true;
        let receipt =
            synchronize(post(start.checkpoint()?), stream()?, 2, None, &mut store).await?;
        assert_eq!(receipt.checkpoint, first.checkpoint()?);
        assert!(receipt.more);
        assert_eq!(store.calls, ["load", "page", "deliver", "commit"]);

        // Filling a hole advances the state without increasing its highest CN.
        store.calls.clear();
        store.page = Page {
            next: last.clone(),
            more: false,
        };
        let receipt = synchronize(post(receipt.checkpoint), stream()?, 2, None, &mut store).await?;
        assert_eq!(receipt.checkpoint, last.checkpoint()?);
        assert!(!receipt.more);
        assert_eq!(store.calls, ["load", "page", "deliver", "commit"]);

        store.calls.clear();
        let replay = synchronize(post(last.checkpoint()?), stream()?, 2, None, &mut store).await?;
        assert_eq!(replay, receipt);
        assert_eq!(store.calls, ["load", "page"]);
        let response = local_response(Ok(replay));
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(response.extensions().get::<SyncReceipt>(), Some(&receipt));
        assert!(response.extensions().get::<PendingSync>().is_none());
        assert_eq!(store.saved.floor, last);
        Ok(())
    }

    #[tokio::test]
    async fn zero_generation_is_revoked_even_when_both_keys_match() -> Result<(), Refusal> {
        let floor = SyncState::new(SCOPE, &[], &[], &[])?;
        let mut store = Store::new(floor.clone(), floor.clone())?;
        let mut binding = stream()?;
        binding.authority.generation = Generation(0);
        store.saved.current = binding.authority;
        let result = synchronize(post(floor.checkpoint()?), binding, 1, None, &mut store).await;
        assert_eq!(result, Err(Refusal::Revoked));
        assert!(store.calls.is_empty());

        let result = synchronize(post(floor.checkpoint()?), stream()?, 1, None, &mut store).await;
        assert_eq!(result, Err(Refusal::Revoked));
        assert_eq!(store.calls, ["load"]);
        Ok(())
    }

    #[tokio::test]
    async fn rejects_foreign_stale_forged_and_regressed_state() -> Result<(), Refusal> {
        let floor = SyncState::new(SCOPE, &[range(1, 3)], &[], &[])?;
        let older = SyncState::new(SCOPE, &[range(1, 1), range(3, 3)], &[], &[])?;
        let ahead = SyncState::new(SCOPE, &[range(1, 4)], &[], &[])?;
        let other = SyncState::new(
            SyncScope {
                mailbox_id: 8,
                ..SCOPE
            },
            &[range(1, 3)],
            &[],
            &[],
        )?;
        let mut store = Store::new(floor.clone(), older.clone())?;
        for (cursor, reason) in [
            (&other, WatermarkError::WrongScope),
            (&older, WatermarkError::FloorMismatch),
            (&ahead, WatermarkError::FloorMismatch),
            (&floor, WatermarkError::CnRegression),
        ] {
            store.calls.clear();
            let result =
                synchronize(post(cursor.checkpoint()?), stream()?, 2, None, &mut store).await;
            assert_eq!(result, Err(Refusal::Sync(Error::InvalidWatermark(reason))));
            if cursor == &floor {
                assert_eq!(store.calls, ["load", "page"]);
            } else {
                assert_eq!(store.calls, ["load"]);
            }
            assert_eq!(store.saved.floor, floor);
        }
        Ok(())
    }

    #[test]
    fn ost_conflicts_abort_the_batch_in_input_order() -> Result<(), Error> {
        let floor = SyncState::new(SCOPE, &[range(1, 1)], &[range(1, 2)], &[])?;
        let next = SyncState::new(SCOPE, &[range(1, 2)], &[range(1, 2)], &[])?;
        let change = |counter, operation, current_key: Option<&'static [u8]>| OstChange {
            item: MessageId {
                replica: [1; 16],
                counter,
            },
            operation,
            base_key: &[1; 22],
            floor_key: &[1; 22],
            current_key,
        };
        for (operation, kind) in [
            (OstOperation::Edit, ConflictKind::ConcurrentEdit),
            (OstOperation::Delete, ConflictKind::EditVsDelete),
        ] {
            let batch = [
                change(1, OstOperation::Edit, Some(&[1; 22])),
                change(2, operation, Some(&[2; 22])),
                change(1, operation, None),
            ];
            assert!(matches!(
                prepare(floor.clone(), next.clone(), &batch, 2),
                Err(Error::TooManyIds)
            ));
            assert_eq!(
                prepare(floor.clone(), next.clone(), &batch, 3).err(),
                Some(Error::ConflictDetected {
                    item: batch[1].item,
                    kind
                })
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn failed_delivery_or_commit_withholds_receipt_and_push() -> Result<(), Refusal> {
        let floor = SyncState::new(SCOPE, &[], &[], &[])?;
        let next = SyncState::new(SCOPE, &[range(1, 1)], &[], &[])?;
        let mut store = Store::new(floor.clone(), next)?;
        store.saved.current.generation = Generation(4);
        let result = synchronize(post(floor.checkpoint()?), stream()?, 1, None, &mut store).await;
        assert_eq!(result, Err(Refusal::Revoked));
        assert_eq!(store.calls, ["load"]);

        store.saved.current = stream()?.authority;
        store.calls.clear();
        store.delivery_error = Some(HostError::Unavailable);
        let result = synchronize(post(floor.checkpoint()?), stream()?, 1, None, &mut store).await;
        refused(local_response(result), 503).await;
        assert_eq!(store.calls, ["load", "page", "deliver"]);
        for (error, status) in [
            (
                HostError::Sync(Error::InvalidWatermark(WatermarkError::FloorMismatch)),
                409,
            ),
            (HostError::Revoked, 403),
            (HostError::Unavailable, 503),
        ] {
            store.calls.clear();
            store.commit_error = Some(error);
            let result =
                synchronize(post(floor.checkpoint()?), stream()?, 1, None, &mut store).await;
            refused(local_response(result), status).await;
            assert_eq!(store.calls, ["load", "page", "deliver", "commit"]);
            assert_eq!(store.saved.floor, floor);
        }
        Ok(())
    }

    #[tokio::test]
    async fn bounds_requests_compressed_counters_and_id_churn() -> Result<(), Refusal> {
        let floor = SyncState::new(SCOPE, &[range(1, 1)], &[range(1, 1)], &[])?;
        let huge = SyncState::new(SCOPE, &[range(1, MAX_GLOBCNT)], &[range(1, 1)], &[])?;
        let churn = SyncState::new(SCOPE, &[range(1, 2)], &[range(2, 2)], &[range(1, 1)])?;
        let mut store = Store::new(floor.clone(), huge)?;
        for (limit, status) in [(0, 400), (MAX_ROPS + 1, 413)] {
            let result = synchronize(post(Vec::new()), stream()?, limit, None, &mut store).await;
            refused(local_response(result), status).await;
            assert!(store.calls.is_empty());
        }
        let result = synchronize(
            post(floor.checkpoint()?),
            stream()?,
            MAX_ROPS,
            None,
            &mut store,
        )
        .await;
        refused(local_response(result), 413).await;
        store.page.next = churn;
        let result = synchronize(post(floor.checkpoint()?), stream()?, 1, None, &mut store).await;
        refused(local_response(result), 413).await;
        assert_eq!(store.saved.floor, floor);
        assert_eq!(store.calls, ["load", "page", "load", "page"]);
        Ok(())
    }

    #[test]
    fn advances_sparse_changes_and_removes_ids_without_committing() -> Result<(), Error> {
        let floor = SyncState::new(SCOPE, &[range(1, 2), range(5, 6)], &[range(1, 4)], &[])?;
        let checkpoint = floor.checkpoint()?;
        let next = SyncState::new(SCOPE, &[range(1, 8)], &[range(2, 5)], &[range(1, 1)])?;
        let pending = advance(SCOPE, &checkpoint, &floor, next.clone(), &[])?;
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
        let floor = SyncState::new(SCOPE, &[range(1, 4)], &[range(1, 2)], &[])?;
        let next = SyncState::new(SCOPE, &[range(1, 8)], &[range(1, 2)], &[])?;
        let stale_ids = SyncState::new(SCOPE, &[range(1, 4)], &[range(1, 3)], &[])?;
        for bytes in [next.checkpoint()?, stale_ids.checkpoint()?] {
            assert!(matches!(
                advance(SCOPE, &bytes, &floor, next.clone(), &[]),
                Err(Error::InvalidWatermark(WatermarkError::FloorMismatch))
            ));
        }
        Ok(())
    }

    fn post(bytes: Vec<u8>) -> Request<Body> {
        let mut request: Request<Body> = Request::new(
            http_body_util::Full::new(Bytes::from(bytes))
                .map_err(|never| match never {})
                .boxed(),
        );
        *request.method_mut() = Method::POST;
        *request.uri_mut() = hyper::Uri::from_static("/?MailboxId=8");
        request
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
        request
    }

    async fn refused(reply: Response<Body>, status: u16) {
        assert_eq!(reply.status(), status);
        assert_eq!(
            reply.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("private, no-store"))
        );
        assert_eq!(
            reply.headers().contains_key(header::WWW_AUTHENTICATE),
            status == 401
        );
        assert!(reply.extensions().get::<PendingSync>().is_none());
        assert!(reply.extensions().get::<SyncReceipt>().is_none());
        assert!(reply
            .into_body()
            .collect()
            .await
            .is_ok_and(|body| body.to_bytes().is_empty()));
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
    async fn delegated_sync_requires_mutation_for_ost_edits_and_deletes() -> Result<(), Error> {
        use DelegatePermission::{FullAccess, ManageCalendar, Read, SendAs, SendOnBehalf};

        let floor = SyncState::new(SCOPE, &[range(1, 2)], &[range(1, 1)], &[])?;
        let next = SyncState::new(SCOPE, &[range(1, 3)], &[range(1, 1)], &[])?;
        let checkpoint = floor.checkpoint()?;
        let key = [1; 22];
        for permission in [Read, SendAs, SendOnBehalf, FullAccess, ManageCalendar] {
            let authority = MailboxAuthority::Delegated([permission].into());
            let sync = async |changes: &[OstChange<'_>]| {
                handle_scoped(
                    post(checkpoint.clone()),
                    SCOPE,
                    &floor,
                    next.clone(),
                    changes,
                    || {
                        assert!(changes.is_empty());
                        authority.can_read()
                    },
                    || {
                        assert!(!changes.is_empty());
                        authority.can_mutate()
                    },
                )
                .await
            };
            let reply = sync(&[]).await;
            if permission == ManageCalendar {
                refused(reply, 403).await;
            } else {
                assert_eq!(reply.status(), StatusCode::NO_CONTENT);
                assert!(reply.extensions().get::<PendingSync>().is_some());
            }

            for operation in [OstOperation::Edit, OstOperation::Delete] {
                let reply = sync(&[OstChange {
                    item: MessageId {
                        replica: [1; 16],
                        counter: 1,
                    },
                    operation,
                    base_key: &key,
                    floor_key: &key,
                    current_key: Some(&key),
                }])
                .await;
                if permission == FullAccess {
                    assert_eq!(reply.status(), StatusCode::NO_CONTENT);
                    assert!(reply.extensions().get::<PendingSync>().is_some());
                } else {
                    refused(reply, 403).await;
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn validates_post_and_singleton_media_before_reading() -> Result<(), Error> {
        let floor = SyncState::new(SCOPE, &[], &[], &[])?;
        let check =
            async |req| response(authenticated(req, SCOPE, &floor, floor.clone(), &[]).await);
        let mut get = post(Vec::new());
        *get.method_mut() = Method::GET;
        let reply = check(get).await;
        assert_eq!(
            reply.headers().get(header::ALLOW),
            Some(&HeaderValue::from_static("POST"))
        );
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
        let floor = SyncState::new(SCOPE, &[], &[], &[])?;
        let check =
            async |req| response(authenticated(req, SCOPE, &floor, floor.clone(), &[]).await);
        for (length, status) in [("32769", 413), ("+38", 400), ("37", 400)] {
            let mut req = post(floor.checkpoint()?);
            req.headers_mut()
                .insert(header::CONTENT_LENGTH, HeaderValue::from_static(length));
            refused(check(req).await, status).await;
        }
        let mut duplicate = post(floor.checkpoint()?);
        for _ in 0..2 {
            duplicate
                .headers_mut()
                .append(header::CONTENT_LENGTH, HeaderValue::from_static("38"));
        }
        refused(check(duplicate).await, 400).await;
        refused(check(post(vec![0; MAX_BUFFER_SIZE])).await, 400).await;
        let mut damaged = floor.checkpoint()?;
        damaged.pop();
        for bytes in [damaged, vec![], vec![0; 38]] {
            let reply = check(post(bytes)).await;
            assert_eq!(
                reply.extensions().get::<Error>(),
                Some(&Error::ResetRequired)
            );
            refused(reply, 400).await;
        }
        Ok(())
    }

    #[tokio::test]
    async fn requires_a_complete_stream_even_after_a_valid_checkpoint() -> Result<(), Error> {
        let floor = SyncState::new(SCOPE, &[], &[], &[])?;
        for (tail, status) in [
            (Err("broken stream".into()), 400),
            (Ok(Frame::data(Bytes::from(vec![0; MAX_BUFFER_SIZE]))), 413),
        ] {
            let frames = [Ok(Frame::data(Bytes::from(floor.checkpoint()?))), tail];
            let mut req = post(Vec::new());
            *req.body_mut() = StreamBody::new(futures_util::stream::iter(frames)).boxed();
            let result = authenticated(req, SCOPE, &floor, floor.clone(), &[]).await;
            refused(response(result), status).await;
        }
        Ok(())
    }

    #[tokio::test]
    async fn conflicts_do_not_issue_pending_sync() -> Result<(), Error> {
        let floor = SyncState::new(SCOPE, &[range(1, 2)], &[range(1, 1)], &[])?;
        let deleted = SyncState::new(SCOPE, &[range(1, 3)], &[], &[range(1, 1)])?;
        let edited = SyncState::new(SCOPE, &[range(1, 3)], &[range(1, 1)], &[])?;
        let item = MessageId {
            replica: [1; 16],
            counter: 1,
        };
        let checkpoint = floor.checkpoint()?;
        let key = [1; 22];
        let other = [2; 22];
        for (next, current_key, kind) in [
            (deleted, None, ConflictKind::EditVsDelete),
            (edited, Some(&other[..]), ConflictKind::ConcurrentEdit),
        ] {
            let changes = [OstChange {
                item,
                operation: OstOperation::Edit,
                base_key: &key,
                floor_key: &key,
                current_key,
            }];
            let reply = response(
                authenticated(post(checkpoint.clone()), SCOPE, &floor, next, &changes).await,
            );
            assert_eq!(
                reply.extensions().get::<Error>(),
                Some(&Error::ConflictDetected { item, kind })
            );
            refused(reply, 409).await;
            assert_eq!(floor.checkpoint()?, checkpoint);
        }
        Ok(())
    }

    #[tokio::test]
    async fn binds_checkpoint_floor_and_successor_to_verified_scope() -> Result<(), Error> {
        let floor = SyncState::new(SCOPE, &[range(1, 6)], &[], &[])?;
        for scope in [
            SyncScope {
                tenant_id: 2,
                ..SCOPE
            },
            SyncScope {
                mailbox_id: 8,
                ..SCOPE
            },
            SyncScope {
                folder_id: 43,
                ..SCOPE
            },
        ] {
            let foreign = SyncState::new(scope, &[range(1, 7)], &[], &[])?;
            for (body, saved, next) in [
                (&foreign, &floor, &floor),
                (&floor, &foreign, &floor),
                (&floor, &floor, &foreign),
                (&foreign, &foreign, &foreign),
            ] {
                let result =
                    authenticated(post(body.checkpoint()?), SCOPE, saved, next.clone(), &[]).await;
                let reply = response(result);
                assert_eq!(
                    reply.extensions().get::<Error>(),
                    Some(&Error::InvalidWatermark(WatermarkError::WrongScope))
                );
                refused(reply, 403).await;
            }
        }
        let stale = SyncState::new(SCOPE, &[range(1, 2), range(4, 6)], &[], &[])?;
        for (body, next, reason) in [
            (&stale, &floor, WatermarkError::FloorMismatch),
            (&floor, &stale, WatermarkError::CnRegression),
            (&floor, &floor, WatermarkError::Replay),
        ] {
            let result =
                authenticated(post(body.checkpoint()?), SCOPE, &floor, next.clone(), &[]).await;
            let reply = response(result);
            assert_eq!(
                reply.extensions().get::<Error>(),
                Some(&Error::InvalidWatermark(reason))
            );
            refused(reply, 409).await;
        }
        let next = SyncState::new(SCOPE, &[range(1, 7)], &[], &[])?;
        let reply = response(
            authenticated(post(floor.checkpoint()?), SCOPE, &floor, next.clone(), &[]).await,
        );
        assert_eq!(reply.status(), 204);
        let pending = reply
            .extensions()
            .get::<PendingSync>()
            .ok_or(Error::ResetRequired)?;
        assert_eq!(pending.state, next);
        assert_eq!(pending.delta.unseen_changes.ranges(), &[range(7, 7)]);
        assert!(reply
            .into_body()
            .collect()
            .await
            .is_ok_and(|body| body.to_bytes().is_empty()));
        Ok(())
    }
}
