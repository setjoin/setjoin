//! Unmounted ActiveSync POST handler for legacy GetAttachment and a single
//! ItemOperations attachment Fetch. The host must serialize the entire fetch
//! with policy changes and wipes, including inspection and the final read.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{
    HeaderValue, ACCEPT_RANGES, ALLOW, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_ENCODING,
    CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, IF_RANGE, RANGE, WWW_AUTHENTICATE,
    X_CONTENT_TYPE_OPTIONS,
};
use hyper::{Method, Request, Response, StatusCode};
use setjoin_contracts::ids::MessageId;
use setjoin_http_wire::{
    eas_attachment_fetch::{
        self as fetch, Attachment, FetchPlan, FetchRequest, MailboxAccess, ResolvedAttachment,
    },
    eas_provision::{parse_policy_key, PolicyKey},
    eas_smart_reply_mime::Owner,
    eas_sync::{DeviceState, MIN_HEARTBEAT_SECONDS},
    input, query,
    response::Body,
    wbxml::{self, Document, Element, Node},
};

const WBXML: &str = "application/vnd.ms-sync.wbxml";
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
const UNSUPPORTED: StatusCode = StatusCode::UNSUPPORTED_MEDIA_TYPE;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const BAD_RANGE: StatusCode = StatusCode::RANGE_NOT_SATISFIABLE;
type Result<T> = std::result::Result<T, StatusCode>;

#[derive(Default)]
pub struct EasAttachmentFetchAdapter {
    pub enabled: bool,
}

/// Live, authenticated partnership and server transfer budget for this request.
pub struct Session<'a> {
    pub device: &'a DeviceState,
    pub mailbox_id: i64,
    pub max_transfer_bytes: u64,
}

/// Independent server-side binding for an issued opaque FileReference.
/// Never derive actor or message from query parameters or token substrings.
#[derive(Clone, Copy)]
pub struct Target {
    pub actor: Owner,
    pub message_id: MessageId,
}

/// Metadata and reader must refer to the same immutable part of this message.
pub struct MessageAttachment<'a, R> {
    pub tenant_id: i64,
    pub message_id: MessageId,
    pub attachment: Attachment<'a>,
    pub read: R,
}

struct Transfer<'a> {
    plan: FetchPlan,
    prefix: &'a [u8],
    data: Bytes,
}

impl EasAttachmentFetchAdapter {
    /// Resolve every chunk against the current message and mailbox grant.
    /// Look up the issued reference independently of the stored part.
    /// Read access independently of blob metadata before and after I/O, under the host's
    /// revocation lock through publication. Missing grants never fall back
    /// to personal access.
    pub async fn handle_scoped<'a, R>(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        session: Option<Session<'_>>,
        actor: Owner,
        issued_message: impl FnOnce(Owner, &str) -> Option<MessageId>,
        resolve: impl FnOnce(Target, &str) -> Option<MessageAttachment<'a, R>>,
        mut current: impl FnMut(Target, &str) -> Option<MailboxAccess>,
    ) -> Response<Body>
    where
        R: FnOnce(&FetchPlan) -> Option<Bytes>,
    {
        self.handle_with(request, session, |session, key, fetch| {
            if actor.mailbox_id != session.mailbox_id {
                return Err(StatusCode::NOT_FOUND);
            }
            let mut authorized = None;
            let plan = fetch
                .plan_for(
                    session.device,
                    key,
                    actor,
                    session.max_transfer_bytes,
                    |actor, reference| {
                        let target = Target {
                            actor,
                            message_id: issued_message(actor, reference)?,
                        };
                        let access = current(target, reference).filter(|a| a.allows(actor))?;
                        let part = resolve(target, reference)?;
                        if part.message_id != target.message_id {
                            return None;
                        }
                        authorized = Some((target, access, part.attachment.prefix, part.read));
                        Some(ResolvedAttachment {
                            tenant_id: part.tenant_id,
                            access,
                            attachment: part.attachment,
                        })
                    },
                )
                .map_err(refusal)?;
            let (target, access, prefix, read) = authorized.ok_or(UNAVAILABLE)?;
            let data = read(&plan);
            if current(target, fetch.file_reference()) != Some(access) {
                return Err(StatusCode::NOT_FOUND);
            }
            Ok(Transfer {
                plan,
                prefix,
                data: data.ok_or(UNAVAILABLE)?,
            })
        })
        .await
    }

    /// Compatibility entry point for hosts that already enforce the full
    /// tenant, user, message and grant binding through response publication.
    /// Resolve only authorized references in the supplied mailbox. Bind the
    /// inspected metadata and the one-shot reader to the same immutable blob.
    /// The reader must return exactly the planned bytes, or None on failure.
    pub async fn handle<'a, R>(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        session: Option<Session<'_>>,
        resolve: impl FnOnce(i64, &str) -> Option<(Attachment<'a>, R)>,
    ) -> Response<Body>
    where
        R: FnOnce(&FetchPlan) -> Option<Bytes>,
    {
        self.handle_with(request, session, |session, key, fetch| {
            let (attachment, read) =
                resolve(session.mailbox_id, fetch.file_reference()).ok_or(StatusCode::NOT_FOUND)?;
            let plan = fetch
                .plan(
                    session.device,
                    key,
                    session.mailbox_id,
                    &attachment,
                    session.max_transfer_bytes,
                )
                .map_err(refusal)?;
            let data = read(&plan).ok_or(UNAVAILABLE)?;
            Ok(Transfer {
                plan,
                prefix: attachment.prefix,
                data,
            })
        })
        .await
    }

    async fn handle_with<'a>(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        session: Option<Session<'_>>,
        transfer: impl FnOnce(&Session<'_>, PolicyKey, &FetchRequest<'_>) -> Result<Transfer<'a>>,
    ) -> Response<Body> {
        let result = match session {
            _ if !self.enabled => Err(StatusCode::NOT_FOUND),
            None => Err(StatusCode::UNAUTHORIZED),
            Some(session) => process(request, session, transfer).await,
        };
        match result {
            Ok(reply) => reply,
            Err(status) => response(status, Bytes::new()),
        }
    }
}

fn response(status: StatusCode, bytes: Bytes) -> Response<Body> {
    let mut reply = Response::new(Full::new(bytes).map_err(|never| match never {}).boxed());
    *reply.status_mut() = status;
    let headers = reply.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if status == StatusCode::UNAUTHORIZED {
        headers.insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
        );
    } else if status == StatusCode::METHOD_NOT_ALLOWED {
        headers.insert(ALLOW, HeaderValue::from_static("POST"));
    }
    reply
}

fn header<'a, B>(
    request: &'a Request<B>,
    name: &str,
    error: StatusCode,
) -> Result<Option<&'a str>> {
    let mut values = request.headers().get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    // The longest permitted field is bytes= plus two u64s and a hyphen.
    if value.len() > 47 || values.next().is_some() {
        return Err(error);
    }
    value.to_str().map(Some).map_err(|_| error)
}

enum Command {
    GetAttachment(String),
    ItemOperations,
}

fn command<B>(request: &Request<B>) -> Result<Command> {
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let raw = request.uri().query().ok_or(BAD)?;
    if raw.len() > fetch::MAX_REQUEST_BYTES {
        return Err(StatusCode::URI_TOO_LONG);
    }
    let (pairs, malformed) = query::parse_query(Some(raw));
    if malformed || request.headers().contains_key(IF_RANGE) {
        return Err(BAD);
    }
    let mut cmd = None;
    let mut name = None;
    for (key, value) in pairs {
        match key.as_str() {
            "Cmd" if cmd.is_none() => cmd = Some(value),
            "AttachmentName" if name.is_none() => name = Some(value),
            // These fields never select the authenticated partnership.
            "User" | "DeviceId" | "DeviceType" => {}
            _ => return Err(BAD),
        }
    }
    let version = header(request, "ms-asprotocolversion", BAD)?.ok_or(BAD)?;
    match (cmd.as_deref(), name, version) {
        (Some("GetAttachment"), Some(name), "2.5") => Ok(Command::GetAttachment(name)),
        (Some("ItemOperations"), None, "14.0" | "14.1" | "16.0" | "16.1") => {
            if request.headers().contains_key(RANGE) {
                return Err(BAD);
            }
            if !header(request, "content-type", UNSUPPORTED)?
                .is_some_and(|v| v.eq_ignore_ascii_case(WBXML))
            {
                return Err(UNSUPPORTED);
            }
            Ok(Command::ItemOperations)
        }
        _ => Err(BAD),
    }
}

async fn process<'a>(
    mut request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
    session: Session<'_>,
    transfer: impl FnOnce(&Session<'_>, PolicyKey, &FetchRequest<'_>) -> Result<Transfer<'a>>,
) -> Result<Response<Body>> {
    if request.headers().contains_key(CONTENT_ENCODING) {
        return Err(UNSUPPORTED);
    }
    let key = parse_policy_key(header(&request, "x-ms-policykey", DENIED)?.ok_or(DENIED)?)
        .map_err(|_| DENIED)?;
    // Read-only preflight as in eas_handler. The plan rechecks authorization.
    session
        .device
        .ping(key, MIN_HEARTBEAT_SECONDS)
        .map_err(|_| DENIED)?;
    if session.mailbox_id <= 0 || session.max_transfer_bytes == 0 {
        return Err(DENIED);
    }

    let command = command(&request)?;
    let legacy = matches!(command, Command::GetAttachment(_));
    let limit = if legacy { 0 } else { fetch::MAX_REQUEST_BYTES };
    let body = input::read_body(&mut request, limit)
        .await
        .map_err(|code| {
            if code == 413 {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                BAD
            }
        })?;
    let fetch = match &command {
        Command::GetAttachment(name) => {
            let range = header(&request, "range", BAD_RANGE)?;
            FetchRequest::get_attachment(name, range)
        }
        Command::ItemOperations => fetch::decode_item_operations(&body),
    }
    .map_err(refusal)?;

    let Transfer { plan, prefix, data } = transfer(&session, key, &fetch)?;
    if u64::try_from(data.len()) != Ok(plan.length) {
        return Err(UNAVAILABLE);
    }
    // Check any overlap with the inspected prefix before releasing bytes.
    let offset = usize::try_from(plan.offset).map_err(|_| UNAVAILABLE)?;
    if let Some(prefix) = prefix.get(offset..) {
        let overlap = prefix
            .get(..data.len().min(prefix.len()))
            .ok_or(UNAVAILABLE)?;
        if !data.starts_with(overlap) {
            return Err(UNAVAILABLE);
        }
    }
    success(&plan, fetch.file_reference(), data, legacy)
}

fn refusal(error: fetch::Error) -> StatusCode {
    use fetch::Error::*;
    match error {
        InvalidRange => BAD_RANGE,
        Sync(_) | UnsafeContent | UnsafeArchive => DENIED,
        AccessDenied => StatusCode::NOT_FOUND,
        InvalidSize | RequestTooLarge | TransferTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        InvalidPrefix => UNAVAILABLE,
        Wbxml(_) | InvalidRequest | InvalidReference => BAD,
    }
}

fn success(plan: &FetchPlan, reference: &str, data: Bytes, legacy: bool) -> Result<Response<Body>> {
    let last = plan
        .offset
        .checked_add(plan.length)
        .and_then(|end| end.checked_sub(1))
        .ok_or(UNAVAILABLE)?;
    let range = format!("{}-{last}", plan.offset);
    let (status, mime, bytes) = if legacy {
        let status = if plan.ranged {
            StatusCode::PARTIAL_CONTENT
        } else {
            StatusCode::OK
        };
        (status, plan.content_type, data)
    } else {
        (
            StatusCode::OK,
            WBXML,
            item_response(plan, reference, &range, &data)?,
        )
    };
    let len = bytes.len();
    let mut reply = response(status, bytes);
    let headers = reply.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(mime));
    headers.insert(CONTENT_LENGTH, HeaderValue::from(len));
    headers.insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_static(plan.content_disposition),
    );
    headers.insert(
        X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static(plan.x_content_type_options),
    );
    if legacy {
        headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        if plan.ranged {
            let value = format!("bytes {range}/{}", plan.total);
            headers.insert(
                CONTENT_RANGE,
                HeaderValue::from_str(&value).map_err(|_| UNAVAILABLE)?,
            );
        }
    }
    Ok(reply)
}

// MS-ASWBXML ItemOperations (page 20) with AirSyncBase (page 17) fields.
// The wire transfer cap leaves space for base64 and the WBXML envelope.
fn item_response(plan: &FetchPlan, reference: &str, range: &str, data: &[u8]) -> Result<Bytes> {
    fn field(page: u8, tag: u8, value: &str) -> Node<'_> {
        Node::Element(Element {
            page,
            tag,
            children: vec![Node::Text(value)],
        })
    }
    fn item(tag: u8, children: Vec<Node<'_>>) -> Node<'_> {
        Node::Element(Element {
            page: 20,
            tag,
            children,
        })
    }

    let total = plan.total.to_string();
    let encoded = STANDARD.encode(data);
    let mut properties = vec![field(17, 0x17, plan.content_type)];
    if plan.ranged {
        properties.push(field(20, 0x09, range));
        properties.push(field(20, 0x0a, &total));
    }
    properties.push(field(20, 0x0c, &encoded));
    let status = field(20, 0x0d, "1");
    let fetch = item(
        0x06,
        vec![
            status.clone(),
            field(17, 0x11, reference),
            item(0x0b, properties),
        ],
    );
    wbxml::encode(&Document {
        string_table: "",
        root: Element {
            page: 20,
            tag: 5,
            children: vec![status, item(0x0e, vec![fetch])],
        },
    })
    .map(Bytes::from)
    .map_err(|_| UNAVAILABLE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_http_wire::eas_sync::Provision;
    use std::cell::Cell;

    type TestResult<T = ()> = std::result::Result<T, setjoin_http_wire::response::BoxError>;

    const ON: EasAttachmentFetchAdapter = EasAttachmentFetchAdapter { enabled: true };
    const ITEM: &[u8] = b"\x03\x01\x6a\0\0\x14\x45\x46\x47\x03Mailbox\0\x01\
        \0\x11\x51\x03part\0\x01\0\x14\x48\x49\x031-3\0\x01\x01\x01\x01";
    type Reader = fn(&FetchPlan) -> Option<Bytes>;

    fn active() -> DeviceState {
        let mut device = DeviceState::default();
        assert!(device.provision(Provision::RequestPolicy).is_ok());
        assert!(device.provision(Provision::AckPolicy(PolicyKey(1))).is_ok());
        device
    }

    fn session(device: &DeviceState) -> Session<'_> {
        Session {
            device,
            mailbox_id: 17,
            max_transfer_bytes: 5,
        }
    }

    fn attachment() -> Attachment<'static> {
        Attachment {
            mailbox_id: 17,
            file_reference: "part",
            size_bytes: 5,
            prefix: b"hello",
            mime_type: "TeXt/PLAIN",
            zip: None,
        }
    }

    const ACTOR: Owner = Owner {
        tenant_id: 2,
        user_id: 9,
        mailbox_id: 17,
    };

    fn target() -> TestResult<Target> {
        Ok(Target {
            actor: ACTOR,
            message_id: MessageId::new(31).map_err(|_| "invalid message")?,
        })
    }

    fn shared(revoked: bool) -> MailboxAccess {
        MailboxAccess::Shared {
            grant: Some(fetch::SharedGrant {
                grantee: ACTOR,
                can_read_attachments: true,
                revoked,
            }),
        }
    }

    #[tokio::test]
    async fn scoped_fetch_binds_each_part_before_reading() -> TestResult {
        let device = active();
        let target = target()?;
        let other = MessageId::new(32).map_err(|_| "invalid message")?;
        let id = target.message_id;
        let live = shared(false);
        let missing = MailboxAccess::Shared { grant: None };
        let wrong_user = MailboxAccess::Shared {
            grant: Some(fetch::SharedGrant {
                grantee: Owner {
                    user_id: 8,
                    ..ACTOR
                },
                can_read_attachments: true,
                revoked: false,
            }),
        };
        let unreadable = MailboxAccess::Shared {
            grant: Some(fetch::SharedGrant {
                grantee: ACTOR,
                can_read_attachments: false,
                revoked: false,
            }),
        };
        let foreign = MailboxAccess::Personal { owner_user_id: 8 };
        for (tenant_id, mailbox_id, message_id, access, size_bytes, budget, status) in [
            (3, 17, id, live, 5, 5, 404),
            (2, 18, id, live, 5, 5, 404),
            (2, 17, other, live, 5, 5, 404),
            (2, 17, id, missing, 5, 5, 404),
            (2, 17, id, wrong_user, 5, 5, 404),
            (2, 17, id, unreadable, 5, 5, 404),
            (2, 17, id, foreign, 5, 5, 404),
            (2, 17, id, shared(true), 5, 5, 404),
            (2, 17, id, live, 3, 5, 416),
            (2, 17, id, live, fetch::MAX_ATTACHMENT_BYTES + 1, 5, 413),
            (2, 17, id, live, 5, 2, 413),
        ] {
            let resolved = Cell::new(false);
            let read = Cell::new(false);
            let mut context = session(&device);
            context.max_transfer_bytes = budget;
            let result = ON
                .handle_scoped(
                    item(ITEM),
                    Some(context),
                    target.actor,
                    |_, _| Some(id),
                    |_, _| {
                        resolved.set(true);
                        Some(MessageAttachment {
                            tenant_id,
                            message_id,
                            attachment: Attachment {
                                mailbox_id,
                                size_bytes,
                                ..attachment()
                            },
                            read: |_: &FetchPlan| {
                                read.set(true);
                                None
                            },
                        })
                    },
                    |_, _| Some(access),
                )
                .await;
            check(result, status, b"").await?;
            assert_eq!(resolved.get(), access == live);
            assert!(!read.get());
        }
        Ok(())
    }

    #[tokio::test]
    async fn item_range_over_wire_cap_or_reversed_never_resolves() -> TestResult {
        let device = active();
        let called = Cell::new(false);
        for (range, status) in [
            ("0-8388608", 413),
            ("4-3", 416),
            ("0-18446744073709551615", 416),
        ] {
            let body = std::str::from_utf8(ITEM)?.replace("1-3", range);
            let reply = ON
                .handle(item(body), Some(session(&device)), unexpected(&called))
                .await;
            check(reply, status, b"").await?;
        }
        assert!(!called.get());
        Ok(())
    }

    #[tokio::test]
    async fn shared_grant_is_checked_again_before_publication_and_on_retry() -> TestResult {
        let device = active();
        let target = target()?;
        let revoked = Cell::new(false);
        let reads = Cell::new(0);
        for (revoke_during_read, expected_reads) in [(false, 1), (true, 2), (false, 2)] {
            let reply = ON
                .handle_scoped(
                    item(ITEM),
                    Some(session(&device)),
                    target.actor,
                    |actor, reference| {
                        assert_eq!((actor, reference), (ACTOR, "part"));
                        Some(target.message_id)
                    },
                    |bound, reference| {
                        assert!(!revoked.get());
                        assert_eq!((bound.actor, reference), (ACTOR, "part"));
                        Some(MessageAttachment {
                            message_id: target.message_id,
                            tenant_id: ACTOR.tenant_id,
                            attachment: attachment(),
                            read: |plan: &FetchPlan| {
                                assert_eq!((plan.offset, plan.length), (1, 3));
                                reads.set(reads.get() + 1);
                                if revoke_during_read {
                                    revoked.set(true);
                                }
                                Some(Bytes::from_static(b"ell"))
                            },
                        })
                    },
                    |bound, reference| {
                        assert_eq!((bound.message_id, reference), (target.message_id, "part"));
                        Some(shared(revoked.get()))
                    },
                )
                .await;
            if revoked.get() {
                check(reply, 404, b"").await?;
            } else {
                assert_eq!(reply.status(), StatusCode::OK);
                let data = reply.into_body().collect().await?.to_bytes();
                assert!(data.windows(4).any(|w| w == b"ZWxs"));
            }
            assert_eq!(reads.get(), expected_reads);
        }
        Ok(())
    }

    fn unexpected(
        called: &Cell<bool>,
    ) -> impl FnOnce(i64, &str) -> Option<(Attachment<'static>, Reader)> + '_ {
        move |_, _| {
            called.set(true);
            None
        }
    }

    fn post(uri: &'static str, version: &'static str, data: Bytes) -> Request<Full<Bytes>> {
        let mut request = Request::new(Full::new(data));
        *request.method_mut() = Method::POST;
        *request.uri_mut() = hyper::Uri::from_static(uri);
        let headers = request.headers_mut();
        headers.insert("ms-asprotocolversion", HeaderValue::from_static(version));
        headers.insert("x-ms-policykey", HeaderValue::from_static("2"));
        request
    }

    fn legacy() -> Request<Full<Bytes>> {
        post(
            "/Microsoft-Server-ActiveSync?Cmd=GetAttachment&AttachmentName=%70art&User=other",
            "2.5",
            Bytes::new(),
        )
    }

    fn item(data: impl Into<Bytes>) -> Request<Full<Bytes>> {
        let mut request = post(
            "/Microsoft-Server-ActiveSync?Cmd=ItemOperations",
            "16.1",
            data.into(),
        );
        request
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(WBXML));
        request
    }

    async fn check(reply: Response<Body>, status: u16, expected: &[u8]) -> TestResult {
        assert_eq!(reply.status(), status);
        let headers = reply.headers();
        assert_eq!(headers[CACHE_CONTROL], "no-store");
        if expected.is_empty() {
            for name in [
                CONTENT_TYPE,
                CONTENT_DISPOSITION,
                CONTENT_RANGE,
                ACCEPT_RANGES,
            ] {
                assert!(!headers.contains_key(name));
            }
        } else {
            assert_eq!(headers[CONTENT_DISPOSITION], "attachment");
            assert_eq!(headers[X_CONTENT_TYPE_OPTIONS], "nosniff");
            assert_eq!(headers[CONTENT_LENGTH], expected.len().to_string());
        }
        assert_eq!(reply.into_body().collect().await?.to_bytes(), expected);
        Ok(())
    }

    #[tokio::test]
    async fn disabled_auth_and_encoding_precede_policy_and_input() -> TestResult {
        let called = Cell::new(false);
        let encoded = |value| {
            let mut req = item("invalid");
            req.headers_mut().remove("x-ms-policykey");
            req.headers_mut()
                .insert(CONTENT_ENCODING, HeaderValue::from_static(value));
            req
        };
        let off = EasAttachmentFetchAdapter::default();
        check(
            off.handle(encoded("gzip"), None, unexpected(&called)).await,
            404,
            b"",
        )
        .await?;
        let reply = ON.handle(encoded("gzip"), None, unexpected(&called)).await;
        assert!(reply.headers().contains_key(WWW_AUTHENTICATE));
        check(reply, 401, b"").await?;
        let mut device = active();
        assert!(device.request_wipe().is_ok());
        for value in ["gzip", "identity", ""] {
            check(
                ON.handle(encoded(value), Some(session(&device)), unexpected(&called))
                    .await,
                415,
                b"",
            )
            .await?;
        }
        assert!(!called.get());
        Ok(())
    }

    #[tokio::test]
    async fn stale_duplicate_and_noncanonical_keys_and_every_wipe_block_before_parsing(
    ) -> TestResult {
        let called = Cell::new(false);
        let mut device = active();
        for keys in [
            &[][..],
            &["1"],
            &["0"],
            &["02"],
            &["2,2"],
            &["2", "2"],
            &["4294967296"],
        ] {
            let mut req = item("invalid");
            req.headers_mut().remove("x-ms-policykey");
            for key in keys {
                req.headers_mut().append("x-ms-policykey", key.parse()?);
            }
            check(
                ON.handle(req, Some(session(&device)), unexpected(&called))
                    .await,
                403,
                b"",
            )
            .await?;
        }
        assert!(device.request_wipe().is_ok());
        for stage in 0..3 {
            if stage == 1 {
                assert!(device.provision(Provision::AckRemoteWipe).is_ok());
            } else if stage == 2 {
                assert!(device.complete_wipe().is_ok());
            }
            for req in [legacy(), item("invalid")] {
                check(
                    ON.handle(req, Some(session(&device)), unexpected(&called))
                        .await,
                    403,
                    b"",
                )
                .await?;
            }
        }
        assert!(!called.get());
        Ok(())
    }

    #[tokio::test]
    async fn ambiguous_and_oversize_commands_never_resolve() -> TestResult {
        let called = Cell::new(false);
        let device = active();
        for query in [
            "Cmd=GetAttachment&AttachmentName=a&AttachmentName=b",
            "Cmd=GetAttachment&AttachmentName=a&cmd=ItemOperations",
            "Cmd=GetAttachment&AttachmentName=%ff",
            "Cmd=GetAttachment&AttachmentName=a+b",
            "Cmd=GetAttachment&User=part",
        ] {
            let mut req = legacy();
            *req.uri_mut() = format!("/?{query}").parse()?;
            check(
                ON.handle(req, Some(session(&device)), unexpected(&called))
                    .await,
                400,
                b"",
            )
            .await?;
        }
        let mut get = legacy();
        *get.method_mut() = Method::GET;
        let mut mixed = item(ITEM);
        mixed
            .headers_mut()
            .insert(RANGE, HeaderValue::from_static("bytes=1-3"));
        let mut wrong_mime = item(ITEM);
        wrong_mime
            .headers_mut()
            .append(CONTENT_TYPE, HeaderValue::from_static(WBXML));
        let oversized = item(vec![0; fetch::MAX_REQUEST_BYTES + 1]);
        let mut extra = legacy();
        *extra.body_mut() = Full::new(Bytes::from_static(b"x"));
        for (req, status) in [
            (get, 405),
            (mixed, 400),
            (wrong_mime, 415),
            (oversized, 413),
            (extra, 413),
            (item("invalid"), 400),
        ] {
            check(
                ON.handle(req, Some(session(&device)), unexpected(&called))
                    .await,
                status,
                b"",
            )
            .await?;
        }
        assert!(!called.get());
        Ok(())
    }

    #[tokio::test]
    async fn bad_or_duplicate_ranges_cannot_fall_back_to_full_download() -> TestResult {
        let called = Cell::new(false);
        let no_read = |_: &FetchPlan| {
            called.set(true);
            None
        };
        let device = active();
        for value in [
            "",
            "bytes=0-",
            "bytes=-1",
            "bytes=00-2",
            "bytes=2-1",
            "bytes=1-2,3-4",
            "bytes=1-3",
        ] {
            let mut req = legacy();
            req.headers_mut()
                .insert(RANGE, HeaderValue::from_static(value));
            if value == "bytes=1-3" {
                req.headers_mut()
                    .append(RANGE, HeaderValue::from_static(value));
            }
            check(
                ON.handle(req, Some(session(&device)), unexpected(&called))
                    .await,
                416,
                b"",
            )
            .await?;
        }
        let mut req = legacy();
        req.headers_mut()
            .insert(RANGE, HeaderValue::from_static("bytes=2-5"));
        let reply = ON
            .handle(req, Some(session(&device)), |_, _| {
                Some((attachment(), no_read))
            })
            .await;
        check(reply, 416, b"").await?;
        assert!(!called.get());
        Ok(())
    }

    #[tokio::test]
    async fn ownership_budget_and_inspection_fail_before_any_blob_read() -> TestResult {
        let called = Cell::new(false);
        let no_read = |_: &FetchPlan| {
            called.set(true);
            None
        };
        let device = active();
        for (file, status) in [
            (
                Attachment {
                    mailbox_id: 18,
                    ..attachment()
                },
                404,
            ),
            (
                Attachment {
                    file_reference: "Part",
                    ..attachment()
                },
                404,
            ),
            (
                Attachment {
                    mime_type: "image/png",
                    ..attachment()
                },
                403,
            ),
            (
                Attachment {
                    mime_type: "text/plain\r\nX-Test: yes",
                    ..attachment()
                },
                403,
            ),
            (
                Attachment {
                    prefix: b"<svg>",
                    ..attachment()
                },
                403,
            ),
            (
                Attachment {
                    prefix: b"PK\x03\x04x",
                    ..attachment()
                },
                403,
            ),
            (
                Attachment {
                    prefix: b"hell",
                    ..attachment()
                },
                503,
            ),
        ] {
            let reply = ON
                .handle(item(ITEM), Some(session(&device)), |_, _| {
                    Some((file, no_read))
                })
                .await;
            check(reply, status, b"").await?;
        }
        let mut limited = session(&device);
        limited.max_transfer_bytes = 2;
        let reply = ON
            .handle(item(ITEM), Some(limited), |_, _| {
                Some((attachment(), no_read))
            })
            .await;
        check(reply, 413, b"").await?;
        assert!(!called.get());
        Ok(())
    }

    #[tokio::test]
    async fn missing_incomplete_or_inconsistent_results_never_publish_bytes() -> TestResult {
        let device = active();
        let reply = ON
            .handle(legacy(), Some(session(&device)), |_, _| None::<(_, Reader)>)
            .await;
        check(reply, 404, b"").await?;
        for data in [None, Some("hell"), Some("hello!"), Some("other")] {
            let reply = ON
                .handle(legacy(), Some(session(&device)), |_, _| {
                    Some((attachment(), |_: &FetchPlan| data.map(Bytes::from)))
                })
                .await;
            check(reply, 503, b"").await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn legacy_returns_exact_full_or_partial_bytes_and_canonical_headers() -> TestResult {
        let device = active();
        for (range, offset, expected, status) in [
            (None, 0, "hello", 200),
            (Some("bytes=1-3"), 1, "ell", 206),
            (Some("bytes=4-4"), 4, "o", 206),
        ] {
            let mut req = legacy();
            if let Some(value) = range {
                req.headers_mut()
                    .insert(RANGE, HeaderValue::from_static(value));
            }
            let reply = ON
                .handle(req, Some(session(&device)), |mailbox, name| {
                    assert_eq!((mailbox, name), (17, "part"));
                    Some((attachment(), |plan: &FetchPlan| {
                        assert_eq!(plan.offset, offset);
                        assert_eq!(plan.length, expected.len() as u64);
                        Some(Bytes::from(expected))
                    }))
                })
                .await;
            assert_eq!(reply.headers()[CONTENT_TYPE], "text/plain");
            assert_eq!(reply.headers()[ACCEPT_RANGES], "bytes");
            let content_range = range
                .and_then(|r| r.strip_prefix("bytes="))
                .map(|r| format!("bytes {r}/5"));
            assert_eq!(
                reply
                    .headers()
                    .get(CONTENT_RANGE)
                    .map(|v| v.to_str())
                    .transpose()?,
                content_range.as_deref()
            );
            check(reply, status, expected.as_bytes()).await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn item_range_and_base64_stay_inside_the_wbxml_response() -> TestResult {
        let device = active();
        let reply = ON
            .handle(item(ITEM), Some(session(&device)), |mailbox, name| {
                assert_eq!((mailbox, name), (17, "part"));
                Some((attachment(), |plan: &FetchPlan| {
                    assert_eq!((plan.offset, plan.length), (1, 3));
                    Some(Bytes::from_static(b"ell"))
                }))
            })
            .await;
        assert_eq!(reply.headers()[CONTENT_TYPE], WBXML);
        assert!(!reply.headers().contains_key(CONTENT_RANGE));
        assert!(!reply.headers().contains_key(ACCEPT_RANGES));
        let expected = b"\x03\x01\x6a\0\0\x14\x45\x4d\x031\0\x01\x4e\x46\x4d\x031\0\x01\
            \0\x11\x51\x03part\0\x01\0\x14\x4b\0\x11\x57\x03text/plain\0\x01\
            \0\x14\x49\x031-3\0\x01\x4a\x035\0\x01\x4c\x03ZWxs\0\x01\x01\x01\x01\x01";
        check(reply, 200, expected).await?;
        Ok(())
    }
}
