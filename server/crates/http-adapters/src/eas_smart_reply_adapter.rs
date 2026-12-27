//! Unmounted ActiveSync SmartReply and SmartForward for one authenticated
//! partnership. The host serializes requests through submission and persists
//! policy denials and wipe transitions even when the request fails.
#![forbid(unsafe_code)]

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{
    HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, WWW_AUTHENTICATE,
};
use hyper::{Method, Request, Response, StatusCode};
use setjoin_http_wire::{
    eas_meeting_response::{MailCommand, MailEnvelope, Source, MAX_HEADER_BYTES},
    eas_policy::DeviceState,
    eas_provision::{self as provision, PolicyKey, Provisioner},
    eas_smart_reply_mime::{
        self as smart, AuthenticatedMailbox, ComposedMail, Owner, SourceMessage,
    },
    eas_wbxml_vectors::{request_version, ProtocolVersion},
    input, query,
    response::Body,
    wbxml::{self, Document, Element, Node},
};

const MEDIA_TYPE: &str = "application/vnd.ms-sync.wbxml";
const MAX_QUERY_BYTES: usize = 4096;
const MAX_MIME_BYTES: usize = MAX_HEADER_BYTES + smart::MAX_BODY_BYTES;
// Allow the string table plus inline ClientId, FolderId, ItemId and framing.
const MAX_REQUEST_BYTES: usize = MAX_MIME_BYTES + wbxml::MAX_STRING_TABLE_BYTES + 1024;
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
type Result<T> = std::result::Result<T, StatusCode>;

#[derive(Default)]
pub struct EasSmartReplyAdapter {
    pub enabled: bool,
}

/// All fields come from the verified mailbox and device partnership.
pub struct Session<'a, 'policy> {
    pub provisioner: &'a mut Provisioner<'policy>,
    pub evidence: DeviceState<'a>,
    pub minimum_version: ProtocolVersion,
    pub mailbox: AuthenticatedMailbox<'a>,
}

impl EasSmartReplyAdapter {
    /// Load the current authorized source, including its stored owner and IDs.
    /// For partial SmartForward, supply every original attachment entity
    /// from that same snapshot. Return None if any part is inaccessible.
    /// Submit only the composed MIME and SMTP envelope. Return true only after
    /// committing the send and exact ClientId receipt together for this device
    /// and mailbox, or confirming an identical committed retry.
    pub async fn handle<'a>(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        session: Option<Session<'_, '_>>,
        load: impl FnOnce(Owner, Source<'_>) -> Option<SourceMessage<'a>>,
        submit: impl FnOnce(Owner, ComposedMail<'_>) -> bool,
    ) -> Response<Body> {
        let result = match session {
            _ if !self.enabled => Err(StatusCode::NOT_FOUND),
            None => Err(StatusCode::UNAUTHORIZED),
            Some(session) => process(request, session, load, submit).await,
        };
        let (status, bytes) = match result {
            Ok(bytes) => (StatusCode::OK, bytes),
            Err(status) => (status, Vec::new()),
        };
        let wipe = !bytes.is_empty();
        let mut response = Response::new(
            Full::new(Bytes::from(bytes))
                .map_err(|never| match never {})
                .boxed(),
        );
        *response.status_mut() = status;
        let headers = response.headers_mut();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if wipe {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
        } else if status == StatusCode::UNAUTHORIZED {
            headers.insert(
                WWW_AUTHENTICATE,
                HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
            );
        } else if status == StatusCode::METHOD_NOT_ALLOWED {
            headers.insert(ALLOW, HeaderValue::from_static("POST"));
        }
        response
    }
}

fn header<'a, B>(request: &'a Request<B>, name: &str) -> Option<&'a str> {
    let mut values = request.headers().get_all(name).iter();
    let value = values.next()?;
    if value.len() > MEDIA_TYPE.len() || values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

fn command<B>(request: &Request<B>, minimum: ProtocolVersion) -> Result<MailCommand> {
    if request.headers().contains_key(CONTENT_ENCODING)
        || !header(request, "content-type").is_some_and(|v| v.eq_ignore_ascii_case(MEDIA_TYPE))
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let version = header(request, "ms-asprotocolversion").ok_or(BAD)?;
    request_version(&[version], minimum).map_err(|_| BAD)?;
    let raw = request.uri().query().ok_or(BAD)?;
    if raw.len() > MAX_QUERY_BYTES {
        return Err(StatusCode::URI_TOO_LONG);
    }
    let (pairs, malformed) = query::parse_query(Some(raw));
    let mut commands = pairs.iter().filter(|(k, _)| k.eq_ignore_ascii_case("Cmd"));
    let (name, value) = commands.next().ok_or(BAD)?;
    if malformed || name != "Cmd" || commands.next().is_some() {
        return Err(BAD);
    }
    match value.as_str() {
        "SmartReply" => Ok(MailCommand::SmartReply),
        "SmartForward" => Ok(MailCommand::SmartForward),
        _ => Err(BAD),
    }
}

async fn process<'a>(
    mut request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
    session: Session<'_, '_>,
    load: impl FnOnce(Owner, Source<'_>) -> Option<SourceMessage<'a>>,
    submit: impl FnOnce(Owner, ComposedMail<'_>) -> bool,
) -> Result<Vec<u8>> {
    let command = command(&request, session.minimum_version)?;
    // Zero is never issued. Missing or ambiguous keys must still allow fresh
    // device evidence to trigger a wipe before the first body poll.
    let key = header(&request, "x-ms-policykey")
        .and_then(|s| provision::parse_policy_key(s).ok())
        .unwrap_or(PolicyKey(0));
    let device = session.provisioner;
    match device.verify(key, &session.evidence) {
        Ok(()) => {}
        Err(provision::Error::WipePending) => {
            return device
                .handle(provision::Request::RequestPolicy, &session.evidence)
                .map_err(|_| DENIED)?
                .encode()
                .map_err(|_| UNAVAILABLE);
        }
        Err(_) => return Err(DENIED),
    }
    let owner = session.mailbox.owner;
    if owner.tenant_id <= 0 || owner.user_id <= 0 || owner.mailbox_id <= 0 {
        return Err(DENIED);
    }
    let bytes = input::read_body(&mut request, MAX_REQUEST_BYTES)
        .await
        .map_err(|code| match code {
            413 => StatusCode::PAYLOAD_TOO_LARGE,
            _ => BAD,
        })?;
    let envelope = decode(&bytes, command)?;
    // Bound and validate both source IDs before handing them to the host.
    envelope.validate().map_err(|_| BAD)?;
    let original = load(owner, envelope.source.ok_or(BAD)?);
    let mail = smart::compose(
        device,
        &session.evidence,
        key,
        session.mailbox,
        original,
        envelope,
    )
    .map_err(|error| match error {
        smart::Error::Provision(_) | smart::Error::SourceDenied | smart::Error::InvalidSender => {
            DENIED
        }
        smart::Error::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        _ => BAD,
    })?;
    if !submit(owner, mail) {
        return Err(UNAVAILABLE);
    }
    // MS-ASCMD success has an empty HTTP 200 body.
    Ok(Vec::new())
}

// MS-ASWBXML ComposeMail, code page 21.
const COMPOSE: u8 = 21;
const SMART_FORWARD: u8 = 0x06;
const SMART_REPLY: u8 = 0x07;
const SAVE_IN_SENT: u8 = 0x08;
const REPLACE_MIME: u8 = 0x09;
const SOURCE: u8 = 0x0b;
const FOLDER_ID: u8 = 0x0c;
const ITEM_ID: u8 = 0x0d;
const MIME: u8 = 0x10;
const CLIENT_ID: u8 = 0x11;

fn fields<'doc, 'wire, const N: usize>(
    parent: &'doc Element<'wire>,
    tags: [u8; N],
) -> Result<[Option<&'doc Element<'wire>>; N]> {
    let mut found = [None; N];
    for node in &parent.children {
        let Node::Element(field) = node else {
            return Err(BAD);
        };
        let (_, slot) = tags
            .iter()
            .zip(&mut found)
            .find(|(tag, _)| field.page == COMPOSE && **tag == field.tag)
            .ok_or(BAD)?;
        if slot.replace(field).is_some() {
            return Err(BAD);
        }
    }
    Ok(found)
}

fn text<'a>(doc: &Document<'a>, field: Option<&Element<'a>>) -> Result<&'a str> {
    match field.ok_or(BAD)?.children.as_slice() {
        [Node::Text(value)] => Ok(value),
        [Node::TableString(offset)] => doc.table_string(*offset).map_err(|_| BAD),
        _ => Err(BAD),
    }
}

fn decode(bytes: &[u8], command: MailCommand) -> Result<MailEnvelope<'_>> {
    let doc = wbxml::decode(bytes).map_err(|_| BAD)?;
    if !matches!(
        (command, doc.root.page, doc.root.tag),
        (MailCommand::SmartReply, COMPOSE, SMART_REPLY)
            | (MailCommand::SmartForward, COMPOSE, SMART_FORWARD)
    ) {
        return Err(BAD);
    }
    let [client, save, replace, source, mime] = fields(
        &doc.root,
        [CLIENT_ID, SAVE_IN_SENT, REPLACE_MIME, SOURCE, MIME],
    )?;
    if save.is_some_and(|e| !e.children.is_empty())
        || replace.is_some_and(|e| !e.children.is_empty())
    {
        return Err(BAD);
    }
    let [folder, item] = fields(source.ok_or(BAD)?, [FOLDER_ID, ITEM_ID])?;
    let [Node::Opaque(mime)] = mime.ok_or(BAD)?.children.as_slice() else {
        return Err(BAD);
    };
    if mime.len() > MAX_MIME_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok(MailEnvelope {
        command,
        client_id: text(&doc, client)?,
        save_in_sent_items: save.is_some(),
        replace_mime: replace.is_some(),
        source: Some(Source {
            folder_id: text(&doc, folder)?,
            item_id: text(&doc, item)?,
        }),
        mime,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::StreamBody;
    use hyper::body::Frame;
    use setjoin_http_wire::eas_policy::{
        DevicePolicy, PinEvidence, ProvisionDoc, Software, Version, VersionRule,
    };

    const ON: EasSmartReplyAdapter = EasSmartReplyAdapter { enabled: true };
    const RULE: VersionRule<'static> = VersionRule {
        id: "test",
        minimum: Version([1, 0, 0, 0]),
        allowed_versions: None,
    };
    const POLICY: DevicePolicy<'static> = DevicePolicy {
        provision: ProvisionDoc {
            min_pin_length: 6,
            allow_simple_pin: false,
            alphanumeric_min_groups: None,
            pin_expiration_days: 90,
            max_failed_attempts: 5,
            require_device_encryption: true,
            max_inactivity_seconds: 300,
        },
        operating_systems: &[RULE],
        applications: &[RULE],
    };
    const SOFTWARE: Software<'static> = Software {
        id: "test",
        version: "1",
    };
    const EVIDENCE: DeviceState<'static> = DeviceState {
        pin: Some(PinEvidence {
            length: 6,
            simple: false,
            alphanumeric: false,
            character_groups: 1,
            age_days: 1,
        }),
        failed_attempts: Some(0),
        encrypted: Some(true),
        inactivity_lock_seconds: Some(60),
        os: SOFTWARE,
        app: SOFTWARE,
    };
    const OWNER: Owner = Owner {
        tenant_id: 1,
        user_id: 2,
        mailbox_id: 3,
    };
    const ORIGINAL: SourceMessage<'static> = SourceMessage {
        owner: OWNER,
        source: Source {
            folder_id: "inbox",
            item_id: "3:17",
        },
        text: Some("original"),
        attachments: Some(&[]),
    };
    const PARTIAL: &[u8] = b"To: a@example.org\r\nBcc: b@example.org\r\n\r\nthanks";
    const FULL: &[u8] = b"From: me@example.org\r\nTo: a@example.org\r\n\r\nnew";

    fn active() -> Provisioner<'static> {
        let mut device = Provisioner::new(POLICY).unwrap();
        device
            .handle(provision::Request::RequestPolicy, &EVIDENCE)
            .unwrap();
        let ack = provision::Request::AckPolicy(PolicyKey(1), provision::PolicyStatus::Applied);
        device.handle(ack, &EVIDENCE).unwrap();
        device
    }

    fn session<'a>(device: &'a mut Provisioner<'static>) -> Session<'a, 'static> {
        Session {
            provisioner: device,
            evidence: EVIDENCE,
            minimum_version: ProtocolVersion::V16_0,
            mailbox: AuthenticatedMailbox {
                owner: OWNER,
                sender: "me@example.org",
            },
        }
    }

    fn post(bytes: impl Into<Bytes>) -> Request<Full<Bytes>> {
        Request::post("/Microsoft-Server-ActiveSync?Cmd=SmartReply&User=ignored")
            .header("MS-ASProtocolVersion", "16.1")
            .header(CONTENT_TYPE, MEDIA_TYPE)
            .header("X-MS-PolicyKey", "2")
            .body(Full::new(bytes.into()))
            .unwrap()
    }

    fn unread() -> Request<impl hyper::body::Body<Data = Bytes> + Unpin> {
        post("").map(|_| {
            StreamBody::new(futures_util::stream::poll_fn(
                |_| -> std::task::Poll<Option<std::result::Result<Frame<Bytes>, ()>>> {
                    panic!("body polled before admission")
                },
            ))
        })
    }

    // Independent page-21 vectors with a string-table ClientId and inline source IDs.
    fn message(root: u8, flags: &[u8], mime: &[u8]) -> Vec<u8> {
        assert!(mime.len() < 128);
        [
            b"\x03\x01\x6a\x06Ab-42\0\0\x15".as_slice(),
            &[root],
            b"\x51\x83\0\x01",
            flags,
            b"\x4b\x4c\x03inbox\0\x01\x4d\x033:17\0\x01\x01\x50\xc3",
            &[u8::try_from(mime.len()).unwrap()],
            mime,
            b"\x01\x01",
        ]
        .concat()
    }

    fn no_load(_: Owner, _: Source<'_>) -> Option<SourceMessage<'static>> {
        panic!("unexpected mailbox lookup")
    }

    fn load(owner: Owner, source: Source<'_>) -> Option<SourceMessage<'static>> {
        assert_eq!(owner, OWNER);
        assert_eq!(source, ORIGINAL.source);
        Some(ORIGINAL)
    }

    fn no_submit(_: Owner, _: ComposedMail<'_>) -> bool {
        panic!("unexpected submission")
    }

    async fn empty(reply: Response<Body>, status: u16) {
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
        assert!(!reply.headers().contains_key(CONTENT_TYPE));
        assert!(reply
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }

    #[tokio::test]
    async fn off_then_auth_then_media_before_policy_or_body() {
        let encoded = || {
            let mut req = unread();
            req.headers_mut()
                .insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            req
        };
        let off = EasSmartReplyAdapter::default();
        empty(off.handle(encoded(), None, no_load, no_submit).await, 404).await;
        let reply = ON.handle(encoded(), None, no_load, no_submit).await;
        assert!(reply.headers().contains_key(WWW_AUTHENTICATE));
        empty(reply, 401).await;

        let mut device = active();
        let mut duplicate = unread();
        duplicate
            .headers_mut()
            .append(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
        let mut wrong = unread();
        wrong
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        for req in [encoded(), duplicate, wrong] {
            let mut ctx = session(&mut device);
            ctx.evidence.failed_attempts = Some(POLICY.provision.max_failed_attempts);
            empty(ON.handle(req, Some(ctx), no_load, no_submit).await, 415).await;
            assert_eq!(device.state(), provision::State::Active);
        }
    }

    #[tokio::test]
    async fn reject_wrong_method_downgrade_and_ambiguous_or_unsupported_commands() {
        let mut device = active();
        let mut req = unread();
        *req.method_mut() = Method::GET;
        let reply = ON
            .handle(req, Some(session(&mut device)), no_load, no_submit)
            .await;
        assert_eq!(reply.headers()[ALLOW], "POST");
        empty(reply, 405).await;
        let mut old = unread();
        old.headers_mut()
            .insert("ms-asprotocolversion", HeaderValue::from_static("14.1"));
        empty(
            ON.handle(old, Some(session(&mut device)), no_load, no_submit)
                .await,
            400,
        )
        .await;
        for uri in [
            "/?Cmd=SmartReply&cmd=SmartReply",
            "/?Cmd=SendMail",
            "/?Cmd=SmartReply&x=%GG",
        ] {
            let mut req = unread();
            *req.uri_mut() = uri.parse().unwrap();
            empty(
                ON.handle(req, Some(session(&mut device)), no_load, no_submit)
                    .await,
                400,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn final_key_and_fresh_evidence_required_before_body_poll() {
        let mut device = active();
        for keys in [vec![], vec!["1"], vec!["3"], vec!["02"], vec!["2", "2"]] {
            let mut req = unread();
            req.headers_mut().remove("x-ms-policykey");
            for key in keys {
                req.headers_mut()
                    .append("x-ms-policykey", HeaderValue::from_static(key));
            }
            empty(
                ON.handle(req, Some(session(&mut device)), no_load, no_submit)
                    .await,
                403,
            )
            .await;
        }
        let mut ctx = session(&mut device);
        ctx.evidence.encrypted = None;
        empty(
            ON.handle(unread(), Some(ctx), no_load, no_submit).await,
            403,
        )
        .await;
        assert_eq!(device.state(), provision::State::Denied);
    }

    #[tokio::test]
    async fn missing_key_cannot_mask_or_acknowledge_a_wipe() {
        let mut device = active();
        for failures in [POLICY.provision.max_failed_attempts, 0] {
            let mut ctx = session(&mut device);
            ctx.evidence.failed_attempts = Some(failures);
            let mut req = unread();
            req.headers_mut().remove("x-ms-policykey");
            let reply = ON.handle(req, Some(ctx), no_load, no_submit).await;
            assert_eq!(reply.status(), 200);
            assert_eq!(reply.headers()[CONTENT_TYPE], MEDIA_TYPE);
            assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
            let bytes = reply.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(
                provision::Response::decode(&bytes),
                Ok(provision::Response::RemoteWipe)
            );
            assert_eq!(device.state(), provision::State::WipePending);
        }
        device
            .handle(
                provision::Request::AckRemoteWipe { success: true },
                &EVIDENCE,
            )
            .unwrap();
        empty(
            ON.handle(unread(), Some(session(&mut device)), no_load, no_submit)
                .await,
            403,
        )
        .await;
    }

    #[tokio::test]
    async fn whole_body_must_arrive_within_the_limit() {
        let mut device = active();
        for (tail, status) in [
            (Err(()), 400),
            (
                Ok(Frame::data(Bytes::from(vec![0; MAX_REQUEST_BYTES]))),
                413,
            ),
        ] {
            let first = Ok(Frame::data(Bytes::from(message(0x47, &[], PARTIAL))));
            let req = post("").map(|_| StreamBody::new(futures_util::stream::iter([first, tail])));
            empty(
                ON.handle(req, Some(session(&mut device)), no_load, no_submit)
                    .await,
                status,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn malformed_envelopes_never_reach_source_lookup() {
        let mut device = active();
        for bytes in [
            message(0x46, &[], PARTIAL),
            message(0x47, b"\x08\x08", PARTIAL),
            message(0x47, b"\x49\x031\0\x01", PARTIAL),
            message(0x47, b"\x0b", PARTIAL),
            message(0x47, b"\x13", PARTIAL),
            message(0x47, b"\0\x11\x08\0\x15", PARTIAL),
            message(0x47, &[], b"To: a@example.org\n\nbad"),
            message(
                0x47,
                &[],
                b"Subject: hi\r\nBcc: other@example.org\r\n\r\nbad",
            ),
            b"\x03\x01\x6a\0\0\x15\x47\x51\x03id\0\x01\x50\xc3\x01x\x01\x01".to_vec(),
            // Zero FolderId and non-OPAQUE Mime respectively.
            b"\x03\x01\x6a\0\0\x15\x47\x51\x03id\0\x01\x4b\x4c\x030\0\x01\x4d\x03i\0\x01\x01\
                \x50\xc3\x0bTo: a@b\r\n\r\n\x01\x01"
                .to_vec(),
            b"\x03\x01\x6a\0\0\x15\x47\x51\x03id\0\x01\x4b\x4c\x03f\0\x01\x4d\x03i\0\x01\x01\
                \x50\x03To: a@b\r\n\r\n\0\x01\x01"
                .to_vec(),
        ] {
            empty(
                ON.handle(post(bytes), Some(session(&mut device)), no_load, no_submit)
                    .await,
                400,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn invalid_session_owner_never_reaches_mailbox_lookup() {
        let mut device = active();
        let mut ctx = session(&mut device);
        ctx.mailbox.owner.mailbox_id = 0;
        empty(
            ON.handle(unread(), Some(ctx), no_load, no_submit).await,
            403,
        )
        .await;
    }

    #[tokio::test]
    async fn quote_expansion_cannot_exceed_the_composed_body_limit() {
        let mut device = active();
        let text = format!("{}\r\n", "x".repeat(510)).repeat(smart::MAX_BODY_BYTES / 512);
        let original = SourceMessage {
            text: Some(&text),
            ..ORIGINAL
        };
        let req = post(message(0x47, &[], PARTIAL));
        let reply = ON
            .handle(
                req,
                Some(session(&mut device)),
                |_, _| Some(original),
                no_submit,
            )
            .await;
        empty(reply, 413).await;
    }

    #[tokio::test]
    async fn reject_sender_spoofing_and_incomplete_replacement() {
        let mut device = active();
        for (flags, mime, status) in [
            (
                b"".as_slice(),
                b"fRoM: other@example.org\r\nTo: a@example.org\r\n\r\nx".as_slice(),
                403,
            ),
            (
                b"\x09",
                b"From: other@example.org\r\nTo: a@example.org\r\n\r\nx",
                403,
            ),
            (
                &[],
                b"From: me@example.org\r\nFrom: other@example.org\r\nTo: a@example.org\r\n\r\nx",
                400,
            ),
            (b"\x09", PARTIAL, 400),
        ] {
            let req = post(message(0x47, flags, mime));
            empty(
                ON.handle(req, Some(session(&mut device)), load, no_submit)
                    .await,
                status,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn exact_owned_source_required_even_for_replacement() {
        let mut device = active();
        for original in [
            None,
            Some(SourceMessage {
                owner: Owner {
                    tenant_id: 9,
                    ..OWNER
                },
                ..ORIGINAL
            }),
            Some(SourceMessage {
                owner: Owner {
                    user_id: 9,
                    ..OWNER
                },
                ..ORIGINAL
            }),
            Some(SourceMessage {
                owner: Owner {
                    mailbox_id: 9,
                    ..OWNER
                },
                ..ORIGINAL
            }),
            Some(SourceMessage {
                source: Source {
                    folder_id: "other",
                    ..ORIGINAL.source
                },
                ..ORIGINAL
            }),
            Some(SourceMessage {
                source: Source {
                    item_id: "3:18",
                    ..ORIGINAL.source
                },
                ..ORIGINAL
            }),
        ] {
            for (tag, uri) in [(0x47, "/?Cmd=SmartReply"), (0x46, "/?Cmd=SmartForward")] {
                for flags in [b"".as_slice(), b"\x09"] {
                    let mut req = post(message(tag, flags, FULL));
                    *req.uri_mut() = uri.parse().unwrap();
                    empty(
                        ON.handle(req, Some(session(&mut device)), |_, _| original, no_submit)
                            .await,
                        403,
                    )
                    .await;
                }
            }
        }
    }

    #[tokio::test]
    async fn only_committed_composed_mail_returns_empty_success() {
        let mut device = active();
        for committed in [false, true] {
            let req = post(message(0x47, b"\x08", PARTIAL));
            let reply = ON
                .handle(req, Some(session(&mut device)), load, |owner, mail| {
                    assert_eq!(owner, OWNER);
                    assert_eq!(mail.client_id.as_str(), "Ab-42");
                    assert!(mail.save_in_sent_items);
                    assert_eq!(mail.sender, "me@example.org");
                    assert_eq!(mail.recipients, ["a@example.org", "b@example.org"]);
                    assert!(mail.mime.starts_with("From: me@example.org\r\n"));
                    assert!(!mail.mime.contains("Bcc:"));
                    assert!(mail.mime.ends_with("thanks\r\n\r\n> original\r\n"));
                    committed
                })
                .await;
            empty(reply, if committed { 200 } else { 503 }).await;
        }
    }

    #[tokio::test]
    async fn forward_requires_complete_parts_and_rejects_injection_before_submission() {
        let mut device = active();
        let request = |mime: &[u8]| {
            let mut req = post(message(0x46, &[], mime));
            *req.uri_mut() = "/?Cmd=SmartForward".parse().unwrap();
            req
        };
        let injected = b"To: a@example.org\r\nSubject: hi\r\nCc: other@example.org\r\n\r\nbody";
        empty(
            ON.handle(
                request(injected),
                Some(session(&mut device)),
                no_load,
                no_submit,
            )
            .await,
            400,
        )
        .await;
        for (attachments, status) in [
            (None, 403),
            (
                Some(["Content-Type: text/plain\r\nBcc: other@example.org\r\n\r\nx"].as_slice()),
                400,
            ),
        ] {
            empty(
                ON.handle(
                    request(FULL),
                    Some(session(&mut device)),
                    |_, _| {
                        Some(SourceMessage {
                            attachments,
                            ..ORIGINAL
                        })
                    },
                    no_submit,
                )
                .await,
                status,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn forward_and_replace_respect_source_text_and_sent_flag() {
        const PART: &str = "Content-Type: application/octet-stream\r\n\
            Content-Disposition: attachment; filename=\"a.bin\"\r\n\
            Content-Transfer-Encoding: base64\r\n\r\nAP8=";
        let mut device = active();
        for flags in [b"".as_slice(), b"\x09"] {
            let mut req = post(message(0x46, flags, FULL));
            *req.uri_mut() = "/?Cmd=SmartForward".parse().unwrap();
            let mut submitted = false;
            let reply = ON
                .handle(
                    req,
                    Some(session(&mut device)),
                    |owner, source| {
                        let mut original = load(owner, source)?;
                        original.attachments = Some(&[PART]);
                        Some(original)
                    },
                    |_, mail| {
                        submitted = true;
                        assert!(!mail.save_in_sent_items);
                        let body = mail.mime.split_once("\r\n\r\n").unwrap().1;
                        if flags.is_empty() {
                            assert!(body.contains(
                                "new\r\n\r\n---------- Forwarded message ---------\r\noriginal\r\n"
                            ));
                            assert!(body.contains(PART));
                        } else {
                            assert_eq!(body, "new\r\n");
                        }
                        true
                    },
                )
                .await;
            assert!(submitted);
            empty(reply, 200).await;
        }
    }
}
