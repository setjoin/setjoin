//! Unmounted ActiveSync POST adapter for a single authenticated partnership.
//! The host serializes requests and persists Provisioner transitions (including
//! denials and wipes) even on failure. Stage mailbox effects and cursor changes
//! until the matching success response has been encoded, then commit together.
#![forbid(unsafe_code)]

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{
    HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, WWW_AUTHENTICATE,
};
use hyper::{Method, Request, Response, StatusCode};
use setjoin_http_wire::{
    eas_folder_sync as folder, eas_meeting_response as meeting,
    eas_policy::DeviceState,
    eas_provision as provision, eas_search as search,
    eas_sync::{PolicyKey, SyncKey},
    input, query,
    response::Body,
    wbxml::{self, Document, Element, Node},
};

const MEDIA_TYPE: &str = "application/vnd.ms-sync.wbxml";
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const MAX_QUERY_BYTES: usize = 4096;
const MAX_COMMAND_BYTES: usize = 8192;
/// Fail closed above this many candidates to keep the reported Total exact.
pub const MAX_GAL_MATCHES: usize = 4096;
type Result<T> = std::result::Result<T, StatusCode>;

#[derive(Default)]
pub struct EasCommandAdapter {
    pub enabled: bool,
}

/// Supply only for a verified mailbox and device. All fields come from the
/// host, including live evidence, folder grants and the viewer's GAL scope.
pub struct Session<'a, 'policy> {
    pub provisioner: &'a mut provision::Provisioner<'policy>,
    pub evidence: DeviceState<'a>,
    pub folder_key: SyncKey,
    pub folders: &'a [folder::Folder<'a>],
    pub gal_scope: Option<search::GalScope>,
}

/// The host must authorize the specific item or write before staging it.
/// For SendMail, commit the exact ClientId receipt with the submission.
pub enum Command<'a> {
    Folder(folder::Request<'a>),
    Gal {
        scope: search::GalScope,
        text: &'a str,
    },
    MeetingResponse(meeting::MeetingResponse<'a>),
    SendMail {
        client_id: meeting::ClientId<'a>,
        save_in_sent_items: bool,
        mime: &'a [u8],
    },
}

pub enum Reply<'a> {
    /// Reserve the next key from the device's shared sync key issuer.
    Folder {
        next: SyncKey,
        result: folder::Success<'a>,
    },
    /// Complete ordered matches for the scoped query, before pagination.
    Gal(&'a [search::GalEntry<'a>]),
    MeetingResponse {
        calendar_id: Option<&'a str>,
    },
    Sent,
}

impl EasCommandAdapter {
    /// Missing authentication, a failed operation (None), or a mismatched
    /// result never produces a successful command response.
    pub async fn handle<'a>(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        session: Option<Session<'_, '_>>,
        execute: impl FnOnce(Command<'_>) -> Option<Reply<'a>>,
    ) -> Response<Body> {
        let result = match session {
            _ if !self.enabled => Err(StatusCode::NOT_FOUND),
            None => Err(StatusCode::UNAUTHORIZED),
            Some(session) => process(request, session, execute).await,
        };
        let (status, bytes) = match result {
            Ok(bytes) => (StatusCode::OK, bytes),
            Err(status) => (status, Vec::new()),
        };
        let wbxml = !bytes.is_empty();
        let mut response = Response::new(
            Full::new(Bytes::from(bytes))
                .map_err(|never| match never {})
                .boxed(),
        );
        *response.status_mut() = status;
        let headers = response.headers_mut();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if wbxml {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
        } else if status == StatusCode::METHOD_NOT_ALLOWED {
            headers.insert(ALLOW, HeaderValue::from_static("POST"));
        } else if status == StatusCode::UNAUTHORIZED {
            headers.insert(
                WWW_AUTHENTICATE,
                HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
            );
        }
        response
    }
}

fn header<'a, B>(request: &'a Request<B>, name: &str) -> Option<&'a str> {
    let mut values = request.headers().get_all(name).iter();
    let value = values.next()?;
    // The WBXML media type is the longest admitted header value.
    if value.len() > MEDIA_TYPE.len() || values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

fn command<B>(request: &Request<B>) -> Result<String> {
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if request.headers().contains_key(CONTENT_ENCODING) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if !matches!(
        header(request, "ms-asprotocolversion"),
        Some("14.0" | "14.1" | "16.0" | "16.1")
    ) {
        return Err(BAD);
    }
    if !header(request, "content-type").is_some_and(|v| v.eq_ignore_ascii_case(MEDIA_TYPE)) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let raw = request.uri().query().ok_or(BAD)?;
    if raw.len() > MAX_QUERY_BYTES {
        return Err(StatusCode::URI_TOO_LONG);
    }
    let (pairs, malformed) = query::parse_query(Some(raw));
    let mut commands = pairs
        .into_iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Cmd"));
    let (name, value) = commands.next().ok_or(BAD)?;
    if malformed || name != "Cmd" || commands.next().is_some() {
        return Err(BAD);
    }
    Ok(value)
}

async fn read(
    request: &mut Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
    limit: usize,
) -> Result<Vec<u8>> {
    input::read_body(request, limit).await.map_err(|code| {
        if code == 413 {
            StatusCode::PAYLOAD_TOO_LARGE
        } else {
            BAD
        }
    })
}

async fn process<'a>(
    mut request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
    session: Session<'_, '_>,
    execute: impl FnOnce(Command<'_>) -> Option<Reply<'a>>,
) -> Result<Vec<u8>> {
    let cmd = command(&request)?;
    // Zero can never be issued. It lets verify check for telemetry-triggered
    // wipes even without a usable key. Provision negotiates via its body.
    let provisioning = cmd == "Provision";
    let key = if provisioning {
        PolicyKey(0)
    } else {
        header(&request, "x-ms-policykey")
            .and_then(|s| provision::parse_policy_key(s).ok())
            .unwrap_or(PolicyKey(0))
    };
    let device = session.provisioner;
    let evidence = &session.evidence;
    let pending = match device.verify(key, evidence) {
        Ok(()) => false,
        Err(provision::Error::WipePending) => true,
        Err(provision::Error::InvalidPolicyKey) if provisioning => false,
        Err(_) => return Err(DENIED),
    };
    if pending || provisioning {
        // Only an unambiguous successful Provision ACK may consume a wipe.
        // Other commands never need to buffer their bodies while blocked.
        let action = if provisioning {
            read(&mut request, provision::MAX_PROVISION_BYTES)
                .await
                .and_then(|bytes| provision::Request::decode(&bytes).map_err(|_| BAD))
        } else {
            Ok(provision::Request::RequestPolicy)
        };
        let action = match action {
            Err(_) if pending => provision::Request::RequestPolicy,
            other => other?,
        };
        return device
            .handle(action, evidence)
            .map_err(|error| match error {
                provision::Error::UnexpectedWipeAck => BAD,
                provision::Error::InvalidPolicy(_) | provision::Error::KeyExhausted => UNAVAILABLE,
                _ => DENIED,
            })?
            .encode()
            .map_err(|_| UNAVAILABLE);
    }

    match cmd.as_str() {
        "Search" => {
            let bytes = read(&mut request, search::MAX_REQUEST_BYTES).await?;
            let search =
                search::decode(&bytes, session.gal_scope).map_err(|error| match error {
                    search::Error::InvalidScope => DENIED,
                    _ => BAD,
                })?;
            let &search::Query::Gal { scope, text } = search.query() else {
                return Err(DENIED);
            };
            let Some(Reply::Gal(entries)) = execute(Command::Gal { scope, text }) else {
                return Err(UNAVAILABLE);
            };
            if entries.len() > MAX_GAL_MATCHES {
                return Err(UNAVAILABLE);
            }
            search
                .encode_response(search::Matches::Gal(entries))
                .map_err(|_| UNAVAILABLE)
        }
        "MeetingResponse" => {
            let proposals = header(&request, "ms-asprotocolversion") == Some("16.1");
            let bytes = read(&mut request, MAX_COMMAND_BYTES).await?;
            meeting_response(&bytes, proposals, session.folders, execute)
        }
        "SendMail" => {
            let bytes = read(&mut request, wbxml::MAX_BODY_BYTES).await?;
            send_mail(&bytes, execute)
        }
        "FolderSync" | "FolderCreate" | "FolderUpdate" | "FolderDelete" => {
            let bytes = read(&mut request, MAX_COMMAND_BYTES).await?;
            let req = folder::Request::decode(&bytes).map_err(|_| BAD)?;
            let expected = match req.command {
                folder::Command::FolderSync => "FolderSync",
                folder::Command::FolderCreate { .. } => "FolderCreate",
                folder::Command::FolderUpdate { .. } => "FolderUpdate",
                folder::Command::FolderDelete { .. } => "FolderDelete",
            };
            if cmd != expected {
                return Err(BAD);
            }
            // Checks the cursor and authoritative types 2..=11 | 18 | 19,
            // including protected descendants of a deleted user folder.
            let validated = match req.validate(session.folder_key, session.folders) {
                Ok(validated) => validated,
                Err(error) => return req.encode_error(error).map_err(|_| UNAVAILABLE),
            };
            let Some(Reply::Folder { next, result }) = execute(Command::Folder(req)) else {
                return Err(UNAVAILABLE);
            };
            validated
                .encode_success(next, result)
                .map_err(|_| UNAVAILABLE)
        }
        _ => Err(BAD),
    }
}

// MS-ASWBXML MeetingResponse (page 8) and ComposeMail (page 21).
const MEETING: u8 = 8;
const MEETING_RESPONSE: u8 = 0x07;
const REQUEST: u8 = 0x09;
const COLLECTION_ID: u8 = 0x06;
const REQUEST_ID: u8 = 0x08;
const USER_RESPONSE: u8 = 0x0c;
const PROPOSED_START: u8 = 0x10;
const PROPOSED_END: u8 = 0x11;
const RESULT: u8 = 0x0a;
const STATUS: u8 = 0x0b;
const CALENDAR_ID: u8 = 0x05;
const COMPOSE: u8 = 21;
const SEND_MAIL: u8 = 0x05;
const SAVE_IN_SENT: u8 = 0x08;
const MIME: u8 = 0x10;
const CLIENT_ID: u8 = 0x11;

/// Reject unknown fields, mixed content, duplicate tags and page changes.
fn fields<'a, const N: usize>(
    parent: &'a Element<'a>,
    tags: [u8; N],
) -> Result<[Option<&'a Element<'a>>; N]> {
    let mut found = [None; N];
    for node in &parent.children {
        let Node::Element(e) = node else {
            return Err(BAD);
        };
        let (_, slot) = tags
            .iter()
            .zip(&mut found)
            .find(|(tag, _)| e.page == parent.page && **tag == e.tag)
            .ok_or(BAD)?;
        if slot.replace(e).is_some() {
            return Err(BAD);
        }
    }
    Ok(found)
}

fn text<'a>(doc: &Document<'a>, field: &Element<'a>) -> Result<&'a str> {
    match field.children.as_slice() {
        [Node::Text(s)] => Ok(s),
        [Node::TableString(offset)] => doc.table_string(*offset).map_err(|_| BAD),
        _ => Err(BAD),
    }
}

fn meeting_response<'a>(
    bytes: &[u8],
    proposals: bool,
    folders: &[folder::Folder<'_>],
    execute: impl FnOnce(Command<'_>) -> Option<Reply<'a>>,
) -> Result<Vec<u8>> {
    let doc = wbxml::decode(bytes).map_err(|_| BAD)?;
    if (doc.root.page, doc.root.tag) != (MEETING, MEETING_RESPONSE) {
        return Err(BAD);
    }
    // Single Request profile. Never run a prefix of a multi-request batch.
    let [request] = fields(&doc.root, [REQUEST])?;
    let [collection, id, response, start, end] = fields(
        request.ok_or(BAD)?,
        [
            COLLECTION_ID,
            REQUEST_ID,
            USER_RESPONSE,
            PROPOSED_START,
            PROPOSED_END,
        ],
    )?;
    let time = |field: &Element<'_>| {
        let value = text(&doc, field)?;
        if !proposals || !matches!(value.len(), 20 | 24) || !value.ends_with('Z') {
            return Err(BAD);
        }
        input::time::parse_time(value)
            .map(|t| t.as_millisecond())
            .map_err(|_| BAD)
    };
    let response = text(&doc, response.ok_or(BAD)?)?;
    if response.len() != 1 {
        return Err(BAD);
    }
    let req = meeting::MeetingResponse {
        collection_id: text(&doc, collection.ok_or(BAD)?)?,
        request_id: text(&doc, id.ok_or(BAD)?)?,
        user_response: response.parse().map_err(|_| BAD)?,
        proposed_start_ms: start.map(time).transpose()?,
        proposed_end_ms: end.map(time).transpose()?,
    };
    let answer = req.validate().map_err(|_| BAD)?;
    if folders.len() > folder::MAX_FOLDERS
        || !folders.iter().any(|f| f.server_id == req.collection_id)
    {
        return Err(DENIED);
    }
    let Some(Reply::MeetingResponse { calendar_id }) = execute(Command::MeetingResponse(req))
    else {
        return Err(UNAVAILABLE);
    };
    let field = |tag, value| {
        Node::Element(Element {
            page: MEETING,
            tag,
            children: vec![Node::Text(value)],
        })
    };
    let mut result = vec![field(REQUEST_ID, req.request_id), field(STATUS, "1")];
    match (answer, calendar_id) {
        (meeting::UserResponse::Decline, None) => {}
        (meeting::UserResponse::Accept | meeting::UserResponse::Tentative, Some(id))
            if !id.is_empty()
                && id.len() <= meeting::MAX_ID_BYTES
                && id != "0"
                && !id.contains(|c: char| c.is_whitespace() || c.is_control()) =>
        {
            result.push(field(CALENDAR_ID, id));
        }
        _ => return Err(UNAVAILABLE),
    }
    wbxml::encode(&Document {
        string_table: "",
        root: Element {
            page: MEETING,
            tag: MEETING_RESPONSE,
            children: vec![Node::Element(Element {
                page: MEETING,
                tag: RESULT,
                children: result,
            })],
        },
    })
    .map_err(|_| UNAVAILABLE)
}

fn send_mail<'a>(
    bytes: &[u8],
    execute: impl FnOnce(Command<'_>) -> Option<Reply<'a>>,
) -> Result<Vec<u8>> {
    let doc = wbxml::decode(bytes).map_err(|_| BAD)?;
    if (doc.root.page, doc.root.tag) != (COMPOSE, SEND_MAIL) {
        return Err(BAD);
    }
    let [client_id, save, mime] = fields(&doc.root, [CLIENT_ID, SAVE_IN_SENT, MIME])?;
    if save.is_some_and(|e| !e.children.is_empty()) {
        return Err(BAD);
    }
    let [Node::Opaque(mime)] = mime.ok_or(BAD)?.children.as_slice() else {
        return Err(BAD);
    };
    let mail = meeting::MailEnvelope {
        command: meeting::MailCommand::SendMail,
        client_id: text(&doc, client_id.ok_or(BAD)?)?,
        save_in_sent_items: save.is_some(),
        replace_mime: false,
        source: None,
        mime,
    };
    let client_id = mail.validate().map_err(|_| BAD)?;
    crate::eas_smart_reply_adapter::send_mail_parts(mail.mime)?;
    match execute(Command::SendMail {
        client_id,
        save_in_sent_items: mail.save_in_sent_items,
        mime,
    }) {
        // MS-ASCMD SendMail success has an empty HTTP 200 body.
        Some(Reply::Sent) => Ok(Vec::new()),
        _ => Err(UNAVAILABLE),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_http_wire::eas_policy::{
        DevicePolicy, PinEvidence, ProvisionDoc, Software, Version, VersionRule,
    };

    const ON: EasCommandAdapter = EasCommandAdapter { enabled: true };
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
            age_days: 10,
        }),
        failed_attempts: Some(0),
        encrypted: Some(true),
        inactivity_lock_seconds: Some(60),
        os: SOFTWARE,
        app: SOFTWARE,
    };
    const INBOX: folder::Folder<'static> = folder::Folder {
        server_id: "in",
        parent_id: "0",
        display_name: "Mail",
        folder_type: 2,
    };
    const SCOPE: search::GalScope = search::GalScope {
        tenant_id: 7,
        abp_id: 4,
    };
    const ACK: provision::Request =
        provision::Request::AckPolicy(PolicyKey(1), provision::PolicyStatus::Applied);
    const GAL: &[u8] = b"\x03\x01\x6a\0\0\x0f\x45\x47\x48\x03GAL\0\x01\x49\x03Ada\0\x01\x4a\x4b\x030-0\0\x01\x01\x01\x01";
    const MEET: &[u8] =
        b"\x03\x01\x6a\0\0\x08\x47\x49\x4c\x031\0\x01\x46\x03in\0\x01\x48\x03invite\0\x01\x01\x01";

    fn active() -> provision::Provisioner<'static> {
        let mut device = provision::Provisioner::new(POLICY).unwrap();
        device
            .handle(provision::Request::RequestPolicy, &EVIDENCE)
            .unwrap();
        device.handle(ACK, &EVIDENCE).unwrap();
        device
    }

    fn session<'a>(device: &'a mut provision::Provisioner<'static>) -> Session<'a, 'static> {
        Session {
            provisioner: device,
            evidence: EVIDENCE,
            folder_key: SyncKey(7),
            folders: &[INBOX],
            gal_scope: Some(SCOPE),
        }
    }

    fn post(cmd: &str, bytes: impl Into<Bytes>) -> Request<Full<Bytes>> {
        Request::post(format!("/Microsoft-Server-ActiveSync?Cmd={cmd}"))
            .header("MS-ASProtocolVersion", "16.1")
            .header(CONTENT_TYPE, MEDIA_TYPE)
            .header("X-MS-PolicyKey", "2")
            .body(Full::new(bytes.into()))
            .unwrap()
    }

    fn unexpected(_: Command<'_>) -> Option<Reply<'static>> {
        panic!("unexpected mailbox dispatch")
    }

    async fn body(reply: Response<Body>, status: u16) -> Bytes {
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
        let (parts, body) = reply.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        if !bytes.is_empty() {
            assert_eq!(status, 200);
            assert_eq!(parts.headers[CONTENT_TYPE], MEDIA_TYPE);
        }
        bytes
    }

    #[tokio::test]
    async fn disabled_before_authentication_and_no_query_identity() {
        let request = || post("Search&User=alice&DeviceId=1", GAL);
        let off = EasCommandAdapter::default();
        body(off.handle(request(), None, unexpected).await, 404).await;
        let reply = ON.handle(request(), None, unexpected).await;
        assert!(reply.headers().contains_key(WWW_AUTHENTICATE));
        body(reply, 401).await;
    }

    #[tokio::test]
    async fn rejects_any_content_encoding_before_device_verification() {
        let mut device = active();
        let before = device.state();
        for value in ["gzip", "identity", ""] {
            let mut request = post("Search", GAL);
            request
                .headers_mut()
                .insert(CONTENT_ENCODING, HeaderValue::from_static(value));
            let mut context = session(&mut device);
            context.evidence.failed_attempts = Some(POLICY.provision.max_failed_attempts);
            let reply = ON.handle(request, Some(context), unexpected).await;
            assert!(body(reply, 415).await.is_empty());
            assert_eq!(device.state(), before);
        }
    }

    #[tokio::test]
    async fn provision_exchanges_temporary_and_final_keys() {
        let mut device = provision::Provisioner::new(POLICY).unwrap();
        for (action, expected) in [
            (
                provision::Request::RequestPolicy,
                provision::Response::PolicyOffer(PolicyKey(1), POLICY.provision),
            ),
            (ACK, provision::Response::Provisioned(PolicyKey(2))),
        ] {
            let mut request = post("Provision", action.encode().unwrap());
            request.headers_mut().remove("x-ms-policykey");
            let reply = ON
                .handle(request, Some(session(&mut device)), unexpected)
                .await;
            assert_eq!(
                provision::Response::decode(&body(reply, 200).await),
                Ok(expected)
            );
        }
        assert_eq!(device.state(), provision::State::Active);
    }

    #[tokio::test]
    async fn wipe_preempts_missing_key_and_bad_body_until_explicit_ack() {
        let mut device = active();
        let mut context = session(&mut device);
        context.evidence.failed_attempts = Some(POLICY.provision.max_failed_attempts);
        let mut request = post("SendMail", "malformed");
        request.headers_mut().remove("x-ms-policykey");
        let reply = ON.handle(request, Some(context), unexpected).await;
        assert_eq!(
            provision::Response::decode(&body(reply, 200).await),
            Ok(provision::Response::RemoteWipe)
        );
        for (success, expected) in [
            (false, provision::Response::RemoteWipe),
            (true, provision::Response::WipeAcked),
        ] {
            let ack = provision::Request::AckRemoteWipe { success }
                .encode()
                .unwrap();
            let reply = ON
                .handle(
                    post("Provision", ack),
                    Some(session(&mut device)),
                    unexpected,
                )
                .await;
            assert_eq!(
                provision::Response::decode(&body(reply, 200).await),
                Ok(expected)
            );
        }
        assert_eq!(device.state(), provision::State::WipeAcked);
        body(
            ON.handle(post("Search", GAL), Some(session(&mut device)), unexpected)
                .await,
            403,
        )
        .await;
    }

    #[tokio::test]
    async fn queued_wipe_cannot_be_skipped_by_an_early_or_mixed_ack() {
        let mut device = active();
        device.request_wipe();
        let ack = provision::Request::AckRemoteWipe { success: true }
            .encode()
            .unwrap();
        let mut mixed = wbxml::decode(&ack).unwrap();
        mixed.root.children.push(Node::Element(Element {
            page: 14,
            tag: 6,
            children: vec![],
        }));
        for bytes in [ack.clone(), wbxml::encode(&mixed).unwrap()] {
            let reply = ON
                .handle(
                    post("Provision", bytes),
                    Some(session(&mut device)),
                    unexpected,
                )
                .await;
            assert_eq!(
                provision::Response::decode(&body(reply, 200).await),
                Ok(provision::Response::RemoteWipe)
            );
            assert_eq!(device.state(), provision::State::WipePending);
        }
    }

    #[tokio::test]
    async fn policy_fence_precedes_body_and_preserves_denial() {
        let mut device = active();
        for keys in [
            &[][..],
            &["1"],
            &["3"],
            &["02"],
            &["0"],
            &["2,2"],
            &["2", "2"],
        ] {
            let mut request = post("FolderDelete", "invalid");
            request.headers_mut().remove("x-ms-policykey");
            for key in keys {
                request
                    .headers_mut()
                    .append("x-ms-policykey", key.parse().unwrap());
            }
            let reply = ON
                .handle(request, Some(session(&mut device)), unexpected)
                .await;
            body(reply, 403).await;
        }
        let mut context = session(&mut device);
        context.evidence.encrypted = None;
        body(
            ON.handle(post("Search", GAL), Some(context), unexpected)
                .await,
            403,
        )
        .await;
        assert_eq!(device.state(), provision::State::Denied);
    }

    #[tokio::test]
    async fn system_folder_delete_returns_status_three_without_dispatch() {
        let mut device = active();
        let delete = folder::Request {
            sync_key: SyncKey(7),
            command: folder::Command::FolderDelete { server_id: "in" },
        };
        for folder_type in (2..=11).chain([18, 19]) {
            let folders = [folder::Folder {
                folder_type,
                ..INBOX
            }];
            let mut context = session(&mut device);
            context.folders = &folders;
            let reply = ON
                .handle(
                    post("FolderDelete", delete.encode().unwrap()),
                    Some(context),
                    unexpected,
                )
                .await;
            assert_eq!(
                &body(reply, 200).await[..],
                b"\x03\x01\x6a\0\0\x07\x54\x4c\x033\0\x01\x01"
            );
        }
    }

    #[tokio::test]
    async fn folder_sync_binds_query_and_snapshot_to_staged_result() {
        let mut device = active();
        let sync = folder::Request {
            sync_key: SyncKey(7),
            command: folder::Command::FolderSync,
        };
        let mut context = session(&mut device);
        context.folder_key = SyncKey(8);
        let stale = ON
            .handle(
                post("FolderSync", sync.encode().unwrap()),
                Some(context),
                unexpected,
            )
            .await;
        assert_eq!(
            body(stale, 200).await,
            sync.encode_error(folder::Error::InvalidSyncKey).unwrap()
        );
        let wrong = ON
            .handle(
                post("FolderUpdate", sync.encode().unwrap()),
                Some(session(&mut device)),
                unexpected,
            )
            .await;
        body(wrong, 400).await;
        let result = folder::Success::Changes(&[folder::Change::Update("in")]);
        let reply = ON
            .handle(
                post("FolderSync", sync.encode().unwrap()),
                Some(session(&mut device)),
                |command| {
                    assert!(matches!(command, Command::Folder(req) if req == sync));
                    Some(Reply::Folder {
                        next: SyncKey(9),
                        result,
                    })
                },
            )
            .await;
        let expected = sync
            .validate(SyncKey(7), &[INBOX])
            .unwrap()
            .encode_success(SyncKey(9), result)
            .unwrap();
        assert_eq!(body(reply, 200).await, expected);
    }

    #[tokio::test]
    async fn directory_filters_before_paging_and_counting() {
        let mut device = active();
        let mut context = session(&mut device);
        context.gal_scope = None;
        body(
            ON.handle(post("Search&abp_id=4", GAL), Some(context), unexpected)
                .await,
            403,
        )
        .await;
        let ada = search::GalEntry {
            tenant_id: 7,
            abp_id: 4,
            hidden: false,
            display_name: "Ada",
            email_address: "ada@example.org",
        };
        let other = search::GalEntry {
            display_name: "Hidden",
            ..ada
        };
        let rows = [
            search::GalEntry {
                tenant_id: 9,
                ..other
            },
            search::GalEntry { abp_id: 9, ..other },
            search::GalEntry {
                hidden: true,
                ..other
            },
            ada,
        ];
        let reply = ON
            .handle(
                post("Search&abp_id=9", GAL),
                Some(session(&mut device)),
                |command| {
                    assert!(matches!(
                        command,
                        Command::Gal {
                            scope: SCOPE,
                            text: "Ada"
                        }
                    ));
                    Some(Reply::Gal(&rows))
                },
            )
            .await;
        let expected = search::decode(GAL, Some(SCOPE))
            .unwrap()
            .encode_response(search::Matches::Gal(&[ada]))
            .unwrap();
        assert_eq!(body(reply, 200).await, expected);
    }

    #[tokio::test]
    async fn missing_or_mismatched_mailbox_result_fails_closed() {
        let mut device = active();
        for result in [None, Some(Reply::Sent)] {
            let reply = ON
                .handle(post("Search", GAL), Some(session(&mut device)), |_| result)
                .await;
            body(reply, 503).await;
        }
    }

    #[tokio::test]
    async fn meeting_checks_grant_and_returns_result_for_valid_request() {
        let mut device = active();
        let mut context = session(&mut device);
        context.folders = &[];
        body(
            ON.handle(post("MeetingResponse", MEET), Some(context), unexpected)
                .await,
            403,
        )
        .await;
        let reply = ON
            .handle(
                post("MeetingResponse", MEET),
                Some(session(&mut device)),
                |command| {
                    let Command::MeetingResponse(req) = command else {
                        panic!("wrong command")
                    };
                    assert_eq!(req.request_id, "invite");
                    assert_eq!(req.user_response, 1);
                    Some(Reply::MeetingResponse {
                        calendar_id: Some("event"),
                    })
                },
            )
            .await;
        let expected = b"\x03\x01\x6a\0\0\x08\x47\x4a\x48\x03invite\0\x01\
                         \x4b\x031\0\x01\x45\x03event\0\x01\x01\x01";
        assert_eq!(&body(reply, 200).await[..], expected);
    }

    fn mail(client: &str, mime: &[u8]) -> Vec<u8> {
        let field = |tag, children| {
            Node::Element(Element {
                page: 21,
                tag,
                children,
            })
        };
        wbxml::encode(&Document {
            string_table: "",
            root: Element {
                page: 21,
                tag: 5,
                children: vec![
                    field(0x11, vec![Node::Text(client)]),
                    field(8, vec![]),
                    field(0x10, vec![Node::Opaque(mime)]),
                ],
            },
        })
        .unwrap()
    }

    #[tokio::test]
    async fn send_mail_preserves_receipt_and_opaque_bytes() {
        let mut device = active();
        let message = b"Subject: Hello\r\n\r\n\0\xff";
        let reply = ON
            .handle(
                post("SendMail", mail("Ab9", message)),
                Some(session(&mut device)),
                |command| {
                    let Command::SendMail {
                        client_id,
                        save_in_sent_items,
                        mime,
                    } = command
                    else {
                        panic!("wrong command")
                    };
                    assert_eq!(client_id.as_str(), "Ab9");
                    assert!(save_in_sent_items);
                    assert_eq!(mime, message);
                    Some(Reply::Sent)
                },
            )
            .await;
        assert!(body(reply, 200).await.is_empty());
    }

    #[tokio::test]
    async fn malformed_and_oversize_requests_never_dispatch() {
        let mut device = active();
        let mut invalid = wbxml::decode(MEET).unwrap();
        let Node::Element(request) = &mut invalid.root.children[0] else {
            panic!("bad fixture")
        };
        request.children.push(Node::Element(Element {
            page: 8,
            tag: 0x10,
            children: vec![Node::Text("2026-12-01T12:00:00Z")],
        }));
        for (cmd, bytes, status) in [
            ("MeetingResponse", wbxml::encode(&invalid).unwrap(), 400),
            ("MeetingResponse", vec![0; MAX_COMMAND_BYTES + 1], 413),
            ("Search", vec![0; search::MAX_REQUEST_BYTES + 1], 413),
            ("Search&cmd=Search", GAL.to_vec(), 400),
            ("SendMail", mail("bad id", b"Subject: Mail\r\n\r\n"), 400),
            ("SendMail", mail("id", b"Subject: Mail\n\n"), 400),
            ("SendMail", mail("id", b"Subject: a\tb\r\n\r\n"), 400),
            ("SendMail", mail("id", b"Content-Type: a/b/c\r\n\r\n"), 400),
            ("SendMail", MEET.to_vec(), 400),
        ] {
            let reply = ON
                .handle(post(cmd, bytes), Some(session(&mut device)), unexpected)
                .await;
            body(reply, status).await;
        }
    }
}
