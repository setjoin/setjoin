//! Unmounted ActiveSync ComposeMail, Ping and mailbox Search for one verified
//! partnership. Supply request-local extensions from the live host grant.
//! Persist denials and wipe transitions even on error. Revocation must be
//! able to signal a waiting Ping independently of the partnership lock.
#![forbid(unsafe_code)]

use std::{borrow::Cow, collections::HashMap, sync::Arc, time::Duration};

use bytes::Bytes;
use futures_util::{stream::FuturesUnordered, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::header::{
    HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, WWW_AUTHENTICATE,
};
use hyper::{Method, Request, Response, StatusCode};
use setjoin_authz::principals::{MailboxPrincipal, SendAsCapability, SubmitCapability};
use setjoin_contracts::ids::Generation;
use setjoin_http_wire::{
    eas_meeting_response::{
        validate_header, ClientId, MailCommand, MailEnvelope, Source, MAX_HEADER_BYTES,
        MAX_ID_BYTES, MAX_MIME_BYTES,
    },
    eas_policy::DeviceState,
    eas_provision::{self as provision, PolicyKey, Provisioner},
    eas_search::{self as search, MailboxEntry, MailboxQuery, MailboxScope},
    eas_smart_reply_mime::{
        self as smart, AuthenticatedMailbox, ComposedMail, Owner, SourceMessage,
    },
    eas_sync::{MAX_HEARTBEAT_SECONDS, MIN_HEARTBEAT_SECONDS},
    eas_wbxml_vectors::{request_version, ProtocolVersion},
    input, query,
    response::Body,
    wbxml::{self, Document, Element, Node},
};
use tokio::sync::watch;

const MEDIA_TYPE: &str = "application/vnd.ms-sync.wbxml";
const MAX_QUERY_BYTES: usize = 4096;
const MAX_SMART_MIME_BYTES: usize = MAX_HEADER_BYTES + smart::MAX_BODY_BYTES;
// Allow the string table plus inline ClientId, FolderId, ItemId and framing.
const MAX_SMART_REQUEST_BYTES: usize = MAX_SMART_MIME_BYTES + wbxml::MAX_STRING_TABLE_BYTES + 1024;
const MAX_PING_FOLDERS: usize = 100;
const MAX_PING_BYTES: usize = 32 * 1024;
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

/// Insert into request extensions only for the verified sender of the target
/// mailbox. Mint anew per request. Recheck both grants in the send transaction.
#[derive(Clone)]
pub struct SendGrant {
    owner: Owner,
    sender: String,
}

impl SendGrant {
    /// V025 separates mailbox mutation from submission and sender identity.
    /// ComposeMail always sends as the mailbox, never on behalf of it.
    pub fn authorize(
        mailbox: AuthenticatedMailbox<'_>,
        principal: &MailboxPrincipal,
    ) -> Option<Self> {
        let owner = mailbox.owner;
        if principal.generation() == Generation(0) || owner.tenant_id <= 0 {
            return None;
        }
        let submit: SubmitCapability = principal.require_submit().ok()?;
        let send_as: SendAsCapability = principal.require_send_as().ok()?;
        if !submit.can_send_as()
            || submit.actor().get() != owner.user_id
            || submit.mailbox().get() != owner.mailbox_id
            || send_as.actor() != submit.actor()
            || send_as.mailbox() != submit.mailbox()
        {
            return None;
        }
        Some(Self {
            owner,
            sender: mailbox.sender.to_owned(),
        })
    }

    #[cfg(test)]
    pub(super) fn for_test(owner: Owner, sender: &str) -> Self {
        Self {
            owner,
            sender: sender.to_owned(),
        }
    }
}

/// Request extension. Supply only authorized folders, with receivers based
/// on the device's last observed state. Set revoked to true or close it on
/// any loss of session, device or mailbox access. Never reset it on renewal.
#[derive(Clone)]
pub struct PingSubscription {
    pub owner: Owner,
    pub revoked: watch::Receiver<bool>,
    pub folders: HashMap<String, watch::Receiver<()>>,
}

/// Insert `Arc<dyn MailboxSearch>` into request extensions. Bind the verified
/// tenant and mailbox in every lookup, restrict to live collections and bind
/// all leaves as literal values. Return complete ordered matches, or None
/// on failure or overflow. Stop fetching at the supplied overflow probe.
pub trait MailboxSearch: Send + Sync {
    fn allows(&self, owner: Owner, collection: &str) -> bool;
    fn lookup(
        &self,
        owner: Owner,
        query: &MailboxQuery<'_>,
        limit: usize,
    ) -> Option<Vec<MailboxEntry<'_>>>;
}

#[derive(Clone, Copy)]
enum Command {
    Mail(MailCommand),
    Ping,
    Search,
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
        let has_document = !bytes.is_empty();
        let mut response = Response::new(
            Full::new(Bytes::from(bytes))
                .map_err(|never| match never {})
                .boxed(),
        );
        *response.status_mut() = status;
        let headers = response.headers_mut();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if has_document {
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

fn command<B>(request: &Request<B>, minimum: ProtocolVersion) -> Result<Command> {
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
        "SendMail" => Ok(Command::Mail(MailCommand::SendMail)),
        "SmartReply" => Ok(Command::Mail(MailCommand::SmartReply)),
        "SmartForward" => Ok(Command::Mail(MailCommand::SmartForward)),
        "Ping" => Ok(Command::Ping),
        "Search" => Ok(Command::Search),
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
    let key = match header(&request, "x-ms-policykey")
        .and_then(|s| provision::parse_policy_key(s).ok())
    {
        Some(key) => key,
        None => PolicyKey(0),
    };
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
    let command = match command {
        Command::Ping => {
            let mut subscription = request
                .extensions_mut()
                .remove::<PingSubscription>()
                .ok_or(DENIED)?;
            if subscription.owner != owner || *subscription.revoked.borrow_and_update() {
                return Err(DENIED);
            }
            let folders = subscription.folders;
            let reply = tokio::select! {
                biased;
                _ = wait_revoked(&mut subscription.revoked) => return Err(DENIED),
                result = async {
                    let bytes = read(&mut request, MAX_PING_BYTES).await?;
                    ping(&bytes, folders).await
                } => result,
            };
            // Fence revocation or closure during encoding, including retry replies.
            if *subscription.revoked.borrow_and_update()
                || subscription.revoked.has_changed().is_err()
            {
                return Err(DENIED);
            }
            return reply;
        }
        Command::Search => {
            let store = request
                .extensions_mut()
                .remove::<Arc<dyn MailboxSearch>>()
                .ok_or(DENIED)?;
            let bytes = read(&mut request, search::MAX_REQUEST_BYTES).await?;
            return mailbox_search(&bytes, owner, store.as_ref());
        }
        Command::Mail(command) => command,
    };
    let grant = request.extensions().get::<SendGrant>().ok_or(DENIED)?;
    if grant.owner != owner || grant.sender != session.mailbox.sender {
        return Err(DENIED);
    }
    let cap = match command {
        MailCommand::SendMail => wbxml::MAX_BODY_BYTES,
        _ => MAX_SMART_REQUEST_BYTES,
    };
    let bytes = read(&mut request, cap).await?;
    let mut envelope = decode(&bytes, command)?;
    // The wire validator expects single-line fields. Validate folds before
    // unfolding, then apply all envelope checks to the message we compose.
    let unfolded;
    if command == MailCommand::SendMail {
        let (headers, body) = send_mail_parts(envelope.mime)?;
        if let Cow::Owned(headers) = headers {
            unfolded = [headers.as_bytes(), b"\r\n\r\n", body].concat();
            envelope.mime = &unfolded;
        }
    }
    // Bound and validate both source IDs before handing them to the host.
    let client_id = envelope.validate().map_err(|_| BAD)?;
    let mail = match command {
        MailCommand::SendMail => send_mail(session.mailbox.sender, client_id, envelope)?,
        MailCommand::SmartReply | MailCommand::SmartForward => smart::compose(
            device,
            &session.evidence,
            key,
            session.mailbox,
            load(owner, envelope.source.ok_or(BAD)?),
            envelope,
        )
        .map_err(|error| match error {
            smart::Error::Provision(_)
            | smart::Error::SourceDenied
            | smart::Error::InvalidSender => DENIED,
            smart::Error::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            _ => BAD,
        })?,
    };
    if !submit(owner, mail) {
        return Err(UNAVAILABLE);
    }
    // MS-ASCMD success has an empty HTTP 200 body.
    Ok(Vec::new())
}

async fn read(
    request: &mut Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
    cap: usize,
) -> Result<Vec<u8>> {
    input::read_body(request, cap)
        .await
        .map_err(|code| match code {
            413 => StatusCode::PAYLOAD_TOO_LARGE,
            _ => BAD,
        })
}

// MS-ASWBXML Ping, code page 13.
const PING: u8 = 13;
const HEARTBEAT: u8 = 8;
const FOLDERS: u8 = 9;
const FOLDER: u8 = 10;

fn ping_field(tag: u8, value: &str) -> Node<'_> {
    Node::Element(Element {
        page: PING,
        tag,
        children: vec![Node::Text(value)],
    })
}

fn ping_response(status: &str, detail: Option<Node<'_>>) -> Result<Vec<u8>> {
    let mut children = vec![ping_field(7, status)];
    children.extend(detail);
    wbxml::encode(&Document {
        string_table: "",
        root: Element {
            page: PING,
            tag: 5,
            children,
        },
    })
    .map_err(|_| UNAVAILABLE)
}

fn valid_id(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len())
        && id != "0"
        && !id.contains(|c: char| c.is_control() || c.is_whitespace())
}

async fn wait_revoked(rx: &mut watch::Receiver<bool>) {
    while rx.changed().await.is_ok() && !*rx.borrow_and_update() {}
}

async fn ping(bytes: &[u8], mut watches: HashMap<String, watch::Receiver<()>>) -> Result<Vec<u8>> {
    let doc = wbxml::decode(bytes).map_err(|_| BAD)?;
    if (doc.root.page, doc.root.tag) != (PING, 5) {
        return Err(BAD);
    }
    let [interval, folders] = fields(&doc.root, [HEARTBEAT, FOLDERS])?;
    let interval = text(&doc, interval)?;
    if interval.len() > 10
        || !interval.bytes().all(|b| b.is_ascii_digit())
        || (interval.len() > 1 && interval.starts_with('0'))
    {
        return Err(BAD);
    }
    let seconds = interval.parse::<u32>().map_err(|_| BAD)?;
    let retry = seconds.clamp(MIN_HEARTBEAT_SECONDS, MAX_HEARTBEAT_SECONDS);
    if retry != seconds {
        return ping_response("5", Some(ping_field(HEARTBEAT, &retry.to_string())));
    }
    let folders = &folders.ok_or(BAD)?.children;
    if folders.is_empty() {
        return Err(BAD);
    }
    if folders.len() > MAX_PING_FOLDERS {
        return ping_response("6", Some(ping_field(13, &MAX_PING_FOLDERS.to_string())));
    }
    // Charge raw entries before coalescing duplicate folder watches.
    let mut waits = FuturesUnordered::new();
    let mut watched = Vec::new();
    for node in folders {
        let Node::Element(folder) = node else {
            return Err(BAD);
        };
        if (folder.page, folder.tag) != (PING, FOLDER) {
            return Err(BAD);
        }
        let [id, class] = fields(folder, [11, 12])?;
        let id = text(&doc, id)?;
        if !valid_id(id) || text(&doc, class)? != "Email" {
            return Err(BAD);
        }
        if !watched.iter().any(|(other, _)| *other == id) {
            let changes = watches.remove(id).ok_or(DENIED)?;
            let mut waiter = changes.clone();
            waits.push(async move { waiter.changed().await });
            watched.push((id, changes));
        }
    }
    drop(watches);
    tokio::select! {
        biased;
        changed = waits.next() => changed.ok_or(UNAVAILABLE)?.map_err(|_| DENIED)?,
        _ = tokio::time::sleep(Duration::from_secs(u64::from(seconds))) => (),
    }
    // Use the original receiver versions to report every pending change,
    // including simultaneous updates. A closed watch invalidates the result.
    let mut children = Vec::new();
    for (id, changes) in watched {
        if changes.has_changed().map_err(|_| DENIED)? {
            children.push(ping_field(FOLDER, id));
        }
    }
    if children.is_empty() {
        ping_response("1", None)
    } else {
        ping_response(
            "2",
            Some(Node::Element(Element {
                page: PING,
                tag: FOLDERS,
                children,
            })),
        )
    }
}

// Every alternative must narrow the search by literal text. In particular
// an OR with just Class=Email on one branch would match the entire mailbox.
fn check_query(query: &MailboxQuery<'_>, owner: Owner, store: &dyn MailboxSearch) -> Result<bool> {
    match query {
        MailboxQuery::And(children) | MailboxQuery::Or(children) => {
            let union = matches!(query, MailboxQuery::Or(_));
            let mut bounded = union;
            for child in children {
                let has_text = check_query(child, owner, store)?;
                bounded = if union {
                    bounded && has_text
                } else {
                    bounded || has_text
                };
            }
            Ok(bounded)
        }
        MailboxQuery::Email => Ok(false),
        MailboxQuery::CollectionId(id) => {
            if !valid_id(id) || !store.allows(owner, id) {
                return Err(DENIED);
            }
            Ok(false)
        }
        // The store receives literal terms, never a query-language fragment.
        // Reject punctuation-only and invisible terms that reduce to no tokens.
        MailboxQuery::FreeText(term) if term.chars().any(char::is_alphanumeric) => Ok(true),
        MailboxQuery::FreeText(_) => Err(BAD),
    }
}

fn mailbox_search(bytes: &[u8], owner: Owner, store: &dyn MailboxSearch) -> Result<Vec<u8>> {
    let scope = MailboxScope {
        tenant_id: owner.tenant_id,
        mailbox_id: owner.mailbox_id,
    };
    let request = search::decode_scoped(bytes, scope, None).map_err(|error| match error {
        search::Error::InvalidScope => DENIED,
        _ => BAD,
    })?;
    let search::Query::Mailbox { expression, .. } = request.query() else {
        return Err(DENIED);
    };
    if !check_query(expression, owner, store)? {
        return Err(BAD);
    }
    // The wire encoder computes Total before paging. Never truncate a larger
    // result into a misleading total, or scan an unlimited result for a page.
    let limit = search::MAX_WINDOW as usize;
    let rows = store
        .lookup(owner, expression, limit + 1)
        .ok_or(UNAVAILABLE)?;
    if rows.len() > limit {
        return Err(UNAVAILABLE);
    }
    if rows.iter().any(|row| {
        row.scope != scope
            || !valid_id(row.collection_id)
            || !store.allows(owner, row.collection_id)
    }) {
        return Err(DENIED);
    }
    request
        .encode_response(search::Matches::Mailbox(&rows))
        .map_err(|_| UNAVAILABLE)
}

// SendMail uses the same bare SMTP address profile as smart composition.
fn address(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    value.len() <= 254
        && local.len() <= 64
        && !value.contains("=?")
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~`{|}".contains(&b))
        })
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// Match the smart composer's restrictions on client headers.
fn forbidden_header_char(c: char) -> bool {
    matches!(
        c,
        '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{fffe}'
            | '\u{ffff}'
    )
}

fn check_encoded_subject(value: &str) -> Result<()> {
    use setjoin_mime::encoded_word_charset_guard as words;

    // Check placement, charset, and adjacent words together. The shared
    // guard permits tabs and Unicode noncharacters that SendMail excludes.
    words::inspect(value.as_bytes(), words::Policy::default()).map_err(|_| BAD)?;
    for word in value.split([' ', '\t']).filter(|s| s.starts_with("=?")) {
        let decoded = setjoin_mime::decode_word(word.as_bytes()).map_err(|_| BAD)?;
        let text = std::str::from_utf8(&decoded).map_err(|_| BAD)?;
        if text.contains('\t') || text.contains(forbidden_header_char) {
            return Err(BAD);
        }
    }
    Ok(())
}

fn unfold_send_mail_headers<'a>(headers: &'a str, mime: &[u8]) -> Result<Cow<'a, str>> {
    if !headers.contains("\r\n ") && !headers.contains("\r\n\t") {
        if headers.contains('\t') {
            return Err(BAD);
        }
        return Ok(Cow::Borrowed(headers));
    }

    setjoin_mime::header_folding_abuse_guard::validate_headers(mime).map_err(|_| BAD)?;
    let mut fields = String::with_capacity(headers.len());
    for line in headers.split("\r\n") {
        // RFC 5322 unfolding removes only CRLF. HTAB is allowed only
        // in continuation indentation, never inside a field value.
        if line.trim_start_matches([' ', '\t']).contains('\t') {
            return Err(BAD);
        }
        if !fields.is_empty() && !line.starts_with([' ', '\t']) {
            fields.push_str("\r\n");
        }
        fields.push_str(line);
    }
    Ok(Cow::Owned(fields))
}

// Both SendMail adapters check the same logical fields. The command adapter
// submits the original opaque bytes, including any non-UTF-8 body.
pub(super) fn send_mail_parts(mime: &[u8]) -> Result<(Cow<'_, str>, &[u8])> {
    if mime.len() > MAX_MIME_BYTES {
        return Err(BAD);
    }
    let end = mime
        .get(..MAX_HEADER_BYTES)
        .unwrap_or(mime)
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(BAD)?;
    let headers = std::str::from_utf8(&mime[..end]).map_err(|_| BAD)?;
    if headers.contains(forbidden_header_char) {
        return Err(BAD);
    }
    let unfolded = unfold_send_mail_headers(headers, mime)?;
    for line in unfolded.split("\r\n") {
        let (name, value) = line.split_once(':').ok_or(BAD)?;
        // Bound physical lines before parsing media parameters. Folded
        // fields already passed the wire checks before CRLF removal.
        if matches!(unfolded, Cow::Borrowed(_)) {
            validate_header(name, value).map_err(|_| BAD)?;
        }
        if name.contains("=?") {
            return Err(BAD);
        }
        if value.contains("=?") {
            if !name.eq_ignore_ascii_case("subject") {
                return Err(BAD);
            }
            check_encoded_subject(value)?;
        }
        if name.eq_ignore_ascii_case("content-type")
            && setjoin_mime::parse_media_type(value.as_bytes()).is_err()
        {
            return Err(BAD);
        }
    }
    Ok((unfolded, &mime[end + 4..]))
}

// Preserve transfer-encoded parts byte for byte. The submission callback
// takes UTF-8 MIME, so raw binary must use a transfer encoding.
fn send_mail<'a>(
    sender: &'a str,
    client_id: ClientId<'a>,
    envelope: MailEnvelope<'a>,
) -> Result<ComposedMail<'a>> {
    if !address(sender) {
        return Err(DENIED);
    }
    let (headers, body) = std::str::from_utf8(envelope.mime)
        .map_err(|_| BAD)?
        .split_once("\r\n\r\n")
        .ok_or(BAD)?;
    let mut mime = format!("From: {sender}\r\n");
    let mut recipients = Vec::new();
    for line in headers.split("\r\n") {
        let (name, value) = line.split_once(':').ok_or(BAD)?;
        let value = value.trim_matches([' ', '\t']);
        match name.to_ascii_lowercase().as_str() {
            "from" if value == sender => continue,
            "from" | "sender" => return Err(DENIED),
            "to" | "cc" | "bcc" => {
                for recipient in value.split(',').map(|s| s.trim_matches([' ', '\t'])) {
                    if recipients.len() >= smart::MAX_RECIPIENTS || !address(recipient) {
                        return Err(BAD);
                    }
                    recipients.push(recipient);
                }
                if name.eq_ignore_ascii_case("bcc") {
                    continue;
                }
            }
            "subject" | "content-type" => {}
            "mime-version" if value == "1.0" => {}
            "content-transfer-encoding"
                if value.eq_ignore_ascii_case("8bit")
                    || (body.is_ascii()
                        && ["7bit", "base64", "quoted-printable"]
                            .iter()
                            .any(|enc| value.eq_ignore_ascii_case(enc))) => {}
            _ => return Err(BAD),
        }
        mime.push_str(line);
        mime.push_str("\r\n");
    }
    if recipients.is_empty()
        || body
            .split("\r\n")
            .any(|line| line.len() > 998 || line.chars().any(|c| c.is_control() && c != '\t'))
    {
        return Err(BAD);
    }
    mime.push_str("\r\n");
    if mime.len() > MAX_HEADER_BYTES || mime.len().saturating_add(body.len()) > MAX_MIME_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    mime.push_str(body);
    Ok(ComposedMail {
        client_id,
        save_in_sent_items: envelope.save_in_sent_items,
        sender,
        recipients,
        mime,
    })
}

// MS-ASWBXML ComposeMail, code page 21.
const COMPOSE: u8 = 21;
const SEND_MAIL: u8 = 0x05;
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
            .find(|(tag, _)| field.page == parent.page && **tag == field.tag)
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
        (MailCommand::SendMail, COMPOSE, SEND_MAIL)
            | (MailCommand::SmartReply, COMPOSE, SMART_REPLY)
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
    let source = if let Some(source) = source {
        let [folder, item] = fields(source, [FOLDER_ID, ITEM_ID])?;
        Some(Source {
            folder_id: text(&doc, folder)?,
            item_id: text(&doc, item)?,
        })
    } else {
        None
    };
    let [Node::Opaque(mime)] = mime.ok_or(BAD)?.children.as_slice() else {
        return Err(BAD);
    };
    if command != MailCommand::SendMail && mime.len() > MAX_SMART_MIME_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok(MailEnvelope {
        command,
        client_id: text(&doc, client)?,
        save_in_sent_items: save.is_some(),
        replace_mime: replace.is_some(),
        source,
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

    mod search_pages;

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

    fn active() -> Result<Provisioner<'static>> {
        let mut device = Provisioner::new(POLICY).map_err(|_| BAD)?;
        device
            .handle(provision::Request::RequestPolicy, &EVIDENCE)
            .map_err(|_| BAD)?;
        let ack = provision::Request::AckPolicy(PolicyKey(1), provision::PolicyStatus::Applied);
        device.handle(ack, &EVIDENCE).map_err(|_| BAD)?;
        Ok(device)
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
        let mut req = Request::new(Full::new(bytes.into()));
        *req.method_mut() = Method::POST;
        *req.uri_mut() =
            hyper::Uri::from_static("/Microsoft-Server-ActiveSync?Cmd=SmartReply&User=ignored");
        let headers = req.headers_mut();
        headers.insert("ms-asprotocolversion", HeaderValue::from_static("16.1"));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
        headers.insert("x-ms-policykey", HeaderValue::from_static("2"));
        req.extensions_mut()
            .insert(SendGrant::for_test(OWNER, "me@example.org"));
        req
    }

    fn unread() -> Request<Full<Bytes>> {
        // Reading the body would produce 413 instead of the admission error.
        post(Bytes::from_static(&[0; MAX_SMART_REQUEST_BYTES + 1]))
    }

    // Independent page-21 vectors with a string-table ClientId and inline source IDs.
    fn message(root: u8, flags: &[u8], mime: &[u8]) -> Vec<u8> {
        assert!(mime.len() < 128);
        [
            b"\x03\x01\x6a\x06Ab-42\0\0\x15".as_slice(),
            &[root],
            b"\x51\x83\0\x01",
            flags,
            if root == 0x45 {
                &[][..]
            } else {
                b"\x4b\x4c\x03inbox\0\x01\x4d\x033:17\0\x01\x01"
            },
            b"\x50\xc3",
            &[mime.len() as u8],
            mime,
            b"\x01\x01",
        ]
        .concat()
    }

    fn no_load(_: Owner, _: Source<'_>) -> Option<SourceMessage<'static>> {
        None
    }

    fn load(owner: Owner, source: Source<'_>) -> Option<SourceMessage<'static>> {
        assert_eq!(owner, OWNER);
        assert_eq!(source, ORIGINAL.source);
        Some(ORIGINAL)
    }

    fn no_submit(_: Owner, _: ComposedMail<'_>) -> bool {
        false
    }

    async fn empty(reply: Response<Body>, status: u16) {
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
        assert!(!reply.headers().contains_key(CONTENT_TYPE));
        assert!(reply
            .into_body()
            .collect()
            .await
            .is_ok_and(|body| body.to_bytes().is_empty()));
    }

    async fn document(reply: Response<Body>) -> Result<Bytes> {
        assert_eq!(reply.status(), 200);
        assert_eq!(reply.headers()[CONTENT_TYPE], MEDIA_TYPE);
        assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
        Ok(reply
            .into_body()
            .collect()
            .await
            .map_err(|_| BAD)?
            .to_bytes())
    }

    fn ping_request(
        seconds: &str,
        count: usize,
        id: &str,
    ) -> (Request<Full<Bytes>>, watch::Sender<bool>, watch::Sender<()>) {
        let folder = format!("\x4a\x4b\x03{id}\0\x01\x4c\x03Email\0\x01\x01");
        let mut req = post(format!(
            "\x03\x01\x6a\0\0\x0d\x45\x48\x03{seconds}\0\x01\x49{}\x01\x01",
            folder.repeat(count)
        ));
        *req.uri_mut() = hyper::Uri::from_static("/?Cmd=Ping");
        let (revoke, revoked) = watch::channel(false);
        let (change, changes) = watch::channel(());
        req.extensions_mut().insert(PingSubscription {
            owner: OWNER,
            revoked,
            folders: HashMap::from([("inbox".into(), changes)]),
        });
        (req, revoke, change)
    }

    #[tokio::test(start_paused = true)]
    async fn ping_bounds_intervals_and_counts_before_deduplication() -> Result<()> {
        let mut device = active()?;
        for (interval, count, status, detail) in [
            ("59", 1, "5", "\x48\x0360\0\x01"),
            ("3541", 1, "5", "\x48\x033540\0\x01"),
            ("60", 101, "6", "\x4d\x03100\0\x01"),
        ] {
            let (req, _revoke, _change) = ping_request(interval, count, "inbox");
            let before = tokio::time::Instant::now();
            let reply = ON
                .handle(req, Some(session(&mut device)), no_load, no_submit)
                .await;
            assert_eq!(
                document(reply).await?,
                format!("\x03\x01\x6a\0\0\x0d\x45\x47\x03{status}\0\x01{detail}\x01").as_bytes()
            );
            assert_eq!(before.elapsed(), Duration::ZERO);
        }
        for (interval, count, id, status) in [
            ("060", 1, "inbox", 400),
            ("60", 0, "inbox", 400),
            ("60", 1, "other", 403),
        ] {
            let (req, _revoke, _change) = ping_request(interval, count, id);
            empty(
                ON.handle(req, Some(session(&mut device)), no_load, no_submit)
                    .await,
                status,
            )
            .await;
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn ping_expires_at_heartbeat_or_wakes_for_a_watched_folder() -> Result<()> {
        let mut device = active()?;
        let (req, _revoke, _change) = ping_request("60", 100, "inbox");
        let mut idle = Box::pin(ON.handle(req, Some(session(&mut device)), no_load, no_submit));
        assert!(futures_util::poll!(&mut idle).is_pending());
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(futures_util::poll!(&mut idle).is_pending());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            document(idle.await).await?,
            &b"\x03\x01\x6a\0\0\x0d\x45\x47\x031\0\x01\x01"[..]
        );

        let (req, _revoke, change) = ping_request("3540", 1, "inbox");
        let mut waiting = Box::pin(ON.handle(req, Some(session(&mut device)), no_load, no_submit));
        assert!(futures_util::poll!(&mut waiting).is_pending());
        change.send(()).map_err(|_| BAD)?;
        let reply = document(waiting.await).await?;
        assert_eq!(
            reply,
            &b"\x03\x01\x6a\0\0\x0d\x45\x47\x032\0\x01\x49\x4a\x03inbox\0\x01\x01\x01"[..]
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn ping_ignores_false_updates_before_and_during_the_wait() -> Result<()> {
        let mut device = active()?;
        let (req, revoke, change) = ping_request("60", 1, "inbox");
        revoke.send(false).map_err(|_| BAD)?;
        let mut waiting = Box::pin(ON.handle(req, Some(session(&mut device)), no_load, no_submit));
        assert!(futures_util::poll!(&mut waiting).is_pending());
        revoke.send(false).map_err(|_| BAD)?;
        assert!(futures_util::poll!(&mut waiting).is_pending());
        change.send(()).map_err(|_| BAD)?;
        revoke.send(false).map_err(|_| BAD)?;
        assert_eq!(
            document(waiting.await).await?,
            &b"\x03\x01\x6a\0\0\x0d\x45\x47\x032\0\x01\x49\x4a\x03inbox\0\x01\x01\x01"[..]
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn ping_rechecks_revocation_on_an_immediate_retry_reply() -> Result<()> {
        let mut device = active()?;
        for revoked in [false, true] {
            let (req, revoke, _change) = ping_request("59", 1, "inbox");
            let (parts, body) = req.into_parts();
            let bytes = body.collect().await.map_err(|_| BAD)?.to_bytes();
            // Update after the revocation wait polls, in the same poll as status 5.
            let frames = futures_util::stream::iter([bytes]).map(|bytes| {
                revoke.send(revoked).map_err(|_| BAD)?;
                Ok::<_, StatusCode>(Frame::data(bytes))
            });
            let req = Request::from_parts(parts, StreamBody::new(frames));
            let reply = ON
                .handle(req, Some(session(&mut device)), no_load, no_submit)
                .await;
            if revoked {
                empty(reply, 403).await;
            } else {
                assert_eq!(
                    document(reply).await?,
                    &b"\x03\x01\x6a\0\0\x0d\x45\x47\x035\0\x01\x48\x0360\0\x01\x01"[..]
                );
            }
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn ping_revocation_wins_over_change_and_channel_loss_fails_closed() -> Result<()> {
        let mut device = active()?;
        let (mut req, revoke, _change) = ping_request("60", 1, "inbox");
        revoke.send(true).map_err(|_| BAD)?;
        // A receiver created after revocation has no pending change.
        req.extensions_mut()
            .get_mut::<PingSubscription>()
            .ok_or(BAD)?
            .revoked = revoke.subscribe();
        empty(
            ON.handle(req, Some(session(&mut device)), no_load, no_submit)
                .await,
            403,
        )
        .await;
        for simultaneous_change in [false, true] {
            let (req, revoke, change) = ping_request("3540", 1, "inbox");
            let mut waiting =
                Box::pin(ON.handle(req, Some(session(&mut device)), no_load, no_submit));
            assert!(futures_util::poll!(&mut waiting).is_pending());
            let now = tokio::time::Instant::now();
            if simultaneous_change {
                change.send(()).map_err(|_| BAD)?;
                revoke.send(true).map_err(|_| BAD)?;
            } else {
                drop(revoke);
            }
            empty(waiting.await, 403).await;
            assert_eq!(now.elapsed(), Duration::ZERO);
        }
        Ok(())
    }

    const SCOPE: MailboxScope = MailboxScope {
        tenant_id: OWNER.tenant_id,
        mailbox_id: OWNER.mailbox_id,
    };
    const HIT: MailboxEntry<'static> = MailboxEntry {
        scope: SCOPE,
        collection_id: "inbox",
        long_id: "3:17",
        subject: "Quarterly review",
    };

    struct Store(Vec<MailboxEntry<'static>>);

    impl MailboxSearch for Store {
        fn allows(&self, owner: Owner, collection: &str) -> bool {
            owner == OWNER && collection == "inbox"
        }

        fn lookup(
            &self,
            owner: Owner,
            query: &MailboxQuery<'_>,
            limit: usize,
        ) -> Option<Vec<MailboxEntry<'_>>> {
            assert_eq!(owner, OWNER);
            assert_eq!(limit, 101);
            assert_eq!(
                query,
                &MailboxQuery::And(vec![
                    MailboxQuery::CollectionId("inbox"),
                    MailboxQuery::FreeText("review"),
                ])
            );
            Some(self.0.clone())
        }
    }

    fn search_body(collection: &str, term: &str, range: &str) -> Vec<u8> {
        format!(
            "\x03\x01\x6a\0\0\x0f\x45\x47\x48\x03Mailbox\0\x01\x49\x57\
                 \0\0\x52\x03{collection}\0\x01\0\x0f\x59\x03{term}\0\x01\x01\x01\
                 \x4a\x4b\x03{range}\0\x01\x01\x01\x01"
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn search_checks_owner_and_rejects_foreign_or_excess_rows() -> Result<()> {
        let mut device = active()?;
        let request = |rows| {
            let mut req = post(search_body("inbox", "review", "0-99"));
            *req.uri_mut() =
                hyper::Uri::from_static("/?Cmd=Search&User=other&MailboxId=99&TenantId=99");
            req.extensions_mut()
                .insert::<Arc<dyn MailboxSearch>>(Arc::new(Store(rows)));
            req
        };
        let reply = ON
            .handle(
                request(vec![HIT]),
                Some(session(&mut device)),
                no_load,
                no_submit,
            )
            .await;
        let bytes = document(reply).await?;
        let doc = wbxml::decode(&bytes).map_err(|_| BAD)?;
        assert_eq!((doc.root.page, doc.root.tag), (15, 5));
        assert!(bytes
            .windows(HIT.subject.len())
            .any(|w| w == HIT.subject.as_bytes()));
        let oversized =
            request(vec![]).map(|_| Full::new(Bytes::from(vec![0; search::MAX_REQUEST_BYTES + 1])));
        empty(
            ON.handle(oversized, Some(session(&mut device)), no_load, no_submit)
                .await,
            413,
        )
        .await;
        for foreign in [
            MailboxEntry {
                scope: MailboxScope {
                    tenant_id: 9,
                    ..SCOPE
                },
                ..HIT
            },
            MailboxEntry {
                scope: MailboxScope {
                    mailbox_id: 9,
                    ..SCOPE
                },
                ..HIT
            },
            MailboxEntry {
                collection_id: "private",
                ..HIT
            },
        ] {
            empty(
                ON.handle(
                    request(vec![HIT, foreign]),
                    Some(session(&mut device)),
                    no_load,
                    no_submit,
                )
                .await,
                403,
            )
            .await;
        }
        empty(
            ON.handle(
                request(vec![HIT; 101]),
                Some(session(&mut device)),
                no_load,
                no_submit,
            )
            .await,
            503,
        )
        .await;
        Ok(())
    }

    #[test]
    fn search_rejects_unbounded_branches_patterns_and_bad_ranges_before_lookup() {
        let store = Store(vec![]);
        for range in ["0-100", "2-1", "00-1", "0-4294967295", "0-1 OR 1=1"] {
            assert_eq!(
                mailbox_search(&search_body("inbox", "review", range), OWNER, &store),
                Err(BAD)
            );
        }
        for term in [
            "%",
            ".*",
            "a_b",
            "review|other",
            "review\r\n",
            "\u{200b}",
            &"x".repeat(1025),
            &"a ".repeat(33),
        ] {
            assert_eq!(
                mailbox_search(&search_body("inbox", term, "0-1"), OWNER, &store),
                Err(BAD)
            );
        }
        for collection in ["private", "private_folder"] {
            assert_eq!(
                mailbox_search(&search_body(collection, "review", "0-1"), OWNER, &store),
                Err(DENIED)
            );
        }
        let mut union = search_body("inbox", "review", "0-1");
        union
            .iter_mut()
            .filter(|tag| **tag == 0x57)
            .for_each(|tag| *tag = 0x58);
        assert_eq!(mailbox_search(&union, OWNER, &store), Err(BAD));
    }

    #[tokio::test]
    async fn full_access_only_cannot_submit_any_compose_command() -> Result<()> {
        use setjoin_authz::principals::{DelegatePermission, MailboxAuthority};
        let mut device = active()?;
        let authority = MailboxAuthority::Delegated([DelegatePermission::FullAccess].into());
        assert!(authority.can_mutate());
        assert!(!authority.can_submit());
        assert!(!authority.can_send_as());
        for (uri, tag) in [
            ("/?Cmd=SendMail", 0x45),
            ("/?Cmd=SmartReply", 0x47),
            ("/?Cmd=SmartForward", 0x46),
        ] {
            let mut req = post(message(tag, &[], FULL));
            *req.uri_mut() = hyper::Uri::from_static(uri);
            req.extensions_mut().remove::<SendGrant>();
            req.extensions_mut().insert(authority.clone());
            let mut loaded = false;
            let mut submitted = false;
            let reply = ON
                .handle(
                    req,
                    Some(session(&mut device)),
                    |_, _| {
                        loaded = true;
                        Some(ORIGINAL)
                    },
                    |_, _| {
                        submitted = true;
                        true
                    },
                )
                .await;
            empty(reply, 403).await;
            assert!(!loaded && !submitted);
        }
        Ok(())
    }

    #[tokio::test]
    async fn opaque_send_mail_preserves_encoded_subject_and_binary_body() -> Result<()> {
        use crate::eas_command_adapter as command;
        use setjoin_http_wire::eas_sync::SyncKey;

        let mut device = active()?;
        let original = b"To: a@b\r\nSubject: =?UTF-8?B?5L2g5aW9?=\r\n\r\n\0\xff";
        let mut req = post(message(0x45, &[], original));
        *req.uri_mut() = hyper::Uri::from_static("/?Cmd=SendMail");
        let session = command::Session {
            provisioner: &mut device,
            evidence: EVIDENCE,
            folder_key: SyncKey(7),
            folders: &[],
            gal_scope: None,
        };
        let reply = command::EasCommandAdapter { enabled: true }
            .handle(req, Some(session), |cmd| {
                let command::Command::SendMail { mime, .. } = cmd else {
                    return None;
                };
                assert_eq!(mime, original);
                Some(command::Reply::Sent)
            })
            .await;
        empty(reply, 200).await;
        Ok(())
    }

    #[tokio::test]
    async fn send_mail_unfolds_fields_before_extracting_recipients() -> Result<()> {
        let mut device = active()?;
        let mime = b"To: a@b,\r\n c@d\r\nBcc: e@f,\r\n\tg@h\r\n\
            Subject: =?UTF-8?B?5L2g?=\r\n\t=?UTF-8?B?5aW9?=\r\n\
            Content-Type: text/plain;\r\n charset=utf-8\r\n\r\nx";
        let mut req = post(message(0x45, &[], mime));
        *req.uri_mut() = hyper::Uri::from_static("/?Cmd=SendMail");
        let reply = ON
            .handle(req, Some(session(&mut device)), no_load, |_, mail| {
                assert_eq!(mail.recipients, ["a@b", "c@d", "e@f", "g@h"]);
                assert_eq!(
                    mail.mime,
                    "From: me@example.org\r\nTo: a@b, c@d\r\n\
                     Subject: =?UTF-8?B?5L2g?=\t=?UTF-8?B?5aW9?=\r\n\
                     Content-Type: text/plain; charset=utf-8\r\n\r\nx"
                );
                true
            })
            .await;
        empty(reply, 200).await;
        Ok(())
    }

    #[tokio::test]
    async fn send_mail_checks_header_values_and_media_tokens_before_submission() -> Result<()> {
        let mut device = active()?;
        let request = |header: &str| {
            let mime = format!("To: a@b\r\n{header}\r\n\r\nbody\t=?");
            let mut req = post(message(0x45, &[], mime.as_bytes()));
            *req.uri_mut() = hyper::Uri::from_static("/?Cmd=SendMail");
            req
        };
        for header in [
            "Subject: hello\tworld",
            "Subject: \u{061c}hello",
            "Subject: hello\u{200e}",
            "Subject: hello\u{200f}",
            "Subject: \u{202a}hello\u{202e}",
            "Subject: \u{2066}hello\u{2069}",
            "Subject: hello\u{fffe}",
            "Subject: hello\u{ffff}",
            "Subject: =?utf-8?Q?hello=0D=0ABcc:_c@d?=",
            "Subject: =?utf-8?Q?=09?=",
            "Subject: =?UTF-8?B?4oCu?=",
            "Subject: =?UTF-8?Q?=EF=BF=BF?=",
            "Subject: =?UTF-8?B?%%%?=",
            "Subject: =?UTF-8?Q?broken",
            "Subject: hello\r\n Bcc: c@d",
            "Subject: hello\r\n\tFrom: c@d",
            "Subject: hello\r\n \t",
            "Subject: hello\r\n world\r\nSubject: two",
            "Subject: hello\r\n world\r\nBcc: c@d",
            "Subject: hello\r\n world\tagain",
            "Content-Type: text/plain;\r\n charset=utf-8; charset=ascii",
            "Content-Type: text/plain;\r\n name=\"=?utf-8?Q?hello?=\"",
            "Content-Type: text/plain;\tcharset=utf-8",
            "Content-Type: text/plain; name=\"=?utf-8?Q?hello?=\"",
            "Content-Type: /plain",
            "Content-Type: text/; charset=utf-8",
            "Content-Type: text /plain",
            "Content-Type: text/p lain",
            "Content-Type: text/plain/extra",
            "Content-Type: te(xt)/plain",
            "Content-Type: text/pláin",
            "Content-Type: text/plain?",
        ] {
            let req = request(header);
            let reply = ON
                .handle(req, Some(session(&mut device)), no_load, no_submit)
                .await;
            assert_eq!(reply.status(), BAD, "{header:?}");
        }
        for header in [
            "Subject: Résumé",
            "Subject: =?utf-8?Q?hello?=",
            "Subject: =?UTF-8?B?5L2g5aW9?=",
            "sUbJeCt: Re: =?UTF-8?Q?R=C3=A9sum=C3=A9?=",
            "Content-Type: text/plain; charset=\"utf-8\"",
            "Content-Type: application/vnd.example+json",
        ] {
            let req = request(header);
            let reply = ON
                .handle(req, Some(session(&mut device)), no_load, |_, mail| {
                    mail.mime.contains(header) && mail.mime.ends_with("body\t=?")
                })
                .await;
            empty(reply, 200).await;
        }
        Ok(())
    }

    #[tokio::test]
    async fn send_mail_binds_sender_strips_bcc_and_never_loads_a_source() -> Result<()> {
        let mut device = active()?;
        let send = |mime: &[u8], flags: &[u8]| {
            let mut req = post(message(0x45, flags, mime));
            *req.uri_mut() = hyper::Uri::from_static("/?Cmd=SendMail");
            req
        };
        let mut loaded = false;
        let reply = ON
            .handle(
                send(PARTIAL, b"\x08"),
                Some(session(&mut device)),
                |_, _| {
                    loaded = true;
                    None
                },
                |owner, mail| {
                    assert_eq!(owner, OWNER);
                    assert_eq!(mail.client_id.as_str(), "Ab-42");
                    assert!(mail.save_in_sent_items);
                    assert_eq!(mail.recipients, ["a@example.org", "b@example.org"]);
                    assert_eq!(
                        mail.mime,
                        "From: me@example.org\r\nTo: a@example.org\r\n\r\nthanks"
                    );
                    true
                },
            )
            .await;
        empty(reply, 200).await;
        assert!(!loaded);
        for (mime, flags, status) in [
            (
                b"From: other@example.org\r\nTo: a@b\r\n\r\nx".as_slice(),
                b"".as_slice(),
                403,
            ),
            (b"To: a@b\r\nSender: other@example.org\r\n\r\nx", &[], 403),
            (b"To: a@b\r\nSubject: x\r\nBcc: c@d\r\n\r\nx", &[], 400),
            (b"To: a@b\r\n\r\nx\nbad", &[], 400),
            (FULL, b"\x09", 400),
        ] {
            empty(
                ON.handle(
                    send(mime, flags),
                    Some(session(&mut device)),
                    no_load,
                    no_submit,
                )
                .await,
                status,
            )
            .await;
        }
        for (owner, sender) in [
            (
                Owner {
                    tenant_id: 9,
                    ..OWNER
                },
                "me@example.org",
            ),
            (
                Owner {
                    user_id: 9,
                    ..OWNER
                },
                "me@example.org",
            ),
            (
                Owner {
                    mailbox_id: 9,
                    ..OWNER
                },
                "me@example.org",
            ),
            (OWNER, "other@example.org"),
        ] {
            let mut req = send(FULL, &[]);
            req.extensions_mut()
                .insert(SendGrant::for_test(owner, sender));
            empty(
                ON.handle(req, Some(session(&mut device)), no_load, no_submit)
                    .await,
                403,
            )
            .await;
        }
        let oversized =
            send(FULL, &[]).map(|_| Full::new(Bytes::from(vec![0; wbxml::MAX_BODY_BYTES + 1])));
        empty(
            ON.handle(oversized, Some(session(&mut device)), no_load, no_submit)
                .await,
            413,
        )
        .await;
        Ok(())
    }

    #[tokio::test]
    async fn off_then_auth_then_media_before_policy_or_body() -> Result<()> {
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

        let mut device = active()?;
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
        Ok(())
    }

    #[tokio::test]
    async fn reject_wrong_method_downgrade_and_ambiguous_or_unsupported_commands() -> Result<()> {
        let mut device = active()?;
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
            "/?Cmd=MoveItems",
            "/?Cmd=SmartReply&x=%GG",
        ] {
            let mut req = unread();
            *req.uri_mut() = hyper::Uri::from_static(uri);
            empty(
                ON.handle(req, Some(session(&mut device)), no_load, no_submit)
                    .await,
                400,
            )
            .await;
        }
        Ok(())
    }

    #[tokio::test]
    async fn final_key_and_fresh_evidence_required_before_body_poll() -> Result<()> {
        let mut device = active()?;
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
        Ok(())
    }

    #[tokio::test]
    async fn missing_key_cannot_mask_or_acknowledge_a_wipe() -> Result<()> {
        let mut device = active()?;
        for failures in [POLICY.provision.max_failed_attempts, 0] {
            let mut ctx = session(&mut device);
            ctx.evidence.failed_attempts = Some(failures);
            let mut req = unread();
            req.headers_mut().remove("x-ms-policykey");
            let reply = ON.handle(req, Some(ctx), no_load, no_submit).await;
            assert_eq!(reply.status(), 200);
            assert_eq!(reply.headers()[CONTENT_TYPE], MEDIA_TYPE);
            assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
            let bytes = reply
                .into_body()
                .collect()
                .await
                .map_err(|_| BAD)?
                .to_bytes();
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
            .map_err(|_| BAD)?;
        empty(
            ON.handle(unread(), Some(session(&mut device)), no_load, no_submit)
                .await,
            403,
        )
        .await;
        Ok(())
    }

    #[tokio::test]
    async fn whole_body_must_arrive_within_the_limit() -> Result<()> {
        let mut device = active()?;
        for (tail, status) in [
            (Err(()), 400),
            (
                Ok(Frame::data(Bytes::from(vec![0; MAX_SMART_REQUEST_BYTES]))),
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
        Ok(())
    }

    #[tokio::test]
    async fn malformed_envelopes_never_reach_source_lookup() -> Result<()> {
        let mut device = active()?;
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
        Ok(())
    }

    #[tokio::test]
    async fn invalid_session_owner_never_reaches_mailbox_lookup() -> Result<()> {
        let mut device = active()?;
        let mut ctx = session(&mut device);
        ctx.mailbox.owner.mailbox_id = 0;
        empty(
            ON.handle(unread(), Some(ctx), no_load, no_submit).await,
            403,
        )
        .await;
        Ok(())
    }

    #[tokio::test]
    async fn quote_expansion_cannot_exceed_the_composed_body_limit() -> Result<()> {
        let mut device = active()?;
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
        Ok(())
    }

    #[tokio::test]
    async fn reject_sender_spoofing_and_incomplete_replacement() -> Result<()> {
        let mut device = active()?;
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
        Ok(())
    }

    #[tokio::test]
    async fn exact_owned_source_required_even_for_replacement() -> Result<()> {
        let mut device = active()?;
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
                    *req.uri_mut() = hyper::Uri::from_static(uri);
                    empty(
                        ON.handle(req, Some(session(&mut device)), |_, _| original, no_submit)
                            .await,
                        403,
                    )
                    .await;
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn only_committed_composed_mail_returns_empty_success() -> Result<()> {
        let mut device = active()?;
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
        Ok(())
    }

    #[tokio::test]
    async fn forward_requires_complete_parts_and_rejects_injection_before_submission() -> Result<()>
    {
        let mut device = active()?;
        let request = |mime: &[u8]| {
            let mut req = post(message(0x46, &[], mime));
            *req.uri_mut() = hyper::Uri::from_static("/?Cmd=SmartForward");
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
        Ok(())
    }

    #[tokio::test]
    async fn reply_quotes_text_and_only_partial_forward_copies_source_parts() -> Result<()> {
        const PART: &str = "Content-Type: application/octet-stream\r\n\
            Content-Disposition: attachment; filename=\"a.bin\"\r\n\
            Content-Transfer-Encoding: base64\r\n\r\nAP8=";
        let mut device = active()?;
        for (uri, tag, flags) in [
            ("/?Cmd=SmartForward", 0x46, b"".as_slice()),
            ("/?Cmd=SmartForward", 0x46, b"\x09"),
            ("/?Cmd=SmartReply", 0x47, b""),
        ] {
            let mut req = post(message(tag, flags, FULL));
            *req.uri_mut() = hyper::Uri::from_static(uri);
            let mut submitted = false;
            let reply = ON
                .handle(
                    req,
                    Some(session(&mut device)),
                    |owner, source| {
                        let mut original = load(owner, source)?;
                        original.attachments = Some(&[PART, PART]);
                        Some(original)
                    },
                    |_, mail| {
                        submitted = true;
                        assert!(!mail.save_in_sent_items);
                        let Some((_, body)) = mail.mime.split_once("\r\n\r\n") else {
                            return false;
                        };
                        if tag == 0x47 {
                            assert_eq!(body, "new\r\n\r\n> original\r\n");
                        } else if flags.is_empty() {
                            assert!(body.contains(
                                "new\r\n\r\n---------- Forwarded message ---------\r\noriginal\r\n"
                            ));
                            assert_eq!(body.matches(PART).count(), 2);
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
        Ok(())
    }
}
