//! Unmounted EMSMDB Execute adapter for one store OOF switch or one complete
//! standard inbox rule addition. The host binds a live object at logon and
//! drops the binding on release, revocation or disconnect. Supply fresh
//! credentials and a complete mailbox policy snapshot on every request.
#![forbid(unsafe_code)]

use crate::Body;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{header, header::HeaderValue, HeaderMap, Method, Request, Response, StatusCode};
use setjoin_authz::principals::{MailboxPrincipal, OwnerCapability};
use setjoin_contracts::ids::ActorId;
use setjoin_http_wire::{
    input::read_body, mapi_http as mapi, mapi_oof_rule_props as props, mapi_rop,
    mapi_rop_codec::PropertyTag, mapi_session_engine::SessionScope,
};

type Result<T> = std::result::Result<T, StatusCode>;
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
const LARGE: StatusCode = StatusCode::PAYLOAD_TOO_LARGE;
const MEDIA: StatusCode = StatusCode::UNSUPPORTED_MEDIA_TYPE;
const HEADER_LIMIT: StatusCode = StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE;

// Four Execute DWORDs, one RPC_HEADER_EXT and the two bounded buffers.
const BODY_LIMIT: usize = 16 + 8 + mapi_rop::MAX_BUFFER_SIZE + mapi::MAX_AUXILIARY_BYTES;
const SET_PROPERTIES: u8 = 0x0a;
const MODIFY_RULES: u8 = 0x41;
const ROW_ADD: u8 = 1;

#[derive(Default)]
pub struct MapiOofRulesAdapter {
    pub enabled: bool,
}

/// Server-resolved object handle for this logon.
#[derive(Clone, Copy)]
pub enum Target {
    Store(u32),
    Inbox(u32),
}

pub struct Session<'s> {
    owner: OwnerCapability,
    impersonator: Option<ActorId>,
    binding: Binding<'s>,
}

struct Binding<'s> {
    scope: SessionScope<'s>,
    logon_id: u8,
    target: Target,
}

impl<'s> Session<'s> {
    pub fn new(
        principal: &MailboxPrincipal,
        scope: SessionScope<'s>,
        logon_id: u8,
        target: Target,
    ) -> Result<Self> {
        let owner = principal.require_owner().map_err(|_| DENIED)?;
        let (Target::Store(handle) | Target::Inbox(handle)) = target;
        if owner.mailbox().get() != scope.mailbox().mailbox_id
            || matches!(handle, 0 | mapi_rop::EMPTY_HANDLE)
        {
            return Err(DENIED);
        }
        Ok(Self {
            owner,
            impersonator: principal.impersonator(),
            binding: Binding {
                scope,
                logon_id,
                target,
            },
        })
    }
}

pub struct Admission<'a, 's> {
    pub principal: &'a MailboxPrincipal,
    pub current: SessionScope<'a>,
    pub session: &'a Session<'s>,
    pub policy: props::Policy<'a>,
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Change<'a> {
    SetOof(bool),
    AddRule(Vec<(PropertyTag, &'a [u8])>),
}

pub enum DispatchError {
    Forbidden,
    Unavailable,
}

impl MapiOofRulesAdapter {
    /// Dispatch must recheck live rights, policy and quota, and return Ok
    /// only after a confirmed commit. Delivery still checks forwarding and
    /// OOF reply history independently.
    pub async fn handle(
        &self,
        request: Request<Body>,
        admission: Option<Admission<'_, '_>>,
        dispatch: impl AsyncFnOnce(
            &MailboxPrincipal,
            Change<'_>,
        ) -> std::result::Result<(), DispatchError>,
    ) -> Response<Body> {
        if !self.enabled {
            return response(Err(StatusCode::NOT_FOUND));
        }
        let Some(Admission {
            principal,
            current,
            session,
            policy,
        }) = admission
        else {
            return response(Err(StatusCode::UNAUTHORIZED));
        };
        if principal.require_owner().as_ref().ok() != Some(&session.owner)
            || principal.impersonator() != session.impersonator
        {
            return response(Err(DENIED));
        }
        response(
            session
                .binding
                .serve(request, current, policy, async move |change| {
                    dispatch(principal, change).await
                })
                .await,
        )
    }
}

fn response(result: Result<Bytes>) -> Response<Body> {
    let (status, body) = match result {
        Ok(bytes) => (StatusCode::OK, bytes),
        Err(status) => (status, Bytes::new()),
    };
    let mut reply = Response::new(Full::new(body).map_err(|never| match never {}).boxed());
    *reply.status_mut() = status;
    let headers = reply.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if status != StatusCode::NOT_FOUND {
        headers.insert(
            "x-responsecode",
            HeaderValue::from_static(if status.is_success() { "0" } else { "1" }),
        );
    }
    match status {
        StatusCode::OK => headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(mapi::CONTENT_TYPE),
        ),
        StatusCode::UNAUTHORIZED => headers.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
        ),
        StatusCode::METHOD_NOT_ALLOWED => {
            headers.insert(header::ALLOW, HeaderValue::from_static("POST"))
        }
        _ => None,
    };
    reply
}

fn headers(fields: &HeaderMap) -> Result<Option<usize>> {
    let mut types = fields.get_all(header::CONTENT_TYPE).iter();
    if fields.contains_key(header::CONTENT_ENCODING)
        || !types.next().is_some_and(|v| {
            v.len() <= 256
                && v.as_bytes()
                    .trim_ascii()
                    .eq_ignore_ascii_case(mapi::CONTENT_TYPE.as_bytes())
        })
        || types.next().is_some()
    {
        return Err(MEDIA);
    }
    if fields.len() > mapi::MAX_HEADERS {
        return Err(HEADER_LIMIT);
    }
    for name in [header::HOST, header::AUTHORIZATION, header::CONTENT_LENGTH] {
        if fields.get_all(name).iter().nth(1).is_some() {
            return Err(BAD);
        }
    }
    let mut budget = mapi::MAX_HEADER_BYTES;
    let mut common = Vec::with_capacity(fields.len());
    let mut length = None;
    for (name, raw) in fields {
        budget = budget
            .checked_sub(name.as_str().len())
            .and_then(|n| n.checked_sub(raw.len()))
            .ok_or(HEADER_LIMIT)?;
        let value = raw.to_str().map_err(|_| BAD)?;
        match name.as_str() {
            "transfer-encoding" | "trailer" => return Err(BAD),
            "content-length" => {
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(BAD);
                }
                // A nonempty decimal can only fail to fit by overflowing.
                length = Some(value.parse::<usize>().map_err(|_| LARGE)?);
            }
            _ => {}
        }
        common.push((name.as_str(), value));
    }
    let parsed = mapi::validate_headers(&common).map_err(|e| match e {
        mapi::Error::LimitExceeded => HEADER_LIMIT,
        _ => BAD,
    })?;
    if parsed.request_type != mapi::RequestType::Execute {
        return Err(BAD);
    }
    if length.is_some_and(|n| n > BODY_LIMIT) {
        return Err(LARGE);
    }
    Ok(length)
}

impl Binding<'_> {
    async fn serve(
        &self,
        mut request: Request<Body>,
        current: SessionScope<'_>,
        mut policy: props::Policy<'_>,
        dispatch: impl AsyncFnOnce(Change<'_>) -> std::result::Result<(), DispatchError>,
    ) -> Result<Bytes> {
        let path = request.uri().path();
        if !path
            .strip_suffix('/')
            .unwrap_or(path)
            .eq_ignore_ascii_case("/mapi/emsmdb")
        {
            return Err(StatusCode::NOT_FOUND);
        }
        if request.method() != Method::POST {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let declared = headers(request.headers())?;
        let bytes = read_body(&mut request, BODY_LIMIT).await.map_err(|code| {
            if code == 413 {
                LARGE
            } else {
                BAD
            }
        })?;
        if declared.is_some_and(|n| n != bytes.len()) {
            return Err(BAD);
        }
        if self.scope != current {
            return Err(DENIED);
        }
        // This transport never admits external forwarding, even via an
        // internal alias. Preserve a stricter ban on all forwarding.
        if policy.forwarding == props::Forwarding::AllowExternal {
            policy.forwarding = props::Forwarding::InternalOnly;
        }
        let validator = props::Validator::new(self.scope, policy)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let (change, reply) = self.decode(&bytes, current, &validator)?;
        dispatch(change).await.map_err(|error| match error {
            DispatchError::Forbidden => DENIED,
            DispatchError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        })?;
        Ok(reply)
    }

    fn decode<'a>(
        &self,
        bytes: &'a [u8],
        current: SessionScope<'_>,
        validator: &props::Validator<'_>,
    ) -> Result<(Change<'a>, Bytes)> {
        let frame = mapi::parse_request(mapi::RequestType::Execute, bytes).map_err(|e| {
            if e == mapi::Error::LimitExceeded {
                LARGE
            } else {
                BAD
            }
        })?;
        let mapi::Request::Execute {
            flags: 0,
            rop_buffer,
            max_rop_out,
        } = frame.body
        else {
            return Err(BAD);
        };
        // parse_request verified RPC sizes and LAST placement. Admit only
        // one plain final block, one ROP and its one assigned input handle.
        let (rpc, payload) = rop_buffer.split_first_chunk::<8>().ok_or(BAD)?;
        if !rpc.starts_with(&[0, 0, 4, 0]) {
            return Err(BAD);
        }
        if payload.len() > mapi_rop::MAX_BUFFER_SIZE {
            return Err(LARGE);
        }
        let (size, rest) = payload.split_first_chunk::<2>().ok_or(BAD)?;
        let len = usize::from(u16::from_le_bytes(*size))
            .checked_sub(2)
            .ok_or(BAD)?;
        let (list, handles) = rest.split_at_checked(len).ok_or(BAD)?;
        let ([opcode, logon, 0], args) = list.split_first_chunk::<3>().ok_or(BAD)? else {
            return Err(BAD);
        };
        let handle = match (self.target, *opcode) {
            (Target::Store(h), SET_PROPERTIES) | (Target::Inbox(h), MODIFY_RULES) => h,
            (_, SET_PROPERTIES | MODIFY_RULES) => return Err(DENIED),
            _ => return Err(BAD),
        };
        if *logon != self.logon_id || handles != handle.to_le_bytes() {
            return Err(DENIED);
        }
        let change = match (*opcode, args) {
            // PropertyValueSize includes the count, one tag and one Boolean.
            (SET_PROPERTIES, [7, 0, 1, 0, a, b, c, d, value]) => {
                let tag = property_tag([*a, *b, *c, *d]);
                Change::SetOof(
                    validator
                        .validate_oof(current, tag, &[*value])
                        .map_err(refusal)?,
                )
            }
            // No replace-all, partial edits, deletes or additional rows.
            (MODIFY_RULES, [0, 1, 0, ROW_ADD, row @ ..]) => {
                let properties = rule_row(row)?;
                validator
                    .validate_rule(current, &properties)
                    .map_err(refusal)?;
                Change::AddRule(properties)
            }
            _ => return Err(BAD),
        };
        Ok((change, success(*opcode, handle, max_rop_out)?))
    }
}

fn refusal(error: props::Error) -> StatusCode {
    use props::Error::*;
    match error {
        WrongSession | ReadOnly | ForwardingBlocked | ForwardingLoop | InvalidTemplate => DENIED,
        LimitExceeded => LARGE,
        InvalidPolicy => StatusCode::SERVICE_UNAVAILABLE,
        _ => BAD,
    }
}

// Encode before dispatch so even a short MaxRopOut prevents a write.
fn success(opcode: u8, handle: u32, max_out: u32) -> Result<Bytes> {
    // RopSize includes itself, the six-byte success header and, for
    // SetProperties, a zero PropertyProblemCount. One handle follows.
    let rop_size: u16 = if opcode == SET_PROPERTIES { 10 } else { 8 };
    let size = rop_size.checked_add(4).ok_or(LARGE)?;
    if u32::from(size).checked_add(8).ok_or(LARGE)? > max_out {
        return Err(LARGE);
    }
    let mut rgb = Vec::with_capacity(22);
    for word in [0, 4, size, size, rop_size] {
        rgb.extend(word.to_le_bytes());
    }
    rgb.extend([opcode, 0, 0, 0, 0, 0]);
    if opcode == SET_PROPERTIES {
        rgb.extend([0, 0]);
    }
    rgb.extend(handle.to_le_bytes());
    let reply = mapi::encode_response(&mapi::Frame {
        body: mapi::Response::Execute {
            error_code: 0,
            flags: 0,
            rop_buffer: &rgb,
        },
        auxiliary: Vec::new(),
    })
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Bytes::from([b"DONE\r\n\r\n".as_slice(), &reply].concat()))
}

fn property_tag([a, b, c, d]: [u8; 4]) -> PropertyTag {
    PropertyTag {
        property_type: u16::from_le_bytes([a, b]),
        property_id: u16::from_le_bytes([c, d]),
    }
}

// TaggedPropertyValue has no outer length. Walk only the supported wire
// shapes to find boundaries. Validator checks every original value, including
// terminators, embedded counts, restrictions and all recipient blocks.
fn rule_row(bytes: &[u8]) -> Result<Vec<(PropertyTag, &[u8])>> {
    let mut input = Row(bytes);
    let count = input.count()?;
    // Standard rule columns, including the read-only RuleId.
    if count > 10 {
        return Err(LARGE);
    }
    let mut properties = Vec::with_capacity(count);
    for _ in 0..count {
        let tag = property_tag(input.take(4)?.try_into().map_err(|_| BAD)?);
        let start = input.0;
        match tag {
            props::RULE_ID => return Err(DENIED),
            props::RULE_STATE
            | props::RULE_LEVEL
            | props::RULE_SEQUENCE
            | props::RULE_USER_FLAGS => {
                input.take(4)?;
            }
            props::RULE_PROVIDER | props::RULE_NAME => while input.take(2)? != [0, 0] {},
            props::RULE_PROVIDER_DATA => input.sized()?,
            props::RULE_ACTIONS => {
                let actions = input.count()?;
                if actions > props::MAX_ACTIONS {
                    return Err(LARGE);
                }
                for _ in 0..actions {
                    input.sized()?;
                }
            }
            props::RULE_CONDITION => input.condition()?,
            _ => return Err(BAD),
        }
        let len = start.len().checked_sub(input.0.len()).ok_or(BAD)?;
        properties.push((tag, start.get(..len).ok_or(BAD)?));
    }
    if !input.0.is_empty() {
        return Err(BAD);
    }
    Ok(properties)
}

struct Row<'a>(&'a [u8]);

impl<'a> Row<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (value, rest) = self.0.split_at_checked(len).ok_or(BAD)?;
        self.0 = rest;
        Ok(value)
    }

    fn count(&mut self) -> Result<usize> {
        Ok(usize::from(u16::from_le_bytes(
            self.take(2)?.try_into().map_err(|_| BAD)?,
        )))
    }

    fn sized(&mut self) -> Result<()> {
        let len = self.count()?;
        self.take(len)?;
        Ok(())
    }

    // Standard restrictions are prefix encoded. Track outstanding children
    // without recursion or allocating from a client-supplied count.
    fn condition(&mut self) -> Result<()> {
        let mut pending = 1usize;
        let mut budget = props::MAX_PROGRAM_BYTES;
        while pending != 0 {
            let before = self.0.len();
            let children = match self.take(1)? {
                [0 | 1] => self.count()?, // AND, OR
                [2] => 1,                 // NOT
                [8] => {
                    // Exist
                    self.take(4)?;
                    0
                }
                _ => return Err(BAD),
            };
            budget = budget
                .checked_sub(before.checked_sub(self.0.len()).ok_or(BAD)?)
                .ok_or(LARGE)?;
            pending = pending
                .checked_sub(1)
                .and_then(|n| n.checked_add(children))
                .filter(|&n| n <= budget)
                .ok_or(LARGE)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use props::Forwarding;
    use setjoin_http_wire::{mapi_notification, mapi_nspi::SessionContext};

    const OOF: &[u8] = &[0x0a, 7, 0, 7, 0, 1, 0, 0x0b, 0, 0x1d, 0x66, 1];
    const MARK_READ: &[u8] = &[1, 0, 9, 0, 0x0b, 0, 0, 0, 0, 0, 0, 0, 0];

    fn scope(
        tenant: i64,
        mailbox_id: i64,
        session_id: u64,
        directory: u8,
    ) -> SessionScope<'static> {
        SessionScope::new(
            SessionContext::new(tenant, "Sales", [directory; 16]).unwrap(),
            mapi_notification::Session {
                mailbox_id,
                session_id,
            },
            "/o=Example/cn=Alice",
            [2; 16],
        )
        .unwrap()
    }

    fn owner() -> SessionScope<'static> {
        scope(1, 2, 3, 4)
    }

    fn binding(target: Target) -> Binding<'static> {
        Binding {
            scope: owner(),
            logon_id: 7,
            target,
        }
    }

    fn policy() -> props::Policy<'static> {
        props::Policy {
            mailbox: "alice@example.org",
            internal_domains: &["example.org"],
            aliases: &[("out@example.org", "bob@example.net")],
            forwarding: Forwarding::AllowExternal,
            oof_template: None,
        }
    }

    fn post(bytes: Vec<u8>) -> Request<Body> {
        Request::post("/mapi/emsmdb/?MailboxId=ignored")
            .header(header::CONTENT_TYPE, mapi::CONTENT_TYPE)
            .header("x-requesttype", "Execute")
            .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
            .header("x-requestid", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23")
            .header("x-clientapplication", "Outlook/16.0.1234.5678")
            .body(
                Full::new(Bytes::from(bytes))
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap()
    }

    fn unread() -> Request<Body> {
        let mut request = post(Vec::new());
        *request.body_mut() = Full::new(Bytes::from_static(b"unread"))
            .map_frame(|_| -> hyper::body::Frame<Bytes> { panic!("polled before admission") })
            .map_err(|never| match never {})
            .boxed();
        request
    }

    fn execute(rop: &[u8], max_rop_out: u32) -> Request<Body> {
        let rop_size = u16::try_from(rop.len() + 2).unwrap();
        let size = rop_size + 4;
        let mut rgb = Vec::new();
        for word in [0, 4, size, size, rop_size] {
            rgb.extend(word.to_le_bytes());
        }
        rgb.extend(rop);
        rgb.extend(42u32.to_le_bytes());
        post(
            mapi::encode_request(&mapi::Frame {
                body: mapi::Request::Execute {
                    flags: 0,
                    rop_buffer: &rgb,
                    max_rop_out,
                },
                auxiliary: Vec::new(),
            })
            .unwrap(),
        )
    }

    fn rule(actions: &[u8], state: u32) -> Vec<u8> {
        let mut bytes = vec![
            0x41, 7, 0, 0, 1, 0, 1, 5, 0, // one ROW_ADD, five properties
            0x1f, 0, 0x82, 0x66, b'R', 0, 0, 0, // name
            0xfd, 0, 0x79, 0x66, 2, 8, 0x1f, 0, 0x37, 0, // NOT Exist(Subject)
            0xfe, 0, 0x80, 0x66, // actions
        ];
        bytes.extend(actions);
        bytes.extend([3, 0, 0x77, 0x66]);
        bytes.extend(state.to_le_bytes());
        bytes.extend([3, 0, 0x76, 0x66, 7, 0, 0, 0]);
        bytes
    }

    fn forward(to: &str) -> Vec<u8> {
        let mut block = vec![
            7, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0x1f, 0, 0xfe, 0x39,
        ];
        block.extend(to.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        let mut actions = vec![1, 0];
        actions.extend(u16::try_from(block.len()).unwrap().to_le_bytes());
        actions.extend(block);
        actions
    }

    async fn reject(_: Change<'_>) -> std::result::Result<(), DispatchError> {
        panic!("dispatched a rejected change")
    }

    #[tokio::test]
    async fn disabled_then_unauthenticated_then_unsupported_media() {
        for (adapter, status) in [
            (MapiOofRulesAdapter::default(), StatusCode::NOT_FOUND),
            (
                MapiOofRulesAdapter { enabled: true },
                StatusCode::UNAUTHORIZED,
            ),
        ] {
            let mut request = unread();
            request.headers_mut().remove(header::CONTENT_TYPE);
            let reply = adapter
                .handle(request, None, async |_, _| panic!("unexpected write"))
                .await;
            assert_eq!(reply.status(), status);
            assert_eq!(reply.headers()[header::CACHE_CONTROL], "private, no-store");
            assert_eq!(
                reply.headers().contains_key(header::WWW_AUTHENTICATE),
                status == StatusCode::UNAUTHORIZED
            );
            assert!(reply
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty());
        }
        let mut missing = unread();
        missing.headers_mut().remove(header::CONTENT_TYPE);
        let mut wrong = unread();
        wrong
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        let mut duplicate = unread();
        duplicate.headers_mut().append(
            header::CONTENT_TYPE,
            HeaderValue::from_static(mapi::CONTENT_TYPE),
        );
        let mut encoded = unread();
        encoded
            .headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        for request in [missing, wrong, duplicate, encoded] {
            assert_eq!(
                binding(Target::Store(42))
                    .serve(request, owner(), policy(), reject)
                    .await,
                Err(MEDIA)
            );
        }
    }

    #[test]
    fn oversized_decimal_length_is_distinct_from_malformed_length() {
        let overflow = format!("{}0", usize::MAX);
        for (value, status) in [
            (overflow.as_str(), LARGE),
            ("", BAD),
            ("+1", BAD),
            ("1x", BAD),
        ] {
            let mut request = unread();
            request.headers_mut().insert(
                header::CONTENT_LENGTH,
                HeaderValue::try_from(value).unwrap(),
            );
            assert_eq!(headers(request.headers()), Err(status));
        }
    }

    #[tokio::test]
    async fn body_and_output_limits_precede_dispatch() {
        let store = binding(Target::Store(42));
        let mut declared = unread();
        declared
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("99999"));
        let mut mismatch = execute(OOF, 22);
        mismatch
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("1"));
        let mut duplicate = unread();
        duplicate
            .headers_mut()
            .append("x-requesttype", HeaderValue::from_static("Execute"));
        for (request, status) in [
            (declared, LARGE),
            (post(vec![0; BODY_LIMIT + 1]), LARGE),
            (post(vec![0; BODY_LIMIT]), BAD),
            (execute(OOF, 21), LARGE),
            (mismatch, BAD),
            (duplicate, BAD),
        ] {
            assert_eq!(
                store.serve(request, owner(), policy(), reject).await,
                Err(status)
            );
        }
    }

    #[tokio::test]
    async fn both_operations_require_the_bound_session_and_object() {
        for (target, rop) in [
            (Target::Store(42), OOF.to_vec()),
            (Target::Inbox(42), rule(MARK_READ, 1)),
        ] {
            for current in [
                scope(2, 2, 3, 4),
                scope(1, 1, 3, 4),
                scope(1, 2, 5, 4),
                scope(1, 2, 3, 6),
            ] {
                assert_eq!(
                    binding(target)
                        .serve(execute(&rop, 22), current, policy(), reject)
                        .await,
                    Err(DENIED)
                );
            }
            let mut wrong_logon = binding(target);
            wrong_logon.logon_id = 8;
            assert_eq!(
                wrong_logon
                    .serve(execute(&rop, 22), owner(), policy(), reject)
                    .await,
                Err(DENIED)
            );
        }
        for target in [Target::Store(43), Target::Inbox(42)] {
            assert_eq!(
                binding(target)
                    .serve(execute(OOF, 22), owner(), policy(), reject)
                    .await,
                Err(DENIED)
            );
        }
    }

    #[tokio::test]
    async fn external_lock_covers_aliases_and_disabled_rules_without_widening_policy() {
        let inbox = binding(Target::Inbox(42));
        for address in ["bob@example.net", "out@example.org", "alice@example.org"] {
            for state in [0, props::ST_ENABLED] {
                let request = execute(&rule(&forward(address), state), 20);
                assert_eq!(
                    inbox.serve(request, owner(), policy(), reject).await,
                    Err(DENIED)
                );
            }
        }
        let local = rule(&forward("bob@example.org"), 1);
        let mut disabled = policy();
        disabled.forwarding = Forwarding::Disabled;
        assert_eq!(
            inbox
                .serve(execute(&local, 20), owner(), disabled, reject)
                .await,
            Err(DENIED)
        );
        let reply = inbox
            .serve(execute(&local, 20), owner(), policy(), async |change| {
                let Change::AddRule(row) = change else {
                    panic!("wrong operation")
                };
                assert_eq!(row.len(), 5);
                assert_eq!(
                    row[2],
                    (props::RULE_ACTIONS, forward("bob@example.org").as_slice())
                );
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(success_rop(&reply), [0x41, 0, 0, 0, 0, 0]);
    }

    fn success_rop(bytes: &[u8]) -> &[u8] {
        let body = bytes.strip_prefix(b"DONE\r\n\r\n").unwrap();
        let frame = mapi::parse_response(mapi::RequestType::Execute, body).unwrap();
        let mapi::Response::Execute {
            flags: 0,
            error_code: 0,
            rop_buffer,
        } = frame.body
        else {
            panic!("unexpected response")
        };
        let (header, rest) = rop_buffer.split_first_chunk::<10>().unwrap();
        let size = u8::try_from(rest.len() + 2).unwrap();
        assert_eq!(header, &[0, 0, 4, 0, size, 0, size, 0, size - 4, 0]);
        rest.strip_suffix(&42u32.to_le_bytes()).unwrap()
    }

    #[tokio::test]
    async fn oof_acknowledges_only_confirmed_writes() {
        let store = binding(Target::Store(42));
        for enabled in [false, true] {
            let mut rop = OOF.to_vec();
            *rop.last_mut().unwrap() = u8::from(enabled);
            let result = store
                .serve(execute(&rop, 22), owner(), policy(), async |change| {
                    assert_eq!(change, Change::SetOof(enabled));
                    Ok(())
                })
                .await;
            let reply = response(result);
            assert_eq!(reply.status(), StatusCode::OK);
            assert_eq!(reply.headers()[header::CONTENT_TYPE], mapi::CONTENT_TYPE);
            assert_eq!(reply.headers()["x-responsecode"], "0");
            let bytes = reply.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(success_rop(&bytes), [0x0a, 0, 0, 0, 0, 0, 0, 0]);
        }
        let failed = store
            .serve(execute(OOF, 22), owner(), policy(), async |_| {
                Err(DispatchError::Unavailable)
            })
            .await;
        assert_eq!(failed, Err(StatusCode::SERVICE_UNAVAILABLE));
    }

    #[tokio::test]
    async fn invalid_policy_or_ambiguous_row_never_reaches_dispatch() {
        let inbox = binding(Target::Inbox(42));
        let mut invalid = policy();
        invalid.internal_domains = &["*.example.org"];
        let valid = rule(MARK_READ, 1);
        assert_eq!(
            inbox
                .serve(execute(&valid, 20), owner(), invalid, reject)
                .await,
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
        for (extra, status) in [
            (&[3, 0, 0x77, 0x66, 0, 0, 0, 0][..], BAD), // duplicate RuleState
            (&[2, 1, 0x84, 0x66, 2, 0, 1], BAD),        // short provider data
            (&[0x14, 0, 0x74, 0x66, 1, 0, 0, 0, 0, 0, 0, 0], DENIED), // RuleId
        ] {
            let mut rop = valid.clone();
            rop[7] = 6;
            rop.extend(extra);
            assert_eq!(
                inbox
                    .serve(execute(&rop, 20), owner(), policy(), reject)
                    .await,
                Err(status)
            );
        }
    }

    #[tokio::test]
    async fn rejects_invalid_values_truncated_rows_and_trailing_operations() {
        let mut invalid = OOF.to_vec();
        *invalid.last_mut().unwrap() = 2;
        assert_eq!(
            binding(Target::Store(42))
                .serve(execute(&invalid, 22), owner(), policy(), reject)
                .await,
            Err(BAD)
        );
        let inbox = binding(Target::Inbox(42));
        let valid = rule(MARK_READ, 1);
        for end in 0..valid.len() {
            assert!(inbox
                .serve(execute(&valid[..end], 20), owner(), policy(), reject)
                .await
                .is_err());
        }
        let mut replace_all = valid.clone();
        replace_all[3] = 1;
        let mut trailing = valid;
        trailing.extend(OOF);
        for rop in [replace_all, trailing, rule(MARK_READ, 2)] {
            assert_eq!(
                inbox
                    .serve(execute(&rop, 20), owner(), policy(), reject)
                    .await,
                Err(BAD)
            );
        }
    }
}
