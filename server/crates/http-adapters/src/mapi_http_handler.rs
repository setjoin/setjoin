//! Opt-in MS-OXCMAPIHTTP mailbox adapter. The host authenticates the
//! caller and binds the mailbox and session before dispatch.
#![forbid(unsafe_code)]

use crate::{mapi_dispatch as dispatch, Body};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{header, header::HeaderValue, HeaderMap, Method, Request, Response, StatusCode};
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_contracts::authority::AuthorityKey;
use setjoin_http_wire::{
    input::read_body, mapi_emsmdb_rop_table as table, mapi_freebusy as fb, mapi_http,
    mapi_notification as notify, mapi_rop, mapi_rop_bounds as bounds, mapi_rop_codec as rop,
    mapi_submit_message::ROP_SUBMIT_MESSAGE,
};

#[derive(Default)]
pub struct MapiHttpHandler {
    pub enabled: bool,
}

/// The DN, correlation fields and object handles are untrusted protocol data.
pub struct ValidatedRequest<'a> {
    pub headers: mapi_http::Headers<'a>,
    pub frame: mapi_http::Frame<'a, mapi_http::Request<'a>>,
    /// Decoded core ROPs. Other mailbox operations are validated separately
    /// and dispatched via the original Execute frame.
    pub rops: Option<&'a mapi_rop::RopBuffer<mapi_rop::RopRequest<'a>>>,
}

impl MapiHttpHandler {
    /// Supply the verified mailbox from the host's admission gate. Dispatch
    /// owns session and operation permissions and returns the result of
    /// `mapi_http::encode_response` without HTTP or DONE metadata.
    pub async fn handle(
        &self,
        request: Request<Body>,
        mailbox: Option<&MailboxPrincipal>,
        dispatch: impl AsyncFnOnce(
            &MailboxPrincipal,
            ValidatedRequest<'_>,
        ) -> Result<Vec<u8>, mapi_http::Error>,
    ) -> Response<Body> {
        if !self.enabled {
            return refusal(StatusCode::NOT_FOUND);
        }
        let Some(mailbox) = mailbox else {
            return refusal(StatusCode::UNAUTHORIZED);
        };
        authenticated(request, async move |operation| {
            dispatch(mailbox, operation).await
        })
        .await
    }

    /// The gateway supplies a live transport, never a list of handles to
    /// retire. Only this path can validate a cascade from an earlier Execute.
    pub(crate) async fn handle_execute(
        &self,
        request: Request<Body>,
        mailbox: &MailboxPrincipal,
        current: AuthorityKey,
        binding: dispatch::MapiBinding<'_>,
        execute: impl AsyncFnOnce(
            &MailboxPrincipal,
            dispatch::Scope<'_>,
            dispatch::Operation<'_>,
        ) -> Result<dispatch::Reply<'static>, dispatch::DispatchError>,
    ) -> Response<Body> {
        if !self.enabled {
            return refusal(StatusCode::NOT_FOUND);
        }
        authenticated_with(request, async move |_, check| {
            binding
                .dispatch_execute(mailbox, current, execute, check)
                .await
        })
        .await
    }
}

fn validate_headers(headers: &HeaderMap) -> Result<mapi_http::Headers<'_>, StatusCode> {
    if headers.len() > mapi_http::MAX_HEADERS {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    // Iterating every value preserves duplicates for the singleton checks.
    let mut fields = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let value = value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
        if name == header::CONTENT_TYPE
            && !value
                .trim_ascii()
                .eq_ignore_ascii_case(mapi_http::CONTENT_TYPE)
        {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        fields.push((name.as_str(), value));
    }
    mapi_http::validate_headers(&fields).map_err(|error| match error {
        mapi_http::Error::LimitExceeded => StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
        mapi_http::Error::MissingHeader("Content-Type") => StatusCode::UNSUPPORTED_MEDIA_TYPE,
        _ => StatusCode::BAD_REQUEST,
    })
}

async fn authenticated(
    request: Request<Body>,
    dispatch: impl AsyncFnOnce(ValidatedRequest<'_>) -> Result<Vec<u8>, mapi_http::Error>,
) -> Response<Body> {
    authenticated_with(request, async move |operation, check| {
        let reply = dispatch(operation).await?;
        check.validate(&reply, None).map(|(response, _)| response)
    })
    .await
}

async fn authenticated_with(
    mut request: Request<Body>,
    dispatch: impl AsyncFnOnce(
        ValidatedRequest<'_>,
        ReplyCheck<'_>,
    ) -> Result<Response<Body>, mapi_http::Error>,
) -> Response<Body> {
    if request.method() != Method::POST {
        return refusal(StatusCode::METHOD_NOT_ALLOWED);
    }
    let fields = std::mem::take(request.headers_mut());
    let headers = match validate_headers(&fields) {
        Ok(headers) => headers,
        Err(status) => return refusal(status),
    };
    let kind = headers.request_type;
    let Ok(request_id) = HeaderValue::from_str(headers.request_id) else {
        return refusal(StatusCode::BAD_REQUEST);
    };
    let allow_chunked = request.version() == hyper::Version::HTTP_11;
    let declared = match crate::mapi_emsmdb_adapter::frame_length(&fields, allow_chunked) {
        Ok(Some(n)) if n > mapi_http::MAX_FRAME_BYTES => {
            return refusal(StatusCode::PAYLOAD_TOO_LARGE)
        }
        Ok(length) => length,
        Err(status) => return refusal(status),
    };
    let bytes = match read_body(&mut request, mapi_http::MAX_FRAME_BYTES).await {
        Ok(bytes) if declared.is_some_and(|n| n != bytes.len()) => {
            return refusal(StatusCode::BAD_REQUEST)
        }
        Ok(bytes) => Bytes::from(bytes),
        Err(413) => return refusal(StatusCode::PAYLOAD_TOO_LARGE),
        Err(_) => return refusal(StatusCode::BAD_REQUEST),
    };
    let frame = match mapi_http::parse_request(kind, &bytes) {
        Ok(frame) => frame,
        Err(mapi_http::Error::LimitExceeded) => return refusal(StatusCode::PAYLOAD_TOO_LARGE),
        Err(_) => return refusal(StatusCode::BAD_REQUEST),
    };
    let (chain, mailbox_batch, max_out) = match frame.body {
        mapi_http::Request::Execute {
            flags,
            rop_buffer,
            max_rop_out,
        } => {
            let max_out = max_rop_out as usize;
            match bounds::decode_execute(rop_buffer, max_rop_out) {
                Ok(chain) => (Some(chain), None, max_out),
                Err(bounds::Error::Wire(mapi_rop::RopError::UnknownOpcode(
                    rop::ROP_GET_PROPERTIES_SPECIFIC
                    | CREATE_MESSAGE
                    | ROP_SUBMIT_MESSAGE
                    | SET_COLUMNS
                    | QUERY_ROWS
                    | notify::ROP_REGISTER_NOTIFICATION,
                ))) => {
                    let Some(batch) = MailboxBatch::decode(rop_buffer, flags) else {
                        return refusal(StatusCode::BAD_REQUEST);
                    };
                    (None, Some(batch), max_out)
                }
                Err(_) => return refusal(StatusCode::BAD_REQUEST),
            }
        }
        _ => (None, None, 0),
    };
    let operation = ValidatedRequest {
        headers,
        frame,
        rops: chain.as_ref().map(bounds::RopChain::input),
    };
    let check = ReplyCheck {
        fields: &fields,
        bytes: &bytes,
        kind,
        request_id,
        chain: chain.as_ref(),
        mailbox_batch,
        max_out,
    };
    dispatch(operation, check)
        .await
        .unwrap_or_else(|_| refusal(StatusCode::INTERNAL_SERVER_ERROR))
}

/// Consumed once by either the byte-only callback or the locked transport.
pub(crate) struct ReplyCheck<'a> {
    fields: &'a HeaderMap,
    bytes: &'a Bytes,
    kind: mapi_http::RequestType,
    request_id: HeaderValue,
    chain: Option<&'a bounds::RopChain<'a>>,
    mailbox_batch: Option<MailboxBatch<'a>>,
    max_out: usize,
}

impl ReplyCheck<'_> {
    /// Forward exactly the bounded bytes that yielded this check. The
    /// gateway already dechunked the body and verified the credential.
    pub(crate) fn execute_request(&self) -> Result<Request<Body>, mapi_http::Error> {
        if self.kind != mapi_http::RequestType::Execute {
            return Err(mapi_http::Error::InvalidStatus);
        }
        let mut post = Request::post("/mapi/emsmdb/")
            .body(
                Full::new(Bytes::clone(self.bytes))
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .map_err(|_| mapi_http::Error::InvalidHeader)?;
        let headers = post.headers_mut();
        headers.clone_from(self.fields);
        headers.remove(header::COOKIE);
        headers.remove(header::TRANSFER_ENCODING);
        headers.remove(header::CONTENT_LENGTH);
        Ok(post)
    }

    pub(crate) fn validate(
        self,
        reply: &[u8],
        retained: Option<(&[bounds::RetainedHandle], &[bounds::RetainedHandle])>,
    ) -> Result<(Response<Body>, bool), mapi_http::Error> {
        let Self {
            kind,
            request_id,
            chain,
            mailbox_batch,
            max_out,
            ..
        } = self;
        let parsed = mapi_http::parse_response(kind, reply)?;
        let mut publish = false;
        if let mapi_http::Response::Execute {
            error_code,
            rop_buffer,
            flags,
        } = parsed.body
        {
            if rop_buffer.len() > max_out
                || (error_code == 0x047d && (flags != 0 || !rop_buffer.is_empty()))
            {
                return Err(mapi_http::Error::InvalidStatus);
            }
            if error_code == 0 || !rop_buffer.is_empty() {
                let valid = match (chain, mailbox_batch) {
                    (Some(chain), None) => match retained {
                        Some((before, after)) => chain
                            .preflight_retained_rgb_out(rop_buffer, before, after)
                            .is_ok(),
                        None => chain.preflight_rgb_out(rop_buffer).is_ok(),
                    },
                    (None, Some(batch)) => batch.check_reply(rop_buffer).is_some(),
                    _ => false,
                };
                if !valid {
                    return Err(mapi_http::Error::InvalidStatus);
                }
                publish = error_code == 0;
            }
        }
        // The gateway callback carries only the binary frame. EMSMDB signals
        // ContextNotFound with MAPI_E_END_OF_SESSION in the failure status.
        let code = match (kind, parsed.body) {
            (
                mapi_http::RequestType::Execute | mapi_http::RequestType::Disconnect,
                mapi_http::Response::Failure {
                    status_code: 0x8004_0200,
                },
            ) => "10",
            _ => "0",
        };
        let request_type = match kind {
            mapi_http::RequestType::Connect => "Connect",
            mapi_http::RequestType::Execute => "Execute",
            mapi_http::RequestType::Disconnect => "Disconnect",
        };
        // A completed operation has no intermediate PROCESSING records.
        let mut reply = response(StatusCode::OK, [b"DONE\r\n\r\n".as_slice(), reply].concat());
        let headers = reply.headers_mut();
        headers.insert("x-requestid", request_id);
        headers.insert("x-requesttype", HeaderValue::from_static(request_type));
        headers.insert("x-responsecode", HeaderValue::from_static(code));
        Ok((reply, publish))
    }
}

const CREATE_MESSAGE: u8 = 0x06;
const SET_COLUMNS: u8 = 0x12;
const QUERY_ROWS: u8 = 0x15;

// These operations are outside mapi_rop::RopCode. Keep the request schema
// through dispatch because property rows omit their types and message writes
// have different handle effects. EMSMDB still resolves and authorizes handles.
struct MailboxBatch<'a> {
    handles: Vec<u32>,
    operation: MailboxOperation<'a>,
}

enum MailboxOperation<'a> {
    Properties(Vec<rop::Request<'a>>),
    Write { opcode: u8, index: u8 },
    SetColumns,
    QueryRows { count: u16 },
    Register { index: u8 },
}

// parse_request/parse_response already checked RPC sizes and LAST placement.
// Like the core decoder, accept only a single plain final block.
fn mailbox_buffer(rgb: &[u8]) -> Option<(&[u8], Vec<u32>)> {
    let (header, payload) = rgb.split_first_chunk::<8>()?;
    if !header.starts_with(&[0, 0, 4, 0]) || payload.len() > mapi_rop::MAX_BUFFER_SIZE {
        return None;
    }
    let (size, rest) = payload.split_first_chunk::<2>()?;
    let list_len = usize::from(u16::from_le_bytes(*size)).checked_sub(2)?;
    let (list, table) = rest.split_at_checked(list_len)?;
    let (entries, trailing) = table.as_chunks::<4>();
    if !trailing.is_empty() || entries.len() > mapi_rop::MAX_HANDLES {
        return None;
    }
    Some((
        list,
        entries.iter().copied().map(u32::from_le_bytes).collect(),
    ))
}

impl<'a> MailboxBatch<'a> {
    fn decode(rgb: &'a [u8], flags: u32) -> Option<Self> {
        let (list, handles) = mailbox_buffer(rgb)?;
        if handles.contains(&0) {
            return None;
        }
        let assigned = |index: u8| {
            handles
                .get(usize::from(index))
                .is_some_and(|&h| h != mapi_rop::EMPTY_HANDLE)
        };
        // Table operations address one existing table in slot zero.
        let table_target = flags == 0
            && matches!(handles.as_slice(), [h] if *h != 0 && *h != mapi_rop::EMPTY_HANDLE);
        // Never admit a valid prefix of a longer list.
        let operation = match list {
            [SET_COLUMNS, _, 0, 0, lo, hi, tags @ ..] if table_target => {
                let count = usize::from(u16::from_le_bytes([*lo, *hi]));
                if !(1..=table::MAX_COLUMNS).contains(&count) || tags.len() != 4 * count {
                    return None;
                }
                MailboxOperation::SetColumns
            }
            [QUERY_ROWS, _, 0, 0 | 1, 0 | 1, lo, hi] if table_target => {
                let count = u16::from_le_bytes([*lo, *hi]);
                if count > table::MAX_PAGE_ROWS {
                    return None;
                }
                MailboxOperation::QueryRows { count }
            }
            [notify::ROP_REGISTER_NOTIFICATION, ..] if flags == 0 => {
                let request = notify::RopRegisterNotification::decode(list).ok()?;
                let index = request.output_handle_index;
                if !assigned(request.input_handle_index)
                    || handles.get(usize::from(index)) != Some(&mapi_rop::EMPTY_HANDLE)
                {
                    return None;
                }
                MailboxOperation::Register { index }
            }
            [CREATE_MESSAGE, _, input, output, _, _, folder @ .., 0]
                if flags == 0
                    && assigned(*input)
                    && handles.get(usize::from(*output)) == Some(&mapi_rop::EMPTY_HANDLE)
                    && u64::from_le_bytes(folder.try_into().ok()?) != 0 =>
            {
                MailboxOperation::Write {
                    opcode: CREATE_MESSAGE,
                    index: *output,
                }
            }
            [ROP_SUBMIT_MESSAGE, _, input, 0] if flags == 0 && assigned(*input) => {
                MailboxOperation::Write {
                    opcode: ROP_SUBMIT_MESSAGE,
                    index: *input,
                }
            }
            _ => {
                let requests = rop::decode_requests(list).ok()?;
                let mut available: Vec<_> = handles
                    .iter()
                    .map(|&h| h != mapi_rop::EMPTY_HANDLE)
                    .collect();
                for request in &requests {
                    let (input, output) = property_slots(request);
                    if let Some(index) = input {
                        if !*available.get(index)? {
                            return None;
                        }
                    }
                    if let Some(index) = output {
                        if std::mem::replace(available.get_mut(index)?, true) {
                            return None;
                        }
                    }
                }
                MailboxOperation::Properties(requests)
            }
        };
        Some(Self { handles, operation })
    }

    fn check_reply(self, rgb: &[u8]) -> Option<()> {
        let (list, handles) = mailbox_buffer(rgb)?;
        let mut expected = self.handles;
        if handles.len() != expected.len() {
            return None;
        }
        match self.operation {
            MailboxOperation::SetColumns => {
                // The synchronous table adapter returns TableStatusComplete.
                if list != [SET_COLUMNS, 0, 0, 0, 0, 0, 0] {
                    return None;
                }
            }
            MailboxOperation::QueryRows { count } => {
                let [QUERY_ROWS, 0, 0, 0, 0, 0, 0..=2, lo, hi, rows @ ..] = list else {
                    return None;
                };
                let returned = u16::from_le_bytes([*lo, *hi]);
                // Only the bound EMSMDB table knows the projection. Each
                // untagged PropertyRow needs a flag and at least one value.
                if returned > count
                    || rows.len() > table::MAX_ROW_DATA_BYTES
                    || rows.len() < 2 * usize::from(returned)
                    || (returned == 0 && !rows.is_empty())
                    || rows.first().is_some_and(|&flag| flag > 1)
                {
                    return None;
                }
            }
            MailboxOperation::Register { index } => {
                let reply = notify::RopRegisterNotificationResponse::decode(list).ok()?;
                if reply.output_handle_index != index {
                    return None;
                }
                if reply.return_value == 0 {
                    assign_handle(&mut expected, &handles, usize::from(index))?;
                }
            }
            MailboxOperation::Properties(requests) => {
                let replies = match rop::decode_responses(list, &requests) {
                    Ok(replies) => replies,
                    Err(rop::Error::UnsupportedPropertyType(_)) if expected == handles => {
                        return check_free_busy(&requests, list);
                    }
                    Err(_) => return None,
                };
                for (request, reply) in requests.iter().zip(replies) {
                    if matches!(
                        reply,
                        rop::Response::Failure(_) | rop::Response::WrongServer { .. }
                    ) {
                        continue;
                    }
                    // A failed producer cannot supply a later successful read.
                    let (input, output) = property_slots(request);
                    if let Some(index) = input {
                        if *expected.get(index)? == mapi_rop::EMPTY_HANDLE {
                            return None;
                        }
                    }
                    if matches!(reply, rop::Response::OpenFolder { ghost: Some(_), .. }) {
                        continue;
                    }
                    if let Some(index) = output {
                        assign_handle(&mut expected, &handles, index)?;
                    }
                }
            }
            MailboxOperation::Write { opcode, index } => {
                let rest = list.strip_prefix(&[opcode, index])?;
                let (result, data) = rest.split_first_chunk::<4>()?;
                if u32::from_le_bytes(*result) != 0 {
                    return (data.is_empty() && handles == expected).then_some(());
                }
                if opcode == CREATE_MESSAGE {
                    let mid = data.strip_prefix(&[1])?;
                    if u64::from_le_bytes(mid.try_into().ok()?) == 0 {
                        return None;
                    }
                    assign_handle(&mut expected, &handles, usize::from(index))?;
                } else {
                    // Submission retires the selected draft and any aliases.
                    if !data.is_empty()
                        || *handles.get(usize::from(index))? != mapi_rop::EMPTY_HANDLE
                    {
                        return None;
                    }
                    return handles
                        .iter()
                        .zip(expected)
                        .all(|(&new, old)| new == old || new == mapi_rop::EMPTY_HANDLE)
                        .then_some(());
                }
            }
        }
        (handles == expected).then_some(())
    }
}

fn property_slots(request: &rop::Request<'_>) -> (Option<usize>, Option<usize>) {
    match *request {
        rop::Request::Logon {
            output_handle_index,
            ..
        } => (None, Some(output_handle_index.into())),
        rop::Request::OpenFolder {
            input_handle_index,
            output_handle_index,
            ..
        } => (
            Some(input_handle_index.into()),
            Some(output_handle_index.into()),
        ),
        rop::Request::GetPropertiesSpecific {
            input_handle_index, ..
        } => (Some(input_handle_index.into()), None),
    }
}

fn assign_handle(expected: &mut [u32], handles: &[u32], index: usize) -> Option<()> {
    let handle = *handles.get(index)?;
    if handle == 0 || handle == mapi_rop::EMPTY_HANDLE || expected.contains(&handle) {
        return None;
    }
    *expected.get_mut(index)? = handle;
    Some(())
}

// The mailbox adapter encodes paired schedule properties as a standard
// multivalue row, outside the scalar types in mapi_rop_codec.
fn check_free_busy(requests: &[rop::Request<'_>], list: &[u8]) -> Option<()> {
    let [rop::Request::GetPropertiesSpecific {
        input_handle_index,
        property_tags,
        ..
    }] = requests
    else {
        return None;
    };
    let [months, events] = property_tags.as_slice() else {
        return None;
    };
    let tag = |t: &rop::PropertyTag| (u32::from(t.property_id) << 16) | u32::from(t.property_type);
    let row = list.strip_prefix(&[
        rop::ROP_GET_PROPERTIES_SPECIFIC,
        *input_handle_index,
        0,
        0,
        0,
        0,
        0,
    ])?;
    let (count, rest) = row.split_first_chunk::<4>()?;
    let n = usize::try_from(u32::from_le_bytes(*count)).ok()?;
    if n > fb::MAX_BLOCKS {
        return None;
    }
    let (values, rest) = rest.split_at_checked(4 * n)?;
    let mut rest = rest.strip_prefix(count)?;
    let mut blocks = Vec::with_capacity(n);
    for _ in 0..n {
        let (size, data) = rest.split_first_chunk::<2>()?;
        let (block, tail) = data.split_at_checked(usize::from(u16::from_le_bytes(*size)))?;
        blocks.push(block.to_vec());
        rest = tail;
    }
    if !rest.is_empty() {
        return None;
    }
    fb::decode(&fb::EncodedFreeBusy {
        months_tag: tag(months),
        months: values.to_vec(),
        events_tag: tag(events),
        events: blocks,
    })
    .ok()?;
    Some(())
}

pub(crate) fn refusal(status: StatusCode) -> Response<Body> {
    response(status, Vec::new())
}

fn response(status: StatusCode, bytes: Vec<u8>) -> Response<Body> {
    let mut response = Response::new(
        Full::new(Bytes::from(bytes))
            .map_err(|never| match never {})
            .boxed(),
    );
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if status == StatusCode::OK {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(mapi_http::CONTENT_TYPE),
        );
    } else if status != StatusCode::NOT_FOUND {
        headers.insert("x-responsecode", HeaderValue::from_static("1"));
    }
    if status == StatusCode::UNAUTHORIZED {
        headers.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
        );
    } else if status == StatusCode::METHOD_NOT_ALLOWED {
        headers.insert(header::ALLOW, HeaderValue::from_static("POST"));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use mapi_http::{encode_response, Frame, Response as Reply};

    fn request(kind: &str, body: Vec<u8>) -> Request<Body> {
        Request::post("/")
            .header("X-RequestType", kind)
            .header("X-ClientInfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
            .header("X-RequestId", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23")
            .header("X-ClientApplication", "Outlook/16.0.1234.5678")
            .header(header::CONTENT_TYPE, "Application/MAPI-HTTP")
            .body(
                Full::new(Bytes::from(body))
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap()
    }

    async fn refused(response: Response<Body>, status: u16) {
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        if status == 401 {
            assert_eq!(
                response.headers()[header::WWW_AUTHENTICATE],
                "Negotiate, Bearer realm=\"mailserver\""
            );
        } else {
            assert!(!response.headers().contains_key(header::WWW_AUTHENTICATE));
        }
        if status == 404 {
            assert!(!response.headers().contains_key("x-responsecode"));
        } else {
            assert_eq!(response.headers()["x-responsecode"], "1");
        }
        assert!(!response.headers().contains_key(header::CONTENT_TYPE));
        assert!(response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }

    async fn reject(request: Request<Body>, status: u16) {
        let response = authenticated(request, async |_| panic!("unexpected dispatch")).await;
        if status == 405 {
            assert_eq!(response.headers()[header::ALLOW], "POST");
        }
        refused(response, status).await;
    }

    #[tokio::test]
    async fn disabled_and_unauthenticated_requests_stop_before_validation() {
        for (handler, status) in [
            (MapiHttpHandler::default(), 404),
            (MapiHttpHandler { enabled: true }, 401),
        ] {
            let mut req = request("Invalid", vec![]);
            req.headers_mut()
                .insert("x-user-id", HeaderValue::from_static("1"));
            let response = handler
                .handle(req, None, async |_, _| panic!("unexpected dispatch"))
                .await;
            refused(response, status).await;
        }
    }

    #[tokio::test]
    async fn post_requires_single_valid_bounded_headers() {
        let valid = || request("Disconnect", vec![0; 4]);
        let mut req = valid();
        *req.method_mut() = Method::GET;
        reject(req, 405).await;
        for name in [
            "x-clientinfo",
            "x-requestid",
            "x-requesttype",
            "x-clientapplication",
            "content-type",
        ] {
            let mut req = valid();
            req.headers_mut().remove(name);
            reject(req, if name == "content-type" { 415 } else { 400 }).await;
            let mut req = valid();
            let value = req.headers()[name].clone();
            req.headers_mut().append(name, value);
            reject(req, 400).await;
        }
        for (name, value, status) in [
            ("x-requestid", "bad", 400),
            ("x-requesttype", "Bind", 400),
            ("content-type", "application/mapi-http-extra", 415),
        ] {
            let mut req = valid();
            req.headers_mut()
                .insert(name, HeaderValue::from_static(value));
            reject(req, status).await;
        }
        let mut req = valid();
        for _ in 0..mapi_http::MAX_HEADERS {
            req.headers_mut()
                .append("extra", HeaderValue::from_static("a"));
        }
        reject(req, 431).await;
    }

    #[tokio::test]
    async fn validates_framing_before_dispatch_or_execute_forwarding() {
        for length in ["3", "5", "+4"] {
            let mut req = request("Disconnect", vec![0; 4]);
            req.headers_mut()
                .insert(header::CONTENT_LENGTH, HeaderValue::from_static(length));
            reject(req, 400).await;
        }
        let mut req = execute(512);
        req.headers_mut().insert(
            header::CONTENT_LENGTH,
            HeaderValue::from(mapi_http::MAX_FRAME_BYTES + 1),
        );
        reject(req, 413).await;
        for (name, value) in [
            (header::CONTENT_LENGTH, "4"),
            (header::TRANSFER_ENCODING, "chunked"),
            (header::CONTENT_ENCODING, "gzip"),
            (header::TRAILER, "x-requestid"),
        ] {
            let mut req = request("Disconnect", vec![0; 4]);
            req.headers_mut()
                .insert(header::CONTENT_LENGTH, HeaderValue::from_static("4"));
            req.headers_mut()
                .append(name, HeaderValue::from_static(value));
            reject(req, 400).await;
        }
        let mut req = request("Disconnect", vec![0; 4]);
        req.headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("4"));
        let reply = authenticated(req, async |_| encode(Reply::Disconnect { error_code: 0 })).await;
        assert_eq!(completed(reply).await, [0; 12]);
    }

    // One RopRelease targeting slot zero, followed by its handle table.
    fn execute(max_out: u32) -> Request<Body> {
        let mut bytes = vec![
            0, 0, 0, 0, 17, 0, 0, 0, 0, 0, 4, 0, 9, 0, 9, 0, 5, 0, 1, 7, 0, 42, 0, 0, 0,
        ];
        bytes.extend(max_out.to_le_bytes());
        bytes.extend([0; 4]);
        request("Execute", bytes)
    }

    #[tokio::test]
    async fn rejects_bad_frames_and_invalid_inner_rops_before_dispatch() {
        reject(request("Connect", vec![0; 20]), 400).await;
        reject(request("Disconnect", vec![0; 5]), 400).await;
        reject(
            request("Execute", vec![0; mapi_http::MAX_FRAME_BYTES + 1]),
            413,
        )
        .await;
        reject(execute(u32::MAX), 413).await;
        // Valid RPC_HEADER_EXT, but RopSize exceeds the two-byte payload.
        let invalid = vec![
            0, 0, 0, 0, 10, 0, 0, 0, 0, 0, 4, 0, 2, 0, 2, 0, 3, 0, 64, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert!(mapi_http::parse_request(mapi_http::RequestType::Execute, &invalid).is_ok());
        reject(request("Execute", invalid), 400).await;
    }

    fn encode(body: Reply<'_>) -> Result<Vec<u8>, mapi_http::Error> {
        encode_response(&Frame {
            body,
            auxiliary: vec![],
        })
    }

    fn rgb(list: &[u8], handles: &[u32]) -> Vec<u8> {
        let rop_size = u16::try_from(2 + list.len()).unwrap();
        let size = rop_size + u16::try_from(4 * handles.len()).unwrap();
        let mut rgb = vec![0, 0, 4, 0];
        for word in [size, size, rop_size] {
            rgb.extend(word.to_le_bytes());
        }
        rgb.extend_from_slice(list);
        rgb.extend(handles.iter().copied().flat_map(u32::to_le_bytes));
        rgb
    }

    fn mailbox_request(input: &[u8], max_rop_out: u32) -> Request<Body> {
        let bytes = mapi_http::encode_request(&Frame {
            body: mapi_http::Request::Execute {
                flags: 0,
                rop_buffer: input,
                max_rop_out,
            },
            auxiliary: vec![],
        })
        .unwrap();
        request("Execute", bytes)
    }

    async fn exchange(input: &[u8], output: &[u8], max_out: u32) -> Response<Body> {
        authenticated(mailbox_request(input, max_out), async |op| {
            assert!(matches!(
                op.frame.body,
                mapi_http::Request::Execute { rop_buffer, .. } if rop_buffer == input
            ));
            encode(Reply::Execute {
                error_code: 0,
                flags: 0,
                rop_buffer: output,
            })
        })
        .await
    }

    const GET: &[u8] = &[7, 4, 0, 0, 0, 1, 0, 1, 0, 3, 0, 1, 0x36];
    const ROW: &[u8] = &[7, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0];
    const CREATE: &[u8] = &[6, 4, 0, 1, 0xe4, 4, 9, 0, 0, 0, 0, 0, 0, 0, 0];
    const CREATED: &[u8] = &[6, 1, 0, 0, 0, 0, 1, 11, 0, 0, 0, 0, 0, 0, 0];
    const SUBMIT: &[u8] = &[0x32, 4, 0, 0];
    const SUBMITTED: &[u8] = &[0x32, 0, 0, 0, 0, 0];
    const COLUMNS: &[u8] = &[0x12, 4, 0, 0, 1, 0, 3, 0, 1, 0x36];
    const COLUMNS_SET: &[u8] = &[0x12, 0, 0, 0, 0, 0, 0];
    const QUERY: &[u8] = &[0x15, 4, 0, 0, 1, 1, 0];
    const ROWS: &[u8] = &[0x15, 0, 0, 0, 0, 0, 2, 1, 0, 0, 12, 0, 0, 0];
    const REGISTER: &[u8] = &[0x29, 4, 0, 1, 0x3e, 0, 1];
    const REGISTERED: &[u8] = &[0x29, 1, 0, 0, 0, 0];
    const FOLDER: &[u8] = &[2, 4, 0, 1, 9, 0, 0, 0, 0, 0, 0, 0, 0];
    const OPENED: &[u8] = &[2, 1, 0, 0, 0, 0, 1, 0];
    const GHOST: &[u8] = &[2, 1, 0, 0, 0, 0, 1, 1, 1, 0, 1, 0, b'a', 0];

    #[tokio::test]
    async fn core_replies_match_every_record_and_the_final_table() {
        let e = mapi_rop::EMPTY_HANDLE;
        let table = [5, 4, 1, 2, 0];
        let rows = [5, 2, 0, 0, 0, 0, 7, 0, 0, 0];
        let input = rgb(&[FOLDER, &table].concat(), &[42, e, e]);
        let success = [OPENED, &rows].concat();
        let output = rgb(&success, &[42, 43, 44]);
        completed(exchange(&input, &output, output.len() as u32).await).await;
        refused(
            exchange(&input, &output, output.len() as u32 - 1).await,
            500,
        )
        .await;
        let failed = [2, 1, 1, 0, 0, 0];
        let dependent_error = [5, 2, 0xb9, 4, 0, 0];
        completed(
            exchange(
                &input,
                &rgb(&[failed, dependent_error].concat(), &[42, e, e]),
                512,
            )
            .await,
        )
        .await;
        for bad in [
            rgb(OPENED, &[42, 43, 44]),
            rgb(&[success.as_slice(), &rows].concat(), &[42, 43, 44]),
            rgb(&[&rows[..], OPENED].concat(), &[42, 43, 44]),
            rgb(
                &[OPENED, &[5, 1, 0, 0, 0, 0, 7, 0, 0, 0]].concat(),
                &[42, 43, 44],
            ),
            rgb(
                &[OPENED, &[4, 2, 0, 0, 0, 0, 7, 0, 0, 0]].concat(),
                &[42, 43, 44],
            ),
            rgb(&[&failed[..], &rows].concat(), &[42, e, 44]),
            rgb(&[failed, dependent_error].concat(), &[42, 43, e]),
            rgb(&success, &[41, 43, 44]),
            rgb(&success, &[42, e, 44]),
            rgb(&success, &[42, 43, 0]),
            rgb(&success, &[42, 42, 44]),
            rgb(&success, &[42, 43, 43]),
            rgb(&success, &[42, 43, 44, e]),
        ] {
            refused(exchange(&input, &bad, 512).await, 500).await;
        }
    }

    #[tokio::test]
    async fn release_has_no_record_and_clears_only_retired_handles() {
        let e = mapi_rop::EMPTY_HANDLE;
        let input = rgb(&[FOLDER, &[1, 4, 1]].concat(), &[42, e]);
        let released = rgb(OPENED, &[42, e]);
        completed(exchange(&input, &released, released.len() as u32).await).await;
        for bad in [
            rgb(&[], &[42, e]),
            rgb(OPENED, &[42, 43]),
            rgb(OPENED, &[e, e]),
            rgb(&[OPENED, &[1, 1, 0, 0, 0, 0]].concat(), &[42, e]),
        ] {
            refused(exchange(&input, &bad, 512).await, 500).await;
        }
        for handles in [&[42][..], &[e, e], &[]] {
            refused(
                exchange(&rgb(&[1, 4, 0], &[42]), &rgb(&[], handles), 512).await,
                500,
            )
            .await;
        }
        // The logon and its child are created and retired within one Execute.
        let mut logon = vec![0xfe, 4, 0];
        logon.extend([0; 11]);
        let input = rgb(&[&logon[..], FOLDER, &[1, 4, 0]].concat(), &[e, e, 47]);
        let mut reply = vec![0xfe, 0, 0, 0, 0, 0];
        reply.extend([0; 1 + 13 * 8 + 2 + 16 + 16]);
        reply.extend(OPENED);
        completed(exchange(&input, &rgb(&reply, &[e, e, 47]), 512).await).await;
        for handles in [[e, 43, 47], [e, e, e], [42, e, 47]] {
            refused(exchange(&input, &rgb(&reply, &handles), 512).await, 500).await;
        }
    }

    #[tokio::test]
    async fn ghost_referrals_keep_empty_slots_in_core_and_property_batches() {
        let e = mapi_rop::EMPTY_HANDLE;
        for (request, reply) in [
            (FOLDER.to_vec(), GHOST.to_vec()),
            ([FOLDER, GET].concat(), [GHOST, ROW].concat()),
        ] {
            let input = rgb(&request, &[42, e]);
            let out = rgb(&reply, &[42, e]);
            completed(exchange(&input, &out, out.len() as u32).await).await;
            refused(exchange(&input, &rgb(&reply, &[42, 43]), 512).await, 500).await;
        }
        let mut get = GET.to_vec();
        get[2] = 1;
        let mut row = ROW.to_vec();
        row[1] = 1;
        let input = rgb(&[FOLDER, &get].concat(), &[42, e]);
        refused(
            exchange(&input, &rgb(&[GHOST, &row].concat(), &[42, e]), 512).await,
            500,
        )
        .await;
        completed(
            exchange(
                &input,
                &rgb(&[GHOST, &[7, 1, 0xb9, 4, 0, 0]].concat(), &[42, e]),
                512,
            )
            .await,
        )
        .await;
        completed(exchange(&input, &rgb(&[OPENED, &row].concat(), &[42, 43]), 512).await).await;
        let input = rgb(&[FOLDER, &[5, 4, 1, 2, 0]].concat(), &[42, e, e]);
        let invalid = rgb(
            &[GHOST, &[5, 2, 0, 0, 0, 0, 7, 0, 0, 0]].concat(),
            &[42, e, 43],
        );
        refused(exchange(&input, &invalid, 512).await, 500).await;
    }

    #[tokio::test]
    async fn short_execute_budget_allows_an_empty_protocol_failure_only() {
        let reply = authenticated(execute(0), async |_| {
            encode(Reply::Execute {
                error_code: 0x047d,
                flags: 0,
                rop_buffer: &[],
            })
        })
        .await;
        let bytes = completed(reply).await;
        assert!(matches!(
            mapi_http::parse_response(mapi_http::RequestType::Execute, &bytes)
                .unwrap()
                .body,
            Reply::Execute {
                error_code: 0x047d,
                rop_buffer: [],
                ..
            }
        ));
        let wrong = rgb(&[], &[42]);
        let reply = authenticated(execute(512), async |_| {
            encode(Reply::Execute {
                error_code: 0x047d,
                flags: 0,
                rop_buffer: &wrong,
            })
        })
        .await;
        refused(reply, 500).await;
    }

    #[tokio::test]
    async fn buffer_too_small_never_carries_flags_or_valid_rop_effects() {
        let e = mapi_rop::EMPTY_HANDLE;
        for (input, valid) in [
            (rgb(&[1, 4, 0], &[42]), rgb(&[], &[e])),
            (rgb(FOLDER, &[42, e]), rgb(OPENED, &[42, 43])),
            (rgb(CREATE, &[42, e]), rgb(CREATED, &[42, 43])),
        ] {
            completed(exchange(&input, &valid, 512).await).await;
            for (flags, rop_buffer) in [(0, valid.as_slice()), (1, &[][..]), (1, valid.as_slice())]
            {
                let response = authenticated(mailbox_request(&input, 512), async |_| {
                    encode(Reply::Execute {
                        error_code: 0x047d,
                        flags,
                        rop_buffer,
                    })
                })
                .await;
                refused(response, 500).await;
            }
            let response = authenticated(mailbox_request(&input, 0), async |_| {
                encode(Reply::Execute {
                    error_code: 0x047d,
                    flags: 0,
                    rop_buffer: &[],
                })
            })
            .await;
            let payload = completed(response).await;
            assert!(matches!(
                mapi_http::parse_response(mapi_http::RequestType::Execute, &payload)
                    .unwrap()
                    .body,
                Reply::Execute {
                    error_code: 0x047d,
                    flags: 0,
                    rop_buffer: []
                }
            ));
        }
    }

    #[tokio::test]
    async fn byte_only_release_cannot_claim_incoming_descendants() {
        let e = mapi_rop::EMPTY_HANDLE;
        let input = rgb(&[1, 4, 0], &[42, 43, 50]);
        completed(exchange(&input, &rgb(&[], &[e, 43, 50]), 512).await).await;
        for forged in [[e, e, 50], [e, 43, e], [e, e, e]] {
            refused(exchange(&input, &rgb(&[], &forged), 512).await, 500).await;
        }
        let input = rgb(&[FOLDER, &[1, 4, 0]].concat(), &[42, e]);
        refused(exchange(&input, &rgb(OPENED, &[e, e]), 512).await, 500).await;
    }

    #[tokio::test]
    async fn retained_execute_forwards_exact_bounded_frame_and_rejects_a_substituted_result() {
        let input = rgb(&[1, 4, 0], &[42, 43, 50]);
        let bytes = mapi_http::encode_request(&Frame {
            body: mapi_http::Request::Execute {
                flags: 0,
                rop_buffer: &input,
                max_rop_out: 512,
            },
            auxiliary: vec![mapi_http::AuxBlock {
                version: 1,
                kind: 2,
                data: &[3, 4],
            }],
        })
        .unwrap();
        for (name, value) in [
            (
                header::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            ),
            (header::CONTENT_LENGTH, HeaderValue::from(bytes.len())),
        ] {
            let mut post = request("Execute", bytes.clone());
            post.headers_mut().insert(name, value);
            check_retained_execute(post, &bytes).await;
        }
    }

    async fn check_retained_execute(mut request: Request<Body>, bytes: &[u8]) {
        request
            .headers_mut()
            .insert(header::COOKIE, HeaderValue::from_static("unused=1"));
        let response = authenticated_with(request, async |_, check| {
            let post = check.execute_request()?;
            assert_eq!(post.uri().path(), "/mapi/emsmdb/");
            for name in [
                header::COOKIE,
                header::TRANSFER_ENCODING,
                header::CONTENT_LENGTH,
            ] {
                assert!(!post.headers().contains_key(name));
            }
            assert_eq!(post.into_body().collect().await.unwrap().to_bytes(), bytes);
            let before = [
                bounds::RetainedHandle {
                    handle: 42,
                    logon: 4,
                    root: true,
                },
                bounds::RetainedHandle {
                    handle: 43,
                    logon: 4,
                    root: false,
                },
                bounds::RetainedHandle {
                    handle: 50,
                    logon: 5,
                    root: true,
                },
            ];
            let output = rgb(&[], &[mapi_rop::EMPTY_HANDLE; 3]);
            let reply = encode(Reply::Execute {
                error_code: 0,
                flags: 0,
                rop_buffer: &output,
            })?;
            check
                .validate(&reply, Some((&before, &before[2..])))
                .map(|(response, _)| response)
        })
        .await;
        refused(response, 500).await;
    }

    #[tokio::test]
    async fn execute_forwards_mailbox_rops_and_checks_the_reply_budget() {
        let empty = mapi_rop::EMPTY_HANDLE;
        for (input, output) in [
            (rgb(GET, &[42]), rgb(ROW, &[42])),
            (rgb(CREATE, &[42, empty]), rgb(CREATED, &[42, 43])),
            (rgb(SUBMIT, &[43]), rgb(SUBMITTED, &[empty])),
            (rgb(COLUMNS, &[42]), rgb(COLUMNS_SET, &[42])),
            (rgb(QUERY, &[42]), rgb(ROWS, &[42])),
            (
                rgb(QUERY, &[42]),
                rgb(&[0x15, 0, 0, 0, 0, 0, 2, 0, 0], &[42]),
            ),
            (rgb(REGISTER, &[42, empty]), rgb(REGISTERED, &[42, 43])),
        ] {
            let limit = output.len() as u32;
            let body = completed(exchange(&input, &output, limit).await).await;
            let frame = mapi_http::parse_response(mapi_http::RequestType::Execute, &body).unwrap();
            assert!(
                matches!(frame.body, Reply::Execute { rop_buffer, .. } if rop_buffer == output)
            );
            refused(exchange(&input, &output, limit - 1).await, 500).await;
        }
    }

    #[tokio::test]
    async fn property_reads_can_depend_on_a_successful_logon() {
        let mut logon = vec![0xfe, 4, 0];
        logon.extend([0; 11]); // public logon, no ESSDN
        logon.extend_from_slice(GET);
        let input = rgb(&logon, &[mapi_rop::EMPTY_HANDLE]);
        let mut reply = vec![0xfe, 0, 0, 0, 0, 0];
        reply.extend([0; 1 + 13 * 8 + 2 + 16 + 16]);
        reply.extend_from_slice(ROW);
        completed(exchange(&input, &rgb(&reply, &[42]), 512).await).await;

        let failed = [&[0xfe, 0, 1, 0, 0, 0][..], ROW].concat();
        refused(exchange(&input, &rgb(&failed, &[42]), 512).await, 500).await;
    }

    #[tokio::test]
    async fn free_busy_property_rows_require_paired_months_and_events() {
        let get = [
            7, 4, 0, 0, 0, 1, 0, 2, 0, 3, 0x10, 0x53, 0x68, 2, 0x11, 0x54, 0x68,
        ];
        let input = rgb(&get, &[42]);
        let mut row = vec![7, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0];
        row.extend(fb::pack_year_month(2026, 12).unwrap().to_le_bytes());
        row.extend([1, 0, 0, 0, 4, 0, 15, 0, 60, 0]);
        completed(exchange(&input, &rgb(&row, &[42]), 512).await).await;
        row[15] = 2;
        refused(exchange(&input, &rgb(&row, &[42]), 512).await, 500).await;
    }

    #[tokio::test]
    async fn malformed_mailbox_rops_stop_before_dispatch() {
        let empty = mapi_rop::EMPTY_HANDLE;
        for input in [
            rgb(&[1, 4, 0], &[empty]),
            rgb(&[1, 4, 0], &[0]),
            rgb(&[1, 4, 0, 1, 4, 0], &[42]),
            rgb(&FOLDER.repeat(mapi_rop::MAX_ROPS + 1), &[42, empty]),
            rgb(GET, &[0]),
            rgb(&GET[..GET.len() - 1], &[42]),
            rgb(GET, &[empty]),
            rgb(CREATE, &[42]),
            rgb(CREATE, &[42, 43]),
            rgb(&[CREATE, SUBMIT].concat(), &[42, empty]),
            rgb(SUBMIT, &[empty]),
            rgb(&[0x32, 4, 0, 1], &[43]),
            rgb(&[0x33, 4, 0, 0], &[43]),
            rgb(&COLUMNS[..9], &[42]),
            rgb(COLUMNS, &[empty]),
            rgb(&[COLUMNS, QUERY].concat(), &[42]),
            rgb(QUERY, &[42, 43]),
            rgb(&[0x15, 4, 0, 2, 1, 1, 0], &[42]),
            rgb(&[0x15, 4, 0, 0, 1, 1, 1], &[42]),
            rgb(&REGISTER[..6], &[42, empty]),
            rgb(REGISTER, &[empty, empty]),
            rgb(REGISTER, &[42, 43]),
        ] {
            reject(mailbox_request(&input, 512), 400).await;
        }
    }

    #[tokio::test]
    async fn mailbox_replies_must_match_the_request_and_handle_table() {
        let empty = mapi_rop::EMPTY_HANDLE;
        for (input, output) in [
            (rgb(GET, &[42]), rgb(&ROW[..ROW.len() - 1], &[42])),
            (rgb(GET, &[42]), rgb(ROW, &[43])),
            (rgb(GET, &[42]), rgb(SUBMITTED, &[empty])),
            (rgb(CREATE, &[42, empty]), rgb(CREATED, &[42, empty])),
            (rgb(CREATE, &[42, empty]), rgb(&CREATED[..7], &[42, 43])),
            (rgb(SUBMIT, &[43]), rgb(SUBMITTED, &[43])),
            (rgb(SUBMIT, &[43]), rgb(&[0x32, 1, 0, 0, 0, 0], &[empty])),
            (rgb(COLUMNS, &[42]), rgb(COLUMNS_SET, &[43])),
            (rgb(COLUMNS, &[42]), rgb(&COLUMNS_SET[..6], &[42])),
            (rgb(QUERY, &[42]), rgb(COLUMNS_SET, &[42])),
            (rgb(QUERY, &[42]), rgb(&ROWS[..9], &[42])),
            (
                rgb(QUERY, &[42]),
                rgb(&[0x15, 0, 0, 0, 0, 0, 1, 2, 0, 0, 1, 0, 1], &[42]),
            ),
            (rgb(REGISTER, &[42, empty]), rgb(REGISTERED, &[42, empty])),
            (rgb(REGISTER, &[42, empty]), rgb(REGISTERED, &[42, 42])),
            (
                rgb(REGISTER, &[42, empty]),
                rgb(&[0x29, 0, 0, 0, 0, 0], &[42, 43]),
            ),
        ] {
            refused(exchange(&input, &output, 512).await, 500).await;
        }
    }

    #[tokio::test]
    async fn failed_or_malformed_replies_never_reach_the_client() {
        for reply in [
            Err(mapi_http::Error::InvalidStatus),
            Ok(vec![0; 11]),
            Ok(vec![0; 13]),
            Ok(vec![0; mapi_http::MAX_FRAME_BYTES + 1]),
        ] {
            let response =
                authenticated(request("Disconnect", vec![0; 4]), async move |_| reply).await;
            refused(response, 500).await;
        }
    }

    async fn completed(response: Response<Body>) -> Vec<u8> {
        assert_eq!(response.status(), 200);
        assert!(!response.headers().contains_key(header::WWW_AUTHENTICATE));
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()["x-responsecode"], "0");
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            mapi_http::CONTENT_TYPE
        );
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        bytes.strip_prefix(b"DONE\r\n\r\n").unwrap().to_vec()
    }

    #[tokio::test]
    async fn context_not_found_preserves_correlation_and_failure_frame() {
        for (mut req, kind, status_code, code) in [
            (execute(64), "Execute", 0x8004_0200, "10"),
            (
                request("Disconnect", vec![0; 4]),
                "Disconnect",
                0x8004_0200,
                "10",
            ),
            (execute(64), "Execute", 1, "0"),
        ] {
            req.headers_mut()
                .insert("x-request-id", HeaderValue::from_static("http-id"));
            let response =
                authenticated(req, async |_| encode(Reply::Failure { status_code })).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()["x-responsecode"], code);
            assert_eq!(response.headers()["x-requesttype"], kind);
            assert_eq!(
                response.headers()["x-requestid"],
                "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23"
            );
            assert!(!response.headers().contains_key("x-request-id"));
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(
                bytes.strip_prefix(b"DONE\r\n\r\n").unwrap(),
                encode(Reply::Failure { status_code }).unwrap()
            );
        }
    }

    #[tokio::test]
    async fn connect_and_disconnect_return_complete_protocol_replies() {
        let mut bytes = b"/o=A\0".to_vec();
        bytes.extend([0; 20]);
        let response = authenticated(request("Connect", bytes), async |op| {
            assert!(matches!(
                op.frame.body,
                mapi_http::Request::Connect {
                    user_dn: "/o=A",
                    ..
                }
            ));
            assert!(op.rops.is_none());
            encode(Reply::Connect {
                error_code: 0,
                polls_max: 10,
                retry_count: 3,
                retry_delay: 5,
                dn_prefix: "",
                display_name: String::new(),
            })
        })
        .await;
        assert_eq!(response.headers()["x-requesttype"], "Connect");
        assert_eq!(
            response.headers()["x-requestid"],
            "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23"
        );
        let body = completed(response).await;
        assert!(mapi_http::parse_response(mapi_http::RequestType::Connect, &body).is_ok());
        let response = authenticated(request("Disconnect", vec![0; 4]), async |op| {
            assert_eq!(op.frame.body, mapi_http::Request::Disconnect);
            assert!(op.rops.is_none());
            encode(Reply::Disconnect { error_code: 0 })
        })
        .await;
        assert_eq!(completed(response).await, [0; 12]);
    }

    #[tokio::test]
    async fn execute_checks_both_rop_buffers_and_honors_max_rop_out() {
        let out = mapi_rop::encode_rgb_out(&[], &[mapi_rop::EMPTY_HANDLE]).unwrap();
        let limit = out.len() as u32;
        for max in [limit, limit - 1] {
            let response = authenticated(execute(max), async |op| {
                let input = op.rops.unwrap();
                assert_eq!(input.handles, [42]);
                assert_eq!(input.rops[0].opcode, mapi_rop::RopCode::Release);
                encode(Reply::Execute {
                    error_code: 0,
                    flags: 0,
                    rop_buffer: &out,
                })
            })
            .await;
            if max == limit {
                let body = completed(response).await;
                let parsed =
                    mapi_http::parse_response(mapi_http::RequestType::Execute, &body).unwrap();
                assert!(
                    matches!(parsed.body, Reply::Execute { rop_buffer, .. } if rop_buffer == out)
                );
            } else {
                refused(response, 500).await;
            }
        }
        let response = authenticated(execute(64), async |_| {
            encode(Reply::Execute {
                error_code: 0,
                flags: 0,
                rop_buffer: &[0, 0, 4, 0, 2, 0, 2, 0, 3, 0],
            })
        })
        .await;
        refused(response, 500).await;
    }
}
