//! Opt-in EWS SOAP 1.1 admission. The host supplies a verified mailbox
//! principal and the implementation of each admitted operation.
#![forbid(unsafe_code)]

use std::future::Future;

use http_body_util::{BodyExt, Collected, Full, Limited};
use hyper::body::Body as _;
use hyper::header::{self, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use quick_xml::events::{BytesRef, BytesStart, Event};
use quick_xml::name::{Namespace, ResolveResult};
use quick_xml::NsReader;
use setjoin_authz::principals::{MailboxAuthority, MailboxPrincipal};
use setjoin_contracts::ids::Generation;
use setjoin_http_wire::ews_dispatch::{self, Operation, Route};
use setjoin_http_wire::ews_soap::{self, SoapError};
use setjoin_http_wire::{
    ews_availability, ews_batch_item_ops, ews_create_item as item, ews_sync_hierarchy, input,
    response,
};

use crate::ews_dispatch::NotificationStream;
use crate::ews_oof_adapter::EwsRequest;
use crate::{Body, BoxError, RequestContext};

#[derive(Default)]
pub struct EwsHandler {
    pub enabled: bool,
}

impl EwsHandler {
    /// Dispatch only the operation identified by the SOAP body. The caller
    /// must validate operation fields and authorize access to each target.
    pub async fn handle<'a, F>(
        &self,
        request: Request<Body>,
        principal: Option<&'a MailboxPrincipal>,
        ctx: &RequestContext,
        request_id: &str,
        dispatch: impl FnOnce(&'a MailboxPrincipal, Operation, Vec<u8>) -> F,
    ) -> Response<Body>
    where
        F: Future<Output = Response<Body>>,
    {
        if !self.enabled {
            return response::empty_response(StatusCode::NOT_FOUND, ctx.identity.proto, request_id);
        }
        let Some(principal) = principal else {
            return unauthorized(ctx, request_id, []);
        };
        let authority = principal.authority();
        // A sender may submit without a content grant. The selected operation
        // must still pass its own check before the callback sees any request.
        if principal.generation() == Generation(0)
            || !(authority.can_read() || authority.can_send_as())
        {
            return refusal(StatusCode::FORBIDDEN, ctx, request_id);
        }
        handle_authenticated(
            request,
            authority,
            principal.mailbox().get(),
            ctx,
            request_id,
            |operation, body| dispatch(principal, operation, body),
        )
        .await
    }
}

fn unauthorized<'a>(
    ctx: &RequestContext,
    request_id: &str,
    challenges: impl IntoIterator<Item = &'a HeaderValue>,
) -> Response<Body> {
    let mut reply =
        response::empty_response(StatusCode::UNAUTHORIZED, ctx.identity.proto, request_id);
    let headers = reply.headers_mut();
    for challenge in challenges {
        if !challenge.as_bytes().trim_ascii().is_empty() {
            headers.append(header::WWW_AUTHENTICATE, challenge.clone());
        }
    }
    if !headers.contains_key(header::WWW_AUTHENTICATE) {
        headers.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
        );
    }
    reply
}

const BAD: StatusCode = StatusCode::BAD_REQUEST;
// Carry field validation separately through both status-based dispatchers.
// SOAP clients still receive HTTP 400 for either kind of invalid input.
const SCHEMA: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;
const SOAP: &[u8] = b"http://schemas.xmlsoap.org/soap/envelope/";
const MESSAGES: &[u8] = b"http://schemas.microsoft.com/exchange/services/2006/messages";
const TYPES: &[u8] = b"http://schemas.microsoft.com/exchange/services/2006/types";

/// Preserve the exact message whose disposition was authorized. Other
/// adapters own their field decoding and must receive the original entity.
pub(super) enum Target {
    Adapter(Operation),
    Decoded(EwsRequest<'static>),
}

/// Apply the same grant policy before either gateway calls its host. The
/// account binding comes from the sealed principal, never a SOAP sender.
pub(super) fn authorize_operation(
    authority: &MailboxAuthority,
    operation: Operation,
    body: &[u8],
) -> Result<Target, StatusCode> {
    let allowed = match operation {
        _ if operation.route() == Route::Delegate => authority.is_owner(),
        _ if operation.route() == Route::Batch => authority.can_mutate(),
        Operation::UpdateFolder
        | Operation::SetUserOofSettings
        | Operation::Subscribe
        | Operation::Unsubscribe
        | Operation::GetStreamingEvents => authority.is_owner(),
        Operation::SendItem => authority.can_send_as(),
        // The item codec below selects the required grant from MessageDisposition.
        Operation::CreateItem => authority.can_mutate() || authority.can_send_as(),
        // Polling still requires the host to verify the subscription binding.
        Operation::GetEvents
        | Operation::GetFolder
        | Operation::GetUserOofSettings
        | Operation::FindConversation
        | Operation::GetConversationItems
        | Operation::GetUserAvailability => authority.can_read(),
        _ => operation.route() == Route::Read && authority.can_read(),
    };
    if !allowed {
        return Err(StatusCode::FORBIDDEN);
    }
    match operation {
        Operation::CreateItem | Operation::SendItem => {
            let request = item::decode_request(body).map_err(|_| SCHEMA)?;
            // Only the item codec interprets MessageDisposition. A draft
            // grant cannot authorize either submission mode (V025).
            let allowed = match (&request, operation) {
                (
                    item::Request::CreateItem {
                        disposition: item::MessageDisposition::SaveOnly,
                        ..
                    },
                    Operation::CreateItem,
                ) => authority.can_mutate(),
                (item::Request::CreateItem { .. }, Operation::CreateItem)
                | (item::Request::SendItem { .. }, Operation::SendItem) => authority.can_send_as(),
                _ => return Err(BAD),
            };
            if !allowed {
                return Err(StatusCode::FORBIDDEN);
            }
            Ok(Target::Decoded(EwsRequest::CreateItem(request)))
        }
        Operation::GetUserAvailability => {
            let request = ews_availability::decode_request(body).map_err(|_| SCHEMA)?;
            Ok(Target::Decoded(EwsRequest::Availability(request)))
        }
        _ => Ok(Target::Adapter(operation)),
    }
}

fn bounded_count(raw: &[u8], limit: u32) -> Result<(), StatusCode> {
    if !raw.iter().all(u8::is_ascii_digit) {
        return Err(BAD);
    }
    let count = std::str::from_utf8(raw)
        .map_err(|_| BAD)?
        .parse::<u32>()
        .map_err(|_| BAD)?;
    (1..=limit).contains(&count).then_some(()).ok_or(BAD)
}

/// The mailbox classifier permits only numeric and predefined XML references.
pub(super) fn decode_xml_reference(reference: &BytesRef<'_>) -> Result<char, StatusCode> {
    if let Some(ch) = reference.resolve_char_ref().map_err(|_| BAD)? {
        return Ok(ch);
    }
    let name = reference.decode().map_err(|_| BAD)?;
    quick_xml::escape::resolve_xml_entity(&name)
        .and_then(|value| value.chars().next())
        .ok_or(BAD)
}

fn check_unresolved_entry(xml: &mut NsReader<&[u8]>) -> Result<(), StatusCode> {
    const MAX_NAME_BYTES: usize = 256;
    let mut remaining = MAX_NAME_BYTES;
    let mut nonblank = false;
    loop {
        match xml.read_event().map_err(|_| BAD)? {
            Event::Text(text) => {
                remaining = remaining.checked_sub(text.len()).ok_or(BAD)?;
                nonblank |= !text.decode().map_err(|_| BAD)?.trim().is_empty();
            }
            Event::GeneralRef(reference) => {
                // Count '&' and ';' too. Each allowed reference decodes to a
                // single character whose UTF-8 length fits its raw spelling.
                remaining = remaining.checked_sub(reference.len() + 2).ok_or(BAD)?;
                nonblank |= !decode_xml_reference(&reference)?.is_whitespace();
            }
            Event::End(_) if nonblank => return Ok(()),
            _ => return Err(BAD),
        }
    }
}

fn check_read_id(tag: &BytesStart<'_>, name: &[u8]) -> Result<(), StatusCode> {
    let required: &[u8] = match name {
        b"OccurrenceItemId" => b"RecurringMasterId",
        b"RecurringMasterItemId" => b"OccurrenceId",
        _ => b"Id",
    };
    let mut has_id = false;
    let mut has_index = false;
    for attr in tag.attributes() {
        let attr = attr.map_err(|_| BAD)?;
        if attr.key.as_namespace_binding().is_some() {
            continue;
        }
        match attr.key.as_ref() {
            b"InstanceIndex" if name == b"OccurrenceItemId" => {
                bounded_count(&attr.value, i32::MAX as u32)?;
                has_index = true;
            }
            key if key == required || key == b"ChangeKey" => {
                if attr.value.is_empty() || attr.value.len() > 1024 {
                    return Err(BAD);
                }
                let value = attr
                    .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                    .map_err(|_| BAD)?;
                if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    return Err(BAD);
                }
                has_id |= key == required;
            }
            _ => return Err(BAD),
        }
    }
    if !has_id || (name == b"OccurrenceItemId" && !has_index) {
        return Err(BAD);
    }
    Ok(())
}

/// Consume one nonempty, flat list. The enclosing reader counts the container
/// and adds the returned child count to the same document-wide element budget.
fn check_id_list(xml: &mut NsReader<&[u8]>, operation: Operation) -> Result<usize, StatusCode> {
    let mut count = 0;
    loop {
        match xml.read_resolved_event().map_err(|_| BAD)? {
            (ns, Event::Start(tag)) if ns == ResolveResult::Bound(Namespace(TYPES)) => {
                let name = tag.local_name().into_inner();
                let allowed = match operation {
                    Operation::GetItem => matches!(
                        name,
                        b"ItemId" | b"OccurrenceItemId" | b"RecurringMasterItemId"
                    ),
                    Operation::ResolveNames => {
                        matches!(name, b"FolderId" | b"DistinguishedFolderId")
                    }
                    _ => false,
                };
                if !allowed || count >= ews_batch_item_ops::MAX_BATCH_ITEMS {
                    return Err(BAD);
                }
                check_read_id(&tag, name)?;
                if !matches!(xml.read_event(), Ok(Event::End(_))) {
                    return Err(BAD);
                }
                count += 1;
            }
            (_, Event::Text(text)) if text.trim_ascii().is_empty() => {}
            (_, Event::End(_)) if count > 0 => return Ok(count),
            _ => return Err(BAD),
        }
    }
}

/// Host reads have no intervening adapter. Bound their work before handing
/// over the original bytes. The host still validates shapes, cursors and IDs.
fn check_read_limits(operation: Operation, body: &[u8]) -> Result<(), StatusCode> {
    const MAX_ELEMENTS: usize = 256;
    const MAX_CHANGES: u32 = 512;

    let mut xml = NsReader::from_reader(body);
    xml.config_mut().expand_empty_elements = true;
    xml.resolver_mut().set_max_declarations_per_element(64);
    let mut depth = 0usize;
    let mut in_body = false;
    let mut elements = 0;
    let mut ids = 0;
    let mut has_name = false;
    let mut has_changes = false;
    let mut has_page = false;
    loop {
        match xml.read_event().map_err(|_| BAD)? {
            Event::Start(tag) => {
                elements += 1;
                if elements > MAX_ELEMENTS {
                    return Err(BAD);
                }
                depth += 1;
                let (ns, local) = xml.resolver().resolve_element(tag.name());
                let name = local.into_inner();
                if depth == 2 {
                    in_body = ns == ResolveResult::Bound(Namespace(SOAP)) && name == b"Body";
                }
                if !in_body || depth < 4 {
                    continue;
                }
                if operation == Operation::ResolveNames
                    || (operation == Operation::GetItem && name == b"ItemIds")
                {
                    if depth != 4 || ns != ResolveResult::Bound(Namespace(MESSAGES)) || has_name {
                        return Err(BAD);
                    }
                    for attr in tag.attributes() {
                        if attr.map_err(|_| BAD)?.key.as_namespace_binding().is_none() {
                            return Err(BAD);
                        }
                    }
                    match (operation, name) {
                        (Operation::GetItem, b"ItemIds")
                        | (Operation::ResolveNames, b"ParentFolderIds")
                            if ids == 0 =>
                        {
                            ids = check_id_list(&mut xml, operation)?;
                            elements += ids;
                            if elements > MAX_ELEMENTS {
                                return Err(BAD);
                            }
                        }
                        (Operation::ResolveNames, b"UnresolvedEntry") => {
                            check_unresolved_entry(&mut xml)?;
                            has_name = true;
                        }
                        _ => return Err(BAD),
                    }
                    depth -= 1;
                    continue;
                }
                // GetItem IDs are only legal in the direct ItemIds list above.
                if matches!(name, b"OccurrenceItemId" | b"RecurringMasterItemId") {
                    return Err(BAD);
                }
                if matches!(name, b"ItemId" | b"FolderId" | b"DistinguishedFolderId") {
                    if ns != ResolveResult::Bound(Namespace(TYPES))
                        || operation == Operation::GetItem
                    {
                        return Err(BAD);
                    }
                    check_read_id(&tag, name)?;
                    ids += 1;
                    if ids > ews_batch_item_ops::MAX_BATCH_ITEMS {
                        return Err(BAD);
                    }
                    continue;
                }
                for attr in tag.attributes() {
                    let attr = attr.map_err(|_| BAD)?;
                    if attr.key.as_namespace_binding().is_none()
                        && attr.key.local_name().as_ref() == b"MaxEntriesReturned"
                    {
                        let find_view = matches!(
                            (operation, name),
                            (
                                Operation::FindItem,
                                b"IndexedPageItemView"
                                    | b"FractionalPageItemView"
                                    | b"CalendarView"
                                    | b"ContactsView"
                            ) | (
                                Operation::FindFolder,
                                b"IndexedPageFolderView" | b"FractionalPageFolderView"
                            )
                        );
                        if attr.key.as_ref() != b"MaxEntriesReturned"
                            || has_page
                            || !find_view
                            || depth != 4
                            || ns != ResolveResult::Bound(Namespace(MESSAGES))
                        {
                            return Err(BAD);
                        }
                        bounded_count(&attr.value, ews_sync_hierarchy::MAX_PAGE_SIZE)?;
                        has_page = true;
                    }
                }
                if name == b"MaxChangesReturned" {
                    if operation != Operation::SyncFolderItems
                        || has_changes
                        || depth != 4
                        || ns != ResolveResult::Bound(Namespace(MESSAGES))
                    {
                        return Err(BAD);
                    }
                    let Event::Text(value) = xml.read_event().map_err(|_| BAD)? else {
                        return Err(BAD);
                    };
                    bounded_count(&value, MAX_CHANGES)?;
                    if !matches!(xml.read_event(), Ok(Event::End(_))) {
                        return Err(BAD);
                    }
                    has_changes = true;
                    depth -= 1;
                }
            }
            Event::Text(text) if in_body && depth == 3 && !text.trim_ascii().is_empty() => {
                return Err(BAD);
            }
            Event::GeneralRef(_) if in_body && depth == 3 => return Err(BAD),
            Event::End(_) => depth = depth.checked_sub(1).ok_or(BAD)?,
            Event::Eof => break,
            _ => {}
        }
    }
    if (operation == Operation::GetItem && ids == 0)
        || (operation == Operation::ResolveNames && !has_name)
        || (operation == Operation::SyncFolderItems && !has_changes)
    {
        return Err(BAD);
    }
    Ok(())
}

// A SOAP version error must remain distinct from a host's HTTP status.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Refusal {
    Status(StatusCode),
    InvalidServerVersion,
}

impl From<StatusCode> for Refusal {
    fn from(status: StatusCode) -> Self {
        Self::Status(status)
    }
}

/// Both HTTP entry points validate the same framing before routing.
pub(super) async fn read_operation(
    request: &mut Request<Body>,
) -> Result<(Operation, Vec<u8>), Refusal> {
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED.into());
    }
    let headers = request.headers();
    let unsupported = StatusCode::UNSUPPORTED_MEDIA_TYPE;
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    let media = types
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or(unsupported)?;
    let (mime, parameter) = media
        .split_once(';')
        .map_or((media, None), |(mime, param)| (mime, Some(param.trim())));
    if headers.contains_key(header::CONTENT_ENCODING)
        || types.next().is_some()
        || !mime.trim().eq_ignore_ascii_case("text/xml")
        || parameter.is_some_and(|v| {
            !v.eq_ignore_ascii_case("charset=utf-8") && !v.eq_ignore_ascii_case("charset=\"utf-8\"")
        })
    {
        return Err(unsupported.into());
    }
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let length = if let Some(raw) = lengths.next() {
        let text = raw.to_str().map_err(|_| BAD)?;
        if lengths.next().is_some()
            || headers.contains_key(header::TRANSFER_ENCODING)
            || text.is_empty()
            || !text.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(BAD.into());
        }
        Some(
            text.parse::<usize>()
                .ok()
                .filter(|&n| n <= ews_soap::MAX_BODY_BYTES)
                .ok_or(StatusCode::PAYLOAD_TOO_LARGE)?,
        )
    } else {
        None
    };
    let body = input::read_body(request, ews_soap::MAX_BODY_BYTES)
        .await
        .map_err(|status| {
            if status == 413 {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                BAD
            }
        })?;
    if length.is_some_and(|n| n != body.len()) {
        return Err(BAD.into());
    }
    let operation = ews_dispatch::classify(&body).map_err(|error| match error {
        ews_dispatch::Error::MailboxScope => StatusCode::FORBIDDEN.into(),
        ews_dispatch::Error::Soap(SoapError::UnsupportedOperation) => {
            StatusCode::NOT_IMPLEMENTED.into()
        }
        ews_dispatch::Error::Soap(SoapError::TooLarge) => StatusCode::PAYLOAD_TOO_LARGE.into(),
        ews_dispatch::Error::Soap(SoapError::InvalidEnvelope) => SCHEMA.into(),
        ews_dispatch::Error::Soap(SoapError::InvalidServerVersion) => Refusal::InvalidServerVersion,
        ews_dispatch::Error::Soap(_) => BAD.into(),
        _ => StatusCode::INTERNAL_SERVER_ERROR.into(),
    })?;
    if operation.route() == Route::Read {
        check_read_limits(operation, &body).map_err(|_| SCHEMA)?;
    }
    Ok((operation, body))
}

pub(super) fn refusal(
    reason: impl Into<Refusal>,
    ctx: &RequestContext,
    request_id: &str,
) -> Response<Body> {
    let status = match reason.into() {
        Refusal::Status(status) => status,
        Refusal::InvalidServerVersion => {
            return soap_fault(BAD, "Client", "ErrorInvalidServerVersion", ctx, request_id);
        }
    };
    let (class, code) = match status {
        BAD => ("Client", "ErrorInvalidRequest"),
        SCHEMA => return soap_fault(BAD, "Client", "ErrorSchemaValidation", ctx, request_id),
        StatusCode::NOT_IMPLEMENTED => ("Client", "ErrorUnsupported"),
        StatusCode::CONFLICT => ("Client", "ErrorIrresolvableConflict"),
        StatusCode::FORBIDDEN => ("Client", "ErrorAccessDenied"),
        status if status.is_server_error() => ("Server", "ErrorInternalServerError"),
        _ => {
            let mut reply = response::empty_response(status, ctx.identity.proto, request_id);
            if status == StatusCode::METHOD_NOT_ALLOWED {
                reply
                    .headers_mut()
                    .insert(header::ALLOW, HeaderValue::from_static("POST"));
            }
            return reply;
        }
    };
    soap_fault(status, class, code, ctx, request_id)
}

fn soap_fault(
    status: StatusCode,
    class: &'static str,
    code: &'static str,
    ctx: &RequestContext,
    request_id: &str,
) -> Response<Body> {
    let xml = format!(
        r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:e="http://schemas.microsoft.com/exchange/services/2006/errors"><s:Body><s:Fault><faultcode>s:{class}</faultcode><faultstring>{code}</faultstring><detail><e:ResponseCode>{code}</e:ResponseCode></detail></s:Fault></s:Body></s:Envelope>"#
    );
    let mut reply = response::plain_response(xml, status, ctx.identity.proto, request_id);
    reply.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/xml; charset=utf-8"),
    );
    reply
}

// Resolve Limited's boxed-error conversion for the concrete HTTP body before
// the collector becomes part of either dispatch future.
fn collect_response(
    body: Body,
) -> impl Future<Output = Result<Collected<bytes::Bytes>, BoxError>> + Send {
    Limited::new(body, ews_soap::MAX_BODY_BYTES).collect()
}

// validate_response checks the complete envelope and operation, but accepts
// success codes too. Never relay a success or mixed result on an HTTP error.
fn only_error_codes(body: &[u8]) -> bool {
    let mut xml = NsReader::from_reader(body);
    xml.config_mut().expand_empty_elements = true;
    xml.resolver_mut().set_max_declarations_per_element(64);
    let mut found = false;
    loop {
        match xml.read_resolved_event() {
            Ok((ns, Event::Start(tag))) => {
                for attr in tag.attributes() {
                    let Ok(attr) = attr else { return false };
                    if attr.key.as_ref() == b"ResponseClass" && attr.value.as_ref() != b"Error" {
                        return false;
                    }
                }
                if tag.local_name().as_ref() == b"ResponseCode" {
                    if ns != ResolveResult::Bound(Namespace(MESSAGES)) {
                        return false;
                    }
                    let Ok(Event::Text(code)) = xml.read_event() else {
                        return false;
                    };
                    if !code.starts_with(b"Error")
                        || code.len() <= 5
                        || !code.iter().all(u8::is_ascii_alphanumeric)
                        || !matches!(xml.read_event(), Ok(Event::End(_)))
                    {
                        return false;
                    }
                    found = true;
                }
            }
            Ok((_, Event::Eof)) => return found,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
}

/// An unavailable callback, missing result or wrong operation must never
/// become a successful SOAP response. Keep live notifications streaming.
pub(super) async fn finish(
    operation: Operation,
    mut reply: Response<Body>,
    ctx: &RequestContext,
    request_id: &str,
) -> Response<Body> {
    let internal = || refusal(StatusCode::INTERNAL_SERVER_ERROR, ctx, request_id);
    reply
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let status = reply.status();
    let fallback = || match (operation, status) {
        (Operation::GetStreamingEvents, StatusCode::NOT_FOUND) => soap_fault(
            status,
            "Client",
            "ErrorSubscriptionNotFound",
            ctx,
            request_id,
        ),
        (Operation::GetStreamingEvents, StatusCode::CONFLICT) => soap_fault(
            status,
            "Client",
            "ErrorExceededConnectionCount",
            ctx,
            request_id,
        ),
        (_, StatusCode::NOT_FOUND) => refusal(StatusCode::NOT_IMPLEMENTED, ctx, request_id),
        (_, StatusCode::OK) => internal(),
        _ => refusal(status, ctx, request_id),
    };
    match status {
        StatusCode::OK => {}
        StatusCode::UNAUTHORIZED => {
            let challenges = reply.headers().get_all(header::WWW_AUTHENTICATE);
            return unauthorized(ctx, request_id, challenges.iter());
        }
        StatusCode::FORBIDDEN => return fallback(),
        // Expired, revoked and foreign subscriptions must be indistinguishable.
        StatusCode::NOT_FOUND if operation == Operation::GetStreamingEvents => return fallback(),
        status if status.is_client_error() || status.is_server_error() => {
            if reply.body().is_end_stream() {
                return fallback();
            }
        }
        _ => return internal(),
    }
    if status == StatusCode::OK
        && operation.route() == Route::Streaming
        && reply.extensions().get::<NotificationStream>().is_some()
    {
        if reply.body().is_end_stream() {
            return internal();
        }
    } else {
        let body = std::mem::take(reply.body_mut());
        let Ok(collected) = collect_response(body).await else {
            return fallback();
        };
        let bytes = collected.to_bytes();
        if ews_soap::validate_response(&bytes, operation).is_err()
            || (status != StatusCode::OK && !only_error_codes(&bytes))
        {
            return fallback();
        }
        // Full contains exactly the validated XML bytes, with no codings or trailers.
        let headers = reply.headers_mut();
        headers.remove(header::TRANSFER_ENCODING);
        headers.remove(header::TRAILER);
        headers.remove(header::CONTENT_ENCODING);
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(bytes.len()));
        *reply.body_mut() = Full::new(bytes).map_err(|never| match never {}).boxed();
    }
    reply.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/xml; charset=utf-8"),
    );
    reply
}

async fn handle_authenticated<F>(
    mut request: Request<Body>,
    authority: &MailboxAuthority,
    mailbox_id: i64,
    ctx: &RequestContext,
    request_id: &str,
    dispatch: impl FnOnce(Operation, Vec<u8>) -> F,
) -> Response<Body>
where
    F: Future<Output = Response<Body>>,
{
    let (operation, body) = match read_operation(&mut request).await {
        Ok(input) => input,
        Err(reason) => return refusal(reason, ctx, request_id),
    };
    if let Err(status) = authorize_operation(authority, operation, &body) {
        return refusal(status, ctx, request_id);
    }
    // The generic callback need not be EwsDispatchService. Enforce the
    // same batch limits and SaveOnly UpdateItem profile at this boundary.
    if operation.route() == Route::Batch {
        if let Err(error) = ews_batch_item_ops::decode_request(&body, mailbox_id) {
            let status = match error {
                ews_batch_item_ops::Error::MailboxScope => StatusCode::FORBIDDEN,
                ews_batch_item_ops::Error::TooLarge | ews_batch_item_ops::Error::TooManyItems => {
                    StatusCode::PAYLOAD_TOO_LARGE
                }
                _ => SCHEMA,
            };
            return refusal(status, ctx, request_id);
        }
    }
    finish(operation, dispatch(operation, body).await, ctx, request_id).await
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::response_projection::{context, REQUEST_ID};
    use bytes::Bytes;
    use http_body_util::StreamBody;
    use hyper::body::Frame;

    const MAILBOX_ID: i64 = 11;

    fn envelope(name: &str) -> String {
        format!(
            "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
             xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages'>\
             <s:Body><m:{name}/></s:Body></s:Envelope>"
        )
    }

    pub(crate) fn sample(name: &str) -> String {
        let fields = match name {
            "GetFolder" => "<m:GetFolder><m:FolderShape><t:BaseShape>IdOnly</t:BaseShape>\
                <t:AdditionalProperties><t:FieldURI FieldURI='folder:EffectiveRights'/>\
                </t:AdditionalProperties></m:FolderShape><m:FolderIds><t:FolderId Id='f'/>\
                </m:FolderIds></m:GetFolder>",
            "FindFolder" => "<m:FindFolder Traversal='Shallow'><m:FolderShape>\
                <t:BaseShape>IdOnly</t:BaseShape></m:FolderShape><m:ParentFolderIds>\
                <t:DistinguishedFolderId Id='msgfolderroot'/></m:ParentFolderIds></m:FindFolder>",
            "FindItem" => "<m:FindItem Traversal='Shallow'><m:ItemShape>\
                <t:BaseShape>IdOnly</t:BaseShape></m:ItemShape><m:ParentFolderIds>\
                <t:DistinguishedFolderId Id='inbox'/></m:ParentFolderIds></m:FindItem>",
            "GetItem" => "<m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>\
                <m:ItemIds><t:ItemId Id='a'/></m:ItemIds></m:GetItem>",
            "SyncFolderHierarchy" => "<m:SyncFolderHierarchy><m:FolderShape>\
                <t:BaseShape>IdOnly</t:BaseShape></m:FolderShape></m:SyncFolderHierarchy>",
            "SyncFolderItems" => "<m:SyncFolderItems><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape>\
                </m:ItemShape><m:SyncFolderId><t:FolderId Id='f'/></m:SyncFolderId>\
                <m:MaxChangesReturned>25</m:MaxChangesReturned></m:SyncFolderItems>",
            "CreateItem" => "<m:CreateItem MessageDisposition='SaveOnly'><m:Items><t:Message>\
                <t:ToRecipients><t:Mailbox><t:EmailAddress>a@example.org</t:EmailAddress>\
                </t:Mailbox></t:ToRecipients></t:Message></m:Items></m:CreateItem>",
            "MoveItem" => "<m:MoveItem><m:ToFolderId><t:FolderId Id='f'/></m:ToFolderId>\
                <m:ItemIds><t:ItemId Id='a'/></m:ItemIds></m:MoveItem>",
            "CopyItem" => "<m:CopyItem><m:ToFolderId><t:FolderId Id='f'/></m:ToFolderId>\
                <m:ItemIds><t:ItemId Id='a'/></m:ItemIds></m:CopyItem>",
            "UpdateItem" => "<m:UpdateItem ConflictResolution='NeverOverwrite' MessageDisposition='SaveOnly'>\
                <m:ItemChanges><t:ItemChange><t:ItemId Id='a' ChangeKey='v1'/><t:Updates>\
                <t:SetItemField><t:FieldURI FieldURI='message:IsRead'/><t:Message><t:IsRead>true</t:IsRead>\
                </t:Message></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges></m:UpdateItem>",
            "DeleteItem" => "<m:DeleteItem DeleteType='SoftDelete'><m:ItemIds>\
                <t:ItemId Id='a' ChangeKey='v1'/></m:ItemIds></m:DeleteItem>",
            "SendItem" => "<m:SendItem SaveItemToFolder='false'><m:ItemIds>\
                <t:ItemId Id='draft'/></m:ItemIds></m:SendItem>",
            "ResolveNames" => "<m:ResolveNames ReturnFullContactData='false'>\
                <m:UnresolvedEntry>Alice</m:UnresolvedEntry></m:ResolveNames>",
            "GetUserAvailability" | "GetUserAvailabilityRequest" => "<m:GetUserAvailability>\
                <m:MailboxDataArray><t:MailboxData><t:Email><t:Address>a@example.org</t:Address>\
                </t:Email></t:MailboxData></m:MailboxDataArray><t:FreeBusyViewOptions><t:TimeWindow>\
                <t:StartTime>2026-01-01T10:00:00Z</t:StartTime><t:EndTime>2026-01-01T10:30:00Z</t:EndTime>\
                </t:TimeWindow></t:FreeBusyViewOptions></m:GetUserAvailability>",
            _ => return envelope(name),
        };
        envelope("Sample")
            .replace(
                "<s:Body>",
                "<s:Body xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>",
            )
            .replace("<m:Sample/>", fields)
            .replace("GetUserAvailability", name)
    }

    pub(crate) fn success(op: Operation) -> Response<Body> {
        let name = op.name();
        let message = format!(
            "<m:{name}Response><m:ResponseCode>NoError</m:ResponseCode></m:{name}Response>"
        );
        response::plain_response(
            envelope("Reply").replace("<m:Reply/>", &message),
            StatusCode::OK,
            "https",
            REQUEST_ID,
        )
    }

    fn post(body: impl Into<Bytes>) -> Request<Body> {
        let mut request = Request::new(
            Full::new(body.into())
                .map_err(|never| match never {})
                .boxed(),
        );
        *request.method_mut() = Method::POST;
        request
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/xml"));
        request
    }

    fn assert_status(reply: &Response<Body>, status: StatusCode) {
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
    }

    async fn refused(request: Request<Body>, status: StatusCode) -> Response<Body> {
        let reply = handle_authenticated(
            request,
            &MailboxAuthority::Owner,
            MAILBOX_ID,
            &context(),
            REQUEST_ID,
            |_, _| async { Response::new(Body::default()) },
        )
        .await;
        assert_status(&reply, status);
        reply
    }

    #[tokio::test]
    async fn disabled_and_missing_principal_take_precedence_over_parsing() {
        for (handler, status) in [
            (EwsHandler::default(), StatusCode::NOT_FOUND),
            (EwsHandler { enabled: true }, StatusCode::UNAUTHORIZED),
        ] {
            let mut request = post("invalid");
            request.headers_mut().clear();
            let reply = handler
                .handle(request, None, &context(), REQUEST_ID, |_, _, _| async {
                    Response::new(Body::default())
                })
                .await;
            assert_status(&reply, status);
            assert_eq!(
                reply.headers().contains_key(header::WWW_AUTHENTICATE),
                status == StatusCode::UNAUTHORIZED
            );
        }
    }

    #[tokio::test]
    async fn late_401_returns_only_the_challenges_and_an_empty_body() -> Result<(), BoxError> {
        let default: &[&str] = &["Negotiate, Bearer realm=\"mailserver\""];
        let supplied: &[&str] = &["Negotiate", "Bearer realm=\"ews\""];
        for (values, expected) in [
            (supplied, supplied),
            (&[][..], default),
            (&[" "][..], default),
        ] {
            let mut reply = success(Operation::GetItem);
            *reply.status_mut() = StatusCode::UNAUTHORIZED;
            let headers = reply.headers_mut();
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("123"));
            headers.insert(header::RETRY_AFTER, HeaderValue::from_static("3"));
            for &value in values {
                headers.append(header::WWW_AUTHENTICATE, HeaderValue::from_static(value));
            }
            for _ in 0..2 {
                reply = finish(Operation::GetItem, reply, &context(), REQUEST_ID).await;
                assert_status(&reply, StatusCode::UNAUTHORIZED);
                let headers = reply.headers();
                let challenges = headers
                    .get_all(header::WWW_AUTHENTICATE)
                    .iter()
                    .map(HeaderValue::to_str)
                    .collect::<Result<Vec<_>, _>>()?;
                assert_eq!(challenges, expected);
                assert_eq!(headers["x-request-id"], REQUEST_ID);
                assert!(!headers.contains_key(header::RETRY_AFTER));
                if let Some(length) = headers.get(header::CONTENT_LENGTH) {
                    assert_eq!(length, "0");
                }
            }
            assert!(reply.into_body().collect().await?.to_bytes().is_empty());
        }
        Ok(())
    }

    #[tokio::test]
    async fn requires_post_and_one_soap_11_media_type() {
        let mut get = post("");
        *get.method_mut() = Method::GET;
        let reply = refused(get, StatusCode::METHOD_NOT_ALLOWED).await;
        assert_eq!(reply.headers()[header::ALLOW], "POST");

        for types in [
            &[][..],
            &["application/soap+xml"],
            &["application/xml"],
            &["text/xmlx"],
            &["text/xml; charset=utf-16"],
            &["text/xml; charset=utf-8; charset=utf-8"],
            &["text/xml; action=FindItem"],
            &["text/xml", "text/xml"],
        ] {
            let mut request = post("");
            request.headers_mut().clear();
            for value in types {
                request
                    .headers_mut()
                    .append(header::CONTENT_TYPE, HeaderValue::from_static(value));
            }
            refused(request, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;
        }
    }

    #[tokio::test]
    async fn dispatches_the_body_operation_and_prevents_caching() {
        for &(name, operation) in Operation::ELEMENTS {
            let xml = sample(name);
            let mut request = post(xml.clone());
            request.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("Text/XML; Charset=\"UTF-8\""),
            );
            let reply = handle_authenticated(
                request,
                &MailboxAuthority::Owner,
                MAILBOX_ID,
                &context(),
                REQUEST_ID,
                |op, body| async move {
                    assert_eq!(op, operation);
                    assert_eq!(body, xml.as_bytes());
                    let mut reply = success(op);
                    reply
                        .headers_mut()
                        .insert(header::CACHE_CONTROL, HeaderValue::from_static("public"));
                    reply
                },
            )
            .await;
            assert_status(&reply, StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn oof_checks_mandatory_headers_before_the_generic_callback() -> Result<(), BoxError> {
        for (name, operation) in [
            ("GetUserOofSettings", Operation::GetUserOofSettings),
            ("GetUserOofSettingsRequest", Operation::GetUserOofSettings),
            ("SetUserOofSettings", Operation::SetUserOofSettings),
            ("SetUserOofSettingsRequest", Operation::SetUserOofSettings),
        ] {
            let fields = if operation == Operation::SetUserOofSettings {
                "<t:UserOofSettings><t:OofState>Disabled</t:OofState>\
                 <t:ExternalAudience>None</t:ExternalAudience></t:UserOofSettings>"
            } else {
                ""
            };
            let request = |block: &str| {
                format!(
                    "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
                     xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
                     xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
                     <s:Header xmlns:x='urn:ext'>{block}</s:Header><s:Body><m:{name}>\
                     <t:Mailbox><t:Address>owner@example.test</t:Address></t:Mailbox>\
                     {fields}</m:{name}></s:Body></s:Envelope>"
                )
            };
            for block in [
                "<x:Unknown s:mustUnderstand='1'/>",
                "<x:Unknown s:mustUnderstand='1' s:actor='http://schemas.xmlsoap.org/soap/actor/next'/>",
                "<x:Unknown s:mustUnderstand='true'/>",
                "<x:Unknown x:mustUnderstand='1'/>",
                "<x:Unknown s:mustUnderstand='1' x:actor='urn:other'/>",
                "<x:Unknown s:mustUnderstand='1' s:actor='relative'/>",
                "<x:Unknown s:actor='https://[not-an-ip]/' s:mustUnderstand='1'/>",
                "<x:Unknown s:mustUnderstand='0' s:actor='http:///missing'/>",
                "<x:Unknown s:actor='https://host:65536/'/>",
                "<x:Other s:mustUnderstand='1' s:actor='urn:other'/><x:Late s:actor='urn:bad%2'/>",
                "<t:RequestServerVersion Version='Exchange2016' s:actor='https://relay.test/#bad'/>",
                "<t:RequestServerVersion Version='Exchange2016' s:mustUnderstand='2'/>",
            ] {
                let reply = handle_authenticated(
                    post(request(block)),
                    &MailboxAuthority::Owner,
                    MAILBOX_ID,
                    &context(),
                    REQUEST_ID,
                    |_, _| async { panic!("rejected OOF header reached dispatch") },
                )
                .await;
                assert_status(&reply, BAD);
                assert_fault(reply, "ErrorSchemaValidation").await?;
            }
            for block in [
                "<x:Optional s:mustUnderstand='0'/>",
                "<x:Other s:actor='urn:other' s:mustUnderstand='1'/>",
                "<x:Other s:actor='https://[2001:db8::1]:443/relay%2Fblue' s:mustUnderstand='1'/>",
                "<x:Optional s:actor='https://relay.test:65535/route%20name' s:mustUnderstand='0'/>",
                "<t:RequestServerVersion Version='Exchange2016' s:actor='http://schemas.xmlsoap.org/soap/actor/next' s:mustUnderstand='1'/>",
                "<t:RequestServerVersion Version='Exchange2016' s:mustUnderstand='1'/>",
            ] {
                let xml = request(block);
                let reply = handle_authenticated(
                    post(xml.clone()),
                    &MailboxAuthority::Owner,
                    MAILBOX_ID,
                    &context(),
                    REQUEST_ID,
                    |op, body| async move {
                        assert_eq!(operation, op);
                        assert_eq!(body, xml.as_bytes());
                        success(op)
                    },
                )
                .await;
                assert_status(&reply, StatusCode::OK);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn delegate_grants_are_checked_before_dispatch() -> Result<(), BoxError> {
        use setjoin_authz::principals::DelegatePermission::{
            FullAccess, ManageCalendar, Read, SendAs, SendOnBehalf,
        };
        use std::cell::Cell;

        let owner_only = [
            "GetDelegate",
            "AddDelegate",
            "UpdateDelegate",
            "RemoveDelegate",
            "UpdateFolder",
            "SetUserOofSettings",
            "SetUserOofSettingsRequest",
            "Subscribe",
            "Unsubscribe",
            "GetStreamingEvents",
        ];
        let cases = [
            (Read, sample("GetFolder"), true),
            (Read, sample("GetUserOofSettings"), true),
            (Read, sample("GetEvents"), true),
            (ManageCalendar, sample("GetEvents"), false),
            (FullAccess, sample("CreateItem"), true),
            (FullAccess, sample("UpdateItem"), true),
            (FullAccess, sample("DeleteItem"), true),
            (Read, sample("CreateItem"), false),
            (Read, sample("SendItem"), false),
            (Read, sample("MoveItem"), false),
            (Read, sample("CopyItem"), false),
            (Read, sample("UpdateItem"), false),
            (Read, sample("DeleteItem"), false),
            (
                Read,
                sample("CreateItem").replace("SaveOnly", "SendOnly"),
                false,
            ),
            (
                Read,
                sample("CreateItem").replace("SaveOnly", "SendAndSaveCopy"),
                false,
            ),
            (SendAs, sample("CreateItem"), false),
            (
                SendAs,
                sample("CreateItem").replace("SaveOnly", "SendOnly"),
                true,
            ),
            (
                SendAs,
                sample("CreateItem").replace("SaveOnly", "SendAndSaveCopy"),
                true,
            ),
            (
                FullAccess,
                sample("CreateItem").replace("SaveOnly", "SendOnly"),
                false,
            ),
            (
                FullAccess,
                sample("CreateItem").replace("SaveOnly", "SendAndSaveCopy"),
                false,
            ),
            (FullAccess, sample("SendItem"), false),
            (SendAs, sample("SendItem"), true),
            (SendOnBehalf, sample("SendItem"), false),
            (SendOnBehalf, sample("CreateItem"), false),
            (
                SendOnBehalf,
                sample("CreateItem").replace("SaveOnly", "SendOnly"),
                false,
            ),
            (
                SendOnBehalf,
                sample("CreateItem").replace("SaveOnly", "SendAndSaveCopy"),
                false,
            ),
        ];
        let denied = owner_only.into_iter().flat_map(|name| {
            [
                (Read, sample(name), false),
                (FullAccess, sample(name), false),
            ]
        });
        for (grant, xml, allowed) in cases.into_iter().chain(denied) {
            let called = Cell::new(false);
            let reply = handle_authenticated(
                post(xml.clone()),
                &MailboxAuthority::Delegated([grant].into()),
                MAILBOX_ID,
                &context(),
                REQUEST_ID,
                |op, _| {
                    called.set(true);
                    async move { success(op) }
                },
            )
            .await;
            assert_eq!(called.get(), allowed, "{grant:?} for {xml}");
            if allowed {
                assert_status(&reply, StatusCode::OK);
            } else {
                assert_status(&reply, StatusCode::FORBIDDEN);
                assert_fault(reply, "ErrorAccessDenied").await?;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn submission_needs_a_separate_grant_to_read_content() -> Result<(), BoxError> {
        use setjoin_authz::principals::DelegatePermission::{
            FullAccess, Read, SendAs, SendOnBehalf,
        };
        for grant in [SendAs, SendOnBehalf] {
            let sender = MailboxAuthority::Delegated([grant].into());
            let reader = MailboxAuthority::Delegated([grant, Read].into());
            let full = MailboxAuthority::Delegated([grant, FullAccess].into());
            for name in [
                "GetItem",
                "FindItem",
                "FindFolder",
                "SyncFolderHierarchy",
                "SyncFolderItems",
                "ResolveNames",
                "GetFolder",
                "GetEvents",
                "GetUserOofSettings",
                "GetUserAvailability",
                "FindConversation",
                "GetConversationItems",
            ] {
                let reply = handle_authenticated(
                    post(sample(name)),
                    &sender,
                    MAILBOX_ID,
                    &context(),
                    REQUEST_ID,
                    |_, _| async { panic!("sender without read reached {name}") },
                )
                .await;
                assert_status(&reply, StatusCode::FORBIDDEN);
                assert_fault(reply, "ErrorAccessDenied").await?;
                for authority in [&reader, &full] {
                    let reply = handle_authenticated(
                        post(sample(name)),
                        authority,
                        MAILBOX_ID,
                        &context(),
                        REQUEST_ID,
                        |op, _| async move { success(op) },
                    )
                    .await;
                    assert_status(&reply, StatusCode::OK);
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn resolve_names_bounds_text_and_references_as_one_entry() -> Result<(), BoxError> {
        let resolve = |name: &str| sample("ResolveNames").replace("Alice", name);
        for name in [
            "O&apos;Brien",
            "AT&amp;T",
            "&quot;Alice&quot;&#64;example.org",
            "&#x40;",
            "&lt;&gt;",
            "\u{a0}&#x3000;Alice&#160;",
            "&#x2003;&amp;\u{3000}",
            &format!("{}&amp;y", "x".repeat(250)),
            &format!("{}ab&#65;", "漢".repeat(83)),
        ] {
            let xml = resolve(name);
            assert_eq!(
                read_operation(&mut post(xml.clone())).await,
                Ok((Operation::ResolveNames, xml.into_bytes()))
            );
        }
        for name in [
            "",
            " &#32;&#x9; ",
            "\u{a0}\u{2003}\u{3000}",
            "&#160;&#x2003;&#12288;",
            "\u{2003}&#x3000;\t&#160;",
            "a<t:Name/>b",
            &format!("{}&amp;y", "x".repeat(251)),
            &format!("{}&#65;", "漢".repeat(84)),
            &"&#64;".repeat(52),
        ] {
            assert_fault(
                refused(post(resolve(name)), BAD).await,
                "ErrorSchemaValidation",
            )
            .await?;
        }
        assert_fault(
            refused(post(resolve("&unknown;")), BAD).await,
            "ErrorInvalidRequest",
        )
        .await?;
        Ok(())
    }

    #[tokio::test]
    async fn get_item_counts_recurring_ids_in_the_same_batch() -> Result<(), BoxError> {
        let get = |ids: &str| sample("GetItem").replace("<t:ItemId Id='a'/>", ids);
        let occurrence = "<t:OccurrenceItemId RecurringMasterId='master' InstanceIndex='1'/>";
        let master = "<t:RecurringMasterItemId OccurrenceId='occurrence' ChangeKey='v1'/>";
        let mixed = format!(
            "{}{}{}",
            "<t:ItemId Id='a'/>".repeat(98),
            occurrence,
            master
        );
        for ids in [occurrence, master, &mixed] {
            let xml = get(ids);
            assert_eq!(
                read_operation(&mut post(xml.clone())).await,
                Ok((Operation::GetItem, xml.into_bytes()))
            );
        }
        for invalid in [
            get(&format!("{mixed}{master}")),
            get("<t:OccurrenceItemId RecurringMasterId='a'/>"),
            get("<t:OccurrenceItemId Id='a' InstanceIndex='1'/>"),
            get("<t:RecurringMasterItemId OccurrenceId='&#32;'/>"),
            get("<t:RecurringMasterItemId Id='a'/>"),
            get(&occurrence.replace("'1'", "'0'")),
            get(&occurrence.replace("'1'", "'2147483648'")),
            get(&occurrence.replace("t:", "m:")),
            get(&format!("<t:Wrapper>{master}</t:Wrapper>")),
            get(master).replace("m:ItemIds", "m:Other"),
        ] {
            assert_fault(refused(post(invalid), BAD).await, "ErrorSchemaValidation").await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn resolve_names_accepts_one_bounded_folder_scope_before_the_entry(
    ) -> Result<(), BoxError> {
        let contacts = "<t:DistinguishedFolderId Id='contacts'/>";
        let scope = |ids: &str| {
            sample("ResolveNames")
                .replace("ReturnFullContactData='false'", "SearchScope='Contacts'")
                .replace(
                    "<m:UnresolvedEntry>",
                    &format!("<m:ParentFolderIds>{ids}</m:ParentFolderIds><m:UnresolvedEntry>"),
                )
        };
        for xml in [scope(contacts), scope("<t:FolderId Id='custom'/>")] {
            assert_eq!(
                read_operation(&mut post(xml.clone())).await,
                Ok((Operation::ResolveNames, xml.into_bytes()))
            );
        }
        for invalid in [
            scope(""),
            scope(&contacts.repeat(101)),
            scope("<m:FolderId Id='custom'/>"),
            scope("<t:FolderId Id=''/>"),
            scope("<t:ItemId Id='custom'/>"),
            scope(contacts).replace("m:ParentFolderIds", "t:ParentFolderIds"),
            scope(contacts).replace("Alice", " "),
            scope(contacts).replace("<m:UnresolvedEntry>Alice</m:UnresolvedEntry>", ""),
            scope(contacts).replace(
                "</m:ParentFolderIds>",
                &format!("</m:ParentFolderIds><m:ParentFolderIds>{contacts}</m:ParentFolderIds>"),
            ),
        ] {
            assert_fault(refused(post(invalid), BAD).await, "ErrorSchemaValidation").await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn bounded_reads_and_submission_reject_invalid_counts_before_dispatch(
    ) -> Result<(), BoxError> {
        let ids = |count| {
            sample("GetItem").replace("<t:ItemId Id='a'/>", &"<t:ItemId Id='a'/>".repeat(count))
        };
        let sync = |count: &str| sample("SyncFolderItems").replace(">25<", &format!(">{count}<"));
        let page = |kind: &str, count: &str| {
            let view = format!(
                "<m:IndexedPage{kind}View MaxEntriesReturned='{count}' \
                Offset='0' BasePoint='Beginning'/><m:ParentFolderIds>"
            );
            sample(&format!("Find{kind}")).replace("<m:ParentFolderIds>", &view)
        };
        for valid in [
            ids(100),
            sync("512"),
            page("Item", "100"),
            page("Folder", "100"),
            sample("ResolveNames").replace("Alice", &"x".repeat(256)),
        ] {
            assert!(read_operation(&mut post(valid)).await.is_ok());
        }
        let id = "<t:ItemId Id='a' ChangeKey='v1'/>";
        let oversized =
            sample("DeleteItem").replace(id, &id.repeat(ews_batch_item_ops::MAX_BATCH_ITEMS + 1));
        refused(post(oversized), StatusCode::PAYLOAD_TOO_LARGE).await;
        for invalid in [
            ids(0),
            ids(101),
            sample("GetItem").replace("t:ItemId", "m:ItemId"),
            sample("GetItem").replace("Id='a'", "Id=''"),
            sample("GetItem").replace("Id='a'", &format!("Id='{}'", "x".repeat(1025))),
            sync("0"),
            sync("513"),
            sync("1e2"),
            page("Item", "101"),
            page("Folder", "101"),
            page("Item", "500"),
            page("Item", "1000"),
            page("Folder", "1000"),
            page("Item", "1001"),
            page("Folder", "1001"),
            page("Item", "0"),
            page("Item", "-1"),
            page("Item", "100").replace("m:IndexedPageItemView", "t:IndexedPageItemView"),
            page("Folder", "100").replace("MaxEntriesReturned", "t:MaxEntriesReturned"),
            page("Folder", "100").replace("IndexedPageFolderView", "IndexedPageItemView"),
            page("Item", "100").replace(
                "<m:ParentFolderIds>",
                "<m:IndexedPageItemView MaxEntriesReturned='1'/><m:ParentFolderIds>",
            ),
            sample("SyncFolderHierarchy").replace(
                "<m:FolderShape>",
                "<m:FolderShape MaxEntriesReturned='101'>",
            ),
            sample("ResolveNames").replace("Alice", &"x".repeat(257)),
            sample("ResolveNames").replace("Alice", "  "),
            sample("ResolveNames").replace("m:UnresolvedEntry", "t:UnresolvedEntry"),
            sample("ResolveNames").replace("Alice", "a</m:UnresolvedEntry><m:UnresolvedEntry>b"),
            sample("GetItem").replace(
                "</m:GetItem>",
                &format!("{}</m:GetItem>", "<t:X/>".repeat(256)),
            ),
            sample("SendItem").replace(
                "<t:ItemId Id='draft'/>",
                &"<t:ItemId Id='draft'/>".repeat(item::MAX_ITEMS + 1),
            ),
            sample("CreateItem").replace("SaveOnly", "Unknown"),
            sample("UpdateItem").replace("SaveOnly", "SendOnly"),
            sample("GetUserAvailability").replace(
                "</m:MailboxDataArray>",
                &format!(
                    "{}</m:MailboxDataArray>",
                    "<t:MailboxData><t:Email>\
                    <t:Address>a@example.org</t:Address></t:Email></t:MailboxData>"
                        .repeat(ews_availability::MAX_ATTENDEES)
                ),
            ),
        ] {
            assert_fault(refused(post(invalid), BAD).await, "ErrorSchemaValidation").await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn distinguishes_invalid_soap_from_unsupported_operations() -> Result<(), BoxError> {
        let xml = envelope("CreateItem");
        for bad in [
            format!("{xml}trailing"),
            "<!DOCTYPE x>".to_owned(),
            xml.replace("<m:CreateItem/>", "<m:CreateItem><m:Items></m:CreateItem>"),
            xml.replace(
                "<m:CreateItem/>",
                &format!(
                    "<m:CreateItem>{}{}</m:CreateItem>",
                    "<m:x>".repeat(ews_dispatch::MAX_DEPTH),
                    "</m:x>".repeat(ews_dispatch::MAX_DEPTH)
                ),
            ),
        ] {
            let reply = refused(post(bad), BAD).await;
            assert_fault(reply, "ErrorInvalidRequest").await?;
        }
        for bad in [
            xml.replace("<m:CreateItem/>", ""),
            xml.replace("<m:CreateItem/>", "<m:CreateItem/><m:GetItem/>"),
            xml.replace("<m:CreateItem/>", "<m:CreateItem xmlns:m='urn:spoof'/>"),
            xml.replace("2006/messages", "2006/types"),
            xml.replace("soap/envelope/", "soap/other/"),
        ] {
            assert_fault(refused(post(bad), BAD).await, "ErrorSchemaValidation").await?;
        }
        let version = xml.replace(
            "<s:Body>",
            "<s:Header xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
             <t:RequestServerVersion Version='Exchange9999'/></s:Header><s:Body>",
        );
        let reply = refused(post(version), BAD).await;
        assert_fault(reply, "ErrorInvalidServerVersion").await?;
        let reply = refused(
            post(envelope("HiddenOperation")),
            StatusCode::NOT_IMPLEMENTED,
        )
        .await;
        assert_fault(reply, "ErrorUnsupported").await?;
        let spoof = xml.replace(
            "<s:Body>",
            "<s:Header><m:AccountId>42</m:AccountId></s:Header><s:Body>",
        );
        assert_fault(
            refused(post(spoof), StatusCode::FORBIDDEN).await,
            "ErrorAccessDenied",
        )
        .await?;
        Ok(())
    }

    async fn assert_fault(reply: Response<Body>, code: &str) -> Result<(), BoxError> {
        assert_eq!(
            reply.headers()[header::CONTENT_TYPE],
            "text/xml; charset=utf-8"
        );
        let bytes = reply.into_body().collect().await?.to_bytes();
        let xml = std::str::from_utf8(&bytes)?;
        assert!(xml.contains("<s:Fault>"));
        assert!(xml.contains(&format!("<faultstring>{code}</faultstring>")));
        assert!(xml.contains(&format!("<e:ResponseCode>{code}</e:ResponseCode>")));
        assert!(!xml.contains("HiddenOperation"));
        assert!(!xml.contains("NoError"));
        Ok(())
    }

    #[tokio::test]
    async fn subscription_faults_survive_both_gateways() -> Result<(), BoxError> {
        for (operation, status, expected, code) in [
            (
                Operation::GetStreamingEvents,
                StatusCode::NOT_FOUND,
                StatusCode::NOT_FOUND,
                "ErrorSubscriptionNotFound",
            ),
            (
                Operation::GetStreamingEvents,
                StatusCode::CONFLICT,
                StatusCode::CONFLICT,
                "ErrorExceededConnectionCount",
            ),
            (
                Operation::GetItem,
                StatusCode::NOT_FOUND,
                StatusCode::NOT_IMPLEMENTED,
                "ErrorUnsupported",
            ),
        ] {
            let mut reply = response::empty_response(status, "https", REQUEST_ID);
            for _ in 0..2 {
                reply = finish(operation, reply, &context(), REQUEST_ID).await;
                assert_status(&reply, expected);
            }
            assert_fault(reply, code).await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn buffered_soap_framing_matches_the_validated_bytes() -> Result<(), BoxError> {
        let op = Operation::GetItem;
        for (status, code) in [
            (StatusCode::OK, "NoError"),
            (StatusCode::SERVICE_UNAVAILABLE, "ErrorServerBusy"),
        ] {
            let xml = ews_soap::response_envelope(op, code, None).map_err(|_| "bad fixture")?;
            let mut reply = response::plain_response(xml.clone(), status, "https", REQUEST_ID);
            let headers = reply.headers_mut();
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("1"));
            headers.append(header::CONTENT_LENGTH, HeaderValue::from_static("2"));
            headers.insert(
                header::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            );
            headers.insert(header::TRAILER, HeaderValue::from_static("Digest"));
            headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            if status == StatusCode::SERVICE_UNAVAILABLE {
                headers.insert(header::RETRY_AFTER, HeaderValue::from_static("3"));
            }
            for _ in 0..2 {
                reply = finish(op, reply, &context(), REQUEST_ID).await;
                assert_status(&reply, status);
                let headers = reply.headers();
                assert_eq!(headers.get_all(header::CONTENT_LENGTH).iter().count(), 1);
                assert_eq!(headers[header::CONTENT_LENGTH], xml.len().to_string());
                assert!(!headers.contains_key(header::TRANSFER_ENCODING));
                assert!(!headers.contains_key(header::TRAILER));
                assert!(!headers.contains_key(header::CONTENT_ENCODING));
                if status == StatusCode::SERVICE_UNAVAILABLE {
                    assert_eq!(headers[header::RETRY_AFTER], "3");
                }
            }
            let bytes = reply.into_body().collect().await?.to_bytes();
            assert_eq!(bytes, xml.as_bytes());
        }
        Ok(())
    }

    #[tokio::test]
    async fn preserves_only_bounded_operation_errors_on_http_failure() -> Result<(), BoxError> {
        let op = Operation::GetItem;
        let xml = ews_soap::response_envelope(op, "ErrorInvalidRequest", Some("Invalid shape"))
            .map_err(|_| "invalid SOAP error fixture")?;
        let mut reply = response::plain_response(xml.clone(), BAD, "https", REQUEST_ID);
        for _ in 0..2 {
            reply = finish(op, reply, &context(), REQUEST_ID).await;
            assert_status(&reply, BAD);
            assert_eq!(
                reply.headers()[header::CONTENT_TYPE],
                "text/xml; charset=utf-8"
            );
        }
        assert_eq!(
            reply.into_body().collect().await?.to_bytes(),
            xml.as_bytes()
        );

        for invalid in [
            xml.replace("GetItem", "FindItem"),
            xml.replace("ErrorInvalidRequest", "NoError"),
            xml.replace("ResponseClass=\"Error\"", "ResponseClass=\"Success\""),
            xml.replace(
                "</m:ResponseCode>",
                "</m:ResponseCode><m:ResponseCode>NoError</m:ResponseCode>",
            ),
            format!("{xml}trailing"),
            format!("{xml}{}", " ".repeat(ews_soap::MAX_BODY_BYTES)),
        ] {
            let reply = response::plain_response(invalid, BAD, "https", REQUEST_ID);
            let reply = finish(op, reply, &context(), REQUEST_ID).await;
            assert_status(&reply, BAD);
            assert_fault(reply, "ErrorInvalidRequest").await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn empty_wrong_or_unavailable_results_never_report_success() -> Result<(), BoxError> {
        for &(name, _) in Operation::ELEMENTS {
            let reply = handle_authenticated(
                post(sample(name)),
                &MailboxAuthority::Owner,
                MAILBOX_ID,
                &context(),
                REQUEST_ID,
                |_, _| async { Response::new(Body::default()) },
            )
            .await;
            assert_status(&reply, StatusCode::INTERNAL_SERVER_ERROR);
            assert_fault(reply, "ErrorInternalServerError").await?;
        }
        for xml in [
            "OK".to_owned(),
            envelope("Reply").replace(
                "<m:Reply/>",
                "<m:GetItemResponse><m:ResponseMessages/></m:GetItemResponse>",
            ),
            envelope("GetItemResponse"),
            envelope("Reply").replace(
                "<m:Reply/>",
                "<m:FindItemResponse><m:ResponseCode>NoError</m:ResponseCode></m:FindItemResponse>",
            ),
            "x".repeat(ews_soap::MAX_BODY_BYTES + 1),
        ] {
            let reply =
                handle_authenticated(
                    post(sample("GetItem")),
                    &MailboxAuthority::Owner,
                    MAILBOX_ID,
                    &context(),
                    REQUEST_ID,
                    |_, _| async move {
                        response::plain_response(xml, StatusCode::OK, "https", REQUEST_ID)
                    },
                )
                .await;
            assert_status(&reply, StatusCode::INTERNAL_SERVER_ERROR);
            assert_fault(reply, "ErrorInternalServerError").await?;
        }
        for (status, code) in [
            (StatusCode::NOT_IMPLEMENTED, "ErrorUnsupported"),
            (StatusCode::FORBIDDEN, "ErrorAccessDenied"),
            (StatusCode::SERVICE_UNAVAILABLE, "ErrorInternalServerError"),
        ] {
            let reply = handle_authenticated(
                post(sample("GetItem")),
                &MailboxAuthority::Owner,
                MAILBOX_ID,
                &context(),
                REQUEST_ID,
                |_, _| async move { response::empty_response(status, "https", REQUEST_ID) },
            )
            .await;
            assert_status(&reply, status);
            assert_fault(reply, code).await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn counts_frames_and_rejects_transport_failure_after_valid_xml() {
        let mut bytes = envelope("FindItem").into_bytes();
        bytes.resize(ews_soap::MAX_BODY_BYTES, b' ');
        let mut request = post("");
        let frames = [
            Ok(Frame::data(Bytes::from(bytes))),
            Ok(Frame::data(Bytes::from_static(b" "))),
        ];
        *request.body_mut() = StreamBody::new(futures_util::stream::iter(frames)).boxed();
        refused(request, StatusCode::PAYLOAD_TOO_LARGE).await;

        let mut request = post("");
        let frames = [
            Ok(Frame::data(Bytes::from(envelope("GetItem")))),
            Err("broken stream".into()),
        ];
        *request.body_mut() = StreamBody::new(futures_util::stream::iter(frames)).boxed();
        refused(request, StatusCode::BAD_REQUEST).await;
    }
}
