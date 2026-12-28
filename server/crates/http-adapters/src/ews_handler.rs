//! Opt-in EWS SOAP 1.1 admission. The host supplies a verified mailbox
//! principal and the implementation of each admitted operation.
#![forbid(unsafe_code)]

use std::future::Future;

use http_body_util::{BodyExt, Collected, Full, Limited};
use hyper::body::Body as _;
use hyper::header::{self, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use quick_xml::events::Event;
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
            let mut reply =
                response::empty_response(StatusCode::UNAUTHORIZED, ctx.identity.proto, request_id);
            reply.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
            );
            return reply;
        };
        if principal.generation() == Generation(0) || principal.require_read().is_err() {
            return refusal(StatusCode::FORBIDDEN, ctx, request_id);
        }
        handle_authenticated(
            request,
            principal.authority(),
            principal.mailbox().get(),
            ctx,
            request_id,
            |operation, body| dispatch(principal, operation, body),
        )
        .await
    }
}

const BAD: StatusCode = StatusCode::BAD_REQUEST;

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
        // Polling still requires the host to verify the subscription binding.
        Operation::GetEvents
        | Operation::GetFolder
        | Operation::GetUserOofSettings
        | Operation::FindConversation
        | Operation::GetConversationItems
        | Operation::GetUserAvailability
        | Operation::CreateItem => authority.can_read(),
        _ => operation.route() == Route::Read && authority.can_read(),
    };
    if !allowed {
        return Err(StatusCode::FORBIDDEN);
    }
    match operation {
        Operation::CreateItem | Operation::SendItem => {
            let request = item::decode_request(body).map_err(|_| BAD)?;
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
            let request = ews_availability::decode_request(body).map_err(|_| BAD)?;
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

fn check_unresolved_entry(xml: &mut NsReader<&[u8]>) -> Result<(), StatusCode> {
    const MAX_NAME_BYTES: usize = 256;
    let mut remaining = MAX_NAME_BYTES;
    let mut nonblank = false;
    loop {
        match xml.read_event().map_err(|_| BAD)? {
            Event::Text(text) => {
                remaining = remaining.checked_sub(text.len()).ok_or(BAD)?;
                nonblank |= !text.trim_ascii().is_empty();
            }
            Event::GeneralRef(reference) => {
                // Count '&' and ';' too. Each allowed reference decodes to a
                // single character whose UTF-8 length fits its raw spelling.
                remaining = remaining.checked_sub(reference.len() + 2).ok_or(BAD)?;
                nonblank |= match reference.resolve_char_ref().map_err(|_| BAD)? {
                    Some(ch) => !ch.is_ascii_whitespace(),
                    None => {
                        let name = reference.decode().map_err(|_| BAD)?;
                        let value = quick_xml::escape::resolve_xml_entity(&name).ok_or(BAD)?;
                        !value.trim_ascii().is_empty()
                    }
                };
            }
            Event::End(_) if nonblank => return Ok(()),
            _ => return Err(BAD),
        }
    }
}

/// Host reads have no intervening adapter. Bound their work before handing
/// over the original bytes. The host still validates shapes, cursors and IDs.
fn check_read_limits(operation: Operation, body: &[u8]) -> Result<(), StatusCode> {
    const SOAP: &[u8] = b"http://schemas.xmlsoap.org/soap/envelope/";
    const MESSAGES: &[u8] = b"http://schemas.microsoft.com/exchange/services/2006/messages";
    const TYPES: &[u8] = b"http://schemas.microsoft.com/exchange/services/2006/types";
    const MAX_ELEMENTS: usize = 256;
    const MAX_CHANGES: u32 = 512;

    let mut xml = NsReader::from_reader(body);
    xml.config_mut().expand_empty_elements = true;
    xml.resolver_mut().set_max_declarations_per_element(64);
    let mut depth = 0usize;
    let mut in_body = false;
    let mut elements = 0;
    let mut ids = 0;
    let mut item_ids = false;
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
                if operation == Operation::GetItem && depth == 4 {
                    item_ids =
                        name == b"ItemIds" && ns == ResolveResult::Bound(Namespace(MESSAGES));
                }
                let is_id = matches!(name, b"ItemId" | b"FolderId" | b"DistinguishedFolderId");
                if is_id {
                    if ns != ResolveResult::Bound(Namespace(TYPES))
                        || (operation == Operation::GetItem
                            && (!item_ids || depth != 5 || name != b"ItemId"))
                    {
                        return Err(BAD);
                    }
                    ids += 1;
                    if ids > ews_batch_item_ops::MAX_BATCH_ITEMS {
                        return Err(BAD);
                    }
                }
                let mut has_id = false;
                for attr in tag.attributes() {
                    let attr = attr.map_err(|_| BAD)?;
                    if is_id && attr.key.as_ref() == b"Id" {
                        if attr.value.is_empty()
                            || attr.value.len() > 1024
                            || attr.value.iter().any(u8::is_ascii_whitespace)
                        {
                            return Err(BAD);
                        }
                        has_id = true;
                    }
                    if attr.key.as_ref() == b"MaxEntriesReturned" {
                        if has_page {
                            return Err(BAD);
                        }
                        bounded_count(&attr.value, ews_sync_hierarchy::MAX_PAGE_SIZE)?;
                        has_page = true;
                    }
                }
                if is_id && !has_id {
                    return Err(BAD);
                }
                if operation == Operation::ResolveNames || name == b"MaxChangesReturned" {
                    if depth != 4 || ns != ResolveResult::Bound(Namespace(MESSAGES)) {
                        return Err(BAD);
                    }
                    match (operation, name) {
                        (Operation::ResolveNames, b"UnresolvedEntry") if !has_name => {
                            check_unresolved_entry(&mut xml)?;
                            has_name = true;
                        }
                        (Operation::SyncFolderItems, b"MaxChangesReturned") if !has_changes => {
                            let Event::Text(value) = xml.read_event().map_err(|_| BAD)? else {
                                return Err(BAD);
                            };
                            bounded_count(&value, MAX_CHANGES)?;
                            if !matches!(xml.read_event(), Ok(Event::End(_))) {
                                return Err(BAD);
                            }
                            has_changes = true;
                        }
                        _ => return Err(BAD),
                    }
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

/// Both HTTP entry points validate the same framing before routing.
pub(super) async fn read_operation(
    request: &mut Request<Body>,
) -> Result<(Operation, Vec<u8>), StatusCode> {
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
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
        return Err(unsupported);
    }
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let length = if let Some(raw) = lengths.next() {
        let text = raw.to_str().map_err(|_| BAD)?;
        if lengths.next().is_some()
            || headers.contains_key(header::TRANSFER_ENCODING)
            || text.is_empty()
            || !text.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(BAD);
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
        return Err(BAD);
    }
    let operation = ews_dispatch::classify(&body).map_err(|error| match error {
        ews_dispatch::Error::MailboxScope => StatusCode::FORBIDDEN,
        ews_dispatch::Error::Soap(SoapError::UnsupportedOperation) => StatusCode::NOT_IMPLEMENTED,
        ews_dispatch::Error::Soap(SoapError::TooLarge) => StatusCode::PAYLOAD_TOO_LARGE,
        ews_dispatch::Error::Soap(_) => BAD,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    })?;
    if operation.route() == Route::Read {
        check_read_limits(operation, &body)?;
    }
    Ok((operation, body))
}

pub(super) fn refusal(
    status: StatusCode,
    ctx: &RequestContext,
    request_id: &str,
) -> Response<Body> {
    let (class, code) = match status {
        StatusCode::BAD_REQUEST | StatusCode::NOT_IMPLEMENTED | StatusCode::CONFLICT => {
            ("Client", "ErrorUnsupported")
        }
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
    match reply.status() {
        StatusCode::OK => {}
        StatusCode::UNAUTHORIZED => return reply,
        StatusCode::NOT_FOUND => return refusal(StatusCode::NOT_IMPLEMENTED, ctx, request_id),
        status if status.is_client_error() || status.is_server_error() => {
            return refusal(status, ctx, request_id);
        }
        _ => return internal(),
    }
    if operation.route() == Route::Streaming
        && reply.extensions().get::<NotificationStream>().is_some()
    {
        if reply.body().is_end_stream() {
            return internal();
        }
    } else {
        let body = std::mem::take(reply.body_mut());
        let Ok(collected) = collect_response(body).await else {
            return internal();
        };
        let bytes = collected.to_bytes();
        if ews_soap::validate_response(&bytes, operation).is_err() {
            return internal();
        }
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
        Err(status) => return refusal(status, ctx, request_id),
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
                _ => BAD,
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
    async fn delegate_grants_are_checked_before_dispatch() -> Result<(), BoxError> {
        use setjoin_authz::principals::DelegatePermission::{
            FullAccess, ManageCalendar, Read, SendAs,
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
                FullAccess,
                sample("CreateItem").replace("SaveOnly", "SendAndSaveCopy"),
                false,
            ),
            (FullAccess, sample("SendItem"), false),
            (SendAs, sample("SendItem"), true),
        ];
        let denied = owner_only
            .into_iter()
            .flat_map(|name| [(Read, sample(name), false), (FullAccess, sample(name), false)]);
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
    async fn resolve_names_bounds_text_and_references_as_one_entry() -> Result<(), BoxError> {
        let resolve = |name: &str| sample("ResolveNames").replace("Alice", name);
        for name in [
            "O&apos;Brien",
            "AT&amp;T",
            "&quot;Alice&quot;&#64;example.org",
            "&#x40;",
            "&lt;&gt;",
            &format!("{}&amp;y", "x".repeat(250)),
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
            "&unknown;",
            "a<t:Name/>b",
            &format!("{}&amp;y", "x".repeat(251)),
            &"&#64;".repeat(52),
        ] {
            assert_fault(refused(post(resolve(name)), BAD).await, "ErrorUnsupported").await?;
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
        let page = |count: &str| {
            let view = format!(
                "<m:IndexedPageItemView MaxEntriesReturned='{count}' \
                Offset='0' BasePoint='Beginning'/><m:ParentFolderIds>"
            );
            sample("FindItem").replace("<m:ParentFolderIds>", &view)
        };
        for valid in [
            ids(100),
            sync("512"),
            page("100"),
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
            page("101"),
            page("-1"),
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
            assert_fault(refused(post(invalid), BAD).await, "ErrorUnsupported").await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn distinguishes_invalid_soap_from_unsupported_operations() -> Result<(), BoxError> {
        let xml = envelope("CreateItem");
        for bad in [
            format!("{xml}trailing"),
            "<!DOCTYPE x>".to_owned(),
            xml.replace("<m:CreateItem/>", ""),
            xml.replace("<m:CreateItem/>", "<m:CreateItem><m:Items></m:CreateItem>"),
            xml.replace("<m:CreateItem/>", "<m:CreateItem/><m:GetItem/>"),
            xml.replace("<m:CreateItem/>", "<m:CreateItem xmlns:m='urn:spoof'/>"),
            xml.replace("2006/messages", "2006/types"),
            xml.replace("soap/envelope/", "soap/other/"),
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
            assert_fault(reply, "ErrorUnsupported").await?;
        }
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
