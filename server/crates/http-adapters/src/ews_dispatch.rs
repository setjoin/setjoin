//! Opt-in dispatch for the mailbox EWS endpoint. The host supplies a sealed
//! principal and independently resolves live authority for this request.
#![forbid(unsafe_code)]

use std::future::Future;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{self, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use quick_xml::{events::Event, Reader};
use setjoin_authz::principals::{MailboxPrincipal, MutateCapability};
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_contracts::ids::Generation;
use setjoin_http_wire::{
    ews_batch_item_ops as items,
    ews_conversation::FolderId,
    ews_delegate_ops as delegates,
    ews_soap::{self, Operation, SoapError},
    input, response,
};

use crate::ews_batch_item_ops_adapter as batch;
use crate::ews_delegate_ops_adapter as delegate;
use crate::ews_folder_perms_adapter as folder;
use crate::ews_handler::EwsHandler;
use crate::ews_oof_adapter::{DispatchError, EwsOofAdapter, EwsRequest};
use crate::ews_streaming_notify_adapter as streaming;
use crate::{Body, RequestContext};

/// Request-scoped host operations. Validate all targets against the principal,
/// recheck live authority inside each transaction and revoke open subscriptions
/// on loss of access. Only confirmed commits may produce successful mutations.
pub trait EwsHost: Sync {
    /// Return None for a revoked session, lost access or failed lookup. Resolve
    /// this independently of both the submitted XML and the original grant.
    fn current_authority(
        &self,
        principal: &MailboxPrincipal,
    ) -> impl Future<Output = Option<AuthorityKey>> + Send;

    /// The generic SOAP handler checks framing. The host validates read fields.
    fn read(
        &self,
        principal: &MailboxPrincipal,
        operation: Operation,
        body: Vec<u8>,
    ) -> impl Future<Output = Response<Body>> + Send;

    fn lookup_batch(
        &self,
        cap: &MutateCapability,
        request: &items::Request,
    ) -> impl Future<Output = Result<batch::Snapshot, DispatchError>> + Send;
    fn execute_batch(
        &self,
        cap: &MutateCapability,
        actions: &[items::Mutation<'_>],
    ) -> impl Future<Output = Result<batch::Outcomes, DispatchError>> + Send;

    /// Verified tenant identity and directory row for the same principal.
    fn delegate_scope(
        &self,
        principal: &MailboxPrincipal,
    ) -> Option<(delegates::Principal, delegates::Mailbox<'_>)>;
    fn delegate(
        &self,
        principal: &MailboxPrincipal,
        request: &delegates::AuthorizedRequest<'_>,
    ) -> impl Future<Output = Result<delegate::Outcome, DispatchError>> + Send;

    fn resolve_folder<'a>(
        &'a self,
        principal: &MailboxPrincipal,
        id: &FolderId,
    ) -> impl Future<Output = Result<folder::Snapshot<'a>, DispatchError>> + Send;
    fn folder(
        &self,
        principal: &MailboxPrincipal,
        id: &FolderId,
        operation: folder::Operation<'_>,
    ) -> impl Future<Output = Result<String, DispatchError>> + Send;

    fn oof(
        &self,
        principal: &MailboxPrincipal,
        request: EwsRequest<'_>,
    ) -> impl Future<Output = Result<String, DispatchError>> + Send;
    fn subscription(
        &self,
        principal: &MailboxPrincipal,
        id: &str,
    ) -> impl Future<Output = Result<Arc<streaming::Subscription>, streaming::LookupError>> + Send;
}

#[derive(Default)]
pub struct EwsDispatchService {
    pub enabled: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Route {
    Read(Operation),
    Batch,
    Delegate,
    Folder,
    Oof,
    Streaming,
}

impl EwsDispatchService {
    pub async fn handle(
        &self,
        request: Request<Body>,
        principal: Option<&MailboxPrincipal>,
        ctx: &RequestContext,
        request_id: &str,
        host: &impl EwsHost,
    ) -> Response<Body> {
        let binding = principal.map(|p| {
            (
                p,
                AuthorityKey {
                    actor: p.actor(),
                    scope: ResourceScope::Mailbox(p.mailbox()),
                    generation: p.generation(),
                },
            )
        });
        self.dispatch(
            request,
            ctx,
            request_id,
            binding,
            |p| host.current_authority(p),
            |p, route, request| call_adapter(route, request, p, ctx, request_id, host),
        )
        .await
    }

    // Keep the sealed principal attached to the key across the body read.
    async fn dispatch<P: Copy, Check, Run>(
        &self,
        mut request: Request<Body>,
        ctx: &RequestContext,
        request_id: &str,
        binding: Option<(P, AuthorityKey)>,
        current: impl Fn(P) -> Check,
        run: impl FnOnce(P, Route, Request<Body>) -> Run,
    ) -> Response<Body>
    where
        Check: Future<Output = Option<AuthorityKey>>,
        Run: Future<Output = Response<Body>>,
    {
        let result = async {
            if !self.enabled
                || !request
                    .uri()
                    .path()
                    .eq_ignore_ascii_case("/EWS/Exchange.asmx")
            {
                return Err(StatusCode::NOT_FOUND);
            }
            let (principal, key) = binding.ok_or(StatusCode::UNAUTHORIZED)?;
            let check = async || {
                if key.generation == Generation(0)
                    || !matches!(key.scope, ResourceScope::Mailbox(_))
                    || !current(principal)
                        .await
                        .is_some_and(|live| key.check_current(live).is_ok())
                {
                    return Err(StatusCode::UNAUTHORIZED);
                }
                Ok(())
            };
            check().await?;
            let route = prepare(&mut request).await?;
            check().await?;
            Ok(run(principal, route, request).await)
        }
        .await;

        let mut reply = result.unwrap_or_else(|status| {
            let mut reply = response::empty_response(status, ctx.identity.proto, request_id);
            if status == StatusCode::METHOD_NOT_ALLOWED {
                reply
                    .headers_mut()
                    .insert(header::ALLOW, HeaderValue::from_static("POST"));
            }
            reply
        });
        if reply.status() == StatusCode::UNAUTHORIZED {
            reply.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(
                    "Negotiate, Basic realm=\"mailserver\", Bearer realm=\"mailserver\"",
                ),
            );
        }
        reply
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        reply
    }
}

async fn call_adapter(
    route: Route,
    request: Request<Body>,
    principal: &MailboxPrincipal,
    ctx: &RequestContext,
    request_id: &str,
    host: &impl EwsHost,
) -> Response<Body> {
    let admitted = Some(principal);
    match route {
        Route::Read(expected) => {
            EwsHandler { enabled: true }
                .handle(request, admitted, ctx, request_id, async |p, op, body| {
                    if op != expected || p.require_read().is_err() {
                        return response::empty_response(
                            StatusCode::FORBIDDEN,
                            ctx.identity.proto,
                            request_id,
                        );
                    }
                    host.read(p, op, body).await
                })
                .await
        }
        Route::Batch => {
            batch::EwsBatchItemOpsAdapter { enabled: true }
                .handle(
                    request,
                    admitted,
                    ctx,
                    request_id,
                    async |cap, op| host.lookup_batch(cap, op).await,
                    async |cap, actions| host.execute_batch(cap, actions).await,
                )
                .await
        }
        Route::Delegate => {
            let Some((caller, mailbox)) = host.delegate_scope(principal) else {
                return response::empty_response(
                    StatusCode::FORBIDDEN,
                    ctx.identity.proto,
                    request_id,
                );
            };
            delegate::EwsDelegateOpsAdapter { enabled: true }
                .handle(
                    request,
                    Some(delegate::Admission {
                        principal,
                        caller,
                        mailbox,
                    }),
                    ctx,
                    request_id,
                    async |p, op| host.delegate(p, op).await,
                )
                .await
        }
        Route::Folder => {
            folder::EwsFolderPermsAdapter { enabled: true }
                .handle(
                    request,
                    admitted,
                    ctx,
                    request_id,
                    async |p, id| host.resolve_folder(p, id).await,
                    async |p, id, op| host.folder(p, id, op).await,
                )
                .await
        }
        Route::Oof => {
            EwsOofAdapter { enabled: true }
                .handle(request, admitted, ctx, request_id, async |p, op| {
                    host.oof(p, op).await
                })
                .await
        }
        Route::Streaming => {
            streaming::EwsStreamingNotifyAdapter { enabled: true }
                .handle(request, admitted, ctx, request_id, async |p, id| {
                    host.subscription(p, id).await
                })
                .await
        }
    }
}

const BAD: StatusCode = StatusCode::BAD_REQUEST;

// Preserve all request parts. Only the bounded entity is replayed, so the
// adapter can enforce its own limits and decode the exact original bytes.
async fn prepare(request: &mut Request<Body>) -> Result<Route, StatusCode> {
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
    let route = classify(&body)?;
    *request.body_mut() = Full::new(Bytes::from(body))
        .map_err(|never| match never {})
        .boxed();
    Ok(route)
}

fn classify(body: &[u8]) -> Result<Route, StatusCode> {
    // The shared classifier validates namespaces through the first messages
    // child, then stops for extended operations. Only the selected adapter
    // can admit the complete document and its operation-specific fields.
    let standard = match ews_soap::classify_request(body) {
        Ok(op) => Some(op),
        Err(SoapError::UnsupportedOperation) => None,
        Err(SoapError::TooLarge) => return Err(StatusCode::PAYLOAD_TOO_LARGE),
        Err(_) => return Err(BAD),
    };
    let mut xml = Reader::from_reader(body);
    xml.config_mut().expand_empty_elements = true;
    let mut depth = 0usize;
    let mut in_body = false;
    loop {
        match xml.read_event().map_err(|_| BAD)? {
            Event::Start(tag) => {
                depth += 1;
                let local = tag.local_name();
                let name = local.as_ref();
                if depth == 2 {
                    in_body = name == b"Body";
                } else if !in_body
                    && matches!(
                        name,
                        b"ExchangeImpersonation" | b"SerializedSecurityContext"
                    )
                {
                    return Err(StatusCode::FORBIDDEN);
                } else if in_body && depth == 3 {
                    return select_route(standard, name);
                }
            }
            Event::End(_) => depth = depth.checked_sub(1).ok_or(BAD)?,
            Event::Eof => return Err(BAD),
            _ => {}
        }
    }
}

fn select_route(standard: Option<Operation>, name: &[u8]) -> Result<Route, StatusCode> {
    match standard {
        Some(Operation::GetUserAvailability) => Ok(Route::Oof),
        Some(
            op @ (Operation::FindFolder
            | Operation::FindItem
            | Operation::GetItem
            | Operation::SyncFolderHierarchy
            | Operation::SyncFolderItems),
        ) => Ok(Route::Read(op)),
        None => match name {
            b"MoveItem" | b"CopyItem" | b"DeleteItem" | b"UpdateItem" => Ok(Route::Batch),
            b"GetDelegate" | b"AddDelegate" | b"UpdateDelegate" | b"RemoveDelegate" => {
                Ok(Route::Delegate)
            }
            b"GetFolder" | b"UpdateFolder" => Ok(Route::Folder),
            b"GetStreamingEvents" => Ok(Route::Streaming),
            b"GetUserOofSettings"
            | b"GetUserOofSettingsRequest"
            | b"SetUserOofSettings"
            | b"SetUserOofSettingsRequest"
            | b"FindConversation"
            | b"GetConversationItems"
            | b"CreateItem"
            | b"SendItem"
            | b"Subscribe"
            | b"Unsubscribe"
            | b"GetEvents" => Ok(Route::Oof),
            _ => Err(StatusCode::NOT_IMPLEMENTED),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response_projection::{context, REQUEST_ID};
    use crate::BoxError;
    use futures_util::stream;
    use http_body_util::StreamBody;
    use hyper::body::Frame;
    use setjoin_contracts::ids::{ActorId, MailboxId};
    use std::cell::Cell;

    const SERVICE: EwsDispatchService = EwsDispatchService { enabled: true };
    const ROUTES: &[(&str, Route)] = &[
        ("FindFolder", Route::Read(Operation::FindFolder)),
        ("FindItem", Route::Read(Operation::FindItem)),
        ("GetItem", Route::Read(Operation::GetItem)),
        (
            "SyncFolderHierarchy",
            Route::Read(Operation::SyncFolderHierarchy),
        ),
        ("SyncFolderItems", Route::Read(Operation::SyncFolderItems)),
        ("GetUserAvailabilityRequest", Route::Oof),
        ("GetUserAvailability", Route::Oof),
        ("MoveItem", Route::Batch),
        ("CopyItem", Route::Batch),
        ("DeleteItem", Route::Batch),
        ("UpdateItem", Route::Batch),
        ("GetDelegate", Route::Delegate),
        ("AddDelegate", Route::Delegate),
        ("UpdateDelegate", Route::Delegate),
        ("RemoveDelegate", Route::Delegate),
        ("GetFolder", Route::Folder),
        ("UpdateFolder", Route::Folder),
        ("GetUserOofSettings", Route::Oof),
        ("GetUserOofSettingsRequest", Route::Oof),
        ("SetUserOofSettings", Route::Oof),
        ("SetUserOofSettingsRequest", Route::Oof),
        ("FindConversation", Route::Oof),
        ("GetConversationItems", Route::Oof),
        ("CreateItem", Route::Oof),
        ("SendItem", Route::Oof),
        ("Subscribe", Route::Oof),
        ("Unsubscribe", Route::Oof),
        ("GetEvents", Route::Oof),
        ("GetStreamingEvents", Route::Streaming),
    ];

    fn key() -> AuthorityKey {
        AuthorityKey {
            actor: ActorId::new(7).unwrap(),
            scope: ResourceScope::Mailbox(MailboxId::new(11).unwrap()),
            generation: Generation(5),
        }
    }

    fn soap(name: &str) -> String {
        format!(
            "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
            xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages'>\
            <s:Header/><s:Body><m:{name}/></s:Body></s:Envelope>"
        )
    }

    fn post(body: impl Into<Bytes>) -> Request<Body> {
        Request::post("/EWS/Exchange.asmx")
            .header(header::CONTENT_TYPE, "text/xml; charset=utf-8")
            .header("SOAPAction", "DeleteItem")
            .body(
                Full::new(body.into())
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap()
    }

    fn unreadable() -> Request<Body> {
        let frames = stream::poll_fn::<Result<Frame<Bytes>, BoxError>, _>(|_| {
            panic!("refusal polled the body")
        });
        let mut request = post("");
        *request.body_mut() = StreamBody::new(frames).boxed();
        request
    }

    fn check(reply: &Response<Body>, expected: StatusCode) {
        assert_eq!(reply.status(), expected);
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        if expected == StatusCode::UNAUTHORIZED {
            assert_eq!(
                reply.headers()[header::WWW_AUTHENTICATE],
                r#"Negotiate, Basic realm="mailserver", Bearer realm="mailserver""#
            );
        } else {
            assert!(!reply.headers().contains_key(header::WWW_AUTHENTICATE));
        }
    }

    async fn never(_: (), _: Route, _: Request<Body>) -> Response<Body> {
        panic!("refused request reached an adapter")
    }

    async fn refused(request: Request<Body>, status: StatusCode) {
        let reply = SERVICE
            .dispatch(
                request,
                &context(),
                REQUEST_ID,
                Some(((), key())),
                async |_| Some(key()),
                never,
            )
            .await;
        check(&reply, status);
        assert!(reply
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }

    #[tokio::test]
    async fn routes_each_body_operation_and_replays_the_original_entity_once() {
        for &(name, expected) in ROUTES {
            let body = soap(name);
            let calls = Cell::new(0);
            let reply = SERVICE
                .dispatch(
                    post(body.clone()),
                    &context(),
                    REQUEST_ID,
                    Some(("verified", key())),
                    async |principal| {
                        assert_eq!(principal, "verified");
                        calls.set(calls.get() + 1);
                        Some(key())
                    },
                    async |principal, route, request| {
                        assert_eq!(calls.get(), 2);
                        assert_eq!(principal, "verified");
                        assert_eq!(route, expected, "{name}");
                        assert_eq!(request.headers()["SOAPAction"], "DeleteItem");
                        let bytes = request.into_body().collect().await.unwrap().to_bytes();
                        assert_eq!(bytes.as_ref(), body.as_bytes());
                        Response::builder()
                            .header(header::CACHE_CONTROL, "public")
                            .body(Body::default())
                            .unwrap()
                    },
                )
                .await;
            check(&reply, StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn disabled_wrong_path_and_missing_principal_do_not_read_or_resolve() {
        for (service, path, status) in [
            (
                EwsDispatchService::default(),
                "/EWS/Exchange.asmx",
                StatusCode::NOT_FOUND,
            ),
            (SERVICE, "/EWS/other", StatusCode::NOT_FOUND),
            (SERVICE, "/ews/exchange.asmx", StatusCode::UNAUTHORIZED),
        ] {
            let mut request = unreadable();
            *request.uri_mut() = path.parse().unwrap();
            *request.method_mut() = Method::GET;
            request.headers_mut().clear();
            let reply = service
                .dispatch(
                    request,
                    &context(),
                    REQUEST_ID,
                    None,
                    async |_| panic!("missing identity reached authority lookup"),
                    never,
                )
                .await;
            check(&reply, status);
        }
    }

    #[tokio::test]
    async fn missing_stale_and_mismatched_authority_fail_before_polling() {
        for current in [
            None,
            Some(AuthorityKey {
                actor: ActorId::new(8).unwrap(),
                ..key()
            }),
            Some(AuthorityKey {
                scope: ResourceScope::Mailbox(MailboxId::new(12).unwrap()),
                ..key()
            }),
            Some(AuthorityKey {
                scope: ResourceScope::User(key().actor),
                ..key()
            }),
            Some(AuthorityKey {
                generation: Generation(4),
                ..key()
            }),
            Some(AuthorityKey {
                generation: Generation(6),
                ..key()
            }),
        ] {
            let reply = SERVICE
                .dispatch(
                    unreadable(),
                    &context(),
                    REQUEST_ID,
                    Some(((), key())),
                    async |_| current,
                    never,
                )
                .await;
            check(&reply, StatusCode::UNAUTHORIZED);
        }
        let zero = AuthorityKey {
            generation: Generation(0),
            ..key()
        };
        let reply = SERVICE
            .dispatch(
                unreadable(),
                &context(),
                REQUEST_ID,
                Some(((), zero)),
                async |_| Some(zero),
                never,
            )
            .await;
        check(&reply, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn revocation_during_upload_blocks_every_route() {
        for &(name, _) in ROUTES {
            let live = Cell::new(Some(key()));
            let reply = SERVICE
                .dispatch(
                    post(soap(name)),
                    &context(),
                    REQUEST_ID,
                    Some(((), key())),
                    async |_| live.take(),
                    never,
                )
                .await;
            check(&reply, StatusCode::UNAUTHORIZED);
        }
    }

    #[tokio::test]
    async fn rejects_unknown_wrong_namespace_ambiguous_and_impersonated_operations() {
        refused(post(soap("Unknown")), StatusCode::NOT_IMPLEMENTED).await;
        refused(post(soap("GetItem").replace("m:GetItem", "s:GetItem")), BAD).await;
        refused(
            post(soap("GetItem").replace("</s:Body>", "<m:MoveItem/></s:Body>")),
            BAD,
        )
        .await;
        for name in ["ExchangeImpersonation", "SerializedSecurityContext"] {
            let xml = soap("FindItem")
                .replace("<s:Header/>", &format!("<s:Header><m:{name}/></s:Header>"));
            refused(post(xml), StatusCode::FORBIDDEN).await;
        }
    }

    #[tokio::test]
    async fn rejects_oversized_declared_and_streamed_bodies_and_transport_errors() {
        let mut request = unreadable();
        request.headers_mut().insert(
            header::CONTENT_LENGTH,
            (ews_soap::MAX_BODY_BYTES + 1).into(),
        );
        refused(request, StatusCode::PAYLOAD_TOO_LARGE).await;

        let mut exact = soap("FindItem").into_bytes();
        exact.resize(ews_soap::MAX_BODY_BYTES, b' ');
        assert_eq!(
            prepare(&mut post(exact.clone())).await,
            Ok(Route::Read(Operation::FindItem))
        );
        let mut request = post("");
        let frames = [
            Ok(Frame::data(Bytes::from(exact))),
            Ok(Frame::data(Bytes::from_static(b" "))),
        ];
        *request.body_mut() = StreamBody::new(stream::iter(frames)).boxed();
        refused(request, StatusCode::PAYLOAD_TOO_LARGE).await;

        let mut request = post("");
        let frames = [
            Ok(Frame::data(Bytes::from(soap("FindItem")))),
            Err("stream failure".into()),
        ];
        *request.body_mut() = StreamBody::new(stream::iter(frames)).boxed();
        refused(request, BAD).await;
    }

    #[tokio::test]
    async fn refuses_bad_method_media_and_framing_before_polling() {
        let mut get = unreadable();
        *get.method_mut() = Method::GET;
        let reply = SERVICE
            .dispatch(
                get,
                &context(),
                REQUEST_ID,
                Some(((), key())),
                async |_| Some(key()),
                never,
            )
            .await;
        check(&reply, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(reply.headers()[header::ALLOW], "POST");

        let mut missing = unreadable();
        missing.headers_mut().remove(header::CONTENT_TYPE);
        refused(missing, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;
        for (header, value) in [
            (header::CONTENT_TYPE, "text/xml"),
            (header::CONTENT_ENCODING, "gzip"),
        ] {
            let mut request = unreadable();
            request
                .headers_mut()
                .append(header, HeaderValue::from_static(value));
            refused(request, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;
        }
        for (header, value) in [
            (header::CONTENT_LENGTH, "1"),
            (header::TRANSFER_ENCODING, "chunked"),
        ] {
            let mut request = unreadable();
            request
                .headers_mut()
                .insert(header::CONTENT_LENGTH, 1.into());
            request
                .headers_mut()
                .append(header, HeaderValue::from_static(value));
            refused(request, BAD).await;
        }
        let mut request = post(soap("FindItem"));
        request
            .headers_mut()
            .insert(header::CONTENT_LENGTH, 1.into());
        refused(request, BAD).await;
    }

    #[test]
    fn only_the_direct_messages_child_can_select_an_adapter() {
        let body = soap("UpdateFolder")
            .replace("<s:Header/>", "<s:Header><m:DeleteItem/></s:Header>")
            .replace(
                "<m:UpdateFolder/>",
                "<m:UpdateFolder><m:GetDelegate/></m:UpdateFolder>",
            );
        assert_eq!(classify(body.as_bytes()), Ok(Route::Folder));
        let foreign = soap("UpdateFolder").replace("xmlns:m='http:", "xmlns:m='urn:");
        assert_eq!(classify(foreign.as_bytes()), Err(BAD));
    }

    #[tokio::test]
    async fn normalizes_a_late_authentication_refusal() {
        let reply = SERVICE
            .dispatch(
                post(soap("GetItem")),
                &context(),
                REQUEST_ID,
                Some(((), key())),
                async |_| Some(key()),
                async |_, _, _| {
                    Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .header(header::WWW_AUTHENTICATE, "Basic")
                        .header(header::CACHE_CONTROL, "public")
                        .body(Body::default())
                        .unwrap()
                },
            )
            .await;
        check(&reply, StatusCode::UNAUTHORIZED);
    }
}
