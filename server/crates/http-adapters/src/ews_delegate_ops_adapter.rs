//! Unmounted SOAP 1.1 delegate management. Only the direct mailbox owner
//! can list or change delegates. Folder permissions confer no SendAs rights.
#![forbid(unsafe_code)]

pub use crate::ews_oof_adapter::DispatchError;
use crate::{Body, RequestContext};
use hyper::header::{self, HeaderValue};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use setjoin_authz::principals::{MailboxAuthority, MailboxPrincipal};
use setjoin_http_wire::{ews_delegate_ops as wire, ews_soap::SoapError, input, response};

#[derive(Default)]
pub struct EwsDelegateOpsAdapter {
    pub enabled: bool,
}

/// The host supplies the actor's verified tenant identity and current
/// directory row independently of SOAP fields and HTTP routing hints.
pub struct Admission<'a> {
    pub principal: &'a MailboxPrincipal,
    pub caller: wire::Principal,
    pub mailbox: wire::Mailbox<'a>,
}

/// Owned rows can outlive the host's read transaction.
pub struct Delegate {
    pub primary_smtp: String,
    pub permissions: wire::DelegatePermissions,
    pub receive_copies_of_meeting_messages: bool,
    pub view_private_items: bool,
}

pub enum Outcome {
    Committed,
    Get {
        delegates: Vec<Delegate>,
        delivery: wire::DeliverMeetingRequests,
    },
}

impl Outcome {
    fn encode(self, operation: &wire::AuthorizedRequest<'_>) -> Result<String, wire::Error> {
        let (delegates, delivery) = match self {
            Self::Committed => return operation.encode_mutation_response(),
            Self::Get {
                delegates,
                delivery,
            } => (delegates, delivery),
        };
        if delegates.len() > wire::MAX_DELEGATES {
            return Err(wire::Error::TooManyDelegates);
        }
        let users: Vec<_> = delegates
            .iter()
            .map(|row| wire::DelegateUser {
                primary_smtp: &row.primary_smtp,
                permissions: row.permissions,
                receive_copies_of_meeting_messages: row.receive_copies_of_meeting_messages,
                view_private_items: row.view_private_items,
            })
            .collect();
        operation.encode_get_response(&users, delivery)
    }
}

impl EwsDelegateOpsAdapter {
    /// Resolve distinct delegate identities in the caller's tenant. Recheck
    /// ownership and identities in the write transaction and return Committed
    /// only after the entire batch commits. An unknown outcome is Unavailable.
    /// Reads must return at most MAX_DELEGATES rows, in requested order.
    pub async fn handle(
        &self,
        request: Request<Body>,
        admission: Option<Admission<'_>>,
        ctx: &RequestContext,
        request_id: &str,
        dispatch: impl AsyncFnOnce(
            &MailboxPrincipal,
            &wire::AuthorizedRequest<'_>,
        ) -> Result<Outcome, DispatchError>,
    ) -> Response<Body> {
        let reject = |status| response::empty_response(status, ctx.identity.proto, request_id);
        if !self.enabled {
            return reject(StatusCode::NOT_FOUND);
        }
        let Some(Admission {
            principal,
            caller,
            mailbox,
        }) = admission
        else {
            let mut reply = reject(StatusCode::UNAUTHORIZED);
            reply.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
            );
            return reply;
        };
        let actor = Actor {
            id: principal.actor().get(),
            mailbox_id: principal.mailbox().get(),
            authority: principal.authority(),
            impersonated: principal.impersonator().is_some(),
            agent: principal.agent_grant_id().is_some(),
        };
        authenticated(
            request,
            actor,
            caller,
            mailbox,
            ctx,
            request_id,
            async move |operation| dispatch(principal, operation).await,
        )
        .await
    }
}

struct Actor<'a> {
    id: i64,
    mailbox_id: i64,
    authority: &'a MailboxAuthority,
    impersonated: bool,
    agent: bool,
}

fn soap_content_type(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(value) = values
        .next()
        .filter(|v| v.len() <= 128)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let mut parts = value.split(';').map(str::trim_ascii);
    values.next().is_none()
        && parts
            .next()
            .is_some_and(|v| v.eq_ignore_ascii_case("text/xml"))
        && parts.next().is_none_or(|v| {
            v.eq_ignore_ascii_case("charset=utf-8") || v.eq_ignore_ascii_case("charset=\"utf-8\"")
        })
        && parts.next().is_none()
}

fn content_length(headers: &HeaderMap) -> Result<Option<usize>, StatusCode> {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some()
        || headers.contains_key(header::TRANSFER_ENCODING)
        || value.is_empty()
        || value.len() > 20
        || !value.as_bytes().iter().all(u8::is_ascii_digit)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    value
        .to_str()
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n <= wire::MAX_BODY_BYTES)
        .map(Some)
        .ok_or(StatusCode::PAYLOAD_TOO_LARGE)
}

async fn authenticated(
    mut request: Request<Body>,
    actor: Actor<'_>,
    caller: wire::Principal,
    mailbox: wire::Mailbox<'_>,
    ctx: &RequestContext,
    request_id: &str,
    dispatch: impl AsyncFnOnce(&wire::AuthorizedRequest<'_>) -> Result<Outcome, DispatchError>,
) -> Response<Body> {
    let reject = |status| response::empty_response(status, ctx.identity.proto, request_id);
    if request.headers().contains_key(header::CONTENT_ENCODING) {
        return reject(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if !request
        .uri()
        .path()
        .eq_ignore_ascii_case("/EWS/Exchange.asmx")
    {
        return reject(StatusCode::NOT_FOUND);
    }
    if request.method() != Method::POST {
        let mut reply = reject(StatusCode::METHOD_NOT_ALLOWED);
        reply
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
        return reply;
    }
    if !soap_content_type(request.headers()) {
        return reject(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let length = match content_length(request.headers()) {
        Ok(length) => length,
        Err(status) => return reject(status),
    };
    let body = match input::read_body(&mut request, wire::MAX_BODY_BYTES).await {
        Ok(body) if length.is_none_or(|n| n == body.len()) => body,
        Err(413) => return reject(StatusCode::PAYLOAD_TOO_LARGE),
        _ => return reject(StatusCode::BAD_REQUEST),
    };
    // General mutation authority includes FullAccess. Neither FullAccess
    // nor SendAs, separately or together, establishes ownership.
    if !actor.authority.is_owner()
        || actor.impersonated
        || actor.agent
        || actor.id != caller.user_id
        || actor.mailbox_id != mailbox.mailbox_id
    {
        return reject(StatusCode::FORBIDDEN);
    }
    let operation = match wire::decode_request(&body, caller, &mailbox) {
        Ok(operation) => operation,
        Err(wire::Error::AccessDenied) => return reject(StatusCode::FORBIDDEN),
        Err(
            wire::Error::Soap(SoapError::TooLarge)
            | wire::Error::TooManyDelegates
            | wire::Error::TooManyElements,
        ) => return reject(StatusCode::PAYLOAD_TOO_LARGE),
        Err(_) => return reject(StatusCode::BAD_REQUEST),
    };
    let outcome = match dispatch(&operation).await {
        Ok(outcome) => outcome,
        Err(DispatchError::Forbidden) => return reject(StatusCode::FORBIDDEN),
        Err(DispatchError::Unavailable) => return reject(StatusCode::SERVICE_UNAVAILABLE),
        Err(DispatchError::Internal) => return reject(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let Ok(xml) = outcome.encode(&operation) else {
        return reject(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut reply = response::plain_response(xml, StatusCode::OK, ctx.identity.proto, request_id);
    reply.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/xml; charset=utf-8"),
    );
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response_projection::{context, REQUEST_ID};
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full, StreamBody};
    use hyper::body::Frame;
    use setjoin_authz::principals::DelegatePermission::{FullAccess, SendAs};

    const OWNER: wire::Principal = wire::Principal {
        tenant_id: 1,
        user_id: 2,
    };
    const MAILBOX: wire::Mailbox<'static> = wire::Mailbox {
        owner: OWNER,
        mailbox_id: 3,
        admin_only: false,
        primary_smtp: "owner@example.test",
        sid: "",
    };
    const ID: &str =
        "<t:UserId><t:PrimarySmtpAddress>bob@example.test</t:PrimarySmtpAddress></t:UserId>";

    fn owner() -> Actor<'static> {
        Actor {
            id: OWNER.user_id,
            mailbox_id: MAILBOX.mailbox_id,
            authority: &MailboxAuthority::Owner,
            impersonated: false,
            agent: false,
        }
    }

    fn envelope(op: &str) -> String {
        let (attrs, fields) = match op {
            "GetDelegate" => (
                " IncludePermissions='false'",
                format!("<m:UserIds>{ID}</m:UserIds>"),
            ),
            "RemoveDelegate" => ("", format!("<m:UserIds>{ID}</m:UserIds>")),
            _ => (
                "",
                format!("<m:DelegateUsers><t:DelegateUser>{ID}</t:DelegateUser></m:DelegateUsers>"),
            ),
        };
        format!(
            "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
             xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
             xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
             <s:Body><m:{op}{attrs}><m:Mailbox><t:EmailAddress>owner@example.test</t:EmailAddress>\
             </m:Mailbox>{fields}</m:{op}></s:Body></s:Envelope>"
        )
    }

    fn post(body: impl Into<Bytes>) -> Request<Body> {
        Request::post("/EWS/Exchange.asmx")
            .header(header::CONTENT_TYPE, "text/xml; charset=utf-8")
            .body(
                Full::new(body.into())
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap()
    }

    async fn check(reply: Response<Body>, status: StatusCode) -> String {
        assert_eq!(reply.status(), status);
        let headers = reply.headers();
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(headers["x-request-id"], REQUEST_ID);
        assert_eq!(
            headers.contains_key(header::WWW_AUTHENTICATE),
            status == StatusCode::UNAUTHORIZED
        );
        if status == StatusCode::METHOD_NOT_ALLOWED {
            assert_eq!(headers[header::ALLOW], "POST");
        }
        let bytes = reply.into_body().collect().await.unwrap().to_bytes();
        if status != StatusCode::OK {
            assert!(bytes.is_empty());
        }
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    async fn refused(request: Request<Body>, actor: Actor<'_>, status: StatusCode) {
        let reply = authenticated(
            request,
            actor,
            OWNER,
            MAILBOX,
            &context(),
            REQUEST_ID,
            async |_| panic!("rejected request reached dispatch"),
        )
        .await;
        check(reply, status).await;
    }

    #[tokio::test]
    async fn disabled_then_unauthenticated_then_encoding_before_body_or_authority() {
        let encoded = || {
            let mut request = post("invalid");
            request.headers_mut().insert(
                header::CONTENT_ENCODING,
                HeaderValue::from_static("identity"),
            );
            request
        };
        for (adapter, status) in [
            (EwsDelegateOpsAdapter::default(), StatusCode::NOT_FOUND),
            (
                EwsDelegateOpsAdapter { enabled: true },
                StatusCode::UNAUTHORIZED,
            ),
        ] {
            let reply = adapter
                .handle(encoded(), None, &context(), REQUEST_ID, async |_, _| {
                    panic!("missing authentication reached dispatch")
                })
                .await;
            check(reply, status).await;
        }
        refused(
            encoded(),
            Actor {
                agent: true,
                ..owner()
            },
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        )
        .await;
    }

    #[tokio::test]
    async fn rejects_wrong_endpoint_method_media_type_and_ambiguous_framing() {
        let mut request = post("");
        *request.uri_mut() = "/elsewhere".parse().unwrap();
        refused(request, owner(), StatusCode::NOT_FOUND).await;
        let mut request = post("");
        *request.method_mut() = Method::GET;
        refused(request, owner(), StatusCode::METHOD_NOT_ALLOWED).await;
        let mut request = post("");
        request
            .headers_mut()
            .append(header::CONTENT_TYPE, HeaderValue::from_static("text/xml"));
        refused(request, owner(), StatusCode::UNSUPPORTED_MEDIA_TYPE).await;

        for (length, status) in [
            ("+1", StatusCode::BAD_REQUEST),
            ("1", StatusCode::BAD_REQUEST),
            ("99999999", StatusCode::PAYLOAD_TOO_LARGE),
        ] {
            let mut request = post(envelope("AddDelegate"));
            request
                .headers_mut()
                .insert(header::CONTENT_LENGTH, HeaderValue::from_static(length));
            refused(request, owner(), status).await;
        }
        let mut request = post("");
        request
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        request.headers_mut().insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        refused(request, owner(), StatusCode::BAD_REQUEST).await;
    }

    #[tokio::test]
    async fn requires_the_complete_bounded_stream_before_owner_check() {
        for (last, status) in [
            (
                Ok(Frame::data(Bytes::from_static(b" "))),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (Err("transport failure".into()), StatusCode::BAD_REQUEST),
        ] {
            let mut data = envelope("AddDelegate").into_bytes();
            data.resize(wire::MAX_BODY_BYTES, b' ');
            let mut request = post("");
            let frames = [Ok(Frame::data(Bytes::from(data))), last];
            *request.body_mut() = StreamBody::new(futures_util::stream::iter(frames)).boxed();
            refused(
                request,
                Actor {
                    impersonated: true,
                    ..owner()
                },
                status,
            )
            .await;
        }
        refused(
            post(envelope("UpdateDelegate") + "trailing"),
            owner(),
            StatusCode::BAD_REQUEST,
        )
        .await;
    }

    #[tokio::test]
    async fn accepts_exact_limit_and_dispatches_only_the_body_operation() {
        let mut data = envelope("AddDelegate").into_bytes();
        data.resize(wire::MAX_BODY_BYTES, b' ');
        let mut request = post(data);
        request.headers_mut().insert(
            header::CONTENT_LENGTH,
            HeaderValue::from(wire::MAX_BODY_BYTES),
        );
        request
            .headers_mut()
            .insert("soapaction", HeaderValue::from_static("RemoveDelegate"));
        let reply = authenticated(
            request,
            owner(),
            OWNER,
            MAILBOX,
            &context(),
            REQUEST_ID,
            async |operation| {
                let wire::Request::AddDelegate { delegates, .. } = operation.request() else {
                    panic!("wrong delegate operation")
                };
                assert_eq!(delegates.len(), 1);
                assert_eq!(delegates[0].primary_smtp, "bob@example.test");
                Ok(Outcome::Committed)
            },
        )
        .await;
        check(reply, StatusCode::OK).await;
    }

    #[tokio::test]
    async fn delegated_rights_never_authorize_delegate_management() {
        for permissions in [vec![FullAccess], vec![SendAs], vec![FullAccess, SendAs]] {
            let authority = MailboxAuthority::Delegated(permissions.into_iter().collect());
            for op in [
                "AddDelegate",
                "UpdateDelegate",
                "RemoveDelegate",
                "GetDelegate",
            ] {
                refused(
                    post(envelope(op)),
                    Actor {
                        authority: &authority,
                        ..owner()
                    },
                    StatusCode::FORBIDDEN,
                )
                .await;
            }
        }
        for actor in [
            Actor {
                agent: true,
                ..owner()
            },
            Actor {
                impersonated: true,
                ..owner()
            },
            Actor { id: 9, ..owner() },
            Actor {
                mailbox_id: 9,
                ..owner()
            },
        ] {
            refused(
                post(envelope("RemoveDelegate")),
                actor,
                StatusCode::FORBIDDEN,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn binds_tenant_owner_and_soap_target_before_dispatch() {
        let xml = envelope("AddDelegate");
        for mailbox in [
            wire::Mailbox {
                admin_only: true,
                ..MAILBOX
            },
            wire::Mailbox {
                owner: wire::Principal {
                    tenant_id: 9,
                    ..OWNER
                },
                ..MAILBOX
            },
            wire::Mailbox {
                primary_smtp: "other@example.test",
                ..MAILBOX
            },
        ] {
            let reply = authenticated(
                post(xml.clone()),
                owner(),
                OWNER,
                mailbox,
                &context(),
                REQUEST_ID,
                async |_| panic!("wrong mailbox reached dispatch"),
            )
            .await;
            check(reply, StatusCode::FORBIDDEN).await;
        }
        refused(
            post(xml.replace("bob@", "owner@")),
            owner(),
            StatusCode::BAD_REQUEST,
        )
        .await;
        let impersonation = xml.replace(
            "<s:Body>",
            "<s:Header><t:ExchangeImpersonation/></s:Header><s:Body>",
        );
        refused(post(impersonation), owner(), StatusCode::FORBIDDEN).await;
        for right in ["FullAccess", "SendAs"] {
            let invalid = xml.replace(ID, &format!(
                "{ID}<t:DelegatePermissions><t:InboxFolderPermissionLevel>{right}</t:InboxFolderPermissionLevel></t:DelegatePermissions>"
            ));
            refused(post(invalid), owner(), StatusCode::BAD_REQUEST).await;
        }
    }

    async fn dispatch(
        op: &str,
        outcome: Result<Outcome, DispatchError>,
        status: StatusCode,
    ) -> String {
        let reply = authenticated(
            post(envelope(op)),
            owner(),
            OWNER,
            MAILBOX,
            &context(),
            REQUEST_ID,
            async |request| {
                assert_eq!(request.mailbox_id(), MAILBOX.mailbox_id);
                outcome
            },
        )
        .await;
        if status == StatusCode::OK {
            assert_eq!(
                reply.headers()[header::CONTENT_TYPE],
                "text/xml; charset=utf-8"
            );
        }
        check(reply, status).await
    }

    #[tokio::test]
    async fn only_confirmed_mutations_get_success() {
        for op in ["AddDelegate", "UpdateDelegate", "RemoveDelegate"] {
            let xml = dispatch(op, Ok(Outcome::Committed), StatusCode::OK).await;
            assert!(xml.contains(&format!("<m:{op}Response ")));
            assert_eq!(
                xml.matches("<m:DelegateUserResponseMessageType ").count(),
                1
            );
        }
        for (error, status) in [
            (DispatchError::Forbidden, StatusCode::FORBIDDEN),
            (DispatchError::Unavailable, StatusCode::SERVICE_UNAVAILABLE),
            (DispatchError::Internal, StatusCode::INTERNAL_SERVER_ERROR),
        ] {
            dispatch("AddDelegate", Err(error), status).await;
        }
    }

    #[tokio::test]
    async fn get_checks_selector_and_omits_unrequested_permissions() {
        let get = |smtp: &str| {
            Ok(Outcome::Get {
                delegates: vec![Delegate {
                    primary_smtp: smtp.into(),
                    permissions: wire::DelegatePermissions::default(),
                    receive_copies_of_meeting_messages: true,
                    view_private_items: true,
                }],
                delivery: wire::DeliverMeetingRequests::NoForward,
            })
        };
        let xml = dispatch("GetDelegate", get("bob@example.test"), StatusCode::OK).await;
        assert!(xml.contains("<t:PrimarySmtpAddress>bob@example.test</t:PrimarySmtpAddress>"));
        assert!(xml.contains("<m:DeliverMeetingRequests>NoForward</m:DeliverMeetingRequests>"));
        assert!(!xml.contains("ViewPrivateItems"));
        let error = StatusCode::INTERNAL_SERVER_ERROR;
        dispatch("GetDelegate", get("other@example.test"), error).await;
        dispatch("GetDelegate", Ok(Outcome::Committed), error).await;
        dispatch("UpdateDelegate", get("bob@example.test"), error).await;
    }
}
