//! Sanitized Exchange SE 15.2.1748.39 unauthenticated probes.
//! Run with `cargo test --locked -p setjoin-http-adapters --test exchange_se_conformance`.
//! The protocol services and the optional gateway advertise different schemes.
//! Check each boundary independently, before mailbox or device resolution.
#![forbid(unsafe_code)]

// Exercise actual gateway admission without a dependency on the server binary.
#[path = "../../../bins/setjoind/src/exchange_protocols.rs"]
mod gateway;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::header::{
    HeaderValue, ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HOST, WWW_AUTHENTICATE,
};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use setjoin_authz::auth_authority::{
    AgentTokenMintRequest, AgentTokenMintResponse, AuthAuthority, AuthAuthorityError, AuthBody,
    AuthFuture, AuthRequestMeta, DisableOutcome, DisableTarget, DriveTokenRequest,
    DriveTokenResponse,
};
use setjoin_authz::es256::VerifyingKey;
use setjoin_authz::principals::{MailboxPrincipal, MutateCapability};
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_contracts::ids::{ActorId, Generation, SpaceId};
use setjoin_http_adapters::autodiscover_oab_dispatch::AutodiscoverOabService;
use setjoin_http_adapters::drive_git_handler::{RepositoryAccess, LFS_MEDIA_TYPE};
use setjoin_http_adapters::eas_dispatch::EasDispatchService;
use setjoin_http_adapters::ews_dispatch::{EwsDispatchService, EwsHost, MailboxScope};
use setjoin_http_adapters::ews_oof_adapter::{DispatchError, EwsRequest};
use setjoin_http_adapters::exchange_protocol_router::{
    ExchangeProtocolRouter, GitRepository, ProtocolHost, ProtocolSurfaceFlags,
};
use setjoin_http_adapters::mapi_dispatch::MapiDispatchService;
use setjoin_http_adapters::{
    ews_batch_item_ops_adapter as batch, ews_delegate_ops_adapter as delegate,
    ews_folder_perms_adapter as folder, ews_streaming_notify_adapter as streaming,
};
use setjoin_http_adapters::{Body, BoxError, ClientIdentity, RequestContext};
use setjoin_http_wire::autodiscover::{Endpoints, Settings};
use setjoin_http_wire::{
    ews_batch_item_ops as items, ews_conversation::FolderId, ews_delegate_ops as delegates,
    ews_soap::Operation,
};

const XML: &str = "/Autodiscover/Autodiscover.xml";
const SVC: &str = "/autodiscover/autodiscover.svc";
const EWS: &str = "/EWS/Exchange.asmx";
const EAS: &str = "/Microsoft-Server-ActiveSync";
const EMSMDB: &str = "/mapi/emsmdb/";
const NSPI: &str = "/mapi/nspi/";
const OAB: &str = "/OAB/oab.xml";
const BASIC: &str = r#"Basic realm="mailserver""#;
const MAILBOX: &str = r#"Negotiate, Bearer realm="mailserver""#;
const EWS_CHALLENGE: &str = r#"Negotiate, Basic realm="mailserver", Bearer realm="mailserver""#;
const REQUEST_ID: &str = "wire-test";

fn context() -> RequestContext {
    RequestContext {
        identity: ClientIdentity {
            client_ip: std::net::Ipv4Addr::UNSPECIFIED.into(),
            proto: "https",
        },
    }
}

fn probe(method: &Method, path: &str, body: Body) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, "example.org")
        .header("x-request-id", REQUEST_ID)
        .body(body)
        .unwrap()
}

fn untrusted_probes(method: &Method, path: &str) -> Vec<Request<Body>> {
    let mut subject = probe(method, path, unread());
    subject
        .headers_mut()
        .insert("sub", HeaderValue::from_static("1"));
    let mut requests = vec![subject];
    for value in ["Bearer subject-only", "Negotiate opaque"] {
        let mut request = probe(method, path, unread());
        request
            .headers_mut()
            .insert(AUTHORIZATION, HeaderValue::from_static(value));
        requests.push(request);
    }
    for address in ["a@example.org", "missing@example.org"] {
        let uri = format!("{path}?User={address}&MailboxId={address}&sub=1");
        let mut request = probe(method, &uri, unread());
        let headers = request.headers_mut();
        headers.insert("x-user-id", HeaderValue::from_static("1"));
        headers.insert("x-mailbox-id", HeaderValue::from_static("2"));
        headers.insert("x-anchormailbox", HeaderValue::from_static(address));
        headers.insert("x-forwarded-user", HeaderValue::from_static(address));
        requests.push(request);
    }
    requests
}

async fn assert_refusal(
    reply: Response<Body>,
    path: &str,
    challenge: Option<&str>,
    cache: &str,
) -> HeaderMap {
    let (parts, body) = reply.into_parts();
    let headers = parts.headers;
    let status = if challenge.is_some() {
        StatusCode::UNAUTHORIZED
    } else {
        StatusCode::NOT_FOUND
    };
    assert_eq!(parts.status, status, "{path}");
    assert_eq!(headers[CACHE_CONTROL], cache, "{path}");
    assert!(!headers.contains_key(ALLOW), "{path}");
    if !path.starts_with("/git/") {
        assert!(!headers.contains_key(CONTENT_TYPE), "{path}");
    }
    let values = |name| {
        headers
            .get_all(name)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(values(WWW_AUTHENTICATE), challenge.as_slice(), "{path}");
    let code = (challenge.is_some() && matches!(path, EMSMDB | NSPI)).then_some("1");
    assert_eq!(
        values(hyper::header::HeaderName::from_static("x-responsecode")),
        code.as_slice(),
        "{path}"
    );
    assert!(
        body.collect().await.unwrap().to_bytes().is_empty(),
        "{path}"
    );
    headers
}

async fn service(request: Request<Body>, enabled: bool) -> Response<Body> {
    match request.uri().path() {
        XML | SVC | OAB => {
            AutodiscoverOabService { enabled }
                .handle(request, None, &context(), REQUEST_ID, |_| {
                    panic!("anonymous settings lookup")
                })
                .await
        }
        EWS => {
            EwsDispatchService { enabled }
                .handle(request, None, &context(), REQUEST_ID, &Anonymous)
                .await
        }
        EAS => {
            EasDispatchService { enabled }
                .handle(
                    request,
                    |_| {
                        assert!(enabled, "disabled device lookup");
                        None
                    },
                    None,
                )
                .await
        }
        EMSMDB | NSPI => {
            MapiDispatchService { enabled }
                .dispatch(
                    request,
                    async |_| {
                        assert!(enabled, "disabled MAPI lookup");
                        None
                    },
                    async |_, _, _| panic!("anonymous MAPI operation"),
                )
                .await
        }
        path => panic!("unexpected probe {path}"),
    }
}

#[tokio::test]
async fn exchange_services_challenge_before_reading_or_resolving_identity() {
    for (path, method, scheme) in [
        (XML, Method::GET, BASIC),
        (XML, Method::POST, BASIC),
        (SVC, Method::POST, BASIC),
        (EWS, Method::POST, EWS_CHALLENGE),
        (EAS, Method::OPTIONS, BASIC),
        (EAS, Method::POST, BASIC),
        (EMSMDB, Method::POST, "NTLM, Negotiate"),
        (NSPI, Method::POST, "NTLM, Negotiate"),
        (OAB, Method::GET, "NTLM"),
    ] {
        let cache = if matches!(path, EMSMDB | NSPI) {
            "private, no-store"
        } else {
            "no-store"
        };
        for enabled in [true, false] {
            let expected = enabled.then_some(scheme);
            let reply = service(probe(&method, path, unread()), enabled).await;
            let anonymous = assert_refusal(reply, path, expected, cache).await;
            for request in untrusted_probes(&method, path) {
                let reply = service(request, enabled).await;
                let headers = assert_refusal(reply, path, expected, cache).await;
                assert_eq!(headers, anonymous, "{method} {path} enabled={enabled}");
            }
        }
    }
}

#[tokio::test]
async fn empty_and_malformed_autodiscover_soap_fail_before_parsing() {
    // SE can return 400 for an empty POST. Setjoin challenges first.
    for payload in ["", "<s:Envelope><s:Body>", "<Mailbox>a@example.org</Wrong>"] {
        let body = Full::new(Bytes::from_static(payload.as_bytes()))
            .map_err(|never| match never {})
            .boxed();
        let mut request = probe(&Method::POST, SVC, body);
        request
            .headers_mut()
            .insert(CONTENT_TYPE, "text/xml; charset=utf-8".parse().unwrap());
        let reply = service(request, true).await;
        assert_refusal(reply, SVC, Some(BASIC), "no-store").await;
    }
}

// A subject alone cannot establish an authenticated mailbox session.
#[derive(Default)]
struct SubjectOnly(AtomicUsize);

impl AuthAuthority for SubjectOnly {
    fn introspect_token<'a>(
        &'a self,
        token: &'a str,
    ) -> AuthFuture<'a, Result<serde_json::Value, AuthAuthorityError>> {
        assert_eq!(token, "subject-only");
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(async { Ok(serde_json::json!({"sub": "1"})) })
    }

    fn handle_http<'a>(
        &'a self,
        _: Request<AuthBody>,
        _: AuthRequestMeta,
    ) -> AuthFuture<'a, Result<Response<AuthBody>, AuthAuthorityError>> {
        panic!("unexpected auth HTTP call")
    }

    fn verifying_key<'a>(&'a self, _: &'a str) -> AuthFuture<'a, Option<VerifyingKey>> {
        panic!("unexpected key lookup")
    }

    fn jwks_json(&self) -> AuthFuture<'_, Result<String, AuthAuthorityError>> {
        panic!("unexpected JWKS lookup")
    }

    fn disable_user_sessions(
        &self,
        _: DisableTarget,
    ) -> AuthFuture<'_, Result<DisableOutcome, AuthAuthorityError>> {
        panic!("unexpected session change")
    }

    fn revoke_token<'a>(&'a self, _: &'a str) -> AuthFuture<'a, Result<(), AuthAuthorityError>> {
        panic!("unexpected revocation")
    }

    fn mint_drive_token(
        &self,
        _: DriveTokenRequest,
    ) -> AuthFuture<'_, Result<DriveTokenResponse, AuthAuthorityError>> {
        panic!("unexpected token issuance")
    }

    fn mint_agent_token(
        &self,
        _: AgentTokenMintRequest,
    ) -> AuthFuture<'_, Result<AgentTokenMintResponse, AuthAuthorityError>> {
        panic!("unexpected token issuance")
    }

    fn reload(&self) -> AuthFuture<'_, Result<(), AuthAuthorityError>> {
        panic!("unexpected reload")
    }

    fn is_in_process(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn gateway_rejects_subject_only_and_spoofed_identity_before_dispatch() {
    let authority = Arc::new(SubjectOnly::default());
    let provider = gateway::AuthAuthorityProtocolHost::new(Some(authority.clone()));
    let all = gateway::parse_exchange_protocols(Some("all")).unwrap();
    let off = gateway::parse_exchange_protocols(None).unwrap();
    for (path, method, scheme) in [
        (XML, Method::GET, MAILBOX),
        (XML, Method::POST, MAILBOX),
        (SVC, Method::POST, MAILBOX),
        (EWS, Method::POST, MAILBOX),
        (EAS, Method::POST, BASIC),
        (EMSMDB, Method::POST, MAILBOX),
        (NSPI, Method::POST, MAILBOX),
        (OAB, Method::GET, MAILBOX),
    ] {
        let mut disabled = all;
        match path {
            XML | SVC => disabled.autodiscover = false,
            EWS => disabled.ews = false,
            EAS => disabled.eas = false,
            EMSMDB | NSPI => disabled.mapi_http = false,
            OAB => disabled.oab = false,
            _ => unreachable!(),
        }
        for verb in [method, Method::DELETE, Method::OPTIONS] {
            for flags in [off, disabled, all] {
                let router = ExchangeProtocolRouter::new(flags);
                let expected = (flags == all).then_some(scheme);
                let request = probe(&verb, path, unread());
                let reply = gateway::dispatch(&router, &provider, request, &context()).await;
                let anonymous = assert_refusal(reply, path, expected, "no-store").await;
                for request in untrusted_probes(&verb, path) {
                    let reply = gateway::dispatch(&router, &provider, request, &context()).await;
                    let headers = assert_refusal(reply, path, expected, "no-store").await;
                    assert_eq!(headers, anonymous, "{verb} {path} {flags:?}");
                }
                // Only the enabled Bearer probe should reach introspection.
                assert_eq!(
                    authority.0.swap(0, Ordering::Relaxed),
                    usize::from(flags == all),
                    "{verb} {path} {flags:?}"
                );
            }
        }
    }
}

struct Anonymous;

// Any EWS callback before authentication would disclose mailbox state.
impl EwsHost for Anonymous {
    fn mailbox_scope(&self, _: &MailboxPrincipal) -> Option<MailboxScope> {
        panic!("anonymous mailbox scope lookup")
    }

    async fn current_authority(&self, _: &MailboxPrincipal) -> Option<AuthorityKey> {
        panic!("anonymous authority lookup")
    }

    async fn read(&self, _: &MailboxPrincipal, _: Operation, _: Vec<u8>) -> Response<Body> {
        panic!("anonymous read")
    }

    async fn lookup_batch(
        &self,
        _: &MutateCapability,
        _: &items::Request,
    ) -> Result<batch::Snapshot, DispatchError> {
        panic!("anonymous batch lookup")
    }

    async fn execute_batch(
        &self,
        _: &MutateCapability,
        _: &[items::Mutation<'_>],
    ) -> Result<batch::Outcomes, DispatchError> {
        panic!("anonymous batch execution")
    }

    fn delegate_scope(
        &self,
        _: &MailboxPrincipal,
    ) -> Option<(delegates::Principal, delegates::Mailbox<'_>)> {
        panic!("anonymous delegate lookup")
    }

    async fn delegate(
        &self,
        _: &MailboxPrincipal,
        _: &delegates::AuthorizedRequest<'_>,
    ) -> Result<delegate::Outcome, DispatchError> {
        panic!("anonymous delegate operation")
    }

    async fn resolve_folder<'a>(
        &'a self,
        _: &MailboxPrincipal,
        _: &FolderId,
    ) -> Result<folder::Snapshot<'a>, DispatchError> {
        panic!("anonymous folder lookup")
    }

    async fn folder(
        &self,
        _: &MailboxPrincipal,
        _: &FolderId,
        _: folder::Operation<'_>,
    ) -> Result<String, DispatchError> {
        panic!("anonymous folder operation")
    }

    async fn oof(&self, _: &MailboxPrincipal, _: EwsRequest<'_>) -> Result<String, DispatchError> {
        panic!("anonymous mailbox operation")
    }

    async fn subscription(
        &self,
        _: &MailboxPrincipal,
        _: &str,
    ) -> Result<Arc<streaming::Subscription>, streaming::LookupError> {
        panic!("anonymous subscription")
    }
}

impl ProtocolHost for Anonymous {
    fn autodiscover(&self) -> Option<Settings<'_>> {
        let endpoints = Endpoints {
            server: "example.org",
            ews_url: "https://example.org/EWS/Exchange.asmx",
            oab_url: "https://example.org/OAB/",
            mapi_mail_store_url: "https://example.org/mapi/emsmdb/",
            mapi_address_book_url: "https://example.org/mapi/nspi/",
        };
        Some(Settings {
            email: "a@example.org",
            display_name: "A",
            internal: endpoints,
            external: endpoints,
        })
    }

    fn repository(&self, mount: &str) -> Option<GitRepository<'_>> {
        assert_eq!(mount, "/git/team/app.git");
        Some(GitRepository {
            authenticated: None,
            access: RepositoryAccess {
                current: AuthorityKey {
                    actor: ActorId::new(1).unwrap(),
                    scope: ResourceScope::Drive(SpaceId::new(2).unwrap()),
                    generation: Generation(3),
                },
                can_write: false,
            },
            refs: &[],
            resolve: Box::new(|_| panic!("anonymous LFS resolution")),
        })
    }
}

fn unread() -> Body {
    type Frame = Result<hyper::body::Frame<Bytes>, BoxError>;
    StreamBody::new(futures_util::stream::poll_fn::<Frame, _>(|_| {
        panic!("request body polled before authentication")
    }))
    .boxed()
}

#[tokio::test]
async fn router_hides_methods_and_never_buffers_anonymous_git_requests() {
    let context = context();
    let mailbox = Some(MAILBOX);
    // Without gateway admission there is no device session or OAB policy.
    // The inner router must hide those resources even with flags enabled.
    for (path, method, challenge) in [
        (XML, Method::POST, mailbox),
        ("/Autodiscover/Autodiscover.svc", Method::POST, mailbox),
        (EWS, Method::POST, mailbox),
        (EAS, Method::POST, None),
        (EMSMDB, Method::POST, mailbox),
        (NSPI, Method::POST, mailbox),
        (OAB, Method::GET, None),
        (
            "/git/team/app.git/info/refs?service=git-upload-pack",
            Method::GET,
            Some("Bearer"),
        ),
        (
            "/git/team/app.git/info/lfs/objects/batch",
            Method::POST,
            Some("Bearer"),
        ),
    ] {
        for verb in [method, Method::DELETE, Method::OPTIONS] {
            for flags in [ProtocolSurfaceFlags::default(), ProtocolSurfaceFlags::ALL] {
                let router = ExchangeProtocolRouter::new(flags);
                let mut request = probe(&verb, path, unread());
                if path.ends_with("/batch") {
                    request
                        .headers_mut()
                        .insert(CONTENT_TYPE, HeaderValue::from_static(LFS_MEDIA_TYPE));
                }
                let enabled = flags == ProtocolSurfaceFlags::ALL;
                assert_eq!(router.matches(request.uri().path()), enabled, "{path}");
                let reply = router
                    .dispatch(request, &context, REQUEST_ID, &mut Anonymous)
                    .await;
                assert_refusal(reply, path, challenge.filter(|_| enabled), "no-store").await;
            }
        }
    }
}
