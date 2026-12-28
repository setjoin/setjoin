//! Exercise the actual gateway before touching a DB, job, document or engine.
#![forbid(unsafe_code)]

use super::*;
use crate::stage_b::{PdfHost, PstJobs, Services};
use hyper::header::{ALLOW, WWW_AUTHENTICATE};
use setjoin_admin_adapters::{
    pst_import::{self as pst, Checkpoint, Decoded, Head, Scope as Job},
    sidecar_admin::{ApprovedRelease, ReleaseInventory, SidecarAdminConfig},
};
use setjoin_authz::{
    policy_gate::{BoxFuture, GateAdmission, ProtocolSurface},
    principals::{AdminPermissionProof as Proof, TxFactory, UserPrincipal},
    token::{KeySource, VerifyingKey},
};
use setjoin_drive::pdf_envelope::VersionScope;
use setjoin_http_adapters::pdfset_sidecar::{
    self as pdf, AuditedCopy, Document, Invocation, Raster, Sidecar, Tile,
};
use setjoin_mailboxes::pst_import_manifest::{MailboxMessage, Manifest, SourceItem};
use setjoin_office::pdf_wasm_viewport::CopyAudit;
use tokio_util::sync::CancellationToken;

const PDF: &str = "/api/pdfset/2/3/4";
const LIST: &str = "/api/admin/domains/7/sidecars";
const ITEM: &str = "/api/admin/domains/7/sidecars/pdfcraft";
const PST: &str = "/api/admin/mailboxes/3/pst-import/42";
const OPERATIONS: [(Method, &str); 5] = [
    (Method::POST, PDF),
    (Method::GET, LIST),
    (Method::GET, ITEM),
    (Method::PUT, ITEM),
    (Method::POST, PST),
];

pub(crate) struct Stub;

impl KeySource for Stub {
    async fn key(&self, _: &str) -> Option<VerifyingKey> {
        panic!("unexpected token lookup")
    }
}

impl ReleaseInventory for Stub {
    fn approved(&self, _: i64, _: &str) -> Option<ApprovedRelease<'_>> {
        panic!("unauthorized inventory access")
    }
}

impl Sidecar for Stub {
    async fn render(&self, _: Invocation<'_>, _: Tile) -> Option<Raster> {
        panic!("unauthorized render")
    }

    async fn audit(&self, _: Invocation<'_>) -> Option<CopyAudit> {
        panic!("unauthorized audit")
    }
}

impl PdfHost for Stub {
    async fn open(
        &self,
        _: &UserPrincipal,
        _: VersionScope,
    ) -> Result<(Document, CancellationToken), pdf::Error> {
        panic!("unauthorized document access")
    }

    async fn publish(
        &self,
        _: &UserPrincipal,
        _: AuditedCopy,
        _: &CancellationToken,
    ) -> Result<(), pdf::Error> {
        panic!("unauthorized publication")
    }
}

impl PstJobs for Stub {
    type Store = Stub;

    async fn open(&self, _: &Proof, _: Job) -> Result<(Manifest, Stub), pst::Error> {
        panic!("unauthorized job access")
    }
}

impl pst::Backend for Stub {
    async fn load(&mut self, _: &Proof, _: Job) -> Result<Checkpoint, pst::Error> {
        panic!("unexpected checkpoint load")
    }
    async fn committed(
        &mut self,
        _: &Proof,
        _: Job,
        _: &[[u8; 32]],
    ) -> Result<Vec<MailboxMessage>, pst::Error> {
        panic!("unexpected receipt lookup")
    }
    async fn decode(
        &mut self,
        _: &Proof,
        _: Job,
        _: &str,
        _: &SourceItem,
    ) -> Result<Decoded, pst::Error> {
        panic!("unexpected decode")
    }
    async fn import_once(
        &mut self,
        _: &Proof,
        _: Job,
        _: Head,
        _: &str,
        _: &SourceItem,
        _: Vec<u8>,
    ) -> Result<MailboxMessage, pst::Error> {
        panic!("unexpected import")
    }
    async fn save(&mut self, _: &Proof, _: Job, _: Head, _: Checkpoint) -> Result<(), pst::Error> {
        panic!("unexpected checkpoint save")
    }
}

impl http_gate::HttpPolicyGate for Stub {
    fn check_optional_guest_belt<'a>(
        &'a self,
        _: &'a hyper::HeaderMap,
        _: &'a str,
        _: &'a str,
        _: ProtocolSurface,
        _: &'a ClientIdentity,
    ) -> BoxFuture<'a, Option<Response<Body>>> {
        panic!("disabled path reached guest admission")
    }

    fn admit_http<'a>(
        &'a self,
        _: &'a mut Request<Body>,
        _: &'a RequestContext,
        _: ProtocolSurface,
        _: bool,
    ) -> BoxFuture<'a, Result<Option<GateAdmission>, Response<Body>>> {
        panic!("disabled path reached authentication")
    }
}

pub(crate) struct RefuseSession;

impl http_gate::HttpPolicyGate for RefuseSession {
    fn check_optional_guest_belt<'a>(
        &'a self,
        _: &'a hyper::HeaderMap,
        _: &'a str,
        _: &'a str,
        _: ProtocolSurface,
        _: &'a ClientIdentity,
    ) -> BoxFuture<'a, Option<Response<Body>>> {
        Box::pin(async { None })
    }

    fn admit_http<'a>(
        &'a self,
        req: &'a mut Request<Body>,
        ctx: &'a RequestContext,
        surface: ProtocolSurface,
        requires_session: bool,
    ) -> BoxFuture<'a, Result<Option<GateAdmission>, Response<Body>>> {
        assert!(requires_session);
        assert_eq!(surface, ProtocolSurface::Http);
        assert_eq!(
            req.extensions().get::<http_gate::PdfSetRequest>().is_some(),
            req.uri().path() == PDF
        );
        Box::pin(async move {
            Err(http_gate::problem(
                req.headers(),
                &ctx.identity,
                403,
                "denied",
            ))
        })
    }
}

pub(crate) fn gateway(routes: RouteTable) -> Gateway {
    Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("").unwrap(),
            upstream_header_timeout: proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: Some(jmap::limit::EdgeLimit::new(jmap::limit::Limiter::new(
                200, 60,
            ))),
        },
        routes.with_catchall(catchall::CatchallRoute::new()),
    )
    .unwrap()
}

pub(crate) fn bound(services: Services) -> RouteTable {
    let factory =
        TxFactory::new(setjoin_pg::AppPool::from_dsn_with("", 1, Default::default()).unwrap());
    let worker =
        setjoin_pg::WorkerPool::from_dsn_with("dbname=setjoin_test", 1, Default::default())
            .unwrap();
    let mut table = RouteTable::default();
    table.stage_b = services.bind(&factory, &worker, Arc::new(Stub), "mailserver");
    table
}

pub(crate) fn request(method: Method, path: &str) -> Request<Body> {
    type Frame = Result<hyper::body::Frame<bytes::Bytes>, setjoin_http_adapters::BoxError>;
    let stream = futures_util::stream::poll_fn(|_| -> std::task::Poll<Option<Frame>> {
        panic!("unexpected body poll")
    });
    Request::builder()
        .method(method)
        .uri(path)
        .header("host", "setjoin.test")
        .header("x-request-id", "mount-test")
        .header("x-admin", "true")
        .header("x-tenant-id", "7")
        .body(http_body_util::StreamBody::new(stream).boxed())
        .unwrap()
}

pub(crate) async fn send(gateway: &Gateway, request: Request<Body>) -> Response<Body> {
    handle(
        &gateway.shared,
        "192.0.2.25:8080".parse().unwrap(),
        request,
        true,
    )
    .await
}

#[tokio::test]
async fn default_off_hides_every_method_before_csrf_auth_and_body() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let configured_off = Services::default().with_sidecar_admin(
        SidecarAdminConfig {
            enabled: false,
            domain_id: 7,
        },
        Arc::new(Stub),
        tx,
    );
    for mut routes in [RouteTable::default(), bound(configured_off)] {
        routes.policy_gate = Some(Arc::new(Stub));
        let gateway = gateway(routes);
        for path in [PDF, LIST, ITEM, PST] {
            for method in [
                Method::POST,
                Method::GET,
                Method::HEAD,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::OPTIONS,
            ] {
                for hostile in [false, true] {
                    let mut req = request(method.clone(), path);
                    if hostile {
                        *req.uri_mut() = format!("{path}?bad=%ff").parse().unwrap();
                        req.headers_mut()
                            .insert("origin", "https://foreign.test".parse().unwrap());
                        req.headers_mut()
                            .insert("authorization", "Bearer fake".parse().unwrap());
                    }
                    let reply = send(&gateway, req).await;
                    assert_eq!(reply.status(), StatusCode::NOT_FOUND, "{method} {path}");
                    for name in ["allow", "location", "www-authenticate"] {
                        assert!(!reply.headers().contains_key(name));
                    }
                    assert_eq!(
                        reply.into_body().collect().await.unwrap().to_bytes(),
                        "404 page not found\n"
                    );
                }
            }
        }
    }
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn pdf_opt_in_requires_policy_admission_and_leaves_admin_disabled() {
    let mut routes = bound(Services::default().with_pdfset(Stub));
    routes.policy_gate = Some(Arc::new(RefuseSession));
    let host = gateway(routes);
    for (method, path) in OPERATIONS.into_iter().chain([(Method::GET, PDF)]) {
        let reply = send(&host, request(method, path)).await;
        assert_eq!(
            reply.status(),
            if path == PDF {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::NOT_FOUND
            }
        );
        assert!(!reply.headers().contains_key(ALLOW));
    }
}

#[tokio::test]
async fn bound_handlers_challenge_before_io_and_reject_wrong_methods_and_origins() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let services = Services::default()
        .with_pdfset(Stub)
        .with_pst_import(Stub)
        .with_sidecar_admin(
            SidecarAdminConfig {
                enabled: true,
                domain_id: 7,
            },
            Arc::new(Stub),
            tx,
        );
    let host = gateway(bound(services));
    let auth = host.clone().with_auth_routes();
    for (method, path) in OPERATIONS {
        let challenge = send(&host, request(method.clone(), path)).await;
        assert_eq!(
            challenge.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {path}"
        );
        assert!(challenge.headers().contains_key(WWW_AUTHENTICATE));
        assert!(!challenge.headers().contains_key(ALLOW));
        assert_eq!(challenge.headers()["x-request-id"], "mount-test");
        assert_eq!(challenge.headers()["x-content-type-options"], "nosniff");
        for (gateway, uri) in [(&auth, path), (&host, &path[4..])] {
            assert_eq!(
                send(gateway, request(method.clone(), uri)).await.status(),
                StatusCode::NOT_FOUND
            );
        }
        if method != Method::GET {
            let mut req = request(method, path);
            req.headers_mut()
                .insert("origin", "https://foreign.test".parse().unwrap());
            assert_eq!(send(&host, req).await.status(), StatusCode::FORBIDDEN);
        }
    }
    let mut duplicate = request(Method::PUT, ITEM);
    duplicate
        .headers_mut()
        .append("origin", "https://setjoin.test".parse().unwrap());
    duplicate
        .headers_mut()
        .append("origin", "https://foreign.test".parse().unwrap());
    assert_eq!(send(&host, duplicate).await.status(), StatusCode::FORBIDDEN);
    for (path, allow) in [(LIST, "GET"), (ITEM, "GET, PUT"), (PST, "POST")] {
        for method in [Method::HEAD, Method::DELETE, Method::OPTIONS] {
            let reply = send(&host, request(method, path)).await;
            assert_eq!(reply.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(reply.headers()[ALLOW], allow);
            assert_eq!(reply.headers()["x-content-type-options"], "nosniff");
            assert_eq!(reply.headers()["cache-control"], "no-store");
        }
    }
    let pdf = send(&host, request(Method::GET, PDF)).await;
    assert_eq!(pdf.status(), StatusCode::UNAUTHORIZED);
    assert!(!pdf.headers().contains_key(ALLOW));
    assert!(rx.try_recv().is_err());
}
