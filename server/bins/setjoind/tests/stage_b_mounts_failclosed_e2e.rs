//! Exercise Stage B through the runtime route builder and the HTTP listener.
#![forbid(unsafe_code)]

use crate::{
    common,
    workers_standalone::{in_fixture_child, run_fixture_child},
};
use hyper::{header, Method, Request, StatusCode};
use setjoin_admin_adapters::{
    pst_import::{self as pst, Checkpoint, Decoded, Head, Scope},
    sidecar_admin::{ApprovedRelease, ReleaseInventory, SidecarAdminConfig},
};
use setjoin_authz::principals::{AdminPermissionProof as Proof, TxFactory, UserPrincipal};
use setjoin_conformance::harness::Db;
use setjoin_drive::pdf_envelope::VersionScope;
use setjoin_http_adapters::{
    configuration::{Runtime, Settings},
    pdfset_sidecar::{self as pdf, AuditedCopy, Document, Invocation, Raster, Sidecar, Tile},
    proxy, TrustedProxies,
};
use setjoin_mailboxes::pst_import_manifest::{MailboxMessage, Manifest, SourceItem};
use setjoin_office::pdf_wasm_viewport::CopyAudit;
use setjoin_pg::{AppPool, WorkerPool};
use setjoin_worker_adapters::webhook::Dispatcher;
use setjoind::{
    runtime::routes::{self, RouteDeps},
    stage_b::{PdfHost, PstJobs, Services},
    Config, Gateway,
};
use std::{net::Ipv4Addr, sync::Arc};
use tokio::{net::TcpListener, sync::mpsc};
use tokio_util::sync::CancellationToken;

const PDF: &str = "/api/pdfset/2/3/4";
const LIST: &str = "/api/admin/domains/7/sidecars";
const ITEM: &str = "/api/admin/domains/7/sidecars/pdfcraft";
const PST: &str = "/api/admin/mailboxes/3/pst-import/42";

#[test]
fn invalid_sidecar_config_discards_even_a_previous_binding() {
    for (enabled, domain_id) in [(false, 7), (true, 0), (true, -1)] {
        let (tx, mut previous) = mpsc::channel(1);
        let services = Services::default().with_sidecar_admin(
            SidecarAdminConfig {
                enabled: true,
                domain_id: 7,
            },
            Arc::new(Unreachable),
            tx,
        );
        assert!(matches!(
            previous.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        let (tx, mut replacement) = mpsc::channel(1);
        let services = services.with_sidecar_admin(
            SidecarAdminConfig { enabled, domain_id },
            Arc::new(Unreachable),
            tx,
        );
        for receiver in [&mut previous, &mut replacement] {
            assert!(matches!(
                receiver.try_recv(),
                Err(mpsc::error::TryRecvError::Disconnected)
            ));
        }
        drop(services);
    }
}

#[tokio::test]
async fn only_explicit_runtime_bindings_reach_session_admission() {
    // The builder reads process-wide pool settings. Isolate them from other
    // suite tests and keep the fixture's database lock in the parent.
    let module = module_path!().split_once("::").unwrap().1;
    let case = format!("{module}::only_explicit_runtime_bindings_reach_session_admission");
    if !in_fixture_child(&case) {
        let db = Db::for_case("stage_b_mounts").expect("database fixture required");
        run_fixture_child(&case, |cmd| {
            cmd.env("DB_DSN", db.app_dsn())
                .env(
                    "DB_WORKER_DSN",
                    db.worker.as_deref().expect("worker fixture required"),
                )
                .env("DB_DIRECT_DSN", &db.direct)
                .env(
                    "SETJOIN_PG_DEADLINE_MS",
                    std::env::var("SETJOIN_PG_DEADLINE_MS").unwrap(),
                );
        });
        return;
    }

    check_mounts("default", Services::default(), &[]).await;
    for (label, enabled, domain_id, expected) in [
        ("disabled", false, 7, &[][..]),
        ("zero domain", true, 0, &[][..]),
        ("sidecars", true, 7, &[LIST, ITEM][..]),
    ] {
        let (tx, mut audit) = mpsc::channel(1);
        let services = Services::default().with_sidecar_admin(
            SidecarAdminConfig { enabled, domain_id },
            Arc::new(Unreachable),
            tx,
        );
        check_mounts(label, services, expected).await;
        assert!(matches!(
            audit.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
    }
    check_mounts("pdf", Services::default().with_pdfset(Unreachable), &[PDF]).await;
    check_mounts(
        "pst",
        Services::default().with_pst_import(Unreachable),
        &[PST],
    )
    .await;
}

async fn check_mounts(label: &str, services: Services, mounted: &[&str]) {
    let gateway = gateway(services).await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let server = tokio::spawn(gateway.serve_until(listener, stop.clone().cancelled_owned()));
    let operations = [
        (Method::POST, PDF),
        (Method::GET, LIST),
        (Method::GET, ITEM),
        (Method::PUT, ITEM),
        (Method::POST, PST),
    ];
    // A missing handler must also suppress method discovery.
    let discovery = [PDF, LIST, ITEM, PST]
        .into_iter()
        .filter(|path| !mounted.contains(path))
        .map(|path| (Method::OPTIONS, path));
    for (method, path) in operations.into_iter().chain(discovery) {
        let request = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(header::HOST, "setjoin.test")
            .body(common::full(""))
            .unwrap();
        let reply = common::send(addr, request).await;
        let context = format!("{label} {method} {path}");
        assert!(!reply.headers().contains_key(header::ALLOW), "{context}");
        assert!(!reply.headers().contains_key(header::LOCATION), "{context}");
        let bound = mounted.contains(&path);
        assert_eq!(
            reply.headers().contains_key(header::WWW_AUTHENTICATE),
            bound,
            "{context}"
        );
        if bound {
            assert_eq!(reply.status(), StatusCode::UNAUTHORIZED, "{context}");
        } else {
            assert_eq!(reply.status(), StatusCode::NOT_FOUND, "{context}");
            assert_eq!(
                common::body_bytes(reply).await,
                "404 page not found\n",
                "{context}"
            );
        }
    }
    stop.cancel();
    common::within(server).await.unwrap();
}

async fn gateway(stage_b: Services) -> Gateway {
    setjoin_tls::install_default_provider();
    let settings = Settings::load_ordered(&[]).unwrap();
    let app = AppPool::from_dsn(&std::env::var("DB_DSN").unwrap(), 4).unwrap();
    let worker = WorkerPool::from_dsn(&std::env::var("DB_WORKER_DSN").unwrap(), 4).unwrap();
    let deps = RouteDeps {
        stage_b,
        configuration: Arc::new(Runtime::new_ordered(vec![], settings.clone()).unwrap()),
        tx_factory: Some(TxFactory::without_listener(app, Some(worker.admin_pool()))),
        webhook: Some(Dispatcher::new(worker.clone(), None)),
        worker_pool: Some(worker),
        boot_posture: Arc::new(setjoin_boot::BootPosture::bare()),
        allow_private_keys: false,
        approval_key: None,
        chain: None,
        threat: None,
        lifecycle: None,
        ldap: None,
        ad: None,
        subscription_sync: None,
        migration_runner: None,
        federation: None,
        platform_storage: None,
        auth_authority: None,
        listen_hub: None,
        search_facade: None,
        search_work_queue: None,
        http_listen_addr: None,
    };
    let (routes, edge_limit) = routes::build(&settings, deps).await.unwrap();
    Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("").unwrap(),
            upstream_header_timeout: proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit,
        },
        routes,
    )
    .unwrap()
}

// Anonymous requests must stop before any host or backend operation.
struct Unreachable;

impl ReleaseInventory for Unreachable {
    fn approved(&self, _: i64, _: &str) -> Option<ApprovedRelease<'_>> {
        unreachable!()
    }
}

impl Sidecar for Unreachable {
    async fn render(&self, _: Invocation<'_>, _: Tile) -> Option<Raster> {
        unreachable!()
    }

    async fn audit(&self, _: Invocation<'_>) -> Option<CopyAudit> {
        unreachable!()
    }
}

impl PdfHost for Unreachable {
    async fn open(
        &self,
        _: &UserPrincipal,
        _: VersionScope,
    ) -> Result<(Document, CancellationToken), pdf::Error> {
        unreachable!()
    }

    async fn publish(
        &self,
        _: &UserPrincipal,
        _: AuditedCopy,
        _: &CancellationToken,
    ) -> Result<(), pdf::Error> {
        unreachable!()
    }
}

impl PstJobs for Unreachable {
    type Store = Self;

    async fn open(&self, _: &Proof, _: Scope) -> Result<(Manifest, Self::Store), pst::Error> {
        unreachable!()
    }
}

impl pst::Backend for Unreachable {
    async fn load(&mut self, _: &Proof, _: Scope) -> Result<Checkpoint, pst::Error> {
        unreachable!()
    }

    async fn committed(
        &mut self,
        _: &Proof,
        _: Scope,
        _: &[[u8; 32]],
    ) -> Result<Vec<MailboxMessage>, pst::Error> {
        unreachable!()
    }

    async fn decode(
        &mut self,
        _: &Proof,
        _: Scope,
        _: &str,
        _: &SourceItem,
    ) -> Result<Decoded, pst::Error> {
        unreachable!()
    }

    async fn import_once(
        &mut self,
        _: &Proof,
        _: Scope,
        _: Head,
        _: &str,
        _: &SourceItem,
        _: Vec<u8>,
    ) -> Result<MailboxMessage, pst::Error> {
        unreachable!()
    }

    async fn save(
        &mut self,
        _: &Proof,
        _: Scope,
        _: Head,
        _: Checkpoint,
    ) -> Result<(), pst::Error> {
        unreachable!()
    }
}
