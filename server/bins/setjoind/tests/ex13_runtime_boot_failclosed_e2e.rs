//! EX13 startup through the public service preflight and the unified HTTP host.
#![forbid(unsafe_code)]

use std::{env, net::Ipv4Addr, sync::Arc, time::Duration};

use setjoin_authz::{auth_authority::RemoteAuthAuthority, principals::TxFactory};
use setjoin_boot::{
    gated_services_boot::{Bindings, Flags},
    BootPosture, Subsystems,
};
use setjoin_http_adapters::{
    configuration::{Runtime, Settings},
    exchange_protocol_router::ProtocolSurfaceFlags,
};
use setjoin_tls::Frontend;
use setjoind::{
    activation::{Activated, SdNotify},
    exchange_runtime_boot::{ExchangeRuntimeBoot, ServiceBackend},
    exchange_service_wiring::{ExchangeServiceWiring, HostBindings},
    parse_exchange_protocols,
    runtime::{run_with_options, RuntimeOptions},
    AuthAuthorityProtocolHost, HEALTH_PATH,
};
use tokio::{net::TcpListener, process::Command, time::timeout};
use tokio_util::sync::CancellationToken;

const PROTOCOLS: &str = "SETJOIN_EXCHANGE_PROTOCOLS";
const EAS: &str = "SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_EAS";
const OAB: &str = "SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_OAB";
const MIXED: &str = "autodiscover, ews, mapi_http, eas, oab";
const HOST: HostBindings = HostBindings {
    https_ready: true,
    auth_authority: true,
    production_backend: true,
    policy_gate: true,
};

fn bindings() -> Bindings {
    Bindings {
        http_enabled: true,
        request_pool_configured: true,
        tls_key_bound: true,
        ..Default::default()
    }
}

fn qualified(selection: Option<&str>) -> Flags<'_> {
    Flags {
        exchange_protocols: selection,
        allow_qualification_eas: Some("1"),
        allow_qualification_oab: Some("1"),
        ..Default::default()
    }
}

#[test]
fn off_requires_no_bindings_and_qualification_alone_never_selects_a_protocol() {
    for flags in [Flags::default(), qualified(None)] {
        for (shared, host) in [
            (Bindings::default(), HostBindings::default()),
            (bindings(), HOST),
        ] {
            let wiring = ExchangeServiceWiring::prepare(flags, shared, host).unwrap();
            assert_eq!(wiring.protocols(), ProtocolSurfaceFlags::default());
        }
    }
    let owner = Bindings {
        owner_dsn_present: true,
        ..bindings()
    };
    for flags in [Flags::default(), qualified(Some(MIXED))] {
        assert_eq!(
            ExchangeServiceWiring::prepare(flags, owner, HOST),
            Err("DB_OWNER_DSN must be absent from runtime units")
        );
    }
}

#[test]
fn each_protocol_and_mixed_selection_require_independent_host_and_shared_bindings() {
    for selection in ["autodiscover", "ews", "mapi_http", "eas", "oab", MIXED] {
        let flags = qualified(Some(selection));
        let expected = parse_exchange_protocols(Some(selection)).unwrap();
        // Vary all seven independent bindings, including contradictory
        // evidence such as a ready HTTPS host with no TLS key binding.
        const COMPLETE: u8 = 0b111_1111;
        for mask in 0..=COMPLETE {
            let shared = Bindings {
                http_enabled: mask & 1 != 0,
                request_pool_configured: mask & 2 != 0,
                tls_key_bound: mask & 4 != 0,
                ..Default::default()
            };
            let host = HostBindings {
                https_ready: mask & 8 != 0,
                auth_authority: mask & 16 != 0,
                production_backend: mask & 32 != 0,
                policy_gate: mask & 64 != 0,
            };
            let result = ExchangeServiceWiring::prepare(flags, shared, host);
            if mask == COMPLETE {
                assert_eq!(result.unwrap().protocols(), expected);
            } else {
                let reason = match mask & 7 {
                    7 => "incomplete Exchange HTTPS service bindings",
                    3 => "gated routes require a TLS certificate and key binding",
                    _ => "gated routes require HTTP and the request database pool",
                };
                assert_eq!(result, Err(reason), "{selection} with bindings {mask:07b}");
            }
        }
    }
}

#[test]
fn invalid_or_partially_qualified_lists_never_admit_a_subset() {
    for raw in [
        "drive_git",
        "ews,drive_git,mapi_http",
        "eas,oab,drive_git",
        "all",
    ] {
        assert!(parse_exchange_protocols(Some(raw)).unwrap().drive_git);
        assert_eq!(
            ExchangeServiceWiring::prepare(qualified(Some(raw)), bindings(), HOST),
            Err("Exchange cannot mount drive_git")
        );
    }
    for raw in ["", "ews,,oab", "ews, ews", "all,ews", "ews,unknown"] {
        assert!(ExchangeServiceWiring::prepare(qualified(Some(raw)), bindings(), HOST).is_err());
    }
    let flags = qualified(Some(MIXED));
    for value in [
        None,
        Some(""),
        Some("0"),
        Some("true"),
        Some("01"),
        Some("1 "),
    ] {
        let mut missing_eas = flags;
        missing_eas.allow_qualification_eas = value;
        let mut missing_oab = flags;
        missing_oab.allow_qualification_oab = value;
        for (gate, invalid) in [(EAS, missing_eas), (OAB, missing_oab)] {
            let error = ExchangeServiceWiring::prepare(invalid, bindings(), HOST).unwrap_err();
            assert!(error.contains(gate), "{value:?}: {error}");
        }
    }
    let wiring = ExchangeServiceWiring::prepare(flags, bindings(), HOST).unwrap();
    assert_eq!(
        wiring.protocols(),
        ProtocolSurfaceFlags {
            drive_git: false,
            ..ProtocolSurfaceFlags::ALL
        }
    );
}

// The public boot path reads process settings. Re-run just this case with a
// fresh environment so concurrent tests cannot change its selection or pools.
async fn isolated(name: &str, vars: &[(&str, &str)], check: impl std::future::Future<Output = ()>) {
    const CHILD: &str = "SETJOIN_EX13_BOOT_CHILD";
    if env::var(CHILD).as_deref() == Ok(name) {
        setjoin_tls::install_default_provider();
        timeout(Duration::from_secs(20), Box::pin(check))
            .await
            .expect("Exchange boot deadline");
        return;
    }
    let module = module_path!().split_once("::").unwrap().1;
    let case = format!("{module}::{name}");
    let dir = tempfile::tempdir().unwrap();
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, pair.cert.pem()).unwrap();
    std::fs::write(&key, pair.signing_key.serialize_pem()).unwrap();
    let output = Command::new(env::current_exe().unwrap())
        .args(["--exact", &case, "--nocapture", "--test-threads=1"])
        .env_clear()
        .envs(setjoin_conformance::coverage_env())
        .env(CHILD, name)
        .env("RUST_WORKERS_ON", "http-tls")
        .env("TLS_CERT", cert)
        .env("TLS_KEY", key)
        .envs(vars.iter().copied())
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{case} {vars:?}: {output:?}"
    );
}

fn options() -> RuntimeOptions {
    RuntimeOptions::new(
        Subsystems {
            http: true,
            ..Subsystems::NONE
        },
        Activated::default(),
        SdNotify::from_socket(None),
        CancellationToken::new(),
        Arc::new(BootPosture::bare()),
    )
}

async fn listener() -> TcpListener {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap()
}

fn bind_authority(options: &mut RuntimeOptions) {
    options.auth_authority = Some(Arc::new(
        RemoteAuthAuthority::new("https://auth.invalid", None, "", None).unwrap(),
    ));
}

fn request_pool() -> TxFactory {
    // Construct the production backend without opening a database connection.
    TxFactory::new(setjoin_pg::AppPool::from_dsn("application_name=ex13_boot", 1).unwrap())
}

fn refused(
    options: &mut RuntimeOptions,
    frontend: Option<&Arc<Frontend>>,
    backend: Option<ServiceBackend>,
    reason: &str,
) {
    let flags = options.exchange_protocols;
    let address = |socket: &Option<TcpListener>| socket.as_ref().map(|s| s.local_addr().unwrap());
    let http = address(&options.activated.http);
    let https = address(&options.activated.https);
    let injected = options.exchange_backend.is_some();
    let provider = options.exchange_host_provider.is_some();
    let authority = options.auth_authority.is_some();
    let pool = options.tx_factory.is_some();
    let result = ExchangeRuntimeBoot::prepare(options, frontend, backend);
    let Err(error) = result else {
        panic!("expected {reason} refusal for {flags:?}");
    };
    assert!(
        error.contains(reason),
        "{flags:?} expected {reason}, got {error}"
    );
    assert_eq!(options.exchange_protocols, flags);
    assert_eq!(address(&options.activated.http), http);
    assert_eq!(address(&options.activated.https), https);
    assert_eq!(options.exchange_backend.is_some(), injected);
    assert_eq!(options.tx_factory.is_some(), pool);
    assert_eq!(options.exchange_host_provider.is_some(), provider);
    assert_eq!(options.auth_authority.is_some(), authority);
}

#[tokio::test]
async fn runtime_preflight_is_atomic_and_retryable() {
    isolated("runtime_preflight_is_atomic_and_retryable", &[], async {
        let mut opts = options();
        let frontend = Frontend::from_env(&|key| env::var(key).ok())
            .unwrap()
            .unwrap();
        let tls = Some(&frontend);
        opts.exchange_protocols = parse_exchange_protocols(Some("ews,mapi_http")).unwrap();
        opts.activated.http = Some(listener().await);
        opts.subsystems.http = false;
        refused(&mut opts, tls, None, "HTTP subsystem");
        opts.subsystems.http = true;
        refused(&mut opts, tls, None, "activated HTTPS listener");
        opts.activated.https = Some(listener().await);
        refused(&mut opts, None, None, "loaded TLS frontend");
        refused(&mut opts, tls, None, "auth authority");
        bind_authority(&mut opts);
        refused(&mut opts, tls, None, "service backend");
        opts.exchange_host_provider = Some(Arc::new(AuthAuthorityProtocolHost::new(
            opts.auth_authority.clone(),
        )));
        refused(&mut opts, tls, None, "DB_DSN request pool");
        opts.tx_factory = Some(request_pool());
        refused(&mut opts, tls, None, "header-only provider");
        opts.exchange_host_provider = None;

        for raw in ["drive_git", "ews,drive_git", "eas,oab,drive_git", "all"] {
            opts.exchange_protocols = parse_exchange_protocols(Some(raw)).unwrap();
            refused(&mut opts, tls, None, "cannot mount drive_git");
        }
        for raw in ["ews,eas", "mapi_http,oab"] {
            opts.exchange_protocols = parse_exchange_protocols(Some(raw)).unwrap();
            refused(&mut opts, tls, None, "requires explicit selection");
        }
        opts.exchange_protocols = parse_exchange_protocols(Some("ews,autodiscover")).unwrap();
        refused(&mut opts, tls, None, "Autodiscover requires HOSTNAME");

        opts.exchange_protocols = parse_exchange_protocols(Some("ews,mapi_http")).unwrap();
        let boot = ExchangeRuntimeBoot::prepare(&mut opts, tls, None).unwrap();
        assert!(boot.is_some());
        assert_eq!(opts.exchange_protocols, ProtocolSurfaceFlags::default());
        assert!(opts.activated.https.is_none());
        assert!(opts.activated.http.is_some());
        assert!(opts.tx_factory.is_some() && opts.auth_authority.is_some());
    })
    .await;
}

#[tokio::test]
async fn injected_backends_are_exclusive_and_cannot_qualify_eas_or_oab() {
    isolated(
        "injected_backends_are_exclusive_and_cannot_qualify_eas_or_oab",
        &[],
        async {
            let mut opts = options();
            let frontend = Frontend::from_env(&|key| env::var(key).ok())
                .unwrap()
                .unwrap();
            opts.activated.https = Some(listener().await);
            bind_authority(&mut opts);
            opts.tx_factory = Some(request_pool());
            opts.exchange_backend = Some(injected::backend());
            for raw in ["eas", "oab", "ews,eas,oab"] {
                opts.exchange_protocols = parse_exchange_protocols(Some(raw)).unwrap();
                refused(
                    &mut opts,
                    Some(&frontend),
                    None,
                    "production Exchange backend",
                );
            }
            opts.exchange_protocols = parse_exchange_protocols(Some("ews")).unwrap();
            refused(
                &mut opts,
                Some(&frontend),
                Some(injected::backend()),
                "two Exchange service backends",
            );
            opts.tx_factory = None;
            assert!(
                ExchangeRuntimeBoot::prepare(&mut opts, Some(&frontend), None)
                    .unwrap()
                    .is_some()
            );
            assert!(opts.exchange_backend.is_none() && opts.activated.https.is_none());
        },
    )
    .await;
}

fn configuration() -> Arc<Runtime> {
    let mut settings = Settings::load_ordered(&[]).unwrap();
    settings.set_network_mode("airgap".into());
    Arc::new(Runtime::new_ordered(Vec::new(), settings).unwrap())
}

async fn refused_before_ready(mut opts: RuntimeOptions, reason: &str) {
    let dir = tempfile::tempdir().unwrap();
    let (path, socket) = crate::host_fixture::bind_notify_socket(dir.path());
    opts.sd_notify = SdNotify::from_socket(Some(path.to_string_lossy().into_owned()));
    let stop = opts.shutdown.clone();
    let (started, mut peer) = tokio::sync::oneshot::channel();
    opts.extra_tasks.push(Box::pin(async move {
        let _ = started.send(());
    }));
    let error = Box::pin(run_with_options(configuration(), opts))
        .await
        .unwrap_err();
    assert!(error.contains(reason), "expected {reason}, got {error}");
    assert!(stop.is_cancelled());
    assert!(crate::host_fixture::drain_notify(&socket).is_empty());
    assert_eq!(
        peer.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Closed)
    );
}

#[tokio::test]
async fn qualified_runtime_still_requires_authority_pool_and_policy_gate() {
    isolated(
        "qualified_runtime_still_requires_authority_pool_and_policy_gate",
        &[(PROTOCOLS, "ews,eas,oab"), (EAS, "1"), (OAB, "1")],
        async {
            for (authority, pool, reason) in [
                (false, true, "auth authority"),
                (true, false, "service backend"),
                (true, true, "HTTP policy gate"),
            ] {
                let mut opts = options();
                opts.activated.http = Some(listener().await);
                opts.activated.https = Some(listener().await);
                if authority {
                    bind_authority(&mut opts);
                }
                if pool {
                    // A factory admits the production backend. With no DB_DSN
                    // the HTTP host builds public routes without a policy gate.
                    opts.tx_factory = Some(request_pool());
                }
                refused_before_ready(opts, reason).await;
            }
        },
    )
    .await;
}

#[tokio::test]
async fn plaintext_host_cannot_serve_exchange() {
    isolated(
        "plaintext_host_cannot_serve_exchange",
        &[("RUST_WORKERS_ON", "")],
        async {
            let mut opts = options();
            opts.activated.http = Some(listener().await);
            opts.exchange_protocols.ews = true;
            refused_before_ready(opts, "activated HTTPS listener").await;
        },
    )
    .await;
}

#[tokio::test]
async fn incomplete_tls_pair_stops_the_host_before_readiness() {
    isolated(
        "incomplete_tls_pair_stops_the_host_before_readiness",
        &[("TLS_KEY", "")],
        async {
            let mut opts = options();
            opts.activated.http = Some(listener().await);
            opts.activated.https = Some(listener().await);
            opts.exchange_protocols.ews = true;
            refused_before_ready(opts, "TLS_CERT and TLS_KEY must both be set").await;
        },
    )
    .await;
}

async fn reject_override(reason: &str) {
    let mut opts = options();
    opts.activated.http = Some(listener().await);
    opts.activated.https = Some(listener().await);
    opts.exchange_protocols.ews = true;
    bind_authority(&mut opts);
    opts.tx_factory = Some(request_pool());
    refused_before_ready(opts, reason).await;
}

#[tokio::test]
async fn oab_qualification_does_not_enable_eas() {
    isolated(
        "oab_qualification_does_not_enable_eas",
        &[(PROTOCOLS, "ews,eas,oab"), (OAB, "1")],
        reject_override(EAS),
    )
    .await;
}

#[tokio::test]
async fn eas_qualification_cannot_cover_a_malformed_oab_opt_in() {
    isolated(
        "eas_qualification_cannot_cover_a_malformed_oab_opt_in",
        &[(PROTOCOLS, "ews,eas,oab"), (EAS, "1"), (OAB, "1 ")],
        reject_override(OAB),
    )
    .await;
}

#[tokio::test]
async fn forbidden_environment_selection_cannot_fall_back_to_valid_options() {
    isolated(
        "forbidden_environment_selection_cannot_fall_back_to_valid_options",
        &[(PROTOCOLS, "ews,drive_git")],
        reject_override("cannot mount drive_git"),
    )
    .await;
}

#[tokio::test]
async fn all_off_leaves_https_with_the_ordinary_gateway() {
    isolated(
        "all_off_leaves_https_with_the_ordinary_gateway",
        &[],
        async {
            let mut opts = options();
            assert!(ExchangeRuntimeBoot::prepare(&mut opts, None, None)
                .unwrap()
                .is_none());
            let http = listener().await;
            let https = listener().await;
            let plain = http.local_addr().unwrap();
            let secure = https.local_addr().unwrap();
            opts.activated.http = Some(http);
            opts.activated.https = Some(https);
            assert!(ExchangeRuntimeBoot::prepare(&mut opts, None, None)
                .unwrap()
                .is_none());
            assert_eq!(opts.exchange_protocols, ProtocolSurfaceFlags::default());
            assert_eq!(
                opts.activated.https.as_ref().unwrap().local_addr().unwrap(),
                secure
            );

            let dir = tempfile::tempdir().unwrap();
            let (path, socket) = crate::host_fixture::bind_notify_socket(dir.path());
            opts.sd_notify = SdNotify::from_socket(Some(path.to_string_lossy().into_owned()));
            let stop = opts.shutdown.clone();
            let mut host = Box::pin(run_with_options(configuration(), opts));
            let probe = async {
                let pem = std::fs::read(env::var_os("TLS_CERT").unwrap()).unwrap();
                let client = reqwest::Client::builder()
                    .no_proxy()
                    .resolve("localhost", secure)
                    .add_root_certificate(reqwest::Certificate::from_pem(&pem).unwrap())
                    .build()
                    .unwrap();
                for base in [
                    format!("http://{plain}"),
                    format!("https://localhost:{}", secure.port()),
                ] {
                    let health = client
                        .get(format!("{base}{HEALTH_PATH}"))
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(health.status(), reqwest::StatusCode::OK);
                    for path in [
                        "/autodiscover/autodiscover.xml",
                        "/EWS/Exchange.asmx",
                        "/mapi/emsmdb/",
                        "/mapi/nspi/",
                        "/Microsoft-Server-ActiveSync",
                        "/OAB/oab.xml",
                        "/git/project.git/info/refs",
                    ] {
                        let reply = client.get(format!("{base}{path}")).send().await.unwrap();
                        assert_eq!(
                            reply.status(),
                            reqwest::StatusCode::NOT_FOUND,
                            "{base}{path}"
                        );
                        assert!(!reply.headers().contains_key("www-authenticate"));
                    }
                }
            };
            tokio::select! {
                result = &mut host => panic!("host exited before probes completed: {result:?}"),
                () = probe => {}
            }
            assert_eq!(crate::host_fixture::drain_notify(&socket), ["READY=1"]);
            stop.cancel();
            host.await.unwrap();
            assert_eq!(crate::host_fixture::drain_notify(&socket), ["STOPPING=1"]);
        },
    )
    .await;
}

// An injected service must satisfy the public host traits, but preflight
// should never resolve a grant. No operation host can be constructed here.
mod injected {
    use std::{collections::BTreeMap, sync::Arc};

    use setjoin_authz::{
        auth_authority::AuthFuture,
        principals::{MailboxPrincipal, MutateCapability},
    };
    use setjoin_contracts::{authority::AuthorityKey, ids::ActorId};
    use setjoin_drive::{git_pack_index::ObjectId, git_smart_http::ObjectFormat};
    use setjoin_http_adapters::{
        drive_git_repo_adapter::{Grant, Repository},
        ews_batch_item_ops_adapter as batch, ews_delegate_ops_adapter as delegate,
        ews_dispatch::{EwsHost, MailboxScope},
        ews_folder_perms_adapter as folder,
        ews_oof_adapter::{DispatchError, EwsRequest},
        ews_streaming_notify_adapter as streaming,
        exchange_protocol_router::{Endpoint, ProtocolHost},
        Body, RequestContext,
    };
    use setjoin_http_wire::{
        ews_batch_item_ops as items, ews_conversation::FolderId, ews_delegate_ops as delegates,
        ews_dispatch::Operation,
    };
    use setjoind::{
        exchange_runtime_boot::ServiceBackend,
        exchange_service_host::{ExchangeBackend, ServiceGrant, ServiceHost},
    };

    pub(super) fn backend() -> ServiceBackend {
        ServiceBackend::new(Arc::new(Backend))
    }

    struct Backend;
    enum Host {}

    impl ExchangeBackend for Backend {
        type Host = Host;

        fn resolve<'a>(
            &'a self,
            _: Endpoint<'a>,
            _: ActorId,
            _: &'a serde_json::Value,
            _: &'a RequestContext,
        ) -> AuthFuture<'a, Option<ServiceGrant<Self::Host>>> {
            panic!("unexpected request during boot")
        }
    }

    impl ProtocolHost for Host {}
    impl ServiceHost for Host {
        type Ews = Self;
        type Git = Self;
    }

    impl Repository for Host {
        fn mount(&self) -> &str {
            match *self {}
        }
        fn format(&self) -> ObjectFormat {
            match *self {}
        }
        fn live_grant(&self) -> Option<Grant> {
            match *self {}
        }
        fn heads(&self) -> &BTreeMap<String, ObjectId> {
            match *self {}
        }
    }

    impl EwsHost for Host {
        fn mailbox_scope(&self, _: &MailboxPrincipal) -> Option<MailboxScope> {
            match *self {}
        }
        async fn current_authority(&self, _: &MailboxPrincipal) -> Option<AuthorityKey> {
            match *self {}
        }
        async fn read(
            &self,
            _: &MailboxPrincipal,
            _: Operation,
            _: Vec<u8>,
        ) -> hyper::Response<Body> {
            match *self {}
        }
        async fn lookup_batch(
            &self,
            _: &MutateCapability,
            _: &items::Request,
        ) -> Result<batch::Snapshot, DispatchError> {
            match *self {}
        }
        async fn execute_batch(
            &self,
            _: &MutateCapability,
            _: &[items::Mutation<'_>],
        ) -> Result<batch::BatchResults, DispatchError> {
            match *self {}
        }
        fn delegate_scope(
            &self,
            _: &MailboxPrincipal,
        ) -> Option<(delegates::Principal, delegates::Mailbox<'_>)> {
            match *self {}
        }
        async fn delegate(
            &self,
            _: &MailboxPrincipal,
            _: &delegates::AuthorizedRequest<'_>,
        ) -> Result<delegate::Outcome, DispatchError> {
            match *self {}
        }
        async fn resolve_folder<'a>(
            &'a self,
            _: &MailboxPrincipal,
            _: &FolderId,
        ) -> Result<folder::Snapshot<'a>, DispatchError> {
            match *self {}
        }
        async fn folder(
            &self,
            _: &MailboxPrincipal,
            _: &FolderId,
            _: folder::Operation<'_>,
        ) -> Result<String, DispatchError> {
            match *self {}
        }
        async fn oof(
            &self,
            _: &MailboxPrincipal,
            _: EwsRequest<'_>,
        ) -> Result<String, DispatchError> {
            match *self {}
        }
        async fn subscription(
            &self,
            _: &MailboxPrincipal,
            _: &str,
        ) -> Result<Arc<streaming::Subscription>, streaming::LookupError> {
            match *self {}
        }
    }
}
