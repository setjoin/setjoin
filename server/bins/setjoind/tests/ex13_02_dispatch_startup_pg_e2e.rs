//! EX13-02 (#1550). Compare the boot snapshot with dispatch, then exercise
//! the production mailbox backend over HTTPS with a committed session.

#[path = "exchange_tls.rs"]
mod exchange_tls;

use crate::common::{self, BoxError};
use futures_util::FutureExt;
use reqwest::{Client, Method, StatusCode};
use serde_json::json;
use setjoin_authz::{
    auth_authority::{AuthKeySource, RemoteAuthAuthority},
    policy_gate::PolicyGate,
    principals::TxFactory,
};
use setjoin_boot::{
    gated_services_boot::{Bindings, Flags},
    BootPosture, Subsystems,
};
use setjoin_conformance::{
    db_gate::{self, DbGate},
    fixture::{self, Account},
    harness::Db,
};
use setjoin_http_adapters::{
    exchange_protocol_router::ProtocolSurfaceFlags, http_gate::PolicyGateHttpAdapter,
    TrustedProxies,
};
use setjoin_http_wire::{
    ews_dispatch,
    exchange_gateway_dispatch_codec::{
        Binding, EasCommand, Error, Grant, Operation, Request, Service,
    },
    mapi_http, oab_binpatch as oab,
};
use setjoind::{
    activation::{Activated, SdNotify},
    exchange_runtime_boot::ExchangeRuntimeBoot,
    exchange_service_wiring::{ExchangeServiceWiring, HostBindings},
    runtime::RuntimeOptions,
    AuthAuthorityProtocolHost, Config, Gateway, RouteTable,
};
use std::{net::Ipv4Addr, panic::AssertUnwindSafe, sync::Arc, time::Duration};
use tokio::{net::TcpListener, process::Command};
use tokio_postgres::Client as Pg;
use tokio_util::sync::CancellationToken;

const HOST: HostBindings = HostBindings {
    https_ready: true,
    auth_authority: true,
    production_backend: true,
    policy_gate: true,
};
const SESSION: Binding = Binding {
    tenant_id: 11,
    company_id: 12,
    mailbox_id: 13,
    actor_id: 14,
    generation: 15,
};
const EWS: Request<'static> = Request {
    method: "POST",
    path: "/eWs/Exchange.asmx",
    query: None,
    body: br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"
        xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages">
        <s:Body><m:FindFolder/></s:Body></s:Envelope>"#,
};
const EAS: Request<'static> = Request {
    method: "POST",
    path: "/Microsoft-Server-ActiveSync",
    query: Some("Cmd=Ping&DeviceId=Tablet7"),
    body: &[3, 1, 106, 0, 0, 13, 5],
};
const BOOK: oab::Manifest<'static> = oab::Manifest {
    scope: oab::Scope {
        tenant_id: SESSION.tenant_id,
        abp_id: 16,
    },
    id: "staff",
    dn: "/o=Staff",
    name: "Staff",
    full: oab::File {
        filename: "Staff.lzx",
        seq: 2,
        ver: oab::VERSION,
        size: 64,
        uncompressed_size: 16,
        sha: oab::Digest::Sha256([1; 32]),
    },
    diffs: &[],
};
const OAB: Request<'static> = Request {
    method: "GET",
    path: "/oab/Staff.lzx",
    query: None,
    body: &[],
};

fn ready() -> Bindings {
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
fn every_protocol_subset_requires_its_own_opt_ins_and_live_grants() {
    let names = ["autodiscover", "ews", "eas", "mapi_http", "oab"];
    for mask in 0..(1 << names.len()) {
        let selected: Vec<_> = names
            .iter()
            .copied()
            .enumerate()
            .filter_map(|(i, name)| (mask & (1 << i) != 0).then_some(name))
            .collect();
        let raw = selected.join(", ");
        let flags = qualified((mask != 0).then_some(raw.as_str()));
        let expected = ProtocolSurfaceFlags {
            autodiscover: selected.contains(&"autodiscover"),
            ews: selected.contains(&"ews"),
            eas: selected.contains(&"eas"),
            mapi_http: selected.contains(&"mapi_http"),
            oab: selected.contains(&"oab"),
            drive_git: false,
        };
        for value in [None, Some("0"), Some("true"), Some("01"), Some("1 ")] {
            for (required, candidate) in [
                (
                    expected.eas,
                    Flags {
                        allow_qualification_eas: value,
                        ..flags
                    },
                ),
                (
                    expected.oab,
                    Flags {
                        allow_qualification_oab: value,
                        ..flags
                    },
                ),
            ] {
                let result = ExchangeServiceWiring::prepare(candidate, ready(), HOST);
                if required {
                    assert!(result.is_err(), "{raw} with {value:?}");
                } else {
                    assert_eq!(
                        result.unwrap().protocols(),
                        expected,
                        "{raw} with {value:?}"
                    );
                }
            }
        }
        let wiring = ExchangeServiceWiring::prepare(flags, ready(), HOST).unwrap();
        assert_eq!(wiring.protocols(), expected, "{raw}");
        let device = Service::Eas {
            device_id: "Tablet7",
        };
        let book = Service::Oab {
            abp_id: BOOK.scope.abp_id,
            publication: &BOOK,
        };
        for (enabled, request, service, operation) in [
            (
                expected.ews,
                EWS,
                Service::Ews,
                Operation::Ews(ews_dispatch::Operation::FindFolder),
            ),
            (expected.eas, EAS, device, Operation::Eas(EasCommand::Ping)),
            (expected.oab, OAB, book, Operation::OabFull(BOOK.full)),
        ] {
            let live = Grant {
                binding: SESSION,
                service,
                revoked: false,
            };
            let dispatch = |grant| wiring.dispatch(request, SESSION, grant);
            let result = if enabled {
                Ok(operation)
            } else {
                Err(Error::Denied)
            };
            assert_eq!(dispatch(Some(live)), result, "{raw} -> {}", request.path);
            assert_eq!(dispatch(None), Err(Error::Denied));
            assert_eq!(
                dispatch(Some(Grant {
                    revoked: true,
                    ..live
                })),
                Err(Error::Denied)
            );
            let stale = Binding {
                generation: SESSION.generation + 1,
                ..SESSION
            };
            assert_eq!(
                dispatch(Some(Grant {
                    binding: stale,
                    ..live
                })),
                Err(Error::Denied)
            );
        }
    }
}

#[test]
fn disabled_needs_no_services_but_any_selection_requires_all_bindings() {
    let off = ExchangeServiceWiring::prepare(
        qualified(None),
        Bindings::default(),
        HostBindings::default(),
    )
    .unwrap();
    assert_eq!(off.protocols(), ProtocolSurfaceFlags::default());
    let owner = Bindings {
        owner_dsn_present: true,
        ..ready()
    };
    assert!(ExchangeServiceWiring::prepare(Flags::default(), owner, HOST).is_err());
    for raw in ["", "ews,", "ews,ews", "ews,unknown", "ews,drive_git", "all"] {
        assert!(ExchangeServiceWiring::prepare(qualified(Some(raw)), ready(), HOST).is_err());
    }
    for raw in [
        "autodiscover",
        "ews",
        "mapi_http",
        "eas",
        "oab",
        "ews,eas,mapi_http,oab",
    ] {
        let flags = qualified(Some(raw));
        for bindings in [
            owner,
            Bindings {
                http_enabled: false,
                ..ready()
            },
            Bindings {
                request_pool_configured: false,
                ..ready()
            },
            Bindings {
                tls_key_bound: false,
                ..ready()
            },
        ] {
            assert!(
                ExchangeServiceWiring::prepare(flags, bindings, HOST).is_err(),
                "{raw}"
            );
        }
        for host in [
            HostBindings {
                https_ready: false,
                ..HOST
            },
            HostBindings {
                auth_authority: false,
                ..HOST
            },
            HostBindings {
                production_backend: false,
                ..HOST
            },
            HostBindings {
                policy_gate: false,
                ..HOST
            },
        ] {
            assert_eq!(
                ExchangeServiceWiring::prepare(flags, ready(), host),
                Err("incomplete Exchange HTTPS service bindings"),
                "{raw}"
            );
        }
    }
}

async fn check_mapi(
    client: &Client,
    base: &str,
    account: &Account,
    email: &str,
    token: &str,
) -> Result<(), BoxError> {
    let connect = |mailbox| {
        let dn = format!(
            "/o=Setjoin/ou={}/cn=Recipients/cn={mailbox}",
            account.domain
        );
        let frame = mapi_http::encode_request(&mapi_http::Frame {
            body: mapi_http::Request::Connect {
                user_dn: &dn,
                flags: 0,
                default_code_page: 1252,
                lcid_string: 1033,
                lcid_sort: 1033,
            },
            auxiliary: vec![],
        })
        .unwrap();
        client
            .post(format!("{base}/MaPi/EmSmDb/?MailboxId={email}"))
            .bearer_auth(token)
            .header("content-type", mapi_http::CONTENT_TYPE)
            .header("x-request-id", "ex13-connect")
            .header("x-requesttype", "Connect")
            .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
            .header("x-requestid", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23")
            .header("x-clientapplication", "Outlook/16.0.1234.5678")
            .body(frame)
    };
    // The actor ID is deliberately distinct. Only changing the binary DN
    // must turn an admitted Connect into a transport denial.
    assert_ne!(account.user, account.mailbox);
    let denied = connect(account.user).send().await?;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(denied.headers()["x-request-id"], "ex13-connect");
    assert_eq!(denied.headers()["x-responsecode"], "1");
    assert!(denied.bytes().await?.is_empty());

    let reply = connect(account.mailbox).send().await?;
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(reply.headers()["x-request-id"], "ex13-connect");
    assert_eq!(reply.headers()["x-responsecode"], "0");
    assert_eq!(reply.headers()["content-type"], mapi_http::CONTENT_TYPE);
    let bytes = reply.bytes().await?;
    let payload = bytes
        .strip_prefix(b"DONE\r\n\r\n")
        .ok_or("missing MAPI framing")?;
    assert_eq!(
        mapi_http::parse_response(mapi_http::RequestType::Connect, payload)
            .unwrap()
            .body,
        mapi_http::Response::Failure {
            status_code: 0x8004_0102
        }
    );
    Ok(())
}

async fn exercise(
    client: &Client,
    base: &str,
    owner: &Pg,
    account: &Account,
) -> Result<(), BoxError> {
    let email: String = owner
        .query_one(
            "SELECT email FROM mailboxes WHERE id = $1 AND user_id = $2 AND domain_id = $3",
            &[&account.mailbox, &account.user, &account.domain],
        )
        .await?
        .try_get(0)?;
    let row = owner
        .query_one(
            "INSERT INTO oauth_tokens (user_id, token_type, token_hash, family_id, expires_at)
             VALUES ($1, 'refresh', sha256(uuid_send(gen_random_uuid())), gen_random_uuid(),
                     now() + interval '1 hour')
             RETURNING family_id::text, left(encode(sha256(token_hash), 'hex'), 32)",
            &[&account.user],
        )
        .await?;
    let family: String = row.try_get(0)?;
    let jti: String = row.try_get(1)?;
    let token = common::recovery_token_with(
        account.user,
        json!({"email":email, "fam":family, "jti":jti}),
    );
    // Environment selection replaces the configured Autodiscover option.
    let hidden = client
        .get(format!("{base}/autodiscover/autodiscover.xml"))
        .bearer_auth(&token)
        .send()
        .await?;
    assert_eq!(hidden.status(), StatusCode::NOT_FOUND);
    assert!(!hidden.headers().contains_key("www-authenticate"));

    let ews = |method| {
        client
            .request(method, format!("{base}{}", EWS.path))
            .bearer_auth(&token)
            .header("x-request-id", "ex13-ews")
    };
    let method = ews(Method::GET).send().await?;
    assert_eq!(method.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(method.headers()["allow"], "POST");
    let post = || ews(Method::POST).header("content-type", "text/xml");
    let media = ews(Method::POST)
        .header("content-type", "text/plain")
        .body(EWS.body)
        .send()
        .await?;
    assert_eq!(media.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    for (body, status, code) in [
        (
            EWS.body.to_vec(),
            StatusCode::NOT_IMPLEMENTED,
            "ErrorUnsupported",
        ),
        (
            EWS.body.repeat(2),
            StatusCode::BAD_REQUEST,
            "ErrorInvalidRequest",
        ),
    ] {
        let reply = post().body(body).send().await?;
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()["x-request-id"], "ex13-ews");
        assert_eq!(reply.headers()["cache-control"], "no-store");
        let xml = reply.text().await?;
        assert!(xml.contains("<s:Fault>"));
        assert!(xml.contains(&format!("<e:ResponseCode>{code}</e:ResponseCode>")));
    }
    check_mapi(client, base, account, &email, &token).await?;

    // Qualification stops after live mailbox checks. Duplicate selectors
    // must still reach the backend, even when the two values agree.
    let ping = format!("{base}{}?{}&User={email}", EAS.path, EAS.query.unwrap());
    let cookie = client
        .post(&ping)
        .header("cookie", format!("access_token={token}"))
        .body(EAS.body)
        .send()
        .await?;
    assert_eq!(cookie.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        cookie.headers().get_all("www-authenticate").iter().count(),
        1
    );
    assert_eq!(
        cookie.headers()["www-authenticate"],
        "Bearer realm=\"mailserver\""
    );
    let duplicate = client
        .post(format!("{ping}&User={email}"))
        .bearer_auth(&token)
        .body(EAS.body)
        .send()
        .await?;
    assert_eq!(duplicate.status(), StatusCode::FORBIDDEN);
    let book = || {
        client
            .get(format!("{base}{}", OAB.path))
            .bearer_auth(&token)
    };
    let anchors = book()
        .header("x-anchormailbox", &email)
        .header("x-anchormailbox", &email)
        .send()
        .await?;
    assert_eq!(anchors.status(), StatusCode::FORBIDDEN);
    for request in [client.post(ping).bearer_auth(&token).body(EAS.body), book()] {
        let reply = request
            .header("x-request-id", "ex13-qualified")
            .send()
            .await?;
        assert_eq!(reply.status(), StatusCode::NOT_IMPLEMENTED);
        assert_eq!(reply.headers()["x-request-id"], "ex13-qualified");
        assert!(reply.bytes().await?.is_empty());
    }

    assert_eq!(
        owner
            .execute(
                "UPDATE oauth_tokens SET revoked_at = now()
                 WHERE user_id = $1 AND family_id = $2::text::uuid AND revoked_at IS NULL",
                &[&account.user, &family],
            )
            .await?,
        1
    );
    for request in [post().body(EWS.body), book()] {
        let reply = request.send().await?;
        assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            reply.headers().get_all("www-authenticate").iter().count(),
            1
        );
        assert_eq!(
            reply.headers()["www-authenticate"],
            "Bearer realm=\"mailserver\""
        );
        assert!(reply.bytes().await?.is_empty());
    }
    Ok(())
}

// The public runtime reads process settings. Run each selection in a fresh
// copy of this test so concurrent suite cases never see Exchange enabled.
#[tokio::test]
async fn production_startup_and_full_request_dispatch_pg() -> Result<(), BoxError> {
    const CHILD: &str = "SETJOIN_EX13_02_TEST_CASE";
    const PROTOCOLS: &str = "SETJOIN_EXCHANGE_PROTOCOLS";
    const EAS_GATE: &str = "SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_EAS";
    const OAB_GATE: &str = "SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_OAB";
    let Ok(case) = std::env::var(CHILD) else {
        let Some(_db) = Db::for_case("ex13-02-dispatch-startup") else {
            return Ok(());
        };
        let (_, module) = module_path!().split_once("::").expect("suite module");
        let name = format!("{module}::production_startup_and_full_request_dispatch_pg");
        for mode in ["off", EAS_GATE, OAB_GATE, "enabled"] {
            let mut command = Command::new(std::env::current_exe()?);
            command
                .args(["--exact", &name, "--nocapture", "--test-threads=1"])
                .env(CHILD, mode)
                .env(EAS_GATE, "1")
                .env(OAB_GATE, "1");
            if mode == "off" {
                command.env_remove(PROTOCOLS);
            } else {
                command.env(PROTOCOLS, "ews,mapi_http,eas,oab");
                if mode != "enabled" {
                    command.env_remove(mode);
                }
            }
            let output = command.kill_on_drop(true).output().await?;
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{mode} child failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        return Ok(());
    };

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let stop = CancellationToken::new();
    let mut options = RuntimeOptions::new(
        Subsystems::NONE,
        Activated::default(),
        SdNotify::from_socket(None),
        stop.clone(),
        Arc::new(BootPosture::bare()),
    );
    if case == "off" {
        options.activated.https = Some(listener);
        assert!(ExchangeRuntimeBoot::prepare(&mut options, None, None)?.is_none());
        assert_eq!(options.activated.https.unwrap().local_addr()?, addr);
        return Ok(());
    }

    // The parent holds the harness's process-lifetime advisory lock. Opening
    // another Db::for_case here would wait for the parent to exit.
    let DbGate::Run {
        dsn,
        direct,
        app,
        worker,
    } = db_gate::resolve(|k| std::env::var(k).ok())
    else {
        return Err("missing parent database fixture".into());
    };
    let db = Db {
        dsn,
        direct,
        app,
        worker,
    };
    let (frontend, root) = exchange_tls::frontend();
    options.exchange_protocols.autodiscover = true;
    let refused = |options: &mut RuntimeOptions, tls: bool, reason: &str| {
        let bound = options
            .activated
            .https
            .as_ref()
            .map(|s| s.local_addr().unwrap());
        let result = ExchangeRuntimeBoot::prepare(options, tls.then_some(&frontend), None);
        let error = result.err().expect("incomplete boot must fail");
        assert!(error.contains(reason), "{error}");
        assert_eq!(
            options
                .activated
                .https
                .as_ref()
                .map(|s| s.local_addr().unwrap()),
            bound
        );
        assert!(options.exchange_protocols.autodiscover);
    };
    refused(&mut options, false, "HTTP subsystem");
    options.subsystems.http = true;
    refused(&mut options, false, "activated HTTPS listener");
    options.activated.https = Some(listener);
    refused(&mut options, false, "loaded TLS frontend");
    refused(&mut options, true, "auth authority");
    let keys = common::fake_upstream(|request| async move {
        assert_eq!(request.uri().path(), "/.well-known/jwks.json");
        hyper::Response::new(common::full(include_str!(
            "../../../tests/conformance/jmap/test-jwks.json"
        )))
    })
    .await;
    let authority = Arc::new(RemoteAuthAuthority::new(
        &format!("http://{keys}"),
        None,
        "",
        None,
    )?);
    options.auth_authority = Some(authority.clone());
    refused(&mut options, true, "service backend");
    let factory = TxFactory::new(common::patient_exec(db.app_dsn(), 4)?);
    options.tx_factory = Some(factory.clone());
    options.exchange_host_provider = Some(Arc::new(AuthAuthorityProtocolHost::new(None)));
    refused(&mut options, true, "header-only provider");
    options.exchange_host_provider = None;
    if case == EAS_GATE || case == OAB_GATE {
        refused(&mut options, true, &format!("{case}=1"));
        return Ok(());
    }
    assert_eq!(case, "enabled");
    let boot = ExchangeRuntimeBoot::prepare(&mut options, Some(&frontend), None)?
        .ok_or("mixed Exchange selection was disabled")?;
    assert!(options.activated.https.is_none());
    assert_eq!(options.exchange_protocols, ProtocolSurfaceFlags::default());

    db.worker
        .as_ref()
        .ok_or("worker pool required for the denylist")?;
    let gate = Arc::new(
        PolicyGate::from_tx_factory(
            factory,
            Arc::new(AuthKeySource::new(authority)),
            "mailserver",
        )
        .with_denylist(common::loaded_denylist(&db).await?),
    );
    gate.engine().initialize().await;
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            edge_limit: None,
            upstream_header_timeout: Duration::from_secs(5),
        },
        RouteTable::default().with_policy_gate(PolicyGateHttpAdapter::new(gate)),
    )?;
    let client = Client::builder()
        .no_proxy()
        .resolve("localhost", addr)
        .add_root_certificate(root)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .build()?;
    let base = format!("https://localhost:{}", addr.port());
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "ex13-dispatch").await?;
    let task = tokio::spawn(boot.serve_until(gateway, stop.clone().cancelled_owned()));
    let result = AssertUnwindSafe(exercise(&client, &base, &owner, &account))
        .catch_unwind()
        .await;
    drop(client);
    stop.cancel();
    let drained = task.await;
    fixture::remove(&owner, &account).await?;
    drained?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}
