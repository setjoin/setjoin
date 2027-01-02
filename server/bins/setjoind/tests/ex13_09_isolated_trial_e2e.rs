//! P07 isolated trial host end-to-end tests (`suite_misc`, `route-tests`, real PG17 + `ListenHub`):
//! verifies port-independent exclusive locking, host-bound `PolicyGate` + pool/resolver isolation,
//! subscribe-first 9-channel revocation with per-worker readiness/barrier (incl. queued notification
//! during snapshot, high-water-mark V039 `notify_intents` -> `ListenHub`, malformed payload,
//! snapshot-time disconnect, and `ListenHub` shutdown -> `Draining` with no auto-recovery),
//! real EMSMDB Connect+PING+Disconnect and NSPI Bind+PING+Unbind probes with header-fence &
//! `X-ResponseCode: 0`, deterministic mid-flight Autodiscover drain fail-closed `503` while static
//! `published_protocols()` stays EWS-only, separate clean real-watcher shutdown releasing the lock
//! without notifications, and irreversible drain timeout with Core still `200 OK`.
use crate::common;
use bytes::Bytes;
use futures_util::FutureExt;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::{header, Request, Response, StatusCode};
use serde_json::json;
use setjoin_authz::{
    auth_authority::AuthFuture,
    policy_gate::{DenylistView, PolicyGate},
    principals::TxFactory,
};
use setjoin_conformance::{
    fixture,
    harness::{request_tx, BoxError, Db},
};
use setjoin_http_adapters::{
    exchange_protocol_router::{ExchangeProtocolRouter, ProtocolSurfaceFlags},
    http_gate::{HttpPolicyGate, PolicyGateHttpAdapter},
    jmap::jwks::Jwks,
    Body, ClientIdentity, RequestContext,
};
use setjoin_http_wire::{mapi_http, mapi_nspi as nspi};
use setjoin_pg::listen_hub::ListenHub;
use setjoind::{
    exchange_trial_host::{revocation_channels, IsolatedTrialHost, TrialHostConfig, TrialHostLock},
    p06_harness::{
        self as p06, AllowedIdentity, ExecutorError, FixtureSpec, FreshnessError,
        FreshnessEvidence, IsolatedMapiExecutor, OpEffect, ProductionExchangeBackend,
        ProposedSessionState, SessionView, StagedOpOutcome, TrialLifecycleState,
        ValidatedIsolatedOp,
    },
};
use std::convert::Infallible;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

const CLIENT_INFO: &str = "{33333333-3333-3333-3333-333333333333}:1";
const MAPI_REQ_ID: &str = "{11111111-1111-1111-1111-111111111111}:1";
const CLIENT_APP: &str = "Outlook/16.0.0.1";

fn done_frame(bytes: &[u8]) -> Box<[u8]> {
    let mut out = Vec::with_capacity(8 + bytes.len());
    out.extend_from_slice(b"DONE\r\n\r\n");
    out.extend_from_slice(bytes);
    out.into_boxed_slice()
}

fn encode_nspi_bind_reply(tenant_id: i64) -> Result<Vec<u8>, ExecutorError> {
    let ctx = nspi::SessionContext::new(tenant_id, "isolated-trial", [1u8; 16])
        .map_err(|_| ExecutorError::Forbidden)?;
    let mut handle = nspi::OwnedSessionHandle::new(ctx);
    handle
        .parse_request(ctx, nspi::RequestType::Bind, &[0u8; 9])
        .map_err(|_| ExecutorError::BadRequest)?;
    handle
        .encode_response(
            ctx,
            &mapi_http::Frame {
                body: nspi::Response::Bind {
                    error_code: 0,
                    server_guid: [0u8; 16],
                },
                auxiliary: Vec::new(),
            },
        )
        .map_err(|_| ExecutorError::BadRequest)
}

fn encode_nspi_unbind_reply(tenant_id: i64) -> Result<Vec<u8>, ExecutorError> {
    let ctx = nspi::SessionContext::new(tenant_id, "isolated-trial", [1u8; 16])
        .map_err(|_| ExecutorError::Forbidden)?;
    let mut handle = nspi::OwnedSessionHandle::new(ctx);
    handle
        .parse_request(ctx, nspi::RequestType::Bind, &[0u8; 9])
        .map_err(|_| ExecutorError::BadRequest)?;
    let _ = handle
        .encode_response(
            ctx,
            &mapi_http::Frame {
                body: nspi::Response::Bind {
                    error_code: 0,
                    server_guid: [0u8; 16],
                },
                auxiliary: Vec::new(),
            },
        )
        .map_err(|_| ExecutorError::BadRequest)?;
    handle
        .parse_request(ctx, nspi::RequestType::Unbind, &[0u8; 8])
        .map_err(|_| ExecutorError::BadRequest)?;
    handle
        .encode_response(
            ctx,
            &mapi_http::Frame {
                body: nspi::Response::Unbind { error_code: 0 },
                auxiliary: Vec::new(),
            },
        )
        .map_err(|_| ExecutorError::BadRequest)
}

struct ProbeExec {
    tenant_id: i64,
}
impl IsolatedMapiExecutor for ProbeExec {
    fn execute<'a>(
        &'a self,
        _identity: &'a p06::IdentityBinding,
        fixture: &'a FixtureSpec,
        view: &'a SessionView,
        op: &'a ValidatedIsolatedOp,
    ) -> AuthFuture<'a, Result<StagedOpOutcome, ExecutorError>> {
        let next = ProposedSessionState {
            handles: view.handles,
            tables: view.tables,
            directory_policy: view.directory_policy,
        };
        let tenant_id = self.tenant_id;
        let expected_dn = fixture.mailbox_dn.clone();
        Box::pin(async move {
            match op {
                ValidatedIsolatedOp::Connect { user_dn } => {
                    if user_dn != &expected_dn {
                        return Err(ExecutorError::Forbidden);
                    }
                    let enc = mapi_http::encode_response(&mapi_http::Frame {
                        body: mapi_http::Response::Connect {
                            error_code: 0,
                            polls_max: 0,
                            retry_count: 0,
                            retry_delay: 0,
                            dn_prefix: "",
                            display_name: "Owner".into(),
                        },
                        auxiliary: Vec::new(),
                    })
                    .map_err(|_| ExecutorError::BadRequest)?;
                    Ok(StagedOpOutcome {
                        wire_response: done_frame(&enc),
                        next_state: next,
                        effect: OpEffect::AdvanceSequence,
                        freshness: FreshnessEvidence::default(),
                    })
                }
                ValidatedIsolatedOp::Disconnect => {
                    let enc = mapi_http::encode_response(&mapi_http::Frame {
                        body: mapi_http::Response::Disconnect { error_code: 0 },
                        auxiliary: Vec::new(),
                    })
                    .map_err(|_| ExecutorError::BadRequest)?;
                    Ok(StagedOpOutcome {
                        wire_response: done_frame(&enc),
                        next_state: next,
                        effect: OpEffect::AdvanceSequence,
                        freshness: FreshnessEvidence::default(),
                    })
                }
                ValidatedIsolatedOp::Bind => {
                    let enc = encode_nspi_bind_reply(tenant_id)?;
                    Ok(StagedOpOutcome {
                        wire_response: done_frame(&enc),
                        next_state: next,
                        effect: OpEffect::AdvanceSequence,
                        freshness: FreshnessEvidence::default(),
                    })
                }
                ValidatedIsolatedOp::Unbind => {
                    let enc = encode_nspi_unbind_reply(tenant_id)?;
                    Ok(StagedOpOutcome {
                        wire_response: done_frame(&enc),
                        next_state: next,
                        effect: OpEffect::AdvanceSequence,
                        freshness: FreshnessEvidence::default(),
                    })
                }
                ValidatedIsolatedOp::Ping => Ok(StagedOpOutcome {
                    wire_response: done_frame(&[]),
                    next_state: next,
                    effect: OpEffect::NoStateChange,
                    freshness: FreshnessEvidence::default(),
                }),
                _ => Err(ExecutorError::Forbidden),
            }
        })
    }

    fn verify_freshness<'a>(
        &'a self,
        _identity: &'a p06::IdentityBinding,
        _fixture: &'a FixtureSpec,
        _evidence: &'a FreshnessEvidence,
    ) -> AuthFuture<'a, Result<(), FreshnessError>> {
        Box::pin(async { Ok(()) })
    }
}

struct ReadyDenylist;
impl DenylistView for ReadyDenylist {
    fn loaded(&self) -> bool {
        true
    }
    fn is_revoked(&self, _: i64, _: &str, _: &str, _: i64) -> bool {
        false
    }
}

fn ctx_https() -> RequestContext {
    RequestContext {
        identity: ClientIdentity {
            client_ip: std::net::Ipv4Addr::LOCALHOST.into(),
            proto: "https",
        },
    }
}

fn autodiscover_xml(email: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006">
  <Request>
    <EMailAddress>{email}</EMailAddress>
    <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>
  </Request>
</Autodiscover>"#
    )
}

fn autodiscover_req(email: &str, bearer: &str) -> Request<Body> {
    Request::post("/Autodiscover/Autodiscover.xml")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "text/xml; charset=utf-8")
        .body(
            Full::new(Bytes::from(autodiscover_xml(email)))
                .map_err(|n| match n {})
                .boxed(),
        )
        .unwrap()
}

fn mapi_req(
    path: &str,
    req_type: &str,
    bearer: &str,
    cookie_hdr: Option<&str>,
    body: Vec<u8>,
) -> Request<Body> {
    let mut b = Request::post(path)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, mapi_http::CONTENT_TYPE)
        .header("x-requesttype", req_type)
        .header("x-clientinfo", CLIENT_INFO)
        .header("x-requestid", MAPI_REQ_ID)
        .header("x-clientapplication", CLIENT_APP);
    if let Some(c) = cookie_hdr {
        b = b.header(header::COOKIE, c);
    }
    b.body(Full::new(Bytes::from(body)).map_err(|n| match n {}).boxed())
        .unwrap()
}

fn connect_body(dn: &str) -> Vec<u8> {
    mapi_http::encode_request(&mapi_http::Frame {
        body: mapi_http::Request::Connect {
            user_dn: dn,
            flags: 0,
            default_code_page: 1252,
            lcid_string: 1033,
            lcid_sort: 1033,
        },
        auxiliary: Vec::new(),
    })
    .unwrap()
}

fn disconnect_body() -> Vec<u8> {
    mapi_http::encode_request(&mapi_http::Frame {
        body: mapi_http::Request::Disconnect,
        auxiliary: Vec::new(),
    })
    .unwrap()
}

fn extract_cookies(resp: &Response<Body>) -> Vec<String> {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| {
            let s = v.to_str().ok()?;
            let pair = s.split(';').next()?;
            let (_, val) = pair.split_once('=')?;
            (!val.is_empty()).then(|| pair.to_owned())
        })
        .collect()
}

async fn make_gate(factory: TxFactory) -> Arc<dyn HttpPolicyGate> {
    let gate = Arc::new(
        PolicyGate::from_tx_factory(factory, Arc::new(common::recovery_keys()), "mailserver")
            .with_denylist(Arc::new(ReadyDenylist)),
    );
    gate.engine().initialize().await;
    Arc::new(PolicyGateHttpAdapter::new(gate))
}

fn prepare_host_with_bound_gate(
    config: TrialHostConfig,
    core_pool: &setjoin_pg::AppPool,
    trial_pool: setjoin_pg::AppPool,
) -> (
    Arc<IsolatedTrialHost>,
    setjoind::exchange_trial_host::TrialControlHandle,
    Arc<PolicyGate<Jwks>>,
) {
    let captured: Arc<OnceLock<Arc<PolicyGate<Jwks>>>> = Arc::new(OnceLock::new());
    let cap_clone = captured.clone();
    let tenant_id = config.tenant_id;
    let (host, handle) = IsolatedTrialHost::prepare(
        config,
        core_pool,
        trial_pool,
        move |trial_factory| {
            let pg = Arc::new(
                PolicyGate::from_tx_factory(
                    trial_factory,
                    Arc::new(common::recovery_keys()),
                    "mailserver",
                )
                .with_denylist(Arc::new(ReadyDenylist)),
            );
            let _ = cap_clone.set(pg.clone());
            Arc::new(PolicyGateHttpAdapter::new(pg))
        },
        Arc::new(ProbeExec { tenant_id }),
        true,
    )
    .unwrap();
    let pg = captured.get().expect("build_gate must run").clone();
    (host, handle, pg)
}

async fn issue_bearer(
    pg: &tokio_postgres::Client,
    acct: &fixture::Account,
) -> Result<String, BoxError> {
    let row = pg
        .query_one(
            "WITH mailbox AS (
                SELECT user_id, email FROM public.mailboxes
                 WHERE id = $1 AND user_id = $2 AND domain_id = $3 AND is_primary
             ), issued AS (
                INSERT INTO public.oauth_tokens (user_id, token_type, token_hash, family_id, expires_at)
                SELECT user_id, 'refresh', sha256(uuid_send(gen_random_uuid())),
                       gen_random_uuid(), now() + interval '1 hour' FROM mailbox
                RETURNING family_id::text AS family, left(encode(sha256(token_hash), 'hex'), 32) AS jti
             )
             SELECT email, family, jti FROM mailbox CROSS JOIN issued",
            &[&acct.mailbox, &acct.user, &acct.domain],
        )
        .await?;
    let email: String = row.try_get(0)?;
    let family: String = row.try_get(1)?;
    let jti: String = row.try_get(2)?;
    Ok(common::recovery_token_with(
        acct.user,
        json!({"email": email, "fam": family, "jti": jti}),
    ))
}

fn fixture_for(acct: &fixture::Account, email: &str) -> FixtureSpec {
    FixtureSpec {
        mailbox_dn: format!("/o=Setjoin/cn={}", acct.mailbox),
        inbox_folder_id: 1,
        approved_message_id: 1,
        approved_contact_query: "Peer".into(),
        approved_contact_email: email.to_owned(),
        out_of_policy_query: "Out".into(),
    }
}

fn allow_for(acct: &fixture::Account) -> AllowedIdentity {
    AllowedIdentity {
        actor_id: acct.user,
        tenant_id: acct.domain,
        mailbox_id: acct.mailbox,
        device_id: None,
    }
}

async fn wait_draining(host: &IsolatedTrialHost) -> bool {
    for _ in 0..100 {
        if matches!(
            host.lifecycle().unwrap(),
            TrialLifecycleState::Draining { .. }
        ) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

async fn arm_pg_watcher(
    host: &Arc<IsolatedTrialHost>,
    hub: &ListenHub,
    snapshot_dsn: String,
    tenant_id: i64,
    user_id: i64,
    mailbox_id: i64,
) {
    host.arm_revocation_watcher(hub, move || {
        Box::pin(async move {
            let (mut client, conn) = tokio_postgres::connect(&snapshot_dsn, tokio_postgres::NoTls)
                .await
                .map_err(|e| format!("snapshot connect failed: {e}"))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let tx = client
                .transaction()
                .await
                .map_err(|e| format!("snapshot tx failed: {e}"))?;
            tx.execute(
                "SELECT set_config('app.current_tenant_id', $1, true),
                        set_config('app.current_user_id', $2, true),
                        set_config('app.current_mailbox_id', $3, true)",
                &[
                    &tenant_id.to_string(),
                    &user_id.to_string(),
                    &mailbox_id.to_string(),
                ],
            )
            .await
            .map_err(|e| format!("snapshot scope failed: {e}"))?;
            let row = tx
                .query_one(
                    "SELECT u.enabled, u.factor_generation, m.enabled, m.is_primary
                       FROM public.users u
                       JOIN public.mailboxes m ON m.user_id = u.id
                      WHERE u.id = $1 AND m.id = $2",
                    &[&user_id, &mailbox_id],
                )
                .await
                .map_err(|e| format!("authoritative snapshot query failed: {e}"))?;
            let u_en: bool = row.get(0);
            let m_en: bool = row.get(2);
            let m_pri: bool = row.get(3);
            tx.commit()
                .await
                .map_err(|e| format!("snapshot commit failed: {e}"))?;
            if !u_en || !m_en || !m_pri {
                return Err("account inactive during startup snapshot".into());
            }
            Ok(())
        })
    })
    .await
    .unwrap();
}

async fn assert_ok_rc0(
    step: &str,
    mut resp: Response<Body>,
    expect_ping_body: bool,
) -> Vec<String> {
    assert_eq!(resp.status(), StatusCode::OK, "{step}: expected HTTP 200");
    assert!(
        setjoind::p06_finalize_header_fence(&mut resp),
        "{step}: header fence failed"
    );
    assert_eq!(
        resp.headers()
            .get("x-responsecode")
            .and_then(|v| v.to_str().ok()),
        Some("0"),
        "{step}: expected X-ResponseCode: 0, got {:?}",
        resp.headers().get("x-responsecode")
    );
    let cookies = extract_cookies(&resp);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    if expect_ping_body {
        assert_eq!(
            bytes.as_ref(),
            b"DONE\r\n\r\n",
            "{step}: expected DONE-framed PING body, got {bytes:?}"
        );
    } else {
        assert!(
            !bytes.is_empty(),
            "{step}: expected non-empty MAPI reply body"
        );
    }
    cookies
}

async fn run_real_probes_and_activate(
    router: &ExchangeProtocolRouter,
    backend: &Arc<ProductionExchangeBackend>,
    gate: &dyn HttpPolicyGate,
    handle: &setjoind::exchange_trial_host::TrialControlHandle,
    owner_tok: &str,
    mailbox_dn: &str,
) -> u64 {
    let p_gen = handle.begin_probing().unwrap();
    assert!(handle.activate().is_err());

    // R2-04: Real EMSMDB Connect -> PING (with cookies) -> Disconnect.
    let ems_conn = p06::dispatch_mailbox(
        router,
        backend.clone(),
        Some(gate),
        mapi_req(
            "/mapi/emsmdb/",
            "Connect",
            owner_tok,
            None,
            connect_body(mailbox_dn),
        ),
        &ctx_https(),
    )
    .await;
    let ems_cookies = assert_ok_rc0("ems_connect", ems_conn, false).await;
    assert!(!ems_cookies.is_empty());
    let ems_cookie_hdr = ems_cookies.join("; ");
    let ems_ping = p06::dispatch_mailbox(
        router,
        backend.clone(),
        Some(gate),
        mapi_req(
            "/mapi/emsmdb/",
            "PING",
            owner_tok,
            Some(&ems_cookie_hdr),
            Vec::new(),
        ),
        &ctx_https(),
    )
    .await;
    let _ = assert_ok_rc0("ems_ping", ems_ping, true).await;
    let ems_disc = p06::dispatch_mailbox(
        router,
        backend.clone(),
        Some(gate),
        mapi_req(
            "/mapi/emsmdb/",
            "Disconnect",
            owner_tok,
            Some(&ems_cookie_hdr),
            disconnect_body(),
        ),
        &ctx_https(),
    )
    .await;
    let _ = assert_ok_rc0("ems_disconnect", ems_disc, false).await;
    handle.record_probe_ok(false, p_gen).unwrap();
    assert!(handle.activate().is_err());

    // R2-04: Real NSPI Bind -> PING (with cookies) -> Unbind.
    let nspi_bind = p06::dispatch_mailbox(
        router,
        backend.clone(),
        Some(gate),
        mapi_req("/mapi/nspi/", "Bind", owner_tok, None, vec![0u8; 9]),
        &ctx_https(),
    )
    .await;
    let nspi_cookies = assert_ok_rc0("nspi_bind", nspi_bind, false).await;
    assert!(!nspi_cookies.is_empty());
    let nspi_cookie_hdr = nspi_cookies.join("; ");
    let nspi_ping = p06::dispatch_mailbox(
        router,
        backend.clone(),
        Some(gate),
        mapi_req(
            "/mapi/nspi/",
            "PING",
            owner_tok,
            Some(&nspi_cookie_hdr),
            Vec::new(),
        ),
        &ctx_https(),
    )
    .await;
    let _ = assert_ok_rc0("nspi_ping", nspi_ping, true).await;
    let nspi_unbind = p06::dispatch_mailbox(
        router,
        backend.clone(),
        Some(gate),
        mapi_req(
            "/mapi/nspi/",
            "Unbind",
            owner_tok,
            Some(&nspi_cookie_hdr),
            vec![0u8; 8],
        ),
        &ctx_https(),
    )
    .await;
    let _ = assert_ok_rc0("nspi_unbind", nspi_unbind, false).await;
    handle.record_probe_ok(true, p_gen).unwrap();

    handle.activate().unwrap()
}

async fn recover_conn(
    pg: &mut tokio_postgres::Client,
    db: &Db,
    cleanup_errors: &mut Vec<String>,
    context: &str,
) {
    if let Err(e) = pg.batch_execute("ROLLBACK").await {
        cleanup_errors.push(format!("{context}: ROLLBACK failed: {e}"));
        match db.connect().await {
            Ok(fresh) => *pg = fresh,
            Err(ce) => cleanup_errors.push(format!("{context}: reconnect failed: {ce}")),
        }
    }
}

async fn remove_account_and_intents(
    pg: &mut tokio_postgres::Client,
    acct: &fixture::Account,
) -> Result<Vec<i64>, BoxError> {
    let (mb, user, domain) = (acct.mailbox, acct.user, acct.domain);
    pg.batch_execute(&format!(
        "BEGIN; SET LOCAL session_replication_role = replica; \
         DELETE FROM public.mailbox_audit_log WHERE mailbox_id = {mb}; COMMIT;"
    ))
    .await?;
    pg.execute(
        "DELETE FROM public.message_retention_tags WHERE message_id IN (SELECT id FROM public.messages WHERE mailbox_id = $1)",
        &[&mb],
    )
    .await?;
    pg.execute("DELETE FROM public.messages WHERE mailbox_id = $1", &[&mb])
        .await?;
    pg.batch_execute(&format!(
        "DELETE FROM public.message_trace WHERE details->>'mailbox_id' = '{mb}'"
    ))
    .await?;

    let tx = pg.transaction().await?;
    tx.execute("DELETE FROM public.mailboxes WHERE id = $1", &[&mb])
        .await?;
    tx.execute("DELETE FROM public.users WHERE id = $1", &[&user])
        .await?;
    tx.execute("DELETE FROM public.domains WHERE id = $1", &[&domain])
        .await?;
    let rows = tx
        .query(
            "DELETE FROM public.notify_intents
              WHERE xmin = pg_current_xact_id()::xid
                AND channel = 'exchange_authority_changed'
                AND payload IN (
                  '{\"op\": \"DELETE\", \"table\": \"mailboxes\"}',
                  '{\"op\": \"DELETE\", \"table\": \"users\"}',
                  '{\"op\": \"DELETE\", \"table\": \"domains\"}'
                )
              RETURNING id",
            &[],
        )
        .await?;
    if rows.len() != 3 {
        return Err(format!(
            "expected exactly 3 tx-owned DELETE notify_intents, got {}",
            rows.len()
        )
        .into());
    }
    let deleted: Vec<i64> = rows.into_iter().map(|r| r.get(0)).collect();
    tx.commit().await?;
    Ok(deleted)
}

#[derive(Default)]
struct CleanupState {
    owner: Option<fixture::Account>,
    other: Option<fixture::Account>,
    abp_seeded: bool,
    hubs: Vec<ListenHub>,
    setup_intent_ids: Vec<i64>,
    step4_intent_ids: Vec<i64>,
    sentinel_ids: Vec<i64>,
}

#[tokio::test]
async fn real_pg17_v039_revocation_dynamic_discovery_isolation_and_restart() {
    let Some(db) = Db::for_case("ex13_09_isolated_trial_e2e") else {
        panic!("REQUIRE_DB=1 expects disposable PG17");
    };
    let direct_dsn = std::env::var("DB_DIRECT_DSN")
        .expect("DB_DIRECT_DSN must be explicitly configured for ListenHub");
    let mut pg = db.connect().await.expect("PG17 connect");
    let lock_tmp = tempfile::tempdir().expect("create trial lock directory");
    let lock_dir = lock_tmp.path().to_path_buf();
    let cleanup = tokio::sync::Mutex::new(CleanupState::default());

    let test_res = std::panic::AssertUnwindSafe(async {
    let owner = fixture::account(&pg, "ex1309-owner").await.unwrap();
    cleanup.lock().await.owner = Some(owner.clone());
    let other = fixture::account(&pg, "ex1309-other").await.unwrap();
    cleanup.lock().await.other = Some(other.clone());
    let hub_cancel = CancellationToken::new();
    let hub = ListenHub::spawn(direct_dsn.clone(), hub_cancel.clone()).unwrap();
    cleanup.lock().await.hubs.push(hub.clone());
    {
        let tx = pg.transaction().await.unwrap();
        tx.batch_execute(&format!(
            "INSERT INTO public.address_book_lists(tenant_id, list_id, kind, enabled) VALUES
               ({t}, 9101, 'GlobalAddressList', true),
               ({t}, 9102, 'RoomList', true),
               ({t}, 9103, 'OfflineAddressBook', true),
               ({t}, 9104, 'AddressList', true)
             ON CONFLICT (tenant_id, list_id) DO NOTHING;
             INSERT INTO public.admin_role_groups(name, permissions)
               VALUES ('P07 Admin {t}-9201', ARRAY['identity.write'])
             ON CONFLICT (name) DO NOTHING;
             INSERT INTO public.admin_role_assignments(user_id, role_group_id, granted_by)
               SELECT {ou}, g.id, NULL FROM public.admin_role_groups g
                WHERE g.name = 'P07 Admin {t}-9201'
                  AND NOT EXISTS (
                    SELECT 1 FROM public.admin_role_assignments a
                     WHERE a.user_id = {ou} AND a.role_group_id = g.id
                  );
             SELECT set_config('app.current_tenant_id', '{t}', true),
                    set_config('app.current_user_id', '{ou}', true),
                    set_config('app.current_mailbox_id', '{om}', true);
             INSERT INTO public.address_book_policies(
               tenant_id, policy_id, name, global_address_list_id, room_list_id,
               offline_address_book_id, address_list_ids, enabled
             ) VALUES ({t}, 9201, 'P07-ABP', 9101, 9102, 9103, ARRAY[9104]::bigint[], true)
             ON CONFLICT (tenant_id, policy_id) DO NOTHING;
             INSERT INTO public.address_book_policy_assignments(tenant_id, mailbox_id, user_id, policy_id)
               VALUES ({t}, {om}, {ou}, 9201)
             ON CONFLICT (tenant_id, mailbox_id) DO UPDATE
               SET user_id = EXCLUDED.user_id, policy_id = EXCLUDED.policy_id,
                   revoked_at = NULL, generation = public.address_book_policy_assignments.generation + 1;
             INSERT INTO public.address_book_list_members(tenant_id, list_id, mailbox_id, user_id)
               VALUES ({t}, 9101, {om}, {ou})
             ON CONFLICT (tenant_id, list_id, mailbox_id) DO NOTHING;",
            t = owner.domain,
            om = owner.mailbox,
            ou = owner.user,
        ))
        .await
        .unwrap();
        let setup_rows = tx
            .query(
                "DELETE FROM public.notify_intents
                  WHERE xmin = pg_current_xact_id()::xid
                  RETURNING id",
                &[],
            )
            .await
            .unwrap();
        let setup_ids: Vec<i64> = setup_rows.into_iter().map(|r| r.get(0)).collect();
        tx.commit().await.unwrap();
        let mut st = cleanup.lock().await;
        st.abp_seeded = true;
        st.setup_intent_ids.extend(setup_ids);
    }
    let owner_tok = issue_bearer(&pg, &owner).await.unwrap();
    let other_tok = issue_bearer(&pg, &other).await.unwrap();
    let owner_email: String = pg
        .query_one(
            "SELECT email FROM public.mailboxes WHERE id = $1",
            &[&owner.mailbox],
        )
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    let other_email: String = pg
        .query_one(
            "SELECT email FROM public.mailboxes WHERE id = $1",
            &[&other.mailbox],
        )
        .await
        .unwrap()
        .try_get(0)
        .unwrap();

    let core_pool = request_tx(db.app_dsn(), 2)
        .unwrap()
        .app_pool()
        .clone()
        .with_audit_keys("core-enc-p07".into(), "core-hmac-p07".into());
    let core_fac = TxFactory::new(core_pool.clone());
    let core_gate = make_gate(core_fac.clone()).await;

    let allow_owner = allow_for(&owner);
    let fx = fixture_for(&owner, &owner_email);
    let flags = ProtocolSurfaceFlags {
        autodiscover: true,
        ews: true,
        mapi_http: true,
        ..ProtocolSurfaceFlags::default()
    };
    let router = ExchangeProtocolRouter::new(flags);

    // 1. Prepare host 1 with host-bound PolicyGate; lock blocks duplicate trial_id.
    let trial_pool_1 = request_tx(db.app_dsn(), 2)
        .unwrap()
        .app_pool()
        .clone()
        .with_audit_keys("trial-enc-p07".into(), "trial-hmac-p07".into());
    let (host, handle, trial_pg_1) = prepare_host_with_bound_gate(
        TrialHostConfig {
            trial_id: "ex1309-main".into(),
            lock_dir: lock_dir.clone(),
            tenant_id: owner.domain,
            probe_allowed: allow_owner.clone(),
            active_allowed: allow_owner.clone(),
            fixture: fx.clone(),
            drain_timeout: Duration::from_millis(200),
        },
        &core_pool,
        trial_pool_1,
    );
    trial_pg_1.engine().initialize().await;
    let boot1 = host.boot_id();
    assert_eq!(boot1, p06::store_boot_id(&host.runtime().store));
    assert!(host.is_pool_isolated());
    assert!(TrialHostLock::acquire(&lock_dir, "ex1309-main").is_err());
    assert!(matches!(
        host.lifecycle().unwrap(),
        TrialLifecycleState::Off { .. }
    ));

    assert_eq!(revocation_channels(owner.domain).unwrap().len(), 9);
    arm_pg_watcher(
        &host,
        &hub,
        db.app_dsn().to_owned(),
        owner.domain,
        owner.user,
        owner.mailbox,
    )
    .await;

    let backend = Arc::new(
        host.attach_to_backend(
            ProductionExchangeBackend::new(&core_fac, Some(("mail.example.org".into(), flags)))
                .unwrap(),
        )
        .unwrap(),
    );
    let (ews_pub, mapi_pub, oab_pub) = p06::published_protocols(&backend).unwrap();
    assert!(ews_pub && !mapi_pub && !oab_pub);

    // Real EMSMDB Connect+PING+Disconnect and NSPI Bind+PING+Unbind probes pass.
    let _a_gen = run_real_probes_and_activate(
        &router,
        &backend,
        core_gate.as_ref(),
        &handle,
        &owner_tok,
        &fx.mailbox_dn,
    )
    .await;

    // 2. Dynamic Autodiscover advertises mapi_http ONLY for admitted Active owner.
    let owner_disc = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(core_gate.as_ref()),
        autodiscover_req(&owner_email, &owner_tok),
        &ctx_https(),
    )
    .await;
    assert_eq!(owner_disc.status(), StatusCode::OK);
    let owner_xml = String::from_utf8(
        owner_disc
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(owner_xml.contains("mapi/emsmdb"));

    let other_disc = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(core_gate.as_ref()),
        autodiscover_req(&other_email, &other_tok),
        &ctx_https(),
    )
    .await;
    assert_eq!(other_disc.status(), StatusCode::OK);
    let other_xml = String::from_utf8(
        other_disc
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(!other_xml.contains("mapi/emsmdb"));

    // 3. R2-05: Deterministic mid-flight Autodiscover drain via first-poll oneshot.
    let (polled_tx, polled_rx) = oneshot::channel::<()>();
    let polled_tx = std::sync::Mutex::new(Some(polled_tx));
    let (body_tx, body_rx) = oneshot::channel::<Bytes>();
    let slow_stream = futures_util::stream::once(async move {
        if let Some(tx) = polled_tx.lock().ok().and_then(|mut g| g.take()) {
            let _ = tx.send(());
        }
        let bytes = body_rx.await.unwrap_or_default();
        Ok::<Frame<Bytes>, Infallible>(Frame::data(bytes))
    });
    let slow_req = Request::post("/Autodiscover/Autodiscover.xml")
        .header(header::AUTHORIZATION, format!("Bearer {owner_tok}"))
        .header(header::CONTENT_TYPE, "text/xml; charset=utf-8")
        .body(
            StreamBody::new(slow_stream)
                .map_err(|n| -> Box<dyn std::error::Error + Send + Sync> { match n {} })
                .boxed(),
        )
        .unwrap();
    let backend_flight = backend.clone();
    let gate_flight = core_gate.clone();
    let router_flight = ExchangeProtocolRouter::new(flags);
    let inflight_task = tokio::spawn(async move {
        p06::dispatch_mailbox(
            &router_flight,
            backend_flight,
            Some(gate_flight.as_ref()),
            slow_req,
            &ctx_https(),
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), polled_rx)
        .await
        .expect("slow Autodiscover body must be polled before draining")
        .expect("polled signal dropped");

    // 4. Tx-owned V039 trigger (`users.factor_generation`) -> durable `notify_intents`,
    //    verified against a concurrent same-payload sentinel row (R5-01).
    let sentinel_id: i64 = pg
        .query_one(
            "INSERT INTO public.notify_intents (channel, payload)
             VALUES ('exchange_authority_changed', '{\"op\": \"UPDATE\", \"table\": \"users\"}')
             RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    cleanup.lock().await.sentinel_ids.push(sentinel_id);
    let gen_before = host.authority_generation().unwrap();
    let (captured_id, ch, payload): (i64, String, String) = {
        let tx = pg.transaction().await.unwrap();
        tx.execute(
            "UPDATE public.users SET factor_generation = factor_generation + 1 WHERE id = $1",
            &[&owner.user],
        )
        .await
        .unwrap();
        let rows = tx
            .query(
                "DELETE FROM public.notify_intents
                  WHERE xmin = pg_current_xact_id()::xid
                    AND channel = 'exchange_authority_changed'
                    AND payload = '{\"op\": \"UPDATE\", \"table\": \"users\"}'
                  RETURNING id, channel, payload",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            rows.len(),
            1,
            "expected exactly 1 tx-owned UPDATE users notify_intent"
        );
        let id: i64 = rows[0].get(0);
        let ch: String = rows[0].get(1);
        let payload: String = rows[0].get(2);
        assert_ne!(id, sentinel_id, "must not delete concurrent sentinel intent");
        tx.commit().await.unwrap();
        (id, ch, payload)
    };
    cleanup.lock().await.step4_intent_ids.push(captured_id);
    let sentinel_alive: i64 = pg
        .query_one(
            "SELECT count(*) FROM public.notify_intents WHERE id = $1",
            &[&sentinel_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(sentinel_alive, 1, "sentinel intent must remain untouched");
    pg.execute("SELECT pg_notify($1, $2)", &[&ch, &payload])
        .await
        .unwrap();
    pg.execute(
        "DELETE FROM public.notify_intents WHERE id = $1",
        &[&sentinel_id],
    )
    .await
    .unwrap();
    cleanup
        .lock()
        .await
        .sentinel_ids
        .retain(|&id| id != sentinel_id);
    assert!(
        wait_draining(&host).await,
        "expected V039 trigger to drain isolated trial"
    );
    assert!(host.authority_lost());
    assert!(host.authority_generation().unwrap() > gen_before);
    assert!(handle.begin_probing().is_err());

    let _ = body_tx.send(Bytes::from(autodiscover_xml(&owner_email)));
    let stale_resp = tokio::time::timeout(Duration::from_secs(5), inflight_task)
        .await
        .expect("in-flight Autodiscover timed out")
        .unwrap();
    assert_eq!(stale_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Fresh Autodiscover returns EWS-only (no mapi/emsmdb).
    let after_disc = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(core_gate.as_ref()),
        autodiscover_req(&owner_email, &owner_tok),
        &ctx_https(),
    )
    .await;
    assert_eq!(after_disc.status(), StatusCode::OK);
    let after_xml = String::from_utf8(
        after_disc
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(!after_xml.contains("mapi/emsmdb"));

    let _ = handle.finish_drain().await;
    handle.disarm_when_off().unwrap();
    host.shutdown().await;
    drop(host);
    drop(backend);

    // 5A. R2-06: Clean real-watcher lifecycle with ZERO notifications releases lock immediately.
    let trial_pool_clean = request_tx(db.app_dsn(), 2)
        .unwrap()
        .app_pool()
        .clone()
        .with_audit_keys("trial-enc-clean".into(), "trial-hmac-clean".into());
    let (host_c, handle_c, pg_c) = prepare_host_with_bound_gate(
        TrialHostConfig {
            trial_id: "ex1309-main".into(),
            lock_dir: lock_dir.clone(),
            tenant_id: owner.domain,
            probe_allowed: allow_owner.clone(),
            active_allowed: allow_owner.clone(),
            fixture: fx.clone(),
            drain_timeout: Duration::from_millis(200),
        },
        &core_pool,
        trial_pool_clean,
    );
    pg_c.engine().initialize().await;
    assert_ne!(host_c.boot_id(), boot1);
    arm_pg_watcher(
        &host_c,
        &hub,
        db.app_dsn().to_owned(),
        owner.domain,
        owner.user,
        owner.mailbox,
    )
    .await;
    let backend_c = Arc::new(
        host_c
            .attach_to_backend(
                ProductionExchangeBackend::new(&core_fac, Some(("mail.example.org".into(), flags)))
                    .unwrap(),
            )
            .unwrap(),
    );
    let _ = run_real_probes_and_activate(
        &router,
        &backend_c,
        core_gate.as_ref(),
        &handle_c,
        &owner_tok,
        &fx.mailbox_dn,
    )
    .await;
    handle_c.begin_draining("clean_stop");
    let _ = handle_c.finish_drain().await.unwrap();
    handle_c.disarm_when_off().unwrap();
    host_c.shutdown().await;
    assert!(host_c.authority_lost());
    drop(host_c);
    drop(backend_c);
    let re_lock = TrialHostLock::acquire(&lock_dir, "ex1309-main").unwrap();
    drop(re_lock);

    // 5B. R2-06: Separate irreversible drain-timeout scenario while Core stays 200 OK.
    let trial_pool_to = request_tx(db.app_dsn(), 2)
        .unwrap()
        .app_pool()
        .clone()
        .with_audit_keys("trial-enc-to".into(), "trial-hmac-to".into());
    let (host_to, handle_to, pg_to) = prepare_host_with_bound_gate(
        TrialHostConfig {
            trial_id: "ex1309-main".into(),
            lock_dir: lock_dir.clone(),
            tenant_id: owner.domain,
            probe_allowed: allow_owner.clone(),
            active_allowed: allow_owner.clone(),
            fixture: fx.clone(),
            drain_timeout: Duration::from_millis(60),
        },
        &core_pool,
        trial_pool_to,
    );
    pg_to.engine().initialize().await;
    arm_pg_watcher(
        &host_to,
        &hub,
        db.app_dsn().to_owned(),
        owner.domain,
        owner.user,
        owner.mailbox,
    )
    .await;
    let backend_to = Arc::new(
        host_to
            .attach_to_backend(
                ProductionExchangeBackend::new(&core_fac, Some(("mail.example.org".into(), flags)))
                    .unwrap(),
            )
            .unwrap(),
    );
    let _ = run_real_probes_and_activate(
        &router,
        &backend_to,
        core_gate.as_ref(),
        &handle_to,
        &owner_tok,
        &fx.mailbox_dn,
    )
    .await;
    let inflight = p06::reserve_op_for_test(&host_to.runtime().store, 0).unwrap();
    handle_to.begin_draining("timeout_check");
    assert!(handle_to.finish_drain().await.is_err());
    assert!(host_to.drain_failed());
    drop(inflight);
    assert!(handle_to.finish_drain().await.is_err());
    let core_ok = p06::dispatch_mailbox(
        &router,
        backend_to.clone(),
        Some(core_gate.as_ref()),
        autodiscover_req(&owner_email, &owner_tok),
        &ctx_https(),
    )
    .await;
    assert_eq!(core_ok.status(), StatusCode::OK);
    host_to.shutdown().await;
    drop(handle_to);
    drop(host_to);
    drop(backend_to);

    // 6. R2-01/R3-04 E2E: Real PG notification confirmed on hub BEFORE snapshot returns MUST reject arming.
    let trial_pool_q = request_tx(db.app_dsn(), 1)
        .unwrap()
        .app_pool()
        .clone()
        .with_audit_keys("trial-enc-q".into(), "trial-hmac-q".into());
    let (host_q, handle_q, pg_q) = prepare_host_with_bound_gate(
        TrialHostConfig {
            trial_id: "ex1309-main".into(),
            lock_dir: lock_dir.clone(),
            tenant_id: owner.domain,
            probe_allowed: allow_owner.clone(),
            active_allowed: allow_owner.clone(),
            fixture: fx.clone(),
            drain_timeout: Duration::from_millis(80),
        },
        &core_pool,
        trial_pool_q,
    );
    pg_q.engine().initialize().await;
    let mut probe_sub = hub.subscribe("exchange_authority_changed").await.unwrap();
    let notify_dsn = direct_dsn.clone();
    let queued_arm = host_q
        .arm_revocation_watcher(&hub, move || {
            Box::pin(async move {
                let (c, conn) = tokio_postgres::connect(&notify_dsn, tokio_postgres::NoTls)
                    .await
                    .map_err(|e| format!("{e}"))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                c.execute(
                    "SELECT pg_notify('exchange_authority_changed', '{\"op\":\"UPDATE\",\"table\":\"users\"}')",
                    &[],
                )
                .await
                .map_err(|e| format!("{e}"))?;
                let ev = tokio::time::timeout(Duration::from_secs(5), probe_sub.recv())
                    .await
                    .map_err(|_| "timed out waiting for ListenHub fan-out".to_owned())?;
                if !matches!(
                    ev,
                    Some(setjoin_pg::listen_hub::ListenEvent::Notification(_))
                ) {
                    return Err(format!("expected Notification on probe_sub, got {ev:?}"));
                }
                Ok(())
            })
        })
        .await;
    let q_err = queued_arm.expect_err("queued revocation during snapshot must reject arming");
    assert!(
        q_err.contains("revocation_notify:exchange_authority_changed"),
        "expected notification-driven rejection, got: {q_err}"
    );
    assert_eq!(
        host_q.last_reason().as_deref(),
        Some("revocation_notify:exchange_authority_changed")
    );
    assert!(host_q.authority_lost());
    handle_q.disarm_when_off().unwrap();
    host_q.shutdown().await;
    drop(host_q);

    // 7. Snapshot-time ListenHub disconnect rejects arming.
    let hub_snap_cancel = CancellationToken::new();
    let hub_snap = ListenHub::spawn(direct_dsn.clone(), hub_snap_cancel.clone()).unwrap();
    cleanup.lock().await.hubs.push(hub_snap.clone());
    let trial_pool_snap = request_tx(db.app_dsn(), 1)
        .unwrap()
        .app_pool()
        .clone()
        .with_audit_keys("trial-enc-snap".into(), "trial-hmac-snap".into());
    let (host_s, handle_s, pg_s) = prepare_host_with_bound_gate(
        TrialHostConfig {
            trial_id: "ex1309-main".into(),
            lock_dir: lock_dir.clone(),
            tenant_id: owner.domain,
            probe_allowed: allow_owner.clone(),
            active_allowed: allow_owner.clone(),
            fixture: fx.clone(),
            drain_timeout: Duration::from_millis(80),
        },
        &core_pool,
        trial_pool_snap,
    );
    pg_s.engine().initialize().await;
    let cancel_in_snap = hub_snap_cancel.clone();
    let arm_res = host_s
        .arm_revocation_watcher(&hub_snap, move || {
            Box::pin(async move {
                cancel_in_snap.cancel();
                tokio::time::sleep(Duration::from_millis(40)).await;
                Ok(())
            })
        })
        .await;
    assert!(arm_res.is_err());
    assert!(host_s.authority_lost());
    handle_s.disarm_when_off().unwrap();
    host_s.shutdown().await;
    hub_snap.shutdown().await;
    drop(host_s);

    // 8. Malformed revocation payload drains immediately.
    let trial_pool_mal = request_tx(db.app_dsn(), 1)
        .unwrap()
        .app_pool()
        .clone()
        .with_audit_keys("trial-enc-mal".into(), "trial-hmac-mal".into());
    let (host_mal, handle_mal, pg_mal) = prepare_host_with_bound_gate(
        TrialHostConfig {
            trial_id: "ex1309-main".into(),
            lock_dir: lock_dir.clone(),
            tenant_id: owner.domain,
            probe_allowed: allow_owner.clone(),
            active_allowed: allow_owner.clone(),
            fixture: fx.clone(),
            drain_timeout: Duration::from_millis(100),
        },
        &core_pool,
        trial_pool_mal,
    );
    pg_mal.engine().initialize().await;
    arm_pg_watcher(
        &host_mal,
        &hub,
        db.app_dsn().to_owned(),
        owner.domain,
        owner.user,
        owner.mailbox,
    )
    .await;
    let backend_mal = Arc::new(
        host_mal
            .attach_to_backend(
                ProductionExchangeBackend::new(&core_fac, Some(("mail.example.org".into(), flags)))
                    .unwrap(),
            )
            .unwrap(),
    );
    let _ = run_real_probes_and_activate(
        &router,
        &backend_mal,
        core_gate.as_ref(),
        &handle_mal,
        &owner_tok,
        &fx.mailbox_dn,
    )
    .await;
    pg.execute(
        "SELECT pg_notify('exchange_authority_changed', '{\"bad\":1}')",
        &[],
    )
    .await
    .unwrap();
    assert!(
        wait_draining(&host_mal).await,
        "expected malformed payload to drain isolated trial"
    );
    assert!(host_mal.authority_lost());
    assert!(host_mal
        .last_reason()
        .unwrap_or_default()
        .contains("malformed_revocation_payload"));
    let _ = handle_mal.finish_drain().await;
    handle_mal.disarm_when_off().unwrap();
    host_mal.shutdown().await;
    drop(host_mal);

    // 9. Snapshot query error rejects arming cleanly.
    let trial_pool_sf = request_tx(db.app_dsn(), 1)
        .unwrap()
        .app_pool()
        .clone()
        .with_audit_keys("trial-enc-sf".into(), "trial-hmac-sf".into());
    let (host_sf, handle_sf, pg_sf) = prepare_host_with_bound_gate(
        TrialHostConfig {
            trial_id: "ex1309-main".into(),
            lock_dir: lock_dir.clone(),
            tenant_id: owner.domain,
            probe_allowed: allow_owner.clone(),
            active_allowed: allow_owner.clone(),
            fixture: fx.clone(),
            drain_timeout: Duration::from_millis(80),
        },
        &core_pool,
        trial_pool_sf,
    );
    pg_sf.engine().initialize().await;
    assert!(host_sf
        .arm_revocation_watcher(&hub, || Box::pin(async { Err("snap boom".into()) }))
        .await
        .is_err());
    assert!(host_sf.authority_lost());
    handle_sf.disarm_when_off().unwrap();
    host_sf.shutdown().await;
    drop(host_sf);

    // 10. Post-activation ListenHub disconnect drains immediately with no auto-recovery.
    let hub_post_cancel = CancellationToken::new();
    let hub_post = ListenHub::spawn(direct_dsn.clone(), hub_post_cancel.clone()).unwrap();
    cleanup.lock().await.hubs.push(hub_post.clone());
    let trial_pool_post = request_tx(db.app_dsn(), 2)
        .unwrap()
        .app_pool()
        .clone()
        .with_audit_keys("trial-enc-post".into(), "trial-hmac-post".into());
    let (host_post, handle_post, pg_post) = prepare_host_with_bound_gate(
        TrialHostConfig {
            trial_id: "ex1309-main".into(),
            lock_dir: lock_dir.clone(),
            tenant_id: owner.domain,
            probe_allowed: allow_owner.clone(),
            active_allowed: allow_owner.clone(),
            fixture: fx.clone(),
            drain_timeout: Duration::from_millis(200),
        },
        &core_pool,
        trial_pool_post,
    );
    pg_post.engine().initialize().await;
    arm_pg_watcher(
        &host_post,
        &hub_post,
        db.app_dsn().to_owned(),
        owner.domain,
        owner.user,
        owner.mailbox,
    )
    .await;
    let backend_post = Arc::new(
        host_post
            .attach_to_backend(
                ProductionExchangeBackend::new(&core_fac, Some(("mail.example.org".into(), flags)))
                    .unwrap(),
            )
            .unwrap(),
    );
    let _ = run_real_probes_and_activate(
        &router,
        &backend_post,
        core_gate.as_ref(),
        &handle_post,
        &owner_tok,
        &fx.mailbox_dn,
    )
    .await;
    hub_post_cancel.cancel();
    assert!(
        wait_draining(&host_post).await,
        "post-activation ListenHub disconnect must drain isolated trial"
    );
    assert!(host_post.authority_lost());
    let _ = handle_post.finish_drain().await;
    handle_post.disarm_when_off().unwrap();
    host_post.shutdown().await;
    hub_post.shutdown().await;
    drop(host_post);
    drop(backend_post);

    // 11. Authority lost during snapshot before barrier completes rejects arming.
    let trial_pool_sl = request_tx(db.app_dsn(), 1)
        .unwrap()
        .app_pool()
        .clone()
        .with_audit_keys("trial-enc-sl".into(), "trial-hmac-sl".into());
    let (host_sl, handle_sl, pg_sl) = prepare_host_with_bound_gate(
        TrialHostConfig {
            trial_id: "ex1309-main".into(),
            lock_dir: lock_dir.clone(),
            tenant_id: owner.domain,
            probe_allowed: allow_owner.clone(),
            active_allowed: allow_owner.clone(),
            fixture: fx.clone(),
            drain_timeout: Duration::from_millis(80),
        },
        &core_pool,
        trial_pool_sl,
    );
    pg_sl.engine().initialize().await;
    let host_sl_ref = host_sl.clone();
    let sl_res = host_sl
        .arm_revocation_watcher(&hub, move || {
            Box::pin(async move {
                host_sl_ref.trigger_draining("concurrent_loss_in_snapshot");
                Ok(())
            })
        })
        .await;
    assert!(sl_res.is_err());
    assert!(host_sl.authority_lost());
    assert_eq!(
        host_sl.last_reason().as_deref(),
        Some("concurrent_loss_in_snapshot")
    );
    handle_sl.disarm_when_off().unwrap();
    host_sl.shutdown().await;
    drop(host_sl);
    })
    .catch_unwind()
    .await;

    let mut state = cleanup.into_inner();
    let mut cleanup_errors: Vec<String> = Vec::new();
    for h in state.hubs.drain(..) {
        h.shutdown().await;
    }
    if let Err(e) = lock_tmp.close() {
        if e.kind() != std::io::ErrorKind::NotFound {
            cleanup_errors.push(format!("lock_tmp.close failed: {e}"));
        }
    }
    recover_conn(&mut pg, &db, &mut cleanup_errors, "initial").await;

    let mut all_captured_intent_ids: Vec<i64> = Vec::new();
    all_captured_intent_ids.extend(&state.setup_intent_ids);
    all_captured_intent_ids.extend(&state.step4_intent_ids);

    // Delete any sentinel rows left behind by an early panic.
    let leftover_sentinels = std::mem::take(&mut state.sentinel_ids);
    if !leftover_sentinels.is_empty() {
        if let Err(e) = pg
            .execute(
                "DELETE FROM public.notify_intents WHERE id = ANY($1)",
                &[&leftover_sentinels],
            )
            .await
        {
            cleanup_errors.push(format!("leftover sentinel cleanup failed: {e}"));
            recover_conn(&mut pg, &db, &mut cleanup_errors, "leftover_sentinels").await;
        }
        all_captured_intent_ids.extend(leftover_sentinels);
    }

    let owner_opt = state.owner.take();
    let other_opt = state.other.take();
    let mut abp_cleanup_intent_ids: Vec<i64> = Vec::new();
    if let (true, Some(owner)) = (state.abp_seeded, owner_opt.as_ref()) {
        let abp_res: Result<Vec<i64>, BoxError> = async {
            let tx = pg.transaction().await?;
            tx.batch_execute(&format!(
                "SET LOCAL session_replication_role = replica;
                 DELETE FROM public.address_book_list_members WHERE tenant_id = {t};
                 DELETE FROM public.address_book_policy_assignments WHERE tenant_id = {t};
                 DELETE FROM public.address_book_policies WHERE tenant_id = {t};
                 DELETE FROM public.address_book_lists WHERE tenant_id = {t};
                 DELETE FROM public.admin_role_assignments WHERE user_id = {ou}
                   AND role_group_id IN (SELECT id FROM public.admin_role_groups WHERE name = 'P07 Admin {t}-9201');
                 DELETE FROM public.admin_role_groups WHERE name = 'P07 Admin {t}-9201';",
                t = owner.domain,
                ou = owner.user,
            ))
            .await?;
            let rows = tx
                .query(
                    "DELETE FROM public.notify_intents
                      WHERE xmin = pg_current_xact_id()::xid
                      RETURNING id",
                    &[],
                )
                .await?;
            let ids: Vec<i64> = rows.into_iter().map(|r| r.get(0)).collect();
            tx.commit().await?;
            Ok(ids)
        }
        .await;
        match abp_res {
            Ok(ids) => abp_cleanup_intent_ids.extend(ids),
            Err(e) => {
                cleanup_errors.push(format!("ABP/admin cleanup failed: {e}"));
                recover_conn(&mut pg, &db, &mut cleanup_errors, "abp_cleanup").await;
            }
        }
    }
    all_captured_intent_ids.extend(&abp_cleanup_intent_ids);

    let mut oauth_deleted_intent_ids: Vec<i64> = Vec::new();
    let user_ids: Vec<i64> = [owner_opt.as_ref(), other_opt.as_ref()]
        .into_iter()
        .flatten()
        .map(|a| a.user)
        .collect();
    if !user_ids.is_empty() {
        let oauth_res: Result<Vec<i64>, BoxError> = async {
            let tx = pg.transaction().await?;
            let del_count = tx
                .execute(
                    "DELETE FROM public.oauth_tokens WHERE user_id = ANY($1)",
                    &[&user_ids],
                )
                .await?;
            let rows = tx
                .query(
                    "DELETE FROM public.notify_intents
                      WHERE xmin = pg_current_xact_id()::xid
                        AND channel = 'exchange_authority_changed'
                        AND payload = '{\"op\": \"DELETE\", \"table\": \"oauth_tokens\"}'
                      RETURNING id",
                    &[],
                )
                .await?;
            if rows.len() != del_count as usize {
                return Err(format!(
                    "expected {del_count} oauth_tokens DELETE notify_intents, got {}",
                    rows.len()
                )
                .into());
            }
            let ids: Vec<i64> = rows.into_iter().map(|r| r.get(0)).collect();
            tx.commit().await?;
            Ok(ids)
        }
        .await;
        match oauth_res {
            Ok(ids) => oauth_deleted_intent_ids.extend(ids),
            Err(e) => {
                cleanup_errors.push(format!("oauth_tokens cleanup failed: {e}"));
                recover_conn(&mut pg, &db, &mut cleanup_errors, "oauth_cleanup").await;
            }
        }
    }
    all_captured_intent_ids.extend(&oauth_deleted_intent_ids);

    // R5-01 DELETE sentinel regression on the normal path before removing `other`.
    let mut del_sentinel_id: Option<i64> = None;
    let mut del_sentinel_alive: Option<i64> = None;
    if test_res.is_ok() && other_opt.is_some() {
        match pg
            .query_one(
                "INSERT INTO public.notify_intents (channel, payload)
                 VALUES ('exchange_authority_changed', '{\"op\": \"DELETE\", \"table\": \"users\"}')
                 RETURNING id",
                &[],
            )
            .await
        {
            Ok(r) => del_sentinel_id = Some(r.get(0)),
            Err(e) => {
                cleanup_errors.push(format!("DELETE sentinel insert failed: {e}"));
                recover_conn(&mut pg, &db, &mut cleanup_errors, "del_sentinel_insert").await;
            }
        }
    }

    let mut account_deleted_intent_ids: Vec<i64> = Vec::new();
    for (label, acct) in [("other", other_opt.as_ref()), ("owner", owner_opt.as_ref())] {
        if let Some(acct) = acct {
            match remove_account_and_intents(&mut pg, acct).await {
                Ok(ids) => {
                    if label == "other" {
                        if let Some(sid) = del_sentinel_id {
                            if ids.contains(&sid) {
                                cleanup_errors.push(
                                    "remove_account_and_intents deleted concurrent sentinel".into(),
                                );
                            }
                            match pg
                                .query_one(
                                    "SELECT count(*) FROM public.notify_intents WHERE id = $1",
                                    &[&sid],
                                )
                                .await
                            {
                                Ok(r) => del_sentinel_alive = Some(r.get(0)),
                                Err(e) => {
                                    cleanup_errors
                                        .push(format!("DELETE sentinel check failed: {e}"));
                                    recover_conn(
                                        &mut pg,
                                        &db,
                                        &mut cleanup_errors,
                                        "del_sentinel_check",
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                    account_deleted_intent_ids.extend(ids);
                }
                Err(e) => {
                    cleanup_errors.push(format!("remove_account_and_intents({label}) failed: {e}"));
                    recover_conn(&mut pg, &db, &mut cleanup_errors, label).await;
                }
            }
        }
    }
    if let Some(sid) = del_sentinel_id {
        if let Err(e) = pg
            .execute("DELETE FROM public.notify_intents WHERE id = $1", &[&sid])
            .await
        {
            cleanup_errors.push(format!("DELETE sentinel removal failed: {e}"));
            recover_conn(&mut pg, &db, &mut cleanup_errors, "del_sentinel_remove").await;
        }
        all_captured_intent_ids.push(sid);
    }
    all_captured_intent_ids.extend(&account_deleted_intent_ids);

    if let Err(payload) = test_res {
        for err in &cleanup_errors {
            eprintln!("ex13_09 cleanup warning after panic: {err}");
        }
        std::panic::resume_unwind(payload);
    }
    assert!(
        cleanup_errors.is_empty(),
        "ex13_09 cleanup errors: {cleanup_errors:?}"
    );
    let owner = owner_opt.expect("owner must exist on test success");
    let other = other_opt.expect("other must exist on test success");
    assert_eq!(
        del_sentinel_alive,
        Some(1),
        "DELETE sentinel must survive other account removal"
    );
    assert_eq!(
        oauth_deleted_intent_ids.len(),
        2,
        "expected exactly 2 oauth_tokens DELETE notify_intents"
    );
    assert_eq!(
        account_deleted_intent_ids.len(),
        6,
        "expected exactly 6 account DELETE notify_intents"
    );
    let rem_users: i64 = pg
        .query_one(
            "SELECT count(*) FROM public.users WHERE id IN ($1, $2)",
            &[&owner.user, &other.user],
        )
        .await
        .unwrap()
        .get(0);
    let rem_tokens: i64 = pg
        .query_one(
            "SELECT count(*) FROM public.oauth_tokens WHERE user_id IN ($1, $2)",
            &[&owner.user, &other.user],
        )
        .await
        .unwrap()
        .get(0);
    let rem_abp: i64 = pg
        .query_one(
            "SELECT count(*) FROM public.address_book_policies WHERE tenant_id = $1",
            &[&owner.domain],
        )
        .await
        .unwrap()
        .get(0);
    let rem_intents: i64 = pg
        .query_one(
            "SELECT count(*) FROM public.notify_intents WHERE id = ANY($1)",
            &[&all_captured_intent_ids],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!((rem_users, rem_tokens, rem_abp, rem_intents), (0, 0, 0, 0));
}
