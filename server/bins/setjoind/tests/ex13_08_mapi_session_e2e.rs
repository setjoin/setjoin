//! P06 integration tests (`suite_misc`, `route-tests`, real disposable PG17):
//! exercises pool/resolver separation, strict MAPI/HTTP envelope & PING
//! validation, `PendingHeaderFence` deadline & suppression, `GuardedBody`,
//! `authority_generation` eviction, all 8 real EMSMDB ROPs, real NSPI
//! `Bind`/`ResolveNames`/`Unbind`, V038 GAL membership removal invalidating
//! cached replay, oversized canonical input refusal, and stock backend parity.
use crate::common;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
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
    Body, ClientIdentity, RequestContext,
};
use setjoin_http_wire::{
    mapi_http, mapi_nspi as nspi,
    mapi_rop::{self, EMPTY_HANDLE},
    mapi_rop_codec as rop_codec,
};
use setjoind::p06_harness::{
    self as p06, AllowedIdentity, ExecutorError, FixtureSpec, FreshnessError, FreshnessEvidence,
    IsolatedMapiExecutor, IsolatedTrialRuntime, MapiSessionStore, OpEffect,
    ProductionExchangeBackend, ProposedSessionState, SessionView, StagedOpOutcome,
    SystemSessionClock, TrialGateCore, TrialLifecycleState, TrialResourceBinding,
    ValidatedIsolatedOp,
};
use std::sync::{Arc, Mutex};

const CLIENT_INFO: &str = "{33333333-3333-3333-3333-333333333333}:1";
const MAPI_REQ_ID: &str = "{11111111-1111-1111-1111-111111111111}:1";
const CLIENT_APP: &str = "Outlook/16.0.0.1";

fn ctx_https() -> RequestContext {
    RequestContext {
        identity: ClientIdentity {
            client_ip: std::net::Ipv4Addr::LOCALHOST.into(),
            proto: "https",
        },
    }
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

struct TestExec;

impl IsolatedMapiExecutor for TestExec {
    fn execute<'a>(
        &'a self,
        _identity: &'a p06::IdentityBinding,
        fixture: &'a FixtureSpec,
        view: &'a SessionView,
        op: &'a ValidatedIsolatedOp,
    ) -> AuthFuture<'a, Result<StagedOpOutcome, ExecutorError>> {
        Box::pin(async move {
            let next = ProposedSessionState {
                handles: view.handles,
                tables: view.tables,
                directory_policy: view.directory_policy,
            };
            match op {
                ValidatedIsolatedOp::Connect { user_dn } => {
                    if user_dn != &fixture.mailbox_dn {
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
                    let mut out = b"DONE\r\n\r\n".to_vec();
                    out.extend_from_slice(&enc);
                    Ok(StagedOpOutcome {
                        wire_response: out.into_boxed_slice(),
                        next_state: next,
                        effect: OpEffect::AdvanceSequence,
                        freshness: FreshnessEvidence::default(),
                    })
                }
                _ => Ok(StagedOpOutcome {
                    wire_response: b"DONE\r\n\r\n".to_vec().into_boxed_slice(),
                    next_state: next,
                    effect: OpEffect::AdvanceSequence,
                    freshness: FreshnessEvidence::default(),
                }),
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

fn wrap_rgb_in(list: &[u8], handles: &[u32]) -> Vec<u8> {
    let rop_size = (2 + list.len()) as u16;
    let total = (2 + list.len() + handles.len() * 4) as u16;
    let mut out = Vec::with_capacity(8 + usize::from(total));
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&rop_size.to_le_bytes());
    out.extend_from_slice(list);
    for h in handles {
        out.extend_from_slice(&h.to_le_bytes());
    }
    out
}

fn exec_frame(rgb: &[u8], max_rop_out: u32) -> Vec<u8> {
    mapi_http::encode_request(&mapi_http::Frame {
        body: mapi_http::Request::Execute {
            flags: 0,
            rop_buffer: rgb,
            max_rop_out,
        },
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

struct ReadyDenylist;

impl DenylistView for ReadyDenylist {
    fn loaded(&self) -> bool {
        true
    }
    fn is_revoked(&self, _: i64, _: &str, _: &str, _: i64) -> bool {
        false
    }
}

#[tokio::test]
async fn real_pg17_isolated_session_progression_fences_and_stock_unchanged() {
    let Some(db) = Db::for_case("ex13_08_mapi_session_e2e") else {
        panic!("REQUIRE_DB=1 expects disposable PG17");
    };
    let pg = db.connect().await.expect("PG17 connect");
    let acct = fixture::account(&pg, "p06-owner").await.unwrap();
    let other = fixture::account(&pg, "p06-core").await.unwrap();
    let owner_bearer = issue_bearer(&pg, &acct).await.unwrap();
    let other_bearer = issue_bearer(&pg, &other).await.unwrap();

    // Physically distinct Core vs Trial AppPools & GroupResolvers.
    let core_factory = request_tx(db.app_dsn(), 4).unwrap();
    let trial_pool = request_tx(db.app_dsn(), 4)
        .unwrap()
        .app_pool()
        .clone()
        .with_audit_keys("enc-key-p06".into(), "hmac-key-p06".into());
    let trial_factory = TxFactory::new(trial_pool);
    let policy_gate = Arc::new(
        PolicyGate::from_tx_factory(
            trial_factory.clone(),
            Arc::new(common::recovery_keys()),
            "mailserver",
        )
        .with_denylist(Arc::new(ReadyDenylist)),
    );
    policy_gate.engine().initialize().await;
    let http_gate: Arc<dyn HttpPolicyGate> = Arc::new(PolicyGateHttpAdapter::new(policy_gate));

    let dn = format!("/o=Setjoin/ou=Exchange/cn=Recipients/cn=u{}", acct.user);
    let allow = AllowedIdentity {
        actor_id: acct.user,
        tenant_id: acct.domain,
        mailbox_id: acct.mailbox,
        device_id: None,
    };
    let acct_email: String = pg
        .query_one(
            "SELECT email FROM public.mailboxes WHERE id = $1",
            &[&acct.mailbox],
        )
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    let fixture = FixtureSpec {
        mailbox_dn: dn.clone(),
        inbox_folder_id: 1,
        approved_message_id: 1,
        approved_contact_query: "owner".into(),
        approved_contact_email: acct_email,
        out_of_policy_query: "outsider".into(),
    };
    let resources = TrialResourceBinding::new(
        &trial_factory,
        http_gate.clone(),
        allow.clone(),
        allow,
        fixture,
        "p06-trial".into(),
    )
    .unwrap();
    let gate_core = Arc::new(Mutex::new(TrialGateCore::new(
        TrialLifecycleState::Active { generation: 1 },
        1,
    )));
    let store = MapiSessionStore::new(gate_core.clone(), Arc::new(SystemSessionClock)).unwrap();
    let runtime =
        Arc::new(IsolatedTrialRuntime::new(resources, store, Arc::new(TestExec), false).unwrap());
    // Sharing Core's factory with the trial runtime must be rejected.
    assert!(ProductionExchangeBackend::new(&trial_factory, None)
        .unwrap()
        .with_isolated_trial(runtime.clone())
        .is_err());
    let backend = Arc::new(
        ProductionExchangeBackend::new(&core_factory, None)
            .unwrap()
            .with_isolated_trial(runtime)
            .unwrap(),
    );
    let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags::ALL);

    // 1. Core user (not in Active allowlist) is rejected 403/1.
    let resp_other = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        mapi_req(
            "/mapi/emsmdb/",
            "Connect",
            &other_bearer,
            None,
            connect_body(&dn),
        ),
        &ctx_https(),
    )
    .await;
    assert_eq!(resp_other.status(), StatusCode::FORBIDDEN);
    assert_eq!(resp_other.headers()["x-responsecode"], "1");

    // 2. Unsupported EMSMDB X-RequestType -> 403; non-empty PING -> 400.
    let resp_bad_type = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        mapi_req(
            "/mapi/emsmdb/",
            "NotificationWait",
            &owner_bearer,
            None,
            Vec::new(),
        ),
        &ctx_https(),
    )
    .await;
    assert_eq!(resp_bad_type.status(), StatusCode::FORBIDDEN);
    let resp_bad_ping = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        mapi_req("/mapi/emsmdb/", "PING", &owner_bearer, None, b"x".to_vec()),
        &ctx_https(),
    )
    .await;
    assert_eq!(resp_bad_ping.status(), StatusCode::BAD_REQUEST);

    // 3. Connect (new context) -> finalize header fence -> emits ctx & seq=0.
    let mut req_conn = mapi_req(
        "/mapi/emsmdb/",
        "Connect",
        &owner_bearer,
        None,
        connect_body(&dn),
    );
    req_conn
        .headers_mut()
        .insert("x-request-id", "http-conn-1".parse().unwrap());
    let mut resp_conn = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        req_conn,
        &ctx_https(),
    )
    .await;
    assert!(setjoind::p06_finalize_header_fence(&mut resp_conn));
    assert_eq!(resp_conn.status(), StatusCode::OK);
    assert_eq!(resp_conn.headers()["x-responsecode"], "0");
    assert_eq!(resp_conn.headers()["x-request-id"], "http-conn-1");
    assert_eq!(resp_conn.headers()["x-requestid"], MAPI_REQ_ID);
    let emsmdb_cookies = extract_cookies(&resp_conn);
    assert_eq!(emsmdb_cookies.len(), 2);
    assert!(emsmdb_cookies.iter().any(|c| c == "sj_emsmdb_seq=0"));
    let _ = resp_conn.into_body().collect().await.unwrap();

    // 4. PING (empty body) preserves seq and sets X-ExpirationInfo.
    let cookie_hdr = emsmdb_cookies.join("; ");
    let mut resp_ping = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        mapi_req(
            "/mapi/emsmdb/",
            "PING",
            &owner_bearer,
            Some(&cookie_hdr),
            Vec::new(),
        ),
        &ctx_https(),
    )
    .await;
    assert!(setjoind::p06_finalize_header_fence(&mut resp_ping));
    assert_eq!(resp_ping.headers()["x-responsecode"], "0");
    assert!(resp_ping.headers().contains_key("x-expirationinfo"));
    let _ = resp_ping.into_body().collect().await.unwrap();

    // 5. Wrong-endpoint cookie on NSPI -> 13 (missing).
    let resp_miss = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        mapi_req(
            "/mapi/nspi/",
            "ResolveNames",
            &owner_bearer,
            Some(&cookie_hdr),
            Vec::new(),
        ),
        &ctx_https(),
    )
    .await;
    assert_eq!(resp_miss.status(), StatusCode::OK);
    assert_eq!(resp_miss.headers()["x-responsecode"], "13");

    // 6. PendingHeaderFence suppresses Set-Cookie on Draining before router handoff.
    let mut resp_conn2 = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        mapi_req(
            "/mapi/emsmdb/",
            "Connect",
            &owner_bearer,
            None,
            connect_body(&dn),
        ),
        &ctx_https(),
    )
    .await;
    gate_core
        .lock()
        .unwrap()
        .transition(TrialLifecycleState::Draining { generation: 2 })
        .unwrap();
    assert!(!setjoind::p06_finalize_header_fence(&mut resp_conn2));
    assert_eq!(resp_conn2.headers()["x-responsecode"], "18");
    assert!(!resp_conn2.headers().contains_key(header::SET_COOKIE));

    // 7. Draining -> 200/18; Off -> 200/16.
    let resp_drain = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        mapi_req(
            "/mapi/emsmdb/",
            "Connect",
            &owner_bearer,
            None,
            connect_body(&dn),
        ),
        &ctx_https(),
    )
    .await;
    assert_eq!(resp_drain.headers()["x-responsecode"], "18");

    gate_core
        .lock()
        .unwrap()
        .transition(TrialLifecycleState::Off { generation: 3 })
        .unwrap();
    let resp_off = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        mapi_req(
            "/mapi/emsmdb/",
            "Connect",
            &owner_bearer,
            None,
            connect_body(&dn),
        ),
        &ctx_https(),
    )
    .await;
    assert_eq!(resp_off.headers()["x-responsecode"], "16");

    // 8. Re-enter Active + bump_authority_generation evicts old slots -> 200/10.
    gate_core
        .lock()
        .unwrap()
        .transition(TrialLifecycleState::Probing { generation: 4 })
        .unwrap();
    gate_core
        .lock()
        .unwrap()
        .transition(TrialLifecycleState::Active { generation: 5 })
        .unwrap();
    let _ = gate_core
        .lock()
        .unwrap()
        .bump_authority_generation()
        .unwrap();
    let resp_stale = p06::dispatch_mailbox(
        &router,
        backend,
        Some(http_gate.as_ref()),
        mapi_req(
            "/mapi/emsmdb/",
            "PING",
            &owner_bearer,
            Some(&cookie_hdr),
            Vec::new(),
        ),
        &ctx_https(),
    )
    .await;
    assert_eq!(resp_stale.headers()["x-responsecode"], "10");

    // 9. Stock ProductionExchangeBackend stays unchanged (403, no Set-Cookie).
    let stock_backend = Arc::new(ProductionExchangeBackend::new(&core_factory, None).unwrap());
    let resp_stock = p06::dispatch_mailbox(
        &router,
        stock_backend,
        Some(http_gate.as_ref()),
        mapi_req(
            "/mapi/emsmdb/",
            "Connect",
            &owner_bearer,
            None,
            connect_body(&dn),
        ),
        &ctx_https(),
    )
    .await;
    assert_eq!(resp_stock.status(), StatusCode::FORBIDDEN);
    assert!(!resp_stock.headers().contains_key(header::SET_COOKIE));

    fixture::remove(&pg, &acct).await.unwrap();
    fixture::remove(&pg, &other).await.unwrap();
}

#[tokio::test]
async fn real_pg17_session_executor_all_8_rops_nspi_and_v038_stale_replay() {
    let Some(db) = Db::for_case("ex13_08_pg17_exec") else {
        panic!("REQUIRE_DB=1 expects disposable PG17");
    };
    let pg = db.connect().await.expect("PG17 connect");
    let owner = fixture::account(&pg, "p06x-owner").await.unwrap();
    let owner_domain_name: String = pg
        .query_one(
            "SELECT name FROM public.domains WHERE id = $1",
            &[&owner.domain],
        )
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    let peer_email = format!("p06x-peer@{owner_domain_name}");
    let out_email = format!("p06x-out@{owner_domain_name}");
    let peer_user: i64 = pg
        .query_one(
            "INSERT INTO public.users (username, domain_id, email, display_name, password_hash)
             VALUES ($1, $2, $1, 'Approved Peer', 'x') RETURNING id",
            &[&peer_email, &owner.domain],
        )
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    let peer_mailbox: i64 = pg
        .query_one(
            "INSERT INTO public.mailboxes (user_id, domain_id, email, display_name, is_primary)
             VALUES ($1, $2, $3, 'Approved Peer', true) RETURNING id",
            &[&peer_user, &owner.domain, &peer_email],
        )
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    let out_user: i64 = pg
        .query_one(
            "INSERT INTO public.users (username, domain_id, email, display_name, password_hash)
             VALUES ($1, $2, $1, 'Out Of Scope', 'x') RETURNING id",
            &[&out_email, &owner.domain],
        )
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    let out_mailbox: i64 = pg
        .query_one(
            "INSERT INTO public.mailboxes (user_id, domain_id, email, display_name, is_primary)
             VALUES ($1, $2, $3, 'Out Of Scope', true) RETURNING id",
            &[&out_user, &owner.domain, &out_email],
        )
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    let msg = fixture::message(&pg, owner.mailbox, owner.inbox, &[owner.inbox], true)
        .await
        .unwrap();
    // Leave ONLY the single approved pre-marked-read message in Inbox.
    pg.execute(
        "DELETE FROM public.message_tags WHERE message_id IN (SELECT id FROM public.messages WHERE mailbox_id = $1 AND id <> $2)",
        &[&owner.mailbox, &msg],
    )
    .await
    .unwrap();
    pg.execute(
        "DELETE FROM public.messages WHERE mailbox_id = $1 AND id <> $2",
        &[&owner.mailbox, &msg],
    )
    .await
    .unwrap();
    pg.execute(
        "UPDATE public.messages SET subject = 'P06 Read', body_text = 'Synthetic body' WHERE id = $1 AND mailbox_id = $2",
        &[&msg, &owner.mailbox],
    )
    .await
    .unwrap();
    pg.batch_execute(&format!(
        "BEGIN;
         INSERT INTO public.address_book_lists(tenant_id, list_id, kind, enabled) VALUES
           ({t}, 8101, 'GlobalAddressList', true),
           ({t}, 8102, 'RoomList', true),
           ({t}, 8103, 'OfflineAddressBook', true),
           ({t}, 8104, 'AddressList', true)
         ON CONFLICT (tenant_id, list_id) DO NOTHING;
         INSERT INTO public.admin_role_groups(name, permissions)
           VALUES ('P06 Admin {t}-8201', ARRAY['identity.write'])
         ON CONFLICT (name) DO NOTHING;
         INSERT INTO public.admin_role_assignments(user_id, role_group_id, granted_by)
           SELECT {ou}, g.id, NULL FROM public.admin_role_groups g
            WHERE g.name = 'P06 Admin {t}-8201'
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
         ) VALUES ({t}, 8201, 'P06-ABP', 8101, 8102, 8103, ARRAY[8104]::bigint[], true)
         ON CONFLICT (tenant_id, policy_id) DO NOTHING;
         INSERT INTO public.address_book_policy_assignments(tenant_id, mailbox_id, user_id, policy_id)
           VALUES ({t}, {om}, {ou}, 8201)
         ON CONFLICT (tenant_id, mailbox_id) DO UPDATE
           SET user_id = EXCLUDED.user_id, policy_id = EXCLUDED.policy_id,
               revoked_at = NULL, generation = public.address_book_policy_assignments.generation + 1;
         INSERT INTO public.address_book_list_members(tenant_id, list_id, mailbox_id, user_id)
           VALUES ({t}, 8101, {pm}, {pu})
         ON CONFLICT (tenant_id, list_id, mailbox_id) DO NOTHING;
         COMMIT;",
        t = owner.domain,
        om = owner.mailbox,
        ou = owner.user,
        pm = peer_mailbox,
        pu = peer_user,
    ))
    .await
    .unwrap();

    let bearer = issue_bearer(&pg, &owner).await.unwrap();
    let core_factory = request_tx(db.app_dsn(), 4).unwrap();
    let trial_pool = request_tx(db.app_dsn(), 4)
        .unwrap()
        .app_pool()
        .clone()
        .with_audit_keys("enc-key-p06x".into(), "hmac-key-p06x".into());
    let trial_factory = TxFactory::new(trial_pool);
    let policy_gate = Arc::new(
        PolicyGate::from_tx_factory(
            trial_factory.clone(),
            Arc::new(common::recovery_keys()),
            "mailserver",
        )
        .with_denylist(Arc::new(ReadyDenylist)),
    );
    policy_gate.engine().initialize().await;
    let http_gate: Arc<dyn HttpPolicyGate> = Arc::new(PolicyGateHttpAdapter::new(policy_gate));

    let dn = format!("/o=Setjoin/ou=Exchange/cn=Recipients/cn=u{}", owner.user);
    let allow = AllowedIdentity {
        actor_id: owner.user,
        tenant_id: owner.domain,
        mailbox_id: owner.mailbox,
        device_id: None,
    };
    let fixture = FixtureSpec {
        mailbox_dn: dn.clone(),
        inbox_folder_id: owner.inbox,
        approved_message_id: msg,
        approved_contact_query: "Approved Peer".into(),
        approved_contact_email: peer_email.clone(),
        out_of_policy_query: "Out Of Scope".into(),
    };
    let resources = TrialResourceBinding::new(
        &trial_factory,
        http_gate.clone(),
        allow.clone(),
        allow,
        fixture,
        "p06x-trial".into(),
    )
    .unwrap();
    let gate_core = Arc::new(Mutex::new(TrialGateCore::new(
        TrialLifecycleState::Active { generation: 1 },
        1,
    )));
    let store = MapiSessionStore::new(gate_core, Arc::new(SystemSessionClock)).unwrap();
    let runtime =
        Arc::new(IsolatedTrialRuntime::new(resources, store, Arc::new(TestExec), true).unwrap());
    let backend = Arc::new(
        ProductionExchangeBackend::new(&core_factory, None)
            .unwrap()
            .with_isolated_trial(runtime)
            .unwrap(),
    );
    let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags::ALL);

    let send_exec = |cookies: &[String], body: Vec<u8>| {
        mapi_req(
            "/mapi/emsmdb/",
            "Execute",
            &bearer,
            Some(&cookies.join("; ")),
            body,
        )
    };
    let parse_exec_rgb =
        |step: &str, r: &mut Response<Body>| -> (StatusCode, String, Vec<String>) {
            assert!(
                setjoind::p06_finalize_header_fence(r),
                "{step}: header fence failed"
            );
            let st = r.status();
            let rc = r
                .headers()
                .get("x-responsecode")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let cookies = extract_cookies(r);
            (st, rc, cookies)
        };
    let decode_exec_rgb = |step: &str, raw: &[u8]| -> (u32, Vec<u8>) {
        let payload = raw.strip_prefix(b"DONE\r\n\r\n").unwrap_or_else(|| {
            panic!(
                "{step}: expected DONE prefix, got {:?}",
                String::from_utf8_lossy(raw)
            )
        });
        let frame = mapi_http::parse_response(mapi_http::RequestType::Execute, payload).unwrap();
        match frame.body {
            mapi_http::Response::Execute {
                error_code,
                rop_buffer,
                ..
            } => (error_code, rop_buffer.to_vec()),
            _ => panic!("{step}: expected Execute response"),
        }
    };

    // Connect (malformed rejected 400; valid returns cookies).
    let resp_bad = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        mapi_req(
            "/mapi/emsmdb/",
            "Connect",
            &bearer,
            None,
            b"\x01\x02".to_vec(),
        ),
        &ctx_https(),
    )
    .await;
    assert_eq!(resp_bad.status(), StatusCode::BAD_REQUEST);

    let mut resp_conn = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        mapi_req("/mapi/emsmdb/", "Connect", &bearer, None, connect_body(&dn)),
        &ctx_https(),
    )
    .await;
    assert!(setjoind::p06_finalize_header_fence(&mut resp_conn));
    let c0 = extract_cookies(&resp_conn);
    let _ = resp_conn.into_body().collect().await.unwrap();

    // Capture before-read mailbox/journal snapshot to prove zero business writes.
    let before_snap: (i64, i64, i64, String, String, bool, i64) = {
        let r = pg
            .query_one(
                "SELECT (SELECT count(*) FROM public.messages WHERE mailbox_id = $1),
                        (SELECT count(*) FROM public.message_tags WHERE message_id = $2),
                        (SELECT count(*) FROM public.journaling_envelopes WHERE tenant_id = $3),
                        m.subject, m.body_text, m.is_read, m.xmin::text::bigint
                   FROM public.messages m WHERE m.id = $2 AND m.mailbox_id = $1",
                &[&owner.mailbox, &msg, &owner.domain],
            )
            .await
            .unwrap();
        (
            r.try_get(0).unwrap(),
            r.try_get(1).unwrap(),
            r.try_get(2).unwrap(),
            r.try_get(3).unwrap(),
            r.try_get(4).unwrap(),
            r.try_get(5).unwrap(),
            r.try_get(6).unwrap(),
        )
    };

    // 1. Logon (0xfe) with non-zero logon_id=3 -> real private store handle + inbox FID.
    let logon_req = rop_codec::Request::Logon {
        logon_id: 3,
        output_handle_index: 0,
        logon_flags: 1,
        open_flags: 0,
        store_state: 0,
        essdn: Some(&dn),
    };
    let logon_list = rop_codec::encode_requests(std::slice::from_ref(&logon_req)).unwrap();
    let mut r = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        send_exec(
            &c0,
            exec_frame(&wrap_rgb_in(&logon_list, &[EMPTY_HANDLE]), 2048),
        ),
        &ctx_https(),
    )
    .await;
    let (st1, rc1, c1) = parse_exec_rgb("Logon", &mut r);
    let b1 = r.into_body().collect().await.unwrap().to_bytes().to_vec();
    assert_eq!(
        (st1, rc1.as_str()),
        (StatusCode::OK, "0"),
        "Logon failed body={:?}",
        b1
    );
    let (ec, rgb) = decode_exec_rgb("Logon", &b1);
    assert_eq!(ec, 0);
    let (logon_resp_list, logon_handles) = mapi_rop::split_rgb(&rgb).unwrap();
    let logon_h = logon_handles[0];
    let decoded = rop_codec::decode_responses(logon_resp_list, &[logon_req]).unwrap();
    let inbox_fid = match decoded[0] {
        rop_codec::Response::Logon { folder_ids, .. } => folder_ids[4],
        _ => panic!("expected Logon response"),
    };

    // Duplicate live LogonId=3 must be rejected 403 without advancing seq.
    let dup_logon = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        send_exec(
            &c1,
            exec_frame(&wrap_rgb_in(&logon_list, &[EMPTY_HANDLE]), 2048),
        ),
        &ctx_https(),
    )
    .await;
    assert_eq!(dup_logon.status(), StatusCode::FORBIDDEN);

    // 2. OpenFolder (0x02) -> real folder handle.
    let open_f_req = rop_codec::Request::OpenFolder {
        logon_id: 3,
        input_handle_index: 0,
        output_handle_index: 1,
        folder_id: inbox_fid,
        open_mode_flags: 0,
    };
    let open_f_list = rop_codec::encode_requests(std::slice::from_ref(&open_f_req)).unwrap();
    let mut r = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        send_exec(
            &c1,
            exec_frame(&wrap_rgb_in(&open_f_list, &[logon_h, EMPTY_HANDLE]), 1024),
        ),
        &ctx_https(),
    )
    .await;
    let (st, rc, c2) = parse_exec_rgb("OpenFolder", &mut r);
    let b = r.into_body().collect().await.unwrap().to_bytes().to_vec();
    assert_eq!(
        (st, rc.as_str()),
        (StatusCode::OK, "0"),
        "OpenFolder failed body={b:?}"
    );
    let (ec, rgb) = decode_exec_rgb("OpenFolder", &b);
    assert_eq!(ec, 0);
    let (f_list, f_handles) = mapi_rop::split_rgb(&rgb).unwrap();
    let folder_h = f_handles[1];
    assert!(matches!(
        rop_codec::decode_responses(f_list, &[open_f_req]).unwrap()[0],
        rop_codec::Response::OpenFolder {
            has_rules: false,
            ..
        }
    ));

    // 3. GetContentsTable (0x05) -> real table handle + row_count = 1.
    let mut r = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        send_exec(
            &c2,
            exec_frame(
                &wrap_rgb_in(&[0x05, 3, 0, 1, 0], &[folder_h, EMPTY_HANDLE]),
                1024,
            ),
        ),
        &ctx_https(),
    )
    .await;
    let (st, rc, c3) = parse_exec_rgb("GetContentsTable", &mut r);
    let b = r.into_body().collect().await.unwrap().to_bytes().to_vec();
    assert_eq!(
        (st, rc.as_str()),
        (StatusCode::OK, "0"),
        "GetContentsTable failed body={b:?}"
    );
    let (ec, rgb) = decode_exec_rgb("GetContentsTable", &b);
    assert_eq!(ec, 0);
    let (t_list, t_handles) = mapi_rop::split_rgb(&rgb).unwrap();
    let table_h = t_handles[1];
    assert_eq!(t_list[0], 0x05);
    assert_eq!(u32::from_le_bytes(t_list[6..10].try_into().unwrap()), 1);

    // 4. SetColumns (0x12) -> reject truncated frame first, then valid 3 columns.
    let resp_trunc = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        send_exec(
            &c3,
            exec_frame(&wrap_rgb_in(&[0x12, 0, 0, 0, 1, 0], &[table_h]), 1024),
        ),
        &ctx_https(),
    )
    .await;
    assert_eq!(resp_trunc.status(), StatusCode::BAD_REQUEST);

    let set_cols: Vec<u8> = [
        &[0x12, 3, 0, 0, 3, 0][..],
        &0x6748_0014u32.to_le_bytes(),
        &0x674a_0014u32.to_le_bytes(),
        &0x0e69_000bu32.to_le_bytes(),
    ]
    .concat();
    let mut r = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        send_exec(&c3, exec_frame(&wrap_rgb_in(&set_cols, &[table_h]), 1024)),
        &ctx_https(),
    )
    .await;
    let (st, rc, c4) = parse_exec_rgb("SetColumns", &mut r);
    let b = r.into_body().collect().await.unwrap().to_bytes().to_vec();
    assert_eq!(
        (st, rc.as_str()),
        (StatusCode::OK, "0"),
        "SetColumns failed body={b:?}"
    );
    let (ec, rgb) = decode_exec_rgb("SetColumns", &b);
    assert_eq!(ec, 0);
    let sc_list = mapi_rop::split_rgb(&rgb).unwrap().0;
    assert_eq!(sc_list[0], 0x12);
    assert_eq!(sc_list[1], 0); // InputHandleIndex (NOT logon_id=3!)

    // 5. QueryRows (0x15) -> returns 1 pre-marked-read row; byte 1 is InputHandleIndex=0.
    let mut r = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        send_exec(
            &c4,
            exec_frame(&wrap_rgb_in(&[0x15, 3, 0, 0, 1, 1, 0], &[table_h]), 1024),
        ),
        &ctx_https(),
    )
    .await;
    let (st, rc, c5) = parse_exec_rgb("QueryRows", &mut r);
    let b = r.into_body().collect().await.unwrap().to_bytes().to_vec();
    assert_eq!(
        (st, rc.as_str()),
        (StatusCode::OK, "0"),
        "QueryRows failed body={b:?}"
    );
    let (ec, rgb) = decode_exec_rgb("QueryRows", &b);
    assert_eq!(ec, 0);
    let q_list = mapi_rop::split_rgb(&rgb).unwrap().0;
    assert_eq!(q_list[0], 0x15);
    assert_eq!(q_list[1], 0); // InputHandleIndex (NOT logon_id=3!)
    assert_eq!(q_list[7], 1); // 1 row
    assert_eq!(q_list[9], 0); // StandardPropertyRow
    let msg_fid = u64::from_le_bytes(q_list[18..26].try_into().unwrap());
    assert_eq!(q_list[26], 1); // is_read == true

    // 6. OpenMessage (0x03) -> real message handle.
    let mut om = vec![0x03, 3, 0, 1, 0xe4, 0x04];
    om.extend_from_slice(&inbox_fid.to_le_bytes());
    om.push(0); // read-only
    om.extend_from_slice(&msg_fid.to_le_bytes());
    let mut r = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        send_exec(
            &c5,
            exec_frame(&wrap_rgb_in(&om, &[folder_h, EMPTY_HANDLE]), 1024),
        ),
        &ctx_https(),
    )
    .await;
    let (st, rc, c6) = parse_exec_rgb("OpenMessage", &mut r);
    let b = r.into_body().collect().await.unwrap().to_bytes().to_vec();
    assert_eq!(
        (st, rc.as_str()),
        (StatusCode::OK, "0"),
        "OpenMessage failed body={b:?}"
    );
    let (ec, rgb) = decode_exec_rgb("OpenMessage", &b);
    assert_eq!(ec, 0);
    let msg_h = mapi_rop::split_rgb(&rgb).unwrap().1[1];

    // 7. GetPropertiesSpecific (0x07) with max_rop_out=0 -> ecBufferTooSmall, NO seq advance.
    let gp_req = rop_codec::Request::GetPropertiesSpecific {
        logon_id: 3,
        input_handle_index: 0,
        property_size_limit: 4096,
        want_unicode: true,
        property_tags: vec![
            rop_codec::PropertyTag {
                property_id: 0x0037,
                property_type: rop_codec::PTYP_STRING,
            },
            rop_codec::PropertyTag {
                property_id: 0x1000,
                property_type: rop_codec::PTYP_STRING,
            },
            rop_codec::PropertyTag {
                property_id: 0x0e69,
                property_type: rop_codec::PTYP_BOOLEAN,
            },
        ],
    };
    let gp_list = rop_codec::encode_requests(std::slice::from_ref(&gp_req)).unwrap();
    let gp_body = exec_frame(&wrap_rgb_in(&gp_list, &[msg_h]), 2048);
    let mut r = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        send_exec(&c6, exec_frame(&wrap_rgb_in(&gp_list, &[msg_h]), 0)),
        &ctx_https(),
    )
    .await;
    let (st, rc, c6_same) = parse_exec_rgb("GetPropertiesSpecific-0", &mut r);
    let b = r.into_body().collect().await.unwrap().to_bytes().to_vec();
    assert_eq!(
        (st, rc.as_str()),
        (StatusCode::OK, "0"),
        "GetPropertiesSpecific-0 failed body={b:?}"
    );
    assert!(
        c6_same.iter().any(|c| c == "sj_emsmdb_seq=6"),
        "cookies={c6_same:?}"
    );
    let (ec, _) = decode_exec_rgb("GetPropertiesSpecific-0", &b);
    assert_eq!(ec, 0x047d);

    // 8. GetPropertiesSpecific (0x07) normal -> decoded real Subject/Body/is_read.
    let mut r = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        send_exec(&c6, gp_body.clone()),
        &ctx_https(),
    )
    .await;
    let (st, rc, c7) = parse_exec_rgb("GetPropertiesSpecific", &mut r);
    let gp_raw = r.into_body().collect().await.unwrap().to_bytes().to_vec();
    assert_eq!(
        (st, rc.as_str()),
        (StatusCode::OK, "0"),
        "GetPropertiesSpecific failed body={gp_raw:?}"
    );
    let (ec, rgb) = decode_exec_rgb("GetPropertiesSpecific", &gp_raw);
    assert_eq!(ec, 0);
    let decoded =
        rop_codec::decode_responses(mapi_rop::split_rgb(&rgb).unwrap().0, &[gp_req]).unwrap();
    assert_eq!(
        decoded[0],
        rop_codec::Response::GetPropertiesSpecific {
            flagged: false,
            values: vec![
                rop_codec::PropertyValue::PtypString("P06 Read".into()),
                rop_codec::PropertyValue::PtypString("Synthetic body".into()),
                rop_codec::PropertyValue::PtypBoolean(true),
            ],
        }
    );

    // 9. Exact retry replays identical bytes after verify_freshness().
    let mut r = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        send_exec(&c6, gp_body),
        &ctx_https(),
    )
    .await;
    let (st, rc, _) = parse_exec_rgb("Replay", &mut r);
    let replay_raw = r.into_body().collect().await.unwrap().to_bytes().to_vec();
    assert_eq!(
        (st, rc.as_str()),
        (StatusCode::OK, "0"),
        "Replay failed body={replay_raw:?}"
    );
    assert_eq!(replay_raw, gp_raw);

    // 10. Oversized (>64 KiB) canonical input rejected 413 without advancing sequence.
    let huge_body = vec![0u8; 70 * 1024];
    let resp_huge = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        send_exec(&c7, huge_body),
        &ctx_https(),
    )
    .await;
    assert_eq!(resp_huge.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 11. Release (0x01) with wrong logon_id=0 refused 403; matching logon_id=3 cascades handles.
    let resp_wrong_logon = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        send_exec(
            &c7,
            exec_frame(&wrap_rgb_in(&[0x01, 0, 0], &[logon_h]), 1024),
        ),
        &ctx_https(),
    )
    .await;
    assert_eq!(resp_wrong_logon.status(), StatusCode::FORBIDDEN);
    let mut r = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        send_exec(
            &c7,
            exec_frame(&wrap_rgb_in(&[0x01, 3, 0], &[logon_h]), 1024),
        ),
        &ctx_https(),
    )
    .await;
    let (st, rc, c8) = parse_exec_rgb("Release", &mut r);
    let b = r.into_body().collect().await.unwrap().to_bytes().to_vec();
    assert_eq!(
        (st, rc.as_str()),
        (StatusCode::OK, "0"),
        "Release failed body={b:?}"
    );
    let (ec, _) = decode_exec_rgb("Release", &b);
    assert_eq!(ec, 0);

    let mut r = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        mapi_req(
            "/mapi/emsmdb/",
            "Disconnect",
            &bearer,
            Some(&c8.join("; ")),
            disconnect_body(),
        ),
        &ctx_https(),
    )
    .await;
    assert!(setjoind::p06_finalize_header_fence(&mut r));
    let d_raw = r.into_body().collect().await.unwrap().to_bytes().to_vec();
    let d_frame = mapi_http::parse_response(
        mapi_http::RequestType::Disconnect,
        d_raw.strip_prefix(b"DONE\r\n\r\n").unwrap(),
    )
    .unwrap();
    assert_eq!(
        d_frame.body,
        mapi_http::Response::Disconnect { error_code: 0 }
    );

    // 12. NSPI Bind -> ResolveNames (ordered multi-query + replay + out-of-policy) -> V038 stale -> Unbind.
    let nspi_ctx = nspi::SessionContext::new(owner.domain, "client-check", [9u8; 16]).unwrap();
    let mut cli = nspi::SessionHandle::new(nspi_ctx);
    let bind_req_bytes = cli
        .encode_request(
            nspi_ctx,
            &mapi_http::Frame {
                body: nspi::Request::Bind {
                    flags: 0,
                    state: None,
                },
                auxiliary: Vec::new(),
            },
        )
        .unwrap();
    let mut resp_bind = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        mapi_req("/mapi/nspi/", "Bind", &bearer, None, bind_req_bytes),
        &ctx_https(),
    )
    .await;
    assert!(setjoind::p06_finalize_header_fence(&mut resp_bind));
    let n0 = extract_cookies(&resp_bind);
    let bind_raw = resp_bind
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    let bind_payload = bind_raw.strip_prefix(b"DONE\r\n\r\n").unwrap();
    let bind_frame = cli.parse_response(nspi_ctx, bind_payload).unwrap();
    assert!(bind_frame.auxiliary.is_empty());
    assert!(matches!(
        bind_frame.body,
        nspi::Response::Bind { error_code: 0, .. }
    ));

    // Reordered multi-name query [out_of_policy, approved] preserves exact query_idx!
    let multi_req_bytes = cli
        .encode_request(
            nspi_ctx,
            &mapi_http::Frame {
                body: nspi::Request::ResolveNames {
                    reserved: 0,
                    state: None,
                    columns: None,
                    names: vec!["Out Of Scope".into(), "Approved Peer".into()],
                },
                auxiliary: Vec::new(),
            },
        )
        .unwrap();
    let mut resp_res = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        mapi_req(
            "/mapi/nspi/",
            "ResolveNames",
            &bearer,
            Some(&n0.join("; ")),
            multi_req_bytes.clone(),
        ),
        &ctx_https(),
    )
    .await;
    assert!(setjoind::p06_finalize_header_fence(&mut resp_res));
    let n1 = extract_cookies(&resp_res);
    let res_bytes = resp_res
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    let res_frame = cli
        .parse_response(nspi_ctx, res_bytes.strip_prefix(b"DONE\r\n\r\n").unwrap())
        .unwrap();
    assert!(res_frame.auxiliary.is_empty());
    match res_frame.body {
        nspi::Response::ResolveNames {
            error_code: 0,
            minimal_ids: Some(ids),
            rows: Some(set),
            ..
        } => {
            assert_eq!(ids, [0, 2]);
            assert_eq!(set.rows.len(), 1);
            assert!(set.rows[0].values.iter().any(
                |v| matches!(v, nspi::Value::Unicode(s) if s.eq_ignore_ascii_case(&peer_email))
            ));
        }
        other => panic!("unexpected ResolveNames response: {other:?}"),
    }

    // Exact replay BEFORE GAL delete must succeed (verifies ordered query_idx replay)!
    let mut resp_replay = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        mapi_req(
            "/mapi/nspi/",
            "ResolveNames",
            &bearer,
            Some(&n0.join("; ")),
            multi_req_bytes.clone(),
        ),
        &ctx_https(),
    )
    .await;
    assert!(setjoind::p06_finalize_header_fence(&mut resp_replay));
    assert_eq!(resp_replay.headers()["x-responsecode"], "0");
    assert_eq!(
        resp_replay
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
        res_bytes
    );

    // Remove peer from GAL (leaving policy/assignment generations unchanged) -> replay returns 10!
    pg.execute(
        "DELETE FROM public.address_book_list_members WHERE tenant_id = $1 AND mailbox_id = $2",
        &[&owner.domain, &peer_mailbox],
    )
    .await
    .unwrap();
    let resp_stale_gal = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        mapi_req(
            "/mapi/nspi/",
            "ResolveNames",
            &bearer,
            Some(&n0.join("; ")),
            multi_req_bytes,
        ),
        &ctx_https(),
    )
    .await;
    assert_eq!(resp_stale_gal.headers()["x-responsecode"], "10");

    // Out-of-policy contact returns zero rows via typed client decode.
    let out_req_bytes = cli
        .encode_request(
            nspi_ctx,
            &mapi_http::Frame {
                body: nspi::Request::ResolveNames {
                    reserved: 0,
                    state: None,
                    columns: None,
                    names: vec!["Out Of Scope".into()],
                },
                auxiliary: Vec::new(),
            },
        )
        .unwrap();
    let mut resp_out = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        mapi_req(
            "/mapi/nspi/",
            "ResolveNames",
            &bearer,
            Some(&n1.join("; ")),
            out_req_bytes,
        ),
        &ctx_https(),
    )
    .await;
    assert!(setjoind::p06_finalize_header_fence(&mut resp_out));
    let n2 = extract_cookies(&resp_out);
    let out_bytes = resp_out
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    let out_frame = cli
        .parse_response(nspi_ctx, out_bytes.strip_prefix(b"DONE\r\n\r\n").unwrap())
        .unwrap();
    assert!(out_frame.auxiliary.is_empty());
    assert!(matches!(
        out_frame.body,
        nspi::Response::ResolveNames {
            error_code: 0,
            minimal_ids: Some(ids),
            rows: Some(set),
            ..
        } if ids == [0] && set.rows.is_empty()
    ));

    // Malformed ResolveNames releases in_flight atomically; non-zero Unbind reserved rejected 403.
    let resp_bad = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        mapi_req(
            "/mapi/nspi/",
            "ResolveNames",
            &bearer,
            Some(&n2.join("; ")),
            b"\xff\xff".to_vec(),
        ),
        &ctx_https(),
    )
    .await;
    assert_eq!(resp_bad.status(), StatusCode::BAD_REQUEST);

    let bad_unbind = p06::dispatch_mailbox(
        &router,
        backend.clone(),
        Some(http_gate.as_ref()),
        mapi_req(
            "/mapi/nspi/",
            "Unbind",
            &bearer,
            Some(&n2.join("; ")),
            1u32.to_le_bytes().into_iter().chain([0, 0, 0, 0]).collect(),
        ),
        &ctx_https(),
    )
    .await;
    assert_eq!(bad_unbind.status(), StatusCode::FORBIDDEN);

    let unbind_req_bytes = cli
        .encode_request(
            nspi_ctx,
            &mapi_http::Frame {
                body: nspi::Request::Unbind { reserved: 0 },
                auxiliary: Vec::new(),
            },
        )
        .unwrap();
    let mut resp_unbind = p06::dispatch_mailbox(
        &router,
        backend,
        Some(http_gate.as_ref()),
        mapi_req(
            "/mapi/nspi/",
            "Unbind",
            &bearer,
            Some(&n2.join("; ")),
            unbind_req_bytes,
        ),
        &ctx_https(),
    )
    .await;
    assert!(setjoind::p06_finalize_header_fence(&mut resp_unbind));
    let u_raw = resp_unbind
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    let u_frame = cli
        .parse_response(nspi_ctx, u_raw.strip_prefix(b"DONE\r\n\r\n").unwrap())
        .unwrap();
    assert!(u_frame.auxiliary.is_empty());
    assert_eq!(u_frame.body, nspi::Response::Unbind { error_code: 1 });

    // After-read mailbox/journal snapshot must be byte-for-byte unchanged.
    let after_snap: (i64, i64, i64, String, String, bool, i64) = {
        let r = pg
            .query_one(
                "SELECT (SELECT count(*) FROM public.messages WHERE mailbox_id = $1),
                        (SELECT count(*) FROM public.message_tags WHERE message_id = $2),
                        (SELECT count(*) FROM public.journaling_envelopes WHERE tenant_id = $3),
                        m.subject, m.body_text, m.is_read, m.xmin::text::bigint
                   FROM public.messages m WHERE m.id = $2 AND m.mailbox_id = $1",
                &[&owner.mailbox, &msg, &owner.domain],
            )
            .await
            .unwrap();
        (
            r.try_get(0).unwrap(),
            r.try_get(1).unwrap(),
            r.try_get(2).unwrap(),
            r.try_get(3).unwrap(),
            r.try_get(4).unwrap(),
            r.try_get(5).unwrap(),
            r.try_get(6).unwrap(),
        )
    };
    assert_eq!(after_snap, before_snap);

    pg.batch_execute(&format!(
        "BEGIN;
         SET LOCAL session_replication_role = replica;
         DELETE FROM public.address_book_list_members WHERE tenant_id = {t};
         DELETE FROM public.address_book_policy_assignments WHERE tenant_id = {t};
         DELETE FROM public.address_book_policies WHERE tenant_id = {t};
         DELETE FROM public.address_book_lists WHERE tenant_id = {t};
         DELETE FROM public.admin_role_assignments WHERE user_id = {ou}
           AND role_group_id IN (SELECT id FROM public.admin_role_groups WHERE name = 'P06 Admin {t}-8201');
         DELETE FROM public.admin_role_groups WHERE name = 'P06 Admin {t}-8201';
         DELETE FROM public.mailboxes WHERE id IN ({pm}, {om2});
         DELETE FROM public.users WHERE id IN ({pu}, {ou2});
         COMMIT;",
        t = owner.domain,
        ou = owner.user,
        pm = peer_mailbox,
        om2 = out_mailbox,
        pu = peer_user,
        ou2 = out_user,
    ))
    .await
    .unwrap();
    fixture::remove(&pg, &owner).await.unwrap();
}
