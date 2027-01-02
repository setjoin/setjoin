//! V032 on the mounted gateway and on the request pool. The public authz API
//! supplies UserPrincipal, but only authz can project it to the VerifiedUser
//! required by TradeCommand. Exercise that denial separately from reducer writes.

use crate::common;
use bytes::Bytes;
use futures_util::FutureExt;
use hyper::{header, Request, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use setjoin_authz::{
    policy_gate::{GateAdmission, PolicyGate},
    principals::{TxFactory, UserPrincipal},
    session_denylist::SessionDenylist,
};
use setjoin_conformance::harness::{request_tx, BoxError, Db};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    erp_contracts::CompanyTxScope,
    ids::{ActorId, Digest, OperationId},
};
use setjoin_db::erp_company_tx::ENTER_SQL;
use setjoin_edge_contract::{
    erp_api_contract::{ReducerContract, ERP_API_CONTRACTS},
    erp_sidecar_gate::{CompanyScope, ErpSession},
};
use setjoin_http_adapters::{
    configuration::{Runtime, Settings},
    erp_company_context_adapter::{AuthenticatedSession, ErpCompanyContextAdapter, LiveSession},
    erp_http_router::{Binding, ErpHttpRouter},
    http_gate::PolicyGateHttpAdapter,
    proxy, TrustedProxies,
};
use setjoin_pg::{
    accepted_contract, erp_v030_company_tx::erp_company_tx_enter, AppPool, CommandOutcome, Param,
    Rejection, Row, Type, WorkerPool,
};
use setjoin_worker_adapters::webhook::Dispatcher;
use setjoind::{
    runtime::routes::{self, RouteDeps},
    stage_b::{ErpHost, Services},
    Config, Gateway,
};
use sha2::{Digest as _, Sha256};
use std::{
    net::Ipv4Addr,
    panic::{resume_unwind, AssertUnwindSafe},
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};
use tokio::net::TcpListener;
use tokio_postgres::Client;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Fixture {
    tenant: i64,
    company: i64,
    creator: i64,
    approver: i64,
    party: i64,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct TradeIds {
    warehouse: i64,
    product: i64,
    lot: i64,
    po: i64,
    order: i64,
}

impl Fixture {
    async fn seed(owner: &mut Client) -> Result<Self, BoxError> {
        let tx = owner.transaction().await?;
        let tenant: i64 = tx
            .query_one(
                "INSERT INTO public.domains (name)
             VALUES ('trade-' || gen_random_uuid()::text || '.test') RETURNING id",
                &[],
            )
            .await?
            .try_get(0)?;
        let mut users = [0_i64; 2];
        for (slot, label) in users.iter_mut().zip(["creator", "approver"]) {
            let name = format!("trade-{tenant}-{label}");
            *slot = tx
                .query_one(
                    "INSERT INTO public.users (username, domain_id, email, display_name)
                 SELECT $1::text, id, $1 || '@' || name, $1 FROM public.domains WHERE id = $2
                 RETURNING id",
                    &[&name, &tenant],
                )
                .await?
                .try_get(0)?;
        }
        let [creator, approver] = users;
        tx.execute(
            "INSERT INTO public.erp_tenant_settings (tenant_id, erp_enabled) VALUES ($1,true)",
            &[&tenant],
        )
        .await?;
        let company: i64 = tx
            .query_one(
                "INSERT INTO public.erp_companies (tenant_id, code, name, currency_code)
             VALUES ($1,'TR','Trading','CNY') RETURNING company_id",
                &[&tenant],
            )
            .await?
            .try_get(0)?;
        tx.execute(
            "INSERT INTO public.erp_company_memberships
                (tenant_id, company_id, user_id, role_key, granted_by)
             VALUES ($1,$2,$3,'company_admin',$4), ($1,$2,$4,'approver',$3)",
            &[&tenant, &company, &creator, &approver],
        )
        .await?;
        let party = tx
            .query_one(
                "INSERT INTO public.erp_parties
                (tenant_id, company_id, code, legal_name, is_customer, is_vendor, currency_code)
             VALUES ($1,$2,'P','Partner',true,true,'CNY') RETURNING party_id",
                &[&tenant, &company],
            )
            .await?
            .try_get(0)?;
        tx.commit().await?;
        Ok(Self {
            tenant,
            company,
            creator,
            approver,
            party,
        })
    }

    fn channel(self) -> String {
        format!("erp:{}:{}", self.tenant, self.company)
    }

    async fn cleanup(self, owner: &mut Client) -> Result<(), BoxError> {
        let tx = owner.transaction().await?;
        let users = vec![self.creator, self.approver];
        // Only the fixture owner can remove the append-only moves and audit tail.
        tx.batch_execute("SET LOCAL session_replication_role = replica")
            .await?;
        tx.execute(
            "DELETE FROM public.erp_stock_moves
             WHERE tenant_id=$1 AND company_id=$2 AND created_by=ANY($3)",
            &[&self.tenant, &self.company, &users],
        )
        .await?;
        tx.batch_execute("SET LOCAL session_replication_role = origin")
            .await?;
        tx.execute(
            "DELETE FROM public.notify_intents WHERE channel=$1",
            &[&self.channel()],
        )
        .await?;
        for sql in [
            "DELETE FROM public.erp_invoices WHERE tenant_id=$1 AND company_id=$2",
            "DELETE FROM public.erp_purchase_orders WHERE tenant_id=$1 AND company_id=$2",
            "DELETE FROM public.erp_sales_orders WHERE tenant_id=$1 AND company_id=$2",
            "DELETE FROM public.erp_lots WHERE tenant_id=$1 AND company_id=$2",
            "DELETE FROM public.erp_products WHERE tenant_id=$1 AND company_id=$2",
            "DELETE FROM public.erp_warehouses WHERE tenant_id=$1 AND company_id=$2",
            "DELETE FROM public.erp_parties WHERE tenant_id=$1 AND company_id=$2",
            "DELETE FROM public.erp_company_memberships WHERE tenant_id=$1 AND company_id=$2",
            "DELETE FROM public.erp_companies WHERE tenant_id=$1 AND company_id=$2",
        ] {
            tx.execute(sql, &[&self.tenant, &self.company]).await?;
        }
        tx.execute(
            "DELETE FROM public.erp_tenant_settings WHERE tenant_id=$1",
            &[&self.tenant],
        )
        .await?;
        tx.execute(
            "DELETE FROM public.users WHERE domain_id=$1 AND id=ANY($2)",
            &[&self.tenant, &users],
        )
        .await?;
        tx.execute("DELETE FROM public.domains WHERE id=$1", &[&self.tenant])
            .await?;
        tx.batch_execute(
            "SET LOCAL session_replication_role = replica;
             SELECT pg_advisory_xact_lock('public.admin_audit_log'::regclass::int, 0)",
        )
        .await?;
        tx.execute(
            "DELETE FROM public.admin_audit_log WHERE user_id=ANY($1) AND action LIKE 'erp.%'
             AND id > COALESCE((SELECT max(id) FROM public.admin_audit_log
                 WHERE (user_id=ANY($1) AND action LIKE 'erp.%') IS NOT TRUE), 0)",
            &[&users],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Observation {
    contract: ReducerContract,
    auth: AuthenticatedSession,
    live: LiveSession,
    now: i64,
}

struct Host {
    fixture: Fixture,
    released: mpsc::Sender<Observation>,
}

struct Lease {
    user: UserPrincipal,
    evidence: Observation,
    released: mpsc::Sender<Observation>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let _ = self.released.send(self.evidence);
    }
}

impl ErpHost for Host {
    type Lease = Lease;

    async fn resolve<'a>(
        &'a self,
        factory: &'a TxFactory,
        admission: &'a GateAdmission,
        contract: ReducerContract,
        lease: &'a mut Option<Self::Lease>,
    ) -> Option<Binding<'a>> {
        assert!(lease.is_none());
        assert_eq!(contract.migration, 32);
        let fx = self.fixture;
        let user = admission.mint_user(factory).await.ok()?;
        assert_eq!(user.user(), admission.actor());
        assert_eq!(user.domain_id(), Some(fx.tenant));
        let actor = user.user().get();
        let role = if actor == fx.creator {
            "company_admin"
        } else {
            assert_eq!(actor, fx.approver);
            "approver"
        };
        let mut read = factory.begin_user_read(&user).await.ok()?;
        let roles = erp_company_tx_enter(&mut read, fx.tenant, fx.company, role)
            .await
            .ok()?;
        read.finish().await.ok()?;
        assert_eq!(roles, [role]);
        let auth = AuthenticatedSession {
            session: ErpSession {
                scope: CompanyScope {
                    tenant_id: fx.tenant,
                    company_id: fx.company,
                    subject_id: actor,
                },
                guest: admission.is_guest(),
                issued_at_utc_ms: admission.issued_at().checked_mul(1000)?,
                expires_at_utc_ms: admission.expires_at()?.checked_mul(1000)?,
            },
            generation: user.generation(),
        };
        let live = LiveSession {
            scope: CompanyTxScope::new(fx.tenant, fx.company, actor).ok()?,
            generation: user.generation(),
            revoked: false,
        };
        let now = jiff::Timestamp::now().as_millisecond();
        let state = lease.insert(Lease {
            user,
            evidence: Observation {
                contract,
                auth,
                live,
                now,
            },
            released: self.released.clone(),
        });
        Some(Binding::Trade {
            user: None,
            authenticated: Some(auth),
            live: Some(live),
            now_utc_ms: now,
            command: Box::new(move |_, _| {
                panic!(
                    "unverified trade reached command construction for {:?}",
                    state.user.user()
                )
            }),
        })
    }
}

async fn gateway(host: Host) -> Result<Gateway, BoxError> {
    setjoin_tls::install_default_provider();
    let settings = Settings::load_ordered(&[])?;
    let app = AppPool::from_dsn(&std::env::var("DB_DSN")?, 4)?;
    let worker = WorkerPool::from_dsn(&std::env::var("DB_WORKER_DSN")?, 4)?;
    let factory = TxFactory::without_listener(app, Some(worker.admin_pool()));
    let denylist = Arc::new(SessionDenylist::new(worker.admin_pool()));
    denylist.refresh_once().await?;
    let gate = Arc::new(
        PolicyGate::from_tx_factory(
            factory.clone(),
            Arc::new(common::recovery_keys()),
            "mailserver",
        )
        .with_denylist(denylist),
    );
    gate.engine().initialize().await;
    let deps = RouteDeps {
        stage_b: Services::default().with_erp(ErpHttpRouter { erp_enabled: true }, host),
        configuration: Arc::new(Runtime::new_ordered(vec![], settings.clone())?),
        tx_factory: Some(factory),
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
    let (routes, edge_limit) = routes::build(&settings, deps).await?;
    Ok(Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit,
        },
        routes.with_policy_gate(PolicyGateHttpAdapter::new(gate)),
    )?)
}

async fn check_gateway(fx: Fixture, ids: TradeIds) -> Result<(), BoxError> {
    let (released, observations) = mpsc::channel();
    let gateway = gateway(Host {
        fixture: fx,
        released,
    })
    .await?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let stop = CancellationToken::new();
    let _guard = stop.clone().drop_guard();
    let server = tokio::spawn(gateway.serve_until(listener, stop.clone().cancelled_owned()));

    let anonymous = Request::post("/erp/erp_sales_order_confirm")
        .header(header::HOST, "setjoin.test")
        .body(common::full(""))?;
    let challenge = common::send(addr, anonymous).await;
    assert_eq!(challenge.status(), StatusCode::UNAUTHORIZED);
    assert!(challenge.headers().contains_key(header::WWW_AUTHENTICATE));
    assert!(observations.try_recv().is_err());

    let cases = [
        ("erp_warehouse_create", json!({"code":"WH","name":"Main"})),
        (
            "erp_product_create",
            json!({"sku":"SKU","name":"Item","uom":"ea",
            "costMethod":"fifo","unitCostMinor":125,"trackLots":true}),
        ),
        (
            "erp_lot_create",
            json!({"productId":ids.product.to_string(),"lotCode":"EARLY","expiresOn":"2098-01-01"}),
        ),
        (
            "erp_sales_order_create",
            json!({"orderNumber":"SO","partyId":fx.party.to_string(),
            "currencyCode":"CNY","totalMinor":150,"marginMinor":25}),
        ),
        (
            "erp_sales_order_confirm",
            json!({"orderId":ids.order.to_string()}),
        ),
        (
            "erp_purchase_order_create",
            json!({"poNumber":"PO","partyId":fx.party.to_string(),
            "currencyCode":"CNY","totalMinor":125}),
        ),
        (
            "erp_purchase_order_approve",
            json!({"poId":ids.po.to_string()}),
        ),
        (
            "erp_stock_move_post",
            json!({"productId":ids.product.to_string(),"warehouseId":ids.warehouse.to_string(),
                "lotId":ids.lot.to_string(),"moveKind":"delivery","qtyMilli":500,
                "unitCostMinor":125,"referenceKey":"D2","orderId":ids.order.to_string()}),
        ),
        (
            "erp_vendor_bill_three_way_match",
            json!({"poId":ids.po.to_string(),"invoiceNumber":"BILL",
            "partyId":fx.party.to_string(),"currencyCode":"CNY","totalMinor":125,"qtyMilli":1000}),
        ),
    ];
    let mut catalog: std::collections::BTreeSet<_> = ERP_API_CONTRACTS
        .iter()
        .filter(|c| c.migration == 32)
        .map(|c| c.reducer)
        .collect();
    let adapter = ErpCompanyContextAdapter { erp_enabled: true };
    for (name, mut body) in cases {
        assert!(catalog.remove(name), "duplicate or unknown contract {name}");
        let actor = if name == "erp_purchase_order_approve" {
            fx.approver
        } else {
            fx.creator
        };
        body["tenantId"] = json!(fx.tenant.to_string());
        body["companyId"] = json!(fx.company.to_string());
        let request = Request::post(format!("/erp/{name}"))
            .header(header::HOST, "setjoin.test")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-request-id", name)
            .header("x-tenant-id", fx.tenant)
            .header("x-company-id", fx.company)
            .body(Bytes::from(serde_json::to_vec(&body)?))?;
        let mut post = request.clone().map(common::full);
        post.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {}", common::recovery_token(actor)).parse()?,
        );
        let reply = common::send(addr, post).await;
        assert_eq!(reply.status(), StatusCode::UNAUTHORIZED, "{name}");
        assert_eq!(reply.headers()["x-request-id"], name);
        assert_eq!(
            reply.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );
        let problem: Value = serde_json::from_slice(&common::body_bytes(reply).await)?;
        assert_eq!(problem["status"], 401);
        assert_eq!(problem["detail"], "unauthorized");

        // Distinguish an actual router refusal from a rejected bearer or a missing mount.
        let evidence = observations.try_recv()?;
        assert_eq!(evidence.contract.reducer, name);
        assert_eq!(evidence.live.scope.actor.get(), actor);
        assert!(observations.try_recv().is_err());

        // The router stopped before buffering. Check the same bytes separately
        // against the selected V032 decoder and the observed company session.
        let mut scope = None;
        let decoded = adapter
            .handle_v032(
                &request,
                name,
                Some(evidence.auth),
                Some(evidence.live),
                evidence.now,
                |admitted| {
                    scope = Some(admitted);
                    None
                },
            )
            .await;
        assert_eq!(scope, Some(evidence.live.scope), "{name}");
        assert_eq!(decoded.status(), StatusCode::SERVICE_UNAVAILABLE);
        body["companyId"] = json!((fx.company + 1).to_string());
        let foreign = request.map(|_| Bytes::from(body.to_string()));
        let denied = adapter
            .handle_v032(
                &foreign,
                name,
                Some(evidence.auth),
                Some(evidence.live),
                evidence.now,
                |_| panic!("foreign company reached command construction"),
            )
            .await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    }
    assert!(catalog.is_empty(), "missing contracts {catalog:?}");
    stop.cancel();
    common::within(server).await?;
    Ok(())
}

// The runtime builder reads process-wide settings. The parent retains the
// conformance lock and owner connection, including cleanup on child failure.
const CHILD: &str = "SETJOIN_V032_GATEWAY_FIXTURE";

async fn mounted_case(db: &Db, fx: Fixture, ids: TradeIds) -> Result<(), BoxError> {
    let test = "v032_gateway_and_company_transactions";
    let case = match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::{test}"),
        None => test.to_owned(),
    };
    let mut child = tokio::process::Command::new(std::env::current_exe()?);
    child
        .env_clear()
        .args(["--exact", &case, "--nocapture", "--test-threads=1"])
        .env(CHILD, serde_json::to_string(&(fx, ids))?)
        .env("DB_DSN", db.app_dsn())
        .env(
            "DB_WORKER_DSN",
            db.worker.as_deref().ok_or("worker fixture required")?,
        )
        .env("DB_DIRECT_DSN", &db.direct)
        .env("SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS", "15000")
        .env("SETJOIN_PG_DEADLINE_MS", "30000")
        .kill_on_drop(true);
    let result = tokio::time::timeout(Duration::from_secs(120), child.output()).await??;
    assert!(
        result.status.success(),
        "gateway child failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let output = String::from_utf8(result.stdout)?;
    assert!(output.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"));
    Ok(())
}

struct Trader<'a> {
    factory: &'a TxFactory,
    fx: Fixture,
    user: UserPrincipal,
    role: &'static str,
}

impl<'a> Trader<'a> {
    async fn new(
        factory: &'a TxFactory,
        fx: Fixture,
        actor: i64,
        role: &'static str,
    ) -> Result<Self, BoxError> {
        let user = factory
            .mint_capability_user(ActorId::new(actor).unwrap(), "", "")
            .await?;
        assert_eq!(user.domain_id(), Some(fx.tenant));
        Ok(Self {
            factory,
            fx,
            user,
            role,
        })
    }

    // Independent database assertions. Never execute a write from the host's
    // pre-body lookup or treat a rejected HTTP request as a successful trade.
    async fn write(&self, sql: &'static str, args: &[Param<'_>]) -> Result<Row, String> {
        let actor = self.user.user();
        let envelope = CommandEnvelope {
            operation: OperationId(setjoin_http_wire::response::random_operation().unwrap()),
            authority: AuthorityKey {
                actor,
                scope: ResourceScope::User(actor),
                generation: self.user.generation(),
            },
            binding: accepted_contract(),
            payload_digest: Digest(Sha256::digest(sql.as_bytes()).into()),
            command: (),
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        let outcome = self
            .factory
            .run_user_write(&self.user, &envelope, deadline, async |tx| {
                let mut params: Vec<Param<'_>> = vec![
                    (&self.fx.tenant, Type::INT8),
                    (&self.fx.company, Type::INT8),
                ];
                let roles = tx.query(ENTER_SQL, &params).await?;
                assert_eq!(roles.len(), 1);
                assert_eq!(roles[0].get::<_, Vec<String>>(0), [self.role]);
                params.extend_from_slice(args);
                tx.query(sql, &params).await
            })
            .await;
        match outcome {
            CommandOutcome::Committed(mut rows) => {
                assert_eq!(rows.len(), 1, "{sql}");
                Ok(rows.remove(0))
            }
            CommandOutcome::RolledBack(Rejection::Statement(failure)) => {
                Err(failure.sqlstate.expect("missing statement SQLSTATE"))
            }
            CommandOutcome::RolledBack(reason) => panic!("{}", reason.log_summary()),
            CommandOutcome::Unknown { .. } => panic!("indeterminate trade commit"),
        }
    }

    async fn lot(&self, product: i64, code: &str, date: &str) -> Result<i64, String> {
        Ok(self
            .write(
                "SELECT public.erp_lot_create($1,$2,$3,$4,$5::text::date)",
                &[
                    (&product, Type::INT8),
                    (&code, Type::TEXT),
                    (&date, Type::TEXT),
                ],
            )
            .await?
            .get(0))
    }

    async fn bill(&self, po: i64, total: i64, qty: i64) -> Result<i64, String> {
        Ok(self
            .write(
                "SELECT public.erp_vendor_bill_three_way_match($1,$2,$3,'BILL',$4,'CNY',$5,$6)",
                &[
                    (&po, Type::INT8),
                    (&self.fx.party, Type::INT8),
                    (&total, Type::INT8),
                    (&qty, Type::INT8),
                ],
            )
            .await?
            .get(0))
    }
}

async fn trade(fx: Fixture, factory: &TxFactory) -> Result<(TradeIds, Vec<Value>), BoxError> {
    let trader = Trader::new(factory, fx, fx.creator, "company_admin").await?;
    let reviewer = Trader::new(factory, fx, fx.approver, "approver").await?;
    let wh: i64 = trader
        .write("SELECT public.erp_warehouse_create($1,$2,'WH','Main')", &[])
        .await?
        .get(0);
    let product: i64 = trader
        .write(
            "SELECT public.erp_product_create($1,$2,'SKU','Item','ea','fifo',125,true)",
            &[],
        )
        .await?
        .get(0);
    let late = trader.lot(product, "LATE", "2099-01-01").await?;
    let early = trader.lot(product, "EARLY", "2098-01-01").await?;
    let expired = trader.lot(product, "OLD", "2000-01-01").await?;
    let party: [Param<'_>; 1] = [(&fx.party, Type::INT8)];
    let po: i64 = trader
        .write(
            "SELECT public.erp_purchase_order_create($1,$2,'PO',$3,'CNY',125)",
            &party,
        )
        .await?
        .get(0);

    const APPROVE: &str = "SELECT public.erp_purchase_order_approve($1,$2,$3)";
    const RECEIPT: &str =
        "SELECT public.erp_stock_move_post($1,$2,$3,$4,$5,'receipt',500,125,$6,$7,NULL)";
    let receipt = async |lot: i64, reference: &str| -> Result<i64, String> {
        let params: &[Param<'_>] = &[
            (&product, Type::INT8),
            (&wh, Type::INT8),
            (&lot, Type::INT8),
            (&reference, Type::TEXT),
            (&po, Type::INT8),
        ];
        Ok(trader.write(RECEIPT, params).await?.get(0))
    };
    let self_approval = trader.write(APPROVE, &[(&po, Type::INT8)]).await;
    assert_eq!(self_approval.err().as_deref(), Some("42501"));
    assert_eq!(receipt(late, "R1").await.unwrap_err(), "42501");
    let approved = reviewer.write(APPROVE, &[(&po, Type::INT8)]).await?;
    assert_eq!(approved.columns()[0].type_(), &Type::VOID);
    let first = receipt(late, "R1").await?;
    // Quantity agrees with the first receipt, but its value is only 62.5.
    assert_eq!(trader.bill(po, 125, 500).await.unwrap_err(), "BZ041");
    assert_eq!(trader.bill(po, 125, 1000).await.unwrap_err(), "BZ041");
    let second = receipt(early, "R2").await?;
    assert_eq!(receipt(early, "R2").await.unwrap_err(), "23505");
    for (total, qty) in [(124, 1000), (125, 999), (125, 1001)] {
        assert_eq!(trader.bill(po, total, qty).await.unwrap_err(), "BZ041");
    }
    let invoice = trader.bill(po, 125, 1000).await?;
    assert_eq!(trader.bill(po, 125, 1000).await.unwrap_err(), "BZ041");
    assert_eq!(receipt(late, "R3").await.unwrap_err(), "42501");

    let order: i64 = trader
        .write(
            "SELECT public.erp_sales_order_create($1,$2,'SO',$3,'CNY',150,25)",
            &party,
        )
        .await?
        .get(0);
    const DELIVERY: &str =
        "SELECT public.erp_stock_move_post($1,$2,$3,$4,$5,'delivery',500,125,'D1',NULL,$6)";
    let deliver = async |lot: i64| -> Result<i64, String> {
        let params: &[Param<'_>] = &[
            (&product, Type::INT8),
            (&wh, Type::INT8),
            (&lot, Type::INT8),
            (&order, Type::INT8),
        ];
        Ok(trader.write(DELIVERY, params).await?.get(0))
    };
    assert_eq!(deliver(early).await.unwrap_err(), "42501");
    let confirmed = trader
        .write(
            "SELECT public.erp_sales_order_confirm($1,$2,$3)",
            &[(&order, Type::INT8)],
        )
        .await?;
    assert_eq!(confirmed.columns()[0].type_(), &Type::VOID);
    assert_eq!(deliver(expired).await.unwrap_err(), "42501");
    let scope: &[Param<'_>] = &[
        (&fx.tenant, Type::INT8),
        (&fx.company, Type::INT8),
        (&fx.creator, Type::INT8),
    ];
    // V032 requires an explicit lot. Read eligible receipts in FEFO order,
    // which here is the reverse of receipt order.
    let mut read = factory.begin_user_read(&trader.user).await.unwrap();
    erp_company_tx_enter(&mut read, fx.tenant, fx.company, trader.role)
        .await
        .unwrap();
    let lots = read
        .query(
            "SELECT l.lot_id FROM public.erp_lots l
         JOIN public.erp_stock_moves m USING (tenant_id,company_id,product_id,lot_id)
         WHERE m.tenant_id=$1 AND m.company_id=$2 AND m.created_by=$3
           AND m.move_kind='receipt' AND NOT l.is_blocked AND l.expires_on >= CURRENT_DATE
         ORDER BY l.expires_on, l.lot_id",
            scope,
        )
        .await
        .unwrap();
    read.finish().await.unwrap();
    let eligible: Vec<i64> = lots.iter().map(|row| row.get(0)).collect();
    assert_eq!(eligible, [early, late]);
    let delivered = deliver(eligible[0]).await?;

    let mut read = factory.begin_user_read(&trader.user).await.unwrap();
    erp_company_tx_enter(&mut read, fx.tenant, fx.company, trader.role)
        .await
        .unwrap();
    let rows = read
        .query(
            "SELECT p.po_id, p.state, p.approved_by, i.invoice_id, i.invoice_kind, i.state,
                i.total_minor, i.party_id, s.order_id, s.state, s.margin_minor
         FROM public.erp_purchase_orders p
         JOIN public.erp_invoices i USING (tenant_id,company_id,po_id,party_id)
         JOIN public.erp_sales_orders s USING (tenant_id,company_id,party_id)
         WHERE p.tenant_id=$1 AND p.company_id=$2 AND p.created_by=$3 AND s.created_by=$3",
            scope,
        )
        .await
        .unwrap();
    let moves = read
        .query(
            "SELECT move_id, lot_id, move_kind, qty_milli, po_id, order_id, reference_key
         FROM public.erp_stock_moves
         WHERE tenant_id=$1 AND company_id=$2 AND created_by=$3 ORDER BY move_id",
            scope,
        )
        .await
        .unwrap();
    read.finish().await.unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.get::<_, i64>(0), po);
    assert_eq!(row.get::<_, &str>(1), "billed");
    assert_eq!(row.get::<_, i64>(2), fx.approver);
    assert_eq!(row.get::<_, i64>(3), invoice);
    assert_eq!(row.get::<_, &str>(4), "vendor_bill");
    assert_eq!(row.get::<_, &str>(5), "draft");
    assert_eq!(row.get::<_, i64>(6), 125);
    assert_eq!(row.get::<_, i64>(7), fx.party);
    assert_eq!(row.get::<_, i64>(8), order);
    assert_eq!(row.get::<_, &str>(9), "confirmed");
    assert_eq!(row.get::<_, i64>(10), 25);
    let expected = [
        (first, late, "receipt", Some(po), None, "R1"),
        (second, early, "receipt", Some(po), None, "R2"),
        (delivered, early, "delivery", None, Some(order), "D1"),
    ];
    assert_eq!(moves.len(), expected.len());
    for (row, (id, lot, kind, purchase, sale, reference)) in moves.iter().zip(expected) {
        assert_eq!(row.get::<_, i64>(0), id);
        assert_eq!(row.get::<_, i64>(1), lot);
        assert_eq!(row.get::<_, &str>(2), kind);
        assert_eq!(row.get::<_, i64>(3), 500);
        assert_eq!(row.get::<_, Option<i64>>(4), purchase);
        assert_eq!(row.get::<_, Option<i64>>(5), sale);
        assert_eq!(row.get::<_, &str>(6), reference);
    }

    let expected = [
        ("warehouse.create", wh),
        ("product.create", product),
        ("lot.create", late),
        ("lot.create", early),
        ("lot.create", expired),
        ("purchase_order.create", po),
        ("purchase_order.approve", po),
        ("stock_move.post", first),
        ("stock_move.post", second),
        ("vendor_bill.match", invoice),
        ("sales_order.create", order),
        ("sales_order.confirm", order),
        ("stock_move.post", delivered),
    ]
    .into_iter()
    .map(|(event, id)| json!({"event":event,"id":id}))
    .collect();
    Ok((
        TradeIds {
            warehouse: wh,
            product,
            lot: early,
            po,
            order,
        },
        expected,
    ))
}

async fn exercise(db: &Db, owner: &Client, fx: Fixture) -> Result<(), BoxError> {
    let mut events = db.listen(&fx.channel()).await?;
    let factory = request_tx(db.app_dsn(), 2)?;
    let (ids, expected) = trade(fx, &factory).await?;
    let actual = events
        .drain(owner)
        .await?
        .iter()
        .map(|body| serde_json::from_str::<Value>(body))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(actual, expected);
    mounted_case(db, fx, ids).await?;
    assert!(events.drain(owner).await?.is_empty());
    let audit = owner
        .query(
            "SELECT user_id, action FROM public.admin_audit_log
         WHERE user_id=ANY($1) AND action LIKE 'erp.%' ORDER BY id",
            &[&vec![fx.creator, fx.approver]],
        )
        .await?;
    assert_eq!(audit.len(), expected.len());
    for (row, event) in audit.iter().zip(expected) {
        let action = event["event"].as_str().unwrap();
        let actor = if action == "purchase_order.approve" {
            fx.approver
        } else {
            fx.creator
        };
        assert_eq!(row.get::<_, i64>(0), actor);
        assert_eq!(row.get::<_, &str>(1), format!("erp.{action}"));
    }
    Ok(())
}

#[tokio::test]
async fn v032_gateway_and_company_transactions() -> Result<(), BoxError> {
    if let Ok(fixture) = std::env::var(CHILD) {
        let (fx, ids) = serde_json::from_str(&fixture)?;
        return check_gateway(fx, ids).await;
    }
    let Some(db) = Db::for_case("erp_v032_gateway_pg_e2e") else {
        return Ok(());
    };
    let mut owner = db.connect().await?;
    let fx = Fixture::seed(&mut owner).await?;
    let result = AssertUnwindSafe(exercise(&db, &owner, fx))
        .catch_unwind()
        .await;
    fx.cleanup(&mut owner).await?;
    match result {
        Ok(outcome) => outcome,
        Err(panic) => resume_unwind(panic),
    }
}
