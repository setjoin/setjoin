//! V033 gateway refusal with a revoked company grant, plus live reducer controls.
//! The host has only the public authz UserPrincipal. The separate controls use
//! TxFactory because authz keeps its conversion to PG VerifiedUser private.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures_util::FutureExt;
use hyper::{header, StatusCode};
use ring::{
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING},
};
use serde_json::{json, Value};
use setjoin_authz::{
    policy_gate::{GateAdmission, PolicyGate},
    principals::{TxFactory, UserPrincipal},
    session_denylist::SessionDenylist,
    token::{KeySource, VerifyingKey},
};
use setjoin_conformance::harness::{BoxError, Db};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{Digest, OperationId},
};
use setjoin_edge_contract::erp_api_contract::{
    BankStatementImportRequest, BomEdgeAddRequest, CnEinvoiceIssueRequest, CnSealRecordRequest,
    ExpenseClaimApproveRequest, ExpenseClaimSubmitRequest, JurisdictionPackActivateRequest,
    ReducerContract, ReducerRequest, SubscriptionTransitionRequest, TimesheetLogRequest,
    ERP_API_CONTRACTS,
};
use setjoin_http_adapters::{
    configuration::{Runtime, Settings},
    erp_http_router::{Binding, ErpHttpRouter},
    http_gate::PolicyGateHttpAdapter,
    proxy, TrustedProxies,
};
use setjoin_http_wire::input::{parse_json, Object};
use setjoin_pg::{
    accepted_contract, erp_v030_company_tx::erp_company_tx_enter, AppPool, CommandOutcome, Param,
    Rejection, Row, StatementFailure, Type, WorkerPool,
};
use setjoin_worker_adapters::webhook::Dispatcher;
use setjoind::{
    runtime::routes::{self, RouteDeps},
    stage_b::{ErpHost, Services},
    Config, Gateway,
};
use sha2::{Digest as _, Sha256};
use std::{
    env,
    panic::{resume_unwind, AssertUnwindSafe},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, sync::mpsc};
use tokio_postgres::Client;
use tokio_util::sync::CancellationToken;

const CASE: &str = "v033_revoked_company_gateway_and_reducer_controls";
const CHILD: &str = "SETJOIN_V033_GATEWAY_CHILD";

#[tokio::test]
async fn v033_revoked_company_gateway_and_reducer_controls() -> Result<(), BoxError> {
    // Boot reads process-wide DSNs. Keep the harness lock in the parent and
    // give the child a constrained request pool without changing the suite.
    if env::var(CHILD).as_deref() != Ok(CASE) {
        let Some(db) = Db::for_case(CASE) else {
            return Ok(());
        };
        let full = format!("{}::{CASE}", module_path!());
        let (_, name) = full.split_once("::").ok_or("missing test name")?;
        let output = std::process::Command::new(env::current_exe()?)
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env_clear()
            .envs(setjoin_conformance::coverage_env())
            .env(CHILD, CASE)
            .env("TEST_DB_DSN", &db.dsn)
            .env("DB_DSN", db.app_dsn())
            .env("DB_DIRECT_DSN", &db.direct)
            .env(
                "DB_WORKER_DSN",
                db.worker.as_ref().ok_or("worker pool required")?,
            )
            .env(
                "SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS",
                env::var("SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS")?,
            )
            .env(
                "SETJOIN_PG_DEADLINE_MS",
                env::var("SETJOIN_PG_DEADLINE_MS")?,
            )
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("1 passed") && !stderr.contains("-SKIP"),
            "{name} failed\n{stdout}\n{stderr}"
        );
        return Ok(());
    }

    setjoin_tls::install_default_provider();
    let db = Db {
        dsn: env::var("TEST_DB_DSN")?,
        direct: env::var("DB_DIRECT_DSN")?,
        app: Some(env::var("DB_DSN")?),
        worker: Some(env::var("DB_WORKER_DSN")?),
    };
    let mut owner = db.connect().await?;
    let fx = Fixture::seed(&mut owner).await?;
    let result = AssertUnwindSafe(exercise(&db, &owner, &fx))
        .catch_unwind()
        .await;
    fx.cleanup(&mut owner).await?;
    result.unwrap_or_else(|panic| resume_unwind(panic))
}

struct RevokedCompany {
    company: i64,
    employee: i64,
    released: mpsc::UnboundedSender<(ReducerContract, UserPrincipal)>,
}

struct Lease {
    user: UserPrincipal,
    contract: ReducerContract,
    released: mpsc::UnboundedSender<(ReducerContract, UserPrincipal)>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let _ = self.released.send((self.contract, self.user.clone()));
    }
}

impl ErpHost for RevokedCompany {
    type Lease = Lease;

    async fn resolve<'a>(
        &'a self,
        factory: &'a TxFactory,
        admission: &'a GateAdmission,
        contract: ReducerContract,
        lease: &'a mut Option<Self::Lease>,
    ) -> Option<Binding<'a>> {
        assert!(lease.is_none());
        let user = admission
            .mint_user(factory)
            .await
            .expect("direct admission");
        assert_eq!(user.user(), admission.actor());
        assert!(
            user.agent_grant_id().is_none() && user.impersonator().is_none() && !user.is_guest()
        );
        let state = lease.insert(Lease {
            user,
            contract,
            released: self.released.clone(),
        });
        let tenant = state.user.domain_id().expect("admitted tenant");
        let mut tx = factory
            .begin_user_read(&state.user)
            .await
            .expect("user read");
        let role = if admission.user_id() == self.employee {
            "approver"
        } else {
            "company_admin"
        };
        let error = erp_company_tx_enter(&mut tx, tenant, self.company, role)
            .await
            .expect_err("revoked membership entered CompanyTx");
        assert_eq!(error.sqlstate.as_deref(), Some("42501"));
        assert_eq!(error.message, "ERP access denied");
        assert_eq!(
            tx.finish().await,
            Err(StatementFailure {
                sqlstate: None,
                message: "refused by executor: incomplete read statement".into(),
                hint: None,
            })
        );
        None
    }
}

// Only the verification key enters the gateway. Each run has a fresh issuer key.
struct Keys(VerifyingKey);

impl KeySource for Keys {
    async fn key(&self, kid: &str) -> Option<VerifyingKey> {
        (kid == "v033").then_some(self.0)
    }
}

fn access(key: &EcdsaKeyPair, user: i64) -> String {
    let now = jiff::Timestamp::now().as_second();
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","kid":"v033","typ":"JWT"}"#);
    let claims = URL_SAFE_NO_PAD.encode(
        json!({
            "uid":user, "email":format!("member-{user}@erp.test"), "typ":"access",
            "jti":format!("v033-{user}"), "fam":format!("v033-{user}"),
            "iss":"mailserver", "aud":["mailserver-gateway"], "iat":now-1, "exp":now+600,
        })
        .to_string(),
    );
    let data = format!("{header}.{claims}");
    let signature = key.sign(&SystemRandom::new(), data.as_bytes()).unwrap();
    format!("{data}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
}

async fn gateway(
    db: &Db,
    host: RevokedCompany,
    keys: Keys,
) -> Result<(Gateway, TxFactory), BoxError> {
    let settings = Settings::load_ordered(&[])?;
    let worker = WorkerPool::from_dsn(db.worker_dsn(), 4)?;
    let factory = TxFactory::without_listener(
        AppPool::from_dsn(db.app_dsn(), 4)?,
        Some(worker.admin_pool()),
    );
    let role = factory
        .app_pool()
        .run_public_read_pipelined(
            "SELECT session_user = 'setjoin_app' AND current_user = session_user
            AND NOT rolsuper AND NOT rolbypassrls
            AND row_security_active('public.erp_company_memberships')
            AND row_security_active('public.erp_bom_edges')
            AND row_security_active('public.erp_expense_claims')
            AND row_security_active('public.erp_timesheets')
            AND row_security_active('public.erp_jurisdiction_packs')
            AND row_security_active('public.erp_bank_statements')
            AND row_security_active('public.erp_subscriptions')
            AND row_security_active('public.erp_cn_einvoices')
            AND row_security_active('public.erp_cn_seal_logs')
         FROM pg_catalog.pg_roles WHERE rolname = current_user",
            &[],
        )
        .await
        .map_err(|e| e.message)?;
    assert_eq!(role.len(), 1);
    assert!(
        role[0].try_get::<_, bool>(0)?,
        "V033 requires active application RLS"
    );
    let denylist = Arc::new(SessionDenylist::new(worker.admin_pool()));
    denylist.refresh_once().await?;
    let gate = Arc::new(
        PolicyGate::from_tx_factory(factory.clone(), Arc::new(keys), "mailserver")
            .with_denylist(denylist),
    );
    gate.engine().initialize().await;
    let deps = RouteDeps {
        stage_b: Services::default().with_erp(ErpHttpRouter { erp_enabled: true }, host),
        configuration: Arc::new(Runtime::new_ordered(vec![], settings.clone())?),
        tx_factory: Some(factory.clone()),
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
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit,
        },
        routes.with_policy_gate(PolicyGateHttpAdapter::new(gate)),
    )?;
    Ok((gateway, factory))
}

struct Fixture {
    tenant: i64,
    company: i64,
    admin: i64,
    employee: i64,
    assembly: i64,
    part: i64,
    invoice: i64,
    subscription: i64,
}

impl Fixture {
    async fn seed(owner: &mut Client) -> Result<Self, BoxError> {
        let tx = owner.transaction().await?;
        let tenant: i64 = tx
            .query_one(
                "INSERT INTO public.domains (name)
                 VALUES ('erp33-' || gen_random_uuid()::text || '.test') RETURNING id",
                &[],
            )
            .await?
            .get(0);
        let mut users = [0_i64; 2];
        for (id, label) in users.iter_mut().zip(["admin", "employee"]) {
            *id = tx
                .query_one(
                    "INSERT INTO public.users (domain_id, username, email, display_name)
                     SELECT id, $2, $2 || '@' || name, $2 FROM public.domains WHERE id=$1 RETURNING id",
                    &[&tenant, &format!("erp33-{tenant}-{label}")],
                )
                .await?
                .get(0);
        }
        let [admin, employee] = users;
        tx.execute(
            "INSERT INTO public.erp_tenant_settings (tenant_id, erp_enabled) VALUES ($1,true)",
            &[&tenant],
        )
        .await?;
        let company: i64 = tx
            .query_one(
                "INSERT INTO public.erp_companies (tenant_id, code, name, currency_code)
                 VALUES ($1,'CN','Factory','CNY') RETURNING company_id",
                &[&tenant],
            )
            .await?
            .get(0);
        tx.execute(
            "INSERT INTO public.erp_company_memberships
             (tenant_id,company_id,user_id,role_key,granted_by,revoked_at)
             VALUES ($1,$2,$3,'company_admin',$4,now()), ($1,$2,$4,'approver',$3,now())",
            &[&tenant, &company, &admin, &employee],
        )
        .await?;
        let mut products = [0_i64; 2];
        for (id, sku) in products.iter_mut().zip(["assembly", "part"]) {
            *id = tx
                .query_one(
                    "INSERT INTO public.erp_products
                     (tenant_id,company_id,sku,name,uom,cost_method,unit_cost_minor)
                     VALUES ($1,$2,$3,$3,'ea','standard',100) RETURNING product_id",
                    &[&tenant, &company, &sku],
                )
                .await?
                .get(0);
        }
        let [assembly, part] = products;
        let party: i64 = tx
            .query_one(
                "INSERT INTO public.erp_parties
                 (tenant_id,company_id,code,legal_name,is_customer,is_vendor,currency_code)
                 VALUES ($1,$2,'P','Customer',true,false,'CNY') RETURNING party_id",
                &[&tenant, &company],
            )
            .await?
            .get(0);
        let invoice = tx.query_one(
            "INSERT INTO public.erp_invoices
             (tenant_id,company_id,invoice_number,invoice_kind,party_id,currency_code,total_minor,state)
             VALUES ($1,$2,'I','customer_invoice',$3,'CNY',1200,'posted') RETURNING invoice_id",
            &[&tenant, &company, &party],
        ).await?.get(0);
        let subscription = tx.query_one(
            "INSERT INTO public.erp_subscriptions
             (tenant_id,company_id,party_id,plan_code,amount_minor,currency_code,cadence,next_bill_date)
             VALUES ($1,$2,$3,'S',1200,'CNY','monthly','2026-03-01') RETURNING sub_id",
            &[&tenant, &company, &party],
        ).await?.get(0);
        tx.commit().await?;
        Ok(Self {
            tenant,
            company,
            admin,
            employee,
            assembly,
            part,
            invoice,
            subscription,
        })
    }

    // A refusal happens before buffering. Independently check that each body
    // would decode under its own V033 contract if the grant were live.
    fn request<R: ReducerRequest>(
        &self,
        actor: i64,
        mut fields: Value,
    ) -> (ReducerContract, i64, String) {
        fields["tenantId"] = json!(self.tenant.to_string());
        fields["companyId"] = json!(self.company.to_string());
        let body = fields.to_string();
        let Object(dto) = parse_json::<Object<R>>(body.as_bytes()).expect("valid V033 body");
        assert_eq!(serde_json::to_value(dto).unwrap(), fields);
        (R::CONTRACT, actor, body)
    }

    fn channel(&self) -> String {
        format!("erp:{}:{}", self.tenant, self.company)
    }

    async fn cleanup(&self, owner: &mut Client) -> Result<(), BoxError> {
        let tx = owner.transaction().await?;
        // As in the PG V033 fixture, suspend the append-only trigger for this
        // fixture's seal alone. Keep foreign keys active for all parent deletes.
        tx.batch_execute("SET LOCAL session_replication_role = replica")
            .await?;
        tx.execute(
            "DELETE FROM public.erp_cn_seal_logs
             WHERE tenant_id=$1 AND company_id=$2 AND requested_by=$3 AND approved_by=$4",
            &[&self.tenant, &self.company, &self.employee, &self.admin],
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
            "DELETE FROM public.erp_bom_edges WHERE tenant_id=$1 AND company_id=$2",
            "DELETE FROM public.erp_products WHERE tenant_id=$1 AND company_id=$2",
            "DELETE FROM public.erp_expense_claims WHERE tenant_id=$1 AND company_id=$2",
            "DELETE FROM public.erp_timesheets WHERE tenant_id=$1 AND company_id=$2",
            "DELETE FROM public.erp_jurisdiction_packs WHERE tenant_id=$1 AND company_id=$2",
            "DELETE FROM public.erp_bank_statements WHERE tenant_id=$1 AND company_id=$2",
            "DELETE FROM public.erp_cn_einvoices WHERE tenant_id=$1 AND company_id=$2",
            "DELETE FROM public.erp_subscriptions WHERE tenant_id=$1 AND company_id=$2",
            "DELETE FROM public.erp_invoices WHERE tenant_id=$1 AND company_id=$2",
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
            "DELETE FROM public.users WHERE domain_id=$1 AND id IN ($2,$3)",
            &[&self.tenant, &self.admin, &self.employee],
        )
        .await?;
        tx.execute("DELETE FROM public.domains WHERE id=$1", &[&self.tenant])
            .await?;
        tx.commit().await?;
        Ok(())
    }
}

async fn exercise(db: &Db, owner: &Client, fx: &Fixture) -> Result<(), BoxError> {
    let rng = SystemRandom::new();
    let alg = &ECDSA_P256_SHA256_FIXED_SIGNING;
    let document = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(alg, document.as_ref(), &rng).unwrap();
    let keys = Keys(VerifyingKey::from_sec1(key.public_key().as_ref()).unwrap());
    let (released, mut leases) = mpsc::unbounded_channel();
    let host = RevokedCompany {
        company: fx.company,
        employee: fx.employee,
        released,
    };
    let (gateway, factory) = gateway(db, host, keys).await?;
    let listener = TcpListener::bind(("localhost", 0)).await?;
    let addr = listener.local_addr()?;
    assert!(addr.ip().is_loopback());
    let stop = CancellationToken::new();
    let server = tokio::spawn(gateway.serve_until(listener, stop.clone().cancelled_owned()));
    let _shutdown = stop.clone().drop_guard();
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let mut notices = db.listen(&fx.channel()).await?;
    let cases = [
        fx.request::<BomEdgeAddRequest>(
            fx.admin,
            json!({
                "parentProductId":fx.assembly.to_string(),"componentProductId":fx.part.to_string(),"qtyMilli":2000
            }),
        ),
        fx.request::<ExpenseClaimSubmitRequest>(
            fx.employee,
            json!({
                "totalMinor":1250,"currencyCode":"CNY","receiptSha256":"a".repeat(64)
            }),
        ),
        fx.request::<ExpenseClaimApproveRequest>(
            fx.admin,
            json!({"claimId":"1"}),
        ),
        fx.request::<TimesheetLogRequest>(
            fx.admin,
            json!({
                "employeeUserId":fx.employee.to_string(),"workDate":"2026-02-01","minutes":75,"billable":true
            }),
        ),
        fx.request::<JurisdictionPackActivateRequest>(
            fx.admin,
            json!({"packCode":"CN","packVersion":"1"}),
        ),
        fx.request::<BankStatementImportRequest>(
            fx.admin,
            json!({
                "externalRef":"REF","statementDate":"2026-02-02","amountMinor":1200,
                "currencyCode":"CNY","formatKind":"csv","reconciledInvoiceId":fx.invoice.to_string()
            }),
        ),
        fx.request::<SubscriptionTransitionRequest>(
            fx.admin,
            json!({"subId":fx.subscription.to_string(),"state":"paused"}),
        ),
        fx.request::<CnEinvoiceIssueRequest>(
            fx.admin,
            json!({
                "invoiceId":fx.invoice.to_string(),"fapiaoCode":"CN","fapiaoNumber":"001",
                "vatRateBp":600,"isRedLetter":false
            }),
        ),
        fx.request::<CnSealRecordRequest>(
            fx.admin,
            json!({
                "sealKind":"contract","contractDigestSha256":"b".repeat(64),"requestedBy":fx.employee.to_string()
            }),
        ),
    ];
    let mut expected: std::collections::BTreeSet<_> = ERP_API_CONTRACTS
        .iter()
        .filter(|c| c.migration == 33)
        .map(|c| c.reducer)
        .collect();
    assert_eq!(expected.len(), cases.len());
    let mut users = std::collections::BTreeMap::new();
    for (contract, actor, body) in cases {
        let name = contract.reducer;
        assert_eq!(contract.migration, 33);
        assert!(!contract.default_enabled);
        assert!(
            expected.remove(name),
            "unexpected or repeated reducer {name}"
        );
        let url = format!("http://{addr}/erp/{name}");
        let request = || {
            client
                .post(url.as_str())
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-tenant-id", fx.tenant.to_string())
                .header("x-company-id", fx.company.to_string())
                .header("x-request-id", name)
                .body(body.clone())
        };
        let method = client.get(url.as_str()).send().await?;
        assert_eq!(method.status(), StatusCode::METHOD_NOT_ALLOWED, "{name}");
        assert_eq!(method.headers()[header::ALLOW], "POST");
        let anonymous = request().send().await?;
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED, "{name}");
        assert!(anonymous.headers().contains_key(header::WWW_AUTHENTICATE));
        assert!(matches!(
            leases.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        let reply = request().bearer_auth(access(&key, actor)).send().await?;
        assert_eq!(reply.status(), StatusCode::SERVICE_UNAVAILABLE, "{name}");
        assert_eq!(
            reply.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );
        assert_eq!(reply.headers()["x-request-id"], name);
        assert!(!reply.headers().contains_key("x-operation-id"));
        assert_eq!(
            serde_json::from_slice::<Value>(&reply.bytes().await?)?,
            json!({
                "type":"about:blank","title":"Service Unavailable","status":503,
                "detail":"service unavailable","instance":""
            })
        );
        let (selected, user) = leases.try_recv()?;
        assert_eq!(selected, contract);
        assert_eq!(user.user().get(), actor);
        assert_eq!(user.domain_id(), Some(fx.tenant));
        users.insert(actor, user);
    }
    drop(client);
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(30), server).await??;
    assert!(matches!(
        leases.try_recv(),
        Err(mpsc::error::TryRecvError::Disconnected)
    ));
    assert!(notices.drain(owner).await?.is_empty());
    assert!(fx.audit(owner).await?.is_empty());

    // Positive controls run after the HTTP server has drained. Re-enable both
    // memberships and require a new CompanyTx for every reducer invocation.
    assert_eq!(
        owner
            .execute(
                "UPDATE public.erp_company_memberships SET revoked_at=NULL
                 WHERE tenant_id=$1 AND company_id=$2 AND user_id IN ($3,$4) AND revoked_at IS NOT NULL",
                &[&fx.tenant, &fx.company, &fx.admin, &fx.employee],
            )
            .await?,
        2
    );
    let admin = Member {
        fx,
        factory: &factory,
        user: &users[&fx.admin],
    };
    let employee = Member {
        fx,
        factory: &factory,
        user: &users[&fx.employee],
    };
    let events = reducer_controls(&admin, &employee).await;
    let payloads = notices.drain(owner).await?;
    let received: Vec<Value> = payloads
        .iter()
        .map(|s| serde_json::from_str(s))
        .collect::<Result<_, _>>()?;
    let expected: Vec<_> = events
        .iter()
        .map(|(event, id, _)| json!({"event":event,"id":id}))
        .collect();
    assert_eq!(received, expected);
    let mut audit: Vec<_> = events
        .iter()
        .map(|(event, id, user)| (format!("erp.{event}"), *id, *user))
        .collect();
    audit.sort();
    assert_eq!(fx.audit(owner).await?, audit);
    Ok(())
}

impl Fixture {
    async fn audit(&self, owner: &Client) -> Result<Vec<(String, i64, i64)>, BoxError> {
        let rows = owner
            .query(
                "SELECT action,target_id,user_id FROM public.admin_audit_log
                 WHERE after_state->>'tenant_id'=$1 AND after_state->>'company_id'=$2
                   AND user_id IN ($3,$4) AND action LIKE 'erp.%'",
                &[
                    &self.tenant.to_string(),
                    &self.company.to_string(),
                    &self.admin,
                    &self.employee,
                ],
            )
            .await?;
        let mut audit: Vec<_> = rows
            .iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect();
        audit.sort();
        Ok(audit)
    }
}

struct Member<'a> {
    fx: &'a Fixture,
    factory: &'a TxFactory,
    user: &'a UserPrincipal,
}

impl Member<'_> {
    async fn call(&self, sql: &'static str, ids: &[i64]) -> Result<Row, String> {
        let actor = self.user.user();
        let mut digest = Sha256::new();
        digest.update(sql.as_bytes());
        let mut params: Vec<Param<'_>> = Vec::new();
        for id in [&self.fx.tenant, &self.fx.company].into_iter().chain(ids) {
            digest.update(id.to_be_bytes());
            params.push((id, Type::INT8));
        }
        let envelope = CommandEnvelope {
            operation: OperationId(setjoin_http_wire::response::random_operation().unwrap()),
            authority: AuthorityKey {
                actor,
                scope: ResourceScope::User(actor),
                generation: self.user.generation(),
            },
            binding: accepted_contract(),
            payload_digest: Digest(digest.finalize().into()),
            command: sql,
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        let outcome = self
            .factory
            .run_user_write(self.user, &envelope, deadline, async |tx| {
                tx.query("SELECT public.erp_company_tx_enter($1,$2)", &params[..2])
                    .await?;
                let rows = tx.query(sql, &params).await?;
                assert_eq!(rows.len(), 1, "{sql}");
                Ok::<_, StatementFailure>(rows.into_iter().next().unwrap())
            })
            .await;
        match outcome {
            CommandOutcome::Committed(row) => Ok(row),
            CommandOutcome::RolledBack(Rejection::Statement(error)) => {
                Err(error.sqlstate.expect("expected a database rejection"))
            }
            CommandOutcome::RolledBack(other) => panic!("{}", other.log_summary()),
            CommandOutcome::Unknown { .. } => panic!("unknown ERP commit outcome"),
        }
    }
}

async fn reducer_controls(
    admin: &Member<'_>,
    employee: &Member<'_>,
) -> Vec<(&'static str, i64, i64)> {
    let fx = admin.fx;
    const EDGE: &str = "SELECT public.erp_bom_edge_add($1,$2,$3,$4,2000)";
    const APPROVE: &str = "SELECT public.erp_expense_claim_approve($1,$2,$3)";
    const SEAL: &str = "SELECT public.erp_cn_seal_record($1,$2,'contract',repeat('b',64),$3)";
    const BANK: &str = "SELECT public.erp_bank_statement_import(
        $1,$2,'REF',DATE '2026-02-02',1200,'CNY','csv',$3)";
    const ISSUE: &str = "SELECT public.erp_cn_einvoice_issue($1,$2,$3,'CN','001',600,false)";

    admin.call(EDGE, &[fx.assembly, fx.part]).await.unwrap();
    assert_eq!(
        admin.call(EDGE, &[fx.part, fx.assembly]).await.unwrap_err(),
        "BZ040"
    );

    let claim: i64 = employee
        .call(
            "SELECT public.erp_expense_claim_submit($1,$2,1250,'CNY',repeat('a',64))",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(employee.call(APPROVE, &[claim]).await.unwrap_err(), "42501");
    admin.call(APPROVE, &[claim]).await.unwrap();
    let time: i64 = admin
        .call(
            "SELECT public.erp_timesheet_log($1,$2,$3,DATE '2026-02-01',75,true,NULL)",
            &[fx.employee],
        )
        .await
        .unwrap()
        .get(0);

    admin
        .call(
            "SELECT public.erp_jurisdiction_pack_activate($1,$2,'CN','1')",
            &[],
        )
        .await
        .unwrap();
    admin
        .call(
            "SELECT public.erp_subscription_transition($1,$2,$3,'paused')",
            &[fx.subscription],
        )
        .await
        .unwrap();
    let statement: i64 = admin.call(BANK, &[fx.invoice]).await.unwrap().get(0);
    let retry: i64 = admin.call(BANK, &[fx.invoice]).await.unwrap().get(0);
    assert_eq!(retry, statement);
    let einvoice: i64 = admin.call(ISSUE, &[fx.invoice]).await.unwrap().get(0);
    assert_eq!(admin.call(ISSUE, &[fx.invoice]).await.unwrap_err(), "23505");
    assert_eq!(admin.call(SEAL, &[fx.admin]).await.unwrap_err(), "42501");
    let seal: i64 = admin.call(SEAL, &[fx.employee]).await.unwrap().get(0);

    // Re-read through a fresh application transaction after all commits.
    let mut tx = admin.factory.begin_user_read(admin.user).await.unwrap();
    let roles = erp_company_tx_enter(&mut tx, fx.tenant, fx.company, "company_admin")
        .await
        .unwrap();
    assert_eq!(roles, ["company_admin"]);
    let ids = [
        fx.tenant,
        fx.company,
        fx.assembly,
        fx.part,
        claim,
        fx.employee,
        fx.admin,
        time,
        fx.subscription,
        statement,
        fx.invoice,
        einvoice,
        seal,
    ];
    let params: Vec<Param<'_>> = ids
        .iter()
        .map(|id| (id as &(dyn setjoin_pg::ToSql + Sync), Type::INT8))
        .collect();
    let rows = tx
        .query(
            "SELECT 1 FROM public.erp_bom_edges b
             JOIN public.erp_expense_claims c USING (tenant_id,company_id)
             JOIN public.erp_timesheets t USING (tenant_id,company_id)
             JOIN public.erp_jurisdiction_packs p USING (tenant_id,company_id)
             JOIN public.erp_subscriptions s USING (tenant_id,company_id)
             JOIN public.erp_bank_statements bank USING (tenant_id,company_id)
             JOIN public.erp_cn_einvoices e USING (tenant_id,company_id)
             JOIN public.erp_cn_seal_logs l USING (tenant_id,company_id)
             WHERE b.tenant_id=$1 AND b.company_id=$2
               AND b.parent_product_id=$3 AND b.component_product_id=$4 AND b.qty_milli=2000
               AND c.claim_id=$5 AND c.employee_user_id=$6 AND c.approved_by=$7 AND c.state='approved'
               AND c.total_minor=1250 AND c.currency_code='CNY' AND c.receipt_sha256=repeat('a',64)
               AND t.timesheet_id=$8 AND t.employee_user_id=$6 AND t.minutes=75 AND t.billable
               AND t.work_date=DATE '2026-02-01' AND t.note_ref_id IS NULL
               AND p.pack_code='CN' AND p.pack_version='1' AND p.is_active
               AND s.sub_id=$9 AND s.state='paused'
               AND bank.statement_id=$10 AND bank.reconciled_invoice_id=$11 AND bank.external_ref='REF'
               AND bank.amount_minor=1200 AND bank.currency_code='CNY' AND bank.format_kind='csv'
               AND bank.statement_date=DATE '2026-02-02'
               AND e.einvoice_id=$12 AND e.invoice_id=$11 AND e.total_minor=1200 AND e.vat_rate_bp=600
               AND e.fapiao_code='CN' AND e.fapiao_number='001' AND NOT e.is_red_letter
               AND l.seal_log_id=$13 AND l.requested_by=$6 AND l.approved_by=$7
               AND l.seal_kind='contract' AND l.contract_digest_sha256=repeat('b',64)",
            &params,
        )
        .await
        .unwrap();
    tx.finish().await.unwrap();
    assert_eq!(rows.len(), 1);

    vec![
        ("bom_edge.add", fx.assembly, fx.admin),
        ("expense_claim.submit", claim, fx.employee),
        ("expense_claim.approve", claim, fx.admin),
        ("timesheet.log", time, fx.admin),
        ("jurisdiction_pack.activate", fx.company, fx.admin),
        ("subscription.transition", fx.subscription, fx.admin),
        ("bank_statement.import", statement, fx.admin),
        ("cn_einvoice.issue", einvoice, fx.admin),
        ("cn_seal.record", seal, fx.admin),
    ]
}
