//! V031 gateway admission and the accounting reducer transaction.
//! The public authz API gives the host a UserPrincipal. Its conversion to the
//! VerifiedUser required by Binding::Database is private to authz. Keep the
//! fail-closed HTTP check separate from the SQL assertions.

use crate::{
    common,
    workers_standalone::{in_fixture_child, run_fixture_child},
};
use futures_util::FutureExt;
use hyper::{header, Request, StatusCode};
use serde_json::{json, Value};
use setjoin_authz::{
    policy_gate::{GateAdmission, PolicyGate},
    principals::{TxFactory, UserPrincipal},
    session_denylist::SessionDenylist,
};
use setjoin_conformance::{
    fixture::{self, Account},
    harness::{BoxError, Db},
};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    erp_contracts::CompanyTxScope,
    ids::{Digest, OperationId},
};
use setjoin_edge_contract::erp_api_contract::{
    ReducerContract, ReducerRequest, SequenceNextRequest, ERP_API_CONTRACTS,
};
use setjoin_http_adapters::{
    configuration::{Runtime, Settings},
    erp_http_router::{Binding, ErpHttpRouter},
    http_gate::{GatewayGuestAllowlist, PolicyGateHttpAdapter},
    proxy, TrustedProxies,
};
use setjoin_pg::{
    erp_v030_company_tx::erp_company_tx_enter, AppPool, CommandOutcome, Param, ReadWrite,
    Rejection, StatementFailure, Type, UserTx, WorkerPool,
};
use setjoin_worker_adapters::webhook::Dispatcher;
use setjoind::{
    runtime::routes::{self, RouteDeps},
    stage_b::{ErpHost, Services},
    Config, Gateway,
};
use std::{
    panic::{resume_unwind, AssertUnwindSafe},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, sync::mpsc};
use tokio_postgres::Client;
use tokio_util::sync::CancellationToken;

const ROLE: &str = "company_admin";
const AMOUNT: i64 = 9_007_199_254_740_993;

struct Host {
    scope: CompanyTxScope,
    released: mpsc::UnboundedSender<(ReducerContract, i64, Vec<String>)>,
}

struct Lease {
    user: UserPrincipal,
    roles: Vec<String>,
    contract: ReducerContract,
    released: mpsc::UnboundedSender<(ReducerContract, i64, Vec<String>)>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let _ = self.released.send((
            self.contract,
            self.user.user().get(),
            std::mem::take(&mut self.roles),
        ));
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
        assert_eq!(contract.migration, 31);
        assert_eq!(admission.actor(), self.scope.actor);
        let user = admission.mint_user(factory).await.unwrap();
        let tenant = self.scope.tenant_id.get();
        let company = self.scope.company_id.get();
        assert_eq!(user.domain_id(), Some(tenant));
        let state = lease.insert(Lease {
            user,
            roles: Vec::new(),
            contract,
            released: self.released.clone(),
        });
        let mut tx = factory.begin_user_read(&state.user).await.unwrap();
        state.roles = erp_company_tx_enter(&mut tx, tenant, company, ROLE)
            .await
            .unwrap();
        let rows = tx
            .query(
                "SELECT state,
                        (SELECT count(*) FROM public.erp_sequences
                         WHERE tenant_id=$1 AND company_id=$2),
                        (SELECT count(*) FROM public.erp_journal_entries
                         WHERE tenant_id=$1 AND company_id=$2 AND created_by=$3)
                 FROM public.erp_fiscal_periods
                 WHERE tenant_id=$1 AND company_id=$2 AND code='JAN'",
                &[
                    (&tenant, Type::INT8),
                    (&company, Type::INT8),
                    (&admission.user_id(), Type::INT8),
                ],
            )
            .await
            .unwrap();
        tx.finish().await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get::<_, String>(0), "open");
        assert_eq!(rows[0].get::<_, i64>(1), 0);
        assert_eq!(rows[0].get::<_, i64>(2), 0);
        // Without a verified database binding, the router must refuse the
        // command before decoding the body or attempting any mutation.
        None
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
        .with_guest_allowlist(Arc::new(GatewayGuestAllowlist))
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
    let (table, edge_limit) = routes::build(&settings, deps).await?;
    Ok(Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit,
        },
        table.with_policy_gate(PolicyGateHttpAdapter::new(gate)),
    )?)
}

async fn check_gateway(scope: CompanyTxScope) -> Result<(), BoxError> {
    let (released, mut events) = mpsc::unbounded_channel();
    let gateway = gateway(Host { scope, released }).await?;
    let listener = TcpListener::bind(("localhost", 0)).await?;
    let addr = listener.local_addr()?;
    let stop = CancellationToken::new();
    let server = tokio::spawn(gateway.serve_until(listener, stop.clone().cancelled_owned()));
    let _guard = stop.clone().drop_guard();
    let token = common::recovery_token_with(
        scope.actor.get(),
        json!({"jti":format!("erp31-{}", scope.actor.get())}),
    );
    let contracts: Vec<_> = ERP_API_CONTRACTS
        .iter()
        .filter(|c| c.migration == 31)
        .collect();
    assert_eq!(contracts.len(), 7);
    for &contract in contracts {
        let post = || {
            Request::post(format!("/erp/{}", contract.reducer))
                .header(header::HOST, "setjoin.test")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-request-id", contract.reducer)
                .header("x-tenant-id", scope.tenant_id.decimal())
                .header("x-company-id", scope.company_id.decimal())
        };
        let anonymous = common::send(addr, post().body(common::full(""))?).await;
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
        assert!(anonymous.headers().contains_key(header::WWW_AUTHENTICATE));
        assert!(events.try_recv().is_err());

        // A valid allocation must leave the series untouched. Malformed
        // bodies on the other routes must also stop before decoding.
        let payload = if contract == SequenceNextRequest::CONTRACT {
            serde_json::to_string(&SequenceNextRequest {
                tenant_id: scope.tenant_id.get(),
                company_id: scope.company_id.get(),
                series_key: "bill".into(),
            })?
        } else {
            "malformed".into()
        };
        let request = post()
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(common::full(payload))?;
        let reply = common::send(addr, request).await;
        assert_eq!(reply.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(reply.headers()["x-request-id"], contract.reducer);
        assert!(!reply.headers().contains_key("x-operation-id"));
        assert_eq!(
            reply.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );
        let body: Value = serde_json::from_slice(&common::body_bytes(reply).await)?;
        assert_eq!(
            body,
            json!({
                "type":"about:blank", "title":"Service Unavailable", "status":503,
                "detail":"service unavailable", "instance":""
            })
        );
        assert_eq!(
            events.try_recv()?,
            (contract, scope.actor.get(), vec![ROLE.to_owned()])
        );
    }
    stop.cancel();
    common::within(server).await?;
    assert!(events.try_recv().is_err());
    Ok(())
}

// Use the same constrained user transaction as the accounting executor.
// Each case ends with a rejected post so the entire ledger, audit and
// sequence allocation roll back together, including on unexpected success.
async fn ledger(
    tx: &mut UserTx<ReadWrite>,
    scope: CompanyTxScope,
    period: i64,
    close: bool,
) -> Result<(), StatementFailure> {
    let tenant = scope.tenant_id.get();
    let company = scope.company_id.get();
    let pair: &[Param<'_>] = &[(&tenant, Type::INT8), (&company, Type::INT8)];
    let roles = tx
        .query("SELECT public.erp_company_tx_enter($1,$2)", pair)
        .await?;
    assert_eq!(roles[0].get::<_, Vec<String>>(0), vec![ROLE.to_owned()]);
    let cash: i64 = tx
        .query(
            "SELECT public.erp_account_create($1,$2,'100','Cash','asset')",
            pair,
        )
        .await?[0]
        .get(0);
    let sales: i64 = tx
        .query(
            "SELECT public.erp_account_create($1,$2,'400','Sales','revenue')",
            pair,
        )
        .await?[0]
        .get(0);
    let journal: i64 = tx
        .query(
            "SELECT public.erp_journal_create($1,$2,'GL','General','general')",
            pair,
        )
        .await?[0]
        .get(0);
    let party: i64 = tx
        .query(
            "SELECT public.erp_party_create($1,$2,'P','Alpha',NULL,true,false,'USD')",
            pair,
        )
        .await?[0]
        .get(0);
    for number in ["000001", "000002"] {
        let rows = tx
            .query("SELECT public.erp_sequence_next($1,$2,'bill')", pair)
            .await?;
        assert_eq!(rows[0].get::<_, String>(0), number);
    }
    let credit = if close { AMOUNT } else { AMOUNT - 1 };
    let lines = json!([
        {"account_id":cash, "party_id":party, "debit_minor":AMOUNT},
        {"account_id":sales, "credit_minor":credit}
    ])
    .to_string();
    let post = "SELECT public.erp_journal_entry_post(
        $1,$2,$3,$4,DATE '2026-01-31','USD',$5::text::jsonb)";
    let args: &[Param<'_>] = &[
        (&tenant, Type::INT8),
        (&company, Type::INT8),
        (&journal, Type::INT8),
        (&period, Type::INT8),
        (&lines, Type::TEXT),
    ];
    if close {
        let original: i64 = tx.query(post, args).await?[0].get(0);
        let reversed: i64 = tx
            .query(
                "SELECT public.erp_journal_entry_reverse($1,$2,$3,$4,DATE '2026-01-31')",
                &[
                    (&tenant, Type::INT8),
                    (&company, Type::INT8),
                    (&original, Type::INT8),
                    (&period, Type::INT8),
                ],
            )
            .await?[0]
            .get(0);
        assert_ne!(original, reversed);
        let entries = tx
            .query(
                "SELECT jsonb_build_array(
                        e.entry_id, e.entry_number, e.state, e.reversal_of_entry_id,
                        e.currency_code, l.account_id, l.party_id, l.debit_minor, l.credit_minor,
                        p.currency_code, p.is_customer, p.is_vendor)::text
                 FROM public.erp_journal_entries e
                 JOIN public.erp_journal_lines l USING (tenant_id,company_id,entry_id)
                 LEFT JOIN public.erp_parties p USING (tenant_id,company_id,party_id)
                 WHERE e.tenant_id=$1 AND e.company_id=$2 AND e.created_by=$3
                 ORDER BY e.entry_number, l.account_id",
                &[
                    (&tenant, Type::INT8),
                    (&company, Type::INT8),
                    (&scope.actor.get(), Type::INT8),
                ],
            )
            .await?;
        let actual: Vec<Value> = entries
            .iter()
            .map(|row| serde_json::from_str(row.get::<_, &str>(0)).unwrap())
            .collect();
        assert_eq!(
            Value::Array(actual),
            json!([
                [
                    original, "000001", "reversed", null, "USD", cash, party, AMOUNT, 0, "USD",
                    true, false
                ],
                [
                    original, "000001", "reversed", null, "USD", sales, null, 0, AMOUNT, null,
                    null, null
                ],
                [
                    reversed, "000002", "posted", original, "USD", cash, party, 0, AMOUNT, "USD",
                    true, false
                ],
                [
                    reversed, "000002", "posted", original, "USD", sales, null, AMOUNT, 0, null,
                    null, null
                ]
            ])
        );
        for state in ["closing", "closed"] {
            tx.query(
                "SELECT public.erp_fiscal_period_transition($1,$2,$3,$4,NULL)",
                &[
                    (&tenant, Type::INT8),
                    (&company, Type::INT8),
                    (&period, Type::INT8),
                    (&state, Type::TEXT),
                ],
            )
            .await?;
        }
    }
    tx.query(post, args).await?;
    panic!("invalid post succeeded");
}

async fn check_reducers(db: &Db, scope: CompanyTxScope, period: i64) -> Result<(), BoxError> {
    let factory = TxFactory::without_listener(common::patient_exec(db.app_dsn(), 2)?, None);
    let actor = scope.actor;
    let user = factory.mint_capability_user(actor, "", "").await?;
    assert_eq!(user.domain_id(), Some(scope.tenant_id.get()));
    for (close, message) in [
        (false, "Unbalanced journal entry"),
        (true, "Posting requires an open period"),
    ] {
        let envelope = CommandEnvelope {
            authority: AuthorityKey {
                actor,
                scope: ResourceScope::User(actor),
                generation: user.generation(),
            },
            binding: setjoin_pg::accepted_contract(),
            operation: OperationId(setjoin_http_wire::response::random_operation().unwrap()),
            payload_digest: Digest([31; 32]),
            command: close,
        };
        let outcome = factory
            .run_user_write(
                &user,
                &envelope,
                Instant::now() + Duration::from_secs(30),
                async |tx| ledger(tx, scope, period, close).await,
            )
            .await;
        let CommandOutcome::RolledBack(Rejection::Statement(error)) = outcome else {
            panic!("expected a statement rollback, got {outcome:?}");
        };
        assert_eq!(error.sqlstate.as_deref(), Some("BZ040"));
        assert_eq!(error.message, message);
    }
    Ok(())
}

async fn seed(owner: &mut Client, account: &Account) -> Result<(CompanyTxScope, i64), BoxError> {
    let tx = owner.transaction().await?;
    let tenant = account.domain;
    tx.execute(
        "INSERT INTO public.erp_tenant_settings(tenant_id,erp_enabled) VALUES ($1,true)",
        &[&tenant],
    )
    .await?;
    let company: i64 = tx
        .query_one(
            "INSERT INTO public.erp_companies(tenant_id,code,name,currency_code)
             VALUES ($1,'GL','Ledger','CNY') RETURNING company_id",
            &[&tenant],
        )
        .await?
        .get(0);
    tx.execute(
        "INSERT INTO public.erp_company_memberships(tenant_id,company_id,user_id,role_key,granted_by)
         VALUES ($1,$2,$3,$4,$3)",
        &[&tenant, &company, &account.user, &ROLE],
    )
    .await?;
    let period = tx
        .query_one(
            "INSERT INTO public.erp_fiscal_periods(tenant_id,company_id,code,start_date,end_date)
             VALUES ($1,$2,'JAN','2026-01-01','2026-01-31') RETURNING period_id",
            &[&tenant, &company],
        )
        .await?
        .get(0);
    tx.commit().await?;
    Ok((
        CompanyTxScope::new(tenant, company, account.user).unwrap(),
        period,
    ))
}

async fn cleanup(owner: &mut Client, account: &Account) -> Result<(), BoxError> {
    let tx = owner.transaction().await?;
    tx.execute(
        "DELETE FROM public.erp_company_memberships WHERE tenant_id=$1 AND user_id=$2",
        &[&account.domain, &account.user],
    )
    .await?;
    for sql in [
        "DELETE FROM public.erp_fiscal_periods WHERE tenant_id=$1",
        "DELETE FROM public.erp_companies WHERE tenant_id=$1",
        "DELETE FROM public.erp_tenant_settings WHERE tenant_id=$1",
    ] {
        tx.execute(sql, &[&account.domain]).await?;
    }
    tx.commit().await?;
    fixture::remove(owner, account).await
}

#[tokio::test]
async fn v031_gateway_admission_and_accounting_rollback() -> Result<(), BoxError> {
    let name = "v031_gateway_admission_and_accounting_rollback";
    let case = match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::{name}"),
        None => name.to_owned(),
    };
    if in_fixture_child(&case) {
        let scope = CompanyTxScope::new(
            std::env::var("ERP_TEST_TENANT")?.parse()?,
            std::env::var("ERP_TEST_COMPANY")?.parse()?,
            std::env::var("ERP_TEST_USER")?.parse()?,
        )
        .unwrap();
        return check_gateway(scope).await;
    }
    let Some(db) = Db::for_case(&case) else {
        return Ok(());
    };
    let mut owner = db.connect().await?;
    let account = fixture::account(&owner, "erp31").await?;
    let result = AssertUnwindSafe(async {
        let (scope, period) = seed(&mut owner, &account).await?;
        check_reducers(&db, scope, period).await?;
        // The runtime builder reads process-wide settings. Keep the harness
        // lock and the owner connection in the parent throughout.
        run_fixture_child(&case, |cmd| {
            cmd.env("DB_DSN", db.app_dsn())
                .env(
                    "DB_WORKER_DSN",
                    db.worker.as_deref().expect("worker fixture"),
                )
                .env("DB_DIRECT_DSN", &db.direct)
                .env(
                    "SETJOIN_PG_DEADLINE_MS",
                    std::env::var("SETJOIN_PG_DEADLINE_MS").unwrap(),
                )
                .env(
                    "SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS",
                    std::env::var("SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS").unwrap(),
                )
                .env("ERP_TEST_TENANT", scope.tenant_id.decimal())
                .env("ERP_TEST_COMPANY", scope.company_id.decimal())
                .env("ERP_TEST_USER", scope.actor.decimal());
        });
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    cleanup(&mut owner, &account).await?;
    match result {
        Ok(outcome) => outcome,
        Err(panic) => resume_unwind(panic),
    }
}
