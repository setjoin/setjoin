//! Live V033 proofs on a disposable PostgreSQL database with the application
//! role on a pool of one. Only fixture management and trigger probes use owner.

use futures_util::FutureExt;
use setjoin_contracts::{
    command::CommandEnvelope,
    ids::{ActorId, Digest, Generation, OperationId},
};
use setjoin_pg::{
    accepted_contract,
    erp_v033_ops_cn::{self, OpsCnTx},
    mint, AppPool, CommandOutcome, Param, Rejection, Row, StatementFailure, Type, VerifiedUser,
};
use std::{
    io::Write,
    panic::AssertUnwindSafe,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use tokio_postgres::{Client, NoTls, Transaction};

#[path = "erp_1934_bank_allocation.rs"]
mod bank_allocation;

fn skip_or_fail(test: &str, reason: &str) {
    if std::env::var("REQUIRE_DB").as_deref() == Ok("1") {
        panic!("REQUIRE_DB=1 but {test} cannot run: {reason}");
    }
    let _ = writeln!(
        std::io::stderr().lock(),
        "SETJOIN-PG-DB-SKIP (reason={reason}) test={test}"
    );
}

struct Fixture {
    owner: Client,
    pool: AppPool,
    tenant: i64,
    a: i64,
    b: i64,
    admin: VerifiedUser,
    approver: VerifiedUser,
}

async fn user(tx: &Transaction<'_>, tenant: i64, label: &str) -> VerifiedUser {
    let name = format!("erp33-{tenant}-{label}");
    let id = tx
        .query_one(
            "INSERT INTO public.users (domain_id, username, email, display_name)
             SELECT id, $2, $2 || '@' || name, $2 FROM public.domains WHERE id = $1
             RETURNING id",
            &[&tenant, &name],
        )
        .await
        .unwrap()
        .get(0);
    mint::user(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(id).unwrap(),
        Generation(1),
    )
}

async fn company(tx: &Transaction<'_>, tenant: i64, code: &str) -> i64 {
    tx.query_one(
        "INSERT INTO public.erp_companies (tenant_id, code, name, currency_code)
         VALUES ($1, $2, $2, 'CNY') RETURNING company_id",
        &[&tenant, &code],
    )
    .await
    .unwrap()
    .get(0)
}

async fn with_fixture(test: &str, body: impl AsyncFnOnce(&Fixture)) {
    let dsn = |key: &str| std::env::var(key).ok().filter(|v| !v.is_empty());
    let Some(owner_dsn) = dsn("TEST_DB_DSN").or_else(|| dsn("DB_DSN")) else {
        return skip_or_fail(test, "no-dsn");
    };
    let Some(app_dsn) = dsn("DB_APP_DSN") else {
        return skip_or_fail(test, "no-app-dsn");
    };
    let Ok((mut owner, connection)) = tokio_postgres::connect(&owner_dsn, NoTls).await else {
        return skip_or_fail(test, "owner-connect-failed");
    };
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let pool = AppPool::from_dsn(&app_dsn, 1).expect("app pool");
    let role = pool
        .run_public_read_pipelined(
            "SELECT current_user = 'setjoin_app' AND NOT rolsuper AND NOT rolbypassrls,
                    (SELECT relrowsecurity AND relforcerowsecurity FROM pg_catalog.pg_class
                     WHERE oid = 'public.erp_expense_claims'::regclass)
             FROM pg_catalog.pg_roles WHERE rolname = current_user",
            &[],
        )
        .await
        .unwrap();
    assert!(
        role[0].get::<_, bool>(0),
        "expected constrained setjoin_app"
    );
    assert!(role[0].get::<_, bool>(1), "claims must force RLS");

    // A fresh domain keeps tenant opt-in and cleanup private to this test.
    let tx = owner.transaction().await.unwrap();
    let tenant: i64 = tx
        .query_one(
            "INSERT INTO public.domains (name)
             VALUES ('erp33-' || gen_random_uuid()::text || '.test') RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    tx.execute(
        "INSERT INTO public.erp_tenant_settings (tenant_id, erp_enabled) VALUES ($1, true)",
        &[&tenant],
    )
    .await
    .unwrap();
    let admin = user(&tx, tenant, "admin").await;
    let approver = user(&tx, tenant, "approver").await;
    let a = company(&tx, tenant, "A").await;
    let b = company(&tx, tenant, "B").await;
    tx.execute(
        "INSERT INTO public.erp_company_memberships
           (tenant_id, company_id, user_id, role_key, granted_by)
         VALUES ($1, $2, $4, 'company_admin', $5), ($1, $3, $4, 'company_admin', $5),
                ($1, $2, $5, 'approver', $4)",
        &[
            &tenant,
            &a,
            &b,
            &admin.actor().get(),
            &approver.actor().get(),
        ],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let fx = Fixture {
        owner,
        pool,
        tenant,
        a,
        b,
        admin,
        approver,
    };
    let result = AssertUnwindSafe(body(&fx)).catch_unwind().await;
    fx.cleanup().await;
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

impl Fixture {
    async fn write<T>(
        &self,
        user: &VerifiedUser,
        company: i64,
        body: impl AsyncFnOnce(OpsCnTx<'_>) -> Result<T, StatementFailure>,
    ) -> CommandOutcome<T, StatementFailure> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let mut op = [0x33; 16];
        op[8..].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        let envelope = CommandEnvelope {
            operation: OperationId(op),
            authority: user.authority(),
            binding: accepted_contract(),
            payload_digest: Digest([0x33; 32]),
            command: (),
        };
        erp_v033_ops_cn::run(
            &self.pool,
            &envelope,
            user,
            Instant::now() + Duration::from_secs(10),
            self.tenant,
            company,
            body,
        )
        .await
    }

    async fn read(&self, company: i64, sql: &'static str, args: &[Param<'_>]) -> Vec<Row> {
        let mut tx = self.pool.begin_user_read(&self.admin).await.unwrap();
        tx.query(
            "SELECT public.erp_company_tx_enter($1, $2)",
            &[(&self.tenant, Type::INT8), (&company, Type::INT8)],
        )
        .await
        .unwrap();
        let rows = tx.query(sql, args).await.unwrap();
        tx.finish().await.unwrap();
        rows
    }

    async fn cleanup(mut self) {
        let tx = self.owner.transaction().await.unwrap();
        // As in the RLS matrix, bypass only the append-only fixture trigger
        // during teardown. Keep the audit chain intact and FK checks enabled
        // for all parent deletes.
        if tx.query_opt(
            "SELECT 1 FROM public.erp_cn_seal_logs WHERE tenant_id=$1 AND company_id=$2 LIMIT 1",
            &[&self.tenant, &self.a],
        ).await.unwrap().is_some() {
            tx.batch_execute("SET LOCAL session_replication_role = replica")
                .await
                .unwrap();
            tx.execute(
                "DELETE FROM public.erp_cn_seal_logs
                 WHERE tenant_id=$1 AND company_id=$2 AND requested_by=$3 AND approved_by=$4",
                &[
                    &self.tenant,
                    &self.a,
                    &self.admin.actor().get(),
                    &self.approver.actor().get(),
                ],
            )
            .await
            .unwrap();
            tx.batch_execute("SET LOCAL session_replication_role = origin")
                .await
                .unwrap();
        }
        for sql in [
            "DELETE FROM public.notify_intents WHERE channel IN
               (SELECT 'erp:' || tenant_id || ':' || company_id FROM public.erp_companies WHERE tenant_id=$1)",
            "DELETE FROM public.erp_bom_edges WHERE tenant_id=$1",
            "DELETE FROM public.erp_products WHERE tenant_id=$1",
            "DELETE FROM public.erp_expense_claims WHERE tenant_id=$1",
            "DELETE FROM public.erp_timesheets WHERE tenant_id=$1",
            "DELETE FROM public.erp_jurisdiction_packs WHERE tenant_id=$1",
            "DELETE FROM public.erp_bank_statements WHERE tenant_id=$1",
            "DELETE FROM public.erp_cn_einvoices WHERE tenant_id=$1",
            "DELETE FROM public.erp_subscriptions WHERE tenant_id=$1",
            "DELETE FROM public.erp_invoices WHERE tenant_id=$1",
            "DELETE FROM public.erp_parties WHERE tenant_id=$1",
            "DELETE FROM public.erp_company_memberships WHERE tenant_id=$1",
            "DELETE FROM public.erp_companies WHERE tenant_id=$1",
            "DELETE FROM public.erp_tenant_settings WHERE tenant_id=$1",
            "DELETE FROM public.users WHERE domain_id=$1",
            "DELETE FROM public.domains WHERE id=$1",
        ] {
            tx.execute(sql, &[&self.tenant]).await.unwrap();
        }
        tx.commit().await.unwrap();
    }
}

fn committed<T>(outcome: CommandOutcome<T, StatementFailure>) -> T {
    match outcome {
        CommandOutcome::Committed(value) => value,
        CommandOutcome::RolledBack(reason) => panic!("{}", reason.log_summary()),
        CommandOutcome::Unknown { .. } => panic!("unknown commit outcome"),
    }
}

fn rejected<T>(outcome: CommandOutcome<T, StatementFailure>, state: &str, message: &str) {
    let CommandOutcome::RolledBack(Rejection::Statement(error)) = outcome else {
        panic!("expected a statement rollback with SQLSTATE {state}");
    };
    assert_eq!(error.sqlstate.as_deref(), Some(state));
    assert_eq!(error.message, message);
}

#[tokio::test]
async fn bom_rejects_transitive_cycle() {
    with_fixture("bom_rejects_transitive_cycle", async |fx| {
        let mut products = [0_i64; 3];
        for (id, sku) in products.iter_mut().zip(["assembly", "module", "chip"]) {
            *id = fx
                .owner
                .query_one(
                    "INSERT INTO public.erp_products
                   (tenant_id, company_id, sku, name, uom, cost_method, unit_cost_minor)
                 VALUES ($1, $2, $3, $3, 'ea', 'standard', 100) RETURNING product_id",
                    &[&fx.tenant, &fx.a, &sku],
                )
                .await
                .unwrap()
                .get(0);
        }
        let [assembly, module, chip] = products;
        committed(
            fx.write(&fx.admin, fx.a, async |mut tx| {
                tx.erp_bom_edge_add(assembly, module, 1000).await?;
                tx.erp_bom_edge_add(module, chip, 2000).await
            })
            .await,
        );
        rejected(
            fx.write(&fx.admin, fx.a, async |mut tx| {
                tx.erp_bom_edge_add(chip, assembly, 1000).await
            })
            .await,
            "BZ040",
            "BOM cycle",
        );
        let rows = fx
            .read(
                fx.a,
                "SELECT parent_product_id, component_product_id, qty_milli
             FROM public.erp_bom_edges WHERE tenant_id=$1 AND company_id=$2
             ORDER BY parent_product_id",
                &[(&fx.tenant, Type::INT8), (&fx.a, Type::INT8)],
            )
            .await;
        let edges: Vec<(i64, i64, i64)> = rows
            .iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect();
        assert_eq!(edges, [(assembly, module, 1000), (module, chip, 2000)]);
    })
    .await;
}

async fn submit(fx: &Fixture) -> i64 {
    committed(
        fx.write(&fx.approver, fx.a, async |mut tx| {
            tx.erp_expense_claim_submit(1250, "CNY", &"a".repeat(64))
                .await
        })
        .await,
    )
}

const CLAIM: &str = "SELECT employee_user_id, state, approved_by FROM public.erp_expense_claims
     WHERE tenant_id=$1 AND claim_id=$2";

#[tokio::test]
async fn expense_requires_independent_approval() {
    with_fixture("expense_requires_independent_approval", async |fx| {
        let claim = submit(fx).await;
        rejected(
            fx.write(&fx.approver, fx.a, async |mut tx| {
                tx.erp_expense_claim_approve(claim).await
            })
            .await,
            "42501",
            "ERP access denied",
        );
        let args: &[Param<'_>] = &[(&fx.tenant, Type::INT8), (&claim, Type::INT8)];
        let rows = fx.read(fx.a, CLAIM, args).await;
        assert_eq!(rows[0].get::<_, i64>(0), fx.approver.actor().get());
        assert_eq!(rows[0].get::<_, String>(1), "submitted");
        assert_eq!(rows[0].get::<_, Option<i64>>(2), None);
        committed(
            fx.write(&fx.admin, fx.a, async |mut tx| {
                tx.erp_expense_claim_approve(claim).await
            })
            .await,
        );
        let rows = fx.read(fx.a, CLAIM, args).await;
        assert_eq!(rows[0].get::<_, String>(1), "approved");
        assert_eq!(rows[0].get::<_, i64>(2), fx.admin.actor().get());
    })
    .await;
}

#[tokio::test]
async fn dual_member_cannot_read_or_approve_a_cross_company_claim() {
    with_fixture("dual_member_company_isolation", async |fx| {
        let claim = submit(fx).await;
        // Deliberately omit company from the probe predicate so only RLS can
        // hide this same-tenant claim from the same actor in company B.
        let args: &[Param<'_>] = &[(&fx.tenant, Type::INT8), (&claim, Type::INT8)];
        assert_eq!(fx.read(fx.a, CLAIM, args).await.len(), 1);
        assert!(fx.read(fx.b, CLAIM, args).await.is_empty());
        rejected(
            fx.write(&fx.admin, fx.b, async |mut tx| {
                tx.erp_expense_claim_approve(claim).await
            })
            .await,
            "42501",
            "ERP access denied",
        );
        let rows = fx.read(fx.a, CLAIM, args).await;
        assert_eq!(rows[0].get::<_, String>(1), "submitted");
        assert_eq!(rows[0].get::<_, Option<i64>>(2), None);
        // The approver holds a membership in A only.
        rejected(
            fx.write(&fx.approver, fx.b, async |mut tx| {
                tx.erp_expense_claim_submit(1250, "CNY", &"b".repeat(64))
                    .await
            })
            .await,
            "42501",
            "ERP access denied",
        );
    })
    .await;
}

#[tokio::test]
async fn cn_seal_log_is_append_only() {
    with_fixture("cn_seal_log_is_append_only", async |fx| {
        let requester = fx.admin.actor().get();
        let digest = "c".repeat(64);
        let seal = committed(
            fx.write(&fx.approver, fx.a, async |mut tx| {
                tx.erp_cn_seal_record("contract", &digest, requester).await
            })
            .await,
        );

        // The app has no DML privileges. Use the fixture connection to reach
        // the trigger and distinguish its rejection from an ACL failure.
        for sql in [
            "UPDATE public.erp_cn_seal_logs SET seal_kind='finance'
             WHERE tenant_id=$1 AND company_id=$2 AND seal_log_id=$3",
            "DELETE FROM public.erp_cn_seal_logs
             WHERE tenant_id=$1 AND company_id=$2 AND seal_log_id=$3",
        ] {
            let error = fx
                .owner
                .execute(sql, &[&fx.tenant, &fx.a, &seal])
                .await
                .unwrap_err();
            let db = error.as_db_error().expect("trigger error");
            assert_eq!(db.code().code(), "42501");
            assert_eq!(db.message(), "ERP access denied");
        }
        let rows = fx
            .read(
                fx.a,
                "SELECT seal_kind, contract_digest_sha256, requested_by, approved_by
             FROM public.erp_cn_seal_logs WHERE tenant_id=$1 AND company_id=$2 AND seal_log_id=$3",
                &[
                    (&fx.tenant, Type::INT8),
                    (&fx.a, Type::INT8),
                    (&seal, Type::INT8),
                ],
            )
            .await;
        assert_eq!(rows[0].get::<_, String>(0), "contract");
        assert_eq!(rows[0].get::<_, String>(1), digest);
        assert_eq!(rows[0].get::<_, i64>(2), requester);
        assert_eq!(rows[0].get::<_, i64>(3), fx.approver.actor().get());
    })
    .await;
}

async fn seed_invoice_and_subscription(fx: &Fixture) -> (i64, i64) {
    let party: i64 = fx
        .owner
        .query_one(
            "INSERT INTO public.erp_parties
               (tenant_id, company_id, code, legal_name, is_customer, is_vendor, currency_code)
             VALUES ($1, $2, 'P', 'Customer', true, false, 'CNY') RETURNING party_id",
            &[&fx.tenant, &fx.a],
        )
        .await
        .unwrap()
        .get(0);
    let invoice: i64 = fx
        .owner
        .query_one(
            "INSERT INTO public.erp_invoices
               (tenant_id, company_id, invoice_number, invoice_kind, party_id,
                currency_code, total_minor, state)
             VALUES ($1, $2, 'I', 'customer_invoice', $3, 'CNY', 1200, 'posted')
             RETURNING invoice_id",
            &[&fx.tenant, &fx.a, &party],
        )
        .await
        .unwrap()
        .get(0);
    let sub: i64 = fx
        .owner
        .query_one(
            "INSERT INTO public.erp_subscriptions
               (tenant_id, company_id, party_id, plan_code, amount_minor,
                currency_code, cadence, next_bill_date)
             VALUES ($1, $2, $3, 'S', 1200, 'CNY', 'monthly', '2026-03-01') RETURNING sub_id",
            &[&fx.tenant, &fx.a, &party],
        )
        .await
        .unwrap()
        .get(0);
    (invoice, sub)
}

#[tokio::test]
async fn non_iso_work_and_bank_dates_abort_company_writes() {
    with_fixture("non_iso_work_and_bank_dates", async |fx| {
        let employee = fx.approver.actor().get();
        let work = fx
            .write(&fx.admin, fx.a, async |mut tx| {
                tx.erp_timesheet_log(employee, "today", 75, true, None)
                    .await
            })
            .await;
        let bank = fx
            .write(&fx.admin, fx.a, async |mut tx| {
                let id = tx
                    .erp_timesheet_log(employee, "2026-02-01", 75, true, None)
                    .await?;
                let _ = tx
                    .erp_bank_statement_import("REF", "2026-2-02", 1200, "CNY", "csv", None)
                    .await;
                Ok(id)
            })
            .await;
        for outcome in [work, bank] {
            assert!(matches!(
                outcome,
                CommandOutcome::RolledBack(Rejection::Statement(error))
                    if error.sqlstate.is_none() && error.message.contains("YYYY-MM-DD")
            ));
        }
        let rows = fx
            .read(
                fx.a,
                "SELECT 1 FROM public.erp_timesheets WHERE tenant_id=$1 AND company_id=$2",
                &[(&fx.tenant, Type::INT8), (&fx.a, Type::INT8)],
            )
            .await;
        assert!(rows.is_empty());
    })
    .await;
}

#[tokio::test]
async fn company_operations_persist_and_bank_retry_returns_original_id() {
    with_fixture("company_operations_and_bank_retry", async |fx| {
        let (invoice, sub) = seed_invoice_and_subscription(fx).await;
        let employee = fx.approver.actor().get();
        let (time, einvoice, statement) = committed(
            fx.write(&fx.admin, fx.a, async |mut tx| {
                tx.erp_jurisdiction_pack_activate("CN", "1").await?;
                tx.erp_subscription_transition(sub, "paused").await?;
                let time = tx
                    .erp_timesheet_log(employee, "2026-02-01", 75, true, None)
                    .await?;
                let einvoice = tx
                    .erp_cn_einvoice_issue(invoice, "CN", "001", 600, false)
                    .await?;
                let statement = tx
                    .erp_bank_statement_import(
                        "REF",
                        "2026-02-02",
                        1200,
                        "CNY",
                        "csv",
                        Some(invoice),
                    )
                    .await?;
                Ok((time, einvoice, statement))
            })
            .await,
        );
        let retry = committed(
            fx.write(&fx.admin, fx.a, async |mut tx| {
                tx.erp_bank_statement_import("REF", "2026-02-02", 1200, "CNY", "csv", Some(invoice))
                    .await
            })
            .await,
        );
        assert_eq!(retry, statement);
        let sql = "SELECT 1 FROM public.erp_timesheets t
             JOIN public.erp_jurisdiction_packs p USING (tenant_id, company_id)
             JOIN public.erp_subscriptions s USING (tenant_id, company_id)
             JOIN public.erp_cn_einvoices e USING (tenant_id, company_id)
             JOIN public.erp_bank_statements b USING (tenant_id, company_id)
             WHERE t.tenant_id=$1 AND t.company_id=$2 AND t.timesheet_id=$3
               AND t.employee_user_id=$4 AND t.work_date=DATE '2026-02-01'
               AND t.minutes=75 AND t.billable AND t.note_ref_id IS NULL
               AND p.pack_code='CN' AND p.pack_version='1' AND p.is_active
               AND s.sub_id=$5 AND s.state='paused'
               AND e.einvoice_id=$6 AND e.invoice_id=$7
               AND e.vat_rate_bp=600 AND NOT e.is_red_letter
               AND e.fapiao_code='CN' AND e.fapiao_number='001' AND e.total_minor=1200
               AND b.statement_id=$8 AND b.reconciled_invoice_id=$7
               AND b.statement_date=DATE '2026-02-02'";
        let rows = fx
            .read(
                fx.a,
                sql,
                &[
                    (&fx.tenant, Type::INT8),
                    (&fx.a, Type::INT8),
                    (&time, Type::INT8),
                    (&employee, Type::INT8),
                    (&sub, Type::INT8),
                    (&einvoice, Type::INT8),
                    (&invoice, Type::INT8),
                    (&statement, Type::INT8),
                ],
            )
            .await;
        assert_eq!(rows.len(), 1);
    })
    .await;
}
