//! Live V032 tests on a disposable PG17 catalog. The fixture connection seeds
//! and removes its own tenant and probes the trigger independently of app ACLs.
//! All trade commands and company reads use a single-connection app pool.

use futures_util::FutureExt;
use setjoin_contracts::{
    command::CommandEnvelope,
    ids::{ActorId, Digest, Generation, OperationId},
};
use setjoin_db::erp_company_tx::{CompanyTx, ENTER_SQL};
use setjoin_pg::{
    accepted_contract,
    erp_v032_trade::{StockMove, TradeCommand},
    mint, AppPool, CommandOutcome, Rejection, Row, StatementFailure, Type, VerifiedUser,
};
use std::{
    io::Write,
    panic::AssertUnwindSafe,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use tokio_postgres::{Client, NoTls};

fn skip_or_fail(test: &str, reason: &str) {
    if std::env::var("REQUIRE_DB").as_deref() == Ok("1") {
        panic!("REQUIRE_DB=1 but {test} cannot run: {reason}");
    }
    let _ = writeln!(
        std::io::stderr().lock(),
        "SETJOIN-PG-DB-SKIP (reason={reason}) test={test}"
    );
}

fn dsn(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

struct Fixture {
    owner: Client,
    pool: AppPool,
    tenant: i64,
    a: i64,
    b: i64,
    creator: VerifiedUser,
    reviewer: VerifiedUser,
    party: i64,
}

async fn with_fixture(test: &str, check: impl AsyncFnOnce(&Fixture)) {
    let Some(owner_dsn) = dsn("TEST_DB_DSN").or_else(|| dsn("DB_DSN")) else {
        return skip_or_fail(test, "no-dsn");
    };
    let Ok((mut owner, connection)) = tokio_postgres::connect(&owner_dsn, NoTls).await else {
        return skip_or_fail(test, "owner-connect");
    };
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let app_dsn = dsn("DB_APP_DSN").unwrap_or_else(|| {
        setjoin_pg::rls_preflight::rewrite_dsn_credentials(&owner_dsn, "setjoin_app", "")
            .expect("derive app DSN")
    });
    let pool = AppPool::from_dsn(&app_dsn, 1).expect("app pool");
    let tx = owner.transaction().await.unwrap();
    let tenant: i64 = tx
        .query_one(
            "INSERT INTO public.domains (name)
             VALUES ('trade-' || gen_random_uuid()::text || '.test') RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let mut users = Vec::new();
    for label in ["creator", "reviewer"] {
        let name = format!("trade-{tenant}-{label}");
        let user: i64 = tx
            .query_one(
                "INSERT INTO public.users (username, domain_id, email, display_name)
                 SELECT $1::text, id, $1 || '@' || name, $1
                 FROM public.domains WHERE id = $2 RETURNING id",
                &[&name, &tenant],
            )
            .await
            .unwrap()
            .get(0);
        users.push(mint::user(
            setjoin_pg_mint::AUTHORITY,
            ActorId::new(user).unwrap(),
            Generation(1),
        ));
    }
    let [creator, reviewer]: [VerifiedUser; 2] = users.try_into().unwrap();
    let Ok(role) = pool
        .run_user_read_pipelined(
            &creator,
            "SELECT current_user = 'setjoin_app' AND session_user = current_user
                AND NOT rolsuper AND NOT rolbypassrls FROM pg_roles WHERE rolname = current_user",
            &[],
        )
        .await
    else {
        return skip_or_fail(test, "app-connect");
    };
    assert!(
        role[0].get::<_, bool>(0),
        "expected constrained setjoin_app"
    );
    tx.execute(
        "INSERT INTO public.erp_tenant_settings (tenant_id, erp_enabled) VALUES ($1, true)",
        &[&tenant],
    )
    .await
    .unwrap();
    let companies = tx
        .query(
            "INSERT INTO public.erp_companies (tenant_id, code, name, currency_code)
             VALUES ($1, 'A', 'Alpha', 'CNY'), ($1, 'B', 'Beta', 'CNY') RETURNING company_id",
            &[&tenant],
        )
        .await
        .unwrap();
    let a: i64 = companies[0].get(0);
    let b: i64 = companies[1].get(0);
    tx.execute(
        "INSERT INTO public.erp_company_memberships
             (tenant_id, company_id, user_id, role_key, granted_by)
         VALUES ($1, $2, $4, 'company_admin', $5), ($1, $2, $5, 'approver', $4),
                ($1, $3, $5, 'company_admin', $4)",
        &[
            &tenant,
            &a,
            &b,
            &creator.actor().get(),
            &reviewer.actor().get(),
        ],
    )
    .await
    .unwrap();
    let party = tx
        .query_one(
            "INSERT INTO public.erp_parties
                 (tenant_id, company_id, code, legal_name, is_customer, is_vendor, currency_code)
             VALUES ($1, $2, 'P', 'Trading partner', true, true, 'CNY') RETURNING party_id",
            &[&tenant, &a],
        )
        .await
        .unwrap()
        .get(0);
    tx.commit().await.unwrap();
    let mut fx = Fixture {
        owner,
        pool,
        tenant,
        a,
        b,
        creator,
        reviewer,
        party,
    };
    let result = AssertUnwindSafe(check(&fx)).catch_unwind().await;
    fx.cleanup().await;
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
}

impl Fixture {
    async fn cleanup(&mut self) {
        let tx = self.owner.transaction().await.unwrap();
        let companies = vec![self.a, self.b];
        let users = vec![self.creator.actor().get(), self.reviewer.actor().get()];
        let channels = companies
            .iter()
            .map(|c| format!("erp:{}:{c}", self.tenant))
            .collect::<Vec<_>>();
        tx.batch_execute("SET LOCAL session_replication_role = replica")
            .await
            .unwrap();
        tx.execute(
            "DELETE FROM public.erp_stock_moves
             WHERE tenant_id = $1 AND company_id = ANY($2) AND created_by = ANY($3)",
            &[&self.tenant, &companies, &users],
        )
        .await
        .unwrap();
        tx.batch_execute("SET LOCAL session_replication_role = origin")
            .await
            .unwrap();
        tx.execute(
            "DELETE FROM public.notify_intents WHERE channel = ANY($1)",
            &[&channels],
        )
        .await
        .unwrap();
        for sql in [
            "DELETE FROM public.erp_invoices WHERE tenant_id = $1 AND company_id = ANY($2)",
            "DELETE FROM public.erp_purchase_orders WHERE tenant_id = $1 AND company_id = ANY($2)",
            "DELETE FROM public.erp_sales_orders WHERE tenant_id = $1 AND company_id = ANY($2)",
            "DELETE FROM public.erp_lots WHERE tenant_id = $1 AND company_id = ANY($2)",
            "DELETE FROM public.erp_products WHERE tenant_id = $1 AND company_id = ANY($2)",
            "DELETE FROM public.erp_warehouses WHERE tenant_id = $1 AND company_id = ANY($2)",
            "DELETE FROM public.erp_parties WHERE tenant_id = $1 AND company_id = ANY($2)",
            "DELETE FROM public.erp_company_memberships WHERE tenant_id = $1 AND company_id = ANY($2)",
            "DELETE FROM public.erp_companies WHERE tenant_id = $1 AND company_id = ANY($2)",
        ] {
            tx.execute(sql, &[&self.tenant, &companies]).await.unwrap();
        }
        tx.execute(
            "DELETE FROM public.erp_tenant_settings WHERE tenant_id = $1",
            &[&self.tenant],
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.users WHERE domain_id = $1 AND id = ANY($2)",
            &[&self.tenant, &users],
        )
        .await
        .unwrap();
        tx.execute("DELETE FROM public.domains WHERE id = $1", &[&self.tenant])
            .await
            .unwrap();
        // Take the audit lock after the user deletion fence. As in rls_full_matrix,
        // only trim our own uninterrupted audit tail.
        tx.batch_execute(
            "SET LOCAL session_replication_role = replica;
             SELECT pg_advisory_xact_lock('public.admin_audit_log'::regclass::int, 0)",
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.admin_audit_log WHERE user_id = ANY($1) AND action LIKE 'erp.%'
             AND id > COALESCE((SELECT max(id) FROM public.admin_audit_log
                 WHERE (user_id = ANY($1) AND action LIKE 'erp.%') IS NOT TRUE), 0)",
            &[&users],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    fn command<'a>(
        &'a self,
        principal: &'a VerifiedUser,
        company: i64,
        role: &'static str,
    ) -> TradeCommand<'a, ()> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let mut operation = [0; 16];
        operation[..8].copy_from_slice(&self.tenant.to_be_bytes());
        operation[8..].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        TradeCommand {
            pool: &self.pool,
            principal,
            company: CompanyTx::new(
                &self.tenant.to_string(),
                &company.to_string(),
                &principal.actor().decimal(),
                role,
            )
            .unwrap(),
            envelope: CommandEnvelope {
                operation: OperationId(operation),
                authority: principal.authority(),
                binding: accepted_contract(),
                payload_digest: Digest([32; 32]),
                command: (),
            },
            deadline: Instant::now() + Duration::from_secs(10),
        }
    }

    fn trade(&self) -> TradeCommand<'_, ()> {
        self.command(&self.creator, self.a, "company_admin")
    }

    async fn approve(&self, po: i64) {
        committed(
            self.command(&self.reviewer, self.a, "approver")
                .erp_purchase_order_approve(po)
                .await,
        );
    }

    async fn read(&self, company: i64, sql: &'static str, key: i64) -> Vec<Row> {
        // The same actor belongs to both companies. RLS must honor the active one.
        let mut tx = self.pool.begin_user_read(&self.reviewer).await.unwrap();
        tx.query(
            ENTER_SQL,
            &[(&self.tenant, Type::INT8), (&company, Type::INT8)],
        )
        .await
        .unwrap();
        let rows = tx
            .query(sql, &[(&self.tenant, Type::INT8), (&key, Type::INT8)])
            .await
            .unwrap();
        tx.finish().await.unwrap();
        rows
    }

    async fn purchase_state(&self, po: i64, state: &str, approved_by: Option<i64>) {
        let rows = self
            .read(
                self.a,
                "SELECT state, created_by, approved_by FROM public.erp_purchase_orders
                 WHERE tenant_id = $1 AND po_id = $2",
                po,
            )
            .await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get::<_, &str>(0), state);
        assert_eq!(rows[0].get::<_, i64>(1), self.creator.actor().get());
        assert_eq!(rows[0].get::<_, Option<i64>>(2), approved_by);
    }

    async fn stock(&self) -> StockMove<'static> {
        let warehouse_id = committed(self.trade().erp_warehouse_create("WH", "Main").await);
        let product_id = committed(
            self.trade()
                .erp_product_create("SKU", "Item", "ea", "fifo", 100, true)
                .await,
        );
        let lot = committed(self.trade().erp_lot_create(product_id, "L", None).await);
        StockMove {
            product_id,
            warehouse_id,
            lot_id: Some(lot),
            move_kind: "receipt",
            qty_milli: 1000,
            unit_cost_minor: 100,
            reference_key: "R1",
            po_id: None,
            order_id: None,
        }
    }
}

fn committed<T>(outcome: CommandOutcome<T, StatementFailure>) -> T {
    match outcome {
        CommandOutcome::Committed(value) => value,
        CommandOutcome::RolledBack(reason) => {
            panic!("unexpected rollback: {}", reason.log_summary())
        }
        CommandOutcome::Unknown { .. } => panic!("unknown commit outcome"),
    }
}

fn rejected<T>(outcome: CommandOutcome<T, StatementFailure>, code: &str) {
    match outcome {
        CommandOutcome::RolledBack(Rejection::Statement(failure)) => {
            assert_eq!(failure.sqlstate.as_deref(), Some(code))
        }
        _ => panic!("expected statement rollback with SQLSTATE {code}"),
    }
}

#[tokio::test]
async fn sales_confirmation_and_append_only_delivery() {
    with_fixture("sales_confirmation_and_append_only_delivery", async |fx| {
        let order = committed(
            fx.trade()
                .erp_sales_order_create("SO", fx.party, "CNY", 125, 25)
                .await,
        );
        let delivery = StockMove {
            move_kind: "delivery",
            reference_key: "D1",
            order_id: Some(order),
            ..fx.stock().await
        };
        rejected(fx.trade().erp_stock_move_post(delivery).await, "42501");
        const SALE: &str = "SELECT state, created_by, total_minor, margin_minor
            FROM public.erp_sales_orders WHERE tenant_id = $1 AND order_id = $2";
        let rows = fx.read(fx.a, SALE, order).await;
        assert_eq!(rows[0].get::<_, &str>(0), "draft");
        assert_eq!(rows[0].get::<_, i64>(1), fx.creator.actor().get());
        assert_eq!(rows[0].get::<_, i64>(2), 125);
        assert_eq!(rows[0].get::<_, i64>(3), 25);
        committed(fx.trade().erp_sales_order_confirm(order).await);
        rejected(fx.trade().erp_sales_order_confirm(order).await, "42501");
        assert_eq!(
            fx.read(fx.a, SALE, order).await[0].get::<_, &str>(0),
            "confirmed"
        );

        let expired = committed(
            fx.trade()
                .erp_lot_create(delivery.product_id, "OLD", Some("2000-01-01"))
                .await,
        );
        rejected(
            fx.trade()
                .erp_stock_move_post(StockMove {
                    lot_id: Some(expired),
                    ..delivery
                })
                .await,
            "42501",
        );
        rejected(
            fx.trade()
                .erp_stock_move_post(StockMove {
                    qty_milli: 0,
                    ..delivery
                })
                .await,
            "BZ040",
        );
        let posted = committed(fx.trade().erp_stock_move_post(delivery).await);
        rejected(fx.trade().erp_stock_move_post(delivery).await, "23505");

        // App ACLs alone would also give 42501. Require the trigger's own
        // exception on a connection that can actually reach the posted row.
        for statement in [
            "UPDATE public.erp_stock_moves SET qty_milli = 1
             WHERE tenant_id = $1 AND company_id = $2 AND move_id = $3",
            "DELETE FROM public.erp_stock_moves
             WHERE tenant_id = $1 AND company_id = $2 AND move_id = $3",
        ] {
            let error = fx
                .owner
                .execute(statement, &[&fx.tenant, &fx.a, &posted])
                .await
                .expect_err("immutable move");
            let db = error.as_db_error().expect("server rejected the change");
            assert_eq!(db.code().code(), "42501");
            assert_eq!(db.message(), "ERP access denied");
            assert!(db
                .where_()
                .is_some_and(|context| context.contains("erp_stock_move_guard")));
        }
        let rows = fx
            .read(
                fx.a,
                "SELECT qty_milli, order_id, lot_id, created_by, posted_at IS NOT NULL
                 FROM public.erp_stock_moves WHERE tenant_id = $1 AND move_id = $2",
                posted,
            )
            .await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get::<_, i64>(0), 1000);
        assert_eq!(rows[0].get::<_, i64>(1), order);
        assert_eq!(rows[0].get::<_, Option<i64>>(2), delivery.lot_id);
        assert_eq!(rows[0].get::<_, i64>(3), fx.creator.actor().get());
        assert!(rows[0].get::<_, bool>(4));
    })
    .await;
}

#[tokio::test]
async fn purchase_approval_receipts_and_exact_three_way_match() {
    with_fixture(
        "purchase_approval_receipts_and_exact_three_way_match",
        async |fx| {
            // An odd amount above floating-point integer precision, split into two halves.
            const TOTAL: i64 = 9_007_199_254_740_993;
            let po = committed(
                fx.trade()
                    .erp_purchase_order_create("PO", fx.party, "CNY", TOTAL)
                    .await,
            );
            let receipt = StockMove {
                po_id: Some(po),
                qty_milli: 500,
                unit_cost_minor: TOTAL,
                ..fx.stock().await
            };
            rejected(fx.trade().erp_purchase_order_approve(po).await, "42501");
            rejected(fx.trade().erp_stock_move_post(receipt).await, "42501");
            fx.purchase_state(po, "draft", None).await;
            fx.approve(po).await;
            let approver = Some(fx.reviewer.actor().get());
            fx.purchase_state(po, "approved", approver).await;
            committed(fx.trade().erp_stock_move_post(receipt).await);
            rejected(
                fx.trade()
                    .erp_vendor_bill_three_way_match(po, "BILL", fx.party, "CNY", TOTAL, 1000)
                    .await,
                "BZ041",
            );
            committed(
                fx.trade()
                    .erp_stock_move_post(StockMove {
                        reference_key: "R2",
                        ..receipt
                    })
                    .await,
            );

            for (currency, total, qty) in [
                ("CNY", TOTAL, 999),
                ("CNY", TOTAL, 1001),
                ("CNY", TOTAL - 1, 1000),
                ("CNY", TOTAL + 1, 1000),
                ("USD", TOTAL, 1000),
            ] {
                rejected(
                    fx.trade()
                        .erp_vendor_bill_three_way_match(po, "BILL", fx.party, currency, total, qty)
                        .await,
                    "BZ041",
                );
            }
            const BILLS: &str =
                "SELECT invoice_id, invoice_kind, state, party_id, currency_code, total_minor
                 FROM public.erp_invoices WHERE tenant_id = $1 AND po_id = $2";
            assert!(fx.read(fx.a, BILLS, po).await.is_empty());
            fx.purchase_state(po, "received", approver).await;
            let bill = committed(
                fx.trade()
                    .erp_vendor_bill_three_way_match(po, "BILL", fx.party, "CNY", TOTAL, 1000)
                    .await,
            );
            rejected(
                fx.trade()
                    .erp_vendor_bill_three_way_match(po, "AGAIN", fx.party, "CNY", TOTAL, 1000)
                    .await,
                "BZ041",
            );
            rejected(
                fx.trade()
                    .erp_stock_move_post(StockMove {
                        reference_key: "LATE",
                        ..receipt
                    })
                    .await,
                "42501",
            );
            fx.purchase_state(po, "billed", approver).await;
            let bills = fx.read(fx.a, BILLS, po).await;
            assert_eq!(bills.len(), 1);
            assert_eq!(bills[0].get::<_, i64>(0), bill);
            assert_eq!(bills[0].get::<_, &str>(1), "vendor_bill");
            assert_eq!(bills[0].get::<_, &str>(2), "draft");
            assert_eq!(bills[0].get::<_, i64>(3), fx.party);
            assert_eq!(bills[0].get::<_, &str>(4), "CNY");
            assert_eq!(bills[0].get::<_, i64>(5), TOTAL);

            // Quantity and PO agree, but receipt value exceeds the bill by 0.001 minor units.
            let small = committed(
                fx.trade()
                    .erp_purchase_order_create("SMALL", fx.party, "CNY", 1)
                    .await,
            );
            fx.approve(small).await;
            committed(
                fx.trade()
                    .erp_stock_move_post(StockMove {
                        po_id: Some(small),
                        qty_milli: 1001,
                        unit_cost_minor: 1,
                        reference_key: "R3",
                        ..receipt
                    })
                    .await,
            );
            rejected(
                fx.trade()
                    .erp_vendor_bill_three_way_match(small, "FRACTION", fx.party, "CNY", 1, 1001)
                    .await,
                "BZ041",
            );
            assert!(fx.read(fx.a, BILLS, small).await.is_empty());
            fx.purchase_state(small, "received", approver).await;
        },
    )
    .await;
}

#[tokio::test]
async fn live_revocation_hides_stock_and_denies_writes() {
    with_fixture(
        "live_revocation_hides_stock_and_denies_writes",
        async |fx| {
            let stock = fx.stock().await;
            let posted = committed(fx.trade().erp_stock_move_post(stock).await);

            // Keep the original company binding across revocation. A fresh entry
            // would fail before either table's RLS policy could be exercised.
            let mut tx = fx.pool.begin_user_read(&fx.creator).await.unwrap();
            tx.query(ENTER_SQL, &[(&fx.tenant, Type::INT8), (&fx.a, Type::INT8)])
                .await
                .unwrap();
            let mut visible_counts = async || {
                let rows = tx
                    .query(
                        "SELECT
                           (SELECT count(*) FROM public.erp_warehouses
                            WHERE tenant_id = $1 AND company_id = $2 AND warehouse_id = $3),
                           (SELECT count(*) FROM public.erp_stock_moves
                            WHERE tenant_id = $1 AND company_id = $2 AND move_id = $4)",
                        &[
                            (&fx.tenant, Type::INT8),
                            (&fx.a, Type::INT8),
                            (&stock.warehouse_id, Type::INT8),
                            (&posted, Type::INT8),
                        ],
                    )
                    .await
                    .unwrap();
                (rows[0].get::<_, i64>(0), rows[0].get::<_, i64>(1))
            };
            assert_eq!(visible_counts().await, (1, 1));
            let revoked = fx
                .owner
                .execute(
                    "UPDATE public.erp_company_memberships SET revoked_at = now()
                     WHERE tenant_id = $1 AND company_id = $2 AND user_id = $3
                       AND role_key = 'company_admin' AND revoked_at IS NULL",
                    &[&fx.tenant, &fx.a, &fx.creator.actor().get()],
                )
                .await
                .unwrap();
            assert_eq!(revoked, 1);
            assert_eq!(visible_counts().await, (0, 0));
            tx.finish().await.unwrap();

            rejected(
                fx.trade().erp_warehouse_create("WH2", "Second").await,
                "42501",
            );
            rejected(
                fx.trade()
                    .erp_stock_move_post(StockMove {
                        reference_key: "R2",
                        ..stock
                    })
                    .await,
                "42501",
            );
        },
    )
    .await;
}

#[tokio::test]
async fn company_entry_rls_and_foreign_stock_references() {
    with_fixture(
        "company_entry_rls_and_foreign_stock_references",
        async |fx| {
            // Both actors can enter A. A mismatched session must still fail
            // before the creator's administrator rights can authorize a write.
            let mut mismatched = fx.trade();
            mismatched.company = CompanyTx::new(
                &fx.tenant.to_string(),
                &fx.a.to_string(),
                &fx.reviewer.actor().decimal(),
                "company_admin",
            )
            .unwrap();
            assert!(matches!(
                mismatched.erp_warehouse_create("WH", "Denied").await,
                CommandOutcome::RolledBack(Rejection::Body(_))
            ));
            let stock = fx.stock().await;
            let other = || fx.command(&fx.reviewer, fx.b, "company_admin");
            rejected(
                fx.command(&fx.creator, fx.b, "company_admin")
                    .erp_warehouse_create("WH", "Denied")
                    .await,
                "42501",
            );
            let foreign = committed(other().erp_warehouse_create("WH", "Beta").await);
            const WAREHOUSE: &str = "SELECT name FROM public.erp_warehouses
                WHERE tenant_id = $1 AND warehouse_id = $2";
            assert_eq!(
                fx.read(fx.b, WAREHOUSE, foreign).await[0].get::<_, &str>(0),
                "Beta"
            );
            assert!(fx.read(fx.a, WAREHOUSE, foreign).await.is_empty());
            assert!(fx
                .read(fx.b, WAREHOUSE, stock.warehouse_id)
                .await
                .is_empty());
            assert_eq!(
                fx.read(fx.a, WAREHOUSE, stock.warehouse_id).await[0].get::<_, &str>(0),
                "Main"
            );
            rejected(
                other()
                    .erp_lot_create(stock.product_id, "CROSS", None)
                    .await,
                "42501",
            );
            rejected(
                other()
                    .erp_sales_order_create("CROSS", fx.party, "CNY", 100, 0)
                    .await,
                "42501",
            );
            let po = committed(
                fx.trade()
                    .erp_purchase_order_create("PO", fx.party, "CNY", 100)
                    .await,
            );
            fx.approve(po).await;
            let receipt = StockMove {
                po_id: Some(po),
                ..stock
            };
            rejected(
                fx.trade()
                    .erp_stock_move_post(StockMove {
                        warehouse_id: foreign,
                        ..receipt
                    })
                    .await,
                "42501",
            );
            // The reducer updates the PO before validating the warehouse. Both effects must roll back.
            fx.purchase_state(po, "approved", Some(fx.reviewer.actor().get()))
                .await;
            let posted = committed(fx.trade().erp_stock_move_post(receipt).await);
            const MOVE: &str = "SELECT warehouse_id FROM public.erp_stock_moves
                WHERE tenant_id = $1 AND move_id = $2";
            assert!(fx.read(fx.b, MOVE, posted).await.is_empty());
            assert_eq!(
                fx.read(fx.a, MOVE, posted).await[0].get::<_, i64>(0),
                stock.warehouse_id
            );
        },
    )
    .await;
}
