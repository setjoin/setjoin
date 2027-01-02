//! #1934 / ERP-32. Two active CompanyTx sessions contend for one full invoice.
//! Observe the actual blocker before releasing the first transaction, then
//! compare the public reducer's outcome to the committed row and its events.

use super::{committed, rejected, seed_invoice_and_subscription, with_fixture, Fixture};
use std::time::Duration;
use tokio::time::{sleep, timeout};
use tokio_postgres::{Client, Error, IsolationLevel, NoTls, Transaction};

#[derive(Clone, Copy, Eq, PartialEq)]
enum Race {
    ExactRetry,
    OtherReference,
    FirstRolledBack,
    StaleSnapshot,
}

async fn app_client() -> Client {
    let dsn = std::env::var("DB_APP_DSN").expect("fixture requires the app DSN");
    let (client, connection) = tokio_postgres::connect(&dsn, NoTls).await.unwrap();
    tokio::spawn(connection);
    client
}

async fn enter<'a>(
    client: &'a mut Client,
    fx: &Fixture,
    isolation: IsolationLevel,
) -> (Transaction<'a>, i32) {
    let tx = client
        .build_transaction()
        .isolation_level(isolation)
        .start()
        .await
        .unwrap();
    tx.batch_execute("SET LOCAL statement_timeout='12s'; SET LOCAL lock_timeout='10s'")
        .await
        .unwrap();
    tx.query_one(
        "SELECT set_config('app.current_user_id',$1::bigint::text,true)",
        &[&fx.admin.actor().get()],
    )
    .await
    .unwrap();
    let row = tx
        .query_one(
            "SELECT pg_backend_pid(), current_user='setjoin_app' AND session_user=current_user
                    AND row_security_active('public.erp_bank_statements'),
                    public.erp_company_tx_enter($1,$2)",
            &[&fx.tenant, &fx.a],
        )
        .await
        .unwrap();
    assert!(row.get::<_, bool>(1), "app role must enforce company RLS");
    assert_eq!(row.get::<_, Vec<String>>(2), ["company_admin"]);
    (tx, row.get(0))
}

async fn allocate(
    tx: &Transaction<'_>,
    fx: &Fixture,
    reference: &str,
    invoice: i64,
) -> Result<i64, Error> {
    let row = tx
        .query_one(
            "SELECT public.erp_bank_statement_import($1,$2,$3,DATE '2026-03-01',1200,'CNY','csv',$4)",
            &[&fx.tenant, &fx.a, &reference, &invoice],
        )
        .await?;
    Ok(row.get(0))
}

async fn wait_for_blocker(observer: &Client, holder: i32, waiter: i32) {
    timeout(Duration::from_secs(5), async {
        loop {
            let blocked = observer
                .query_one(
                    "SELECT $1::integer = ANY(pg_catalog.pg_blocking_pids($2))",
                    &[&holder, &waiter],
                )
                .await
                .unwrap();
            if blocked.get::<_, bool>(0) {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the contender must wait for the first allocation");
}

async fn race(fx: &Fixture, scenario: Race) {
    let (invoice, _) = seed_invoice_and_subscription(fx).await;
    let mut first_client = app_client().await;
    let mut second_client = app_client().await;
    let (first, first_pid) = enter(&mut first_client, fx, IsolationLevel::ReadCommitted).await;
    let isolation = if scenario == Race::StaleSnapshot {
        IsolationLevel::RepeatableRead
    } else {
        IsolationLevel::ReadCommitted
    };
    let (second, second_pid) = enter(&mut second_client, fx, isolation).await;
    assert_ne!(first_pid, second_pid);
    let first_id = allocate(&first, fx, "R1", invoice).await.unwrap();
    let reference = if scenario == Race::ExactRetry {
        "R1"
    } else {
        "R2"
    };
    let outcome = {
        let pending = allocate(&second, fx, reference, invoice);
        tokio::pin!(pending);
        tokio::select! {
            early = &mut pending => panic!("allocation completed without contention: {early:?}"),
            () = wait_for_blocker(&fx.owner, first_pid, second_pid) => {}
        }
        if scenario == Race::FirstRolledBack {
            first.rollback().await.unwrap();
        } else {
            first.commit().await.unwrap();
        }
        pending.await
    };

    let (winning_id, winning_ref) = match scenario {
        Race::ExactRetry => {
            assert_eq!(outcome.unwrap(), first_id);
            second.commit().await.unwrap();
            (first_id, "R1")
        }
        Race::FirstRolledBack => {
            let id = outcome.unwrap();
            assert_ne!(first_id, id);
            second.commit().await.unwrap();
            (id, "R2")
        }
        Race::OtherReference | Race::StaleSnapshot => {
            let error = outcome.unwrap_err();
            let db = error.as_db_error().expect("expected PostgreSQL refusal");
            if scenario == Race::StaleSnapshot {
                // ON CONFLICT must not accept an invisible winner under a fixed snapshot.
                assert_eq!(db.code().code(), "40001");
            } else {
                assert_eq!(db.code().code(), "23505");
                assert_eq!(db.message(), "Conflicting bank allocation");
            }
            second.rollback().await.unwrap();
            (first_id, "R1")
        }
    };

    // Retry through the application wrapper with a new snapshot. The winner
    // remains replayable and no competing reference can claim its invoice.
    let retry = committed(
        fx.write(&fx.admin, fx.a, async |mut tx| {
            tx.erp_bank_statement_import(
                winning_ref,
                "2026-03-01",
                1200,
                "CNY",
                "csv",
                Some(invoice),
            )
            .await
        })
        .await,
    );
    assert_eq!(retry, winning_id);
    let other_ref = if winning_ref == "R1" { "R2" } else { "R1" };
    rejected(
        fx.write(&fx.admin, fx.a, async |mut tx| {
            tx.erp_bank_statement_import(other_ref, "2026-03-01", 1200, "CNY", "csv", Some(invoice))
                .await
        })
        .await,
        "23505",
        "Conflicting bank allocation",
    );
    let row = fx
        .owner
        .query_one(
            "SELECT
              (SELECT count(*)=1 AND bool_and(statement_id=$4 AND external_ref=$5
                AND reconciled_invoice_id IS NOT DISTINCT FROM $6 AND amount_minor=1200
                AND currency_code='CNY' AND format_kind='csv' AND statement_date=DATE '2026-03-01')
               FROM public.erp_bank_statements WHERE tenant_id=$1 AND company_id=$2),
              (SELECT array_agg(target_id) FROM public.admin_audit_log
               WHERE user_id=$3 AND action='erp.bank_statement.import'
                 AND after_state->>'tenant_id'=$1::bigint::text AND after_state->>'company_id'=$2::bigint::text),
              (SELECT array_agg((payload::jsonb->>'id')::bigint) FROM public.notify_intents
               WHERE channel='erp:' || $1::bigint || ':' || $2::bigint AND payload::jsonb->>'event'='bank_statement.import')",
            &[&fx.tenant, &fx.a, &fx.admin.actor().get(), &winning_id, &winning_ref, &invoice],
        )
        .await
        .unwrap();
    assert!(row.get::<_, bool>(0), "only the full winner may persist");
    assert_eq!(row.get::<_, Vec<i64>>(1), [winning_id], "one audit");
    assert_eq!(row.get::<_, Vec<i64>>(2), [winning_id], "one notification");
}

#[tokio::test]
async fn concurrent_exact_retry_returns_winner() {
    with_fixture("concurrent_exact_retry_returns_winner", async |fx| {
        race(fx, Race::ExactRetry).await;
    })
    .await;
}

#[tokio::test]
async fn concurrent_other_reference_is_rejected() {
    with_fixture("concurrent_other_reference_is_rejected", async |fx| {
        race(fx, Race::OtherReference).await;
    })
    .await;
}

#[tokio::test]
async fn concurrent_waiter_succeeds_after_rollback() {
    with_fixture("concurrent_waiter_succeeds_after_rollback", async |fx| {
        race(fx, Race::FirstRolledBack).await;
    })
    .await;
}

#[tokio::test]
async fn stale_snapshot_cannot_double_allocate() {
    with_fixture("stale_snapshot_cannot_double_allocate", async |fx| {
        race(fx, Race::StaleSnapshot).await;
    })
    .await;
}
