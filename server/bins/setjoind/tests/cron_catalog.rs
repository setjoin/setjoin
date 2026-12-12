//! #407: the Rust cron catalog equals frozen Go's `AllTasks()`, every task is
//! supervised by `ScheduleRunner`, and credentials split per task.
use crate::common;
use common::BoxError;
use setjoin_conformance::harness::Db;
use setjoin_worker_adapters::cron_catalog::{
    credential, drain_rust_operation_receipts_pool, Credential, CATALOG, PRUNE_RECEIPTS_BATCH_SIZE,
    PRUNE_RECEIPTS_BUDGET, PRUNE_RECEIPTS_MAX_BATCHES, PRUNE_RECEIPTS_TASK,
};
use setjoin_worker_adapters::supervisor::schedule::{
    catalog_tasks, scheduled_task_for_cron, ScheduleRunner, ScheduleRunnerConfig,
};
use setjoin_worker_adapters::workers::go_task_spec;
use setjoin_pg::WorkerPool;
use setjoin_workqueue::ScheduleStore;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[test]
fn catalog_tasks_have_unique_names_non_empty_sql_and_valid_specs() {
    use std::collections::BTreeSet;
    assert_eq!(
        CATALOG.len(),
        32,
        "cron catalog must retain all 31 ported tasks + 1 Rust-only task"
    );
    let mut names = BTreeSet::new();
    for (name, sql, _) in CATALOG {
        assert!(!name.is_empty(), "cron task name must not be empty");
        assert!(names.insert(*name), "duplicate cron task name: {name}");
        assert!(
            !sql.trim().is_empty(),
            "{name}: SQL statement must not be empty"
        );
        let (schedule, seconds) =
            go_task_spec(name).unwrap_or_else(|| panic!("{name}: missing cron task spec"));
        assert!(!schedule.trim().is_empty(), "{name}: empty schedule");
        assert!(seconds > 0, "{name}: timeout must be positive");
    }
    let rust_only = &CATALOG[31..];
    assert_eq!(
        rust_only,
        &[(
            PRUNE_RECEIPTS_TASK,
            "SELECT prune_rust_operation_receipts(5000)",
            Credential::Worker
        )]
    );
    assert_eq!(
        go_task_spec(PRUNE_RECEIPTS_TASK),
        Some(("@every 1h".to_string(), 30))
    );
    assert!(go_task_spec("not-a-task").is_none());
}

#[test]
fn only_the_two_schema_owner_statements_use_the_owner_credential() {
    let owner: Vec<_> = CATALOG
        .iter()
        .filter(|(.., c)| *c == Credential::Owner)
        .map(|(n, ..)| *n)
        .collect();
    // Per scripts/provision-roles.sql and Wave 2 (#549), antiphish_contact_graph
    // is owned by setjoin_worker, so only create-monthly-partitions requires
    // Credential::Owner (DEPLOY-004).
    assert_eq!(owner, ["create-monthly-partitions"]);
    assert_eq!(
        credential("refresh-antiphish-contact-graph"),
        Some(Credential::Worker)
    );
    assert_eq!(credential("prune-greylist"), Some(Credential::Worker));
    assert_eq!(credential(PRUNE_RECEIPTS_TASK), Some(Credential::Worker));
    assert_eq!(credential("not-a-task"), None);
}

#[tokio::test]
async fn every_task_registers_without_go_workers_off() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("cron-catalog-guard") else {
        return Ok(());
    };
    let worker = WorkerPool::from_dsn(&db.dsn, 2).map_err(|e| e.0)?;
    for (name, ..) in CATALOG {
        scheduled_task_for_cron(name, "UTC").unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    assert!(scheduled_task_for_cron("not-a-task", "UTC").is_err());
    let store = ScheduleStore::new(worker);
    let runner = ScheduleRunner::new(catalog_tasks("UTC"), ScheduleRunnerConfig::default());
    runner
        .register_all(&store)
        .await
        .unwrap_or_else(|e| panic!("register_all: {e}"));
    Ok(())
}

#[tokio::test]
async fn owner_statements_run_on_the_owner_dsn_and_the_rest_on_the_worker_dsn(
) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("cron-catalog-credentials") else {
        return Ok(());
    };
    let good = WorkerPool::from_dsn(&db.dsn, 2).map_err(|e| e.0)?;
    // Nothing listens on port 1: any statement sent there fails to connect.
    let dead = WorkerPool::from_dsn("postgres://nobody@127.0.0.1:1/none?connect_timeout=1", 1)
        .map_err(|e| e.0)?;
    struct CredPools {
        worker: WorkerPool,
        owner: WorkerPool,
    }
    let split = CredPools {
        worker: dead.clone(),
        owner: good.clone(),
    };
    let swapped = CredPools {
        worker: good,
        owner: dead,
    };
    for (name, sql, cred) in CATALOG.iter().filter(|(n, ..)| !n.starts_with("chat-")) {
        let (on_owner, on_worker) = match cred {
            Credential::Owner => (&split, &swapped),
            Credential::Worker => (&swapped, &split),
        };
        async fn run_on(pool: &WorkerPool, sql: &str) -> Result<u64, setjoin_pg::StatementFailure> {
            let mut tx = pool.begin_read_write().await?;
            let res = tx.execute(sql, &[]).await;
            let _ = tx.rollback().await;
            res
        }
        fn pick(pools: &CredPools, cred: Credential) -> &WorkerPool {
            match cred {
                Credential::Owner => &pools.owner,
                Credential::Worker => &pools.worker,
            }
        }
        // Reached only by the credential the task is meant to use.
        let ran = run_on(pick(on_owner, *cred), sql).await;
        let refused = run_on(pick(on_worker, *cred), sql).await;
        assert!(
            refused.is_err(),
            "{name} must not run on the other credential"
        );
        if let Err(error) = ran {
            // The reducer itself may reject an unseeded database; a connect error never.
            assert!(
                !error.message.contains("error connecting"),
                "{name} did not reach the database on its credential: {}",
                error.message
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn prune_rust_operation_receipts_drains_multiple_batches_and_propagates_errors(
) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("cron-prune-receipts-drain") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let worker = WorkerPool::from_dsn(db.worker_dsn(), 4)?;
    let store = ScheduleStore::new(worker.clone());
    let mut spec = scheduled_task_for_cron(PRUNE_RECEIPTS_TASK, "UTC")?.spec;
    spec.task_name = "cron-prune-catalog-test".to_owned();
    owner
        .execute(
            "DELETE FROM public.worker_schedules WHERE task_name = $1",
            &[&spec.task_name],
        )
        .await?;
    store.register(&spec).await?;
    let claim = store
        .claim(
            std::slice::from_ref(&spec.task_name),
            "cron-prune-catalog",
            180,
            1,
        )
        .await?
        .pop()
        .ok_or("expected due receipt-prune schedule")?;
    let saved_cfg: Option<String> = owner
        .query_opt(
            "SELECT value::text FROM public.system_config WHERE key = 'rust_operation_receipts_retain_days'",
            &[],
        )
        .await?
        .map(|r| r.get(0));
    owner
        .execute(
            "DELETE FROM public.system_config WHERE key = 'rust_operation_receipts_retain_days'",
            &[],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM public.rust_operation_receipts WHERE command LIKE 'cron473.%'",
            &[],
        )
        .await?;

    let test_result: Result<(), BoxError> = async {
        // Seed 10,005 expired rows (spans 3 batches of 5,000: 5000 + 5000 + 5)
        // plus 3 in-window rows that must survive.
        owner
            .execute(
                "INSERT INTO public.rust_operation_receipts (operation_id, family, command, committed_at)
                 SELECT ('47300000-0000-0000-0000-' || lpad(to_hex(g), 12, '0'))::uuid,
                        CASE g % 3 WHEN 0 THEN 'F01' WHEN 1 THEN 'F12' ELSE 'F21' END,
                        'cron473.stale',
                        now() - interval '45 days' - (g * interval '1 second')
                   FROM generate_series(1, 10005) AS g",
                &[],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO public.rust_operation_receipts (operation_id, family, command, committed_at)
                 SELECT ('47310000-0000-0000-0000-' || lpad(to_hex(g), 12, '0'))::uuid,
                        'F21',
                        'cron473.fresh',
                        now() - interval '1 day'
                   FROM generate_series(1, 3) AS g",
                &[],
            )
            .await?;

        drain_rust_operation_receipts_pool(
            &worker,
            &claim,
            PRUNE_RECEIPTS_BATCH_SIZE,
            PRUNE_RECEIPTS_MAX_BATCHES,
            PRUNE_RECEIPTS_BUDGET,
            &CancellationToken::new(),
        )
        .await?;

        let stale_left: i64 = owner
            .query_one(
                "SELECT count(*) FROM public.rust_operation_receipts WHERE command = 'cron473.stale'",
                &[],
            )
            .await?
            .get(0);
        let fresh_left: i64 = owner
            .query_one(
                "SELECT count(*) FROM public.rust_operation_receipts WHERE command = 'cron473.fresh'",
                &[],
            )
            .await?
            .get(0);
        assert_eq!(stale_left, 0, "multi-batch drain must delete all 10,005 stale rows");
        assert_eq!(fresh_left, 3, "in-window rows must survive");

        // Verify max_batches bound stops after the requested number of batches.
        owner
            .execute(
                "INSERT INTO public.rust_operation_receipts (operation_id, family, command, committed_at)
                 SELECT ('47320000-0000-0000-0000-' || lpad(to_hex(g), 12, '0'))::uuid,
                        'F01',
                        'cron473.capped',
                        now() - interval '45 days' - (g * interval '1 second')
                   FROM generate_series(1, 5) AS g",
                &[],
            )
            .await?;
        let deleted = drain_rust_operation_receipts_pool(
            &worker,
            &claim,
            2,
            1,
            Duration::from_secs(20),
            &CancellationToken::new(),
        )
        .await?;
        assert_eq!(deleted, Some(2), "max_batches=1 with batch_size=2 must stop at 2 rows");
        let capped_left: i64 = owner
            .query_one(
                "SELECT count(*) FROM public.rust_operation_receipts WHERE command = 'cron473.capped'",
                &[],
            )
            .await?
            .get(0);
        assert_eq!(capped_left, 3, "3 remaining capped rows wait for next tick");

        // Verify BZ040 config error propagates out of the cron action.
        owner
            .execute(
                "INSERT INTO public.system_config (key, value, encrypted, updated_at)
                 VALUES ('rust_operation_receipts_retain_days', '0', false, now())
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                &[],
            )
            .await?;
        let err = drain_rust_operation_receipts_pool(
            &worker,
            &claim,
            PRUNE_RECEIPTS_BATCH_SIZE,
            PRUNE_RECEIPTS_MAX_BATCHES,
            PRUNE_RECEIPTS_BUDGET,
            &CancellationToken::new(),
        )
        .await
        .expect_err("invalid retention config must propagate BZ040");
        assert!(
            err.contains("BZ040"),
            "expected BZ040 error, got: {err}"
        );
        Ok(())
    }
    .await;

    let _ = owner
        .execute(
            "DELETE FROM public.rust_operation_receipts WHERE command LIKE 'cron473.%'",
            &[],
        )
        .await;
    match saved_cfg {
        Some(val) => {
            let _ = owner
                .execute(
                    "INSERT INTO public.system_config (key, value, encrypted, updated_at)
                     VALUES ('rust_operation_receipts_retain_days', $1::text::jsonb, false, now())
                     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                    &[&val],
                )
                .await;
        }
        None => {
            let _ = owner
                .execute(
                    "DELETE FROM public.system_config WHERE key = 'rust_operation_receipts_retain_days'",
                    &[],
                )
                .await;
        }
    }
    owner
        .execute(
            "DELETE FROM public.worker_schedules WHERE task_name = $1",
            &[&spec.task_name],
        )
        .await?;
    test_result
}
