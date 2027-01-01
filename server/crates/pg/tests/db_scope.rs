//! DB-backed proofs that `AppPool` and `AuthDb` cannot read or write another
//! mailbox's rows, and that commit / rollback / unknown map to the lifecycle.
//!
//! Gate: the owner DSN comes from `TEST_DB_DSN` (else `DB_DSN`); the pool
//! connects as the constrained `setjoin_app` role from `DB_APP_DSN` (else the
//! owner DSN with the user swapped to `setjoin_app`). With no DSN every test
//! prints `SETJOIN-PG-DB-SKIP (reason=no-dsn)` and returns; with
//! `REQUIRE_DB=1` a missing or unreachable database FAILS instead.
//! Schema: `scripts/load-test-schema.sh` (V004 FORCE RLS on messages/message_tags).
use futures_util::FutureExt;
use setjoin_contracts::{
    authority::AuthorityKey,
    command::{CommandEnvelope, RecoveryAction},
    ids::{ActorId, Digest, Generation, MailboxId, OperationId},
};
use setjoin_db::lifecycle::{accepted_contract, LifecycleError};
use setjoin_pg::{
    mint, operation_hex, AppPool, AuthDb, CommandOutcome, OperationLookup, ProvenContract,
    Rejection, StatementFailure, Type, VerifiedMailbox, VerifiedUser, WorkerPool, WorkerTx,
};
use setjoin_sql_catalog::{RlsCheck, SqlAuditPosture, SqlContract, SqlScope};
use std::io;
use std::{
    panic::AssertUnwindSafe,
    sync::atomic::{AtomicU8, Ordering},
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_postgres::{Client, NoTls};

struct Tenant {
    mailbox: i64,
    user: i64,
    message: i64,
}

impl Tenant {
    fn mailbox_cap(&self) -> VerifiedMailbox {
        mint::mailbox(
            setjoin_pg_mint::AUTHORITY,
            ActorId::new(self.user).unwrap(),
            MailboxId::new(self.mailbox).unwrap(),
            Generation(1),
        )
    }

    fn user_cap(&self) -> VerifiedUser {
        mint::user(
            setjoin_pg_mint::AUTHORITY,
            ActorId::new(self.user).unwrap(),
            Generation(1),
        )
    }
}

#[tokio::test]
async fn user_scoped_reads_need_only_an_actor_and_release_the_pool_scope() {
    with_env("user_scope_without_mailbox", async |env: &Env| {
        for t in [&env.a, &env.b] {
            let rows = env
                .pool
                .run_user_read_pipelined(
                    &t.user_cap(),
                    "SELECT current_setting('app.current_user_id',true), \
                     NULLIF(current_setting('app.current_mailbox_id',true),'')",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(rows[0].get::<_, String>(0), t.user.to_string());
            assert_eq!(
                rows[0].get::<_, Option<String>>(1),
                None,
                "user scope must not invent a mailbox"
            );
            // Pool of one: observe the same backend after COMMIT, before a
            // different actor borrows it. No identity may persist on the pool.
            let rows = env
                .pool
                .run_public_read_pipelined(
                    "SELECT NULLIF(current_setting('app.current_user_id',true),'')",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(rows[0].get::<_, Option<String>>(0), None);
        }
    })
    .await;
}

#[tokio::test]
async fn protected_audit_configuration_does_not_admit_caller_supplied_set_statements() {
    with_env("protected_audit_refusal", async |env: &Env| {
        let pool = env
            .pool
            .clone()
            .with_audit_keys("test-encryption-key".into(), "test-audit-key".into());
        let mb = env.a.mailbox_cap();
        for sql in [
            "SET LOCAL app.unreviewed_audit = 'forged'",
            "SET LOCAL app.audit_hmac_key = 'forged'",
            "SELECT set_config('app.audit_hmac_key', 'forged', true)",
        ] {
            let result = pool
                .run_mailbox_write(
                    &envelope(mb.authority()),
                    &mb,
                    deadline(),
                    async move |tx| tx.execute(sql, &[]).await,
                )
                .await;
            assert!(
                matches!(result, CommandOutcome::RolledBack(Rejection::Statement(_))),
                "{result:?}"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn protected_audit_gucs_are_bound_to_the_authenticated_transaction_and_do_not_leak() {
    with_env("protected_audit_gucs", async |env: &Env| {
        let pool = env
            .pool
            .clone()
            .with_audit_keys("test-encryption-key".into(), "test-audit-key".into());
        let mb = env.a.mailbox_cap();
        let req = envelope(mb.authority());
        let op_hex = operation_hex(req.operation);
        let result = pool
            .run_mailbox_write(&req, &mb, deadline(), async move |tx| {
                let mailbox_id = tx.mailbox().get();
                let actor_id = tx.actor().get();
                let rows = tx
                    .query(
                        "SELECT current_setting('app.current_mailbox_id')::bigint, \
                                current_setting('app.encryption_key'), \
                                current_setting('app.audit_hmac_key'), \
                                audit_row_hash(1, '2026-01-01T00:00:00Z'::timestamptz, $2, NULL, 'test', NULL, NULL, NULL, NULL, NULL, NULL) \
                         WHERE $1::bigint > 0 AND $3::text <> ''",
                        &[
                            (&mailbox_id, Type::INT8),
                            (&actor_id, Type::INT8),
                            (&op_hex, Type::TEXT),
                        ],
                    )
                    .await?;
                Ok::<_, StatementFailure>((
                    rows[0].get::<_, i64>(0),
                    rows[0].get::<_, String>(1),
                    rows[0].get::<_, String>(2),
                    rows[0].get::<_, String>(3),
                ))
            })
            .await;
        match result {
            CommandOutcome::Committed((mailbox, encryption, audit, checksum)) => {
                assert_eq!(mailbox, env.a.mailbox);
                assert_eq!(encryption, "test-encryption-key");
                assert_eq!(audit, "test-audit-key");
                assert!(
                    checksum.starts_with("v3:"),
                    "configured audit key must produce the protected Go chain format"
                );
            }
            other => panic!("protected transaction failed: {other:?}"),
        }
        let values = env
            .pool
            .run_public_read_pipelined(
                "SELECT current_setting('app.encryption_key',true), \
                        current_setting('app.audit_hmac_key',true), \
                        current_setting('app.current_mailbox_id',true)",
                &[],
            )
            .await
            .unwrap();
        for i in 0..3 {
            assert!(
                values[0]
                    .get::<_, Option<String>>(i)
                    .unwrap_or_default()
                    .is_empty(),
                "transaction GUC leaked to pooled connection"
            );
        }
    })
    .await;
}

fn submission_pool() -> WorkerPool {
    WorkerPool::from_dsn(&std::env::var("DB_WORKER_DSN").expect("worker fixture"), 1).unwrap()
}

async fn smtp_route_tx(pool: &WorkerPool) -> WorkerTx {
    pool.begin_read_committed_write_bounded_with(
        Duration::from_secs(30),
        Some(Duration::from_secs(30)),
        Some(Duration::from_secs(3)),
    )
    .await
    .unwrap()
}

async fn worker_session_jit(pool: &WorkerPool) -> (i32, String) {
    let rows = pool
        .query_statement("SELECT pg_backend_pid(), current_setting('jit')", &[])
        .await
        .unwrap();
    (rows[0].get(0), rows[0].get(1))
}

async fn assert_smtp_route_settings(tx: &mut WorkerTx, pid: i32, jit: &str) {
    let rows = tx
        .query(
            "SELECT pg_backend_pid(), current_setting('jit'),
                    session_user::text, current_user::text,
                    current_setting('transaction_isolation'),
                    current_setting('transaction_read_only'),
                    current_setting('statement_timeout'),
                    current_setting('idle_in_transaction_session_timeout'),
                    current_setting('lock_timeout'),
                    current_setting('app.current_tenant_id'),
                    current_setting('app.current_user_id'),
                    current_setting('app.current_mailbox_id'),
                    current_setting('app.current_agent_grant_id')",
            &[],
        )
        .await
        .unwrap();
    let row = &rows[0];
    assert_eq!(row.get::<_, i32>(0), pid);
    assert_eq!(row.get::<_, &str>(1), jit);
    assert_eq!(row.get::<_, &str>(2), "setjoin_worker");
    assert_eq!(row.get::<_, &str>(3), "setjoin_worker");
    assert_eq!(row.get::<_, &str>(4), "read committed");
    assert_eq!(row.get::<_, &str>(5), "off");
    assert_eq!(row.get::<_, &str>(6), "30s");
    assert_eq!(row.get::<_, &str>(7), "30s");
    assert_eq!(row.get::<_, &str>(8), "3s");
    for column in 9..=12 {
        assert_eq!(row.get::<_, &str>(column), "");
    }
}

#[tokio::test]
async fn smtp_route_jit_is_local_to_worker_writes() {
    with_env("smtp_route_jit", async |_: &Env| {
        let pool = submission_pool();
        let initial = worker_session_jit(&pool).await;
        let mut read = pool.begin_repeatable_read_only().await.unwrap();
        let refusal = read.disable_smtp_route_jit().await.unwrap_err();
        assert_eq!(refusal.sqlstate, None);
        let rows = read
            .query("SELECT current_setting('jit')", &[])
            .await
            .unwrap();
        assert_eq!(rows[0].get::<_, &str>(0), initial.1);
        read.rollback().await.unwrap();

        for commit in [false, true] {
            let mut tx = smtp_route_tx(&pool).await;
            for sql in [
                "SET LOCAL jit = off",
                "SELECT set_config('jit','off',true)",
                "SELECT pg_catalog.set_config('jit','off',true)",
            ] {
                let refusal = tx
                    .query(sql, &[])
                    .await
                    .expect_err("caller SQL cannot set jit");
                assert_eq!(refusal.sqlstate, None);
            }
            assert_smtp_route_settings(&mut tx, initial.0, &initial.1).await;
            for _ in 0..2 {
                tx.disable_smtp_route_jit().await.unwrap();
                assert_smtp_route_settings(&mut tx, initial.0, "off").await;
            }
            if commit {
                tx.commit().await.unwrap();
            } else {
                tx.rollback().await.unwrap();
            }
            assert_eq!(worker_session_jit(&pool).await, initial);
        }
    })
    .await;
}

#[tokio::test]
async fn smtp_route_jit_cannot_clear_an_incomplete_statement() {
    use futures_util::TryStreamExt;

    with_env("smtp_route_jit_interrupted", async |_: &Env| {
        let pool = submission_pool();
        let (pid, initial) = worker_session_jit(&pool).await;
        let mut tx = smtp_route_tx(&pool).await;
        tx.disable_smtp_route_jit().await.unwrap();
        assert_smtp_route_settings(&mut tx, pid, "off").await;
        let mut stream = tx.query_stream("SELECT 1", &[]).await.unwrap();
        assert!(stream.try_next().await.unwrap().is_some());
        drop(stream);
        let refusal = tx.disable_smtp_route_jit().await.unwrap_err();
        assert_eq!(refusal.sqlstate, None);
        assert!(tx.commit().await.is_err());
        let (next_pid, next_jit) = worker_session_jit(&pool).await;
        assert_ne!(next_pid, pid);
        assert_eq!(next_jit, initial);
    })
    .await;
}

#[tokio::test]
async fn read_only_submission_refuses_dlp_attachment_metadata() {
    with_env("read_only_submission_dlp", async |_: &Env| {
        let pool = submission_pool();
        let mut tx = pool.begin_repeatable_read_only().await.unwrap();
        let refusal = tx
            .set_smtp_dlp_attachments("[]")
            .await
            .expect_err("read-only worker cannot stage a send");
        assert_eq!(refusal.sqlstate, None);
        assert_eq!(
            refusal.message,
            "refused by executor: worker read-only transaction refuses set_smtp_dlp_attachments"
        );
        let refusal = tx
            .set_smtp_submission_transfer("object", "<mail@fixture.test>", true)
            .await
            .expect_err("a read-only worker cannot declare a binary submission");
        assert_eq!(refusal.sqlstate, None);
        assert_eq!(
            refusal.message,
            "refused by executor: worker read-only transaction refuses set_smtp_submission_transfer"
        );
        let refusal = tx
            .set_smtp_submission_verified("{}")
            .await
            .expect_err("read-only worker cannot authorize a dispatch");
        assert_eq!(refusal.sqlstate, None);
        assert_eq!(
            refusal.message,
            "refused by executor: worker read-only transaction refuses set_smtp_submission_verified"
        );
        tx.rollback().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn smtp_verification_requires_one_reservation_and_never_leaks_to_the_next_lease() {
    with_env("smtp_verified", async |env: &Env| {
        let pool = submission_pool();
        let mut backend = None;
        let proof = format!(r#"{{"123":"{}"}}"#, "ab".repeat(32));
        let state = "SELECT pg_backend_pid(),
                     NULLIF(current_setting('app.smtp_submission_verified',true),''),
                     NULLIF(current_setting('app.smtp_submission_reservation',true),''),
                     NULLIF(current_setting('app.smtp_submission_transfer',true),''),
                     NULLIF(current_setting('app.smtp_submission_transfer',true),'')::jsonb->>'raw_ref',
                     NULLIF(current_setting('app.smtp_submission_transfer',true),'')::jsonb->>'message_id',
                     (NULLIF(current_setting('app.smtp_submission_transfer',true),'')::jsonb->>'requires_binarymime')::boolean";
        for commit in [false, true] {
            let mut tx = pool.begin_read_write().await.unwrap();
            let rows = tx.query(state, &[]).await.unwrap();
            let pid = rows[0].get::<_, i32>(0);
            assert_eq!(*backend.get_or_insert(pid), pid);
            assert_eq!(rows[0].get::<_, Option<String>>(1), None);
            assert_eq!(rows[0].get::<_, Option<String>>(2), None);
            assert_eq!(rows[0].get::<_, Option<String>>(3), None);
            let raw = "smtp-verification-test";
            let id = "<transfer@fixture.test>";
            assert!(tx.set_smtp_submission_transfer(raw, id, true).await.is_err());
            let refused = tx
                .query(
                    "SELECT set_config('app.smtp_submission_verified',$1,true)",
                    &[(&proof, Type::TEXT)],
                )
                .await
                .expect_err("caller SQL cannot set verification");
            assert_eq!(refused.sqlstate, None);
            assert!(tx.set_smtp_submission_verified(&proof).await.is_err());
            let rows = tx
                .query(
                    "SELECT public.smtp_submission_reserve($1,$2,m.email,'owner',
                        '[\"test@outside.invalid\"]'::jsonb,'smtp-verification-test')::text
                     FROM public.mailboxes m WHERE m.id=$2 AND m.user_id=$1",
                    &[(&env.a.user, Type::INT8), (&env.a.mailbox, Type::INT8)],
                )
                .await
                .unwrap();
            assert_eq!(rows.len(), 1);
            for invalid in [
                "{}".to_owned(),
                "[]".to_owned(),
                "x".repeat(512 * 1024 + 1),
                proof.replace("123", "0123"),
                proof.replace("ab", "AB"),
                proof.replace("ab", "00"),
                proof.replace("ab", "a"),
                proof.replace('{', r#"{"123":"bad","#),
            ] {
                assert!(tx.set_smtp_submission_verified(&invalid).await.is_err());
            }
            for (object, message) in [("", id), ("different", id), (raw, "")] {
                assert!(tx
                    .set_smtp_submission_transfer(object, message, true)
                    .await
                    .is_err());
            }
            tx.set_smtp_submission_transfer(raw, id, commit)
                .await
                .unwrap();
            assert!(tx
                .set_smtp_submission_transfer(raw, id, !commit)
                .await
                .is_err());
            tx.set_smtp_submission_verified(&proof).await.unwrap();
            assert!(tx.set_smtp_submission_verified(&proof).await.is_err());
            let rows = tx.query(state, &[]).await.unwrap();
            assert_eq!(rows[0].get::<_, String>(1), proof);
            assert_eq!(rows[0].get::<_, &str>(4), raw);
            assert_eq!(rows[0].get::<_, &str>(5), id);
            assert_eq!(rows[0].get::<_, bool>(6), commit);
            if commit {
                tx.commit().await.unwrap();
            } else {
                tx.rollback().await.unwrap();
            }
        }
        let mut tx = pool.begin_read_write().await.unwrap();
        let rows = tx.query(state, &[]).await.unwrap();
        assert_eq!(Some(rows[0].get::<_, i32>(0)), backend);
        assert_eq!(rows[0].get::<_, Option<String>>(1), None);
        assert_eq!(rows[0].get::<_, Option<String>>(2), None);
        assert_eq!(rows[0].get::<_, Option<String>>(3), None);
        tx.rollback().await.unwrap();
    })
    .await;
}

// Use the real worker-scoped reducer. Scheduling a draft exercises successful
// creation without an outbound connection or a live delivery worker.
async fn pending_submission(
    pool: &WorkerPool,
    mb: &VerifiedMailbox,
    op: OperationId,
    message: i64,
) -> WorkerTx {
    let mut tx = pool.begin_read_write().await.unwrap();
    tx.lock_submission(mb.mailbox(), mb.actor(), op)
        .await
        .unwrap();
    let rows = tx
        .query(
            "SELECT jmap_email_submission_set($1, $2, jsonb_build_object('test',
            jsonb_build_object('emailId', $3::bigint::text, 'sendAt', now() + interval '4 hours')))
            ->'created'->'test'->>'undoStatus'",
            &[
                (&mb.mailbox().get(), Type::INT8),
                (&mb.actor().get(), Type::INT8),
                (&message, Type::INT8),
            ],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].get::<_, Option<String>>(0).as_deref(),
        Some("pending")
    );
    tx
}

async fn scheduled_count(env: &Env) -> i64 {
    let row = env
        .owner
        .query_one(
            "SELECT count(*), count(*) FILTER (WHERE dedup_key=id::text
                 AND payload->>'jmap_identity_id'='i'||$3::bigint::text)
             FROM public.scheduled_actions WHERE mailbox_id=$1
               AND action_kind='send' AND status='pending' AND (payload->>'message_id')::bigint=$2",
            &[&env.a.mailbox, &env.a.message, &env.a.user],
        )
        .await
        .unwrap();
    let total: i64 = row.get(0);
    assert_eq!(row.get::<_, i64>(1), total, "every action pins its sender");
    total
}

async fn submission_uuid(env: &Env, operation: OperationId) -> String {
    let key = format!(
        "setjoin-jmap-submission:{}:{}:{}",
        env.a.mailbox,
        env.a.user,
        operation_hex(operation)
    );
    env.owner
        .query_one(
            "SELECT substr(encode(digest($1::text, 'sha256'), 'hex'), 1, 32)",
            &[&key],
        )
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
async fn foundation_receipt_tracks_submission_commit_and_rollback() {
    with_env("foundation_receipt", async |env: &Env| {
        let ledger = env
            .owner
            .query(setjoin_schema::SCHEMA_LEDGER_SQL, &[])
            .await
            .unwrap();
        let versions: Vec<i32> = ledger.iter().map(|row| row.get(0)).collect();
        assert!(setjoin_schema::compare_ledger(&versions)
            .unwrap()
            .pending
            .is_empty());
        setjoin_schema::verify_generation(ledger[0].get(1)).unwrap();
        let mb = env.a.mailbox_cap();
        let pool = submission_pool();
        let failed_op = envelope(mb.authority()).operation;
        let mut tx = pool.begin_read_write().await.unwrap();
        assert!(tx.record_submission().await.is_err());
        tx.rollback().await.unwrap();

        let mut tx = pending_submission(&pool, &mb, failed_op, env.a.message).await;
        // A second scope must not replace the writer's locked key.
        assert!(tx
            .lock_submission(env.b.mailbox_cap().mailbox(), mb.actor(), failed_op)
            .await
            .is_err());
        tx.record_submission().await.unwrap();
        assert!(tx.record_submission().await.is_err());
        assert!(matches!(
            tx.commit_outcome(failed_op, ()).await,
            CommandOutcome::RolledBack(Rejection::Statement(_))
        ));
        assert_eq!(
            env.pool.lookup_submission(&mb, failed_op).await.unwrap(),
            OperationLookup::Absent
        );
        assert_eq!(scheduled_count(env).await, 0);

        let op = envelope(mb.authority()).operation;
        let mut tx = pending_submission(&pool, &mb, op, env.a.message).await;
        tx.record_submission().await.unwrap();
        assert!(matches!(
            tx.commit_outcome(op, ()).await,
            CommandOutcome::Committed(())
        ));
        assert_eq!(
            env.pool.lookup_submission(&mb, op).await.unwrap(),
            OperationLookup::Committed
        );
        assert_eq!(scheduled_count(env).await, 1);
        let committed_operation = submission_uuid(env, op).await;
        assert_ne!(committed_operation, operation_hex(op));
        let row = env
            .owner
            .query_one(
                "SELECT family, command, committed_at <= clock_timestamp(), \
                        pg_get_userbyid(c.relowner), c.relrowsecurity \
                 FROM rust_operation_receipts r \
                 CROSS JOIN pg_class c \
                 WHERE r.operation_id=$1::text::uuid \
                   AND c.oid='rust_operation_receipts'::regclass",
                &[&committed_operation],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, String>(0), "jmap");
        assert_eq!(row.get::<_, String>(1), "submission.set");
        assert!(row.get::<_, bool>(2));
        assert_eq!(row.get::<_, String>(3), "setjoin_owner");
        assert!(!row.get::<_, bool>(4), "receipt contains no user data");
        env.owner
            .execute(
                "DELETE FROM rust_operation_receipts WHERE operation_id=$1::text::uuid",
                &[&committed_operation],
            )
            .await
            .unwrap();
    })
    .await;
}

#[tokio::test]
async fn command_helper_binds_authenticated_mailbox_actor_and_operation() {
    with_env("command_identity", async |env: &Env| {
        let mb = env.a.mailbox_cap();
        let request = envelope(mb.authority());
        let op = request.operation;
        let outcome = env
            .pool
            .run_mailbox_write(&request, &mb, deadline(), async move |tx| {
                let mailbox_id = tx.mailbox().get();
                let actor_id = tx.actor().get();
                let op_hex = operation_hex(op);
                let rows = tx
                    .query(
                        "SELECT $1::bigint, $2::bigint, $3::text, \
                         current_setting('app.current_mailbox_id')::bigint",
                        &[
                            (&mailbox_id, Type::INT8),
                            (&actor_id, Type::INT8),
                            (&op_hex, Type::TEXT),
                        ],
                    )
                    .await?;
                let row = &rows[0];
                Ok::<_, StatementFailure>((
                    row.get::<_, i64>(0),
                    row.get::<_, i64>(1),
                    row.get::<_, String>(2),
                    row.get::<_, i64>(3),
                ))
            })
            .await;
        match outcome {
            CommandOutcome::Committed((mailbox, actor, operation, scope)) => {
                assert_eq!(mailbox, env.a.mailbox);
                assert_eq!(actor, env.a.user);
                assert_eq!(operation, setjoin_pg::operation_hex(request.operation));
                assert_eq!(scope, env.a.mailbox);
                assert_ne!(scope, env.b.mailbox);
            }
            other => panic!("authenticated command failed: {other:?}"),
        }
        let count: i64 = env.owner.query_one(
            "SELECT count(*) FROM public.rust_operation_receipts WHERE operation_id=$1::text::uuid",
            &[&operation_hex(op)],
        ).await.unwrap().get(0);
        assert_eq!(count, 0);
        let failed_request = envelope(mb.authority());
        let failed = env
            .pool
            .run_mailbox_write(&failed_request, &mb, deadline(), async |tx| {
                assert_eq!(
                    tx.execute(
                        "UPDATE messages SET is_read=TRUE WHERE mailbox_id=$1 AND id=$2",
                        &[(&env.a.mailbox, Type::INT8), (&env.a.message, Type::INT8)],
                    )
                    .await?,
                    1
                );
                Err::<(), _>(StatementFailure {
                    hint: None,
                    sqlstate: None,
                    message: "invalid command response".into(),
                })
            })
            .await;
        assert!(matches!(
            failed,
            CommandOutcome::RolledBack(Rejection::Body(_))
        ));
        assert!(!env.is_read(env.a.message).await);
    })
    .await;
}

#[tokio::test]
async fn operation_lookup_is_scoped_and_distinguishes_committed_from_absent() {
    with_env("command_lookup", async |env: &Env| {
        let mb = env.a.mailbox_cap();
        let request = envelope(mb.authority());
        let op = request.operation;
        let pool = submission_pool();
        let mut tx = pending_submission(&pool, &mb, op, env.a.message).await;
        assert_eq!(
            tx.execute(
                "INSERT INTO mailbox_audit_log (mailbox_id, actor_user_id, action, details)
             VALUES ($1, $2, 'test_command', jsonb_build_object('operation', $3::text))",
                &[
                    (&env.a.mailbox, Type::INT8),
                    (&env.a.user, Type::INT8),
                    (&operation_hex(op), Type::TEXT),
                ],
            )
            .await
            .unwrap(),
            1
        );
        tx.record_submission().await.unwrap();
        assert!(matches!(
            tx.commit_outcome(op, ()).await,
            CommandOutcome::Committed(())
        ));
        assert_eq!(
            env.pool.lookup_submission(&mb, op).await.unwrap(),
            OperationLookup::Committed
        );
        assert_eq!(
            env.pool
                .lookup_submission(&mb, OperationId([0xee; 16]))
                .await
                .unwrap(),
            OperationLookup::Absent
        );
        for (actor, mailbox) in [
            (env.b.user, env.b.mailbox),
            (env.b.user, env.a.mailbox),
            (env.a.user, env.b.mailbox),
        ] {
            let other = mint::mailbox(
                setjoin_pg_mint::AUTHORITY,
                ActorId::new(actor).unwrap(),
                MailboxId::new(mailbox).unwrap(),
                Generation(1),
            );
            assert_eq!(
                env.pool.lookup_submission(&other, op).await.unwrap(),
                OperationLookup::Absent,
                "a matching operation ID is insufficient under another actor or mailbox"
            );
        }

        let audit_sql = "SELECT EXISTS(SELECT 1 FROM mailbox_audit_log \
                         WHERE mailbox_id = $1 AND actor_user_id = $2 \
                         AND details->>'operation' = $3 AND action = 'test_command')";
        let op_hex = operation_hex(request.operation);
        let own_audit: bool = env
            .pool
            .run_mailbox_read_pipelined(
                &mb,
                audit_sql,
                &[
                    (&env.a.mailbox, Type::INT8),
                    (&env.a.user, Type::INT8),
                    (&op_hex, Type::TEXT),
                ],
            )
            .await
            .unwrap()[0]
            .get(0);
        let foreign_audit: bool = env
            .pool
            .run_mailbox_read_pipelined(
                &env.b.mailbox_cap(),
                audit_sql,
                &[
                    (&env.b.mailbox, Type::INT8),
                    (&env.b.user, Type::INT8),
                    (&op_hex, Type::TEXT),
                ],
            )
            .await
            .unwrap()[0]
            .get(0);
        assert!(own_audit);
        assert!(!foreign_audit);
        env.owner
            .execute(
                "DELETE FROM rust_operation_receipts WHERE operation_id=$1::text::uuid",
                &[&submission_uuid(env, op).await],
            )
            .await
            .unwrap();
    })
    .await;
}

#[tokio::test]
async fn command_helper_refuses_a_different_envelope_authority() {
    with_env("command_authority", async |env: &Env| {
        let mb = env.a.mailbox_cap();
        let request = envelope(env.b.mailbox_cap().authority());
        let message = env.a.message;
        let outcome = env
            .pool
            .run_mailbox_write(&request, &mb, deadline(), async move |tx| {
                let mailbox_id = tx.mailbox().get();
                tx.execute(
                    "UPDATE messages SET is_read = TRUE WHERE mailbox_id = $1 AND id = $2",
                    &[(&mailbox_id, Type::INT8), (&message, Type::INT8)],
                )
                .await
            })
            .await;
        assert!(
            matches!(outcome, CommandOutcome::RolledBack(Rejection::Authority(_))),
            "{outcome:?}"
        );
        assert!(!env.is_read(message).await);
    })
    .await;
}

struct Env {
    owner: Client,
    pool: AppPool,
    a: Tenant,
    b: Tenant,
}

static NEXT_OPERATION: AtomicU8 = AtomicU8::new(1);

fn envelope(authority: AuthorityKey) -> CommandEnvelope<()> {
    CommandEnvelope {
        operation: OperationId([NEXT_OPERATION.fetch_add(1, Ordering::Relaxed); 16]),
        authority,
        binding: accepted_contract(),
        payload_digest: Digest([7; 32]),
        command: (),
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

fn owner_dsn() -> Option<String> {
    ["TEST_DB_DSN", "DB_DSN"]
        .iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
}

fn require_db() -> bool {
    std::env::var("REQUIRE_DB").as_deref() == Ok("1")
}

fn skip_or_fail(test: &str, reason: &str) -> Option<Env> {
    if require_db() {
        panic!("REQUIRE_DB=1 but {test} cannot reach its database: {reason}");
    }
    // Straight to stderr, past libtest's capture, so the guard counts it.
    use std::io::Write;
    let line =
        format!("SETJOIN-PG-DB-SKIP (reason={reason}) test={test} — DB-backed pool test NOT run\n");
    let _ = std::io::stderr().lock().write_all(line.as_bytes());
    None
}

async fn connect(dsn: &str) -> Result<Client, tokio_postgres::Error> {
    let (client, connection) = tokio_postgres::connect(dsn, NoTls).await?;
    tokio::spawn(connection);
    Ok(client)
}

fn app_dsn(owner: &str) -> String {
    if let Ok(v) = std::env::var("DB_APP_DSN") {
        if !v.is_empty() {
            return v;
        }
    }
    let mut config: tokio_postgres::Config = owner.parse().expect("owner DSN parses");
    config.user("setjoin_app");
    let host = match &config.get_hosts()[0] {
        tokio_postgres::config::Host::Tcp(h) => h.clone(),
        #[allow(unreachable_patterns)]
        _ => "127.0.0.1".into(),
    };
    format!(
        "host={host} port={} dbname={} user=setjoin_app",
        config.get_ports().first().copied().unwrap_or(5432),
        config.get_dbname().unwrap_or("mailserver_test"),
    )
}

async fn tenant(owner: &Client, label: &str) -> Tenant {
    let mailbox: i64 = owner
        .query_one("SELECT mk_account($1)", &[&label])
        .await
        .expect("mk_account")
        .get(0);
    let user: i64 = owner
        .query_one("SELECT user_id FROM mailboxes WHERE id = $1", &[&mailbox])
        .await
        .unwrap()
        .get(0);
    let tag: i64 = owner
        .query_one("SELECT get_tag_id('Inbox', $1)", &[&mailbox])
        .await
        .unwrap()
        .get(0);
    let hdr = format!("{label}-m1");
    let row = owner
        .query_one(
            "INSERT INTO messages (mailbox_id, folder_id, imap_uid, message_id, subject, from_addr, \
             to_addrs, cc_addrs, size_bytes, thread_id, raw_ref, received_at, is_read) \
             VALUES ($1, $2, 1, $3, 'subject', (SELECT email FROM mailboxes WHERE id=$1), \
             '[{\"email\":\"recipient@outside.test\"}]'::jsonb, '[]'::jsonb, 10, \
             'thr-' || $3, 'raw-' || $3, now(), FALSE) RETURNING id, received_at::text",
            &[&mailbox, &tag, &hdr],
        )
        .await
        .expect("insert message");
    let message: i64 = row.get(0);
    let received: String = row.get(1);
    owner
        .execute(
            "SELECT tag_message($1, $2::text::timestamptz, 'Inbox', $3, 'deliver', TRUE)",
            &[&message, &received, &mailbox],
        )
        .await
        .expect("tag_message");
    Tenant {
        mailbox,
        user,
        message,
    }
}

async fn setup(test: &str) -> Option<Env> {
    let Some(dsn) = owner_dsn() else {
        return skip_or_fail(test, "no-dsn");
    };
    let owner = match connect(&dsn).await {
        Ok(c) => c,
        Err(e) => return skip_or_fail(test, &format!("owner-connect-failed: {e}")),
    };
    // Non-vacuity: FORCE RLS must be on, and the pool's role constrained.
    let forced: bool = owner
        .query_one(
            "SELECT bool_and(relforcerowsecurity) FROM pg_class \
             WHERE relnamespace = 'public'::regnamespace AND relname IN ('messages','message_tags')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        forced,
        "V004 FORCE ROW LEVEL SECURITY missing; load scripts/load-test-schema.sh"
    );

    let app = app_dsn(&dsn);
    let probe = match connect(&app).await {
        Ok(c) => c,
        Err(e) => return skip_or_fail(test, &format!("app-role-connect-failed: {e}")),
    };
    let row = probe
        .query_one(
            "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user",
            &[],
        )
        .await
        .unwrap();
    let (sup, bypass): (bool, bool) = (row.get(0), row.get(1));
    assert!(
        !sup && !bypass,
        "pool credential must be a constrained role (super={sup} bypassrls={bypass})"
    );
    let pool = AppPool::from_dsn(&app, 1).expect("app pool");
    let pid = std::process::id();
    let a = tenant(&owner, &format!("rp07x-{test}-a-{pid}")).await;
    let b = tenant(&owner, &format!("rp07x-{test}-b-{pid}")).await;
    assert_ne!(
        a.mailbox, a.user,
        "fixtures must keep user_id != mailbox_id"
    );
    Some(Env { owner, pool, a, b })
}

/// Runs `f` against fresh fixtures and always tears them down (mk_account
/// commits real rows; leaked users would skew org-wide pgTAP counts), then
/// re-raises any assertion failure.
async fn with_env(test: &str, f: impl AsyncFnOnce(&Env)) {
    let Some(env) = setup(test).await else {
        return;
    };
    let result = AssertUnwindSafe(f(&env)).catch_unwind().await;
    env.teardown().await;
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

impl Env {
    async fn teardown(self) {
        let mbs = vec![self.a.mailbox, self.b.mailbox];
        let users = vec![self.a.user, self.b.user];
        let o = &self.owner;
        o.batch_execute("BEGIN; SET LOCAL session_replication_role = replica")
            .await
            .unwrap();
        o.execute(
            "DELETE FROM mailbox_audit_log WHERE mailbox_id = ANY($1)",
            &[&mbs],
        )
        .await
        .unwrap();
        o.batch_execute("COMMIT").await.unwrap();
        // Release partition locks before FK cascades. Keep FK triggers active
        // so membership UID ledgers and all other fixture children disappear.
        o.execute("DELETE FROM messages WHERE mailbox_id = ANY($1)", &[&mbs])
            .await
            .unwrap();
        o.batch_execute("BEGIN").await.unwrap();
        o.execute("DELETE FROM mailboxes WHERE id = ANY($1)", &[&mbs])
            .await
            .unwrap();
        o.execute("DELETE FROM users WHERE id = ANY($1)", &[&users])
            .await
            .unwrap();
        o.batch_execute("COMMIT").await.unwrap();
        let orphaned: bool = o
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM imap_membership_uid_ledger l \
                 WHERE NOT EXISTS(SELECT 1 FROM tags t WHERE t.id=l.tag_id))",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert!(
            !orphaned,
            "fixture cleanup must preserve UID-ledger foreign keys for dump/restore"
        );
    }

    async fn is_read(&self, message: i64) -> bool {
        self.owner
            .query_one("SELECT is_read FROM messages WHERE id = $1", &[&message])
            .await
            .unwrap()
            .get(0)
    }
}

fn ids(tx_rows: &[setjoin_pg::Row]) -> Vec<i64> {
    tx_rows.iter().map(|r| r.get::<_, i64>(0)).collect()
}

#[tokio::test]
async fn own_mailbox_rows_are_visible_through_the_pool() {
    with_env("own_visible", async |env: &Env| {
        let mb = env.a.mailbox_cap();
        let target = env.a.message;
        let out = env
            .pool
            .run_mailbox_write(
                &envelope(mb.authority()),
                &mb,
                deadline(),
                async move |tx| {
                    tx.query(
                        "SELECT id FROM messages WHERE id = $1",
                        &[(&target, Type::INT8)],
                    )
                    .await
                },
            )
            .await;
        match out {
            CommandOutcome::Committed(rows) => assert_eq!(ids(&rows), vec![target]),
            other => panic!("expected committed read, got {other:?}"),
        }
    })
    .await;
}

#[tokio::test]
async fn cross_mailbox_read_returns_no_rows() {
    with_env("cross_read", async |env: &Env| {
        let mb = env.a.mailbox_cap();
        let foreign = env.b.message;
        let own = env.a.message;
        let out = env
            .pool
            .run_mailbox_write(
                &envelope(mb.authority()),
                &mb,
                deadline(),
                async move |tx| {
                    let by_id = tx
                        .query(
                            "SELECT id FROM messages WHERE id = $1",
                            &[(&foreign, Type::INT8)],
                        )
                        .await?;
                    // No ownership predicate at all: RLS still confines it to A.
                    let all = tx
                        .query(
                            "SELECT id FROM messages WHERE id = ANY($1)",
                            &[(&vec![own, foreign], Type::INT8_ARRAY)],
                        )
                        .await?;
                    let tags = tx
                        .query(
                            "SELECT message_id FROM message_tags WHERE message_id = $1",
                            &[(&foreign, Type::INT8)],
                        )
                        .await?;
                    Ok::<_, StatementFailure>((ids(&by_id), ids(&all), tags.len()))
                },
            )
            .await;
        match out {
            CommandOutcome::Committed((by_id, all, tags)) => {
                assert!(by_id.is_empty(), "foreign message visible: {by_id:?}");
                assert_eq!(all, vec![own]);
                assert_eq!(tags, 0, "foreign message_tags visible");
            }
            other => panic!("expected committed read, got {other:?}"),
        }
    })
    .await;
}

#[tokio::test]
async fn cross_mailbox_update_changes_nothing() {
    with_env("cross_update", async |env: &Env| {
        let mb = env.a.mailbox_cap();
        let foreign = env.b.message;
        let out = env
            .pool
            .run_mailbox_write(
                &envelope(mb.authority()),
                &mb,
                deadline(),
                async move |tx| {
                    tx.execute(
                        "UPDATE messages SET is_read = TRUE WHERE id = $1",
                        &[(&foreign, Type::INT8)],
                    )
                    .await
                },
            )
            .await;
        match out {
            CommandOutcome::Committed(n) => assert_eq!(n, 0, "foreign row updated"),
            other => panic!("expected committed no-op, got {other:?}"),
        }
        assert!(!env.is_read(env.b.message).await, "foreign message changed");
    })
    .await;
}

#[tokio::test]
async fn cross_mailbox_insert_is_refused_and_rolled_back() {
    with_env("cross_insert", async |env: &Env| {
        let mb = env.a.mailbox_cap();
        let foreign_mailbox = env.b.mailbox;
        let own = env.a.message;
        let out = env
            .pool
            .run_mailbox_write(&envelope(mb.authority()), &mb, deadline(), async move |tx| {
                // An own-row write first: it must not survive the refused insert.
                let n = tx
                    .execute(
                        "UPDATE messages SET is_read = TRUE WHERE id = $1",
                        &[(&own, Type::INT8)],
                    )
                    .await?;
                assert_eq!(n, 1, "own row not writable (scope missing?)");
                tx.execute(
                    "INSERT INTO messages (mailbox_id, imap_uid, message_id, subject, from_addr, to_addrs, \
                     cc_addrs, size_bytes, thread_id, raw_ref, received_at, is_read) \
                     VALUES ($1, 99, 'rp07x-forged', 's', 'x@ext.test', '[]'::jsonb, '[]'::jsonb, 1, 't', 'r', now(), FALSE)",
                    &[(&foreign_mailbox, Type::INT8)],
                )
                .await
            })
            .await;
        match &out {
            CommandOutcome::RolledBack(Rejection::Statement(f)) => {
                assert_eq!(f.sqlstate.as_deref(), Some("42501"), "{f:?}")
            }
            other => panic!("expected RLS refusal, got {other:?}"),
        }
        assert_eq!(out.recovery(), RecoveryAction::ReturnRejected);
        assert!(
            !env.is_read(env.a.message).await,
            "own write survived a rollback"
        );
        let forged: i64 = env
            .owner
            .query_one(
                "SELECT count(*) FROM messages WHERE message_id = 'rp07x-forged'",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(forged, 0);
    })
    .await;
}

#[tokio::test]
async fn request_owned_mailbox_cannot_redirect_the_scope() {
    with_env("redirect", async |env: &Env| {
        // The envelope claims mailbox B; the authenticated session is A.
        let mb = env.a.mailbox_cap();
        let forged = envelope(env.b.mailbox_cap().authority());
        let out = env
            .pool
            .run_mailbox_write(
                &forged,
                &mb,
                deadline(),
                async move |_tx| -> Result<(), ()> { unreachable!("body must not run") },
            )
            .await;
        assert!(
            matches!(
                out,
                CommandOutcome::RolledBack(Rejection::Authority(LifecycleError::Contract(_)))
            ),
            "{out:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn commit_persists_and_scope_does_not_leak_to_the_next_transaction() {
    with_env("commit_noleak", async |env: &Env| {
        let mb = env.a.mailbox_cap();
        let own = env.a.message;
        let out = env
            .pool
            .run_mailbox_write(
                &envelope(mb.authority()),
                &mb,
                deadline(),
                async move |tx| {
                    let mailbox = tx.mailbox().get();
                    tx.execute(
                        "UPDATE messages SET is_read = TRUE WHERE id = $1 AND mailbox_id = $2",
                        &[(&own, Type::INT8), (&mailbox, Type::INT8)],
                    )
                    .await
                },
            )
            .await;
        assert!(matches!(out, CommandOutcome::Committed(1)), "{out:?}");
        assert_eq!(out.recovery(), RecoveryAction::ReadAcceptedResult);
        assert!(env.is_read(own).await);

        // Pool of one: the same server connection now runs B's command and must
        // see neither A's GUC nor A's rows.
        let mb_b = env.b.mailbox_cap();
        let a_msg = env.a.message;
        let out = env
            .pool
            .run_mailbox_write(
                &envelope(mb_b.authority()),
                &mb_b,
                deadline(),
                async move |tx| {
                    let scope = tx
                        .query(
                            "SELECT current_setting('app.current_mailbox_id', true)",
                            &[],
                        )
                        .await?;
                    let rows = tx
                        .query(
                            "SELECT id FROM messages WHERE id = $1",
                            &[(&a_msg, Type::INT8)],
                        )
                        .await?;
                    Ok::<_, StatementFailure>((scope[0].get::<_, Option<String>>(0), rows.len()))
                },
            )
            .await;
        match out {
            CommandOutcome::Committed((scope, n)) => {
                assert_eq!(scope, Some(env.b.mailbox.to_string()));
                assert_eq!(n, 0);
            }
            other => panic!("{other:?}"),
        }
    })
    .await;
}

#[tokio::test]
async fn body_error_rolls_back_every_write() {
    with_env("body_error", async |env: &Env| {
        let mb = env.a.mailbox_cap();
        let own = env.a.message;
        let out = env
            .pool
            .run_mailbox_write(
                &envelope(mb.authority()),
                &mb,
                deadline(),
                async move |tx| {
                    let n = tx
                        .execute(
                            "UPDATE messages SET is_read = TRUE WHERE id = $1",
                            &[(&own, Type::INT8)],
                        )
                        .await
                        .map_err(|_| "statement")?;
                    assert_eq!(n, 1, "own row not writable (scope missing?)");
                    Err::<(), _>("audit failed")
                },
            )
            .await;
        assert!(
            matches!(
                out,
                CommandOutcome::RolledBack(Rejection::Body("audit failed"))
            ),
            "{out:?}"
        );
        assert!(!env.is_read(own).await, "write survived body rollback");
    })
    .await;
}

#[tokio::test]
async fn swallowed_statement_error_cannot_commit() {
    with_env("swallowed", async |env: &Env| {
        let mb = env.a.mailbox_cap();
        let own = env.a.message;
        let out = env
            .pool
            .run_mailbox_write(
                &envelope(mb.authority()),
                &mb,
                deadline(),
                async move |tx| {
                    let n = tx
                        .execute(
                            "UPDATE messages SET is_read = TRUE WHERE id = $1",
                            &[(&own, Type::INT8)],
                        )
                        .await;
                    assert_eq!(n, Ok(1), "own row not writable (scope missing?)");
                    let _ = tx.query("SELECT 1/0", &[]).await; // error ignored by the body
                    Ok::<_, ()>(())
                },
            )
            .await;
        match out {
            CommandOutcome::RolledBack(Rejection::Statement(f)) => {
                assert_eq!(f.sqlstate.as_deref(), Some("22012"))
            }
            other => panic!("{other:?}"),
        }
        assert!(!env.is_read(own).await);
    })
    .await;
}

#[tokio::test]
async fn set_role_is_refused_before_reaching_the_server() {
    with_env("set_role", async |env: &Env| {
        let mb = env.a.mailbox_cap();
        let out = env
            .pool
            .run_mailbox_write(
                &envelope(mb.authority()),
                &mb,
                deadline(),
                async move |tx| {
                    let refused = tx.execute("SET ROLE setjoin_worker", &[]).await;
                    let role = tx.query("SELECT current_user::text", &[]).await;
                    Ok::<_, ()>((refused.is_err(), role.is_err()))
                },
            )
            .await;
        match out {
            CommandOutcome::RolledBack(Rejection::Statement(f)) => {
                assert_eq!(f.sqlstate, None);
                assert!(f.message.contains("refused by executor"), "{f:?}");
            }
            other => panic!("{other:?}"),
        }
    })
    .await;
}

#[tokio::test]
async fn lost_connection_during_commit_is_unknown_not_success() {
    with_env("lost_commit", async |env: &Env| {
        let mb = env.a.mailbox_cap();
        let own = env.a.message;
        let operation_envelope = envelope(mb.authority());
        let owner = &env.owner;
        let out = env
            .pool
            .run_mailbox_write(&operation_envelope, &mb, deadline(), async move |tx| {
                let n = tx
                    .execute(
                        "UPDATE messages SET is_read = TRUE WHERE id = $1",
                        &[(&own, Type::INT8)],
                    )
                    .await
                    .map_err(|_| ())?;
                assert_eq!(n, 1, "own row not writable (scope missing?)");
                let pid: i32 = tx
                    .query("SELECT pg_backend_pid()", &[])
                    .await
                    .map_err(|_| ())?[0]
                    .get(0);
                // The server connection dies after the body and before COMMIT's reply.
                owner
                    .execute("SELECT pg_terminate_backend($1)", &[&pid])
                    .await
                    .map_err(|_| ())?;
                tokio::time::sleep(Duration::from_millis(200)).await;
                Ok::<_, ()>(())
            })
            .await;
        match out {
            CommandOutcome::Unknown { operation } => {
                assert_eq!(operation, operation_envelope.operation)
            }
            other => panic!("expected Unknown, got {other:?}"),
        }
        assert_eq!(out.recovery(), RecoveryAction::LookupUnderCurrentAuthority);

        // The quarantined connection is gone; the pool serves a fresh one.
        let out = env
            .pool
            .run_mailbox_write(
                &envelope(mb.authority()),
                &mb,
                deadline(),
                async move |tx| tx.query("SELECT 1", &[]).await.map(|r| r.len()),
            )
            .await;
        assert!(matches!(out, CommandOutcome::Committed(1)), "{out:?}");
    })
    .await;
}

/// Compile-time proof: `run_mailbox_write` stays `Send` (spawnable on a
/// multi-thread runtime) while the body borrows from the caller's stack.
#[allow(dead_code)]
fn run_future_is_send(pool: AppPool, mb: VerifiedMailbox, borrowed: &str) {
    fn is_send<T: Send>(_: T) {}
    is_send(async move {
        let env = envelope(mb.authority());
        pool.run_mailbox_write(&env, &mb, deadline(), async |tx| {
            let len = borrowed.len() as i64;
            tx.execute("SELECT $1", &[(&len, Type::INT8)]).await
        })
        .await
    });
}

// ── run_mailbox_read_pipelined (#216): one READ ONLY scoped transaction ──

#[tokio::test]
async fn scoped_read_sees_own_rows_and_never_a_foreign_one() {
    with_env("scoped_read_scope", async |env: &Env| {
        let mb = env.a.mailbox_cap();
        let (own, foreign) = (env.a.message, env.b.message);
        let rows = env
            .pool
            .run_mailbox_read_pipelined(
                &mb,
                "SELECT id FROM messages WHERE id = ANY($1)",
                &[(&vec![own, foreign], Type::INT8_ARRAY)],
            )
            .await
            .expect("scoped read");
        assert_eq!(ids(&rows), vec![own]);
        let scope = env
            .pool
            .run_mailbox_read_pipelined(
                &mb,
                "SELECT current_setting('app.current_mailbox_id', true)",
                &[],
            )
            .await
            .expect("scope probe");
        assert_eq!(
            scope[0].get::<_, Option<String>>(0),
            Some(env.a.mailbox.to_string())
        );
        // Pool of one: the scope is transaction-local and gone afterwards.
        let after = env
            .pool
            .run_public_read_pipelined(
                "SELECT current_setting('app.current_mailbox_id', true)",
                &[],
            )
            .await
            .expect("autocommit probe");
        assert!(matches!(
            after[0].get::<_, Option<String>>(0).as_deref(),
            None | Some("")
        ));
    })
    .await;
}

#[tokio::test]
async fn scoped_read_cannot_write() {
    with_env("scoped_read_ro", async |env: &Env| {
        let mb = env.a.mailbox_cap();
        let own = env.a.message;
        // A SELECT that calls a writing reducer helper: the READ ONLY
        // transaction refuses it on the server (SQLSTATE 25006).
        let mailbox = env.a.mailbox;
        let err = env
            .pool
            .run_mailbox_read_pipelined(
                &mb,
                "SELECT bump_tag_mailbox_state($1)",
                &[(&mailbox, Type::INT8)],
            )
            .await
            .expect_err("a writing function is refused");
        assert_eq!(err.sqlstate.as_deref(), Some("25006"), "{err:?}");
        let refused = env
            .pool
            .run_mailbox_read_pipelined(
                &mb,
                "UPDATE messages SET is_read = TRUE WHERE id = $1",
                &[(&own, Type::INT8)],
            )
            .await
            .expect_err("non-SELECT refused");
        assert_eq!(refused.sqlstate, None, "refused before reaching the server");
        assert!(!env.is_read(own).await);
        // The connection is healthy for the next caller.
        let rows = env
            .pool
            .run_mailbox_read_pipelined(&mb, "SELECT 1::int8", &[])
            .await
            .expect("pool usable after a refused write");
        assert_eq!(ids(&rows), vec![1]);
    })
    .await;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommitCut {
    BeforeCommit,
    AfterCommit,
}

/// A one-connection wire proxy that cuts exactly at COMMIT. For the
/// committed case, PostgreSQL's CommandComplete is intercepted before it
/// reaches the client; for the absent case, COMMIT never reaches PostgreSQL.
async fn commit_cut_proxy(
    dsn: &str,
    cut: CommitCut,
) -> (String, JoinHandle<io::Result<CommitCut>>) {
    let config: tokio_postgres::Config = dsn.parse().unwrap();
    let host = match config.get_hosts().first() {
        Some(tokio_postgres::config::Host::Tcp(host)) => host.clone(),
        None => "127.0.0.1".into(),
        _ => panic!("commit-loss test needs a TCP DB_APP_DSN"),
    };
    let port = *config.get_ports().first().unwrap_or(&5432);
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let mut proxied = format!("host=127.0.0.1 port={proxy_port}");
    // Reconstruct a libpq DSN so URI and keyword inputs both work; never
    // print it, since it can contain the app credential.
    let mut add = |key: &str, value: &str| {
        let escaped = value.replace('\\', "\\\\").replace('\'', "\\'");
        proxied.push_str(&format!(" {key}='{escaped}'"));
    };
    if let Some(user) = config.get_user() {
        add("user", user);
    }
    if let Some(password) = config.get_password() {
        add(
            "password",
            std::str::from_utf8(password).expect("DB password is not UTF-8"),
        );
    }
    if let Some(database) = config.get_dbname() {
        add("dbname", database);
    }
    if let Some(options) = config.get_options() {
        add("options", options);
    }

    let task = tokio::spawn(async move {
        let (client, _) = listener.accept().await?;
        let server = TcpStream::connect((host.as_str(), port)).await?;
        let (mut client_read, mut client_write) = client.into_split();
        let (mut server_read, mut server_write) = server.into_split();

        // The first PostgreSQL packet is a length-prefixed startup packet,
        // without a message tag; the pool uses NoTls.
        let startup_len = client_read.read_u32().await?;
        if !(8..=65_536).contains(&startup_len) {
            return Err(io::Error::other("invalid PostgreSQL startup packet"));
        }
        let mut startup = vec![0; startup_len as usize - 4];
        client_read.read_exact(&mut startup).await?;
        server_write.write_u32(startup_len).await?;
        server_write.write_all(&startup).await?;

        let requests = async {
            loop {
                let tag = client_read.read_u8().await?;
                let len = client_read.read_u32().await?;
                if !(4..=1_048_576).contains(&len) {
                    return Err(io::Error::other("invalid PostgreSQL request"));
                }
                let mut body = vec![0; len as usize - 4];
                client_read.read_exact(&mut body).await?;
                if tag == b'Q' && body == b"COMMIT\0" && cut == CommitCut::BeforeCommit {
                    return Ok(CommitCut::BeforeCommit);
                }
                server_write.write_u8(tag).await?;
                server_write.write_u32(len).await?;
                server_write.write_all(&body).await?;
            }
        };
        let responses = async {
            loop {
                let tag = server_read.read_u8().await?;
                let len = server_read.read_u32().await?;
                if !(4..=1_048_576).contains(&len) {
                    return Err(io::Error::other("invalid PostgreSQL response"));
                }
                let mut body = vec![0; len as usize - 4];
                server_read.read_exact(&mut body).await?;
                if tag == b'C' && body == b"COMMIT\0" && cut == CommitCut::AfterCommit {
                    return Ok(CommitCut::AfterCommit);
                }
                client_write.write_u8(tag).await?;
                client_write.write_u32(len).await?;
                client_write.write_all(&body).await?;
            }
        };
        tokio::select! { result = requests => result, result = responses => result }
    });
    (proxied, task)
}

#[tokio::test]
async fn foundation_receipt_resolves_real_commit_loss_without_replaying_command() {
    with_env("receipt_commit_loss", async |env: &Env| {
        let mb = env.a.mailbox_cap();
        for cut in [CommitCut::BeforeCommit, CommitCut::AfterCommit] {
            let request = envelope(mb.authority());
            let (dsn, proxy) = commit_cut_proxy(&std::env::var("DB_WORKER_DSN").unwrap(), cut).await;
            let pool = WorkerPool::from_dsn(&dsn, 1).unwrap();
            let op = request.operation;
            let mut tx = pending_submission(&pool, &mb, op, env.a.message).await;
            tx.record_submission().await.unwrap();
            let result = tx.commit_outcome(op, ()).await;
            assert!(
                matches!(result, CommandOutcome::Unknown { operation } if operation == request.operation),
                "{result:?}"
            );
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(10), proxy)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap(),
                cut
            );
            let lookup = env
                .pool
                .lookup_submission(&mb, request.operation)
                .await
                .unwrap();
            assert_eq!(
                lookup,
                if cut == CommitCut::BeforeCommit {
                    OperationLookup::Absent
                } else {
                    OperationLookup::Committed
                }
            );
            assert_eq!(
                scheduled_count(env).await,
                i64::from(cut == CommitCut::AfterCommit)
            );
            env.owner
                .execute(
                    "DELETE FROM rust_operation_receipts WHERE operation_id=$1::text::uuid",
                    &[&submission_uuid(env, op).await],
                )
                .await
                .unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn foundation_receipt_lookup_waits_for_in_flight_commit() {
    with_env("receipt_inflight", async |env: &Env| {
        let mb = env.a.mailbox_cap();
        let request = envelope(mb.authority());
        let operation = request.operation;
        let blocker = env.a.mailbox + 9_000_000_000_i64;
        // A pool may default to REPEATABLE READ. The lookup still has to take
        // its receipt snapshot after the in-flight writer has finished.
        let base_dsn = app_dsn(&owner_dsn().unwrap());
        let dsn = if base_dsn.starts_with("postgres://") || base_dsn.starts_with("postgresql://") {
            let separator = if base_dsn.contains('?') { '&' } else { '?' };
            format!("{base_dsn}{separator}options=-c%20default_transaction_isolation%3Drepeatable%5C%20read")
        } else {
            format!("{base_dsn} options='-c default_transaction_isolation=repeatable\\\\ read'")
        };
        let lookup_pool = AppPool::from_dsn(&dsn, 1).unwrap();
        let isolation = lookup_pool
            .run_public_read_pipelined("SELECT current_setting('transaction_isolation')", &[])
            .await
            .unwrap();
        assert_eq!(isolation[0].get::<_, String>(0), "repeatable read");
        env.owner
            .query_one("SELECT pg_advisory_lock($1)", &[&blocker])
            .await
            .unwrap();

        let pool = submission_pool();
        let task_mb = mb.clone();
        let message = env.a.message;
        let task = tokio::spawn(async move {
            let mut tx = pending_submission(&pool, &task_mb, operation, message).await;
            tx.record_submission().await.unwrap();
            tx.query(
                "SELECT pg_advisory_xact_lock($1::bigint)::text /* gofree-t6-lookup-race */",
                &[(&blocker, Type::INT8)],
            ).await.unwrap();
            tx.commit_outcome(operation, 1).await
        });

        // Wait until the command is inside its statement, with its receipt
        // uncommitted. The advisory lock is only a test barrier.
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let waiting: bool = env
                    .owner
                    .query_one(
                        "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() \
                         AND wait_event = 'advisory' AND query LIKE '%gofree-t6-lookup-race%')",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if waiting {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("command did not reach the test barrier");

        let mut lookup = Box::pin(lookup_pool.lookup_submission(&mb, operation));
        let early = tokio::time::timeout(Duration::from_millis(500), &mut lookup).await;
        env.owner
            .query_one("SELECT pg_advisory_unlock($1)", &[&blocker])
            .await
            .unwrap();
        let committed = task.await.unwrap();
        let was_early = early.is_ok();
        let lookup_result = match early {
            Ok(result) => result,
            Err(_) => lookup.await,
        };

        assert!(
            matches!(committed, CommandOutcome::Committed(1)),
            "{committed:?}"
        );
        assert!(
            !was_early,
            "lookup answered before the in-flight transaction resolved"
        );
        assert_eq!(lookup_result.unwrap(), OperationLookup::Committed);
        assert_eq!(scheduled_count(env).await, 1);
        env.owner
            .execute(
                "DELETE FROM rust_operation_receipts WHERE operation_id=$1::text::uuid",
                &[&submission_uuid(env, operation).await],
            )
            .await
            .unwrap();
    })
    .await;
}

#[tokio::test]
async fn auth_crypto_context_is_local_on_commit_and_rollback() {
    static AUDIT_GUC_READ: SqlContract = SqlContract {
        id: "test.auth_crypto_context_read",
        domain: "test",
        sql: "SELECT current_setting('app.encryption_key',true),current_setting('app.audit_hmac_key',true)",
        params: &[],
        columns: &[],
        scope: SqlScope::UserScoped,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static DIV_ZERO: SqlContract = SqlContract {
        id: "test.auth_crypto_context_div_zero",
        domain: "test",
        sql: "SELECT 1/0",
        params: &[],
        columns: &[],
        scope: SqlScope::UserScoped,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };

    with_env("idlogin3_crypto_context", async |env: &Env| {
        let encryption = "33".repeat(32);
        let hmac = "44".repeat(32);
        let pool = env
            .pool
            .clone()
            .with_audit_keys(encryption.clone(), hmac.clone());
        let auth_db = AuthDb::app_only(pool.clone());
        let actor = ActorId::new(env.a.user).unwrap();
        let outcome = auth_db
            .run_user_command_contract(actor, OperationId([33; 16]), &AUDIT_GUC_READ, &[], |rows| {
                Ok((
                    rows[0].get::<_, Option<String>>(0),
                    rows[0].get::<_, Option<String>>(1),
                ))
            })
            .await;
        assert!(
            matches!(
                outcome,
                CommandOutcome::Committed((Some(ref e), Some(ref h))) if e == &encryption && h == &hmac
            ),
            "{outcome:?}"
        );
        for rollback in [false, true] {
            if rollback {
                let outcome = auth_db
                    .run_user_command_contract(
                        actor,
                        OperationId([34; 16]),
                        &DIV_ZERO,
                        &[],
                        |_| Ok(()),
                    )
                    .await;
                assert!(
                    matches!(outcome, CommandOutcome::RolledBack(_)),
                    "{outcome:?}"
                );
            }
            let rows = env
                .pool
                .run_public_read_pipelined(
                    "SELECT NULLIF(current_setting('app.encryption_key',true),''),\
                            NULLIF(current_setting('app.audit_hmac_key',true),'')",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(
                rows[0].get::<_, Option<String>>(0),
                None,
                "encryption key leaked after transaction"
            );
            assert_eq!(
                rows[0].get::<_, Option<String>>(1),
                None,
                "audit key leaked after transaction"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn credential_proof_and_reducer_share_transaction_scope_and_snapshot() {
    static PROOF_READ: SqlContract = SqlContract {
        id: "test.credential_proof_read",
        domain: "test",
        sql: "SELECT txid_current(),current_setting('app.current_user_id'),current_setting('app.encryption_key')",
        params: &[],
        columns: &[],
        scope: SqlScope::UserScoped,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static PROOF_VERIFY: SqlContract = SqlContract {
        id: "test.credential_proof_verify",
        domain: "test",
        sql: "SELECT txid_current()=$1,current_setting('app.current_user_id')=$2,current_setting('app.encryption_key')=$3",
        params: &[Type::INT8, Type::TEXT, Type::TEXT],
        columns: &[],
        scope: SqlScope::UserScoped,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };

    with_env("credential_proof", async |env: &Env| {
        let user = env.a.user;
        let pool = env
            .pool
            .clone()
            .with_audit_keys("proof-key".into(), "proof-audit".into());
        let auth_db = AuthDb::app_only(pool.clone());
        let op = OperationId([0x34; 16]);
        let out = auth_db
            .run_user_proof_command_contract(
                ActorId::new(user).unwrap(),
                op,
                &PROOF_READ,
                &[],
                |rows| {
                    assert_eq!(rows[0].get::<_, String>(1), user.to_string());
                    assert_eq!(rows[0].get::<_, String>(2), "proof-key");
                    Ok(ProvenContract::new(&PROOF_VERIFY)
                        .bind(rows[0].get::<_, i64>(0), Type::INT8)
                        .bind(user.to_string(), Type::TEXT)
                        .bind("proof-key".to_owned(), Type::TEXT))
                },
                |rows| {
                    Ok(rows[0].get::<_, bool>(0)
                        && rows[0].get::<_, bool>(1)
                        && rows[0].get::<_, bool>(2))
                },
            )
            .await;
        assert!(matches!(out, CommandOutcome::Committed(true)), "{out:?}");
        let clean = env
            .pool
            .run_public_read_pipelined(
                "SELECT NULLIF(current_setting('app.current_user_id',true),''),\
                        NULLIF(current_setting('app.encryption_key',true),'')",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(clean[0].get::<_, Option<String>>(0), None);
        assert_eq!(clean[0].get::<_, Option<String>>(1), None);
    })
    .await;
}

#[tokio::test]
async fn async_credential_proof_keeps_the_user_fence_until_reducer_commit() {
    static LOCK_USER: SqlContract = SqlContract {
        id: "test.async_credential_proof_lock",
        domain: "test",
        sql: "SELECT txid_current() FROM users WHERE id=$1 FOR NO KEY UPDATE",
        params: &[Type::INT8],
        columns: &[],
        scope: SqlScope::UserScoped,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static VERIFY_TXID: SqlContract = SqlContract {
        id: "test.async_credential_proof_verify",
        domain: "test",
        sql: "SELECT txid_current()=$1",
        params: &[Type::INT8],
        columns: &[],
        scope: SqlScope::UserScoped,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };

    with_env("async_credential_proof", async |env: &Env| {
        let user = env.a.user;
        let auth_db = AuthDb::app_only(env.pool.clone());
        let out = auth_db
            .run_user_async_proof_command_contract_with_tail(
                ActorId::new(user).unwrap(),
                OperationId([0x35; 16]),
                &LOCK_USER,
                &[(&user, Type::INT8)],
                |rows| {
                    let transaction: i64 = rows[0].get(0);
                    async move {
                        env.owner
                            .batch_execute("BEGIN;SET LOCAL lock_timeout='50ms'")
                            .await
                            .unwrap();
                        let refusal = env
                            .owner
                            .execute(
                                "UPDATE users SET display_name='must-not-commit' WHERE id=$1",
                                &[&user],
                            )
                            .await
                            .unwrap_err();
                        assert_eq!(
                            refusal.as_db_error().map(|e| e.code().code()),
                            Some("55P03"),
                            "credential read must retain its fence across await"
                        );
                        env.owner.batch_execute("ROLLBACK").await.unwrap();
                        Ok(ProvenContract::new(&VERIFY_TXID).bind(transaction, Type::INT8))
                    }
                },
                |rows| Ok(rows[0].get::<_, bool>(0)),
                |_| std::future::ready(()),
            )
            .await;
        assert!(matches!(out, CommandOutcome::Committed(true)), "{out:?}");
    })
    .await;
}

#[tokio::test]
async fn protocol_tx_admits_clears_gucs_skips_receipts_reuses_on_error_and_drops_on_timeout() {
    static BAD_SET_ROLE: SqlContract = SqlContract {
        id: "test.proto_bad_set_role",
        domain: "test",
        sql: "SET ROLE setjoin_worker",
        params: &[],
        columns: &[],
        scope: SqlScope::WorkerBypass,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static BAD_SET_LOCAL: SqlContract = SqlContract {
        id: "test.proto_bad_set_local",
        domain: "test",
        sql: "SET LOCAL app.current_user_id = '1'",
        params: &[],
        columns: &[],
        scope: SqlScope::WorkerBypass,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static BAD_BEGIN: SqlContract = SqlContract {
        id: "test.proto_bad_begin",
        domain: "test",
        sql: "BEGIN; SELECT 1",
        params: &[],
        columns: &[],
        scope: SqlScope::WorkerBypass,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static PROBE_GUCS: SqlContract = SqlContract {
        id: "test.proto_probe_gucs",
        domain: "test",
        sql: "SELECT pg_backend_pid(), current_setting('app.current_user_id', true), current_setting('app.current_mailbox_id', true)",
        params: &[],
        columns: &[],
        scope: SqlScope::WorkerBypass,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static PROTO_DIV_ZERO: SqlContract = SqlContract {
        id: "test.proto_div_zero",
        domain: "test",
        sql: "SELECT 1/0",
        params: &[],
        columns: &[],
        scope: SqlScope::WorkerBypass,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static PROTO_PID: SqlContract = SqlContract {
        id: "test.proto_pid",
        domain: "test",
        sql: "SELECT pg_backend_pid()",
        params: &[],
        columns: &[],
        scope: SqlScope::WorkerBypass,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static PROTO_ROLLBACK_INSERT: SqlContract = SqlContract {
        id: "test.proto_rollback_insert",
        domain: "test",
        sql: "INSERT INTO rate_limit_counters (key, count) VALUES ($1, 1) RETURNING key",
        params: &[Type::TEXT],
        columns: &[],
        scope: SqlScope::WorkerBypass,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static PROTO_SLEEP: SqlContract = SqlContract {
        id: "test.proto_sleep",
        domain: "test",
        sql: "SELECT pg_sleep(5)",
        params: &[],
        columns: &[],
        scope: SqlScope::WorkerBypass,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };

    with_env("protocol_tx_473", async |env: &Env| {
        let auth_db = AuthDb::app_only(env.pool.clone());

        // 1. admit() refuses forbidden SQL before touching the server.
        for bad in [&BAD_SET_ROLE, &BAD_SET_LOCAL, &BAD_BEGIN] {
            let err = auth_db
                .run_protocol_tx_contract(bad, &[], |_| Ok(()))
                .await
                .expect_err("forbidden SQL must be refused");
            assert_eq!(err.sqlstate, None, "{}: {err:?}", bad.id);
            assert!(err.message.contains("refused by executor"), "{err:?}");
        }

        // 2. Prime the single-connection pool with a scoped transaction so we prove
        //    run_protocol_tx clears both user and mailbox GUCs inside its transaction
        //    and writes zero rows to public.rust_operation_receipts.
        let mb = env.a.mailbox_cap();
        let primed = env
            .pool
            .run_mailbox_write(&envelope(mb.authority()), &mb, deadline(), async |tx| {
                tx.query("SELECT 1", &[]).await.map(|r| r.len())
            })
            .await;
        assert!(matches!(primed, CommandOutcome::Committed(1)), "{primed:?}");

        let receipts_before: i64 = env
            .owner
            .query_one("SELECT count(*) FROM public.rust_operation_receipts", &[])
            .await
            .unwrap()
            .get(0);
        let (pid_ok, user_guc, mailbox_guc): (i32, String, String) = auth_db
            .run_protocol_tx_contract(&PROBE_GUCS, &[], |rows| {
                Ok((
                    rows[0].get::<_, i32>(0),
                    rows[0].get::<_, Option<String>>(1).unwrap_or_default(),
                    rows[0].get::<_, Option<String>>(2).unwrap_or_default(),
                ))
            })
            .await
            .expect("protocol tx commit");
        assert_eq!(
            user_guc, "",
            "app.current_user_id must be empty inside protocol tx"
        );
        assert_eq!(
            mailbox_guc, "",
            "app.current_mailbox_id must be empty inside protocol tx"
        );

        let receipts_after: i64 = env
            .owner
            .query_one("SELECT count(*) FROM public.rust_operation_receipts", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            receipts_after, receipts_before,
            "run_protocol_tx must write zero rust_operation_receipts rows"
        );

        // 3. SQL error rolls back cleanly and reuses the pooled connection (same backend PID).
        let sql_err = auth_db
            .run_protocol_tx_contract(&PROTO_DIV_ZERO, &[], |_| Ok(()))
            .await
            .expect_err("division by zero must fail");
        assert_eq!(sql_err.sqlstate.as_deref(), Some("22012"), "{sql_err:?}");
        let pid_after_sql_err: i32 = auth_db
            .run_protocol_tx_contract(&PROTO_PID, &[], |rows| Ok(rows[0].get(0)))
            .await
            .expect("pool usable after SQL error");
        assert_eq!(
            pid_after_sql_err, pid_ok,
            "SQL error must roll back cleanly and return connection to pool"
        );

        // 4. Decode error rolls back cleanly (writes do not commit) and reuses the pooled connection.
        //    `run_protocol_tx` clears tenant GUCs, so use a non-RLS table (`rate_limit_counters`)
        //    that `setjoin_app` is allowed to insert into without tenant GUCs.
        let rollback_key = format!("protocol_tx_473_rollback_{}", env.a.mailbox);
        let decode_err = auth_db
            .run_protocol_tx_contract(
                &PROTO_ROLLBACK_INSERT,
                &[(&rollback_key, Type::TEXT)],
                |_| -> Result<(), StatementFailure> {
                    Err(StatementFailure {
                        sqlstate: None,
                        hint: None,
                        message: "synthetic decode failure".into(),
                    })
                },
            )
            .await
            .expect_err("decode failure must roll back");
        assert_eq!(decode_err.message, "synthetic decode failure");
        let leaked_rows: i64 = env
            .owner
            .query_one(
                "SELECT count(*) FROM rate_limit_counters WHERE key = $1",
                &[&rollback_key],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            leaked_rows, 0,
            "decode failure must roll back the transaction"
        );
        let pid_after_decode_err: i32 = auth_db
            .run_protocol_tx_contract(&PROTO_PID, &[], |rows| Ok(rows[0].get(0)))
            .await
            .expect("pool usable after decode error");
        assert_eq!(
            pid_after_decode_err, pid_ok,
            "decode error must roll back cleanly and return connection to pool"
        );

        // 5. Timeout discards the connection without returning it to the pool (new backend PID).
        let short_pool = AppPool::from_dsn_with(
            &app_dsn(&owner_dsn().unwrap()),
            1,
            setjoin_pg::Timeouts {
                statement: Duration::from_millis(80),
                ..setjoin_pg::Timeouts::default()
            },
        )
        .expect("short-timeout pool");
        let short_auth_db = AuthDb::app_only(short_pool);
        let pid_before_timeout: i32 = short_auth_db
            .run_protocol_tx_contract(&PROTO_PID, &[], |rows| Ok(rows[0].get(0)))
            .await
            .expect("initial probe");
        let timeout_err = short_auth_db
            .run_protocol_tx_contract(&PROTO_SLEEP, &[], |_| Ok(()))
            .await
            .expect_err("sleeping query must time out");
        assert!(
            timeout_err.sqlstate.as_deref() == Some("57014")
                || timeout_err.message.contains("timed out"),
            "unexpected timeout error: {timeout_err:?}"
        );
        let pid_after_timeout: i32 = short_auth_db
            .run_protocol_tx_contract(&PROTO_PID, &[], |rows| Ok(rows[0].get(0)))
            .await
            .expect("pool opens fresh backend after discarding timed-out lease");
        assert_ne!(
            pid_after_timeout, pid_before_timeout,
            "timed-out connection must be dropped, never returned to the pool"
        );
    })
    .await;
}
