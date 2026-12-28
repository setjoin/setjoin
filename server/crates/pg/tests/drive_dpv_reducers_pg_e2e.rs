//! V023 live PostgreSQL tests. Only expired, untagged versions are committed as
//! fixtures. Roll back new WORM records and append-only audit entries with each test.

use futures_util::FutureExt;
use setjoin_contracts::{
    command::CommandEnvelope,
    ids::{ActorId, Digest, Generation, OperationId},
};
use setjoin_pg::{
    accepted_contract, mint, AppPool, CommandOutcome, Param, ReadWrite, Rejection, Type, UserTx,
    VerifiedUser, WorkerPool,
};
use std::{
    io::Write,
    panic::AssertUnwindSafe,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use tokio_postgres::{NoTls, Transaction};

const TIMEOUT: Duration = Duration::from_secs(10);
const SET_TAG: &str = "SELECT public.drive_version_set_delete_protection($1, $2, $3)";
const PRUNE: &str = "SELECT public.drive_version_prune($1, $2)";
const NEW_VERSION: &str = "INSERT INTO public.drive_file_versions
    (space_id, file_node_id, author_user_id, content_sha256, size_bytes)
    VALUES ($1, $2, $3, repeat('a', 64), 0) RETURNING id";

fn envelope(user: &VerifiedUser) -> CommandEnvelope<()> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut id = [0; 16];
    id[..8].copy_from_slice(&user.actor().get().to_be_bytes());
    id[8..].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    CommandEnvelope {
        operation: OperationId(id),
        authority: user.authority(),
        binding: accepted_contract(),
        payload_digest: Digest([0x23; 32]),
        command: (),
    }
}

struct Fixture {
    app: AppPool,
    owner: VerifiedUser,
    other: VerifiedUser,
    space: i64,
    plain: i64,
    held: i64,
    tagged_candidate: i64,
    control: i64,
    held_candidate: i64,
    attachment: i64,
    channel: i64,
}

async fn account(tx: &Transaction<'_>, label: &str) -> VerifiedUser {
    let mailbox: i64 = tx
        .query_one("SELECT public.mk_account($1)", &[&label])
        .await
        .unwrap()
        .get(0);
    let user: i64 = tx
        .query_one(
            "SELECT user_id FROM public.mailboxes WHERE id = $1",
            &[&mailbox],
        )
        .await
        .unwrap()
        .get(0);
    assert_ne!(user, mailbox);
    mint::user(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(user).unwrap(),
        Generation(1),
    )
}

async fn seed(tx: &Transaction<'_>, app: AppPool) -> Fixture {
    let owner = account(tx, "dpv-owner").await;
    let other = account(tx, "dpv-other").await;
    let actor = owner.actor().get();
    assert_ne!(owner.actor(), other.actor());

    // Seed the policy directly so the suite never flips global feature switches.
    let space: i64 = tx
        .query_one(
            "INSERT INTO public.drive_spaces
            (name, owner_user_id, classification, retention_days, worm_mode)
         VALUES ('DPV', $1, 'gxp', 30, 'compliance') RETURNING id",
            &[&actor],
        )
        .await
        .unwrap()
        .get(0);
    tx.execute(
        "INSERT INTO public.drive_space_members (space_id, user_id, role, granted_by)
         VALUES ($1, $2, 'manager', $2)",
        &[&space, &actor],
    )
    .await
    .unwrap();

    let file = async |name: &str| -> i64 {
        let node: i64 = tx
            .query_one(
                "INSERT INTO public.drive_nodes (space_id, kind, name, created_by)
                 VALUES ($1, 'file', $2, $3) RETURNING id",
                &[&space, &name, &actor],
            )
            .await
            .unwrap()
            .get(0);
        tx.execute(
            "INSERT INTO public.drive_files (node_id, space_id) VALUES ($1, $2)",
            &[&node, &space],
        )
        .await
        .unwrap();
        node
    };
    let plain = file("plain.bin").await;
    let held = file("held.bin").await;
    let expired = async |node: i64| -> i64 {
        tx.query_one(
            "INSERT INTO public.drive_file_versions
                (space_id, file_node_id, author_user_id, content_sha256, size_bytes, created_at)
             VALUES ($1, $2, $3, repeat('b', 64), 0, now() - interval '31 days') RETURNING id",
            &[&space, &node, &actor],
        )
        .await
        .unwrap()
        .get(0)
    };
    let tagged_candidate = expired(plain).await;
    let control = expired(plain).await;
    let held_candidate = expired(held).await;
    let attachment = expired(held).await;

    // Binding the space to Chat would forbid the toggle (BZ175). Reference a
    // different version so the attachment FK cannot pin the hold-only candidate.
    let channel: i64 = tx
        .query_one(
            "INSERT INTO public.chat_channels
            (kind, visibility, created_by, legal_hold, legal_hold_reason)
         VALUES ('channel', 'private', $1, true, 'DPV test') RETURNING id",
            &[&actor],
        )
        .await
        .unwrap()
        .get(0);
    tx.execute(
        "WITH msg AS (
            INSERT INTO public.chat_messages (channel_id, seq, author_id, body)
            VALUES ($1, 1, $2, 'attachment') RETURNING id
         )
         INSERT INTO public.chat_message_attachments
            (channel_id, message_id, file_node_id, version_id, filename, size_bytes)
         SELECT $1, id, $3, $4, 'held.bin', 0 FROM msg",
        &[&channel, &actor, &held, &attachment],
    )
    .await
    .unwrap();
    Fixture {
        app,
        owner,
        other,
        space,
        plain,
        held,
        tagged_candidate,
        control,
        held_candidate,
        attachment,
        channel,
    }
}

async fn cleanup(tx: &Transaction<'_>, fx: &Fixture) {
    let actor = fx.owner.actor().get();
    let users = vec![actor, fx.other.actor().get()];
    tx.execute(
        "UPDATE public.chat_channels SET legal_hold = false, legal_hold_reason = NULL
          WHERE id = $1 AND created_by = $2",
        &[&fx.channel, &actor],
    )
    .await
    .unwrap();
    tx.execute(
        "DELETE FROM public.chat_channels WHERE id = $1 AND created_by = $2",
        &[&fx.channel, &actor],
    )
    .await
    .unwrap();
    tx.execute(
        "DELETE FROM public.drive_file_versions WHERE space_id = $1 AND author_user_id = $2",
        &[&fx.space, &actor],
    )
    .await
    .unwrap();
    tx.execute(
        "DELETE FROM public.drive_nodes WHERE space_id = $1 AND created_by = $2",
        &[&fx.space, &actor],
    )
    .await
    .unwrap();
    tx.execute(
        "DELETE FROM public.drive_spaces WHERE id = $1 AND owner_user_id = $2",
        &[&fx.space, &actor],
    )
    .await
    .unwrap();
    tx.execute(
        "DELETE FROM public.mailboxes WHERE user_id = ANY($1)",
        &[&users],
    )
    .await
    .unwrap();
    tx.execute("DELETE FROM public.users WHERE id = ANY($1)", &[&users])
        .await
        .unwrap();
}

fn dsn(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.trim().is_empty())
}

async fn with_fixture(test: &str, body: impl AsyncFnOnce(&Fixture, &WorkerPool)) {
    let (Some(owner), Some(app), Some(worker)) = (
        dsn("TEST_DB_DSN").or_else(|| dsn("DB_DSN")),
        dsn("DB_APP_DSN"),
        dsn("DB_WORKER_DSN"),
    ) else {
        if std::env::var("REQUIRE_DB").as_deref() == Ok("1") {
            panic!(
                "REQUIRE_DB=1 but {test} needs a test database and separate app and worker DSNs"
            );
        }
        writeln!(
            std::io::stderr().lock(),
            "SETJOIN-PG-DB-SKIP (reason=no-dsn) test={test}"
        )
        .unwrap();
        return;
    };
    let app = AppPool::from_dsn(&app, 1).expect("app pool");
    let worker = WorkerPool::from_dsn(&worker, 1).expect("worker pool");
    let (mut client, connection) = tokio_postgres::connect(&owner, NoTls)
        .await
        .expect("fixture connection");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let tx = client.transaction().await.unwrap();
    let fx = seed(&tx, app).await;
    tx.commit().await.unwrap();

    let result = AssertUnwindSafe(async {
        for user in [&fx.owner, &fx.other] {
            let rows = fx
                .app
                .run_user_read_pipelined(
                    user,
                    "SELECT current_user = 'setjoin_app' AND session_user = current_user
                         AND NOT rolsuper AND NOT rolbypassrls
                         AND pg_catalog.row_security_active('public.drive_file_versions'::regclass)
                         AND current_setting('app.current_user_id')::bigint = $1
                       FROM pg_catalog.pg_roles WHERE rolname = current_user",
                    &[(&user.actor().get(), Type::INT8)],
                )
                .await
                .unwrap();
            assert!(
                rows[0].get::<_, bool>(0),
                "constrained app session required"
            );
        }
        body(&fx, &worker).await;
    })
    .catch_unwind()
    .await;
    let tx = client.transaction().await.unwrap();
    cleanup(&tx, &fx).await;
    tx.commit().await.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

async fn check_toggle(
    tx: &mut UserTx<ReadWrite>,
    space: i64,
    version: i64,
    hold: bool,
    worm: bool,
) {
    let actor = tx.actor().get();
    for tag in [true, false] {
        let effective = tag || hold || worm;
        let receipt = tx
            .query(
                "SELECT public.drive_version_set_delete_protection($1, $2, $3)
                 = jsonb_build_object('versionId', $2, 'deleteProtected', $3,
                                      'legalHoldActive', $4, 'wormActive', $5,
                                      'effectiveDeleteProtected', $6)",
                &[
                    (&actor, Type::INT8),
                    (&version, Type::INT8),
                    (&tag, Type::BOOL),
                    (&hold, Type::BOOL),
                    (&worm, Type::BOOL),
                    (&effective, Type::BOOL),
                ],
            )
            .await
            .unwrap();
        assert!(
            receipt[0].get::<_, bool>(0),
            "tag={tag} hold={hold} worm={worm}"
        );

        // Read back the stored tag and timestamp, independent of the JSON reply.
        let rows = tx.query(
            "SELECT v.delete_protected, v.delete_protected_by, v.delete_protected_at IS NOT NULL,
                    p.legal_hold_active, p.worm_active, p.effective
               FROM public.drive_file_versions v
               CROSS JOIN LATERAL public.drive_version_protection_state(
                 v.space_id, v.created_at, v.delete_protected, v.file_node_id) p
              WHERE v.id = $1 AND v.space_id = $2 AND v.author_user_id = $3",
            &[(&version, Type::INT8), (&space, Type::INT8), (&actor, Type::INT8)],
        ).await.unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.get::<_, bool>(0), tag);
        assert_eq!(row.get::<_, Option<i64>>(1), tag.then_some(actor));
        assert_eq!(row.get::<_, bool>(2), tag);
        assert_eq!(row.get::<_, bool>(3), hold);
        assert_eq!(row.get::<_, bool>(4), worm);
        assert_eq!(row.get::<_, bool>(5), effective);
    }
}

#[tokio::test]
async fn dpv_clear_preserves_independent_hold_and_worm() {
    with_fixture(
        "dpv_clear_preserves_independent_hold_and_worm",
        async |fx, _| {
            let actor = fx.owner.actor().get();
            let outcome = fx
                .app
                .run_user_write(
                    &envelope(&fx.owner),
                    &fx.owner,
                    Instant::now() + TIMEOUT,
                    async |tx| {
                        for (file, expired, hold) in [
                            (fx.plain, fx.tagged_candidate, false),
                            (fx.held, fx.held_candidate, true),
                        ] {
                            let params: [Param<'_>; 3] = [
                                (&fx.space, Type::INT8),
                                (&file, Type::INT8),
                                (&actor, Type::INT8),
                            ];
                            let fresh = tx.query(NEW_VERSION, &params).await.unwrap()[0].get(0);
                            check_toggle(tx, fx.space, expired, hold, false).await;
                            check_toggle(tx, fx.space, fresh, hold, true).await;
                        }
                        Err::<(), _>(())
                    },
                )
                .await;
            assert!(matches!(
                outcome,
                CommandOutcome::RolledBack(Rejection::Body(()))
            ));
        },
    )
    .await;
}

#[tokio::test]
async fn dpv_prune_keeps_each_protected_version() {
    with_fixture(
        "dpv_prune_keeps_each_protected_version",
        async |fx, worker| {
            let mut tx = worker
                .begin_read_committed_write_bounded(TIMEOUT)
                .await
                .unwrap();
            let role = tx
                .query(
                    "SELECT current_user = 'setjoin_worker' AND session_user = current_user
                         AND rolbypassrls AND NOT rolsuper
                       FROM pg_catalog.pg_roles WHERE rolname = current_user",
                    &[],
                )
                .await
                .unwrap();
            assert!(
                role[0].get::<_, bool>(0),
                "dedicated worker session required"
            );
            let actor = fx.owner.actor().get();
            let worm: i64 = tx
                .query(
                    NEW_VERSION,
                    &[
                        (&fx.space, Type::INT8),
                        (&fx.plain, Type::INT8),
                        (&actor, Type::INT8),
                    ],
                )
                .await
                .unwrap()[0]
                .get(0);

            // No heads, branches or keep slots. The first pass removes the
            // control. Clearing all tags then exposes just the expired, unheld version.
            let prune: [Param<'_>; 2] = [(&fx.space, Type::INT8), (&0_i32, Type::INT4)];
            for (tag, expected) in [
                (
                    true,
                    vec![fx.tagged_candidate, fx.held_candidate, fx.attachment, worm],
                ),
                (false, vec![fx.held_candidate, fx.attachment, worm]),
            ] {
                for version in [fx.tagged_candidate, fx.held_candidate, worm] {
                    tx.query(
                        SET_TAG,
                        &[
                            (&actor, Type::INT8),
                            (&version, Type::INT8),
                            (&tag, Type::BOOL),
                        ],
                    )
                    .await
                    .unwrap();
                }
                let removed = tx.query(PRUNE, &prune).await.unwrap();
                assert_eq!(removed[0].get::<_, i32>(0), 1, "tag={tag}");
                let rows = tx
                    .query(
                        "SELECT id, delete_protected FROM public.drive_file_versions
                          WHERE space_id = $1 AND author_user_id = $2 ORDER BY id",
                        &[(&fx.space, Type::INT8), (&actor, Type::INT8)],
                    )
                    .await
                    .unwrap();
                let ids: Vec<i64> = rows.iter().map(|row| row.get(0)).collect();
                assert_eq!(ids, expected, "tag={tag}");
                for row in rows {
                    let id = row.get::<_, i64>(0);
                    assert_eq!(row.get::<_, bool>(1), tag && id != fx.attachment);
                }
            }
            let repeat = tx.query(PRUNE, &prune).await.unwrap();
            assert_eq!(repeat[0].get::<_, i32>(0), 0);
            tx.rollback().await.unwrap();
        },
    )
    .await;
}

async fn assert_denied(
    app: &AppPool,
    user: &VerifiedUser,
    sql: &'static str,
    params: &[Param<'_>],
    code: &str,
) {
    let outcome = app
        .run_user_write(
            &envelope(user),
            user,
            Instant::now() + TIMEOUT,
            async |tx| {
                let _ = tx.query(sql, params).await;
                // Even if authorization regresses, never commit the attempted write.
                Err::<(), _>(())
            },
        )
        .await;
    let CommandOutcome::RolledBack(Rejection::Statement(error)) = outcome else {
        panic!("expected a statement denial with SQLSTATE {code}");
    };
    assert_eq!(error.sqlstate.as_deref(), Some(code));
}

#[tokio::test]
async fn dpv_foreign_actor_cannot_read_or_change_protection() {
    with_fixture(
        "dpv_foreign_actor_cannot_read_or_change_protection",
        async |fx, _| {
            let owner = fx.owner.actor().get();
            let other = fx.other.actor().get();
            // Call the definer helper directly so outer table RLS cannot hide a leak.
            for user in [&fx.owner, &fx.other] {
                let rows = fx
                    .app
                    .run_user_read_pipelined(
                        user,
                        "SELECT legal_hold_active, worm_active, effective
                           FROM public.drive_version_protection_state($1, now(), false, $2)",
                        &[(&fx.space, Type::INT8), (&fx.held, Type::INT8)],
                    )
                    .await
                    .unwrap();
                if user == &fx.owner {
                    assert_eq!(rows.len(), 1);
                    for col in 0_usize..3 {
                        assert!(rows[0].get::<_, bool>(col));
                    }
                } else {
                    assert!(rows.is_empty());
                }
            }
            for (actor, target, tag, code) in [
                (other, fx.control, true, "BZ140"),
                (other, fx.held_candidate, false, "BZ140"),
                (other, i64::MAX, true, "BZ140"),
                (owner, fx.control, true, "42501"),
            ] {
                assert_denied(
                    &fx.app,
                    &fx.other,
                    SET_TAG,
                    &[
                        (&actor, Type::INT8),
                        (&target, Type::INT8),
                        (&tag, Type::BOOL),
                    ],
                    code,
                )
                .await;
            }
            assert_denied(
                &fx.app,
                &fx.other,
                PRUNE,
                &[(&fx.space, Type::INT8), (&0_i32, Type::INT4)],
                "42501",
            )
            .await;
            let rows = fx
                .app
                .run_user_read_pipelined(
                    &fx.owner,
                    "SELECT delete_protected FROM public.drive_file_versions
                      WHERE id = $1 AND space_id = $2 AND author_user_id = $3",
                    &[
                        (&fx.control, Type::INT8),
                        (&fx.space, Type::INT8),
                        (&owner, Type::INT8),
                    ],
                )
                .await
                .unwrap();
            assert_eq!(rows.len(), 1);
            assert!(!rows[0].get::<_, bool>(0));
        },
    )
    .await;
}
