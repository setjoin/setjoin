//! V027 Exchange reducers on a disposable PostgreSQL database. Only fixture
//! setup and teardown use the owner connection. The application connection
//! must point at the same test database and accept PostgreSQL startup options.

use futures_util::FutureExt;
use setjoin_contracts::{
    command::CommandEnvelope,
    ids::{ActorId, Digest, Generation, MailboxId, OperationId},
};
use setjoin_pg::{
    accepted_contract, mint, AppPool, CommandOutcome, Param, Rejection, Row, StatementFailure,
    Type, VerifiedMailbox,
};
use std::{
    io::Write,
    panic::AssertUnwindSafe,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use tokio_postgres::{NoTls, Transaction};

fn skip_or_fail(test: &str, reason: &str) {
    if std::env::var("REQUIRE_DB").as_deref() == Ok("1") {
        panic!("REQUIRE_DB=1 but {test} cannot run: {reason}");
    }
    let _ = writeln!(
        std::io::stderr().lock(),
        "SETJOIN-PG-DB-SKIP (reason={reason}) test={test}"
    );
}

fn dsn(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.trim().is_empty())
}

// Only used with the fixed role name and numeric fixture startup options.
fn dsn_option(base: &str, name: &str, value: &str) -> String {
    if base.starts_with("postgres://") || base.starts_with("postgresql://") {
        let sep = if base.contains('?') { '&' } else { '?' };
        let encoded = value.replace(' ', "%20").replace('=', "%3D");
        format!("{base}{sep}{name}={encoded}")
    } else {
        format!("{base} {name}='{value}'")
    }
}

fn app_dsn(owner: &str) -> Option<String> {
    dsn("DB_APP_DSN").or_else(|| {
        // Support local trust fixtures without forwarding owner credentials.
        let config = owner.parse::<tokio_postgres::Config>().ok()?;
        config
            .get_password()
            .is_none()
            .then(|| dsn_option(owner, "user", "setjoin_app"))
    })
}

struct Fixture {
    app_dsn: String,
    tenant: i64,
    user: i64,
    mailbox: i64,
    device: i64,
    admin: i64,
    other_tenant: i64,
    foreign_admin: i64,
}

async fn admin_user(tx: &Transaction<'_>, tenant: i64, name: &str) -> i64 {
    tx.query_one(
        "INSERT INTO public.users (id, username, domain_id, email, display_name)
         SELECT nextval('public.mk_account_user_seq'), $2, d.id, $2 || '@' || d.name, $2
         FROM public.domains d WHERE d.id = $1 RETURNING id",
        &[&tenant, &name],
    )
    .await
    .unwrap()
    .get(0)
}

async fn with_fixture(test: &str, body: impl AsyncFnOnce(&Fixture)) {
    let Some(owner_dsn) = dsn("TEST_DB_DSN").or_else(|| dsn("DB_DSN")) else {
        return skip_or_fail(test, "no-dsn");
    };
    let Some(app_dsn) = app_dsn(&owner_dsn) else {
        return skip_or_fail(test, "no-app-dsn");
    };
    let Ok((mut owner, connection)) = tokio_postgres::connect(&owner_dsn, NoTls).await else {
        return skip_or_fail(test, "owner-connect-failed");
    };
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let tx = owner.transaction().await.unwrap();
    let mailbox: i64 = tx
        .query_one("SELECT public.mk_account('ex13-ics-eas')", &[])
        .await
        .unwrap()
        .get(0);
    let account = tx
        .query_one(
            "SELECT user_id, domain_id FROM public.account_scope($1)",
            &[&mailbox],
        )
        .await
        .unwrap();
    let user: i64 = account.get(0);
    let tenant: i64 = account.get(1);
    assert_ne!(mailbox, user);
    let label = format!("ex13-{mailbox}");
    let device = tx
        .query_one(
            "INSERT INTO public.devices (user_id, fingerprint, enroll_state)
             VALUES ($1, $2, 'approved') RETURNING id",
            &[&user, &label],
        )
        .await
        .unwrap()
        .get(0);
    let other_tenant = tx
        .query_one(
            "INSERT INTO public.domains (name) VALUES ($1) RETURNING id",
            &[&format!("{label}.test")],
        )
        .await
        .unwrap()
        .get(0);
    let admin = admin_user(&tx, tenant, &format!("{label}-local")).await;
    let foreign_admin = admin_user(&tx, other_tenant, &format!("{label}-foreign")).await;
    let group: i64 = tx
        .query_one(
            "INSERT INTO public.admin_role_groups (name, permissions)
             VALUES ($1, ARRAY['mam.write']) RETURNING id",
            &[&label],
        )
        .await
        .unwrap()
        .get(0);
    tx.execute(
        "INSERT INTO public.admin_role_assignments (user_id, role_group_id, granted_by)
         VALUES ($1, $3, $4), ($2, $3, $4)",
        &[&admin, &foreign_admin, &group, &user],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let fx = Fixture {
        app_dsn,
        tenant,
        user,
        mailbox,
        device,
        admin,
        other_tenant,
        foreign_admin,
    };
    let result = AssertUnwindSafe(body(&fx)).catch_unwind().await;

    // Match db_scope's append-only audit cleanup. Restore FK triggers for
    // cascades, including the partnership before its device and requester.
    let tx = owner.transaction().await.unwrap();
    tx.batch_execute("SET LOCAL session_replication_role = replica")
        .await
        .unwrap();
    tx.execute(
        "DELETE FROM public.mailbox_audit_log WHERE mailbox_id = $1",
        &[&mailbox],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let tx = owner.transaction().await.unwrap();
    tx.execute(
        "DELETE FROM public.admin_role_groups WHERE id = $1",
        &[&group],
    )
    .await
    .unwrap();
    tx.execute(
        "DELETE FROM public.notify_intents WHERE channel IN ('ics:' || $1, 'eas:' || $1)",
        &[&mailbox.to_string()],
    )
    .await
    .unwrap();
    tx.execute(
        "DELETE FROM public.mailboxes WHERE id = $1 AND user_id = $2",
        &[&mailbox, &user],
    )
    .await
    .unwrap();
    tx.execute(
        "DELETE FROM public.users WHERE id IN ($1, $2, $3)",
        &[&user, &admin, &foreign_admin],
    )
    .await
    .unwrap();
    tx.execute("DELETE FROM public.domains WHERE id = $1", &[&other_tenant])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

struct Session {
    pool: AppPool,
    principal: VerifiedMailbox,
    device: i64,
}

impl Fixture {
    async fn session(&self, actor: i64, tenant: i64, device: i64) -> Session {
        // AppPool binds actor and mailbox per transaction and refuses command
        // GUC changes. Pin the other two IDs to a private, single-scope pool
        // using PostgreSQL startup options on the direct test connection.
        let options =
            format!("-c app.current_tenant_id={tenant} -c app.current_device_id={device}");
        let scoped = dsn_option(&self.app_dsn, "options", &options);
        let session = Session {
            pool: AppPool::from_dsn(&scoped, 1).expect("app pool"),
            principal: mint::mailbox(
                setjoin_pg_mint::AUTHORITY,
                ActorId::new(actor).unwrap(),
                MailboxId::new(self.mailbox).unwrap(),
                Generation(1),
            ),
            device: self.device,
        };
        let row = session
            .read(
                "SELECT current_user = 'setjoin_app' AND session_user = current_user
                    AND NOT rolsuper AND NOT rolbypassrls,
                    current_setting('app.current_user_id')::bigint,
                    current_setting('app.current_mailbox_id')::bigint,
                    current_setting('app.current_tenant_id')::bigint,
                    current_setting('app.current_device_id')::bigint
             FROM pg_roles WHERE rolname = current_user",
                &[],
            )
            .await;
        assert!(row.get::<_, bool>(0));
        assert_eq!(row.get::<_, i64>(1), actor);
        assert_eq!(row.get::<_, i64>(2), self.mailbox);
        assert_eq!(row.get::<_, i64>(3), tenant);
        assert_eq!(row.get::<_, i64>(4), device);
        session
    }

    async fn owner(&self) -> Session {
        self.session(self.user, self.tenant, self.device).await
    }
}

type WriteResult = Result<Row, StatementFailure>;

impl Session {
    async fn advance(
        &self,
        stream: Option<&str>,
        generation: i64,
        [cn, ids, read]: [i64; 3],
        notifications: i32,
        reset: bool,
        checkpoint: Option<&[u8]>,
    ) -> WriteResult {
        self.write(
            "SELECT stream_id::text, generation, notification_count, overflow_pending
             FROM public.mapi_ics_advance($1, 'inbox', $2::uuid, $3, $4, $5, $6, $7, $8, $9)",
            &[
                (&self.principal.mailbox().get(), Type::INT8),
                (&stream, Type::TEXT),
                (&generation, Type::INT8),
                (&cn, Type::INT8),
                (&ids, Type::INT8),
                (&read, Type::INT8),
                (&notifications, Type::INT4),
                (&reset, Type::BOOL),
                (&checkpoint, Type::BYTEA),
            ],
        )
        .await
    }

    async fn conflict(&self, stream: &str, generation: i64, current: Option<&[u8]>) -> WriteResult {
        let kind = if current.is_some() {
            "concurrent_edit"
        } else {
            "edit_vs_delete"
        };
        self.write(
            "SELECT public.mapi_ics_record_conflict(
                $1, $2::uuid, $3, 'item-1', $4, repeat('a',17)::bytea, repeat('b',17)::bytea, $5)",
            &[
                (&self.principal.mailbox().get(), Type::INT8),
                (&stream, Type::TEXT),
                (&generation, Type::INT8),
                (&kind, Type::TEXT),
                (&current, Type::BYTEA),
            ],
        )
        .await
    }

    async fn saved_conflict(&self) -> Row {
        self.read(
            "SELECT w.stream_id::text, w.generation, w.checkpoint, w.notification_count,
                    w.overflow_pending, w.cn_set_watermark, w.id_set_watermark, w.read_state_watermark,
                    c.generation AS conflict_generation, c.conflict_kind, c.winner, c.resolution,
                    c.base_key, c.floor_key, c.current_key
             FROM public.mapi_ics_watermarks w
             JOIN public.mapi_ics_conflicts c USING (tenant_id, mailbox_id, stream_id)
             WHERE w.mailbox_id = $1 AND w.folder_key = 'inbox' AND c.item_key = 'item-1'",
            &[(&self.principal.mailbox().get(), Type::INT8)],
        )
        .await
    }

    async fn eas(&self, operation: &str, generation: i64, key: Option<i64>) -> WriteResult {
        self.write(
            "SELECT policy_key, policy_key_generation, grant_generation, policy_status,
                    wipe_state, wipe_requested_by, revoked_at IS NOT NULL AS revoked,
                    last_sync_at IS NOT NULL AS synced
             FROM public.eas_partnership_apply($1, $2, $3, $4, $5)",
            &[
                (&self.principal.mailbox().get(), Type::INT8),
                (&self.device, Type::INT8),
                (&operation, Type::TEXT),
                (&generation, Type::INT8),
                (&key, Type::INT8),
            ],
        )
        .await
    }

    async fn read(&self, sql: &'static str, params: &[Param<'_>]) -> Row {
        let mut rows = self
            .pool
            .run_mailbox_read_pipelined(&self.principal, sql, params)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1, "{sql}");
        rows.pop().unwrap()
    }

    async fn write(&self, sql: &'static str, params: &[Param<'_>]) -> WriteResult {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let mut id = [0; 16];
        id[..8].copy_from_slice(&self.principal.mailbox().get().to_be_bytes());
        id[8..].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        let envelope = CommandEnvelope {
            operation: OperationId(id),
            authority: self.principal.authority(),
            binding: accepted_contract(),
            payload_digest: Digest([27; 32]),
            command: (),
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        match self
            .pool
            .run_mailbox_write_pipelined(&envelope, &self.principal, deadline, sql, params, Ok)
            .await
        {
            CommandOutcome::Committed(mut rows) => {
                assert_eq!(rows.len(), 1, "{sql}");
                Ok(rows.pop().unwrap())
            }
            CommandOutcome::RolledBack(Rejection::Statement(error)) => Err(error),
            other => panic!("unexpected transaction outcome: {other:?}"),
        }
    }
}

fn stale(result: WriteResult) {
    let error = result.unwrap_err();
    assert_eq!(error.sqlstate.as_deref(), Some("BZ011"));
    assert_eq!(
        error.hint.as_deref(),
        Some(r#"{"type":"cannotCalculateChanges"}"#)
    );
}

fn denied(result: WriteResult, reason: &str) {
    let error = result.unwrap_err();
    assert_eq!(error.sqlstate.as_deref(), Some("42501"));
    assert_eq!(error.message, reason);
}

#[tokio::test]
async fn ics_advancement_and_conflicts_preserve_the_last_delivered_checkpoint() {
    with_fixture("ics_advancement", async |fx: &Fixture| {
        let owner = fx.owner().await;
        // The database stores opaque bytes. Wire decoding belongs to the host.
        let first = [1_u8; 38];
        let delivered = [2_u8; 64];
        let initial = owner
            .advance(None, 0, [1, 2, 3], 256, false, Some(&first))
            .await
            .unwrap();
        let id: String = initial.get("stream_id");
        let stream = Some(id.as_str());
        assert_eq!(initial.get::<_, i64>("generation"), 1);
        assert_eq!(initial.get::<_, i32>("notification_count"), 256);
        assert!(!initial.get::<_, bool>("overflow_pending"));
        stale(
            owner
                .advance(None, 0, [1, 2, 3], 0, false, Some(&first))
                .await,
        );

        let counters = [10, 20, 30];
        let next = owner
            .advance(stream, 1, counters, 1, false, Some(&delivered))
            .await
            .unwrap();
        assert_eq!(next.get::<_, String>("stream_id"), id);
        assert_eq!(next.get::<_, i64>("generation"), 2);
        assert_eq!(next.get::<_, i32>("notification_count"), 256);
        assert!(next.get::<_, bool>("overflow_pending"));

        // Supply a checkpoint on every regression so the counters alone reject it.
        for regression in [[9, 20, 30], [10, 19, 30], [10, 20, 29]] {
            stale(
                owner
                    .advance(stream, 2, regression, 0, false, Some(&first))
                    .await,
            );
        }
        stale(
            owner
                .advance(stream, 1, counters, 0, false, Some(&first))
                .await,
        );
        stale(owner.advance(stream, 2, [11, 20, 30], 0, false, None).await);

        let current = [3_u8; 17];
        let edit = owner.conflict(&id, 2, Some(&current)).await.unwrap();
        assert_eq!(edit.get::<_, i64>(0), 3);
        stale(owner.conflict(&id, 2, None).await);
        let reopened = fx.owner().await;
        let saved = reopened.saved_conflict().await;
        assert_eq!(saved.get::<_, i64>("conflict_generation"), 3);
        assert_eq!(saved.get::<_, &str>("conflict_kind"), "concurrent_edit");
        assert_eq!(saved.get::<_, &[u8]>("current_key"), current);

        let tombstone = owner.conflict(&id, 3, None).await.unwrap();
        assert_eq!(tombstone.get::<_, i64>(0), 4);
        let saved = reopened.saved_conflict().await;
        assert_eq!(saved.get::<_, String>("stream_id"), id);
        assert_eq!(saved.get::<_, i64>("generation"), 4);
        assert_eq!(saved.get::<_, &[u8]>("checkpoint"), delivered);
        assert_eq!(saved.get::<_, i64>("cn_set_watermark"), 10);
        assert_eq!(saved.get::<_, i64>("id_set_watermark"), 20);
        assert_eq!(saved.get::<_, i64>("read_state_watermark"), 30);
        assert_eq!(saved.get::<_, i32>("notification_count"), 256);
        assert!(saved.get::<_, bool>("overflow_pending"));
        assert_eq!(saved.get::<_, i64>("conflict_generation"), 4);
        assert_eq!(saved.get::<_, &str>("conflict_kind"), "edit_vs_delete");
        assert_eq!(saved.get::<_, &str>("winner"), "server");
        assert_eq!(saved.get::<_, &str>("resolution"), "retain_offline_copy");
        assert_eq!(saved.get::<_, &[u8]>("base_key"), [b'a'; 17]);
        assert_eq!(saved.get::<_, &[u8]>("floor_key"), [b'b'; 17]);
        assert!(saved.get::<_, Option<&[u8]>>("current_key").is_none());

        let reset = reopened
            .advance(stream, 4, counters, 0, true, None)
            .await
            .unwrap();
        assert_eq!(reset.get::<_, i64>("generation"), 5);
        assert_eq!(reset.get::<_, i32>("notification_count"), 0);
        assert!(!reset.get::<_, bool>("overflow_pending"));
        let saved = owner.saved_conflict().await;
        assert_eq!(saved.get::<_, i64>("generation"), 5);
        assert_eq!(saved.get::<_, &[u8]>("checkpoint"), delivered);
    })
    .await;
}

fn assert_policy(row: &Row, key: i64, grant: i64, status: &str, wipe: &str) {
    assert_eq!(row.get::<_, i64>("policy_key"), key);
    assert_eq!(row.get::<_, i64>("policy_key_generation"), key);
    assert_eq!(row.get::<_, i64>("grant_generation"), grant);
    assert_eq!(row.get::<_, &str>("policy_status"), status);
    assert_eq!(row.get::<_, &str>("wipe_state"), wipe);
    assert_eq!(row.get::<_, bool>("revoked"), status == "revoked");
}

#[tokio::test]
async fn eas_policy_renewal_and_remote_wipe_survive_reconnect() {
    with_fixture("eas_policy_wipe", async |fx: &Fixture| {
        let owner = fx.owner().await;
        let offer = owner.eas("offer", 0, Some(0)).await.unwrap();
        assert_policy(&offer, 1, 1, "offered", "none");
        assert!(!offer.get::<_, bool>("synced"));
        let retry = owner.eas("offer", 1, Some(1)).await.unwrap();
        assert_policy(&retry, 1, 1, "offered", "none");
        denied(
            owner.eas("sync", 1, Some(1)).await,
            "Invalid policy transition",
        );
        denied(
            owner.eas("ack_policy", 1, Some(2)).await,
            "Invalid PolicyKey",
        );
        let active = owner.eas("ack_policy", 1, Some(1)).await.unwrap();
        assert_policy(&active, 2, 2, "active", "none");

        let device = fx.owner().await;
        denied(device.eas("sync", 1, Some(2)).await, "Stale EAS grant");
        denied(device.eas("sync", 2, Some(1)).await, "Invalid PolicyKey");
        let synced = device.eas("sync", 2, Some(2)).await.unwrap();
        assert_policy(&synced, 2, 2, "active", "none");
        assert!(synced.get::<_, bool>("synced"));
        let renewal = device.eas("offer", 2, Some(2)).await.unwrap();
        assert_policy(&renewal, 3, 3, "offered", "none");
        denied(device.eas("sync", 3, Some(2)).await, "Invalid PolicyKey");
        let renewed = device.eas("ack_policy", 3, Some(3)).await.unwrap();
        assert_policy(&renewed, 4, 4, "active", "none");
        denied(
            device.eas("request_wipe", 4, None).await,
            "Wipe authority required",
        );
        let admin = fx.session(fx.admin, fx.tenant, fx.device).await;
        let pending = admin.eas("request_wipe", 4, None).await.unwrap();
        assert_policy(&pending, 4, 5, "revoked", "pending");
        assert_eq!(pending.get::<_, i64>("wipe_requested_by"), fx.admin);
        denied(device.eas("sync", 5, Some(4)).await, "Device blocked");
        denied(
            admin.eas("execute_wipe", 5, None).await,
            "Invalid wipe transition",
        );
        denied(
            device.eas("ack_wipe", 5, Some(4)).await,
            "Unexpected PolicyKey",
        );
        denied(
            device.eas("ack_wipe", 5, None).await,
            "Invalid wipe transition",
        );
        let delivered = device.eas("deliver_wipe", 5, None).await.unwrap();
        assert_policy(&delivered, 4, 6, "revoked", "pending");
        denied(device.eas("ack_wipe", 5, None).await, "Stale EAS grant");
        let ack = fx.owner().await.eas("ack_wipe", 6, None).await.unwrap();
        assert_policy(&ack, 4, 7, "revoked", "acknowledged");
        denied(device.eas("offer", 7, Some(4)).await, "Device blocked");
        denied(
            device.eas("execute_wipe", 7, None).await,
            "Wipe authority required",
        );
        let done = admin.eas("execute_wipe", 7, None).await.unwrap();
        assert_policy(&done, 4, 8, "revoked", "executed");

        let reopened = fx.owner().await;
        denied(reopened.eas("offer", 0, Some(0)).await, "Stale EAS grant");
        denied(reopened.eas("sync", 8, Some(4)).await, "Device blocked");
        let saved = reopened
            .read(
                "SELECT policy_key, policy_key_generation, grant_generation, policy_status,
                    wipe_state, wipe_requested_by, revoked_at IS NOT NULL AS revoked,
                    last_sync_at IS NOT NULL AND revoked_at <= wipe_requested_at
                    AND wipe_delivery_generation = 6 AND wipe_requested_at <= wipe_delivered_at
                    AND wipe_delivered_at <= wipe_acked_at AND wipe_acked_at <= wipe_executed_at
                    AS ordered
             FROM public.eas_device_partnerships
             WHERE mailbox_id = $1 AND user_id = $2 AND device_id = $3",
                &[
                    (&fx.mailbox, Type::INT8),
                    (&fx.user, Type::INT8),
                    (&fx.device, Type::INT8),
                ],
            )
            .await;
        assert_policy(&saved, 4, 8, "revoked", "executed");
        assert_eq!(saved.get::<_, i64>("wipe_requested_by"), fx.admin);
        assert!(saved.get::<_, bool>("ordered"));
    })
    .await;
}

async fn assert_visibility(session: &Session, expected: i64) {
    let row = session
        .read(
            "SELECT (SELECT count(*) FROM public.mapi_ics_watermarks WHERE mailbox_id = $1),
                (SELECT count(*) FROM public.mapi_ics_conflicts WHERE mailbox_id = $1),
                (SELECT count(*) FROM public.eas_device_partnerships WHERE mailbox_id = $1)",
            &[(&session.principal.mailbox().get(), Type::INT8)],
        )
        .await;
    for column in 0..3 {
        assert_eq!(row.get::<_, i64>(column), expected);
    }
}

#[tokio::test]
async fn exchange_state_requires_matching_tenant_owner_and_device() {
    with_fixture("exchange_isolation", async |fx: &Fixture| {
        let owner = fx.owner().await;
        let initial = owner
            .advance(None, 0, [1, 2, 3], 0, false, None)
            .await
            .unwrap();
        let id: &str = initial.get("stream_id");
        owner.conflict(id, 1, None).await.unwrap();
        owner.eas("offer", 0, Some(0)).await.unwrap();
        assert_visibility(&owner, 1).await;

        // Keep the target mailbox and command arguments identical. Change just
        // one authority dimension, including a valid owner in the wrong domain.
        for (actor, tenant) in [(fx.user, fx.other_tenant), (fx.admin, fx.tenant)] {
            let other = fx.session(actor, tenant, fx.device).await;
            assert_visibility(&other, 0).await;
            denied(
                other.advance(Some(id), 2, [4, 5, 6], 0, false, None).await,
                "Exchange access denied",
            );
            denied(other.conflict(id, 2, None).await, "Exchange access denied");
            denied(
                other.eas("ack_policy", 1, Some(1)).await,
                "Exchange access denied",
            );
        }

        // Both administrators have unrestricted mam.write. Selecting the
        // target's tenant cannot move the foreign administrator into it.
        let foreign = fx.session(fx.foreign_admin, fx.tenant, fx.device).await;
        denied(
            foreign.eas("request_wipe", 1, None).await,
            "Exchange access denied",
        );
        let wrong_device = fx.session(fx.user, fx.tenant, 0).await;
        denied(
            wrong_device.eas("ack_policy", 1, Some(1)).await,
            "Device access denied",
        );

        assert_visibility(&owner, 1).await;
        let advanced = owner
            .advance(Some(id), 2, [4, 5, 6], 0, false, None)
            .await
            .unwrap();
        assert_eq!(advanced.get::<_, i64>("generation"), 3);
        let active = owner.eas("ack_policy", 1, Some(1)).await.unwrap();
        assert_policy(&active, 2, 2, "active", "none");
    })
    .await;
}
