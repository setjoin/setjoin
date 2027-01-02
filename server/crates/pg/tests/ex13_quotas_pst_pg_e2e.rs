//! Live V029 Exchange tests. Each case owns a domain because tenant limits
//! would otherwise affect every concurrent mk_account fixture on mk.test.

use futures_util::FutureExt;
use setjoin_contracts::{
    command::CommandEnvelope,
    ids::{ActorId, Digest, Generation, MailboxId, OperationId},
};
use setjoin_pg::{
    accepted_contract, mint, AppPool, CommandOutcome, Param, Rejection, Row, StatementFailure, Type,
};
use std::{
    io::Write,
    panic::AssertUnwindSafe,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use tokio_postgres::{types::ToSql, Client, NoTls, Transaction};

fn dsn(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.trim().is_empty())
}

async fn connect(dsn: &str) -> Client {
    let (client, connection) = tokio_postgres::connect(dsn, NoTls)
        .await
        .unwrap_or_else(|_| panic!("database connection failed"));
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client
}

struct Fixture {
    owner: Client,
    app: AppPool,
    worker_dsn: String,
    tenant: i64,
    company: i64,
    user: i64,
    admin: i64,
    mailbox: i64,
    group: i64,
}

async fn with_fixture(test: &str, body: impl AsyncFnOnce(&Fixture)) {
    let (Some(owner), Some(app), Some(worker_dsn)) = (
        dsn("TEST_DB_DSN").or_else(|| dsn("DB_DSN")),
        dsn("DB_APP_DSN"),
        dsn("DB_WORKER_DSN"),
    ) else {
        if std::env::var("REQUIRE_DB").as_deref() == Ok("1") {
            panic!("REQUIRE_DB=1 but {test} needs owner, app and worker DSNs");
        }
        let _ = writeln!(
            std::io::stderr().lock(),
            "SETJOIN-PG-DB-SKIP (reason=no-dsn) test={test}"
        );
        return;
    };
    let app = AppPool::from_dsn(&app, 1).expect("app pool");
    let mut owner = connect(&owner).await;
    let tx = owner.transaction().await.unwrap();
    // Removing the append-only fixture rows requires the disposable test
    // superuser. Check before committing anything that would need cleanup.
    let can_clean: bool = tx
        .query_one(
            "SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname=current_user",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        can_clean,
        "expected disposable test owner for fixture cleanup"
    );
    let tenant: i64 = tx
        .query_one(
            "INSERT INTO public.domains(name)
         VALUES ('ex29-' || gen_random_uuid() || '.test') RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let mut users = Vec::new();
    for label in ["owner", "admin"] {
        let row = tx
            .query_one(
                "INSERT INTO public.users(id, username, domain_id, email, display_name)
             SELECT nextval('public.mk_account_user_seq'), $2::text || '-' || d.name, d.id,
                    $2 || '@' || d.name, $2
             FROM public.domains d WHERE d.id=$1 RETURNING id",
                &[&tenant, &label],
            )
            .await
            .unwrap();
        users.push(row.get::<_, i64>(0));
    }
    let (user, admin) = (users[0], users[1]);
    let mailbox: i64 = tx
        .query_one(
            "INSERT INTO public.mailboxes(id, user_id, domain_id, email, display_name, is_primary)
         SELECT nextval('public.mk_account_mb_seq'), id, domain_id, email, display_name, true
         FROM public.users WHERE id=$1 AND domain_id=$2 RETURNING id",
            &[&user, &tenant],
        )
        .await
        .unwrap()
        .get(0);
    assert_ne!(user, mailbox);
    let group: i64 = tx
        .query_one(
            "INSERT INTO public.admin_role_groups(name, permissions)
         VALUES ('ex29-' || $1::bigint, ARRAY['domains.write','users.create']) RETURNING id",
            &[&admin],
        )
        .await
        .unwrap()
        .get(0);
    tx.execute(
        "INSERT INTO public.admin_role_assignments(user_id, role_group_id, granted_by)
         VALUES ($1,$2,$3)",
        &[&admin, &group, &user],
    )
    .await
    .unwrap();

    // The mailbox preamble binds actor and mailbox. Use the public CompanyTx
    // entry point to install the tenant locally on the same AppPool lease.
    tx.execute(
        "INSERT INTO public.erp_tenant_settings(tenant_id, erp_enabled) VALUES ($1,true)",
        &[&tenant],
    )
    .await
    .unwrap();
    let company: i64 = tx
        .query_one(
            "INSERT INTO public.erp_companies(tenant_id, code, name, currency_code)
         VALUES ($1,'EX29','Exchange fixture','USD') RETURNING company_id",
            &[&tenant],
        )
        .await
        .unwrap()
        .get(0);
    tx.execute(
        "INSERT INTO public.erp_company_memberships(tenant_id,company_id,user_id,role_key,granted_by)
         VALUES ($1,$2,$3,'viewer',$4), ($1,$2,$4,'viewer',$3)",
        &[&tenant, &company, &user, &admin],
    ).await.unwrap();
    tx.commit().await.unwrap();

    let mut fx = Fixture {
        owner,
        app,
        worker_dsn,
        tenant,
        company,
        user,
        admin,
        mailbox,
        group,
    };
    let result = AssertUnwindSafe(body(&fx)).catch_unwind().await;
    fx.cleanup().await;
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
}

impl Fixture {
    async fn cleanup(&mut self) {
        let tx = self.owner.transaction().await.unwrap();
        // Keep replica mode local to the append-only cleanup transaction.
        tx.batch_execute("SET LOCAL session_replication_role = replica")
            .await
            .unwrap();
        for sql in [
            "DELETE FROM public.pst_import_items WHERE mailbox_id=$1 AND user_id=$2",
            "DELETE FROM public.pst_import_deliveries WHERE mailbox_id=$1 AND user_id=$2",
            "DELETE FROM public.pst_import_batches WHERE mailbox_id=$1 AND user_id=$2",
            "DELETE FROM public.recoverable_item_versions WHERE mailbox_id=$1 AND user_id=$2",
        ] {
            tx.execute(sql, &[&self.mailbox, &self.user]).await.unwrap();
        }
        // Match rls_full_matrix. Only remove our own contiguous tail under
        // the audit writer lock so concurrent tests keep a valid chain.
        tx.batch_execute(
            "SELECT pg_advisory_xact_lock('public.admin_audit_log'::regclass::int, 0)",
        )
        .await
        .unwrap();
        tx.execute(
            "WITH fixture AS (
                 SELECT id FROM public.admin_audit_log WHERE action LIKE 'exchange.%'
                 AND ((user_id IS NULL AND target_type='mailbox' AND target_id=$1)
                      OR (user_id=$2 AND target_id=$3))
             )
             DELETE FROM public.admin_audit_log WHERE id IN (SELECT id FROM fixture)
               AND id > COALESCE((SELECT max(id) FROM public.admin_audit_log
                                  WHERE id NOT IN (SELECT id FROM fixture)), 0)",
            &[&self.mailbox, &self.admin, &self.tenant],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        self.owner
            .execute(
                "UPDATE public.mailboxes SET litigation_hold=false WHERE id=$1 AND user_id=$2",
                &[&self.mailbox, &self.user],
            )
            .await
            .unwrap();
        self.owner
            .execute(
                "DELETE FROM public.messages WHERE mailbox_id=$1",
                &[&self.mailbox],
            )
            .await
            .unwrap();
        // The primary mailbox and its user must disappear in one transaction.
        let tx = self.owner.transaction().await.unwrap();
        tx.execute(
            "DELETE FROM public.mailboxes WHERE id=$1 AND user_id=$2",
            &[&self.mailbox, &self.user],
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.search_index_outbox WHERE corpus='mail' AND scope_id=$1",
            &[&self.mailbox],
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.notify_intents
             WHERE channel IN ('exchange:' || $1::bigint, 'tag:' || $2::bigint)
             OR (channel='sync' AND payload='mailbox:' || $2 || ':0:Email')",
            &[&self.tenant, &self.mailbox],
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.admin_role_assignments WHERE role_group_id=$1 AND user_id=$2",
            &[&self.group, &self.admin],
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.admin_role_groups WHERE id=$1",
            &[&self.group],
        )
        .await
        .unwrap();
        for sql in [
            "DELETE FROM public.erp_company_memberships WHERE tenant_id=$1 AND company_id=$2",
            "DELETE FROM public.erp_companies WHERE tenant_id=$1 AND company_id=$2",
        ] {
            tx.execute(sql, &[&self.tenant, &self.company])
                .await
                .unwrap();
        }
        for sql in [
            "DELETE FROM public.erp_tenant_settings WHERE tenant_id=$1",
            "DELETE FROM public.tenant_quota_defaults WHERE tenant_id=$1",
        ] {
            tx.execute(sql, &[&self.tenant]).await.unwrap();
        }
        tx.execute(
            "DELETE FROM public.users WHERE domain_id=$1 AND id IN ($2,$3)",
            &[&self.tenant, &self.user, &self.admin],
        )
        .await
        .unwrap();
        tx.execute("DELETE FROM public.domains WHERE id=$1", &[&self.tenant])
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    // Even status and checkpoint take FOR SHARE locks on the live binding.
    async fn app_query(
        &self,
        actor: i64,
        sql: &str,
        params: &[Param<'_>],
    ) -> Result<Vec<Row>, StatementFailure> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let principal = mint::mailbox(
            setjoin_pg_mint::AUTHORITY,
            ActorId::new(actor).unwrap(),
            MailboxId::new(self.mailbox).unwrap(),
            Generation(1),
        );
        let mut id = [0; 16];
        id[..8].copy_from_slice(&self.mailbox.to_be_bytes());
        id[8..].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        let envelope = CommandEnvelope {
            operation: OperationId(id),
            authority: principal.authority(),
            binding: accepted_contract(),
            payload_digest: Digest([29; 32]),
            command: (),
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        match self
            .app
            .run_mailbox_write(&envelope, &principal, deadline, async |tx| {
                let scope = tx
                    .query(
                        "SELECT public.erp_company_tx_enter($1, $2),
                        current_user='setjoin_app' AND NOT rolsuper AND NOT rolbypassrls
                 FROM pg_catalog.pg_roles WHERE rolname=current_user",
                        &[(&self.tenant, Type::INT8), (&self.company, Type::INT8)],
                    )
                    .await
                    .expect("bind Exchange tenant");
                assert!(scope[0].get::<_, bool>(1));
                tx.query(sql, params).await
            })
            .await
        {
            CommandOutcome::Committed(rows) => Ok(rows),
            CommandOutcome::RolledBack(Rejection::Statement(error)) => Err(error),
            other => panic!("unexpected app outcome: {other:?}"),
        }
    }

    async fn query(&self, sql: &str, params: &[Param<'_>]) -> Row {
        let mut rows = self.app_query(self.user, sql, params).await.unwrap();
        assert_eq!(rows.len(), 1, "{sql}");
        rows.remove(0)
    }

    async fn apply(&self, scope: &str, limits: [Option<i64>; 3]) -> Result<(), StatementFailure> {
        self.app_query(
            self.admin,
            APPLY,
            &[
                (&self.mailbox, Type::INT8),
                (&scope, Type::TEXT),
                (&limits[0], Type::INT8),
                (&limits[1], Type::INT8),
                (&limits[2], Type::INT8),
            ],
        )
        .await
        .map(|_| ())
    }

    async fn status(&self, source: &str, limits: [i64; 3], used: i64, status: &str) {
        let row = self
            .query(
                "SELECT * FROM public.mailbox_quota_status($1)",
                &[(&self.mailbox, Type::INT8)],
            )
            .await;
        assert_eq!(row.get::<_, &str>("source"), source);
        assert_eq!(
            ["issue_warning", "prohibit_send", "prohibit_send_receive"]
                .map(|k| row.get::<_, i64>(k)),
            limits
        );
        assert_eq!(row.get::<_, i64>("used_bytes"), used);
        assert_eq!(row.get::<_, &str>("status"), status);
    }
}

const APPLY: &str = "SELECT public.mailbox_quota_apply($1,$2,$3,$4,$5)";

#[tokio::test]
async fn quota_inheritance_boundaries_and_cleanup() {
    with_fixture(
        "quota_inheritance_boundaries_and_cleanup",
        async |fx: &Fixture| {
            let denied = fx
                .app_query(
                    fx.user,
                    "SELECT public.mailbox_quota_apply($1,'mailbox',NULL,NULL,NULL)",
                    &[(&fx.mailbox, Type::INT8)],
                )
                .await
                .unwrap_err();
            assert_eq!(denied.sqlstate.as_deref(), Some("42501"));
            fx.apply("tenant", [100, 200, 300].map(Some)).await.unwrap();
            fx.status("tenant", [100, 200, 300], 0, "Normal").await;
            for invalid in [[Some(10), None, Some(30)], [Some(10), Some(10), Some(30)]] {
                assert_eq!(
                    fx.apply("mailbox", invalid)
                        .await
                        .unwrap_err()
                        .sqlstate
                        .as_deref(),
                    Some("23514")
                );
            }
            let limits = [10, 20, 30];
            fx.apply("mailbox", limits.map(Some)).await.unwrap();
            let usage = "UPDATE public.mailboxes SET used_bytes=$2
                         WHERE id=$1 AND user_id=$3 RETURNING used_bytes";
            for (bytes, status) in [
                (9_i64, "Normal"),
                (10, "IssueWarning"),
                (20, "ProhibitSend"),
            ] {
                fx.query(
                    usage,
                    &[
                        (&fx.mailbox, Type::INT8),
                        (&bytes, Type::INT8),
                        (&fx.user, Type::INT8),
                    ],
                )
                .await;
                fx.status("mailbox", limits, bytes, status).await;
            }
            for (sql, message) in [
                (
                    "UPDATE public.mailboxes SET sending_sent_today=sending_sent_today+1
                     WHERE id=$1 AND user_id=$2",
                    "ProhibitSend",
                ),
                (
                    "UPDATE public.mailboxes SET used_bytes=30 WHERE id=$1 AND user_id=$2",
                    "ProhibitSendReceive",
                ),
            ] {
                let err = fx
                    .app_query(
                        fx.user,
                        sql,
                        &[(&fx.mailbox, Type::INT8), (&fx.user, Type::INT8)],
                    )
                    .await
                    .unwrap_err();
                assert_eq!(err.sqlstate.as_deref(), Some("BZ001"));
                assert_eq!(err.message, message);
            }
            fx.status("mailbox", limits, 20, "ProhibitSend").await;
            fx.apply("mailbox", [1, 2, 3].map(Some)).await.unwrap();
            fx.status("mailbox", [1, 2, 3], 20, "ProhibitSendReceive")
                .await;
            fx.query(
                usage,
                &[
                    (&fx.mailbox, Type::INT8),
                    (&0_i64, Type::INT8),
                    (&fx.user, Type::INT8),
                ],
            )
            .await;
            fx.apply("mailbox", [None; 3]).await.unwrap();
            fx.apply("tenant", [40, 50, 60].map(Some)).await.unwrap();
            fx.status("tenant", [40, 50, 60], 0, "Normal").await;
        },
    )
    .await;
}

#[tokio::test]
async fn litigation_hold_preserves_edits_and_deletions() {
    with_fixture("litigation_hold_preserves_edits_and_deletions", check_hold).await;
}

async fn check_hold(fx: &Fixture) {
    let binding: &[Param<'_>] = &[(&fx.mailbox, Type::INT8), (&fx.user, Type::INT8)];
    fx.owner.query_one(
            "UPDATE public.mailboxes SET litigation_hold=true WHERE id=$1 AND user_id=$2 RETURNING id",
            &[&fx.mailbox, &fx.user],
        ).await.unwrap();
    let denied = fx
        .app_query(
            fx.user,
            "UPDATE public.mailboxes SET litigation_hold=false WHERE id=$1 AND user_id=$2",
            binding,
        )
        .await
        .unwrap_err();
    assert_eq!(denied.sqlstate.as_deref(), Some("42501"));

    let original = fx
        .query(
            "INSERT INTO public.messages
                (mailbox_id,folder_id,message_id,from_addr,subject,body_text,thread_id,raw_ref)
             VALUES ($1,public.get_tag_id('Inbox',$1),'<held@example.test>','a@example.test',
                     'before','original','ex29',encode(sha256(uuid_send(gen_random_uuid())),'hex'))
             RETURNING id,raw_ref,held",
            &[(&fx.mailbox, Type::INT8)],
        )
        .await;
    let id: i64 = original.get("id");
    let raw: &str = original.get("raw_ref");
    assert!(
        !original.get::<_, bool>("held"),
        "mailbox hold alone must protect the message"
    );
    let message: &[Param<'_>] = &[(&fx.mailbox, Type::INT8), (&id, Type::INT8)];
    fx.query(
        "UPDATE public.messages SET subject='after',body_text='edited',raw_ref='inline'
                  WHERE mailbox_id=$1 AND id=$2 RETURNING id",
        message,
    )
    .await;
    fx.query(
        "UPDATE public.messages SET is_deleted=true,deleted_at=now()
                  WHERE mailbox_id=$1 AND id=$2 RETURNING id",
        message,
    )
    .await;
    let purge = "DELETE FROM public.messages WHERE mailbox_id=$1 AND id=$2 RETURNING id";
    let err = fx.app_query(fx.user, purge, message).await.unwrap_err();
    assert_eq!(err.sqlstate.as_deref(), Some("BZ015"));
    let denied = fx
        .app_query(
            fx.user,
            "SELECT snapshot FROM public.recoverable_item_versions
             WHERE mailbox_id=$1 AND message_id=$2",
            message,
        )
        .await
        .unwrap_err();
    assert_eq!(denied.sqlstate.as_deref(), Some("42501"));

    fx.owner.query_one(
            "UPDATE public.mailboxes SET litigation_hold=false WHERE id=$1 AND user_id=$2 RETURNING id",
            &[&fx.mailbox, &fx.user],
        ).await.unwrap();
    assert_eq!(fx.query(purge, message).await.get::<_, i64>(0), id);
    let history = fx
        .owner
        .query(
            "SELECT folder,snapshot->>'subject',snapshot->>'body_text',raw_ref,
                    (snapshot->>'is_deleted')::boolean
             FROM public.recoverable_item_versions
             WHERE mailbox_id=$1 AND user_id=$2 AND tenant_id=$3 AND message_id=$4
             ORDER BY version_id",
            &[&fx.mailbox, &fx.user, &fx.tenant, &id],
        )
        .await
        .unwrap();
    assert_eq!(history.len(), 2);
    for (row, expected) in history.iter().zip([
        ["Versions", "before", "original", raw],
        ["Deletions", "after", "edited", "inline"],
    ]) {
        assert_eq!([0_usize, 1, 2, 3].map(|i| row.get::<_, &str>(i)), expected);
        assert!(!row.get::<_, bool>(4));
    }
    let live: bool = fx
        .owner
        .query_one(
            "SELECT public.blob_has_live_reference($1)
                    AND 'recoverable_item_versions.raw_ref'=ANY(public.blob_gc_live_sources($1))",
            &[&raw],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        live,
        "preserved MIME must remain live after the message is gone"
    );
}

const FIRST_RAW: &str = "From: a@example.test\r\n\r\none";
const LAST_RAW: &str = "From: a@example.test\r\n\r\ntwo";
const RAW_BYTES: i64 = FIRST_RAW.len() as i64;
const BROKEN: &[u8] = b"{broken";
const CHANGED: &[u8] = b"damaged";
const BEGIN_IMPORT: &str = "SELECT public.pst_import_begin($1,sha256('fixture.pst'),
       ARRAY[sha256($2),sha256('expected'),sha256($3),sha256($4)])::text";
const IMPORT_ITEM: &str =
    "SELECT message_id, quarantine_reason, quarantined_item, actual_sha256=sha256($4) AS measured
     FROM public.pst_import_item($1,$2::text::uuid,$3,$4)";
const CHECKPOINT: &str =
    "SELECT total,checkpoint,imported,quarantined,pending FROM public.pst_import_checkpoint($1,$2::text::uuid)";

impl Fixture {
    // The invoker-only importer needs all three local settings. WorkerTx clears
    // them and owns its GUCs, so use a fresh dedicated worker session per step.
    async fn worker_tx<'a>(&self, worker: &'a mut Client) -> Transaction<'a> {
        let tx = worker.transaction().await.unwrap();
        let scope = tx
            .query_one(
                "SELECT current_user='setjoin_worker' AND rolbypassrls AND NOT rolsuper,
                    set_config('app.current_user_id',$1::bigint::text,true),
                    set_config('app.current_mailbox_id',$2::bigint::text,true),
                    set_config('app.current_tenant_id',$3::bigint::text,true)
             FROM pg_catalog.pg_roles WHERE rolname=current_user",
                &[&self.user, &self.mailbox, &self.tenant],
            )
            .await
            .unwrap();
        assert!(scope.get::<_, bool>(0));
        tx
    }

    async fn worker_query(
        &self,
        sql: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Row, tokio_postgres::Error> {
        let mut worker = connect(&self.worker_dsn).await;
        let tx = self.worker_tx(&mut worker).await;
        let result = tx.query_one(sql, params).await;
        if result.is_ok() {
            tx.commit().await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }
        result
    }

    // Pin both envelopes to the provisioned UTC month. Replays need the exact
    // bytes hashed in the manifest, including the original receipt timestamp.
    async fn pst_envelopes(&self) -> [Vec<u8>; 2] {
        let rows = self
            .owner
            .query(
                r#"SELECT convert_to(jsonb_build_object(
                       'message_id', message_id, 'from', 'a@example.test', 'raw', raw,
                       'folder_path', 'Inbox', 'destination_tag', 'Inbox',
                       'received_at', to_char(now() AT TIME ZONE 'UTC',
                                              'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                       'is_read', false, 'is_flagged', false,
                       'content_sha256', encode(sha256(convert_to(raw, 'UTF8')), 'hex')
                   )::text, 'UTF8')
                   FROM (VALUES (1, '<one@example.test>', $1::text),
                                (4, '<two@example.test>', $2::text))
                        AS items(ordinal, message_id, raw)
                   ORDER BY ordinal"#,
                &[&FIRST_RAW, &LAST_RAW],
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        [0_usize, 1].map(|i| rows[i].get(0))
    }

    async fn begin_import(&self, first: &[u8], last: &[u8]) -> String {
        self.worker_query(BEGIN_IMPORT, &[&self.mailbox, &first, &BROKEN, &last])
            .await
            .unwrap()
            .get(0)
    }

    async fn item(
        &self,
        batch: &str,
        ordinal: i32,
        bytes: &[u8],
    ) -> Result<Row, tokio_postgres::Error> {
        self.worker_query(IMPORT_ITEM, &[&self.mailbox, &batch, &ordinal, &bytes])
            .await
    }

    async fn checkpoint(&self, batch: &str, expected: [i32; 5]) {
        let row = self
            .query(
                CHECKPOINT,
                &[(&self.mailbox, Type::INT8), (&batch, Type::TEXT)],
            )
            .await;
        assert_eq!(
            [0_usize, 1, 2, 3, 4].map(|i| row.get::<_, i32>(i)),
            expected
        );
        let effects = self
            .query(
                "SELECT used_bytes,jmap_email_state,
                    (SELECT count(*) FROM public.messages WHERE mailbox_id=$1),
                    (SELECT count(*) FROM public.jmap_changes_journal
                     WHERE mailbox_id=$1 AND datatype='email' AND op='created')
             FROM public.mailboxes WHERE id=$1 AND user_id=$2",
                &[(&self.mailbox, Type::INT8), (&self.user, Type::INT8)],
            )
            .await;
        let imported = i64::from(expected[2]);
        assert_eq!(
            [0_usize, 1, 2, 3].map(|i| effects.get::<_, i64>(i)),
            [imported * RAW_BYTES, imported, imported, imported]
        );
    }
}

fn assert_sqlstate(error: tokio_postgres::Error, code: &str) {
    assert_eq!(error.code().map(|s| s.code()), Some(code), "{error:?}");
}

#[tokio::test]
async fn pst_restart_quarantines_corruption_and_replays_receipts_once() {
    with_fixture(
        "pst_restart_quarantines_corruption_and_replays_receipts_once",
        async |fx: &Fixture| {
            let [first, last] = fx.pst_envelopes().await;
            let denied = fx
                .app_query(
                    fx.user,
                    BEGIN_IMPORT,
                    &[
                        (&fx.mailbox, Type::INT8),
                        (&first, Type::BYTEA),
                        (&BROKEN, Type::BYTEA),
                        (&last, Type::BYTEA),
                    ],
                )
                .await
                .unwrap_err();
            assert_eq!(denied.sqlstate.as_deref(), Some("42501"));

            let batch = fx.begin_import(&first, &last).await;
            let denied = fx
                .app_query(
                    fx.user,
                    IMPORT_ITEM,
                    &[
                        (&fx.mailbox, Type::INT8),
                        (&batch, Type::TEXT),
                        (&1_i32, Type::INT4),
                        (&first, Type::BYTEA),
                    ],
                )
                .await
                .unwrap_err();
            assert_eq!(denied.sqlstate.as_deref(), Some("42501"));
            let fingerprint = fx
                .query(
                    "SELECT manifest_sha256=sha256(sha256('fixture.pst') || sha256($3) ||
                     sha256('expected') || sha256($4) || sha256($5))
             FROM public.pst_import_batches WHERE mailbox_id=$1 AND batch_id=$2::text::uuid",
                    &[
                        (&fx.mailbox, Type::INT8),
                        (&batch, Type::TEXT),
                        (&first, Type::BYTEA),
                        (&BROKEN, Type::BYTEA),
                        (&last, Type::BYTEA),
                    ],
                )
                .await;
            assert!(fingerprint.get::<_, bool>(0));
            let reordered = fx
                .worker_query(BEGIN_IMPORT, &[&fx.mailbox, &last, &BROKEN, &first])
                .await
                .unwrap_err();
            assert_sqlstate(reordered, "23505");
            assert_sqlstate(fx.item(&batch, 2, CHANGED).await.unwrap_err(), "22023");
            fx.checkpoint(&batch, [4, 0, 0, 0, 4]).await;

            let first_id: i64 = fx.item(&batch, 1, &first).await.unwrap().get("message_id");
            fx.checkpoint(&batch, [4, 1, 1, 0, 3]).await;
            for (ordinal, bytes, reason) in
                [(2, CHANGED, "digest_mismatch"), (3, BROKEN, "invalid_item")]
            {
                let row = fx.item(&batch, ordinal, bytes).await.unwrap();
                assert_eq!(row.get::<_, Option<i64>>("message_id"), None);
                assert_eq!(row.get::<_, &str>("quarantine_reason"), reason);
                assert_eq!(row.get::<_, &[u8]>("quarantined_item"), bytes);
                assert!(row.get::<_, bool>("measured"));
            }
            fx.checkpoint(&batch, [4, 3, 1, 2, 1]).await;
            assert_eq!(fx.begin_import(&first, &last).await, batch);
            let replay = fx.item(&batch, 1, &first).await.unwrap();
            assert_eq!(replay.get::<_, i64>("message_id"), first_id);
            let bad_replay = fx.item(&batch, 2, CHANGED).await.unwrap();
            assert_eq!(
                bad_replay.get::<_, &str>("quarantine_reason"),
                "digest_mismatch"
            );
            assert_sqlstate(fx.item(&batch, 1, &last).await.unwrap_err(), "23505");

            // Fail after import_message has run. The message and receipt must
            // roll back together, leaving the same ordinal available for retry.
            fx.apply("mailbox", [1, RAW_BYTES, 2 * RAW_BYTES].map(Some))
                .await
                .unwrap();
            let error = fx.item(&batch, 4, &last).await.unwrap_err();
            assert_eq!(
                error.as_db_error().unwrap().message(),
                "ProhibitSendReceive"
            );
            assert_sqlstate(error, "BZ001");
            fx.checkpoint(&batch, [4, 3, 1, 2, 1]).await;
            fx.apply("mailbox", [None; 3]).await.unwrap();
            // Interrupt after a successful call, including receipt insertion,
            // but before COMMIT. A new session must still see ordinal 4 pending.
            {
                let mut worker = connect(&fx.worker_dsn).await;
                let tx = fx.worker_tx(&mut worker).await;
                let tentative = tx
                    .query_one(IMPORT_ITEM, &[&fx.mailbox, &batch, &4_i32, &last])
                    .await
                    .unwrap();
                assert!(tentative.get::<_, Option<i64>>("message_id").is_some());
                tx.rollback().await.unwrap();
            }
            assert_eq!(fx.begin_import(&first, &last).await, batch);
            fx.checkpoint(&batch, [4, 3, 1, 2, 1]).await;
            let last_id: i64 = fx.item(&batch, 4, &last).await.unwrap().get("message_id");
            assert_ne!(first_id, last_id);
            assert_eq!(
                fx.item(&batch, 4, &last)
                    .await
                    .unwrap()
                    .get::<_, i64>("message_id"),
                last_id
            );
            fx.checkpoint(&batch, [4, 4, 2, 2, 0]).await;
            let destinations = fx
                .query(
                    "SELECT array_agg(m.message_id ORDER BY i.ordinal)
                 FROM public.pst_import_items i JOIN public.messages m
                   ON m.mailbox_id=i.mailbox_id AND m.id=i.message_id
                  AND m.received_at=i.received_at
                 WHERE i.mailbox_id=$1 AND i.batch_id=$2::text::uuid",
                    &[(&fx.mailbox, Type::INT8), (&batch, Type::TEXT)],
                )
                .await;
            assert_eq!(
                destinations.get::<_, Vec<String>>(0),
                ["<one@example.test>", "<two@example.test>"]
            );
            let denied = fx
                .app_query(
                    fx.admin,
                    CHECKPOINT,
                    &[(&fx.mailbox, Type::INT8), (&batch, Type::TEXT)],
                )
                .await
                .unwrap_err();
            assert_eq!(denied.sqlstate.as_deref(), Some("42501"));
        },
    )
    .await;
}
