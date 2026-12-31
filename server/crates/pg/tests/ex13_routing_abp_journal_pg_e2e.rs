//! Live V028 tests for suite_misc. The owner provisions disposable tenants.
//! Policy calls use the application role. Transport calls use the worker role.

use futures_util::FutureExt;
use setjoin_contracts::{
    command::CommandEnvelope,
    ids::{ActorId, Digest, Generation, MailboxId, OperationId},
};
use setjoin_pg::{
    accepted_contract, mint, AppPool, CommandOutcome, Param, Rejection, Row, StatementFailure,
    Type, WorkerPool, WorkerTx,
};
use std::{
    io::Write,
    panic::AssertUnwindSafe,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use tokio_postgres::{Client, NoTls, Transaction};

struct Account {
    user: i64,
    mailbox: i64,
    email: String,
}

struct Fixture {
    owner: Client,
    app: AppPool,
    foreign_app: AppPool,
    worker: WorkerPool,
    tenant: i64,
    domain: String,
    other: i64,
    group: i64,
    admin: Account,
    first: Account,
    second: Account,
    foreign: Account,
}

async fn account(tx: &Transaction<'_>, tenant: i64, label: &str) -> Account {
    let row = tx
        .query_one(
            "WITH u AS (
           INSERT INTO public.users(id,username,domain_id,email,display_name)
           SELECT nextval('public.mk_account_user_seq'), $2::text || '-' || d.id, d.id,
                  $2 || '@' || d.name, $2
           FROM public.domains d WHERE d.id=$1 RETURNING id,domain_id,email,display_name
         )
         INSERT INTO public.mailboxes(id,user_id,domain_id,email,display_name,is_primary)
         SELECT nextval('public.mk_account_mb_seq'),id,domain_id,email,display_name,true FROM u
         RETURNING user_id,id,email",
            &[&tenant, &label],
        )
        .await
        .expect("create scoped account");
    let account = Account {
        user: row.get(0),
        mailbox: row.get(1),
        email: row.get(2),
    };
    assert_ne!(account.user, account.mailbox);
    account
}

// AppPool sets actor and mailbox locally but has no tenant preamble parameter.
// Pin each dedicated, single-tenant PG17 test pool at connection startup.
fn tenant_pool(dsn: &str, tenant: i64) -> AppPool {
    let scoped = if dsn.starts_with("postgres://") || dsn.starts_with("postgresql://") {
        let separator = if dsn.contains('?') { '&' } else { '?' };
        format!("{dsn}{separator}options=-c%20app.current_tenant_id%3D{tenant}")
    } else {
        format!("{dsn} options='-c app.current_tenant_id={tenant}'")
    };
    AppPool::from_dsn(&scoped, 1).unwrap_or_else(|_| panic!("invalid DB_APP_DSN"))
}

async fn with_fixture(test: &str, body: impl AsyncFnOnce(&Fixture)) {
    let env = |key: &str| std::env::var(key).ok().filter(|s| !s.trim().is_empty());
    let (Some(owner_dsn), Some(app_dsn), Some(worker_dsn)) = (
        env("TEST_DB_DSN").or_else(|| env("DB_DSN")),
        env("DB_APP_DSN"),
        env("DB_WORKER_DSN"),
    ) else {
        if env("REQUIRE_DB").as_deref() == Some("1") {
            panic!("REQUIRE_DB=1 but {test} needs owner, DB_APP_DSN and DB_WORKER_DSN");
        }
        writeln!(
            std::io::stderr().lock(),
            "SETJOIN-PG-DB-SKIP (reason=no-dsn) test={test}"
        )
        .unwrap();
        return;
    };
    let (mut owner, connection) = tokio_postgres::connect(&owner_dsn, NoTls)
        .await
        .unwrap_or_else(|_| panic!("fixture connection failed"));
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let worker =
        WorkerPool::from_dsn(&worker_dsn, 1).unwrap_or_else(|_| panic!("invalid DB_WORKER_DSN"));
    let mut check = worker.begin_read_write().await.unwrap();
    assert!(check
        .query(
            "SELECT current_user='setjoin_worker' AND session_user=current_user
                AND rolbypassrls AND NOT rolsuper FROM pg_roles WHERE rolname=current_user",
            &[],
        )
        .await
        .unwrap()[0]
        .get::<_, bool>(0));
    check.rollback().await.unwrap();

    let tx = owner.transaction().await.unwrap();
    let domains = tx
        .query(
            "INSERT INTO public.domains(name)
         SELECT 'ex28-' || gen_random_uuid()::text || '.test' FROM generate_series(1,2)
         RETURNING id,name",
            &[],
        )
        .await
        .unwrap();
    let tenant = domains[0].get(0);
    let domain: String = domains[0].get(1);
    let other = domains[1].get(0);
    let admin = account(&tx, tenant, "admin").await;
    let first = account(&tx, tenant, "first").await;
    let second = account(&tx, tenant, "second").await;
    let foreign = account(&tx, other, "foreign").await;
    let group: i64 = tx
        .query_one(
            "INSERT INTO public.admin_role_groups(name,permissions)
         VALUES ($1,ARRAY['domains.write','identity.write','compliance.write']) RETURNING id",
            &[&domain],
        )
        .await
        .unwrap()
        .get(0);
    tx.execute(
        "INSERT INTO public.admin_role_assignments(user_id,role_group_id,granted_by)
         VALUES ($1,$2,$3)",
        &[&admin.user, &group, &first.user],
    )
    .await
    .unwrap();
    let app = tenant_pool(&app_dsn, tenant);
    let foreign_app = tenant_pool(&app_dsn, other);
    tx.commit().await.unwrap();

    let mut fx = Fixture {
        owner,
        app,
        foreign_app,
        worker,
        tenant,
        domain,
        other,
        group,
        admin,
        first,
        second,
        foreign,
    };
    let result = AssertUnwindSafe(async {
        for (pool, id, actor) in [
            (&fx.app, tenant, &fx.admin),
            (&fx.foreign_app, other, &fx.foreign),
        ] {
            let row = app_query(
                pool,
                actor,
                actor,
                "SELECT current_user='setjoin_app' AND session_user=current_user
                        AND NOT (rolsuper OR rolbypassrls),
                        current_setting('app.current_tenant_id')::bigint,
                        (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class
                         WHERE oid='public.address_book_policy_assignments'::regclass)
                 FROM pg_roles WHERE rolname=current_user",
                &[],
            )
            .await
            .unwrap();
            assert!(row.get::<_, bool>(0));
            assert_eq!(row.get::<_, i64>(1), id);
            assert!(row.get::<_, bool>(2), "assignment RLS must be forced");
        }
        body(&fx).await;
    })
    .catch_unwind()
    .await;
    fx.cleanup().await;
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

impl Fixture {
    async fn cleanup(&mut self) {
        // Worker evidence is rolled back in each case. Preserve the chained admin audit.
        let tx = self.owner.transaction().await.unwrap();
        tx.execute(
            "DELETE FROM public.admin_role_assignments WHERE user_id=$1 AND role_group_id=$2",
            &[&self.admin.user, &self.group],
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.admin_role_groups WHERE id=$1 AND name=$2",
            &[&self.group, &self.domain],
        )
        .await
        .unwrap();
        for sql in [
            "DELETE FROM public.notify_intents WHERE channel='exchange:' || $1::bigint::text",
            "DELETE FROM public.journaling_rules WHERE tenant_id=$1",
            "DELETE FROM public.address_book_policy_assignments WHERE tenant_id=$1",
            "DELETE FROM public.address_book_policies WHERE tenant_id=$1",
            "DELETE FROM public.address_book_lists WHERE tenant_id=$1",
            "DELETE FROM public.accepted_domains WHERE tenant_id=$1",
            "DELETE FROM public.coexistence_connectors WHERE tenant_id=$1",
        ] {
            tx.execute(sql, &[&self.tenant]).await.unwrap();
        }
        for a in [&self.admin, &self.first, &self.second, &self.foreign] {
            tx.execute(
                "DELETE FROM public.mailboxes WHERE id=$1 AND user_id=$2",
                &[&a.mailbox, &a.user],
            )
            .await
            .unwrap();
            tx.execute(
                "DELETE FROM public.users WHERE id=$1 AND email=$2",
                &[&a.user, &a.email],
            )
            .await
            .unwrap();
        }
        tx.execute(
            "DELETE FROM public.domains WHERE id IN ($1,$2)",
            &[&self.tenant, &self.other],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    async fn admin(
        &self,
        sql: &'static str,
        params: &[Param<'_>],
    ) -> Result<Row, StatementFailure> {
        app_query(&self.app, &self.admin, &self.admin, sql, params).await
    }

    async fn worker_query(&self, sql: &str, params: &[Param<'_>]) -> Result<Row, StatementFailure> {
        let mut tx = self.worker.begin_read_write().await.unwrap();
        let result = tx.query(sql, params).await;
        tx.rollback().await.unwrap();
        result.map(one)
    }
}

fn one(mut rows: Vec<Row>) -> Row {
    assert_eq!(rows.len(), 1);
    rows.pop().unwrap()
}

// Even resolution takes row locks. Use a write transaction for every application call.
async fn app_query(
    pool: &AppPool,
    actor: &Account,
    selected: &Account,
    sql: &'static str,
    params: &[Param<'_>],
) -> Result<Row, StatementFailure> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let principal = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(actor.user).unwrap(),
        MailboxId::new(selected.mailbox).unwrap(),
        Generation(1),
    );
    let mut id = [0; 16];
    id[..8].copy_from_slice(&actor.user.to_be_bytes());
    id[8..].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    let envelope = CommandEnvelope {
        operation: OperationId(id),
        authority: principal.authority(),
        binding: accepted_contract(),
        payload_digest: Digest([28; 32]),
        command: (),
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    match pool
        .run_mailbox_write_pipelined(&envelope, &principal, deadline, sql, params, Ok)
        .await
    {
        CommandOutcome::Committed(rows) => Ok(one(rows)),
        CommandOutcome::RolledBack(Rejection::Statement(error)) => Err(error),
        outcome => panic!("unexpected application outcome: {outcome:?}"),
    }
}

fn rejected<T>(result: Result<T, StatementFailure>, code: &str) -> StatementFailure {
    let error = result.err().expect("statement unexpectedly succeeded");
    assert_eq!(error.sqlstate.as_deref(), Some(code), "{error:?}");
    error
}

const APPLY: &str =
    "SELECT domain_name,revision FROM public.accepted_domain_apply($1,$2,$3,$4,true)";
const ROUTE: &str =
    "SELECT route,connector_id,revision FROM public.accepted_domain_route($1,$2,$3)";

#[tokio::test]
async fn accepted_domain_cutovers_pin_tenant_and_connector() {
    with_fixture("accepted_domain_cutovers", async |fx| {
        let mut tx = fx.worker.begin_read_write().await.unwrap();
        tx.execute(
            "INSERT INTO public.coexistence_connectors(tenant_id,connector_id,destination,enabled)
             VALUES ($1,7,$2,true), ($1,8,$2,false)",
            &[(&fx.tenant, Type::INT8), (&fx.domain, Type::TEXT)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let mixed = fx.domain.to_ascii_uppercase();
        let apply = async |revision: i64, kind: &str, connector: Option<i64>| {
            fx.admin(
                APPLY,
                &[
                    (&mixed, Type::TEXT),
                    (&revision, Type::INT8),
                    (&kind, Type::TEXT),
                    (&connector, Type::INT8),
                ],
            )
            .await
        };
        let route = async |tenant: i64, local: bool| {
            fx.worker_query(
                ROUTE,
                &[
                    (&tenant, Type::INT8),
                    (&mixed, Type::TEXT),
                    (&local, Type::BOOL),
                ],
            )
            .await
        };
        let foreign_name = fx.foreign.email.split_once('@').unwrap().1;
        rejected(
            fx.admin(
                "SELECT revision FROM public.accepted_domain_apply($1,0,'Authoritative',NULL,true)",
                &[(&foreign_name, Type::TEXT)],
            )
            .await,
            "42501",
        );

        let local = ("DeliverLocal", None);
        let external = ("ExternalRelay", Some(7_i64));
        for (revision, kind, connector, hit, miss) in [
            (
                1_i64,
                "Authoritative",
                None,
                local,
                ("RejectUnknownRecipient", None),
            ),
            (
                2,
                "InternalRelay",
                Some(7),
                local,
                ("InternalRelay", Some(7)),
            ),
            (3, "ExternalRelay", Some(7), external, external),
        ] {
            let row = apply(revision - 1, kind, connector).await.unwrap();
            assert_eq!(row.get::<_, String>(0), fx.domain);
            assert_eq!(row.get::<_, i64>(1), revision);
            for (known, (decision, pinned)) in [(true, hit), (false, miss)] {
                let row = route(fx.tenant, known).await.unwrap();
                assert_eq!(row.get::<_, String>(0), decision);
                assert_eq!(row.get::<_, Option<i64>>(1), pinned);
                assert_eq!(row.get::<_, i64>(2), revision);
            }
            rejected(route(fx.other, false).await, "42501");
        }
        rejected(apply(2, "Authoritative", None).await, "40001");
        rejected(apply(3, "InternalRelay", Some(8)).await, "42501");
        rejected(
            fx.admin(
                ROUTE,
                &[
                    (&fx.tenant, Type::INT8),
                    (&mixed, Type::TEXT),
                    (&true, Type::BOOL),
                ],
            )
            .await,
            "42501",
        );

        let mut tx = fx.worker.begin_read_write().await.unwrap();
        let disabled = tx
            .execute(
                "UPDATE public.coexistence_connectors SET enabled=false
             WHERE tenant_id=$1 AND connector_id=7",
                &[(&fx.tenant, Type::INT8)],
            )
            .await
            .unwrap();
        assert_eq!(disabled, 1);
        tx.commit().await.unwrap();
        let error = rejected(route(fx.tenant, true).await, "42501");
        assert_eq!(error.message, "Relay connector unavailable");
    })
    .await;
}

const ASSIGN: &str = "SELECT public.address_book_policy_assign($1,$2,$3)";
const RESOLVE: &str =
    "SELECT (policy).tenant_id, (policy).policy_id, (policy).global_address_list_id,
      (policy).room_list_id, (policy).offline_address_book_id, (policy).address_list_ids,
      (policy).generation, assignment_generation FROM public.address_book_policy_resolve($1)";
const VISIBLE: &str = "SELECT count(*) FROM public.address_book_policy_assignments
                        WHERE tenant_id=$1 AND mailbox_id=$2 AND user_id=$3";

#[tokio::test]
async fn address_book_resolution_is_bound_to_live_viewer_and_tenant() {
    with_fixture("address_book_resolution", async |fx| {
        let mut tx = fx.worker.begin_read_write().await.unwrap();
        tx.execute(
            "INSERT INTO public.address_book_lists(tenant_id,list_id,kind,enabled) VALUES
             ($1,1,'GlobalAddressList',true),($1,2,'RoomList',true),
             ($1,3,'OfflineAddressBook',true),($1,4,'AddressList',true),
             ($1,5,'GlobalAddressList',true),($1,6,'AddressList',true)",
            &[(&fx.tenant, Type::INT8)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let assign = async |viewer: &Account, generation: i64, policy: Option<i64>| {
            app_query(
                &fx.app,
                &fx.admin,
                viewer,
                ASSIGN,
                &[
                    (&viewer.mailbox, Type::INT8),
                    (&generation, Type::INT8),
                    (&policy, Type::INT8),
                ],
            )
            .await
        };
        for (viewer, policy, gal, list, name) in [
            (&fx.first, 11_i64, 1_i64, 4_i64, "North"),
            (&fx.second, 12, 5, 6, "South"),
        ] {
            let row = fx
                .admin(
                    "SELECT public.address_book_policy_apply($1,0,$2,$3,2,3,ARRAY[$4],true)",
                    &[
                        (&policy, Type::INT8),
                        (&name, Type::TEXT),
                        (&gal, Type::INT8),
                        (&list, Type::INT8),
                    ],
                )
                .await
                .unwrap();
            assert_eq!(row.get::<_, i64>(0), 1);
            assert_eq!(
                assign(viewer, 0, Some(policy))
                    .await
                    .unwrap()
                    .get::<_, i64>(0),
                1
            );
        }
        rejected(assign(&fx.foreign, 0, Some(11)).await, "42501");
        rejected(
            app_query(
                &fx.app,
                &fx.first,
                &fx.first,
                ASSIGN,
                &[
                    (&fx.first.mailbox, Type::INT8),
                    (&1_i64, Type::INT8),
                    (&12_i64, Type::INT8),
                ],
            )
            .await,
            "42501",
        );
        for (viewer, policy, gal, list) in [(&fx.first, 11, 1, 4), (&fx.second, 12, 5, 6)] {
            let row = app_query(
                &fx.app,
                viewer,
                viewer,
                RESOLVE,
                &[(&viewer.mailbox, Type::INT8)],
            )
            .await
            .unwrap();
            assert_eq!(row.get::<_, i64>(0), fx.tenant);
            assert_eq!(row.get::<_, i64>(1), policy);
            assert_eq!(row.get::<_, i64>(2), gal);
            assert_eq!(row.get::<_, i64>(3), 2);
            assert_eq!(row.get::<_, i64>(4), 3);
            assert_eq!(row.get::<_, Vec<i64>>(5), vec![list]);
            assert_eq!(row.get::<_, i64>(6), 1);
            assert_eq!(row.get::<_, i64>(7), 1);
        }

        let visible = async |pool: &AppPool, actor: &Account| {
            app_query(
                pool,
                actor,
                &fx.first,
                VISIBLE,
                &[
                    (&fx.tenant, Type::INT8),
                    (&fx.first.mailbox, Type::INT8),
                    (&fx.first.user, Type::INT8),
                ],
            )
            .await
            .unwrap()
            .get::<_, i64>(0)
        };
        assert_eq!(visible(&fx.app, &fx.first).await, 1);
        for (pool, actor) in [
            (&fx.app, &fx.second),
            (&fx.foreign_app, &fx.first),
            (&fx.foreign_app, &fx.foreign),
        ] {
            assert_eq!(visible(pool, actor).await, 0);
            rejected(
                app_query(
                    pool,
                    actor,
                    &fx.first,
                    RESOLVE,
                    &[(&fx.first.mailbox, Type::INT8)],
                )
                .await,
                "42501",
            );
        }
        assert_eq!(
            assign(&fx.first, 1, None).await.unwrap().get::<_, i64>(0),
            2
        );
        rejected(assign(&fx.first, 1, Some(12)).await, "40001");
        assert_eq!(visible(&fx.app, &fx.first).await, 0);
        rejected(
            app_query(
                &fx.app,
                &fx.first,
                &fx.first,
                RESOLVE,
                &[(&fx.first.mailbox, Type::INT8)],
            )
            .await,
            "42501",
        );
    })
    .await;
}

const TRANSPORT: &str = "2dc693be-a9b2-4b27-95dd-730dd67ba2e1";
const SECOND_TRANSPORT: &str = "2dc693be-a9b2-4b27-95dd-730dd67ba2e2";
const MESSAGE: &str = "<original@example.test>";
const PARTICIPANTS: &[&str] = &[
    "sender@example.test",
    "represented@example.test",
    "to@example.test",
    "cc@example.test",
    "blind@example.test",
    "expanded@example.test",
];
const REPORT: &[u8] = b"From: journal@example.test\r\n\
    MIME-Version: 1.0\r\nContent-Type: message/rfc822\r\n\r\n\
    Message-ID: <original@example.test>\r\nFrom: represented@example.test\r\n\
    Sender: sender@example.test\r\nTo: to@example.test\r\nCc: cc@example.test\r\n\r\n\
    Original body\r\n";

const RULE: &str = "SELECT public.journaling_rule_apply(19,$1,'Global',NULL,$2,$3,$4,true)";

impl Fixture {
    async fn rule(&self, revision: i64, mode: &str) -> i64 {
        self.admin(
            RULE,
            &[
                (&revision, Type::INT8),
                (&self.first.mailbox, Type::INT8),
                (&self.second.mailbox, Type::INT8),
                (&mode, Type::TEXT),
            ],
        )
        .await
        .unwrap()
        .get(0)
    }

    async fn capture(
        &self,
        tx: &mut WorkerTx,
        revision: i64,
        wrapped: bool,
        outcome: &str,
    ) -> Result<Row, StatementFailure> {
        self.capture_report(tx, revision, wrapped, outcome, TRANSPORT, REPORT)
            .await
    }

    async fn capture_report(
        &self,
        tx: &mut WorkerTx,
        revision: i64,
        wrapped: bool,
        outcome: &str,
        transport: &str,
        report: &[u8],
    ) -> Result<Row, StatementFailure> {
        tx.query(
            "SELECT incident_id::text,generation,attempt_count,status,outcome,
                    next_attempt_at=recorded_at+interval '1 minute',next_attempt_at IS NULL
             FROM public.journaling_failure($1,19,$2,$3::uuid,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
            &[
                (&self.tenant, Type::INT8),
                (&revision, Type::INT8),
                (&transport, Type::TEXT),
                (&self.first.mailbox, Type::INT8),
                (&self.second.mailbox, Type::INT8),
                (&self.first.email, Type::TEXT),
                (&self.second.email, Type::TEXT),
                (&MESSAGE, Type::TEXT),
                (&PARTICIPANTS, Type::TEXT_ARRAY),
                (&report, Type::BYTEA),
                (&wrapped, Type::BOOL),
                (&outcome, Type::TEXT),
            ],
        )
        .await
        .map(one)
    }
}

#[tokio::test]
async fn strict_journaling_blocks_delivery_and_defer_pins_the_complete_report() {
    with_fixture("journaling_failure", async |fx| {
        rejected(
            fx.admin(
                RULE,
                &[
                    (&0_i64, Type::INT8),
                    (&fx.first.mailbox, Type::INT8),
                    (&fx.foreign.mailbox, Type::INT8),
                    (&"defer", Type::TEXT),
                ],
            )
            .await,
            "42501",
        );
        assert_eq!(fx.rule(0, "fail_closed").await, 1);
        let mut tx = fx.worker.begin_read_write().await.unwrap();
        let error = rejected(fx.capture(&mut tx, 1, true, "transient").await, "42501");
        assert_eq!(error.message, "Journal failure blocks primary delivery");
        tx.rollback().await.unwrap();
        let empty = fx
            .worker_query(
                "SELECT NOT EXISTS(SELECT FROM public.journaling_envelopes
                               WHERE tenant_id=$1 AND journal_mailbox_id=$2)
             AND NOT EXISTS(SELECT FROM public.journaling_dead_letter WHERE tenant_id=$1)",
                &[(&fx.tenant, Type::INT8), (&fx.first.mailbox, Type::INT8)],
            )
            .await
            .unwrap();
        assert!(empty.get::<_, bool>(0));

        assert_eq!(fx.rule(1, "defer").await, 2);
        for (revision, wrapped) in [(1, true), (2, false)] {
            let mut tx = fx.worker.begin_read_write().await.unwrap();
            rejected(
                fx.capture(&mut tx, revision, wrapped, "transient").await,
                "42501",
            );
            tx.rollback().await.unwrap();
        }
        let mut tx = fx.worker.begin_read_write().await.unwrap();
        let mut incidents = std::collections::BTreeSet::new();
        for transport in [TRANSPORT, SECOND_TRANSPORT] {
            let first = fx
                .capture_report(&mut tx, 2, true, "transient", transport, REPORT)
                .await
                .unwrap();
            let incident: String = first.get(0);
            assert_eq!(first.get::<_, i32>(1), 1);
            assert_eq!(first.get::<_, i32>(2), 1);
            assert_eq!(first.get::<_, String>(3), "deferred");
            assert_eq!(first.get::<_, String>(4), "transient");
            assert!(first.get::<_, bool>(5));

            let evidence = one(tx
                .query(
                    "SELECT e.transport_id::text,e.rule_id,e.rule_revision,e.alternate_mailbox_id,
                        e.journal_address,e.alternate_address,e.message_id,e.participants,e.report,
                        e.report_sha256=sha256($4) AS digest_matches,
                        d.retention_until=e.created_at+interval '7 days' AS retained,
                        d.generation=1 AND d.status='deferred' AND d.attempt_count=1 AS first_attempt,
                        ARRAY(SELECT n.payload FROM public.notify_intents n WHERE n.channel='admin:alert'
                              AND n.payload LIKE '%'||e.incident_id::text||'%')
                           = ARRAY[jsonb_build_object('type','journal_dead_letter',
                               'incident',e.incident_id,'failure','transient','severity','warning')::text]
                           AS redacted_alert
                 FROM public.journaling_envelopes e
                 JOIN public.journaling_dead_letter d USING (tenant_id,incident_id)
                 WHERE e.tenant_id=$1 AND e.incident_id=$2::uuid AND e.journal_mailbox_id=$3",
                    &[
                        (&fx.tenant, Type::INT8),
                        (&incident, Type::TEXT),
                        (&fx.first.mailbox, Type::INT8),
                        (&REPORT, Type::BYTEA),
                    ],
                )
                .await
                .unwrap());
            assert_eq!(evidence.get::<_, String>(0), transport);
            assert_eq!(evidence.get::<_, i64>(1), 19);
            assert_eq!(evidence.get::<_, i64>(2), 2);
            assert_eq!(evidence.get::<_, i64>(3), fx.second.mailbox);
            assert_eq!(evidence.get::<_, String>(4), fx.first.email);
            assert_eq!(evidence.get::<_, String>(5), fx.second.email);
            assert_eq!(evidence.get::<_, String>(6), MESSAGE);
            assert_eq!(evidence.get::<_, Vec<String>>(7), PARTICIPANTS);
            assert_eq!(evidence.get::<_, Vec<u8>>(8), REPORT);
            for field in [
                "digest_matches",
                "retained",
                "first_attempt",
                "redacted_alert",
            ] {
                assert!(evidence.get::<_, bool>(field), "journal evidence: {field}");
            }
            assert!(incidents.insert(incident));
        }
        rejected(fx.capture(&mut tx, 2, true, "transient").await, "23505");
        tx.rollback().await.unwrap();

        let mut tx = fx.worker.begin_read_write().await.unwrap();
        fx.capture(&mut tx, 2, true, "transient").await.unwrap();
        rejected(
            fx.capture_report(&mut tx, 2, true, "transient", TRANSPORT, DUE_REPORT)
                .await,
            "23505",
        );
        tx.rollback().await.unwrap();

        let mut tx = fx.worker.begin_read_write().await.unwrap();
        let terminal = fx.capture(&mut tx, 2, true, "terminal").await.unwrap();
        assert_eq!(terminal.get::<_, String>(3), "quarantined");
        assert!(terminal.get::<_, bool>(6));
        tx.rollback().await.unwrap();
    })
    .await;
}

// Seed an independent due snapshot alongside a real failure. Both stay inside
// the worker transaction so cleanup never needs to modify immutable evidence.
async fn due(tx: &mut WorkerTx, fx: &Fixture, incident: &str, expired: bool) -> String {
    let row = one(tx
        .query(
            "WITH earlier AS (
           INSERT INTO public.journaling_envelopes(tenant_id,transport_id,rule_id,rule_revision,
             journal_mailbox_id,alternate_mailbox_id,journal_address,alternate_address,
             message_id,participants,report,created_at)
           SELECT tenant_id,gen_random_uuid(),rule_id,rule_revision,journal_mailbox_id,
                  alternate_mailbox_id,journal_address,alternate_address,message_id,participants,
                  $4,now()-CASE WHEN $5 THEN interval '8 days' ELSE interval '1 hour' END
           FROM public.journaling_envelopes
           WHERE tenant_id=$1 AND incident_id=$2::uuid AND journal_mailbox_id=$3
           RETURNING tenant_id,incident_id,created_at
         )
         INSERT INTO public.journaling_dead_letter(tenant_id,incident_id,generation,attempt_count,
            status,outcome,recorded_at,next_attempt_at,retention_until)
         SELECT tenant_id,incident_id,1,1,'deferred','transient',created_at,
                created_at+interval '1 minute',created_at+interval '7 days' FROM earlier
         RETURNING incident_id::text",
            &[
                (&fx.tenant, Type::INT8),
                (&incident, Type::TEXT),
                (&fx.first.mailbox, Type::INT8),
                (&DUE_REPORT, Type::BYTEA),
                (&expired, Type::BOOL),
            ],
        )
        .await
        .unwrap());
    row.get(0)
}

const DUE_REPORT: &[u8] = b"From: journal@example.test\r\n\r\nEarlier report\r\n";

async fn retry(
    tx: &mut WorkerTx,
    tenant: i64,
    incident: &str,
    generation: i32,
    outcome: &str,
    mailbox: i64,
    report: &[u8],
) -> Result<Row, StatementFailure> {
    tx.query(
        "SELECT generation,attempt_count,status,outcome,next_attempt_at IS NULL,
                next_attempt_at=recorded_at+interval '2 minutes'
         FROM public.journaling_retry($1,$2::uuid,$3,$4,$5,sha256($6))",
        &[
            (&tenant, Type::INT8),
            (&incident, Type::TEXT),
            (&generation, Type::INT4),
            (&outcome, Type::TEXT),
            (&mailbox, Type::INT8),
            (&report, Type::BYTEA),
        ],
    )
    .await
    .map(one)
}

#[tokio::test]
async fn dead_letter_retry_requires_a_due_tenant_bound_receipt() {
    with_fixture("journaling_retry", async |fx| {
        assert_eq!(fx.rule(0, "defer").await, 1);
        let journal = fx.first.mailbox;
        for (tenant, mailbox, report) in [
            (fx.other, journal, DUE_REPORT),
            (fx.tenant, fx.second.mailbox, DUE_REPORT),
            (fx.tenant, journal, REPORT),
        ] {
            let mut tx = fx.worker.begin_read_write().await.unwrap();
            let initial = fx.capture(&mut tx, 1, true, "transient").await.unwrap();
            let id = due(&mut tx, fx, initial.get(0), false).await;
            let error = rejected(
                retry(&mut tx, tenant, &id, 1, "delivered", mailbox, report).await,
                "42501",
            );
            assert_eq!(error.message, "Unverified journal attempt");
            tx.rollback().await.unwrap();
        }
        let mut tx = fx.worker.begin_read_write().await.unwrap();
        let initial = fx.capture(&mut tx, 1, true, "transient").await.unwrap();
        rejected(
            retry(
                &mut tx,
                fx.tenant,
                initial.get(0),
                1,
                "claim",
                journal,
                REPORT,
            )
            .await,
            "42501",
        );
        tx.rollback().await.unwrap();

        for (outcome, status, attempts) in [
            ("transient", "deferred", 2),
            ("delivered", "delivered", 2),
            ("expired", "quarantined", 1),
        ] {
            let mut tx = fx.worker.begin_read_write().await.unwrap();
            let initial = fx.capture(&mut tx, 1, true, "transient").await.unwrap();
            let expired = outcome == "expired";
            let id = due(&mut tx, fx, initial.get(0), expired).await;
            let sibling = due(&mut tx, fx, initial.get(0), false).await;
            assert_ne!(id, sibling);
            if !expired {
                let claim = retry(&mut tx, fx.tenant, &id, 1, "claim", journal, DUE_REPORT)
                    .await
                    .unwrap();
                assert_eq!(claim.get::<_, i32>(0), 1);
                assert_eq!(claim.get::<_, i32>(1), 1);
                assert_eq!(claim.get::<_, String>(2), "deferred");
            }
            let settled = retry(&mut tx, fx.tenant, &id, 1, outcome, journal, DUE_REPORT)
                .await
                .unwrap();
            assert_eq!(settled.get::<_, i32>(0), 2);
            assert_eq!(settled.get::<_, i32>(1), attempts);
            assert_eq!(settled.get::<_, String>(2), status);
            assert_eq!(settled.get::<_, String>(3), outcome);
            if status == "deferred" {
                assert!(settled.get::<_, bool>(5));
            } else {
                assert!(settled.get::<_, bool>(4));
            }
            let independent = retry(
                &mut tx, fx.tenant, &sibling, 1, "terminal", journal, DUE_REPORT,
            )
            .await
            .unwrap();
            assert_eq!(independent.get::<_, i32>(0), 2);
            assert_eq!(independent.get::<_, String>(3), "terminal");
            let history = one(tx
                .query(
                    "SELECT array_agg(status ORDER BY generation)
                 FROM public.journaling_dead_letter WHERE tenant_id=$1 AND incident_id=$2::uuid",
                    &[(&fx.tenant, Type::INT8), (&id, Type::TEXT)],
                )
                .await
                .unwrap());
            assert_eq!(history.get::<_, Vec<String>>(0), ["deferred", status]);
            if status != "deferred" {
                rejected(
                    retry(&mut tx, fx.tenant, &id, 2, "delivered", journal, DUE_REPORT).await,
                    "42501",
                );
            }
            tx.rollback().await.unwrap();
        }

        // Seed an already-due successor so backoff cannot mask a stale generation.
        let mut tx = fx.worker.begin_read_write().await.unwrap();
        let initial = fx.capture(&mut tx, 1, true, "transient").await.unwrap();
        let id = due(&mut tx, fx, initial.get(0), false).await;
        tx.execute(
            "INSERT INTO public.journaling_dead_letter(tenant_id,incident_id,generation,
                 attempt_count,status,outcome,recorded_at,next_attempt_at,retention_until)
             SELECT tenant_id,incident_id,2,2,'deferred','transient',next_attempt_at,
                    next_attempt_at+interval '2 minutes',retention_until
             FROM public.journaling_dead_letter
             WHERE tenant_id=$1 AND incident_id=$2::uuid AND generation=1",
            &[(&fx.tenant, Type::INT8), (&id, Type::TEXT)],
        )
        .await
        .unwrap();
        let claim = retry(&mut tx, fx.tenant, &id, 2, "claim", journal, DUE_REPORT)
            .await
            .unwrap();
        assert_eq!(claim.get::<_, i32>(0), 2);
        rejected(
            retry(&mut tx, fx.tenant, &id, 1, "delivered", journal, DUE_REPORT).await,
            "42501",
        );
        tx.rollback().await.unwrap();
    })
    .await;
}
