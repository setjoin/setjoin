//! EX13-05/06 live PostgreSQL tests. Each app request gets a new transaction
//! on the same one-connection pool, including requests after a revocation.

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
    panic::{resume_unwind, AssertUnwindSafe},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use tokio_postgres::{Client, NoTls, Transaction};

fn dsn(test: &str, names: &[&str]) -> Option<String> {
    let value = names
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|s| !s.is_empty()));
    if value.is_none() {
        let reason = names.join(" or ");
        if std::env::var("REQUIRE_DB").as_deref() == Ok("1") {
            panic!("REQUIRE_DB=1 but {test} requires {reason}");
        }
        let _ = writeln!(
            std::io::stderr().lock(),
            "SETJOIN-PG-DB-SKIP (reason=missing {reason}) test={test}"
        );
    }
    value
}

async fn connect(dsn: &str) -> Client {
    let (client, connection) = tokio_postgres::connect(dsn, NoTls)
        .await
        .expect("connect test database");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client
}

struct Account {
    user: i64,
    mailbox: i64,
    domain: i64,
    email: String,
}

impl Account {
    fn select(&self, target: &Account) -> VerifiedMailbox {
        mint::mailbox(
            setjoin_pg_mint::AUTHORITY,
            ActorId::new(self.user).unwrap(),
            MailboxId::new(target.mailbox).unwrap(),
            Generation(1),
        )
    }

    // mk_account always uses the same domain. Keep its divergent sequences,
    // but give each account an independent tenant with optional scoped rights.
    async fn seed(tx: &Transaction<'_>, permission: Option<&str>) -> Self {
        let ids = tx
            .query_one(
                "SELECT nextval('public.mk_account_user_seq'), nextval('public.mk_account_mb_seq')",
                &[],
            )
            .await
            .unwrap();
        let user: i64 = ids.get(0);
        let mailbox: i64 = ids.get(1);
        assert_ne!(user, mailbox);
        let name = format!("ex13-{mailbox}");
        let host = format!("{name}.test");
        let email = format!("Owner@{host}");
        let domain: i64 = tx
            .query_one(
                "INSERT INTO public.domains(name) VALUES ($1) RETURNING id",
                &[&host],
            )
            .await
            .unwrap()
            .get(0);
        tx.execute(
            "INSERT INTO public.users(id, username, email, display_name, domain_id)
             VALUES ($1, $2, $3, $2, $4)",
            &[&user, &name, &email, &domain],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO public.mailboxes(id, user_id, email, display_name, domain_id, is_primary)
             VALUES ($1, $2, $3, $4, $5, true)",
            &[&mailbox, &user, &email, &name, &domain],
        )
        .await
        .unwrap();
        if let Some(permission) = permission {
            tx.execute(
                "WITH role_group AS (
                     INSERT INTO public.admin_role_groups(name, permissions, domain_scope)
                     VALUES ($1, ARRAY[$2::text], $3) RETURNING id
                 )
                 INSERT INTO public.admin_role_assignments(user_id, role_group_id)
                 SELECT $4::bigint, id FROM role_group",
                &[&name, &permission, &domain, &user],
            )
            .await
            .unwrap();
        }
        Self {
            user,
            mailbox,
            domain,
            email,
        }
    }
}

async fn cleanup(owner: &mut Client, a: &Account, b: &Account) {
    let tx = owner.transaction().await.unwrap();
    let mailboxes = vec![a.mailbox, b.mailbox];
    let users = vec![a.user, b.user];
    let domains = vec![a.domain, b.domain];
    tx.execute(
        "DELETE FROM public.admin_role_groups WHERE domain_scope = ANY($1)",
        &[&domains],
    )
    .await
    .unwrap();
    // As in rls_full_matrix, only trim a contiguous fixture-owned audit tail.
    tx.batch_execute(
        "SELECT pg_advisory_xact_lock('public.admin_audit_log'::regclass::int, 0);
         SET LOCAL session_replication_role = replica",
    )
    .await
    .unwrap();
    tx.execute(
        "DELETE FROM public.admin_audit_log WHERE user_id = $1 AND target_id = $2
           AND target_type = 'mailbox_delegate'
           AND id > COALESCE((SELECT max(id) FROM public.admin_audit_log
               WHERE (user_id = $1 AND target_id = $2
                      AND target_type = 'mailbox_delegate') IS NOT TRUE), 0)",
        &[&a.user, &a.mailbox],
    )
    .await
    .unwrap();
    tx.execute(
        "DELETE FROM public.mailbox_audit_log WHERE mailbox_id = ANY($1)",
        &[&mailboxes],
    )
    .await
    .unwrap();
    tx.batch_execute("SET LOCAL session_replication_role = origin")
        .await
        .unwrap();
    tx.execute(
        "WITH revoked AS (
             DELETE FROM public.scope_revocations
             WHERE scope_kind = 'mailbox' AND scope_id = $1 AND user_id = $2 RETURNING id
         )
         DELETE FROM public.notify_intents
         WHERE (channel = 'scope_revoked' AND payload IN (SELECT id::text FROM revoked))
            OR channel = ANY($3)",
        &[
            &a.mailbox,
            &b.user,
            &vec![
                format!("identity:{}", a.mailbox),
                format!("identity:{}", b.mailbox),
            ],
        ],
    )
    .await
    .unwrap();
    tx.execute(
        "DELETE FROM public.mailboxes WHERE id = ANY($1) AND user_id = ANY($2)",
        &[&mailboxes, &users],
    )
    .await
    .unwrap();
    tx.execute(
        "DELETE FROM public.users WHERE id = ANY($1) AND domain_id = ANY($2)",
        &[&users, &domains],
    )
    .await
    .unwrap();
    tx.execute("DELETE FROM public.domains WHERE id = ANY($1)", &[&domains])
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn with_accounts(
    test: &str,
    permissions: [Option<&str>; 2],
    run: impl AsyncFnOnce(&AppPool, &Account, &Account),
) {
    let Some(owner_dsn) = dsn(test, &["TEST_DB_DSN", "DB_DSN"]) else {
        return;
    };
    let Some(app_dsn) = dsn(test, &["DB_APP_DSN"]) else {
        return;
    };
    let app = AppPool::from_dsn(&app_dsn, 1).unwrap();
    let mut owner = connect(&owner_dsn).await;
    let tx = owner.transaction().await.unwrap();
    let a = Account::seed(&tx, permissions[0]).await;
    let b = Account::seed(&tx, permissions[1]).await;
    assert_ne!(a.domain, b.domain);
    tx.commit().await.unwrap();
    let result = AssertUnwindSafe(async {
        let role = app
            .run_mailbox_read_pipelined(
                &a.select(&a),
                "SELECT rolname = 'setjoin_app' AND NOT rolsuper AND NOT rolbypassrls
                        AND NOT pg_has_role(current_user, 'setjoin_worker', 'MEMBER')
                 FROM pg_catalog.pg_roles WHERE rolname = current_user",
                &[],
            )
            .await
            .unwrap();
        assert!(role[0].get::<_, bool>(0), "expected isolated setjoin_app");
        run(&app, &a, &b).await;
    })
    .catch_unwind()
    .await;
    cleanup(&mut owner, &a, &b).await;
    if let Err(panic) = result {
        resume_unwind(panic);
    }
}

fn envelope(scope: &VerifiedMailbox) -> CommandEnvelope<()> {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let mut id = [0; 16];
    id[..8].copy_from_slice(&scope.mailbox().get().to_be_bytes());
    id[8..].copy_from_slice(&SEQ.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    CommandEnvelope {
        operation: OperationId(id),
        authority: scope.authority(),
        binding: accepted_contract(),
        payload_digest: Digest([0x13; 32]),
        command: (),
    }
}

async fn write(
    app: &AppPool,
    scope: &VerifiedMailbox,
    sql: &'static str,
    params: &[Param<'_>],
) -> Result<Row, StatementFailure> {
    match app
        .run_mailbox_write_pipelined(
            &envelope(scope),
            scope,
            Instant::now() + Duration::from_secs(10),
            sql,
            params,
            Ok,
        )
        .await
    {
        CommandOutcome::Committed(mut rows) => {
            assert_eq!(rows.len(), 1);
            Ok(rows.remove(0))
        }
        CommandOutcome::RolledBack(Rejection::Statement(err)) => Err(err),
        other => panic!("unexpected write outcome {other:?}"),
    }
}

async fn grant(app: &AppPool, owner: &Account, delegate: &Account, permission: &str) {
    write(
        app,
        &owner.select(owner),
        "SELECT public.mailbox_delegate_grant($1, $2, $3, $4)",
        &[
            (&owner.user, Type::INT8),
            (&owner.mailbox, Type::INT8),
            (&delegate.email, Type::TEXT),
            (&permission, Type::TEXT),
        ],
    )
    .await
    .unwrap();
}

async fn rights(
    app: &AppPool,
    scope: &VerifiedMailbox,
) -> Result<(bool, bool, bool), StatementFailure> {
    let rows = app
        .run_mailbox_read_pipelined(
            scope,
            "SELECT (rights->>'mayReadItems')::boolean, (rights->>'mayCreateChild')::boolean,
                    (rights->>'maySubmit')::boolean
             FROM (SELECT public.jmap_mailbox_get($1, ARRAY[public.get_tag_id('Inbox', $1)])
                          #> '{list,0,myRights}' AS rights) inbox",
            &[(&scope.mailbox().get(), Type::INT8)],
        )
        .await?;
    Ok((rows[0].get(0), rows[0].get(1), rows[0].get(2)))
}

// The app cannot call the locked submission resolver. Exercise the actual
// worker decision alongside the rights advertised to the app.
async fn send_as(
    worker: &Client,
    owner: &Account,
    delegate: &Account,
) -> Result<String, tokio_postgres::Error> {
    let row = worker
        .query_one(
            "SELECT public.mail_submit_identity($1, $2, $3, 'send_as', true)->>'permission'",
            &[&delegate.user, &owner.mailbox, &owner.email],
        )
        .await?;
    Ok(row.get(0))
}

async fn worker_client(test: &str) -> Option<Client> {
    let worker = connect(&dsn(test, &["DB_WORKER_DSN"])?).await;
    let role = worker
        .query_one(
            "SELECT rolname = 'setjoin_worker' AND rolbypassrls AND NOT rolsuper
             FROM pg_catalog.pg_roles WHERE rolname = current_user",
            &[],
        )
        .await
        .unwrap();
    assert!(role.get::<_, bool>(0), "expected dedicated setjoin_worker");
    Some(worker)
}

#[tokio::test]
async fn mailbox_prelock_allows_full_access_to_a_personal_mailbox() {
    with_accounts(
        "ex13_delegate_prelock",
        [None, None],
        async |app, owner, delegate| {
            grant(app, owner, delegate, "full_access").await;
            let scope = delegate.select(owner);
            let out = app
                .run_mailbox_effect_write(
                    &envelope(&scope),
                    &scope,
                    Instant::now() + Duration::from_secs(10),
                    async |tx| {
                        tx.prelock_mailbox_hierarchy().await?;
                        let mailbox = tx.mailbox().get();
                        tx.execute(
                            "UPDATE public.mailboxes SET jmap_email_state = jmap_email_state + 1
                             WHERE id = $1",
                            &[(&mailbox, Type::INT8)],
                        )
                        .await
                    },
                )
                .await;
            assert!(matches!(out, CommandOutcome::Committed(1)), "{out:?}");
        },
    )
    .await;
}

#[tokio::test]
async fn full_access_requires_explicit_send_as_and_revoke_invalidates_both() {
    let Some(worker) = worker_client("ex13_delegate").await else {
        return;
    };
    with_accounts(
        "ex13_delegate",
        [None, None],
        async |app, owner, delegate| {
            let scope = delegate.select(owner);
            grant(app, owner, delegate, "full_access").await;
            assert_eq!(rights(app, &scope).await.unwrap(), (true, true, false));
            let denied = send_as(&worker, owner, delegate).await.unwrap_err();
            assert_eq!(denied.code().unwrap().code(), "BZ003");

            grant(app, owner, delegate, "send_as").await;
            assert_eq!(rights(app, &scope).await.unwrap(), (true, true, true));
            assert_eq!(send_as(&worker, owner, delegate).await.unwrap(), "send_as");

            write(
                app,
                &owner.select(owner),
                "SELECT public.mailbox_delegate_revoke($1, $2, $3)",
                &[
                    (&owner.user, Type::INT8),
                    (&owner.mailbox, Type::INT8),
                    (&delegate.user, Type::INT8),
                ],
            )
            .await
            .unwrap();
            assert_eq!(
                rights(app, &scope).await.unwrap_err().sqlstate.as_deref(),
                Some("BZ006")
            );
            let revoked = send_as(&worker, owner, delegate).await.unwrap_err();
            assert_eq!(revoked.code().unwrap().code(), "BZ003");

            grant(app, owner, delegate, "send_as").await;
            assert_eq!(rights(app, &scope).await.unwrap(), (false, false, true));
            assert_eq!(send_as(&worker, owner, delegate).await.unwrap(), "send_as");
        },
    )
    .await;
}

async fn check_placement(app: &AppPool, target: &Account, sent_as: bool, behalf: bool) {
    let rows = app
        .run_mailbox_read_pipelined(
            &target.select(target),
            "SELECT message_copy_for_sent_as_enabled, message_copy_for_send_on_behalf_enabled,
                    public.mail_sent_policy(m, 'send_as'), public.mail_sent_policy(m, 'send_on_behalf'),
                    public.mail_sent_policy(m, 'owner'), delegated_sent_policy, is_primary
             FROM public.mailboxes m WHERE id = $1 AND user_id = $2",
            &[(&target.mailbox, Type::INT8), (&target.user, Type::INT8)],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.get::<_, bool>(0), sent_as);
    assert_eq!(row.get::<_, bool>(1), behalf);
    let expected = |enabled| if enabled { "both" } else { "delegate_only" };
    assert_eq!(row.get::<_, String>(2), expected(sent_as));
    assert_eq!(row.get::<_, String>(3), expected(behalf));
    assert_eq!(row.get::<_, String>(4), "shared_only");
    assert_eq!(row.get::<_, String>(5), "both");
    assert!(row.get::<_, bool>(6));
}

#[tokio::test]
async fn sent_copy_flags_persist_independently_across_transactions() {
    let Some(mut worker) = worker_client("ex13_sent_copy").await else {
        return;
    };
    with_accounts(
        "ex13_sent_copy",
        [Some("sharing.manage"), None],
        async |app, target, other| {
            // V035 and the mailboxes DOX specify sender-only defaults for new rows.
            // Both fixtures are bound primaries. Neither provisions a shared mailbox.
            check_placement(app, target, false, false).await;
            check_placement(app, other, false, false).await;
            let denied = write(
                app,
                &target.select(target),
                "UPDATE public.mailboxes SET message_copy_for_sent_as_enabled = true
                 WHERE id = $1 AND user_id = $2 RETURNING id",
                &[(&target.mailbox, Type::INT8), (&target.user, Type::INT8)],
            )
            .await
            .unwrap_err();
            assert_eq!(denied.sqlstate.as_deref(), Some("42501"));
            check_placement(app, target, false, false).await;
            check_placement(app, other, false, false).await;
            for (sent_as, behalf) in [(true, false), (true, true), (false, true), (false, false)] {
                // V025 protects both columns with mail_policy_write_guard. Mirror
                // the authorized policy transaction in ex13_05_delegate_send_copy.pg.
                let tx = worker.transaction().await.unwrap();
                tx.query_one(
                    "SELECT set_config('app.current_user_id', $1::bigint::text, true),
                        set_config('app.mail_policy_actor', $1::bigint::text, true)",
                    &[&target.user],
                )
                .await
                .unwrap();
                let changed = tx
                    .execute(
                        "UPDATE public.mailboxes SET message_copy_for_sent_as_enabled = $3,
                                message_copy_for_send_on_behalf_enabled = $4
                         WHERE id = $1 AND user_id = $2
                           AND public.mail_delegation_admin_allowed($2, id)",
                        &[&target.mailbox, &target.user, &sent_as, &behalf],
                    )
                    .await
                    .unwrap();
                assert_eq!(changed, 1);
                tx.commit().await.unwrap();
                check_placement(app, target, sent_as, behalf).await;
                check_placement(app, other, false, false).await;
            }
        },
    )
    .await;
}

async fn upsert(app: &AppPool, account: &Account, scheme: &str, value: &str, legacy: bool) -> i64 {
    write(
        app,
        &account.select(account),
        "SELECT public.mailbox_proxy_address_set($1, 'upsert', $2, $3, NULL, $4)",
        &[
            (&account.mailbox, Type::INT8),
            (&scheme, Type::TEXT),
            (&value, Type::TEXT),
            (&legacy, Type::BOOL),
        ],
    )
    .await
    .unwrap()
    .get(0)
}

async fn resolve(app: &AppPool, account: &Account, key: &str) -> Option<String> {
    let rows = app
        .run_mailbox_read_pipelined(
            &account.select(account),
            "SELECT public.mailbox_proxy_address_resolve($1, $2)",
            &[(&account.mailbox, Type::INT8), (&key, Type::TEXT)],
        )
        .await
        .unwrap();
    rows[0].get(0)
}

#[tokio::test]
async fn typed_proxies_and_historical_legacy_dn_are_tenant_scoped() {
    const OLD: &str = "/o=Org/cn=Old A:1";
    const CURRENT: &str = "/o=Org/cn=New";
    const ALIAS: &str = "Shared@proxy.test";
    with_accounts(
        "ex13_proxy",
        [Some("users.create"); 2],
        async |app, a, b| {
            let primary = upsert(app, a, "SMTP", &a.email, false).await;
            let alias = upsert(app, a, "smtp", ALIAS, false).await;
            let sip = upsert(app, a, "SIP", ALIAS, false).await;
            let old = upsert(app, a, "X500", OLD, true).await;
            let current = upsert(app, a, "X500", CURRENT, true).await;

            let rows = app
                .run_mailbox_read_pipelined(
                    &a.select(a),
                    "SELECT id, tenant_id, mailbox_id, scheme, address_value, lookup_key,
                            is_primary, is_legacy_exchange_dn
                     FROM public.mailbox_proxy_address_list($1) ORDER BY id",
                    &[(&a.mailbox, Type::INT8)],
                )
                .await
                .unwrap();
            let expected = [
                (primary, "SMTP", a.email.as_str(), true, false),
                (alias, "smtp", ALIAS, false, false),
                (sip, "SIP", ALIAS, false, false),
                (old, "X500", OLD, false, false),
                (current, "X500", CURRENT, false, true),
            ];
            assert_eq!(rows.len(), expected.len());
            for (row, (id, scheme, value, is_primary, legacy)) in rows.iter().zip(expected) {
                assert_eq!(row.get::<_, i64>("id"), id);
                assert_eq!(row.get::<_, i64>("tenant_id"), a.domain);
                assert_eq!(row.get::<_, i64>("mailbox_id"), a.mailbox);
                assert_eq!(row.get::<_, String>("scheme"), scheme);
                assert_eq!(row.get::<_, String>("address_value"), value);
                assert_eq!(row.get::<_, bool>("is_primary"), is_primary);
                assert_eq!(row.get::<_, bool>("is_legacy_exchange_dn"), legacy);
                let key = if scheme == "X500" {
                    value.to_owned()
                } else {
                    format!("{scheme}:{value}")
                };
                assert_eq!(row.get::<_, String>("lookup_key"), key.to_ascii_lowercase());
                assert_eq!(resolve(app, a, &key).await.as_ref(), Some(&a.email));
            }

            upsert(app, b, "SMTP", &b.email, false).await;
            for key in [
                "smtp:shared@proxy.test",
                "sip:shared@proxy.test",
                OLD,
                CURRENT,
            ] {
                assert_eq!(resolve(app, b, key).await, None, "foreign key {key}");
            }
            // Even with A selected, B's domain grant must not permit a read or removal.
            let foreign = b.select(a);
            let rows = app
                .run_mailbox_read_pipelined(
                    &foreign,
                    "SELECT (SELECT count(*) FROM public.mailbox_proxy_addresses
                             WHERE mailbox_id = $1),
                            (SELECT count(*) FROM public.mailbox_proxy_address_list($1)),
                            public.mailbox_proxy_address_resolve($1, $2)",
                    &[(&a.mailbox, Type::INT8), (&OLD, Type::TEXT)],
                )
                .await
                .unwrap();
            assert_eq!(rows[0].get::<_, i64>(0), 0);
            assert_eq!(rows[0].get::<_, i64>(1), 0);
            assert_eq!(rows[0].get::<_, Option<String>>(2), None);
            let denied = write(
                app,
                &foreign,
                "SELECT public.mailbox_proxy_address_set($1, 'remove', 'X500', $2)",
                &[(&a.mailbox, Type::INT8), (&OLD, Type::TEXT)],
            )
            .await
            .unwrap_err();
            assert_eq!(denied.sqlstate.as_deref(), Some("42501"));

            // The same DN is historical in A and current in B. Both bare and typed
            // lookups must return the selected tenant's case-preserved primary.
            upsert(app, b, "X500", OLD, true).await;
            for key in [OLD, "x500:/O=ORG/CN=OLD A:1"] {
                assert_eq!(resolve(app, a, key).await.as_ref(), Some(&a.email));
                assert_eq!(resolve(app, b, key).await.as_ref(), Some(&b.email));
            }
        },
    )
    .await;
}
