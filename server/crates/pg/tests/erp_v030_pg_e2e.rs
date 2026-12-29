//! Live V030 proofs. Only provisioning and teardown use the disposable DB owner.

use futures_util::FutureExt;
use setjoin_contracts::{
    authority::AuthorityKey,
    command::CommandEnvelope,
    ids::{ActorId, Digest, Generation, OperationId},
};
use setjoin_pg::{
    accepted_contract,
    erp_v030_company_tx::{
        erp_company_create, erp_company_grant_membership, erp_company_revoke_membership,
        erp_company_tx_enter, erp_group_consolidation_assert_readonly, CreateCompany,
    },
    mint,
    rls_preflight::rewrite_dsn_credentials,
    AppPool, CommandOutcome, ReadOnly, Rejection, StatementFailure, Type, UserTx, VerifiedAdmin,
    VerifiedUser,
};
use std::{
    io::Write,
    panic::AssertUnwindSafe,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use tokio_postgres::{Client, NoTls};

const GROUP: &str = "group_consolidation_readonly";

fn skip_or_fail(test: &str, reason: &str) {
    if std::env::var("REQUIRE_DB").as_deref() == Ok("1") {
        panic!("REQUIRE_DB=1 but {test} cannot run: {reason}");
    }
    let _ = writeln!(
        std::io::stderr().lock(),
        "SETJOIN-PG-DB-SKIP (reason={reason}) test={test}"
    );
}

async fn database(test: &str) -> Option<(Client, AppPool)> {
    let env = |key: &str| std::env::var(key).ok().filter(|v| !v.is_empty());
    let Some(owner_dsn) = env("TEST_DB_DSN").or_else(|| env("DB_DSN")) else {
        skip_or_fail(test, "no-dsn");
        return None;
    };
    let Ok((owner, connection)) = tokio_postgres::connect(&owner_dsn, NoTls).await else {
        skip_or_fail(test, "owner-connect");
        return None;
    };
    tokio::spawn(connection);
    let app_dsn = env("DB_APP_DSN").unwrap_or_else(|| {
        rewrite_dsn_credentials(&owner_dsn, "setjoin_app", "").expect("local app DSN")
    });
    let pool = AppPool::from_dsn(&app_dsn, 2).expect("application pool");
    let rows = pool
        .run_public_read_pipelined(
            "SELECT current_setting('server_version_num')::int, \
                    current_user = 'setjoin_app' AND session_user = current_user \
                    AND NOT rolsuper AND NOT rolbypassrls \
             FROM pg_catalog.pg_roles WHERE rolname = current_user",
            &[],
        )
        .await
        .expect("application connection");
    assert!(rows[0].get::<_, i32>(0) >= 170000);
    assert!(
        rows[0].get::<_, bool>(1),
        "expected constrained application login"
    );
    Some((owner, pool))
}

fn envelope<C>(authority: AuthorityKey, command: C) -> CommandEnvelope<C> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut bytes = [0; 16];
    bytes[..8].copy_from_slice(&authority.actor.get().to_be_bytes());
    bytes[8..].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    CommandEnvelope {
        operation: OperationId(bytes),
        authority,
        binding: accepted_contract(),
        payload_digest: Digest([30; 32]),
        command,
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

struct Fixture {
    pool: AppPool,
    tenant: i64,
    group: i64,
    creator: VerifiedAdmin,
    admin: VerifiedUser,
    reader: VerifiedUser,
}

impl Fixture {
    async fn provision(owner: &mut Client, pool: AppPool) -> Self {
        let tx = owner.transaction().await.unwrap();
        let domain = tx
            .query_one(
                "INSERT INTO public.domains(name) \
                 VALUES (format('erp30-%s.test', pg_current_xact_id())) RETURNING id, name",
                &[],
            )
            .await
            .unwrap();
        let tenant: i64 = domain.get(0);
        let name: String = domain.get(1);
        let mut users = Vec::new();
        for label in ["creator", "admin", "reader"] {
            let row = tx
                .query_one(
                    "INSERT INTO public.users(username, domain_id, email, display_name) \
                     VALUES ($1, $2, $3, $1) RETURNING id",
                    &[&label, &tenant, &format!("{label}@{name}")],
                )
                .await
                .unwrap();
            users.push(ActorId::new(row.get(0)).unwrap());
        }
        let group: i64 = tx
            .query_one(
                "INSERT INTO public.admin_role_groups(name, permissions) \
                 VALUES ($1, ARRAY['domains.write']) RETURNING id",
                &[&name],
            )
            .await
            .unwrap()
            .get(0);
        tx.execute(
            "INSERT INTO public.admin_role_assignments(role_group_id, user_id, granted_by) \
             VALUES ($1, $2, $3)",
            &[&group, &users[0].get(), &users[1].get()],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO public.erp_tenant_settings(tenant_id, erp_enabled) VALUES ($1, true)",
            &[&tenant],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        Self {
            pool,
            tenant,
            group,
            creator: mint::admin(setjoin_pg_mint::AUTHORITY, users[0], Generation(1)),
            admin: mint::user(setjoin_pg_mint::AUTHORITY, users[1], Generation(1)),
            reader: mint::user(setjoin_pg_mint::AUTHORITY, users[2], Generation(1)),
        }
    }

    async fn cleanup(&self, owner: &mut Client) {
        let tx = owner.transaction().await.unwrap();
        let actors = [
            self.creator.actor().get(),
            self.admin.actor().get(),
            self.reader.actor().get(),
        ];
        // Take the admin fence before the audit lock, as company creation does.
        tx.execute(
            "DELETE FROM public.admin_role_assignments WHERE role_group_id = $1 AND user_id = $2",
            &[&self.group, &actors[0]],
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.admin_role_groups WHERE id = $1",
            &[&self.group],
        )
        .await
        .unwrap();
        // Preserve concurrent audit chains by removing only our own suffix.
        tx.batch_execute(
            "SELECT pg_advisory_xact_lock('public.admin_audit_log'::regclass::int, 0); \
             SET LOCAL session_replication_role = replica",
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.admin_audit_log WHERE user_id = ANY($1) AND action LIKE 'erp.%' \
             AND id > COALESCE((SELECT max(id) FROM public.admin_audit_log \
                WHERE (user_id = ANY($1) AND action LIKE 'erp.%') IS NOT TRUE), 0)",
            &[&&actors[..]],
        )
        .await
        .unwrap();
        tx.batch_execute("SET LOCAL session_replication_role = origin")
            .await
            .unwrap();
        tx.execute(
            "DELETE FROM public.notify_intents WHERE channel = $1 OR channel LIKE $1 || ':%'",
            &[&format!("erp:{}", self.tenant)],
        )
        .await
        .unwrap();
        for sql in [
            "DELETE FROM public.erp_company_memberships WHERE tenant_id = $1",
            "DELETE FROM public.erp_companies WHERE tenant_id = $1",
            "DELETE FROM public.erp_tenant_settings WHERE tenant_id = $1",
        ] {
            tx.execute(sql, &[&self.tenant]).await.unwrap();
        }
        tx.execute(
            "DELETE FROM public.users WHERE domain_id = $1 AND id = ANY($2)",
            &[&self.tenant, &&actors[..]],
        )
        .await
        .unwrap();
        tx.execute("DELETE FROM public.domains WHERE id = $1", &[&self.tenant])
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    async fn create(&self, code: &str, name: &str, currency: &str, jurisdiction: &str) -> i64 {
        let cmd = envelope(
            self.creator.authority(),
            CreateCompany {
                tenant_id: self.tenant,
                code,
                name,
                currency_code: currency,
                admin_user_id: self.admin.actor().get(),
                jurisdiction_code: jurisdiction,
            },
        );
        match erp_company_create(&self.pool, &self.creator, &cmd, deadline()).await {
            CommandOutcome::Committed(id) => id,
            other => panic!("company creation failed: {other:?}"),
        }
    }

    async fn grant(&self, company: i64) {
        let cmd = envelope(self.admin.authority(), ());
        let result = self
            .pool
            .run_user_write(&cmd, &self.admin, deadline(), async |tx| {
                erp_company_grant_membership(
                    tx,
                    self.tenant,
                    company,
                    self.reader.actor().get(),
                    GROUP,
                )
                .await
            })
            .await;
        assert!(
            matches!(result, CommandOutcome::Committed(())),
            "{result:?}"
        );
    }
}

async fn with_companies(test: &str, check: impl AsyncFnOnce(&Fixture, i64, i64)) {
    let Some((mut owner, pool)) = database(test).await else {
        return;
    };
    let fx = Fixture::provision(&mut owner, pool).await;
    let proof = AssertUnwindSafe(async {
        let a = fx.create("A", "Alpha", "CNY", "CN").await;
        let b = fx.create("B", "Beta", "USD", "US").await;
        assert_ne!(a, b);
        check(&fx, a, b).await;
    })
    .catch_unwind()
    .await;
    fx.cleanup(&mut owner).await;
    if let Err(panic) = proof {
        std::panic::resume_unwind(panic);
    }
}

fn denied(error: StatementFailure) {
    assert_eq!(error.sqlstate.as_deref(), Some("42501"), "{error:?}");
    assert_eq!(error.message, "ERP access denied");
}

// Intentionally omit a company filter so the test measures the RLS policy.
async fn visible(tx: &mut UserTx<ReadOnly>, tenant: i64) -> Vec<i64> {
    tx.query(
        "SELECT company_id FROM public.erp_companies WHERE tenant_id = $1 ORDER BY company_id",
        &[(&tenant, Type::INT8)],
    )
    .await
    .unwrap()
    .iter()
    .map(|row| row.get(0))
    .collect()
}

#[tokio::test]
async fn erp_v030_creation_and_company_isolation() {
    with_companies(
        "erp_v030_creation_and_company_isolation",
        async |fx, a, b| {
            let mut tx = fx.pool.begin_user_read(&fx.admin).await.unwrap();
            assert!(visible(&mut tx, fx.tenant).await.is_empty());
            let roles = erp_company_tx_enter(&mut tx, fx.tenant, a, "company_admin")
                .await
                .unwrap();
            assert_eq!(roles, ["company_admin"]);
            assert_eq!(visible(&mut tx, fx.tenant).await, [a]);
            denied(
                erp_company_tx_enter(&mut tx, fx.tenant, b, "company_admin")
                    .await
                    .unwrap_err(),
            );
            drop(tx);

            let mut tx = fx.pool.begin_user_read(&fx.admin).await.unwrap();
            erp_company_tx_enter(&mut tx, fx.tenant, b, "company_admin")
                .await
                .unwrap();
            assert_eq!(visible(&mut tx, fx.tenant).await, [b]);
            let rows = tx
                .query(
                    "SELECT code, name, currency_code, jurisdiction_code \
                     FROM public.erp_companies WHERE tenant_id = $1 AND company_id = $2",
                    &[(&fx.tenant, Type::INT8), (&b, Type::INT8)],
                )
                .await
                .unwrap();
            assert_eq!(rows.len(), 1);
            for (i, value) in ["B", "Beta", "USD", "US"].iter().enumerate() {
                assert_eq!(rows[0].get::<_, &str>(i), *value);
            }
            tx.finish().await.unwrap();

            // Even a dual admin cannot grant in two companies in one transaction.
            let cmd = envelope(fx.admin.authority(), ());
            let result = fx
                .pool
                .run_user_write(&cmd, &fx.admin, deadline(), async |tx| {
                    let target = fx.reader.actor().get();
                    erp_company_grant_membership(tx, fx.tenant, a, target, "viewer")
                        .await
                        .expect("first grant in the bound company");
                    erp_company_grant_membership(tx, fx.tenant, b, target, "viewer").await
                })
                .await;
            match result {
                CommandOutcome::RolledBack(Rejection::Statement(error)) => denied(error),
                other => panic!("expected denied company switch: {other:?}"),
            }
            let mut reader = fx.pool.begin_user_read(&fx.reader).await.unwrap();
            denied(
                erp_company_tx_enter(&mut reader, fx.tenant, a, "viewer")
                    .await
                    .unwrap_err(),
            );
        },
    )
    .await;
}

#[tokio::test]
async fn erp_v030_caught_membership_refusal_rolls_back_prior_grant() {
    with_companies("erp_v030_membership_rollback", async |fx, a, _| {
        let target = fx.reader.actor().get();
        let admin = fx.admin.actor().get();
        for (revoke, reason) in [
            (false, "invalid company scope or role"),
            (true, "self membership change denied"),
        ] {
            let cmd = envelope(fx.admin.authority(), ());
            let result = fx
                .pool
                .run_user_write(&cmd, &fx.admin, deadline(), async |tx| {
                    erp_company_grant_membership(tx, fx.tenant, a, target, "viewer").await?;
                    let refused = if revoke {
                        erp_company_revoke_membership(tx, fx.tenant, a, admin, "company_admin")
                            .await
                    } else {
                        erp_company_grant_membership(tx, fx.tenant, a, target, "Viewer").await
                    };
                    assert!(refused.unwrap_err().message.contains(reason));
                    Ok::<_, StatementFailure>(())
                })
                .await;
            assert!(matches!(
                result,
                CommandOutcome::RolledBack(Rejection::Statement(error))
                    if error.sqlstate.is_none() && error.message.contains(reason)
            ));
            let mut reader = fx.pool.begin_user_read(&fx.reader).await.unwrap();
            denied(
                erp_company_tx_enter(&mut reader, fx.tenant, a, "viewer")
                    .await
                    .unwrap_err(),
            );
        }
    })
    .await;
}

#[tokio::test]
async fn erp_v030_live_revocation_and_readonly_consolidation() {
    with_companies(
        "erp_v030_live_revocation_and_readonly_consolidation",
        async |fx, a, b| {
            fx.grant(a).await;
            let mut partial = fx.pool.begin_user_read(&fx.reader).await.unwrap();
            assert_eq!(
                erp_company_tx_enter(&mut partial, fx.tenant, a, GROUP)
                    .await
                    .unwrap(),
                [GROUP]
            );
            denied(
                erp_group_consolidation_assert_readonly(&mut partial, fx.tenant, a)
                    .await
                    .unwrap_err(),
            );
            drop(partial);

            fx.grant(b).await;
            let mut bound = fx.pool.begin_user_read(&fx.reader).await.unwrap();
            erp_group_consolidation_assert_readonly(&mut bound, fx.tenant, a)
                .await
                .unwrap();
            let mode = bound
                .query(
                    "SELECT current_setting('transaction_read_only')::boolean",
                    &[],
                )
                .await
                .unwrap();
            assert!(mode[0].get::<_, bool>(0));
            assert_eq!(visible(&mut bound, fx.tenant).await, [a]);

            // Hold the reader open while an independent app transaction commits.
            let cmd = envelope(fx.admin.authority(), ());
            let result = fx
                .pool
                .run_user_write(&cmd, &fx.admin, deadline(), async |tx| {
                    erp_company_revoke_membership(tx, fx.tenant, a, fx.reader.actor().get(), GROUP)
                        .await
                })
                .await;
            assert!(
                matches!(result, CommandOutcome::Committed(())),
                "{result:?}"
            );
            assert!(visible(&mut bound, fx.tenant).await.is_empty());
            bound.finish().await.unwrap();

            let mut revoked = fx.pool.begin_user_read(&fx.reader).await.unwrap();
            denied(
                erp_company_tx_enter(&mut revoked, fx.tenant, a, GROUP)
                    .await
                    .unwrap_err(),
            );
            drop(revoked);
            let mut other = fx.pool.begin_user_read(&fx.reader).await.unwrap();
            erp_company_tx_enter(&mut other, fx.tenant, b, GROUP)
                .await
                .unwrap();
            assert_eq!(visible(&mut other, fx.tenant).await, [b]);
            denied(
                erp_group_consolidation_assert_readonly(&mut other, fx.tenant, b)
                    .await
                    .unwrap_err(),
            );
        },
    )
    .await;
}
