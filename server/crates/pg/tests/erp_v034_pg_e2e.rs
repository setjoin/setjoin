//! Live V034 proofs on a disposable PG17 catalog. The fixture connection
//! provisions tenants, probes the trigger, checks audit and cleans up.

use futures_util::FutureExt;
use setjoin_contracts::{
    command::CommandEnvelope,
    ids::{ActorId, Digest, Generation, OperationId},
};
use setjoin_pg::{
    accepted_contract,
    erp_v034_phase2::{ConsolidationTotals, Phase2, Phase2Command},
    mint, AppPool, CommandOutcome, Rejection, Row, StatementFailure, Type, VerifiedUser,
};
use std::{
    io::Write,
    panic::AssertUnwindSafe,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime},
};
use tokio_postgres::{Client, NoTls, Transaction};

const OTHER_COMPANY_PARTY: i64 = 9_007_199_254_740_993;

fn skip_or_fail(test: &str, reason: &str) {
    if std::env::var("REQUIRE_DB").as_deref() == Ok("1") {
        panic!("REQUIRE_DB=1 but {test} cannot run: {reason}");
    }
    let _ = writeln!(
        std::io::stderr().lock(),
        "SETJOIN-PG-DB-SKIP (reason={reason}) test={test}"
    );
}

struct Fixture {
    owner: Client,
    pool: AppPool,
    tenant: i64,
    a: i64,
    b: i64,
    admin: VerifiedUser,
    approver: VerifiedUser,
    reader: VerifiedUser,
}

async fn actor(tx: &Transaction<'_>, tenant: i64, name: &str) -> VerifiedUser {
    let id = tx
        .query_one(
            "INSERT INTO public.users (username, domain_id, email, display_name)
             SELECT $2::text, id, $2 || '@' || name, $2
             FROM public.domains WHERE id = $1 RETURNING id",
            &[&tenant, &name],
        )
        .await
        .unwrap()
        .get(0);
    mint::user(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(id).unwrap(),
        Generation(1),
    )
}

async fn company(tx: &Transaction<'_>, tenant: i64, code: &str) -> i64 {
    tx.query_one(
        "INSERT INTO public.erp_companies (tenant_id, code, name, currency_code)
         VALUES ($1, $2, $2, 'CNY') RETURNING company_id",
        &[&tenant, &code],
    )
    .await
    .unwrap()
    .get(0)
}

async fn with_fixture(test: &str, body: impl AsyncFnOnce(&Fixture)) {
    let dsn = |key: &str| std::env::var(key).ok().filter(|v| !v.is_empty());
    let Some(owner_dsn) = dsn("TEST_DB_DSN").or_else(|| dsn("DB_DSN")) else {
        return skip_or_fail(test, "no-dsn");
    };
    let Some(app_dsn) = dsn("DB_APP_DSN") else {
        return skip_or_fail(test, "no-app-dsn");
    };
    let Ok((mut owner, connection)) = tokio_postgres::connect(&owner_dsn, NoTls).await else {
        return skip_or_fail(test, "owner-connect");
    };
    tokio::spawn(connection);
    let pool = AppPool::from_dsn(&app_dsn, 1).expect("app pool");
    let roles = pool
        .run_public_read_pipelined(
            "SELECT current_user::text, rolsuper, rolbypassrls
             FROM pg_catalog.pg_roles WHERE rolname = current_user",
            &[],
        )
        .await
        .expect("app connection");
    assert_eq!(roles[0].get::<_, &str>(0), "setjoin_app");
    assert!(!roles[0].get::<_, bool>(1) && !roles[0].get::<_, bool>(2));

    // A dedicated domain makes coverage of every active company deterministic.
    let tx = owner.transaction().await.unwrap();
    let tenant: i64 = tx
        .query_one(
            "INSERT INTO public.domains (name)
             VALUES ('erp34-' || gen_random_uuid()::text || '.test') RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    tx.execute(
        "INSERT INTO public.erp_tenant_settings (tenant_id, erp_enabled) VALUES ($1, true)",
        &[&tenant],
    )
    .await
    .unwrap();
    let a = company(&tx, tenant, "A").await;
    let b = company(&tx, tenant, "B").await;
    let admin = actor(&tx, tenant, "admin").await;
    let approver = actor(&tx, tenant, "approver").await;
    let reader = actor(&tx, tenant, "reader").await;
    tx.execute(
        "INSERT INTO public.erp_company_memberships
           (tenant_id, company_id, user_id, role_key, granted_by)
         VALUES ($1,$2,$4,'company_admin',$5), ($1,$3,$4,'company_admin',$5),
                ($1,$2,$5,'approver',$4), ($1,$2,$6,'group_consolidation_readonly',$4),
                ($1,$3,$6,'group_consolidation_readonly',$4), ($1,$2,$6,'accountant',$4)",
        &[
            &tenant,
            &a,
            &b,
            &admin.actor().get(),
            &approver.actor().get(),
            &reader.actor().get(),
        ],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let fixture = Fixture {
        owner,
        pool,
        tenant,
        a,
        b,
        admin,
        approver,
        reader,
    };
    let result = AssertUnwindSafe(body(&fixture)).catch_unwind().await;
    fixture.cleanup().await;
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

impl Fixture {
    fn command<'a>(&'a self, user: &'a VerifiedUser, company: i64) -> Phase2Command<'a, ()> {
        static SEQUENCE: AtomicU64 = AtomicU64::new(1);
        let mut op = [0; 16];
        op[..8].copy_from_slice(&self.tenant.to_be_bytes());
        op[8..].copy_from_slice(&SEQUENCE.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        let envelope = CommandEnvelope {
            operation: OperationId(op),
            authority: user.authority(),
            binding: accepted_contract(),
            payload_digest: Digest([34; 32]),
            command: (),
        };
        Phase2::new(&self.pool, user, self.tenant, company)
            .command(envelope, Instant::now() + Duration::from_secs(10))
    }

    fn admin(&self, company: i64) -> Phase2Command<'_, ()> {
        self.command(&self.admin, company)
    }

    // Deliberately omit a company predicate in isolation probes so RLS must
    // distinguish the dual member's two companies on this pool of one.
    async fn read(&self, company: i64, sql: &'static str, id: i64) -> Vec<Row> {
        let mut tx = self.pool.begin_user_read(&self.admin).await.unwrap();
        tx.query(
            "SELECT public.erp_company_tx_enter($1, $2)",
            &[(&self.tenant, Type::INT8), (&company, Type::INT8)],
        )
        .await
        .unwrap();
        let rows = tx
            .query(sql, &[(&self.tenant, Type::INT8), (&id, Type::INT8)])
            .await
            .unwrap();
        tx.finish().await.unwrap();
        rows
    }

    async fn cleanup(mut self) {
        let tx = self.owner.transaction().await.unwrap();
        let tenant = self.tenant;
        let users = vec![
            self.admin.actor().get(),
            self.approver.actor().get(),
            self.reader.actor().get(),
        ];
        // As in rls_full_matrix, remove only an unbroken fixture-owned audit
        // suffix. Never punch a gap if another test appended concurrently.
        tx.batch_execute(
            "SELECT pg_advisory_xact_lock('public.admin_audit_log'::regclass::int, 0);
             SET LOCAL session_replication_role = replica",
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.admin_audit_log
             WHERE user_id = ANY($1) AND action LIKE 'erp.%'
               AND after_state->>'tenant_id' = $2::bigint::text
               AND id > COALESCE((SELECT max(id) FROM public.admin_audit_log
                 WHERE (user_id = ANY($1) AND action LIKE 'erp.%'
                   AND after_state->>'tenant_id' = $2::bigint::text) IS NOT TRUE), 0)",
            &[&users, &tenant],
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.erp_intercompany_eliminations
             WHERE tenant_id=$1 AND created_by=ANY($2)",
            &[&tenant, &users],
        )
        .await
        .unwrap();
        tx.batch_execute("SET LOCAL session_replication_role = origin")
            .await
            .unwrap();
        tx.execute(
            "DELETE FROM public.notify_intents WHERE channel = ANY($1)",
            &[&vec![
                format!("erp:{tenant}:{}", self.a),
                format!("erp:{tenant}:{}", self.b),
            ]],
        )
        .await
        .unwrap();
        for sql in [
            "DELETE FROM public.erp_migration_mappings WHERE tenant_id=$1",
            "DELETE FROM public.erp_migration_batches WHERE tenant_id=$1",
            "DELETE FROM public.erp_fixed_assets WHERE tenant_id=$1",
            "DELETE FROM public.erp_payroll_runs WHERE tenant_id=$1",
            "DELETE FROM public.erp_helpdesk_tickets WHERE tenant_id=$1",
            "DELETE FROM public.erp_custom_fields WHERE tenant_id=$1",
        ] {
            tx.execute(sql, &[&tenant]).await.unwrap();
        }
        tx.execute(
            "DELETE FROM public.erp_parties WHERE tenant_id=$1
             AND ((company_id=$2 AND party_id IN (1,2)) OR (company_id=$3 AND party_id=$4))",
            &[&tenant, &self.a, &self.b, &OTHER_COMPANY_PARTY],
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.erp_consolidation_groups
             WHERE tenant_id=$1 AND company_id IN ($2,$3) AND owner_user_id=$4
               AND group_code IN ('G','FX')",
            &[&tenant, &self.a, &self.b, &self.admin.actor().get()],
        )
        .await
        .unwrap();
        for sql in [
            "DELETE FROM public.erp_company_memberships WHERE tenant_id=$1",
            "DELETE FROM public.erp_companies WHERE tenant_id=$1",
            "DELETE FROM public.erp_tenant_settings WHERE tenant_id=$1",
        ] {
            tx.execute(sql, &[&tenant]).await.unwrap();
        }
        tx.execute(
            "DELETE FROM public.users WHERE domain_id=$1 AND id=ANY($2)",
            &[&tenant, &users],
        )
        .await
        .unwrap();
        tx.execute("DELETE FROM public.domains WHERE id=$1", &[&tenant])
            .await
            .unwrap();
        tx.commit().await.unwrap();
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

fn denied<T>(outcome: CommandOutcome<T, StatementFailure>) {
    let CommandOutcome::RolledBack(Rejection::Statement(error)) = outcome else {
        panic!("expected a reducer denial and rollback");
    };
    assert_eq!(error.sqlstate.as_deref(), Some("42501"));
    assert_eq!(error.message, "ERP access denied");
}

fn conflict<T>(outcome: CommandOutcome<T, StatementFailure>) {
    let CommandOutcome::RolledBack(Rejection::Statement(error)) = outcome else {
        panic!("expected a duplicate to roll back");
    };
    assert_eq!(error.sqlstate.as_deref(), Some("23505"));
}

async fn seed_migration_parties(f: &Fixture) {
    f.owner
        .execute(
            "INSERT INTO public.erp_parties
               (tenant_id,company_id,party_id,code,legal_name,is_customer,is_vendor,currency_code)
             VALUES ($1,$2,1,'P','Alpha One',true,false,'CNY'),
                    ($1,$2,2,'Q','Alpha Two',true,false,'CNY'),
                    ($1,$3,$4,'P','Beta One',true,false,'CNY')",
            &[&f.tenant, &f.a, &f.b, &OTHER_COMPANY_PARTY],
        )
        .await
        .unwrap();
}

async fn assert_migration_audit(f: &Fixture, expected: &[(&str, i64, Option<&str>)]) {
    let audit = f
        .owner
        .query(
            "SELECT action, target_id, after_state->>'state' FROM public.admin_audit_log
             WHERE user_id=$1 AND after_state->>'tenant_id'=$2::bigint::text
               AND after_state->>'company_id'=$3::bigint::text AND action LIKE 'erp.%'
             ORDER BY id",
            &[&f.admin.actor().get(), &f.tenant, &f.a],
        )
        .await
        .unwrap();
    let events: Vec<(&str, i64, Option<&str>)> = audit
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
    assert_eq!(events, expected);
}

#[tokio::test]
async fn migration_write_fence_preserves_staged_mappings() {
    with_fixture("migration_write_fence", async |f| {
        // Q is a valid local target, so denying it later proves the write fence.
        seed_migration_parties(f).await;
        let batch = committed(f.admin(f.a).erp_migration_batch_create("import").await);
        conflict(f.admin(f.a).erp_migration_batch_create("import").await);
        denied(
            f.admin(f.a)
                .erp_migration_mapping_add(batch, "party", "P", OTHER_COMPANY_PARTY)
                .await,
        );
        denied(
            f.admin(f.a)
                .erp_migration_batch_transition(batch, "frozen")
                .await,
        );
        let mapping = committed(
            f.admin(f.a)
                .erp_migration_mapping_add(batch, "party", "P", 1)
                .await,
        );
        conflict(
            f.admin(f.a)
                .erp_migration_mapping_add(batch, "party", "P", 1)
                .await,
        );
        denied(
            f.admin(f.a)
                .erp_migration_batch_transition(batch, "cutover")
                .await,
        );
        for state in ["frozen", "cutover", "rolled_back"] {
            committed(
                f.admin(f.a)
                    .erp_migration_batch_transition(batch, state)
                    .await,
            );
            denied(
                f.admin(f.a)
                    .erp_migration_mapping_add(batch, "party", "Q", 2)
                    .await,
            );
            let rows = f
                .read(
                    f.a,
                    "SELECT b.state, b.write_fenced, m.mapping_id, m.legacy_id, m.target_id
                     FROM public.erp_migration_batches b JOIN public.erp_migration_mappings m
                       USING (tenant_id, company_id, batch_id)
                     WHERE b.tenant_id = $1 AND b.batch_id = $2",
                    batch,
                )
                .await;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].get::<_, &str>(0), state);
            assert!(rows[0].get::<_, bool>(1));
            assert_eq!(rows[0].get::<_, i64>(2), mapping);
            assert_eq!(rows[0].get::<_, &str>(3), "P");
            assert_eq!(rows[0].get::<_, i64>(4), 1);
        }
        denied(
            f.admin(f.a)
                .erp_migration_batch_transition(batch, "staging")
                .await,
        );
        // The denied attempts and duplicate requests must add no success audit.
        assert_migration_audit(
            f,
            &[
                ("erp.migration_batch.create", batch, Some("staging")),
                ("erp.migration_mapping.add", mapping, None),
                ("erp.migration_batch.transition", batch, Some("frozen")),
                ("erp.migration_batch.transition", batch, Some("cutover")),
                ("erp.migration_batch.transition", batch, Some("rolled_back")),
            ],
        )
        .await;
    })
    .await;
}

#[tokio::test]
async fn migration_preserves_opaque_party_pairs_on_retry_and_rollback() {
    // #1992: leading zeros are part of the legacy ID. A count cannot detect swapped targets.
    const PAIRS: [(&str, &str, i64); 2] = [("party", "0007", 1), ("party", "7", 2)];

    async fn assert_batch(f: &Fixture, batch: i64, state: &str, mapping_ids: &[i64]) {
        const BATCH: &str = "SELECT b.company_id, b.source_ref, b.state, b.write_fenced,
                                    m.entity_kind, m.legacy_id, m.target_id, m.mapping_id
                             FROM public.erp_migration_batches b
                             LEFT JOIN public.erp_migration_mappings m
                               USING (tenant_id, company_id, batch_id)
                             WHERE b.tenant_id=$1 AND b.batch_id=$2
                             ORDER BY m.legacy_id COLLATE \"C\"";
        let rows = f.read(f.a, BATCH, batch).await;
        // The left join must still return the new batch before its first mapping.
        assert_eq!(rows.len(), mapping_ids.len().max(1));
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(row.get::<_, i64>(0), f.a);
            assert_eq!(row.get::<_, &str>(1), "pair-import");
            assert_eq!(row.get::<_, &str>(2), state);
            assert_eq!(row.get::<_, bool>(3), state != "staging");
            if mapping_ids.is_empty() {
                assert_eq!(row.get::<_, Option<i64>>(7), None);
            } else {
                let pair: (&str, &str, i64) = (row.get(4), row.get(5), row.get(6));
                assert_eq!(pair, PAIRS[i]);
                assert_eq!(row.get::<_, i64>(7), mapping_ids[i]);
            }
        }
        assert!(f.read(f.b, BATCH, batch).await.is_empty());
    }

    with_fixture("migration_preserves_opaque_party_pairs", async |f| {
        seed_migration_parties(f).await;
        let batch = committed(f.admin(f.a).erp_migration_batch_create("pair-import").await);
        assert_batch(f, batch, "staging", &[]).await;
        let first = committed(
            f.admin(f.a)
                .erp_migration_mapping_add(batch, "party", "0007", 1)
                .await,
        );
        assert_batch(f, batch, "staging", &[first]).await;
        for (legacy, target) in [("0007", 1), ("0007", 2), ("7", 1)] {
            conflict(
                f.admin(f.a)
                    .erp_migration_mapping_add(batch, "party", legacy, target)
                    .await,
            );
            assert_batch(f, batch, "staging", &[first]).await;
        }
        let second = committed(
            f.admin(f.a)
                .erp_migration_mapping_add(batch, "party", "7", 2)
                .await,
        );
        assert_ne!(first, second);
        let ids = [first, second];
        assert_batch(f, batch, "staging", &ids).await;
        for state in ["frozen", "cutover", "rolled_back"] {
            committed(
                f.admin(f.a)
                    .erp_migration_batch_transition(batch, state)
                    .await,
            );
            assert_batch(f, batch, state, &ids).await;
        }
        denied(
            f.admin(f.a)
                .erp_migration_batch_transition(batch, "staging")
                .await,
        );
        assert_batch(f, batch, "rolled_back", &ids).await;
        denied(
            f.admin(f.a)
                .erp_migration_mapping_add(batch, "party", "0007", 1)
                .await,
        );
        assert_batch(f, batch, "rolled_back", &ids).await;
        conflict(f.admin(f.a).erp_migration_batch_create("pair-import").await);
        assert_batch(f, batch, "rolled_back", &ids).await;

        let parties = f
            .read(
                f.a,
                "SELECT party_id, code, legal_name FROM public.erp_parties
                 WHERE tenant_id=$1 AND company_id=$2 ORDER BY party_id",
                f.a,
            )
            .await;
        let targets: Vec<(i64, &str, &str)> = parties
            .iter()
            .map(|row| (row.get(0), row.get(1), row.get(2)))
            .collect();
        assert_eq!(targets, [(1, "P", "Alpha One"), (2, "Q", "Alpha Two")]);

        let events = [
            ("erp.migration_batch.create", batch, Some("staging")),
            ("erp.migration_mapping.add", first, None),
            ("erp.migration_mapping.add", second, None),
            ("erp.migration_batch.transition", batch, Some("frozen")),
            ("erp.migration_batch.transition", batch, Some("cutover")),
            ("erp.migration_batch.transition", batch, Some("rolled_back")),
        ];
        assert_migration_audit(f, &events).await;
        let intents = f
            .owner
            .query(
                "SELECT 'erp.' || (payload::jsonb->>'event'), (payload::jsonb->>'id')::bigint
                 FROM public.notify_intents WHERE channel=$1",
                &[&format!("erp:{}:{}", f.tenant, f.a)],
            )
            .await
            .unwrap();
        let mut notices: Vec<(&str, i64)> =
            intents.iter().map(|row| (row.get(0), row.get(1))).collect();
        let mut expected = events.map(|(event, id, _)| (event, id));
        notices.sort_unstable();
        expected.sort_unstable();
        assert_eq!(notices, expected);
    })
    .await;
}

#[tokio::test]
async fn immutable_eliminations_and_read_only_group_totals() {
    with_fixture("immutable_eliminations", async |f| {
        let ga = committed(
            f.admin(f.a)
                .erp_consolidation_group_create("G", "CNY")
                .await,
        );
        denied(
            f.admin(f.a)
                .erp_intercompany_elimination_post(ga, f.b, "A", 30, 30)
                .await,
        );
        let gb = committed(
            f.admin(f.b)
                .erp_consolidation_group_create("G", "CNY")
                .await,
        );
        let fx = committed(
            f.admin(f.a)
                .erp_consolidation_group_create("FX", "CNY")
                .await,
        );
        committed(
            f.admin(f.b)
                .erp_consolidation_group_create("FX", "USD")
                .await,
        );
        // B has the right currency in G and the right code in FX, never both.
        denied(
            f.admin(f.a)
                .erp_intercompany_elimination_post(fx, f.b, "A", 30, 30)
                .await,
        );
        let id = committed(
            f.admin(f.a)
                .erp_intercompany_elimination_post(ga, f.b, "A", 30, 30)
                .await,
        );
        conflict(
            f.admin(f.a)
                .erp_intercompany_elimination_post(ga, f.b, "A", 30, 30)
                .await,
        );
        committed(
            f.admin(f.b)
                .erp_intercompany_elimination_post(gb, f.a, "B", i64::MAX, i64::MAX)
                .await,
        );

        // App grants alone would give 42501 even with a missing trigger.
        // The privileged fixture connection must reach the actual row guard.
        for sql in [
            "UPDATE public.erp_intercompany_eliminations SET reference_key='edited'
             WHERE tenant_id=$1 AND company_id=$2 AND elimination_id=$3",
            "DELETE FROM public.erp_intercompany_eliminations
             WHERE tenant_id=$1 AND company_id=$2 AND elimination_id=$3",
        ] {
            let err = f
                .owner
                .execute(sql, &[&f.tenant, &f.a, &id])
                .await
                .expect_err("immutable elimination");
            let db = err.as_db_error().unwrap();
            assert_eq!(db.code().code(), "42501");
            assert_eq!(db.message(), "ERP access denied");
            assert!(db
                .where_()
                .is_some_and(|s| s.contains("erp_intercompany_elimination_guard")));
        }

        // This reader is also an accountant. The group role still vetoes writes.
        denied(
            f.command(&f.reader, f.a)
                .erp_intercompany_elimination_post(ga, f.b, "other", 1, 1)
                .await,
        );
        let admin = Phase2::new(&f.pool, &f.admin, f.tenant, f.a);
        let err = admin.erp_group_consolidation_totals(ga).await.unwrap_err();
        assert_eq!(err.sqlstate.as_deref(), Some("42501"));
        let reader = Phase2::new(&f.pool, &f.reader, f.tenant, f.a);
        assert_eq!(
            reader.erp_group_consolidation_totals(gb).await.unwrap(),
            None
        );
        let expected = i128::from(i64::MAX) + 30;
        assert_eq!(
            reader.erp_group_consolidation_totals(ga).await.unwrap(),
            Some(ConsolidationTotals {
                currency_code: "CNY".into(),
                debit_minor: expected,
                credit_minor: expected,
            })
        );
    })
    .await;
}

#[tokio::test]
async fn depreciation_is_sequential_and_stops_at_salvage() {
    with_fixture("depreciation", async |f| {
        let asset = committed(
            f.admin(f.a)
                .erp_fixed_asset_register("M", 1001, 100, 3, "straight_line")
                .await,
        );
        denied(f.admin(f.a).erp_fixed_asset_depreciate(asset, 2).await);
        for (month, total) in [(1, 300), (2, 600), (3, 901)] {
            assert_eq!(
                committed(f.admin(f.a).erp_fixed_asset_depreciate(asset, month).await),
                total
            );
            denied(f.admin(f.a).erp_fixed_asset_depreciate(asset, month).await);
        }
        denied(f.admin(f.a).erp_fixed_asset_depreciate(asset, 4).await);
        let declining = committed(
            f.admin(f.a)
                .erp_fixed_asset_register("N", 1000, 300, 4, "declining")
                .await,
        );
        for (month, total) in [(1, 500), (2, 700), (3, 700), (4, 700)] {
            assert_eq!(
                committed(
                    f.admin(f.a)
                        .erp_fixed_asset_depreciate(declining, month)
                        .await
                ),
                total
            );
        }
    })
    .await;
}

#[tokio::test]
async fn payroll_requires_iso_dates_at_both_boundaries() {
    with_fixture("payroll_iso_dates", async |f| {
        for (start, end) in [("2026-1-01", "2026-01-31"), ("2026-01-01", "infinity")] {
            let outcome = f
                .admin(f.a)
                .erp_payroll_run_prepare(start, end, 100, 10, 5, 85)
                .await;
            assert!(matches!(
                outcome,
                CommandOutcome::RolledBack(Rejection::Statement(error))
                    if error.sqlstate.is_none() && error.message.contains("YYYY-MM-DD")
            ));
        }
    })
    .await;
}

#[tokio::test]
async fn payroll_requires_one_independent_approval() {
    with_fixture("payroll_approval", async |f| {
        let run = committed(
            f.admin(f.a)
                .erp_payroll_run_prepare("2026-01-01", "2026-01-31", 100, 10, 5, 85)
                .await,
        );
        denied(f.admin(f.a).erp_payroll_run_approve(run).await);
        committed(
            f.command(&f.approver, f.a)
                .erp_payroll_run_approve(run)
                .await,
        );
        denied(
            f.command(&f.approver, f.a)
                .erp_payroll_run_approve(run)
                .await,
        );
        let rows = f
            .read(
                f.a,
                "SELECT state, prepared_by, approved_by, net_minor, social_minor, tax_minor,
                        period_start = DATE '2026-01-01' AND period_end = DATE '2026-01-31'
                 FROM public.erp_payroll_runs WHERE tenant_id=$1 AND run_id=$2",
                run,
            )
            .await;
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.get::<_, &str>(0), "approved");
        assert_eq!(row.get::<_, i64>(1), f.admin.actor().get());
        assert_eq!(row.get::<_, i64>(2), f.approver.actor().get());
        assert_eq!(row.get::<_, i64>(3), 85);
        assert_eq!(row.get::<_, i64>(4), 10);
        assert_eq!(row.get::<_, i64>(5), 5);
        assert!(row.get::<_, bool>(6));
        let audit = f
            .owner
            .query_one(
                "SELECT count(*) FROM public.admin_audit_log
                 WHERE action='erp.payroll_run.approve' AND target_id=$1 AND user_id=$2
                   AND after_state->>'tenant_id'=$3::bigint::text
                   AND after_state->>'company_id'=$4::bigint::text
                   AND after_state->>'prepared_by'=$5::bigint::text",
                &[
                    &run,
                    &f.approver.actor().get(),
                    &f.tenant,
                    &f.a,
                    &f.admin.actor().get(),
                ],
            )
            .await
            .unwrap();
        assert_eq!(audit.get::<_, i64>(0), 1);
    })
    .await;
}

#[tokio::test]
async fn cross_company_reads_and_transitions_stay_isolated() {
    with_fixture("cross_company_isolation", async |f| {
        let due = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let ticket = committed(
            f.admin(f.b)
                .erp_helpdesk_ticket_create("Login", "high", due, f.admin.actor().get())
                .await,
        );
        let field = committed(
            f.admin(f.b)
                .erp_custom_field_define("party", "region", "text")
                .await,
        );
        committed(
            f.admin(f.a)
                .erp_custom_field_define("party", "region", "date")
                .await,
        );
        const FIELD: &str =
            "SELECT field_type FROM public.erp_custom_fields WHERE tenant_id=$1 AND field_id=$2";
        const TICKET: &str =
            "SELECT state, due_at, assignee_user_id FROM public.erp_helpdesk_tickets
             WHERE tenant_id=$1 AND ticket_id=$2";
        assert!(f.read(f.a, FIELD, field).await.is_empty());
        assert_eq!(f.read(f.b, FIELD, field).await[0].get::<_, &str>(0), "text");
        assert!(f.read(f.a, TICKET, ticket).await.is_empty());
        denied(
            f.admin(f.a)
                .erp_helpdesk_ticket_transition(ticket, "in_progress")
                .await,
        );
        let rows = f.read(f.b, TICKET, ticket).await;
        assert_eq!(rows[0].get::<_, &str>(0), "open");
        assert_eq!(rows[0].get::<_, SystemTime>(1), due);
        assert_eq!(rows[0].get::<_, i64>(2), f.admin.actor().get());
        committed(
            f.admin(f.b)
                .erp_helpdesk_ticket_transition(ticket, "in_progress")
                .await,
        );
        assert_eq!(
            f.read(f.b, TICKET, ticket).await[0].get::<_, &str>(0),
            "in_progress"
        );
        // The approver belongs only to A. A real prepared run in B must
        // remain inaccessible both from A and through an attempted B entry.
        let run = committed(
            f.admin(f.b)
                .erp_payroll_run_prepare("2026-02-01", "2026-02-28", 100, 10, 5, 85)
                .await,
        );
        for company in [f.a, f.b] {
            denied(
                f.command(&f.approver, company)
                    .erp_payroll_run_approve(run)
                    .await,
            );
        }
        let rows = f
            .read(
                f.b,
                "SELECT state FROM public.erp_payroll_runs
                 WHERE tenant_id=$1 AND run_id=$2",
                run,
            )
            .await;
        assert_eq!(rows[0].get::<_, &str>(0), "prepared");
    })
    .await;
}
