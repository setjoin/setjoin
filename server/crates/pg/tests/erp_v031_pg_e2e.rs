//! Live V031 through a one-connection app pool. Only fixture setup, revocation
//! and teardown use the disposable owner. REQUIRE_DB=1 makes missing setup fatal.

use futures_util::FutureExt;
use setjoin_contracts::{
    command::CommandEnvelope,
    erp_contracts::CompanyTxScope,
    ids::{Digest, Generation, OperationId},
};
use setjoin_pg::{
    accepted_contract,
    erp_v031_accounting::{AccountingTx, JournalLine, Party},
    mint, AppPool, CommandOutcome, Param, ReadOnly, Rejection, Row, StatementFailure, Type, UserTx,
    VerifiedUser,
};
use std::{
    fmt::Debug,
    io::Write,
    panic::AssertUnwindSafe,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use tokio_postgres::{Client, NoTls};

const AMOUNT: i64 = 9_007_199_254_740_993;
const DATE: &str = "2026-01-31";

fn skip_or_fail(test: &str, reason: &str) {
    if std::env::var("REQUIRE_DB").as_deref() == Ok("1") {
        panic!("REQUIRE_DB=1 but {test} cannot run: {reason}");
    }
    let _ = writeln!(
        std::io::stderr().lock(),
        "SETJOIN-PG-DB-SKIP (reason={reason}) test={test}"
    );
}

fn user(scope: CompanyTxScope) -> VerifiedUser {
    mint::user(setjoin_pg_mint::AUTHORITY, scope.actor, Generation(1))
}

struct Fixture {
    app: AppPool,
    owner: Client,
    a: CompanyTxScope,
    b: CompanyTxScope,
    admin: CompanyTxScope,
    period: i64,
}

async fn with_fixture(test: &str, run: impl AsyncFnOnce(&Fixture)) {
    let dsn = |key| std::env::var(key).ok().filter(|s| !s.is_empty());
    let Some(owner_dsn) = dsn("TEST_DB_DSN").or_else(|| dsn("DB_DSN")) else {
        return skip_or_fail(test, "no-dsn");
    };
    let Ok((mut owner, connection)) = tokio_postgres::connect(&owner_dsn, NoTls).await else {
        return skip_or_fail(test, "owner-connect-failed");
    };
    tokio::spawn(connection);
    let app_dsn = dsn("DB_APP_DSN").unwrap_or_else(|| {
        setjoin_pg::rls_preflight::rewrite_dsn_credentials(&owner_dsn, "setjoin_app", "")
            .expect("derive app DSN for trust authentication")
    });
    let app = AppPool::from_dsn(&app_dsn, 1).expect("app pool");
    let tx = owner.transaction().await.unwrap();
    // Isolate ERP opt-in in a dedicated tenant.
    let tenant: i64 = tx.query_one(
        "INSERT INTO public.domains(name) VALUES ('erp31-' || gen_random_uuid()::text || '.test') RETURNING id",
        &[],
    ).await.unwrap().get(0);
    let add_user = async |label: &str| {
        tx.query_one(
            "INSERT INTO public.users(username, domain_id, email, display_name, enabled)
             SELECT $2::text || '@' || name, id, $2 || '@' || name, $2, true
             FROM public.domains WHERE id=$1 RETURNING id",
            &[&tenant, &label],
        )
        .await
        .unwrap()
        .get::<_, i64>(0)
    };
    let book = add_user("book").await;
    let admin = add_user("admin").await;
    tx.execute(
        "INSERT INTO public.erp_tenant_settings(tenant_id,erp_enabled) VALUES ($1,true)",
        &[&tenant],
    )
    .await
    .unwrap();
    let add_company = async |code: &str| {
        tx.query_one(
            "INSERT INTO public.erp_companies(tenant_id,code,name,currency_code)
             VALUES ($1,$2,$2,'CNY') RETURNING company_id",
            &[&tenant, &code],
        )
        .await
        .unwrap()
        .get::<_, i64>(0)
    };
    let a = add_company("A").await;
    let b = add_company("B").await;
    tx.execute(
        "INSERT INTO public.erp_company_memberships(tenant_id,company_id,user_id,role_key,granted_by)
         VALUES ($1,$2,$4,'accountant',$5), ($1,$3,$4,'accountant',$5), ($1,$2,$5,'company_admin',$4)",
        &[&tenant, &a, &b, &book, &admin],
    ).await.unwrap();
    let period = tx
        .query_one(
            "INSERT INTO public.erp_fiscal_periods(tenant_id,company_id,code,start_date,end_date)
             VALUES ($1,$2,'JAN','2026-01-01','2026-01-31') RETURNING period_id",
            &[&tenant, &a],
        )
        .await
        .unwrap()
        .get(0);
    let accountant = CompanyTxScope::new(tenant, a, book).unwrap();
    let probe = app
        .run_user_read_pipelined(
            &user(accountant),
            "SELECT current_user = 'setjoin_app' AND session_user = current_user
                AND NOT rolsuper AND NOT rolbypassrls FROM pg_roles WHERE rolname=current_user",
            &[],
        )
        .await
        .expect("constrained app connection");
    assert!(probe[0].get::<_, bool>(0));
    tx.commit().await.unwrap();
    let mut fx = Fixture {
        app,
        owner,
        a: accountant,
        b: CompanyTxScope::new(tenant, b, book).unwrap(),
        admin: CompanyTxScope::new(tenant, a, admin).unwrap(),
        period,
    };
    let result = AssertUnwindSafe(run(&fx)).catch_unwind().await;
    cleanup(&mut fx.owner, tenant, &[book, admin], &[a, b]).await;
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

async fn cleanup(owner: &mut Client, tenant: i64, actors: &[i64], companies: &[i64]) {
    let tx = owner.transaction().await.unwrap();
    // Like rls_full_matrix, remove only the immutable fixture rows and the
    // contiguous audit tail. Never punch a hole in another test's audit chain.
    tx.batch_execute("SET LOCAL session_replication_role = replica")
        .await
        .unwrap();
    for sql in [
        "DELETE FROM public.erp_journal_lines WHERE tenant_id=$1 AND company_id=ANY($2)",
        "DELETE FROM public.erp_journal_entries WHERE tenant_id=$1 AND company_id=ANY($2)",
    ] {
        tx.execute(sql, &[&tenant, &companies]).await.unwrap();
    }
    tx.batch_execute("SET LOCAL session_replication_role = DEFAULT")
        .await
        .unwrap();
    for company in companies {
        tx.execute(
            "DELETE FROM public.notify_intents WHERE channel=$1",
            &[&format!("erp:{tenant}:{company}")],
        )
        .await
        .unwrap();
    }
    for sql in [
        "DELETE FROM public.erp_sequences WHERE tenant_id=$1",
        "DELETE FROM public.erp_parties WHERE tenant_id=$1",
        "DELETE FROM public.erp_fiscal_periods WHERE tenant_id=$1",
        "DELETE FROM public.erp_journals WHERE tenant_id=$1",
        "DELETE FROM public.erp_accounts WHERE tenant_id=$1",
        "DELETE FROM public.erp_company_memberships WHERE tenant_id=$1",
        "DELETE FROM public.erp_companies WHERE tenant_id=$1",
        "DELETE FROM public.erp_tenant_settings WHERE tenant_id=$1",
        "DELETE FROM public.users WHERE domain_id=$1",
        "DELETE FROM public.domains WHERE id=$1",
    ] {
        tx.execute(sql, &[&tenant]).await.unwrap();
    }
    // Take the audit lock last, after the user deletion's authority fence.
    tx.batch_execute(
        "SELECT pg_advisory_xact_lock('public.admin_audit_log'::regclass::int, 0);
         SET LOCAL session_replication_role = replica",
    )
    .await
    .unwrap();
    tx.execute(
        "DELETE FROM public.admin_audit_log WHERE user_id=ANY($1) AND action LIKE 'erp.%'
         AND id > COALESCE((SELECT max(id) FROM public.admin_audit_log
             WHERE (user_id=ANY($1) AND action LIKE 'erp.%') IS NOT TRUE),0)",
        &[&actors],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

fn committed<T: Debug>(outcome: CommandOutcome<T, StatementFailure>) -> T {
    match outcome {
        CommandOutcome::Committed(value) => value,
        other => panic!("expected commit, got {other:?}"),
    }
}

fn failure<T: Debug>(outcome: CommandOutcome<T, StatementFailure>) -> StatementFailure {
    let CommandOutcome::RolledBack(Rejection::Statement(error)) = outcome else {
        panic!("expected statement rejection, got {outcome:?}");
    };
    error
}

fn rejected<T: Debug>(outcome: CommandOutcome<T, StatementFailure>, code: &str, message: &str) {
    let error = failure(outcome);
    assert_eq!(error.sqlstate.as_deref(), Some(code));
    assert_eq!(error.message, message);
}

#[derive(Debug)]
struct Ledger {
    journal: i64,
    lines: [JournalLine; 2],
}

impl Fixture {
    async fn write<T>(
        &self,
        scope: CompanyTxScope,
        body: impl AsyncFnOnce(&mut AccountingTx<'_>) -> Result<T, StatementFailure>,
    ) -> CommandOutcome<T, StatementFailure> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let principal = user(scope);
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&scope.tenant_id.get().to_be_bytes());
        id[8..].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        let envelope = CommandEnvelope {
            operation: OperationId(id),
            authority: principal.authority(),
            binding: accepted_contract(),
            payload_digest: Digest([31; 32]),
            command: (),
        };
        self.app
            .run_erp_v031(
                &envelope,
                &principal,
                scope,
                Instant::now() + Duration::from_secs(10),
                body,
            )
            .await
    }

    async fn begin_company_read(&self, scope: CompanyTxScope) -> UserTx<ReadOnly> {
        let mut tx = self.app.begin_user_read(&user(scope)).await.unwrap();
        let tenant = scope.tenant_id.get();
        let company = scope.company_id.get();
        tx.query(
            "SELECT public.erp_company_tx_enter($1, $2)",
            &[(&tenant, Type::INT8), (&company, Type::INT8)],
        )
        .await
        .unwrap();
        tx
    }

    async fn read(&self, scope: CompanyTxScope, sql: &'static str) -> Vec<Row> {
        let mut tx = self.begin_company_read(scope).await;
        let tenant = scope.tenant_id.get();
        let rows = tx.query(sql, &[(&tenant, Type::INT8)]).await.unwrap();
        tx.finish().await.unwrap();
        rows
    }

    async fn ledger(&self) -> Ledger {
        committed(
            self.write(self.a, async |tx| {
                let cash = tx.erp_account_create("100", "Cash", "asset").await?;
                let sales = tx.erp_account_create("400", "Sales", "revenue").await?;
                let journal = tx.erp_journal_create("GL", "General", "general").await?;
                let party = tx
                    .erp_party_create(Party {
                        code: "P",
                        legal_name: "Alpha",
                        tax_id: None,
                        is_customer: true,
                        is_vendor: false,
                        currency_code: "CNY",
                    })
                    .await?;
                Ok(Ledger {
                    journal,
                    lines: [
                        JournalLine {
                            account_id: cash,
                            party_id: Some(party),
                            debit_minor: AMOUNT,
                            credit_minor: 0,
                        },
                        JournalLine {
                            account_id: sales,
                            party_id: None,
                            debit_minor: 0,
                            credit_minor: AMOUNT,
                        },
                    ],
                })
            })
            .await,
        )
    }

    async fn post(&self, ledger: &Ledger) -> CommandOutcome<i64, StatementFailure> {
        self.write(self.a, async |tx| {
            tx.erp_journal_entry_post(ledger.journal, self.period, DATE, "CNY", &ledger.lines)
                .await
        })
        .await
    }

    async fn reverse(&self, entry: i64) -> CommandOutcome<i64, StatementFailure> {
        self.write(self.a, async |tx| {
            tx.erp_journal_entry_reverse(entry, self.period, DATE).await
        })
        .await
    }
}

#[tokio::test]
async fn unbalanced_post_rolls_back_before_balanced_post() {
    with_fixture(
        "unbalanced_post_rolls_back_before_balanced_post",
        async |fx| {
            let mut ledger = fx.ledger().await;
            ledger.lines[1].credit_minor -= 1;
            rejected(fx.post(&ledger).await, "BZ040", "Unbalanced journal entry");
            let counts = fx
                .read(
                    fx.a,
                    "SELECT (SELECT count(*) FROM public.erp_journal_entries WHERE tenant_id=$1),
                    (SELECT count(*) FROM public.erp_journal_lines WHERE tenant_id=$1),
                    (SELECT count(*) FROM public.erp_sequences
                     WHERE tenant_id=$1 AND series_key='journal')",
                )
                .await;
            for column in 0..3 {
                assert_eq!(counts[0].get::<_, i64>(column), 0);
            }
            ledger.lines[1].credit_minor = AMOUNT;
            let entry = committed(fx.post(&ledger).await);
            let rows = fx
                .read(
                    fx.a,
                    "SELECT entry_id, entry_number, created_by, journal_id, period_id, state,
                    posted_at IS NOT NULL AND posting_date=DATE '2026-01-31' AND currency_code='CNY'
             FROM public.erp_journal_entries WHERE tenant_id=$1",
                )
                .await;
            assert_eq!(rows.len(), 1);
            let row = &rows[0];
            assert_eq!(row.get::<_, i64>(0), entry);
            assert_eq!(row.get::<_, String>(1), "000001");
            assert_eq!(row.get::<_, i64>(2), fx.a.actor.get());
            assert_eq!(row.get::<_, i64>(3), ledger.journal);
            assert_eq!(row.get::<_, i64>(4), fx.period);
            assert_eq!(row.get::<_, String>(5), "posted");
            assert!(row.get::<_, bool>(6));
        },
    )
    .await;
}

#[tokio::test]
async fn standard_reversal_preserves_original_and_swaps_each_line_once() {
    with_fixture(
        "standard_reversal_preserves_original_and_swaps_each_line_once",
        async |fx| {
            let ledger = fx.ledger().await;
            let original = committed(fx.post(&ledger).await);
            let reversal = committed(fx.reverse(original).await);
            assert_ne!(original, reversal);
            rejected(fx.reverse(original).await, "42501", "ERP access denied");
            let rows = fx
                .read(
                    fx.a,
                    "SELECT e.entry_id, e.state, e.reversal_of_entry_id, e.journal_id,
                        e.currency_code, l.account_id, l.party_id, l.debit_minor, l.credit_minor
                 FROM public.erp_journal_entries e
                 JOIN public.erp_journal_lines l USING (tenant_id,company_id,entry_id)
                 WHERE e.tenant_id=$1 ORDER BY e.entry_number, l.account_id",
                )
                .await;
            assert_eq!(rows.len(), 4);
            for (i, row) in rows.iter().enumerate() {
                let mirrored = i >= 2;
                let line = ledger.lines[i % 2];
                assert_eq!(
                    row.get::<_, i64>(0),
                    if mirrored { reversal } else { original }
                );
                assert_eq!(
                    row.get::<_, String>(1),
                    if mirrored { "posted" } else { "reversed" }
                );
                assert_eq!(row.get::<_, Option<i64>>(2), mirrored.then_some(original));
                assert_eq!(row.get::<_, i64>(3), ledger.journal);
                assert_eq!(row.get::<_, String>(4), "CNY");
                assert_eq!(row.get::<_, i64>(5), line.account_id);
                assert_eq!(row.get::<_, Option<i64>>(6), line.party_id);
                let (debit, credit) = (line.debit_minor, line.credit_minor);
                assert_eq!(row.get::<_, i64>(7), if mirrored { credit } else { debit });
                assert_eq!(row.get::<_, i64>(8), if mirrored { debit } else { credit });
            }
        },
    )
    .await;
}

#[tokio::test]
async fn posting_validates_dates_currency_and_line_sides() {
    with_fixture(
        "posting_validates_dates_currency_and_line_sides",
        async |fx| {
            let mut ledger = fx.ledger().await;
            let bad_date = fx
                .write(fx.a, async |tx| {
                    tx.erp_journal_entry_post(
                        ledger.journal,
                        fx.period,
                        "today",
                        "CNY",
                        &ledger.lines,
                    )
                    .await
                })
                .await;
            let error = failure(bad_date);
            assert!(error.sqlstate.is_none());
            assert!(error.message.contains("YYYY-MM-DD"));
            let bad_currency = fx
                .write(fx.a, async |tx| {
                    tx.erp_journal_entry_post(ledger.journal, fx.period, DATE, "cny", &ledger.lines)
                        .await
                })
                .await;
            assert_eq!(failure(bad_currency).sqlstate.as_deref(), Some("23514"));
            ledger.lines[0].credit_minor = 1;
            assert_eq!(
                failure(fx.post(&ledger).await).sqlstate.as_deref(),
                Some("23514")
            );
        },
    )
    .await;
}

#[tokio::test]
async fn fiscal_lock_blocks_posts_and_reversals_until_admin_reopens() {
    with_fixture(
        "fiscal_lock_blocks_posts_and_reversals_until_admin_reopens",
        async |fx| {
            let ledger = fx.ledger().await;
            let entry = committed(fx.post(&ledger).await);
            for state in ["closing", "closed"] {
                committed(
                    fx.write(fx.a, async |tx| {
                        tx.erp_fiscal_period_transition(fx.period, state, None)
                            .await
                    })
                    .await,
                );
                rejected(
                    fx.post(&ledger).await,
                    "BZ040",
                    "Posting requires an open period",
                );
                rejected(
                    fx.reverse(entry).await,
                    "BZ040",
                    "Posting requires an open period",
                );
            }
            rejected(
                fx.write(fx.a, async |tx| {
                    tx.erp_fiscal_period_transition(fx.period, "open", Some("Correction"))
                        .await
                })
                .await,
                "42501",
                "ERP access denied",
            );
            rejected(
                fx.write(fx.admin, async |tx| {
                    tx.erp_fiscal_period_transition(fx.period, "open", Some(" "))
                        .await
                })
                .await,
                "BZ040",
                "Invalid fiscal transition",
            );
            committed(
                fx.write(fx.admin, async |tx| {
                    tx.erp_fiscal_period_transition(fx.period, "open", Some("Correction"))
                        .await
                })
                .await,
            );
            committed(fx.reverse(entry).await);
        },
    )
    .await;
}

#[tokio::test]
async fn revoking_accountant_hides_ledger_and_denies_writes() {
    with_fixture(
        "revoking_accountant_hides_ledger_and_denies_writes",
        async |fx| {
            let ledger = fx.ledger().await;
            let entry = committed(fx.post(&ledger).await);
            let tenant = fx.a.tenant_id.get();
            let company = fx.a.company_id.get();
            let actor = fx.a.actor.get();

            // Keep the original binding so the next READ COMMITTED statements
            // exercise live RLS even though a fresh entry would fail.
            let mut tx = fx.begin_company_read(fx.a).await;
            let params: &[Param<'_>] = &[(&tenant, Type::INT8), (&company, Type::INT8)];
            let accounts = "SELECT account_id FROM public.erp_accounts
                            WHERE tenant_id=$1 AND company_id=$2";
            let entries = "SELECT entry_id FROM public.erp_journal_entries
                           WHERE tenant_id=$1 AND company_id=$2";
            assert_eq!(tx.query(accounts, params).await.unwrap().len(), 2);
            assert_eq!(tx.query(entries, params).await.unwrap().len(), 1);

            let revoked = fx
                .owner
                .execute(
                    "UPDATE public.erp_company_memberships SET revoked_at = now()
                     WHERE tenant_id=$1 AND company_id=$2 AND user_id=$3
                       AND role_key='accountant' AND revoked_at IS NULL",
                    &[&tenant, &company, &actor],
                )
                .await
                .unwrap();
            assert_eq!(revoked, 1);
            assert!(tx.query(accounts, params).await.unwrap().is_empty());
            assert!(tx.query(entries, params).await.unwrap().is_empty());
            tx.finish().await.unwrap();

            rejected(fx.post(&ledger).await, "42501", "ERP access denied");
            rejected(fx.reverse(entry).await, "42501", "ERP access denied");
        },
    )
    .await;
}

#[tokio::test]
async fn company_scope_isolates_reads_numbering_and_posting() {
    with_fixture(
        "company_scope_isolates_reads_numbering_and_posting",
        async |fx| {
            let mut ledger = fx.ledger().await;
            let foreign = committed(
                fx.write(fx.b, async |tx| {
                    tx.erp_account_create("100", "Cash", "asset").await
                })
                .await,
            );
            let sql =
                "SELECT account_id FROM public.erp_accounts WHERE tenant_id=$1 AND code='100'";
            for (scope, expected) in [(fx.a, ledger.lines[0].account_id), (fx.b, foreign)] {
                let rows = fx.read(scope, sql).await;
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].get::<_, i64>(0), expected);
                let number = committed(
                    fx.write(scope, async |tx| tx.erp_sequence_next("bill").await)
                        .await,
                );
                assert_eq!(number, "000001");
            }
            // The admin belongs only to A. A valid B identifier grants no membership.
            let unbound = CompanyTxScope {
                actor: fx.admin.actor,
                ..fx.b
            };
            rejected(
                fx.write(unbound, async |tx| tx.erp_sequence_next("bill").await)
                    .await,
                "42501",
                "ERP access denied",
            );
            ledger.lines[0].account_id = foreign;
            rejected(fx.post(&ledger).await, "42501", "ERP access denied");
        },
    )
    .await;
}
