//! Check deployment-wide and domain trust pools before a write, before
//! notification, and after invalidation through the real direct listener.
use crate::common::BoxError;
use base64::Engine;
use setjoin_admin_adapters::smime_trust::SmimeTrustListener;
use setjoin_conformance::harness::Db;
use setjoin_mail_security::smime::trust::TrustCache;
use sha2::{Digest, Sha256};
use std::sync::Arc;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const A: &str = include_str!("../../../tests/conformance/mail-security/smime-certs/a.pem");
const B: &str = include_str!("../../../tests/conformance/mail-security/smime-certs/b.pem");
const C: &str = include_str!("../../../tests/conformance/mail-security/smime-certs/c.pem");
const D: &str = include_str!("../../../tests/conformance/mail-security/smime-certs/d.pem");
const NOCN: &str = include_str!("../../../tests/conformance/mail-security/smime-certs/nocn.pem");
const X: i64 = 910_001;
const Y: i64 = 910_002;
const Z: i64 = 910_003;

fn fp(pem: &str) -> String {
    let encoded: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .unwrap();
    format!("{:x}", Sha256::digest(der))
}

#[derive(Clone)]
struct Row {
    pem: String,
    fingerprint: String,
    domain: Option<i64>,
}
fn row(pem: &str, fingerprint: &str, domain: Option<i64>) -> Row {
    Row {
        pem: pem.into(),
        fingerprint: fingerprint.into(),
        domain,
    }
}

struct Case {
    name: &'static str,
    seed: Vec<Row>,
    delete: Vec<String>,
    insert: Vec<Row>,
    break_table: bool,
}

fn cases() -> Vec<Case> {
    // a (domain X), d (deployment-wide), a bundle b+c authorized only for b (domain Y),
    // an empty fingerprint, an unparseable PEM, and a certificate stored under another
    // certificate's fingerprint (domain X, so it never grants trust once a's own row is gone).
    let seed = vec![
        row(A, &fp(A), Some(X)),
        row(D, &fp(D), None),
        row(&format!("{B}{C}"), &fp(B), Some(Y)),
        row(NOCN, "", None),
        row("garbage", "zz", None),
        row(A, &fp(D), Some(X)),
    ];
    vec![
        Case {
            name: "smime-trust-seed-plus-tick",
            seed: seed.clone(),
            delete: vec![fp(A)],
            insert: vec![row(C, &fp(C), None), row(A, &fp(A), Some(Z))],
            break_table: false,
        },
        Case {
            name: "smime-trust-notify-without-change",
            seed: seed.clone(),
            delete: vec![],
            insert: vec![],
            break_table: false,
        },
        Case {
            name: "smime-trust-empty-table",
            seed: vec![],
            delete: vec![],
            insert: vec![row(B, &fp(B), None)],
            break_table: false,
        },
        Case {
            name: "smime-trust-table-missing",
            seed,
            delete: vec![],
            insert: vec![],
            break_table: true,
        },
    ]
}

async fn insert(owner: &tokio_postgres::Client, r: &Row) -> Result<(), BoxError> {
    owner
        .execute(
            "INSERT INTO smime_trust_anchors (label, cert_pem, fingerprint, domain_id) VALUES ('trust-fixture', $1, $2, $3)",
            &[&r.pem, &r.fingerprint, &r.domain],
        )
        .await?;
    Ok(())
}

async fn check_pools(cache: &TrustCache, app: &setjoin_pg::AppPool, case: &Case, refreshed: bool) {
    let authorized: &[(&str, Option<i64>)] = match (case.name, refreshed) {
        ("smime-trust-empty-table", false) | ("smime-trust-table-missing", true) => &[],
        ("smime-trust-empty-table", true) => &[(B, None)],
        ("smime-trust-seed-plus-tick", true) => &[(D, None), (C, None), (B, Some(Y)), (A, Some(Z))],
        _ => &[(D, None), (A, Some(X)), (B, Some(Y))],
    };
    for domain in [X, Y, Z, 0] {
        let mut expected = authorized
            .iter()
            .filter(|(_, scope)| scope.is_none_or(|owner| owner == domain))
            .map(|(cert, _)| fp(cert))
            .collect::<Vec<_>>();
        expected.sort();
        let pool = cache.pool_for(app, domain).await;
        assert_eq!(
            pool.fingerprints().collect::<Vec<_>>(),
            expected,
            "{}: {domain}",
            case.name
        );
        for probe in [A, B, C, D, NOCN] {
            let fingerprint = fp(probe);
            assert_eq!(pool.trusts(&fingerprint), expected.contains(&fingerprint));
        }
    }
    assert_eq!(cache.cached_domains(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn smime_trust_seed_plus_one_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("smime-trust-tick") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let stash: Vec<String> = owner
        .query("SELECT to_jsonb(s)::text FROM smime_trust_anchors s", &[])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let mut failures = Vec::new();
    for case in cases() {
        let label = case.name;
        let result = run_case(&db, &owner, &case).await;
        owner
            .batch_execute("ALTER TABLE IF EXISTS smime_trust_anchors_test_hidden RENAME TO smime_trust_anchors")
            .await?;
        if let Err(error) = result {
            failures.push(format!("{label}: {error}"));
        }
    }
    owner
        .batch_execute(
            "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM smime_trust_anchors;",
        )
        .await?;
    for row in &stash {
        owner
            .execute("INSERT INTO smime_trust_anchors SELECT * FROM jsonb_populate_record(NULL::smime_trust_anchors, $1::text::jsonb)", &[row])
            .await?;
    }
    owner.batch_execute("COMMIT;").await?;
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

async fn run_case(db: &Db, owner: &tokio_postgres::Client, case: &Case) -> Result<(), BoxError> {
    owner
        .batch_execute("DELETE FROM smime_trust_anchors")
        .await?;
    for r in &case.seed {
        insert(owner, r).await?;
    }
    let app = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4)?;
    let cache = Arc::new(TrustCache::new());
    let listener = Arc::new(SmimeTrustListener::new(cache.clone(), db.direct.clone()));
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(listener.clone().run_until(async move {
        let _ = stopped.await;
    }));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !listener.listening() {
        if std::time::Instant::now() > deadline {
            return Err("the listener never connected".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    check_pools(&cache, &app, case, false).await;
    for f in &case.delete {
        owner
            .execute(
                "DELETE FROM smime_trust_anchors WHERE fingerprint = $1",
                &[f],
            )
            .await?;
    }
    for r in &case.insert {
        insert(owner, r).await?;
    }
    if case.break_table {
        owner
            .batch_execute(
                "ALTER TABLE smime_trust_anchors RENAME TO smime_trust_anchors_test_hidden",
            )
            .await?;
    }
    check_pools(&cache, &app, case, false).await;
    owner
        .batch_execute("SELECT pg_notify('smime_trust_changed', '1')")
        .await?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while cache.cached_domains() != 0 {
        if std::time::Instant::now() > deadline {
            return Err("cache not invalidated by the notification".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    check_pools(&cache, &app, case, true).await;
    stop.send(()).map_err(|_| "listener stopped prematurely")?;
    task.await?;
    Ok(())
}
