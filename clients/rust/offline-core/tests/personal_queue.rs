//! #756. Bind the Webmail statements to the registered SQLCipher mail store.
//! Assert persisted rows independently from the bridge's aggregate receipt.
use guard_core::GuardCore;
use offline_core::{cipher, store, OfflineCore};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;

const FIXTURE: &str = include_str!("fixtures/personal_queue.json");
const BUDGET: &str = r#"{"maxStatements":64,"maxParamBytes":1048576}"#;

fn guard(dir: &Path) -> Arc<GuardCore> {
    GuardCore::new_with_key(
        dir.join("guard.db").to_string_lossy().into_owned(),
        [37; 32],
    )
    .unwrap()
}

fn opened(dir: &tempfile::TempDir) -> Arc<OfflineCore> {
    let db = OfflineCore::for_shell(guard(dir.path()));
    let path = dir.path().join("mail.db").to_string_lossy().into_owned();
    db.open_store("mail".into(), path, "standard".into())
        .unwrap();
    assert_eq!(db.migrate_store("mail".into(), 3).unwrap(), 3);
    db
}

fn batch(name: &str) -> Value {
    serde_json::from_str::<Value>(FIXTURE).unwrap()["batches"][name].clone()
}

fn run(db: &OfflineCore, statements: &Value) -> u64 {
    db.transaction_batch("mail".into(), statements.to_string(), BUDGET.into())
        .unwrap()
}

fn rows(db: &OfflineCore, name: &str) -> Vec<Value> {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let sql = fixture["queries"][name].as_str().unwrap();
    let observed = db.query("mail".into(), sql.into(), "[]".into()).unwrap();
    serde_json::from_str(&observed).unwrap()
}

fn text(value: &str) -> String {
    hex::encode_upper(value.as_bytes())
}

#[test]
fn exclusive_claim_survives_reopen_and_settles_once() {
    let dir = tempfile::tempdir().unwrap();
    let db = opened(&dir);
    let payload = batch("enqueue")[0]["params"][1]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(run(&db, &batch("enqueue")), 1);
    assert_eq!(run(&db, &batch("ack")), 0);
    assert_eq!(run(&db, &batch("failure")), 0);
    assert!(rows(&db, "issues").is_empty());
    assert_eq!(run(&db, &batch("claim")), 1);
    drop(db);

    let db = opened(&dir);
    assert_eq!(run(&db, &batch("claim")), 0);
    let observed = rows(&db, "pending");
    assert_eq!(
        observed,
        [json!({
            "id": 1, "type": text("emailSetUpdate"), "payload": text(&payload),
            "status": text("awaiting_receipt"), "attempts": 0, "last_error": "", "created_at": 100
        })]
    );
    assert_eq!(run(&db, &batch("failure")), 2);
    assert!(rows(&db, "pending").is_empty());
    assert_eq!(run(&db, &batch("failure")), 0);
    assert_eq!(
        rows(&db, "issues"),
        [json!({
            "id": 1, "kind": text("stale"), "action_type": text("emailSetUpdate"),
            "payload": text(&payload), "error": text("stateMismatch"), "created_at": 100
        })]
    );

    assert_eq!(run(&db, &batch("retry")), 2);
    assert_eq!(run(&db, &batch("discard")), 0);
    assert_eq!(run(&db, &batch("retry")), 0);
    assert!(rows(&db, "issues").is_empty());
    let pending = rows(&db, "pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["id"], 2);
    assert_eq!(pending[0]["status"], text("pending"));
    assert_eq!(pending[0]["payload"], text(&payload));
    let mut claim = batch("claim");
    claim[0]["params"][0] = json!(2);
    assert_eq!(run(&db, &claim), 1);
    let mut ack = batch("ack");
    ack[0]["params"][0] = json!(2);
    assert_eq!(run(&db, &ack), 1);
    assert_eq!(run(&db, &ack), 0);
    assert!(rows(&db, "pending").is_empty());
}

#[test]
fn crash_before_transfer_commit_preserves_the_claim_and_allows_one_retry() {
    const CHILD_DIR: &str = "SETJOIN_PERSONAL_QUEUE_CRASH_DIR";
    const CRASH: i32 = 73;
    if let Some(dir) = std::env::var_os(CHILD_DIR) {
        // Use the native batch entry directly so the test can install a hook
        // after opening the encrypted file. Exit without running destructors.
        let dir = Path::new(&dir);
        let key = zeroize::Zeroizing::new(guard(dir).provision_store_key("mail").unwrap());
        let conn = rusqlite::Connection::open(dir.join("mail.db")).unwrap();
        cipher::apply_cipher(&conn, "standard", &key).unwrap();
        let statements: Vec<_> = serde_json::from_value(batch("failure")).unwrap();
        let budget = serde_json::from_str(BUDGET).unwrap();
        conn.commit_hook(Some(|| -> bool { std::process::exit(CRASH) }))
            .unwrap();
        store::exec_transaction_batch(&conn, &statements, &budget).unwrap();
        panic!("transfer missed the commit hook");
    }

    let dir = tempfile::tempdir().unwrap();
    let db = opened(&dir);
    assert_eq!(run(&db, &batch("enqueue")), 1);
    assert_eq!(run(&db, &batch("claim")), 1);
    let claimed = rows(&db, "pending");
    assert_eq!(claimed.len(), 1);
    drop(db);

    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "crash_before_transfer_commit_preserves_the_claim_and_allows_one_retry",
        ])
        .env(CHILD_DIR, dir.path())
        .output()
        .unwrap();
    assert_eq!(child.status.code(), Some(CRASH), "{child:?}");

    let db = opened(&dir);
    assert_eq!(rows(&db, "pending"), claimed);
    assert!(rows(&db, "issues").is_empty());
    assert_eq!(run(&db, &batch("claim")), 0);
    assert_eq!(run(&db, &batch("failure")), 2);
    drop(db);

    let db = opened(&dir);
    assert_eq!(run(&db, &batch("failure")), 0);
    assert!(rows(&db, "pending").is_empty());
    let issues = rows(&db, "issues");
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0]["payload"], claimed[0]["payload"]);
    assert_eq!(run(&db, &batch("retry")), 2);
    drop(db);

    let db = opened(&dir);
    assert_eq!(run(&db, &batch("retry")), 0);
    assert!(rows(&db, "issues").is_empty());
    let pending = rows(&db, "pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["payload"], claimed[0]["payload"]);
    assert_eq!(pending[0]["status"], text("pending"));
    assert_eq!(pending[0]["attempts"], 0);
}

#[test]
fn concurrent_claims_have_one_winner_and_three_exact_transport_charges() {
    let dir = tempfile::tempdir().unwrap();
    let db = opened(&dir);
    assert_eq!(run(&db, &batch("enqueue")), 1);
    let barrier = Arc::new(std::sync::Barrier::new(2));
    // Separate connections must arbitrate through SQLite, even without a shared mutex.
    let threads = [db.clone(), opened(&dir)].map(|db| {
        let barrier = barrier.clone();
        std::thread::spawn(move || {
            barrier.wait();
            run(&db, &batch("claim"))
        })
    });
    let mut changes = threads.map(|thread| thread.join().unwrap());
    changes.sort_unstable();
    assert_eq!(changes, [0, 1]);

    for attempt in 0..3 {
        let mut transport = batch("transport");
        if attempt > 0 {
            let mut claim = batch("claim");
            for operation in [&mut transport, &mut claim] {
                operation[0]["params"][4] = json!(attempt);
                operation[0]["params"][5] = json!("transport");
            }
            assert_eq!(run(&db, &claim), 1);
            assert_eq!(run(&db, &batch("ack")), 0);
            assert_eq!(run(&db, &batch("failure")), 0);
        }
        assert_eq!(run(&db, &transport), 1);
        assert_eq!(run(&db, &transport), 0);
        let observed = rows(&db, "pending");
        assert_eq!(observed[0]["attempts"], attempt + 1);
        assert_eq!(observed[0]["last_error"], text("transport"));
        assert_eq!(
            observed[0]["status"],
            text(if attempt == 2 { "failed" } else { "pending" })
        );
    }
    assert_eq!(run(&db, &batch("claim")), 0);
    // Even a selector matching every stored column cannot reclaim a terminal row.
    let terminal = rows(&db, "pending");
    assert_eq!(terminal.len(), 1);
    let mut exact = batch("claim");
    exact[0]["params"][3] = json!("failed");
    exact[0]["params"][4] = json!(3);
    exact[0]["params"][5] = json!("transport");
    assert_eq!(run(&db, &exact), 0);
    assert_eq!(rows(&db, "pending"), terminal);
    assert!(rows(&db, "issues").is_empty());
}

#[test]
fn stale_columns_never_copy_and_a_statement_failure_rolls_back_both_transfers() {
    let dir = tempfile::tempdir().unwrap();
    let db = opened(&dir);
    run(&db, &batch("enqueue"));
    run(&db, &batch("claim"));
    for (name, src, dst, prefix, replacements) in [
        (
            "failure",
            "pending",
            "issues",
            3,
            json!([2, "other", "{}", "pending", 1, "transport", 101]),
        ),
        (
            "retry",
            "issues",
            "pending",
            1,
            json!([2, "rejected", "other", "{}", "forbidden", 101]),
        ),
    ] {
        let before = rows(&db, src);
        assert_eq!(before.len(), 1);
        for (column, value) in replacements.as_array().unwrap().iter().enumerate() {
            let mut stale = batch(name);
            stale[0]["params"][prefix + column] = value.clone();
            stale[1]["params"][column] = value.clone();
            assert_eq!(run(&db, &stale), 0);
        }
        // A mismatching INSERT must not let an otherwise matching DELETE run.
        let mut planted = batch(name);
        planted[0]["params"][prefix] = json!(0);
        assert_eq!(run(&db, &planted), 0);
        let mut broken = batch(name);
        broken[1]["params"] = json!([]);
        assert!(db
            .transaction_batch("mail".into(), broken.to_string(), BUDGET.into())
            .is_err());
        assert_eq!(rows(&db, src), before);
        assert!(rows(&db, dst).is_empty());
        if name == "failure" {
            assert_eq!(run(&db, &batch(name)), 2);
        }
    }
    assert_eq!(run(&db, &batch("discard")), 1);
    assert_eq!(run(&db, &batch("retry")), 0);
    assert!(rows(&db, "issues").is_empty());
    assert!(rows(&db, "pending").is_empty());
}

#[test]
fn read_sentinels_keep_bad_storage_classes_and_invalid_utf8_out_of_native_strings() {
    let dir = tempfile::tempdir().unwrap();
    let db = opened(&dir);
    db.exec(
        "mail".into(),
        "INSERT INTO action_queue(type,payload,attempts,created_at)
        VALUES ('bad', X'7B7D', 1.5, 9007199254740992),('bad', CAST(X'80' AS TEXT),0,-1)"
            .into(),
        "[]".into(),
    )
    .unwrap();
    db.exec(
        "mail".into(),
        "INSERT INTO sync_issues(kind, action_type,payload,error,created_at)
        VALUES ('stale','bad',X'7B7D',CAST(X'80' AS TEXT),1.5)"
            .into(),
        "[]".into(),
    )
    .unwrap();
    let pending = rows(&db, "pending");
    assert_eq!(pending.len(), 2);
    assert!(pending.iter().all(|v| v["created_at"].is_null()));
    assert!(pending
        .iter()
        .any(|v| v["payload"].is_null() && v["attempts"].is_null()));
    assert!(pending.iter().any(|v| v["payload"] == "80"));
    let issues = rows(&db, "issues");
    assert!(issues[0]["payload"].is_null() && issues[0]["created_at"].is_null());
    assert_eq!(issues[0]["error"], "80");
    assert_eq!(run(&db, &batch("discard")), 0);
    assert_eq!(run(&db, &batch("claim")), 0);
}

#[test]
fn registered_batch_caps_include_exact_utf8_bytes_and_every_statement() {
    let dir = tempfile::tempdir().unwrap();
    let db = opened(&dir);
    let one = batch("enqueue")[0].clone();
    let mut statements = vec![one.clone(); 64];
    statements.push(one);
    assert!(db
        .transaction_batch("mail".into(), json!(statements).to_string(), BUDGET.into())
        .is_err());
    statements.pop();
    assert_eq!(run(&db, &json!(statements)), 64);
    let mut large = batch("enqueue");
    let used = large[0]["sql"].as_str().unwrap().len() + large[0]["params"].to_string().len();
    let body = large[0]["params"][1]
        .as_str()
        .unwrap()
        .replace("项目", &format!("项目{}", "a".repeat(1_048_576 - used)));
    large[0]["params"][1] = json!(format!("{body}x"));
    assert!(db
        .transaction_batch("mail".into(), large.to_string(), BUDGET.into())
        .is_err());
    large[0]["params"][1] = json!(body);
    assert_eq!(run(&db, &large), 1);
    assert_eq!(rows(&db, "pending").len(), 65);
}
