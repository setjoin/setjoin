//! A committed device policy notification is logged by the real worker.
//! Neither default nor explicit worker selection may change the device or send a request.
use crate::common::{self, boot::CommandBootExt, BoxError};
use serde_json::{json, Value};
use setjoin_conformance::{fixture, harness::Db};
use std::{
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::mpsc::UnboundedReceiver;

async fn next_message(messages: &mut UnboundedReceiver<Value>) -> Result<Value, BoxError> {
    tokio::time::timeout(Duration::from_secs(5), messages.recv())
        .await?
        .ok_or_else(|| "observer exited before logging the notification".into())
}

async fn device(owner: &tokio_postgres::Client, user: i64) -> Result<String, BoxError> {
    let row=owner.query_one("SELECT id,user_id,device_name,enroll_state,encode(digest(to_jsonb(d)::text,'sha256'),'hex') FROM devices d WHERE user_id=$1",&[&user]).await?;
    assert_eq!(row.get::<_, i64>(0), 987501);
    assert_eq!(row.get::<_, i64>(1), user);
    assert_eq!(row.get::<_, &str>(2), "Observer phone");
    assert_eq!(row.get::<_, &str>(3), "unenrolled");
    let audits = owner
        .query("SELECT id FROM admin_audit_log WHERE user_id=$1", &[&user])
        .await?;
    assert!(audits.is_empty());
    Ok(row.get(4))
}

async fn exercise(
    db: &Db,
    owner: &tokio_postgres::Client,
    user: i64,
    selection: &str,
) -> Result<(), BoxError> {
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = requests.clone();
    let endpoint=common::fake_upstream(move|req|{
        counter.fetch_add(1,Ordering::SeqCst);
        async move {
            let query=req.uri().query().unwrap_or_default();
            let body=if query.contains("location"){
                "<LocationConstraint>us-east-1</LocationConstraint>"
            }else if query.contains("uploads"){
                "<ListMultipartUploadsResult><Bucket>mailblobs</Bucket><IsTruncated>false</IsTruncated></ListMultipartUploadsResult>"
            }else{""};
            hyper::Response::new(common::full(body))
        }
    }).await;
    let mut command = Command::new(env!("CARGO_BIN_EXE_setjoind"));
    command
        .arg("--subsystems=http,workers")
        .env_clear()
        .env("GATEWAY_LISTEN", "127.0.0.1:0")
        .env("DB_DSN", db.app_dsn())
        .env("DB_WORKER_DSN", db.worker_dsn())
        .env("DB_DIRECT_DSN", &db.direct)
        .env("RUST_WORKERS_ON", selection)
        .env("S3_ENDPOINT", format!("http://{endpoint}"))
        .env("AUTHSERVER_URL", format!("http://{endpoint}"))
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(path) = std::env::var_os("LLVM_PROFILE_FILE") {
        command.env("LLVM_PROFILE_FILE", path);
    }
    let mut process = command.spawn_boot()?;
    process.expect_ready().await?;
    let stderr = process.stderr.take().ok_or("missing observer stderr")?;
    let (lines, mut messages) = tokio::sync::mpsc::unbounded_channel();
    let reader = tokio::task::spawn_blocking(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(entry) = serde_json::from_str::<Value>(&line?) else {
                continue;
            };
            let msg = entry["msg"].as_str().unwrap_or_default();
            if msg.starts_with("mam:")
                && msg != "mam: device_policy listener resynced"
                && lines.send(entry).is_err()
            {
                break;
            }
        }
        Ok::<_, std::io::Error>(())
    });

    assert_eq!(
        next_message(&mut messages).await?,
        json!({
            "level":"INFO","msg":"mam: device_policy notification subscription active (logged, not WS-pushed)"
        })
    );
    let before = device(owner, user).await?;
    let baseline = requests.load(Ordering::SeqCst);
    assert!(baseline > 0, "startup contacted the local object store");
    let mut seen = db.listen("device_policy").await?;
    let inputs = [
        r#"{"device_id":987501,"version":2,"action":"wipe_armed"}"#,
        r#"{"device_id":0,"version":3,"action":"policy_updated"}"#,
        "not JSON",
        "[]",
        "  ",
        r#"{"device_id":987501,"version":4,"action":"policy_updated"}"#,
    ];
    for input in inputs {
        owner
            .execute("SELECT pg_notify('device_policy',$1)", &[&input])
            .await?;
    }
    for input in &inputs[..2] {
        let mut expected: Value = serde_json::from_str(input)?;
        expected["level"] = json!("INFO");
        expected["msg"] =
            json!("mam: device_policy change (no WS push wired; clients refresh on next check-in)");
        assert_eq!(next_message(&mut messages).await?, expected);
    }
    for error in [
        "expected ident at line 1 column 2",
        "payload must be a JSON object",
    ] {
        assert_eq!(
            next_message(&mut messages).await?,
            json!({
                "level":"WARN","msg":"mam: malformed device_policy notification","error":error
            })
        );
    }
    // This final valid message proves the preceding blank input was ignored.
    let mut last: Value = serde_json::from_str(inputs[5])?;
    last["level"] = json!("INFO");
    last["msg"] =
        json!("mam: device_policy change (no WS push wired; clients refresh on next check-in)");
    assert_eq!(next_message(&mut messages).await?, last);
    assert_eq!(unsafe { libc::kill(process.id() as i32, libc::SIGTERM) }, 0);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(status) = process.try_wait()? {
                assert!(status.success(), "observer shutdown failed with {status}");
                return Ok::<_, std::io::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    reader.await??;
    // The listener sends its own sentinel when drained. Wait until shutdown
    // before sending that synthetic notification to the shared channel.
    assert_eq!(seen.drain_raw(owner).await?, inputs);
    assert!(
        messages.recv().await.is_none(),
        "unexpected device-policy messages"
    );
    assert_eq!(device(owner, user).await?, before);
    assert_eq!(requests.load(Ordering::SeqCst), baseline);
    Ok(())
}

#[tokio::test]
async fn mdm_notify_observes_default_and_explicit_selection() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("mdm-notify") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "dev3-mdm-observer").await?;
    owner.execute("INSERT INTO devices(id,user_id,fingerprint,hmac_secret,device_name) VALUES(987501,$1,'dev3-observer','secret','Observer phone')",&[&account.user]).await?;
    for selection in ["mdm-notify", ""] {
        exercise(&db, &owner, account.user, selection).await?;
    }
    fixture::remove(&owner, &account).await?;
    Ok(())
}
