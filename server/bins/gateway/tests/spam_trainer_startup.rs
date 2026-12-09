//! Executable handover and direct-LISTEN -> worker-credential write, with Go unset.
use crate::common;
use common::{boot::CommandBootExt, BoxError};
use setjoin_conformance::{fixture, harness::Db};
use std::os::unix::process::CommandExt;
use std::{
    process::{Command, Stdio},
    time::Duration,
};

fn gateway(db: &Db, off: &str, direct: &str) -> Result<common::boot::Child, BoxError> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_setjoin-server"));
    cmd.arg0("gofree-mailsec3b-gateway");
    cmd.env_clear().stdout(Stdio::null()).stderr(Stdio::piped());
    for (key, value) in [
        ("GATEWAY_LISTEN", "127.0.0.1:0"),
        ("DB_DSN", db.app.as_deref().ok_or("DB_APP_DSN required")?),
        (
            "DB_WORKER_DSN",
            db.worker.as_deref().ok_or("DB_WORKER_DSN required")?,
        ),
        ("DB_DIRECT_DSN", direct),
        ("RUST_WORKERS_ON", "spam-trainer"),
        ("GO_WORKERS_OFF", off),
    ] {
        cmd.env(key, value);
    }
    Ok(cmd.spawn_boot()?)
}

async fn listener_pid(
    db: &tokio_postgres::Client,
    child: &mut common::boot::Child,
    previous: Option<i32>,
) -> Result<i32, BoxError> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = child.try_wait()? {
            return Err(format!("spam trainer exited before listener was ready: {status}").into());
        }
        if let Some(row) = db
            .query_opt(
                "SELECT pid FROM pg_stat_activity WHERE datname=current_database()
             AND application_name='gofree-mailsec3b-trainer-listener'
             AND pid IS DISTINCT FROM $1::integer",
                &[&previous],
            )
            .await?
        {
            return Ok(row.get(0));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("spam trainer listener never became ready".into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn train_one(
    db: &tokio_postgres::Client,
    child: &mut common::boot::Child,
    user: i64,
    message: i64,
) -> Result<(), BoxError> {
    let payload =
        serde_json::json!({"user_id":user, "message_id":message, "is_spam":true}).to_string();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(50);
    loop {
        if let Some(status) = child.try_wait()? {
            return Err(format!("spam trainer exited before model save: {status}").into());
        }
        if let Some(row) = db.query_opt(
            "SELECT octet_length(model_bytes),sample_count FROM user_spam_model WHERE user_id=$1",
            &[&user],
        ).await? {
            assert_eq!(row.get::<_,i32>(0), 16 + (1 << 20) * 24);
            assert_eq!(row.get::<_,i32>(1), 1);
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("notification never produced a worker model save".into());
        }
        db.execute("SELECT pg_notify('spam_train',$1)", &[&payload])
            .await?;
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn starts_without_go_off() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("spam-trainer-guard") else {
        return Ok(());
    };
    let mut child = gateway(&db, "", &db.direct)?;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let running = child.try_wait()?.is_none();
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    let _ = child.wait();
    assert!(running, "spam-trainer must start without GO_WORKERS_OFF");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_notification_trains_on_worker_credential_and_shutdown_joins() -> Result<(), BoxError>
{
    let Some(db) = Db::for_case("spam-trainer-executable") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "mailsec3b-worker").await?;
    let b = fixture::account(&owner, "mailsec3b-worker-reconnect").await?;
    // Make any non-worker write (including app and owner credentials) fail here,
    // so a green executable test proves DB_WORKER_DSN is used.
    owner
        .batch_execute("CREATE FUNCTION gofree_mailsec3b_worker_only() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF current_user <> 'setjoin_worker' THEN RAISE EXCEPTION 'non-worker credential % used by spam trainer', current_user; END IF; RETURN NEW; END $$; CREATE TRIGGER gofree_mailsec3b_worker_only BEFORE INSERT OR UPDATE ON user_spam_model FOR EACH ROW EXECUTE FUNCTION gofree_mailsec3b_worker_only();")
        .await?;
    let result = async {
        owner
            .execute(
                "UPDATE messages SET raw_ref='From: sender@example.test\r\n\r\nfree prize' WHERE id=$1 AND mailbox_id=$2",
                &[&a.two_labels, &a.mailbox],
            )
            .await?;
        owner
            .execute(
                "UPDATE messages SET raw_ref='From: sender2@example.test\r\n\r\nsecond prize' WHERE id=$1 AND mailbox_id=$2",
                &[&b.two_labels, &b.mailbox],
            )
            .await?;
        let separator = if db.direct.contains('?') { "&" } else { "?" };
        let direct = format!(
            "{}{separator}application_name=gofree-mailsec3b-trainer-listener",
            db.direct
        );
        let mut child = gateway(&db, "spam-trainer", &direct)?;
        let previous: i32 = listener_pid(&owner, &mut child, None::<i32>).await?;
        train_one(&owner, &mut child, a.user, a.two_labels).await?;
        let same_pid: Option<i32> = owner
            .query_opt(
                "SELECT pid FROM pg_stat_activity WHERE datname = current_database() AND application_name = 'gofree-mailsec3b-trainer-listener' AND pid = $1 LIMIT 1",
                &[&previous],
            )
            .await?
            .map(|row| row.get(0));
        assert_eq!(
            same_pid,
            Some(previous),
            "listener PID changed before forced backend termination"
        );
        // Terminate only this child's listener backend in the assigned database.
        // A subsequent notification must arrive through a newly established connection.
        let terminated: bool = owner
            .query_one("SELECT pg_terminate_backend($1)", &[&previous])
            .await?
            .get(0);
        assert!(terminated);
        let reconnected: i32 = listener_pid(&owner, &mut child, Some(previous)).await?;
        assert_ne!(reconnected, previous);
        train_one(&owner, &mut child, b.user, b.two_labels).await?;
        unsafe {
            libc::kill(child.id() as i32, libc::SIGTERM);
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while child.try_wait()?.is_none() {
            if tokio::time::Instant::now() > deadline {
                return Err("worker did not stop on SIGTERM".into());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(child.wait()?.success());
        let remaining: i64 = owner
            .query_one(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND application_name = 'gofree-mailsec3b-trainer-listener'",
                &[],
            )
            .await?
            .get(0);
        assert_eq!(remaining, 0, "direct listener survives shutdown");
        Ok::<_, BoxError>(())
    }
    .await;
    let drop_trigger = owner
        .batch_execute("DROP TRIGGER IF EXISTS gofree_mailsec3b_worker_only ON user_spam_model; DROP FUNCTION IF EXISTS gofree_mailsec3b_worker_only();")
        .await;
    let remove_a = fixture::remove(&owner, &a).await;
    let remove_b = fixture::remove(&owner, &b).await;
    result?;
    drop_trigger?;
    remove_a?;
    remove_b?;
    Ok(())
}
