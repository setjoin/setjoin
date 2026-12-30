//! Terminal transitions and startup recovery must commit one scoped event per job.
//! A publication can be observed before dispatch or after two worker passes.
use crate::common;
use crate::common::BoxError;
use crate::delivered::{self, Event};
use common::webhook_receiver::{self as hooks, Seen};
use serde_json::{json, Value};
use setjoin_admin_adapters::migration_runner::{Config, Dialer, Orchestrator};
use setjoin_conformance::{fixture, harness::Db};
use std::sync::Arc;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const ROOT: &str = "gofree-migration-root";

async fn run(dispatch: bool) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("migration-terminal") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let accounts = [
        fixture::account(&owner, "wh457-a").await?,
        fixture::account(&owner, "wh457-b").await?,
        fixture::account(&owner, "wh457-c").await?,
        fixture::account(&owner, "wh457-d").await?,
        fixture::account(&owner, "wh457-e").await?,
        fixture::account(&owner, "wh457-f").await?,
    ];
    let seen: Seen = Seen::default();
    let hook = hooks::receiver(seen.clone()).await;
    let result = async {
        hooks::clear(&owner).await?;
        owner.execute("DELETE FROM migration_jobs WHERE user_id=ANY($1)", &[&accounts.iter().map(|a| a.user).collect::<Vec<_>>()]).await?;
        let both = r#"["migration.completed","migration.failed"]"#;
        let [a, b, c, d, e, f] = &accounts;
        for (path, user, scope, active, types) in [
            ("/org", a.user, "organization", true, both),
            ("/self-a", a.user, "self", true, both),
            ("/self-b", b.user, "self", true, r#"["migration.failed"]"#),
            ("/self-c", c.user, "self", true, both),
            ("/self-d", d.user, "self", true, both),
            ("/self-e", e.user, "self", true, both),
            ("/self-f", f.user, "self", true, both),
            ("/other", a.user, "organization", true, r#"["user.updated"]"#),
            ("/inactive", a.user, "organization", false, both),
        ] {
            hooks::subscribe(&owner, user, hook, path, types, scope, active).await?;
        }
        // Startup recovery fails the orphaned importing and fetching jobs (c and d)
        // and leaves f paused for resume. The cancelled job rejects both transitions.
        // The foreign mailbox on e's job must fall back to e's user audience.
        let mut ids = Vec::new();
        for (account, mailbox, status) in [
            (a, Some(a.mailbox), "fetching"),
            (b, None, "importing"),
            (c, Some(c.mailbox), "importing"),
            (d, None, "fetching"),
            (a, Some(a.mailbox), "cancelled"),
            (e, Some(a.mailbox), "fetching"),
            (f, Some(f.mailbox), "paused"),
        ] {
            let id: i64 = owner.query_one(
                "INSERT INTO migration_jobs(user_id,source_type,status,progress,error_log,target_mailbox_id,started_at) VALUES($1,'imap',$2,'{}','[]',$3,now()) RETURNING id",
                &[&account.user, &status, &mailbox],
            ).await?.get(0);
            ids.push(id);
        }

        let dispatcher = hooks::unguarded(db.worker_dsn())?;
        let orchestrator = Orchestrator::new(Config {
            db: setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4)?,
            store: Arc::new(NoStore),
            root: ROOT.into(),
            dialer: Dialer::system(),
            dispatcher: Some(dispatcher.clone()),
        });
        assert_eq!(orchestrator.orchestrate(ids[0], "complete", None).await?, "completed");
        assert_eq!(orchestrator.orchestrate(ids[1], "fail", None).await?, "failed");
        for phase in ["cancel","complete"] {
            let error = orchestrator.orchestrate(ids[4], phase, None).await.unwrap_err();
            assert!(error.contains("BZ048"), "{error}");
        }
        assert_eq!(orchestrator.orchestrate(ids[5], "complete", None).await?, "completed");
        assert_eq!(orchestrator.recover_stuck().await?, 2);
        assert_eq!(orchestrator.recover_stuck().await?, 0);
        if dispatch {
            let worker = setjoin_worker_adapters::webhook::PublicationWorker::new(dispatcher.clone());
            worker.tick().await;
            worker.tick().await;
        }
        dispatcher.shutdown().await;
        let mut events = Vec::new();
        for (i, (account, status, mailbox, paths)) in [
            (a, "completed", Some(a.mailbox), &["/org", "/self-a"]),
            (b, "failed", None, &["/org", "/self-b"]),
            (c, "failed", Some(c.mailbox), &["/org", "/self-c"]),
            (d, "failed", None, &["/org", "/self-d"]),
            (a, "cancelled", None, &["/org", "/self-a"]),
            (e, "completed", None, &["/org", "/self-e"]),
            (f, "paused", Some(f.mailbox), &["/org", "/self-f"]),
        ].into_iter().enumerate() {
            let job = owner.query_one(
                "SELECT status, error_log::text, source_config_enc IS NULL, completed_at IS NOT NULL
                 FROM migration_jobs WHERE id=$1 AND user_id=$2", &[&ids[i], &account.user],
            ).await?;
            assert_eq!(job.get::<_,&str>(0), status);
            let errors = if i == 2 || i == 3 {
                json!(["startup_recovery: gateway restart during migration"])
            } else {
                json!([])
            };
            assert_eq!(serde_json::from_str::<Value>(job.get(1))?, errors);
            assert!(job.get::<_,bool>(2));
            assert_eq!(job.get::<_,bool>(3),status=="completed");
            if matches!(status, "cancelled" | "paused") {
                continue;
            }
            let kind = if status=="completed" { "migration.completed" } else { "migration.failed" };
            let id = format!("migration-{}-{status}", ids[i]);
            let publication = owner.query_one(
                "SELECT event_type,source,audience,subject_mailbox_id,payload::text,state,attempt_count,
                        completed_at IS NOT NULL,lease_owner IS NULL AND lease_expires_at IS NULL AND last_error IS NULL
                 FROM webhook_publications WHERE event_id=$1 AND subject_user_id=$2",
                &[&id,&account.user],
            ).await?;
            let data = json!({"job_id":ids[i]});
            assert_eq!(publication.get::<_,&str>(0),kind);
            assert_eq!(publication.get::<_,&str>(1),"mailserver/gateway");
            assert_eq!(publication.get::<_,&str>(2), if mailbox.is_some() { "mailbox" } else { "user" });
            assert_eq!(publication.get::<_,Option<i64>>(3), mailbox);
            assert_eq!(serde_json::from_str::<Value>(publication.get(4))?,data);
            assert_eq!(publication.get::<_,&str>(5), if dispatch { "delivered" } else { "pending" });
            assert_eq!(publication.get::<_,i32>(6), i32::from(dispatch));
            assert_eq!(publication.get::<_,bool>(7), dispatch);
            assert!(publication.get::<_,bool>(8));
            if dispatch {
                events.push(Event { id:Some(id), source:"mailserver/gateway", kind, data, paths });
            }
        }
        let count = owner.query_one("SELECT count(*) FROM webhook_publications", &[]).await?;
        assert_eq!(count.get::<_, i64>(0), 5, "cancelled and paused jobs must not publish");
        delivered::check(&owner,&seen,events).await
    }
    .await;
    hooks::clear(&owner).await?;
    owner
        .execute(
            "DELETE FROM webhook_publications WHERE subject_user_id=ANY($1)",
            &[&accounts.iter().map(|a| a.user).collect::<Vec<_>>()],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM migration_jobs WHERE user_id=ANY($1)",
            &[&accounts.iter().map(|a| a.user).collect::<Vec<_>>()],
        )
        .await?;
    for account in &accounts {
        fixture::remove(&owner, account).await?;
    }
    result
}

/// The terminal-event steps never touch the object store (every method refuses).
struct NoStore;
impl setjoin_worker_adapters::blob_store::ObjectStore for NoStore {
    fn remove<'a>(
        &'a self,
        _key: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Err("no object store".into()) })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migration_terminal_events_delivered_from_outbox() -> Result<(), BoxError> {
    run(true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migration_terminal_events_enrolled_in_publication_outbox() -> Result<(), BoxError> {
    run(false).await
}
