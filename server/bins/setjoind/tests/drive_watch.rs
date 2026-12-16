//! One committed Drive notification fans out to current authorized watchers.
//! A second, distinct node acts as an ordering barrier on every recipient channel.
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::{fixture as accounts, harness::Db};
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn drive_watch_change() -> Result<(), BoxError> {
    run("change").await
}
#[tokio::test]
async fn drive_watch_lock() -> Result<(), BoxError> {
    run("lock").await
}
#[tokio::test]
async fn drive_watch_dedupe() -> Result<(), BoxError> {
    run("dedupe").await
}
#[tokio::test]
async fn drive_watch_malformed() -> Result<(), BoxError> {
    run("malformed").await
}

async fn run(case: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("drive-watch") else {
        return Ok(());
    };
    let c = db.connect().await?;
    let owner = accounts::account(&c, "dwatch-owner").await?;
    let peer = accounts::account(&c, "dwatch-peer").await?;
    let outsider = accounts::account(&c, "dwatch-outsider").await?;
    for a in [&peer, &outsider] {
        c.execute(
            "UPDATE users SET domain_id=$2 WHERE id=$1",
            &[&a.user, &owner.domain],
        )
        .await?;
        c.execute(
            "UPDATE mailboxes SET domain_id=$2 WHERE id=$1",
            &[&a.mailbox, &owner.domain],
        )
        .await?;
    }
    let toggles = c
        .query(
            "SELECT key,enabled FROM feature_toggles WHERE key='feature.drive'",
            &[],
        )
        .await?;
    c.execute(
        "UPDATE feature_toggles SET enabled=true WHERE key='feature.drive'",
        &[],
    )
    .await?;
    let space: i64 = c
        .query_one(
            "SELECT drive_space_create($1,'Watch','regular')",
            &[&owner.user],
        )
        .await?
        .get(0);
    let root: i64 = c
        .query_one(
            "SELECT drive_node_create($1,$2,NULL,'folder','Root')",
            &[&owner.user, &space],
        )
        .await?
        .get(0);
    c.query_one(
        "SELECT drive_member_grant($1,$2,$3,'editor')",
        &[&owner.user, &space, &peer.user],
    )
    .await?;
    c.query_one(
        "SELECT drive_watch_set($1,$2,ARRAY['create','lock'])",
        &[&owner.user, &root],
    )
    .await?;
    c.query_one("SELECT drive_watch_set($1,$2,NULL)", &[&peer.user, &root])
        .await?;
    // A watch row that outlived its membership: it must receive nothing.
    c.execute(
        "INSERT INTO drive_watches(node_id,user_id,ops) VALUES($1,$2,NULL)",
        &[&root, &outsider.user],
    )
    .await?;
    let barrier: i64 = c
        .query_one(
            "SELECT drive_node_create($1,$2,$3,'file','barrier.txt')",
            &[&owner.user, &space, &root],
        )
        .await?
        .get(0);
    let result = exercise(
        &db,
        &c,
        case,
        [owner.user, peer.user, outsider.user],
        space,
        root,
        barrier,
    )
    .await;
    c.execute("DELETE FROM drive_nodes WHERE space_id=$1", &[&space])
        .await?;
    c.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM drive_audit_log WHERE space_id={space}; COMMIT;")).await?;
    c.execute(
        "DELETE FROM drive_spaces WHERE owner_user_id=$1",
        &[&owner.user],
    )
    .await?;
    for t in toggles {
        c.execute(
            "UPDATE feature_toggles SET enabled=$2 WHERE key=$1",
            &[&t.get::<_, String>(0), &t.get::<_, bool>(1)],
        )
        .await?;
    }
    for a in [&peer, &outsider, &owner] {
        accounts::remove(&c, a).await?;
    }
    result
}

async fn exercise(
    db: &Db,
    c: &tokio_postgres::Client,
    case: &str,
    watchers: [i64; 3],
    space: i64,
    root: i64,
    barrier: i64,
) -> Result<(), BoxError> {
    let separator = if db.direct.contains('?') { "&" } else { "?" };
    let direct = format!(
        "{}{separator}application_name=drive-watch-listener",
        db.direct
    );
    let worker = setjoin_drive::watch::DriveWatch::new(db.worker_dsn().to_owned());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(worker.run_until(direct, async move {
        let _ = stopped.await;
    }));
    let mut listeners = vec![];
    for user in watchers {
        listeners.push(db.listen(&format!("drive-watch:{user}")).await?);
    }
    tokio::time::timeout(std::time::Duration::from_secs(5),async{
            loop{
                let ready=c.query_one("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND application_name='drive-watch-listener' AND query LIKE 'LISTEN%' AND state='idle')",&[]).await?;
                if ready.get::<_,bool>(0){return Ok::<_,BoxError>(());}
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await??;
    let lock = json!({"spaceId":space,"kind":"lock","nodeId":root}).to_string();
    let mut expected = Vec::new();
    match case {
        "change" => {
            let mut drive = db.listen("drive").await?;
            let created: i64 = c
                .query_one(
                    "SELECT drive_node_create($1,$2,$3,'file','new.txt')",
                    &[&watchers[0], &space, &root],
                )
                .await?
                .get(0);
            let sequence:i64=c.query_one("SELECT seq FROM drive_changes WHERE space_id=$1 AND node_id=$2 AND op='create'",&[&space,&created]).await?.get(0);
            // Deliver the committed intent to the standalone worker.
            let inputs = drive.drain(c).await?;
            assert_eq!(inputs.len(), 1);
            assert_eq!(
                serde_json::from_str::<Value>(&inputs[0])?,
                json!({"spaceId":space,"seq":sequence})
            );
            expected.push(json!({"spaceId":space,"nodeId":created,"op":"create"}));
        }
        "lock" | "dedupe" => {
            c.execute("SELECT pg_notify('drive',$1)", &[&lock]).await?;
            if case == "dedupe" {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                c.execute("SELECT pg_notify('drive',$1)", &[&lock]).await?;
            }
            expected.push(json!({"spaceId":space,"nodeId":root,"op":"lock"}));
        }
        "malformed" => {
            for bad in [
                "not json".into(),
                lock.replace("spaceId", "SpaceId"),
                lock.replace("kind", "Kind"),
                lock.replace("nodeId", "nodeid"),
                lock.replace("\"kind\":", "\"kind\":\"lock\",\"kind\":"),
                format!("{lock} []"),
                json!({"spaceId":space,"nodeId":root,"kind":"lock","seq":null}).to_string(),
                json!({"spaceId":space,"nodeId":root,"kind":"lock","extra":false}).to_string(),
                json!({"spaceId":space,"nodeId":root.to_string(),"kind":"lock"}).to_string(),
            ] {
                c.execute("SELECT pg_notify('drive',$1)", &[&bad]).await?;
            }
        }
        _ => unreachable!(),
    }
    let marker = json!({"spaceId":space,"nodeId":barrier,"op":"lock"});
    let payload = json!({"spaceId":space,"nodeId":barrier,"kind":"lock"}).to_string();
    c.execute("SELECT pg_notify('drive',$1)", &[&payload])
        .await?;
    expected.push(marker.clone());
    let mut received = [vec![], vec![], vec![]];
    let completed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            for (listener, messages) in listeners.iter_mut().zip(&mut received) {
                for text in listener.drain_raw(c).await? {
                    messages.push(serde_json::from_str::<Value>(&text)?);
                }
            }
            if received[..2]
                .iter()
                .all(|messages| messages.contains(&marker))
            {
                return Ok::<_, BoxError>(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;
    let _ = stop.send(());
    tokio::time::timeout(std::time::Duration::from_secs(3), handle).await??;
    completed??;
    for (listener, messages) in listeners.iter_mut().zip(&mut received) {
        for text in listener.drain_raw(c).await? {
            messages.push(serde_json::from_str::<Value>(&text)?);
        }
    }
    assert_eq!(received[0], expected, "owner");
    assert_eq!(received[1], expected, "peer");
    assert!(
        received[2].is_empty(),
        "former member received a notification"
    );
    Ok::<_, BoxError>(())
}
