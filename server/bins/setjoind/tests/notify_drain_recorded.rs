//! LISTEN before enqueue to prove app_notify stays silent until a drain commits.
#[path = "notify_drain_lifecycle.rs"]
mod lifecycle;

use crate::common::BoxError;
use setjoin_conformance::harness::{Db, Listener};
use setjoin_worker_adapters::notify_drain::NotifyIntentDrain;
use tokio_postgres::Client;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const CHANNELS: [&str; 4] = [
    "gofree-drain-a",
    "gofree-drain-b",
    "gofree-drain-bulk",
    "gofree-drain-locked",
];

struct Case {
    name: &'static str,
    seed: &'static [&'static str],
    /// Row-level lock held across the tick (SKIP LOCKED).
    lock: Option<&'static str>,
}

const CASES: &[Case] = &[
    Case {
        name: "notify-drain-order-and-dedupe",
        seed: &["INSERT INTO notify_intents(channel,payload) VALUES ('gofree-drain-a','p1'),('gofree-drain-a','p1'),('gofree-drain-b','p2'),('gofree-drain-a','p3'),('gofree-drain-a','p1')"],
        lock: None,
    },
    Case {
        name: "notify-drain-batch-loop",
        // 501 rows: the tick drains a full batch of 500, then the remainder.
        seed: &["INSERT INTO notify_intents(channel,payload) SELECT 'gofree-drain-bulk','n'||lpad(g::text,4,'0') FROM generate_series(1,501) g"],
        lock: None,
    },
    Case {
        name: "notify-drain-skip-locked",
        seed: &["INSERT INTO notify_intents(channel,payload) VALUES ('gofree-drain-locked','locked'),('gofree-drain-locked','free')"],
        lock: Some("SELECT id FROM notify_intents WHERE payload='locked' FOR UPDATE"),
    },
    Case {
        name: "notify-drain-idle",
        seed: &[],
        lock: None,
    },
    Case {
        name: "notify-drain-decoupled-reducer",
        // app_notify is unconditionally decoupled: a reducer's app_notify writes
        // an intent instead of notifying; only the drain makes the event visible.
        seed: &[
            "SELECT app_notify('gofree-drain-a','from-reducer')",
        ],
        lock: None,
    },
];

#[tokio::test]
async fn notify_drain_seed_plus_one_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("notify-drain-tick") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let dsn = db
        .worker
        .as_deref()
        .ok_or("DB_WORKER_DSN required for notify drain")?;
    let worker = NotifyIntentDrain::new(setjoin_pg::WorkerPool::from_dsn(dsn, 4)?);
    for case in CASES {
        let result = run_case(&db, &owner, &worker, case).await;
        owner.batch_execute("DELETE FROM notify_intents").await?;
        result.map_err(|error| format!("{}: {error}", case.name))?;
    }
    Ok(())
}

type Intent = (i64, String, String);

async fn queue(owner: &Client) -> Result<Vec<Intent>, BoxError> {
    Ok(owner
        .query(
            "SELECT id,channel,payload FROM notify_intents ORDER BY id",
            &[],
        )
        .await?
        .into_iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect())
}

async fn notifications(
    owner: &Client,
    listeners: &mut [Listener],
    intents: &[Intent],
) -> Result<(), BoxError> {
    for (channel, listener) in CHANNELS.iter().zip(listeners) {
        let mut expected = Vec::new();
        // NOTIFY coalesces repeated channel/payload pairs inside a transaction.
        for batch in intents.chunks(500) {
            let mut seen = std::collections::HashSet::new();
            for (_, name, payload) in batch {
                if name == channel && seen.insert(payload) {
                    expected.push(payload.clone());
                }
            }
        }
        assert_eq!(
            listener.drain_raw(owner).await?,
            expected,
            "{channel} payload order"
        );
    }
    Ok(())
}

async fn run_case(
    db: &Db,
    owner: &Client,
    worker: &NotifyIntentDrain,
    case: &Case,
) -> Result<(), BoxError> {
    owner.batch_execute("DELETE FROM notify_intents").await?;
    let mut listeners = Vec::new();
    for channel in CHANNELS {
        listeners.push(db.listen(channel).await?);
    }
    for sql in case.seed {
        owner.batch_execute(sql).await?;
    }
    let rows = queue(owner).await?;
    let count = match case.name {
        "notify-drain-order-and-dedupe" => 5,
        "notify-drain-batch-loop" => 501,
        "notify-drain-skip-locked" => 2,
        "notify-drain-idle" => 0,
        "notify-drain-decoupled-reducer" => {
            assert_eq!(rows[0].1, CHANNELS[0]);
            assert_eq!(rows[0].2, "from-reducer");
            1
        }
        _ => panic!("unknown queue fixture"),
    };
    assert_eq!(rows.len(), count);
    notifications(owner, &mut listeners, &[]).await?;
    let holder = db.connect().await?;
    let (blocked, ready) = rows.split_at(usize::from(case.lock.is_some()));
    if let Some(sql) = case.lock {
        holder.batch_execute("BEGIN").await?;
        assert_eq!(
            holder.query_one(sql, &[]).await?.get::<_, i64>(0),
            blocked[0].0
        );
    }
    worker.tick().await;
    assert_eq!(queue(owner).await?, blocked);
    notifications(owner, &mut listeners, ready).await?;
    if case.lock.is_some() {
        holder.batch_execute("ROLLBACK").await?;
    }
    worker.tick().await;
    assert!(queue(owner).await?.is_empty());
    notifications(owner, &mut listeners, blocked).await
}
