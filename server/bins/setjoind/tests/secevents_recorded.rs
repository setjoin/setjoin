//! Exercise one drain pass through the worker credential against the real
//! outbox. The receiving sink can block, refuse, or simulate a newer claimant.
use crate::common::BoxError;
use setjoin_conformance::harness::Db;
use setjoin_pg::WorkerPool;
use setjoin_worker_adapters::secevents::{Event, SecurityEventDelivery, Sink, SinkFuture};
use std::collections::BTreeMap;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio_postgres::Client;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Default)]
struct Case {
    name: &'static str,
    /// A missing sink leaves every row untouched.
    sink: bool,
    deadline_ms: u64,
    batch: usize,
    seed: Vec<String>,
    /// Row lock held by a second session across the drain (SKIP LOCKED).
    lock: Option<&'static str>,
}

/// One outbox row. `next` is seconds from now; `delivered_days` ages a done row.
fn row(
    label: &str,
    ty: &str,
    status: &str,
    attempts: i32,
    next: i64,
    delivered_days: Option<i64>,
    generation: i32,
) -> String {
    let delivered = delivered_days.map_or("NULL".to_string(), |d| {
        format!("now() - interval '{d} days'")
    });
    format!(
        "INSERT INTO security_event_outbox(event_type,payload,status,attempts,next_attempt_at,delivered_at,claim_generation) \
         VALUES ('{ty}','{{\"label\":\"{label}\"}}','{status}',{attempts},now() + interval '{next} seconds',{delivered},{generation})"
    )
}

fn pending(label: &str, ty: &str, attempts: i32, next: i64) -> String {
    row(label, ty, "pending", attempts, next, None, 0)
}

fn cases() -> Vec<Case> {
    // Five extra due events exercise the single-pass batch limit.
    let batch = vec![
        "INSERT INTO security_event_outbox(event_type,payload,next_attempt_at) \
         SELECT 'sec.ok', json_build_object('label','n'||lpad(g::text,3,'0'))::jsonb, now() - interval '1 hour' \
         FROM generate_series(1,25) g"
            .to_string(),
    ];
    vec![
        Case {
            name: "secevents-nil-sink",
            sink: false,
            seed: vec![
                pending("due", "sec.ok", 0, -60),
                pending("exhausted", "sec.ok", 5, -60),
                row("old-done", "sec.ok", "done", 0, -60, Some(200), 0),
                row("failed", "sec.ok", "failed", 5, -60, None, 0),
            ],
            ..Default::default()
        },
        Case {
            name: "secevents-deliver-order-and-sweep",
            sink: true,
            seed: vec![
                pending("a-later", "sec.ok", 0, -60),
                pending("b-earlier", "sec.ok", 0, -600),
                pending("c-not-due", "sec.ok", 0, 3600),
                pending("d-exhausted", "sec.ok", 5, -60),
                pending("e-exhausted-leased", "sec.ok", 5, 3600),
                row("f-failed", "sec.ok", "failed", 5, -60, None, 0),
                row("g-reclaim", "sec.ok", "pending", 2, -60, None, 7),
            ],
            ..Default::default()
        },
        Case {
            name: "secevents-failure-backoff-and-cap",
            sink: true,
            seed: vec![
                pending("first-fail", "sec.fail", 0, -60),
                pending("third-fail", "sec.fail", 2, -60),
                pending("fourth-fail", "sec.fail", 3, -60),
                pending("cap-fail", "sec.fail", 4, -60),
                pending("long-error", "sec.long", 0, -60),
                pending("ok-beside", "sec.ok", 0, -60),
            ],
            ..Default::default()
        },
        Case {
            name: "secevents-skip-locked",
            sink: true,
            seed: vec![
                pending("locked", "sec.ok", 0, -600),
                pending("free", "sec.ok", 0, -60),
            ],
            lock: Some("SELECT id FROM security_event_outbox WHERE payload->>'label'='locked' FOR UPDATE"),
            ..Default::default()
        },
        Case {
            name: "secevents-batch-bound",
            sink: true,
            batch: 20,
            seed: batch,
            ..Default::default()
        },
        Case {
            name: "secevents-delivery-deadline",
            sink: true,
            deadline_ms: 100,
            seed: vec![
                pending("blocks", "sec.block", 0, -60),
                pending("after", "sec.ok", 0, -30),
            ],
            ..Default::default()
        },
        Case {
            name: "secevents-stale-settlement",
            sink: true,
            seed: vec![
                pending("stolen-ok", "sec.steal", 0, -60),
                pending("stolen-late", "sec.steal", 4, -30),
            ],
            ..Default::default()
        },
        Case {
            name: "secevents-retention-default",
            sink: true,
            seed: vec![
                row("done-100d", "sec.ok", "done", 1, 0, Some(100), 0),
                row("done-10d", "sec.ok", "done", 1, 0, Some(10), 0),
                row("failed-200d", "sec.ok", "failed", 5, 0, None, 0),
                pending("pending-future", "sec.ok", 0, 3600),
            ],
            ..Default::default()
        },
        Case {
            name: "secevents-retention-configured",
            sink: true,
            seed: vec![
                "INSERT INTO system_config(key,value) VALUES ('security_event_outbox_retain_days','5') ON CONFLICT(key) DO UPDATE SET value='5'".into(),
                row("done-10d", "sec.ok", "done", 1, 0, Some(10), 0),
                row("done-2d", "sec.ok", "done", 1, 0, Some(2), 0),
            ],
            ..Default::default()
        },
        Case {
            name: "secevents-retention-bad-config",
            sink: true,
            seed: vec![
                "INSERT INTO system_config(key,value) VALUES ('security_event_outbox_retain_days','\"abc\"') ON CONFLICT(key) DO UPDATE SET value='\"abc\"'".into(),
                row("done-100d", "sec.ok", "done", 1, 0, Some(100), 0),
                pending("due", "sec.ok", 0, -60),
            ],
            ..Default::default()
        },
    ]
}

/// Record deliveries before returning the configured response.
struct TestSink {
    log: Mutex<Vec<Event>>,
    dsn: String,
}

impl Sink for TestSink {
    fn deliver(&self, event: Event) -> SinkFuture<'_> {
        self.log.lock().unwrap().push(event.clone());
        let dsn = self.dsn.clone();
        Box::pin(async move {
            if event.event_type.starts_with("sec.fail") {
                Err(format!("sink refused {}", event.event_type))
            } else if event.event_type.starts_with("sec.long") {
                Err("x".repeat(3000))
            } else if event.event_type.starts_with("sec.steal") {
                let client = tokio_connect(&dsn).await.map_err(|e| e.to_string())?;
                client
                    .execute(
                        "UPDATE security_event_outbox SET claim_generation = claim_generation + 1 WHERE id = $1",
                        &[&event.id],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(())
            } else if event.event_type.starts_with("sec.block") {
                std::future::pending().await
            } else {
                Ok(())
            }
        })
    }
}

#[tokio::test]
async fn secevents_seed_plus_one_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("secevents-tick") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let cases = cases();
    assert_eq!(cases.len(), 10);
    for case in cases {
        let result = run_case(&db, &owner, &case).await;
        owner.batch_execute(
            "DELETE FROM security_event_outbox; DELETE FROM system_config WHERE key='security_event_outbox_retain_days'",
        ).await?;
        result.map_err(|e| format!("{}: {e}", case.name))?;
    }
    Ok(())
}

async fn run_case(db: &Db, owner: &Client, case: &Case) -> Result<(), BoxError> {
    owner
        .batch_execute(
            "DELETE FROM security_event_outbox; DELETE FROM system_config WHERE key='security_event_outbox_retain_days'",
        )
        .await?;
    for sql in &case.seed {
        owner.batch_execute(sql).await?;
    }
    let before = observe_rows(owner).await?;
    let holder = db.connect().await?;
    if let Some(sql) = case.lock {
        holder.batch_execute("BEGIN").await?;
        holder.batch_execute(sql).await?;
    }
    let start = clock(owner).await?;
    let sink = Arc::new(TestSink {
        log: Mutex::default(),
        dsn: db.dsn.clone(),
    });
    let mut worker = SecurityEventDelivery::new(
        WorkerPool::from_dsn(db.worker_dsn(), 2)?,
        case.sink.then(|| sink.clone() as Arc<dyn Sink>),
    );
    if case.deadline_ms > 0 {
        worker = worker.with_deliver_deadline(Duration::from_millis(case.deadline_ms));
    }
    if case.batch > 0 {
        worker = worker.with_drain_batch(case.batch);
    }
    worker.drain_once().await;
    let finish = clock(owner).await?;
    if case.lock.is_some() {
        holder.batch_execute("ROLLBACK").await?;
    }
    let after = observe_rows(owner).await?;
    let log = sink.log.lock().unwrap();
    let order = match case.name {
        "secevents-nil-sink" | "secevents-retention-default" | "secevents-retention-configured" => {
            vec![]
        }
        "secevents-deliver-order-and-sweep" => vec!["b-earlier", "a-later", "g-reclaim"],
        "secevents-failure-backoff-and-cap" => vec![
            "first-fail",
            "third-fail",
            "fourth-fail",
            "cap-fail",
            "long-error",
            "ok-beside",
        ],
        "secevents-skip-locked" => vec!["free"],
        "secevents-delivery-deadline" => vec!["blocks", "after"],
        "secevents-stale-settlement" => vec!["stolen-ok", "stolen-late"],
        "secevents-retention-bad-config" => vec!["due"],
        "secevents-batch-bound" => {
            assert_eq!(before.len(), 25);
            before.values().take(20).map(|r| r.label.as_str()).collect()
        }
        _ => unreachable!(),
    };
    assert_eq!(log.len(), order.len(), "{}: deliveries", case.name);
    for (event, label) in log.iter().zip(&order) {
        let previous = &before[&event.id];
        assert_eq!(previous.label, *label);
        assert_eq!(event.event_type, previous.event.event_type);
        assert_eq!(event.payload, previous.event.payload);
        assert_eq!(event.attempts, previous.event.attempts + 1);
    }
    let prune = match case.name {
        "secevents-retention-default" => Some("done-100d"),
        "secevents-retention-configured" => Some("done-10d"),
        _ => None,
    };
    assert_eq!(after.len(), before.len() - usize::from(prune.is_some()));
    for (id, row) in &before {
        let label = row.label.as_str();
        if Some(label) == prune {
            assert!(!after.contains_key(id));
            continue;
        }
        let next = &after[id];
        let exhausted = label == "d-exhausted";
        if !order.contains(&label) && !exhausted {
            assert_eq!(next, row, "{}: unexpected change to {label}", case.name);
            continue;
        }
        assert_eq!(next.event.payload, row.event.payload);
        assert_eq!(next.event.event_type, row.event.event_type);
        let attempts = row.event.attempts + i32::from(!exhausted);
        assert_eq!(next.event.attempts, attempts);
        let error = match row.event.event_type.as_str() {
            "sec.fail" => Some("sink refused sec.fail".to_owned()),
            "sec.long" => Some("x".repeat(2048)),
            "sec.block" => Some(format!(
                "delivery deadline exceeded ({}ms): context deadline exceeded",
                case.deadline_ms
            )),
            _ if exhausted => {
                Some("delivery attempts exhausted without settlement (5 attempts)".to_owned())
            }
            _ => None,
        };
        assert_eq!(next.error, error, "{label}");
        let (status, generation, delay) = if row.event.event_type == "sec.steal" {
            // A subsequent claimant owns the lease even at the attempt cap.
            ("pending", row.generation + 2, 120)
        } else if error.is_none() {
            ("done", 0, 0)
        } else if attempts >= 5 {
            ("failed", 0, 0)
        } else {
            ("pending", row.generation + 1, 60_i64 << attempts)
        };
        assert_eq!(next.status, status, "{label}");
        assert_eq!(next.generation, generation, "{label}");
        assert_eq!(next.delivered.is_some(), status == "done");
        if let Some(when) = next.delivered {
            assert!((start..=finish).contains(&when));
        }
        let scheduled = next.next_attempt - delay * 1_000_000;
        assert!(
            (start..=finish).contains(&scheduled),
            "{label}: expected delay {delay}s"
        );
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct Outbox {
    event: Event,
    label: String,
    status: String,
    generation: i32,
    error: Option<String>,
    delivered: Option<i64>,
    next_attempt: i64,
}

async fn clock(owner: &Client) -> Result<i64, BoxError> {
    Ok(owner
        .query_one(
            "SELECT (extract(epoch FROM clock_timestamp())*1000000)::bigint",
            &[],
        )
        .await?
        .get(0))
}

async fn observe_rows(owner: &Client) -> Result<BTreeMap<i64, Outbox>, BoxError> {
    let rows=owner.query(
        "SELECT id,event_type,payload::text,attempts,payload->>'label',status,claim_generation,last_error,
                (extract(epoch FROM delivered_at)*1000000)::bigint,
                (extract(epoch FROM next_attempt_at)*1000000)::bigint FROM security_event_outbox", &[],
    ).await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let event = Event {
                id: r.get(0),
                event_type: r.get(1),
                payload: r.get(2),
                attempts: r.get(3),
            };
            (
                event.id,
                Outbox {
                    event,
                    label: r.get(4),
                    status: r.get(5),
                    generation: r.get(6),
                    error: r.get(7),
                    delivered: r.get(8),
                    next_attempt: r.get(9),
                },
            )
        })
        .collect())
}

async fn tokio_connect(dsn: &str) -> Result<Client, tokio_postgres::Error> {
    let (client, connection) = tokio_postgres::connect(dsn, tokio_postgres::NoTls).await?;
    tokio::spawn(connection);
    Ok(client)
}
