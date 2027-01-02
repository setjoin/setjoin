//! End-to-end Meet reconciliation on an isolated database and local peers.
use crate::common;
use common::BoxError;
use futures_util::FutureExt;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::meet_livekit::LiveKit;
use setjoin_worker_adapters::{blob_store::S3Store, meet_worker::MeetReconcile};
use std::sync::Arc;

#[path = "meet_worker/events.rs"]
mod events;
#[path = "common/meet_fixture.rs"]
mod meet_fixture;
#[path = "meet_worker/peers.rs"]
mod peers;
#[path = "meet_worker/races.rs"]
mod races;
#[path = "meet_worker/rows.rs"]
mod rows;
#[path = "meet_worker/seed.rs"]
mod seed;
#[path = "meet_worker/storage.rs"]
mod storage;

use crate::meet_peripherals::{KEY, SECRET};
use peers::{asr, s3, twirp, Peers, ASR_TOKEN, BUCKET};
use seed::{meeting, seed};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

macro_rules! cases {
    ($($name:ident = $case:literal;)*) => {$(
        #[tokio::test]
        async fn $name() -> Result<(), BoxError> {
            run($case).await
        }
    )*};
}

cases! {
    admission_and_lease_races = "activity-races";
    delayed_live_after_sfu_snapshot = "delayed-live";
    lobby_expiry = "lobby-expiry";
    unconfigured_leaves_ended_room = "unconfigured";
    ended_room_delete = "ended-room-delete";
    breakout_room_gc = "breakout-room-gc";
    lost_webhook_gc = "lost-webhook-gc";
    lost_webhook_quiet = "lost-webhook-quiet";
    breakout_presence_heal = "breakout-presence-heal";
    breakout_absent_first_tick = "breakout-absent-first-tick";
    captions_crashed = "captions-crashed";
    captions_orphan = "captions-orphan";
    captions_grace = "captions-grace";
    recording_ended_residue = "recording-ended-residue";
    recording_stale_requested = "recording-stale-requested";
    recording_stop_retry = "recording-stop-retry";
    recording_vanished_failed = "recording-vanished-failed";
    recording_vanished_complete = "recording-vanished-complete";
    egress_belt = "egress-belt";
    egress_young = "egress-young";
    local_lease_expire = "local-lease-expire";
    feature_off = "feature-off";
    list_rooms_fails = "list-rooms-fails";
    semantic_sweep = "semantic-sweep";
    semantic_export = "semantic-export";
    drive_history = "drive-history";
    ingest_recording = "ingest-recording";
    ingest_success = "ingest-success";
    ingest_exhausted = "ingest-exhausted";
    reap_staging = "reap-staging";
}

async fn run(case: &'static str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("meet5-worker") else {
        return Ok(());
    };
    let mut c = db.connect().await?;
    let a = fixture::account(&c, "meet5w-owner").await?;
    let b = fixture::account(&c, "meet5w-member").await?;
    let saved: Option<bool> = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.meet'",
            &[],
        )
        .await?
        .map(|r| r.get(0));
    let result = std::panic::AssertUnwindSafe(run_tick(case, &db, &c, &a, &b))
        .catch_unwind()
        .await;
    match saved {
        Some(v) => {
            c.execute(
                "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.meet'",
                &[&v],
            )
            .await?;
        }
        None => {
            c.execute("DELETE FROM feature_toggles WHERE key='feature.meet'", &[])
                .await?;
        }
    }
    purge(&mut c, &[a.user, b.user]).await?;
    let cleaned = meet_fixture::cleanup(&c, &[&a, &b]).await;
    match result {
        Ok(r) => r.and(cleaned),
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

async fn run_tick(
    case: &str,
    db: &Db,
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    b: &fixture::Account,
) -> Result<(), BoxError> {
    let peers: Peers = Arc::default();
    c.execute(
            "INSERT INTO feature_toggles(key,enabled) VALUES('feature.meet',$1) ON CONFLICT (key) DO UPDATE SET enabled=EXCLUDED.enabled",
            &[&(case != "feature-off")],
        )
        .await?;
    if case == "activity-races" {
        return races::activity(db, c, a.user, b.user).await;
    }
    if case == "delayed-live" {
        return races::delayed_live(db, c, a.user).await;
    }
    let sfu = twirp(peers.clone()).await;
    let asr_addr = asr(peers.clone()).await;
    let s3_addr = s3(peers.clone()).await;
    let id = seed(case, c, a, b, &peers).await?;
    let mut listeners = Vec::new();
    for channel in [format!("meet:{}", a.user), format!("meet:{}", b.user)] {
        listeners.push((channel.clone(), db.listen(&channel).await?));
    }
    let before = rows::state(c, id).await?;
    assert_eq!(before.meeting["owner_user_id"], a.user);
    let original = peers.lock().unwrap().objects.clone();
    let livekit = if case == "unconfigured" {
        LiveKit::unconfigured()
    } else {
        LiveKit::new(KEY, SECRET, &format!("ws://{sfu}"), true, true)
            .with_asr(&format!("http://{asr_addr}"), ASR_TOKEN)
    };
    let worker = MeetReconcile::new(
        setjoin_pg::WorkerPool::from_dsn(db.worker.as_deref().ok_or("DB_WORKER_DSN required")?, 2)?
            .with_audit_keys("22".repeat(32), String::new()),
        livekit,
        Some(S3Store::new(
            &format!("http://{s3_addr}"),
            BUCKET,
            "test-access",
            "test-secret",
        )?),
    );
    let start = rows::clock(c).await?;
    worker.tick().await;
    let tick = rows::Tick {
        start,
        end: rows::clock(c).await?,
    };
    let after = rows::state(c, id).await?;
    let events = meet_fixture::events(&mut listeners, c).await?;
    events::notifications(case, &before, events);
    {
        let st = peers.lock().unwrap();
        events::services(case, &before, b.user, &st);
        storage::storage(case, &original, &st);
    }
    tick.history(c, case, &before).await?;
    storage::drive(c, case, &original, &after).await?;
    before.transitions(case, &after, &tick);
    Ok(())
}

#[tokio::test]
async fn reconcile_captions_tolerates_null_captions_since() -> Result<(), BoxError> {
    let _guard = SERIAL.lock().await;
    let Some(db) = Db::for_case("meet-worker-null-captions-since") else {
        return Ok(());
    };
    let mut c = db.connect().await?;
    let a = fixture::account(&c, "meet4-null-cc").await?;
    let saved: Option<bool> = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.meet'",
            &[],
        )
        .await?
        .map(|r| r.get(0));
    c.execute(
        "INSERT INTO feature_toggles (key, enabled) VALUES ('feature.meet', true) \
         ON CONFLICT (key) DO UPDATE SET enabled = true",
        &[],
    )
    .await?;
    let result = async {
        let peers: Peers = Arc::default();
        let sfu = twirp(peers.clone()).await;
        let asr_addr = asr(peers.clone()).await;
        let s3_addr = s3(peers.clone()).await;
        let long = 3600;
        let (m_null, room_null) = meeting(&c, a.user, "live", long, None).await?;
        let (m_stale, room_stale) = meeting(&c, a.user, "live", long, None).await?;
        c.execute(
            "UPDATE meetings SET settings = '{\"captionsOn\": true}'::jsonb WHERE id=$1",
            &[&m_null],
        )
        .await?;
        c.execute(
            "UPDATE meetings SET settings = jsonb_build_object('captionsOn', true, 'captionsSince', (now() - interval '10 minutes')::text) WHERE id=$1",
            &[&m_stale],
        )
        .await?;
        {
            let mut st = peers.lock().unwrap();
            st.rooms = vec![room_null, room_stale];
        }
        let livekit = LiveKit::new(KEY, SECRET, &format!("ws://{sfu}"), true, true)
            .with_asr(&format!("http://{asr_addr}"), ASR_TOKEN);
        let worker = MeetReconcile::new(
            setjoin_pg::WorkerPool::from_dsn(db.worker.as_deref().ok_or("DB_WORKER_DSN required")?,2)?
                .with_audit_keys("22".repeat(32), String::new()),
            livekit,
            Some(S3Store::new(&format!("http://{s3_addr}"), BUCKET, "test-access", "test-secret")?),
        );
        worker.tick().await;
        for (label, id) in [("null-since", m_null), ("stale-since", m_stale)] {
            let on: bool = c
                .query_one(
                    "SELECT COALESCE((settings->>'captionsOn')::boolean, false) FROM meetings WHERE id=$1",
                    &[&id],
                )
                .await?
                .get(0);
            if on {
                return Err(format!("{label} meeting still has captionsOn=true after tick").into());
            }
        }
        Ok::<_, BoxError>(())
    }
    .await;
    match saved {
        Some(v) => {
            c.execute(
                "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.meet'",
                &[&v],
            )
            .await?;
        }
        None => {
            c.execute("DELETE FROM feature_toggles WHERE key='feature.meet'", &[])
                .await?;
        }
    }
    purge(&mut c, &[a.user]).await?;
    let cleaned = meet_fixture::cleanup(&c, &[&a]).await;
    result.and(cleaned)
}

/// Remove only the fixtures owned by the test principals, including the
/// append-only receipts written by semantic recording workers.
async fn purge(c: &mut tokio_postgres::Client, users: &[i64]) -> Result<(), BoxError> {
    let tx = c.transaction().await?;
    tx.batch_execute("SET LOCAL session_replication_role=replica")
        .await?;
    let ids: Vec<i64> = tx
        .query(
            "SELECT id FROM meetings WHERE owner_user_id=ANY($1)",
            &[&users.to_vec()],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    for statement in [
        "DELETE FROM meeting_semantic_children WHERE recording_id IN (SELECT id FROM meeting_semantic_recordings WHERE meeting_id=ANY($1))",
        "DELETE FROM meeting_semantic_exports WHERE recording_id IN (SELECT id FROM meeting_semantic_recordings WHERE meeting_id=ANY($1))",
        "DELETE FROM drive_meet_history_events WHERE meeting_id=ANY($1)",
        "DELETE FROM meeting_local_capture_leases WHERE meeting_id=ANY($1)",
        "DELETE FROM meeting_semantic_recordings WHERE meeting_id=ANY($1)",
        "DELETE FROM meeting_recordings WHERE meeting_id=ANY($1)",
        "DELETE FROM meeting_join_requests WHERE meeting_id=ANY($1)",
        "DELETE FROM meeting_breakouts WHERE meeting_id=ANY($1)",
        "DELETE FROM meeting_participants WHERE meeting_id=ANY($1)",
        "DELETE FROM meetings WHERE id=ANY($1)",
    ] {
        tx.execute(statement,&[&ids]).await?;
    }
    tx.commit().await?;
    Ok(())
}
