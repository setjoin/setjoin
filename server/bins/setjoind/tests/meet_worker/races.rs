//! Two independent command connections. Only release the winner when the
//! other backend is waiting on its advisory lock, as observed by the owner.
use super::{common, meeting, BoxError, Db, LiveKit, MeetReconcile, KEY, SECRET};
use http_body_util::BodyExt as _;
use std::{sync::Arc, time::Duration};
use tokio::{sync::Notify, time::timeout};
use tokio_postgres::{types::ToSql, Client, NoTls};

const FINISH: &str = "SELECT finish_meeting_if_stale($1,$2::text::uuid,600)";

async fn begin(c: &Client, user: Option<i64>) -> Result<(), BoxError> {
    c.batch_execute("BEGIN; SET LOCAL statement_timeout='15s'")
        .await?;
    let role: String = c
        .query_one("SELECT current_user::text", &[])
        .await?
        .try_get(0)?;
    if let Some(user) = user {
        assert_eq!(role, "setjoin_app");
        c.query_one(
            "SELECT set_config('app.current_user_id',$1::bigint::text,true)",
            &[&user],
        )
        .await?;
    } else {
        assert_eq!(role, "setjoin_worker");
    }
    Ok(())
}

async fn contend(
    observer: &Client,
    holder: &Client,
    contender: &Client,
    sql: &str,
    args: &[&(dyn ToSql + Sync)],
    release: &str,
    expected: Result<bool, &str>,
) -> Result<(), BoxError> {
    let first: i32 = holder
        .query_one("SELECT pg_backend_pid()", &[])
        .await?
        .try_get(0)?;
    let second: i32 = contender
        .query_one("SELECT pg_backend_pid()", &[])
        .await?
        .try_get(0)?;
    assert_ne!(first, second);
    let waiting = async {
        loop {
            let blocked: bool = observer.query_one(
                "SELECT EXISTS (SELECT FROM pg_locks WHERE locktype='advisory' AND NOT granted \
                 AND pid=$1 AND $2=ANY(pg_blocking_pids(pid)))",
                &[&second, &first],
            ).await?.try_get(0)?;
            if blocked {
                return Ok::<_, BoxError>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let query = contender.query_one(sql, args);
    tokio::pin!(query);
    tokio::select! {
        early = &mut query => return Err(format!("Meet transition escaped activity lock: {sql}: {early:?}").into()),
        result = timeout(Duration::from_secs(8), waiting) => result??,
    }
    holder.batch_execute(release).await?;
    match expected {
        Ok(changed) => {
            assert_eq!(query.await?.try_get::<_, bool>(0)?, changed);
            contender.batch_execute("COMMIT").await?;
        }
        Err(code) => {
            let err = query.await.unwrap_err();
            assert_eq!(err.code().map(|c| c.code()), Some(code), "{err:?}");
            contender.batch_execute("ROLLBACK").await?;
        }
    }
    Ok(())
}

pub(super) async fn activity(db: &Db, c: &Client, host: i64, member: i64) -> Result<(), BoxError> {
    let app = db.connect_command().await?;
    let other = db.connect_command().await?;
    let (worker, connection) =
        tokio_postgres::connect(db.worker.as_deref().ok_or("DB_WORKER_DSN required")?, NoTls)
            .await?;
    tokio::spawn(connection);

    // An ordinary member can join without meetings UPDATE visibility. The
    // worker must see the committed admission, or finish after rollback.
    for commit in [true, false] {
        let (id, room) = meeting(c, host, "live", 3600, None).await?;
        begin(&app, Some(member)).await?;
        let role: String = app
            .query_one("SELECT meeting_join($1,$2)->>'role'", &[&member, &id])
            .await?
            .try_get(0)?;
        assert_eq!(role, "member");
        begin(&worker, None).await?;
        contend(
            c,
            &app,
            &worker,
            FINISH,
            &[&id, &room],
            if commit { "COMMIT" } else { "ROLLBACK" },
            Ok(!commit),
        )
        .await?;
        let state = c.query_one(
            "SELECT state, EXISTS(SELECT FROM meeting_participants WHERE meeting_id=$1 AND user_id=$2 AND left_at IS NULL) \
             FROM meetings WHERE id=$1 AND owner_user_id=$3", &[&id, &member, &host],
        ).await?;
        assert_eq!(
            state.try_get::<_, &str>(0)?,
            if commit { "live" } else { "ended" }
        );
        assert_eq!(state.try_get::<_, bool>(1)?, commit);
        if commit {
            let old: String = c.query_one(
                "SELECT xmin::text FROM meeting_participants WHERE meeting_id=$1 AND user_id=$2",
                &[&id, &member],
            ).await?.try_get(0)?;
            begin(&app, Some(member)).await?;
            app.query_one("SELECT meeting_join($1,$2)->>'role'", &[&member, &id])
                .await?;
            begin(&worker, None).await?;
            contend(
                c,
                &app,
                &worker,
                "SELECT meeting_mark_participant_left_if_unchanged($1,$2,$3)",
                &[&id, &format!("u:{member}"), &old],
                "COMMIT",
                Ok(false),
            )
            .await?;
            assert!(c.query_one(
                "SELECT left_at IS NULL AND xmin::text<>$3 FROM meeting_participants WHERE meeting_id=$1 AND user_id=$2",
                &[&id, &member, &old],
            ).await?.try_get::<_, bool>(0)?);
        }
    }

    // A join behind a committed cleanup must re-read ended and mint nothing.
    let (id, room) = meeting(c, host, "live", 3600, None).await?;
    begin(&worker, None).await?;
    assert!(worker
        .query_one(FINISH, &[&id, &room])
        .await?
        .try_get::<_, bool>(0)?);
    begin(&app, Some(member)).await?;
    contend(
        c,
        &worker,
        &app,
        "SELECT meeting_join($1,$2) IS NOT NULL",
        &[&member, &id],
        "COMMIT",
        Err("BZ190"),
    )
    .await?;
    assert_eq!(
        c.query_one(
            "SELECT count(*) FROM meeting_participants WHERE meeting_id=$1",
            &[&id]
        )
        .await?
        .try_get::<_, i64>(0)?,
        0
    );

    // A reconnected participant wins over an earlier empty roster.
    let (id, room) = meeting(c, host, "live", 3600, None).await?;
    add_host(c, id, host).await?;
    backdate_departure(c, id, host).await?;
    begin(&app, Some(host)).await?;
    app.query_one(
        "SELECT meeting_participant_event($1::text::uuid,'participant_joined',$2)",
        &[&room, &format!("u:{host}")],
    )
    .await?;
    begin(&worker, None).await?;
    contend(c, &app, &worker, FINISH, &[&id, &room], "COMMIT", Ok(false)).await?;

    // Both lobby arms must re-read the decision after waiting. Each knock
    // produces one admission and one host notification.
    let (lobby, _) = meeting(c, host, "live", 3600, None).await?;
    add_host(c, lobby, host).await?;
    for user in [None, Some(member)] {
        let request: i64 = c.query_one(
            "INSERT INTO meeting_join_requests(meeting_id,display_name,user_id) VALUES($1,'Knock',$2) RETURNING id",
            &[&lobby, &user],
        ).await?.try_get(0)?;
        begin(&app, Some(host)).await?;
        let admit = "SELECT meeting_admit($1,$2) IS NOT NULL";
        assert!(app
            .query_one(admit, &[&host, &request])
            .await?
            .try_get::<_, bool>(0)?);
        begin(&other, Some(host)).await?;
        contend(
            c,
            &app,
            &other,
            admit,
            &[&host, &request],
            "COMMIT",
            Err("BZ189"),
        )
        .await?;
        let calls: i64 = c
            .query_one(
                "SELECT count(*) FROM notify_intents WHERE channel='meet:' || $1::bigint \
             AND payload::jsonb->>'event'='join_request_decided' \
             AND (payload::jsonb->'payload'->>'requestId')::bigint=$2",
                &[&host, &request],
            )
            .await?
            .try_get(0)?;
        assert_eq!(calls, 1);
    }

    let (id, room) = meeting(c, host, "live", 3600, None).await?;
    add_host(c, id, host).await?;
    let recording: i64 = c
        .query_one(
            "SELECT (meeting_local_capture_lease_acquire($1,$2,'dev','[\"microphone\"]', \
         '{\"platform\":\"desktop\",\"captureApiVersion\":\"1\"}',60)->>'recordingId')::bigint",
            &[&host, &id],
        )
        .await?
        .try_get(0)?;
    begin(&app, Some(host)).await?;
    let stopped: bool = app
        .query_one(
            "SELECT (meeting_local_capture_lease_heartbeat($1,$2,$3,1,1)->>'stop')::boolean",
            &[&host, &id, &recording],
        )
        .await?
        .try_get(0)?;
    assert!(!stopped);
    // The fixture owner empties the roster after the scoped heartbeat.
    // This leaves the heartbeat as the sole holder of the activity lock.
    backdate_departure(c, id, host).await?;
    begin(&worker, None).await?;
    contend(c, &app, &worker, FINISH, &[&id, &room], "COMMIT", Ok(false)).await?;
    assert!(c.query_one(
        "SELECT m.state='live' AND l.lease_state='live' AND l.last_seq=1 AND l.expires_at>now() \
         AND r.rec_state='active' AND NOT EXISTS (SELECT FROM meeting_participants p WHERE p.meeting_id=m.id AND p.left_at IS NULL) \
         FROM meetings m JOIN meeting_local_capture_leases l ON l.meeting_id=m.id \
         JOIN meeting_semantic_recordings r ON r.id=l.recording_id WHERE m.id=$1 AND m.owner_user_id=$2",
        &[&id, &host],
    ).await?.try_get::<_, bool>(0)?);

    // A restart invalidates the exact generation the worker saw before Status.
    let (id, room) = meeting(c, host, "live", 3600, None).await?;
    add_host(c, id, host).await?;
    let old = "2001-01-01T00:00:00.123456Z";
    c.execute("UPDATE meetings SET settings=jsonb_build_object('captionsOn',true,'captionsSince',$2::text) WHERE id=$1",
        &[&id, &old]).await?;
    begin(&app, Some(host)).await?;
    for on in [false, true] {
        app.query_one(
            "SELECT meeting_captions_set($1,$2,$3) IS NOT NULL",
            &[&host, &id, &on],
        )
        .await?;
    }
    begin(&worker, None).await?;
    contend(
        c,
        &app,
        &worker,
        "SELECT clear_captions_if_unchanged($1,$2::text::uuid,$3)",
        &[&id, &room, &old],
        "COMMIT",
        Ok(false),
    )
    .await?;
    assert!(c
        .query_one(
            "SELECT (settings->>'captionsOn')::boolean AND settings->>'captionsSince'<>$2 \
         FROM meetings WHERE id=$1 AND owner_user_id=$3",
            &[&id, &old, &host],
        )
        .await?
        .try_get::<_, bool>(0)?);
    Ok(())
}

async fn add_host(c: &Client, id: i64, host: i64) -> Result<(), BoxError> {
    c.execute(
        "INSERT INTO meeting_participants(meeting_id,user_id,identity,role,joined_at) \
         VALUES($1,$2,'u:' || $2::bigint,'host',now()-interval '1 hour')",
        &[&id, &host],
    )
    .await?;
    Ok(())
}

async fn backdate_departure(c: &Client, id: i64, host: i64) -> Result<(), BoxError> {
    assert_eq!(c.execute(
        "UPDATE meeting_participants SET left_at=now()-interval '30 minutes' WHERE meeting_id=$1 AND user_id=$2",
        &[&id, &host],
    ).await?, 1);
    Ok(())
}

pub(super) async fn delayed_live(db: &Db, c: &Client, host: i64) -> Result<(), BoxError> {
    let (id, room) = meeting(c, host, "scheduled", 3600, None).await?;
    let captured = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let signal = captured.clone();
    let wait = release.clone();
    let sfu = common::fake_upstream(move |req| {
        let (signal, wait) = (signal.clone(), wait.clone());
        async move {
            assert_eq!(req.uri().path(), "/twirp/livekit.RoomService/ListRooms");
            req.into_body().collect().await.unwrap();
            let reply = hyper::Response::new(common::full("{}"));
            signal.notify_one();
            wait.notified().await;
            reply
        }
    })
    .await;
    let worker = MeetReconcile::new(
        setjoin_pg::WorkerPool::from_dsn(db.worker.as_deref().ok_or("DB_WORKER_DSN required")?, 2)?
            .with_audit_keys("22".repeat(32), String::new()),
        LiveKit::new(KEY, SECRET, &format!("ws://{sfu}"), false, false),
        None,
    );
    timeout(Duration::from_secs(10), async {
        let activate = async {
            captured.notified().await;
            let event = c
                .query_one(
                    "SELECT meeting_participant_event($1::text::uuid,'room_started')",
                    &[&room],
                )
                .await;
            release.notify_one();
            event
        };
        let ((), event) = tokio::join!(worker.tick(), activate);
        event
    })
    .await??;
    let state = c
        .query_one(
            "SELECT state, ended_at IS NULL FROM meetings WHERE id=$1 AND owner_user_id=$2",
            &[&id, &host],
        )
        .await?;
    assert_eq!(state.try_get::<_, &str>(0)?, "live");
    assert!(state.try_get::<_, bool>(1)?);
    Ok(())
}
